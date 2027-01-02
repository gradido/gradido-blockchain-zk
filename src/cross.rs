//! Transfers from one community to another, with a hidden amount.
//!
//! The value `x` leaves community A with an OUTBOUND and arrives in community B with an INBOUND.
//! Both carry the same `cv = [x] V + [t] R`, the same `created_at` (so decay makes no difference)
//! and the same origin of the coins:
//!
//! ```text
//! OUTBOUND   spent - created =  x     sum cv_net - cv = [r]  R
//! INBOUND    spent - created = -x     sum cv_net + cv = [r'] R
//! ```
//!
//! A negative `x` would make money in A. That it is not negative is shown by the INBOUND itself:
//! its anchor is the root of the empty tree, so it can only spend dummies, and `x` is the sum of
//! the notes it creates. **A therefore accepts an OUTBOUND only together with its INBOUND**
//! (`verify_cross`), which also means the INBOUND cannot get lost.
//!
//! No device signs the INBOUND, because it spends nothing of the owner's. So the OUTBOUND, which
//! the device does sign, names the hash of the INBOUND's body: nobody can exchange the recipient.

use ff::Field;
use group::Curve;
use pasta_curves::pallas;
use rand::{CryptoRng, RngCore};
use reddsa::{orchard::SpendAuth, Signature};

use crate::bundle::{
    body_sighash, build_part, verify_part, AuthorizeError, Base, BuildError, Bundle, Cross, OutputInfo, Part,
    SpendInfo, UnauthorizedBundle, VerifyError,
};
use crate::note::CommunityId;
use crate::signature;
use crate::signer::{InboundRequest, SigningRequest};
use crate::wire::{self, WireError};

/// Both halves, proven, not yet signed.
pub struct CrossTransfer {
    pub outbound: UnauthorizedBundle,
    pub inbound: UnauthorizedBundle,
    /// the body of the INBOUND; the OUTBOUND is valid with exactly these bytes
    pub inbound_body: Vec<u8>,
}

/// Builds and proves both halves. `spends` and `change` are notes in `from`, `payments` arrive in
/// `to`. `inbound_body` puts the serialised `ShieldedBundle` of the INBOUND into its
/// `TransactionBody`; that happens in between because the OUTBOUND needs the hash of the result.
#[allow(clippy::too_many_arguments)]
pub fn build_cross(
    from: CommunityId,
    to: CommunityId,
    coin_community: CommunityId,
    anchor: Base,
    now: u64,
    spends: Vec<SpendInfo>,
    change: Vec<OutputInfo>,
    payments: Vec<OutputInfo>,
    ovk: Option<[u8; 32]>,
    inbound_body: impl FnOnce(&[u8]) -> Vec<u8>,
    rng: &mut (impl RngCore + CryptoRng),
) -> Result<CrossTransfer, BuildError> {
    if from == to {
        return Err(BuildError::SameCommunity);
    }
    let x = payments.iter().map(|p| i128::from(p.value)).sum();
    let t = pallas::Scalar::random(&mut *rng);
    let arriving = Part {
        community: to,
        coin_community,
        anchor: wire::inbound_anchor(),
        now,
        spends: vec![],
        outputs: payments,
    };
    let inbound = build_inbound(arriving, x, t, ovk, rng)?;
    let inbound_body = inbound_body(&inbound.shielded_bytes());
    let leaving = Part { community: from, coin_community, anchor, now, spends, outputs: change };
    let outbound = build_outbound(leaving, x, t, body_sighash(&inbound_body), ovk, rng)?;
    Ok(CrossTransfer { outbound, inbound, inbound_body })
}

fn crossing(x: i128, t: pallas::Scalar) -> pallas::Affine {
    signature::value_commitment(x, t).to_affine()
}

pub(crate) fn build_outbound(
    part: Part,
    x: i128,
    t: pallas::Scalar,
    inbound_hash: [u8; 32],
    ovk: Option<[u8; 32]>,
    rng: &mut (impl RngCore + CryptoRng),
) -> Result<UnauthorizedBundle, BuildError> {
    let mut bundle = build_part(part, x, ovk, rng)?;
    bundle.cross = Cross::Outbound { cv: crossing(x, t), inbound_hash };
    bundle.rcvs.push(-t);
    Ok(bundle)
}

pub(crate) fn build_inbound(
    part: Part,
    x: i128,
    t: pallas::Scalar,
    ovk: Option<[u8; 32]>,
    rng: &mut (impl RngCore + CryptoRng),
) -> Result<UnauthorizedBundle, BuildError> {
    let mut bundle = build_part(part, -x, ovk, rng)?;
    bundle.cross = Cross::Inbound { cv: crossing(x, t) };
    bundle.rcvs.push(t);
    Ok(bundle)
}

impl CrossTransfer {
    /// What the signing device needs: `outbound_body` and the openings of both halves.
    pub fn signing_request(&self, outbound_body: Vec<u8>) -> SigningRequest {
        SigningRequest {
            inbound: Some(InboundRequest {
                body: self.inbound_body.clone(),
                outputs: self.inbound.outputs.clone(),
            }),
            ..self.outbound.signing_request(outbound_body)
        }
    }

    /// Signs both halves; `device_sigs` are those of `UnauthorizedBundle::authorize` for the
    /// OUTBOUND. Returns OUTBOUND and INBOUND.
    pub fn authorize(
        self,
        outbound_body: &[u8],
        device_sigs: Vec<Signature<SpendAuth>>,
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<(Bundle, Bundle), AuthorizeError> {
        let outbound = self.outbound.authorize(&body_sighash(outbound_body), device_sigs, rng)?;
        let inbound = self.inbound.authorize(&body_sighash(&self.inbound_body), vec![], rng)?;
        Ok((outbound, inbound))
    }
}

/// Two halves that passed `verify_cross`; there is no other way to get one.
#[derive(Clone, Debug)]
pub struct VerifiedCross {
    outbound: Bundle,
    inbound: Bundle,
}

impl VerifiedCross {
    pub fn outbound(&self) -> &Bundle {
        &self.outbound
    }
    pub fn inbound(&self) -> &Bundle {
        &self.inbound
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum CrossError {
    /// malformed, or the halves do not belong together
    Wire(WireError),
    Outbound(VerifyError),
    Inbound(VerifyError),
}

/// Checks both halves, each as `body_bytes` and serialised `ShieldedAuthorization`. `from` is the
/// community whose chain the OUTBOUND is on, `to` the one of the INBOUND. The nodes of both need
/// this full check: those of `from` before they confirm the OUTBOUND, those of `to` before the
/// INBOUND. What depends on the ledgers is left to `Ledger::apply_outbound` / `apply_inbound`.
pub fn verify_cross(
    outbound: (&[u8], &[u8]),
    inbound: (&[u8], &[u8]),
    from: CommunityId,
    to: CommunityId,
) -> Result<VerifiedCross, CrossError> {
    let (leaving, arriving) = wire::decode_cross(outbound, inbound, from, to).map_err(CrossError::Wire)?;
    verify_part(&leaving, &body_sighash(outbound.0)).map_err(CrossError::Outbound)?;
    verify_part(&arriving, &body_sighash(inbound.0)).map_err(CrossError::Inbound)?;
    Ok(VerifiedCross { outbound: leaving, inbound: arriving })
}
