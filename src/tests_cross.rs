//! Transfers between two communities, and the ways to make or steal money with them.
//!
//! The attacker builds the halves itself (`build_outbound`, `build_inbound`), so in every test all
//! checks hold except the one the test is about.

use ff::Field;
use group::GroupEncoding;
use pasta_curves::pallas;
use rand::{rngs::StdRng, SeedableRng};

use crate::bundle::{
    body_sighash, build, sign_spend, Base, BuildError, Cross, Ledger, OutputInfo, Part, SpendInfo, UnauthorizedBundle,
    VerifyError,
};
use crate::cross::{build_cross, build_inbound, build_outbound, verify_cross, CrossError, CrossTransfer, VerifiedCross};
use crate::decay;
use crate::keys::{Address, SpendingKey};
use crate::note::{from_parts, CommunityId, NoteKind, RandomSeed};
use crate::note_encryption::{decrypt, GradidoDomain, NoteWithSeed};
use crate::signer::{self, ReviewError, SigningRequest};
use crate::tree::CommitmentTree;
use crate::wire::{self, inbound_anchor, Route, WireError};

const A: CommunityId = CommunityId([0xa; 16]);
const B: CommunityId = CommunityId([0xb; 16]);
const C: CommunityId = CommunityId([0xc; 16]);
const NOW: u64 = 1_800_000_000;
const DAY: u64 = 86_400;
const VALUE: u64 = 1_000_0000;

fn alice() -> SpendingKey {
    SpendingKey::from_bytes([1; 32])
}

fn address(seed: u8) -> Address {
    SpendingKey::from_bytes([seed; 32]).full_viewing_key().address([1; 11])
}

/// The ledger of `community` with one fresh note of Alice's, worth `value`.
fn ledger_with_note(community: CommunityId, coin: CommunityId, value: u64, rng: &mut StdRng) -> (Ledger, SpendInfo) {
    let fvk = alice().full_viewing_key();
    let rseed = RandomSeed::random(rng);
    let note = from_parts(community, coin, value, NOW, NoteKind::Normal, 0, &fvk.address([9; 11]),
        Base::random(&mut *rng), Base::zero(), rseed).unwrap();
    let mut ledger = Ledger::new();
    ledger.add_note(note.commitment()).unwrap();
    let mut tree = CommitmentTree::default();
    let position = tree.append(note.commitment(), true).unwrap();
    tree.checkpoint();
    let path = tree.witness(position).unwrap();
    (ledger, SpendInfo { fvk, note: NoteWithSeed { note, rseed }, position: u64::from(position) as u32, path })
}

fn body(route: Route, shielded: &[u8]) -> Vec<u8> {
    wire::encode_transfer_body(NOW, 4, route, shielded)
}

/// Body and authorisation, as they travel.
type Half = (Vec<u8>, Vec<u8>);

/// Signs a half with Alice's key where it spends her notes.
fn finish(unauthorized: UnauthorizedBundle, body: Vec<u8>, rng: &mut StdRng) -> Half {
    let sighash = body_sighash(&body);
    let sigs = unauthorized.real_spends().into_iter()
        .map(|i| sign_spend(&alice().spend_authorizing_key(), unauthorized.alphas[i], &sighash, &mut *rng))
        .collect();
    let bundle = unauthorized.authorize(&sighash, sigs, rng).unwrap();
    (body, wire::encode(&bundle).1)
}

fn verify_between(out: &Half, inb: &Half, from: CommunityId, to: CommunityId) -> Result<VerifiedCross, CrossError> {
    verify_cross((&out.0, &out.1), (&inb.0, &inb.1), from, to)
}

fn verify(out: &Half, inb: &Half) -> Result<VerifiedCross, CrossError> {
    verify_between(out, inb, A, B)
}

fn mismatch(field: &'static str) -> Option<CrossError> {
    Some(CrossError::Wire(WireError::PairMismatch(field)))
}

/// Alice sends 300 of her 1000 GDD in A to Bob in B.
fn honest(rng: &mut StdRng) -> (Ledger, CrossTransfer) {
    let (ledger, spend) = ledger_with_note(A, C, VALUE, rng);
    let fvk = spend.fvk;
    let transfer = build_cross(A, B, C, ledger.tree.root(), NOW, vec![spend],
        vec![OutputInfo::new(fvk.address([2; 11]), VALUE - 300_0000)],
        vec![OutputInfo::new(address(2), 300_0000)],
        Some(fvk.ovk), |shielded| body(Route::Inbound { from: A }, shielded), rng).unwrap();
    (ledger, transfer)
}

fn halves(transfer: CrossTransfer, rng: &mut StdRng) -> (Half, Half) {
    let out_body = body(Route::Outbound { to: B }, &transfer.outbound.shielded_bytes());
    let outbound = finish(transfer.outbound, out_body, rng);
    (outbound, finish(transfer.inbound, transfer.inbound_body, rng))
}

/// The halves an attacker combines, each free in every respect.
fn part(community: CommunityId, anchor: Base, spends: Vec<SpendInfo>, outputs: &[(u8, u64)]) -> Part {
    let outputs = outputs.iter().map(|(who, value)| OutputInfo::new(address(*who), *value)).collect();
    Part { community, coin_community: C, anchor, now: NOW, spends, outputs }
}

/// An INBOUND half and the OUTBOUND that names it.
fn pair(outbound: Part, inbound: Part, x: i128, rng: &mut StdRng) -> (Half, Half) {
    let t = pallas::Scalar::random(&mut *rng);
    let arriving = build_inbound(inbound, x, t, None, rng).unwrap();
    let in_body = body(Route::Inbound { from: A }, &arriving.shielded_bytes());
    let leaving = build_outbound(outbound, x, t, body_sighash(&in_body), None, rng).unwrap();
    let out_body = body(Route::Outbound { to: B }, &leaving.shielded_bytes());
    (finish(leaving, out_body, rng), finish(arriving, in_body, rng))
}

// ------------------------------------------------------------------------------ the way it works

/// The value leaves A, arrives in B days and many anchors later, decays from `created_at`, and
/// can be spent there as what it was: a coin of C.
#[test]
fn value_moves_to_another_community_once() {
    let mut rng = StdRng::seed_from_u64(1);
    let (mut ledger_a, transfer) = honest(&mut rng);
    let (out, inb) = halves(transfer, &mut rng);
    let verified = verify(&out, &inb).expect("valid");
    assert_eq!(ledger_a.apply_outbound(&verified), Ok(()));
    assert!(matches!(ledger_a.apply_outbound(&verified), Err(VerifyError::DoubleSpend(_))));

    // meanwhile B has gone on and no longer knows the root of its empty tree
    let mut ledger_b = Ledger::new();
    ledger_b.anchors.0 = crate::tree::AnchorHistory::new(1);
    let mut tree = CommitmentTree::default();
    ledger_b.add_note(Base::from(99)).unwrap();
    tree.append(Base::from(99), false).unwrap();
    assert!(!ledger_b.anchors.0.contains(&inbound_anchor()));
    assert_eq!(ledger_b.apply_inbound(&verified), Ok(()));
    assert!(matches!(ledger_b.apply_inbound(&verified), Err(VerifyError::DoubleSpend(_))), "redeemed once");

    // Bob finds his note and spends it 30 days after the OUTBOUND was created
    let bob = SpendingKey::from_bytes([2; 32]);
    let fvk = bob.full_viewing_key();
    let mut mine = None;
    for action in &verified.inbound().actions {
        let domain = GradidoDomain { community: B, coin_community: C, rho: action.nullifier };
        let found = decrypt(&domain, fvk.ivk, &action.encrypted).filter(|(n, _, _)| n.note.value > 0);
        let position = tree.append(action.cm, found.is_some()).unwrap();
        if let Some((note, _, _)) = found {
            mine = Some((note, position));
        }
    }
    tree.checkpoint();
    let (note, position) = mine.expect("Bob can read his note");
    assert_eq!((note.note.value, note.note.t_note), (300_0000, NOW));
    let spend = SpendInfo { fvk, note, position: u64::from(position) as u32, path: tree.witness(position).unwrap() };
    let worth = decay::decay(300_0000, 30 * DAY);
    let next = build(B, C, ledger_b.tree.root(), NOW + 30 * DAY, vec![spend],
        vec![OutputInfo::new(address(3), worth)], None, &mut rng).unwrap();
    let sighash = next.sighash();
    let sigs = next.real_spends().into_iter()
        .map(|i| sign_spend(&bob.spend_authorizing_key(), next.alphas[i], &sighash, &mut rng)).collect();
    let next = next.authorize(&sighash, sigs, &mut rng).unwrap();
    assert_eq!(ledger_b.apply(&next, &sighash), Ok(()));
}

#[test]
fn build_checks_communities_and_amounts() {
    let mut rng = StdRng::seed_from_u64(2);
    let (ledger, spend) = ledger_with_note(A, C, VALUE, &mut rng);
    let mut try_build = |to, amount| {
        build_cross(A, to, C, ledger.tree.root(), NOW, vec![spend.clone()], vec![],
            vec![OutputInfo::new(address(2), amount)], None, |s| s.to_vec(), &mut rng).err()
    };
    assert_eq!(try_build(A, VALUE), Some(BuildError::SameCommunity));
    assert_eq!(try_build(B, VALUE + 1), Some(BuildError::Unbalanced { spent: VALUE, created: 0 }));
}

// ------------------------------------------------------------------------------ making money

/// The reason for the whole construction: a negative amount lets the OUTBOUND create more in A than
/// it spends. Its INBOUND then has to spend real notes, which the empty tree does not allow.
#[test]
fn a_negative_amount_is_rejected() {
    let mut rng = StdRng::seed_from_u64(3);
    let (ledger_a, in_a) = ledger_with_note(A, C, VALUE, &mut rng);
    let (ledger_b, in_b) = ledger_with_note(B, C, VALUE, &mut rng);
    let anchor_a = ledger_a.tree.root();
    let x = -i128::from(VALUE);

    // everything adds up, but the INBOUND takes from B
    let (out, inb) = pair(
        part(A, anchor_a, vec![in_a.clone()], &[(1, 2 * VALUE)]),
        part(B, ledger_b.tree.root(), vec![in_b.clone()], &[]),
        x, &mut rng);
    assert_eq!(verify(&out, &inb).err(), mismatch("anchor"));

    // with the right anchor the proof of a real spend fails
    let (out, inb) = pair(
        part(A, anchor_a, vec![in_a.clone()], &[(1, 2 * VALUE)]),
        part(B, inbound_anchor(), vec![in_b], &[]),
        x, &mut rng);
    assert_eq!(verify(&out, &inb).err(), Some(CrossError::Inbound(VerifyError::Proof)));

    // and with dummies the INBOUND does not add up to the negative amount
    let t = pallas::Scalar::random(&mut rng);
    let mut arriving = build_inbound(part(B, inbound_anchor(), vec![], &[]), 0, t, None, &mut rng).unwrap();
    let leaving = build_outbound(part(A, anchor_a, vec![in_a], &[(1, 2 * VALUE)]), x, t, [0; 32], None, &mut rng).unwrap();
    let (Cross::Outbound { cv, .. }, Cross::Inbound { cv: in_cv }) = (leaving.cross, &mut arriving.cross) else { panic!() };
    *in_cv = cv;
    let in_body = body(Route::Inbound { from: A }, &arriving.shielded_bytes());
    let mut leaving = leaving;
    leaving.cross = Cross::Outbound { cv, inbound_hash: body_sighash(&in_body) };
    let out_body = body(Route::Outbound { to: B }, &leaving.shielded_bytes());
    let (out, inb) = (finish(leaving, out_body, &mut rng), finish(arriving, in_body, &mut rng));
    assert_eq!(verify(&out, &inb).err(), Some(CrossError::Inbound(VerifyError::Binding)));
}

/// What leaves A has to be taken from notes in A: here the signs of the OUTBOUND are turned round,
/// so it adds the amount to both sides.
#[test]
fn an_outbound_cannot_add_the_amount_instead() {
    let mut rng = StdRng::seed_from_u64(4);
    let (ledger, spend) = ledger_with_note(A, C, VALUE, &mut rng);
    let x = i128::from(VALUE);
    let t = pallas::Scalar::random(&mut rng);
    let arriving = build_inbound(part(B, inbound_anchor(), vec![], &[(1, VALUE)]), x, t, None, &mut rng).unwrap();
    let in_body = body(Route::Inbound { from: A }, &arriving.shielded_bytes());
    // the equation of an INBOUND, in A: creates 2 VALUE from VALUE
    let mut leaving =
        build_inbound(part(A, ledger.tree.root(), vec![spend], &[(1, 2 * VALUE)]), x, t, None, &mut rng).unwrap();
    let Cross::Inbound { cv } = leaving.cross else { panic!() };
    leaving.cross = Cross::Outbound { cv, inbound_hash: body_sighash(&in_body) };
    let out_body = body(Route::Outbound { to: B }, &leaving.shielded_bytes());
    let (out, inb) = (finish(leaving, out_body, &mut rng), finish(arriving, in_body, &mut rng));
    assert_eq!(verify(&out, &inb).err(), Some(CrossError::Outbound(VerifyError::Binding)));
}

/// Another amount, time or origin in B than in A.
#[test]
fn halves_that_differ_are_rejected() {
    let mut rng = StdRng::seed_from_u64(5);
    let (ledger, spend) = ledger_with_note(A, C, VALUE, &mut rng);
    let x = i128::from(VALUE);
    let t = pallas::Scalar::random(&mut rng);
    let inbound = || part(B, inbound_anchor(), vec![], &[(2, VALUE)]);
    let time = |now, shielded: &[u8]| wire::encode_transfer_body(now, 4, Route::Inbound { from: A }, shielded);

    let more = build_inbound(part(B, inbound_anchor(), vec![], &[(2, 2 * VALUE)]), 2 * x, t, None, &mut rng).unwrap();
    let older = build_inbound(Part { now: NOW - DAY, ..inbound() }, x, t, None, &mut rng).unwrap();
    let other_coin = build_inbound(Part { coin_community: B, ..inbound() }, x, t, None, &mut rng).unwrap();
    for (arriving, now, field) in
        [(more, NOW, "cross_community_cv"), (older, NOW - DAY, "created_at"), (other_coin, NOW, "coin_community")]
    {
        let in_body = time(now, &arriving.shielded_bytes());
        let leaving = build_outbound(part(A, ledger.tree.root(), vec![spend.clone()], &[]), x, t,
            body_sighash(&in_body), None, &mut rng).unwrap();
        let out_body = body(Route::Outbound { to: B }, &leaving.shielded_bytes());
        let (out, inb) = (finish(leaving, out_body, &mut rng), finish(arriving, in_body, &mut rng));
        assert_eq!(verify(&out, &inb).err(), mismatch(field));
    }
}

/// One half alone is refused wherever a local transfer is expected, and the halves cannot trade
/// places or pose as local.
#[test]
fn a_half_is_not_a_transfer() {
    let mut rng = StdRng::seed_from_u64(6);
    let (ledger, transfer) = honest(&mut rng);
    let (out, inb) = halves(transfer, &mut rng);
    let verified = verify(&out, &inb).unwrap();
    for (bundle, half) in [(verified.outbound(), &out), (verified.inbound(), &inb)] {
        let result = crate::bundle::verify_bundle_crypto(bundle, &body_sighash(&half.0));
        assert_eq!(result, Err(VerifyError::CrossCommunity));
    }
    assert_eq!(ledger.verify(verified.outbound(), &body_sighash(&out.0)), Err(VerifyError::CrossCommunity));
    let wrong = Some(CrossError::Wire(WireError::WrongDirection));
    assert_eq!(verify_between(&inb, &out, A, B).err(), wrong);
    assert_eq!(verify(&out, &out).err(), wrong);

    // a body whose type does not fit its bundle
    let shielded = wire::parse_transfer_body(&out.0).unwrap().shielded;
    for route in [Route::Local, Route::Inbound { from: A }] {
        let relabelled = (body(route, &shielded), out.1.clone());
        assert_eq!(verify(&relabelled, &inb).err(), wrong);
    }

    // without the amount, the hash alone is no bundle; neither is a cut or a foreign value
    let message = |cv: &[u8], hash: &[u8]| {
        let mut m = wire::to_wire(verified.outbound()).0;
        (m.cross_community_cv, m.inbound_hash) = (cv.to_vec(), hash.to_vec());
        wire::shielded_from_wire(&m).err()
    };
    let Cross::Outbound { cv, inbound_hash } = verified.outbound().cross else { panic!() };
    assert_eq!(message(&cv.to_bytes(), &inbound_hash), None);
    assert_eq!(message(&[], &inbound_hash), Some(WireError::WrongLength("cross_community_cv")));
    assert_eq!(message(&cv.to_bytes(), &inbound_hash[1..]), Some(WireError::WrongLength("inbound_hash")));
    assert_eq!(message(&[0; 32], &inbound_hash), Some(WireError::NotCanonical("cross_community_cv")), "identity");
}

// ------------------------------------------------------------------------------ stealing it

/// The server knows the amount and `t`, and no device signs the INBOUND. It still cannot send the
/// value to someone else once the OUTBOUND is signed.
#[test]
fn the_recipient_cannot_be_exchanged() {
    let mut rng = StdRng::seed_from_u64(7);
    let (ledger, spend) = ledger_with_note(A, C, VALUE, &mut rng);
    let x = i128::from(VALUE);
    let t = pallas::Scalar::random(&mut rng);
    let mut inbound = |who| {
        let half = build_inbound(part(B, inbound_anchor(), vec![], &[(who, VALUE)]), x, t, None, &mut rng).unwrap();
        let in_body = body(Route::Inbound { from: A }, &half.shielded_bytes());
        finish(half, in_body, &mut rng)
    };
    let (to_bob, to_mallory) = (inbound(2), inbound(66));
    let leaving = build_outbound(part(A, ledger.tree.root(), vec![spend], &[]), x, t, body_sighash(&to_bob.0), None,
        &mut rng).unwrap();
    let out_body = body(Route::Outbound { to: B }, &leaving.shielded_bytes());
    let out = finish(leaving, out_body, &mut rng);
    assert!(verify(&out, &to_bob).is_ok());
    assert_eq!(verify(&out, &to_mallory).err(), mismatch("inbound_hash"));
}

/// The value arrives in the community the OUTBOUND names and in no other.
#[test]
fn it_cannot_be_redeemed_in_a_third_community() {
    let mut rng = StdRng::seed_from_u64(8);
    let (_, transfer) = honest(&mut rng);
    let (out, inb) = halves(transfer, &mut rng);
    for (from, to) in [(A, C), (C, B), (B, A)] {
        assert_eq!(verify_between(&out, &inb, from, to).err(), mismatch("other_community_uuid"));
    }
    assert_eq!(verify_between(&out, &inb, B, B).err(), mismatch("community"));
}

/// Amount, hash and target are covered by what the device signs.
#[test]
fn the_signature_covers_the_crossing() {
    let mut rng = StdRng::seed_from_u64(9);
    let (_, mut transfer) = honest(&mut rng);
    let Cross::Outbound { cv, inbound_hash } = transfer.outbound.cross else { panic!() };
    let sighash = transfer.outbound.sighash();
    let mut seen = vec![sighash];
    for cross in [Cross::Local, Cross::Inbound { cv }, Cross::Outbound { cv: -cv, inbound_hash }, Cross::Outbound { cv, inbound_hash: [1; 32] }] {
        transfer.outbound.cross = cross;
        seen.push(transfer.outbound.sighash());
    }
    seen.sort();
    seen.dedup();
    assert_eq!(seen.len(), 5);
}

// ------------------------------------------------------------------------------ the device

#[test]
fn the_device_shows_where_the_value_goes() {
    let mut rng = StdRng::seed_from_u64(10);
    let (mut ledger, transfer) = honest(&mut rng);
    let out_body = body(Route::Outbound { to: B }, &transfer.outbound.shielded_bytes());
    let request = SigningRequest::decode(&transfer.signing_request(out_body.clone()).encode()).expect("decodes");
    let (review, sigs) = signer::sign(&request, &alice(), A, &mut rng).expect("honest request");
    assert_eq!((review.payments.len(), review.change, review.coin_community), (1, VALUE - 300_0000, C));
    let payment = &review.payments[0];
    assert_eq!((payment.community, payment.address, payment.value), (B, address(2), 300_0000));

    let in_body = transfer.inbound_body.clone();
    let (outbound, inbound) = transfer.authorize(&out_body, sigs, &mut rng).unwrap();
    let verified = verify(&(out_body, wire::encode(&outbound).1), &(in_body, wire::encode(&inbound).1)).unwrap();
    assert_eq!(ledger.apply_outbound(&verified), Ok(()));
}

/// The lies of a malicious server about the half the device does not sign.
#[test]
fn the_device_refuses_a_false_inbound() {
    let mut rng = StdRng::seed_from_u64(11);
    let (_, transfer) = honest(&mut rng);
    let out_body = body(Route::Outbound { to: B }, &transfer.outbound.shielded_bytes());
    let request = transfer.signing_request(out_body);
    let review = |r: &SigningRequest| signer::review(r, &alice(), A).map(|_| ()).unwrap_err();
    let wrong_direction = ReviewError::Body(WireError::WrongDirection);

    // it keeps quiet about the other half
    assert_eq!(review(&SigningRequest { inbound: None, ..request.clone() }), wrong_direction);

    // names another recipient or amount than the note has
    let real = transfer.inbound.outputs.iter().position(|o| o.value > 0).unwrap();
    let mut lie = request.clone();
    lie.inbound.as_mut().unwrap().outputs[real].address = address(66);
    assert_eq!(review(&lie), ReviewError::CommitmentMismatch(real));
    let mut lie = request.clone();
    lie.inbound.as_mut().unwrap().outputs[real].value -= 1;
    assert_eq!(review(&lie), ReviewError::CommitmentMismatch(real));

    // leaves out a note
    let mut lie = request.clone();
    lie.inbound.as_mut().unwrap().outputs.truncate(1);
    assert_eq!(review(&lie), ReviewError::WrongOutputCount(1));

    // shows an INBOUND the OUTBOUND does not name
    let (_, other) = honest(&mut rng);
    let mut lie = request.clone();
    lie.inbound.as_mut().unwrap().body = other.inbound_body.clone();
    lie.inbound.as_mut().unwrap().outputs = other.inbound.outputs.clone();
    assert_eq!(review(&lie), ReviewError::Body(WireError::PairMismatch("inbound_hash")));

    // or asks for a signature under the INBOUND itself
    let inbound = transfer.inbound.signing_request(transfer.inbound_body.clone());
    assert_eq!(signer::review(&inbound, &alice(), B).unwrap_err(), wrong_direction);
}

/// An own address in another community is not change: the value leaves this one.
#[test]
fn a_transfer_to_oneself_abroad_is_shown_as_payment() {
    let mut rng = StdRng::seed_from_u64(12);
    let (ledger, spend) = ledger_with_note(A, C, VALUE, &mut rng);
    let fvk = spend.fvk;
    let transfer = build_cross(A, B, C, ledger.tree.root(), NOW, vec![spend], vec![],
        vec![OutputInfo::new(fvk.address([5; 11]), VALUE)], Some(fvk.ovk),
        |s| body(Route::Inbound { from: A }, s), &mut rng).unwrap();
    let request = transfer.signing_request(body(Route::Outbound { to: B }, &transfer.outbound.shielded_bytes()));
    let review = signer::review(&request, &alice(), A).unwrap();
    assert_eq!((review.change, review.payments.len(), review.payments[0].community), (0, 1, B));
}
