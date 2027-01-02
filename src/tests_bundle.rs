//! Shielded transfers through the ledger: pay with change, receive, spend again, and the ways a
//! transfer must fail.

use ff::Field;
use group::Curve;
use pasta_curves::pallas;
use rand::{rngs::StdRng, SeedableRng};

use crate::bundle::{build, proof_size, sign_spend, BuildError, Bundle, Ledger, OutputInfo, SpendInfo, VerifyError};
use crate::decay;
use crate::keys::{FullViewingKey, SpendingKey};
use crate::note::{from_parts, CommunityId, NoteKind, RandomSeed};
use crate::note_encryption::{decrypt, GradidoDomain, NoteWithSeed};
use crate::tree::CommitmentTree;

type Base = pallas::Base;

const COMMUNITY: u64 = 7;
const NOW: u64 = 1_800_000_000;
const DAY: u64 = 86_400;

fn community_id(n: u64) -> CommunityId {
    CommunityId(u128::from(n).to_le_bytes())
}

struct Wallet {
    sk: SpendingKey,
    fvk: FullViewingKey,
}

impl Wallet {
    fn new(seed: u8) -> Self {
        let sk = SpendingKey::from_bytes([seed; 32]);
        Self { fvk: sk.full_viewing_key(), sk }
    }
}

/// Keeps a copy of the tree with the wallet's own notes marked, as a wallet would.
struct WalletTree {
    tree: CommitmentTree,
}

impl WalletTree {
    fn new() -> Self {
        Self { tree: CommitmentTree::default() }
    }

    /// Mirrors what the ledger appends, marking the positions this wallet cares about.
    fn follow(&mut self, cms: &[Base], mine: &[usize]) -> Vec<u32> {
        let mut positions = Vec::new();
        for (i, cm) in cms.iter().enumerate() {
            let keep = mine.contains(&i);
            let position = self.tree.append(*cm, keep).unwrap();
            if keep {
                positions.push(u64::from(position) as u32);
            }
        }
        self.tree.checkpoint();
        positions
    }
}

/// A ledger in which `owner` already holds a note worth `value`, created `age` seconds ago.
fn ledger_with_note(owner: &Wallet, value: u64, age: u64, rng: &mut StdRng) -> (Ledger, WalletTree, SpendInfo) {
    let (ledger, wallet_tree, mut spends) = ledger_with_notes(owner, &[value], age, rng);
    (ledger, wallet_tree, spends.remove(0))
}

/// The same with one note per value.
fn ledger_with_notes(
    owner: &Wallet,
    values: &[u64],
    age: u64,
    rng: &mut StdRng,
) -> (Ledger, WalletTree, Vec<SpendInfo>) {
    let coins: Vec<_> = values.iter().map(|v| (COMMUNITY, *v)).collect();
    ledger_with_coins(owner, &coins, age, rng)
}

/// The same with an origin for every note.
fn ledger_with_coins(
    owner: &Wallet,
    coins: &[(u64, u64)],
    age: u64,
    rng: &mut StdRng,
) -> (Ledger, WalletTree, Vec<SpendInfo>) {
    let community = community_id(COMMUNITY);
    let mut ledger = Ledger::new();
    let mut wallet_tree = WalletTree::new();
    let mut notes = Vec::new();
    for (coin_community, value) in coins {
        let rseed = RandomSeed::random(rng);
        let note = from_parts(
            community,
            community_id(*coin_community),
            *value,
            NOW - age,
            NoteKind::Normal,
            0,
            &owner.fvk.address([9u8; 11]),
            Base::random(&mut *rng),
            Base::zero(),
            rseed,
        )
        .unwrap();
        ledger.add_note(note.commitment()).unwrap();
        let position = wallet_tree.follow(&[note.commitment()], &[0])[0];
        notes.push((position, NoteWithSeed { note, rseed }));
    }
    let spends = notes
        .into_iter()
        .map(|(position, note)| SpendInfo {
            fvk: owner.fvk,
            note,
            position,
            path: wallet_tree.tree.witness((position as u64).into()).unwrap(),
        })
        .collect();
    (ledger, wallet_tree, spends)
}

/// Builds, lets the owner's device sign the real spends, and authorises.
fn sign_and_authorize(
    unauthorized: crate::bundle::UnauthorizedBundle,
    owner: &Wallet,
    rng: &mut StdRng,
) -> Bundle {
    let sighash = unauthorized.sighash();
    let device_sigs = unauthorized
        .real_spends()
        .into_iter()
        .map(|i| sign_spend(&owner.sk.spend_authorizing_key(), unauthorized.alphas[i], &sighash, &mut *rng))
        .collect();
    unauthorized.authorize(&sighash, device_sigs, rng).unwrap()
}

fn find_notes(bundle: &Bundle, fvk: &FullViewingKey) -> Vec<(usize, NoteWithSeed)> {
    bundle
        .actions
        .iter()
        .enumerate()
        .filter_map(|(i, action)| {
            let domain = GradidoDomain {
                community: bundle.community,
                coin_community: bundle.coin_community,
                rho: action.nullifier,
            };
            decrypt(&domain, fvk.ivk, &action.encrypted)
                .filter(|(note, _, _)| note.note.value > 0)
                .map(|(note, _, _)| (i, note))
        })
        .collect()
}

#[test]
fn pay_with_change_then_the_recipient_spends_it() {
    let mut rng = StdRng::seed_from_u64(77);
    let alice = Wallet::new(1);
    let bob = Wallet::new(2);
    let carol = Wallet::new(3);

    // Alice's note of 1000 GDD is 400 days old
    let (mut ledger, mut bob_tree, alice_note) = ledger_with_note(&alice, 1_000_0000, 400 * DAY, &mut rng);
    let spendable = decay::decay(1_000_0000, 400 * DAY);

    // she pays Bob 300 GDD and keeps the rest
    let payment = 300_0000;
    let outputs = vec![
        OutputInfo::new(bob.fvk.address([1u8; 11]), payment),
        OutputInfo::new(alice.fvk.address([2u8; 11]), spendable - payment),
    ];
    let anchor = ledger.tree.root();
    let unauthorized = build(
        community_id(COMMUNITY),

        community_id(COMMUNITY),
        anchor,
        NOW,
        vec![alice_note],
        outputs,
        Some(alice.fvk.ovk),
        &mut rng,
    )
    .expect("builds");
    let bundle = sign_and_authorize(unauthorized, &alice, &mut rng);
    ledger.apply(&bundle, &bundle.sighash()).expect("valid transfer");

    // Bob finds exactly his payment, Alice exactly her change
    let bobs = find_notes(&bundle, &bob.fvk);
    assert_eq!(bobs.len(), 1);
    assert_eq!(bobs[0].1.note.value, payment);
    let alices = find_notes(&bundle, &alice.fvk);
    assert_eq!(alices.len(), 1);
    assert_eq!(alices[0].1.note.value, spendable - payment);

    // Bob follows the tree and keeps a witness for his note
    let cms: Vec<Base> = bundle.actions.iter().map(|a| a.cm).collect();
    let bob_position = bob_tree.follow(&cms, &[bobs[0].0])[0];
    assert_eq!(bob_tree.tree.root(), ledger.tree.root(), "wallet and ledger agree on the tree");

    // 30 days later Bob passes it on to Carol
    let later = NOW + 30 * DAY;
    let bob_note = bobs[0].1;
    let bob_spend = SpendInfo {
        fvk: bob.fvk,
        note: bob_note,
        position: bob_position,
        path: bob_tree.tree.witness((bob_position as u64).into()).unwrap(),
    };
    let worth = decay::decay(payment, 30 * DAY);
    let unauthorized = build(
        community_id(COMMUNITY),

        community_id(COMMUNITY),
        ledger.tree.root(),
        later,
        vec![bob_spend],
        vec![OutputInfo::new(carol.fvk.address([5u8; 11]), worth)],
        None,
        &mut rng,
    )
    .expect("builds");
    let second = sign_and_authorize(unauthorized, &bob, &mut rng);
    ledger.apply(&second, &second.sighash()).expect("Bob's note is spendable");
    let carols = find_notes(&second, &carol.fvk);
    assert_eq!(carols.len(), 1);
    assert_eq!(carols[0].1.note.value, worth);
}

#[test]
fn the_same_bundle_twice_is_a_double_spend() {
    let mut rng = StdRng::seed_from_u64(78);
    let alice = Wallet::new(1);
    let bob = Wallet::new(2);
    let (mut ledger, _, note) = ledger_with_note(&alice, 500_0000, 10 * DAY, &mut rng);
    let value = decay::decay(500_0000, 10 * DAY);
    let unauthorized = build(
        community_id(COMMUNITY),

        community_id(COMMUNITY),
        ledger.tree.root(),
        NOW,
        vec![note],
        vec![OutputInfo::new(bob.fvk.address([1u8; 11]), value)],
        None,
        &mut rng,
    )
    .unwrap();
    let bundle = sign_and_authorize(unauthorized, &alice, &mut rng);
    ledger.apply(&bundle, &bundle.sighash()).expect("first time is fine");
    assert!(matches!(ledger.apply(&bundle, &bundle.sighash()), Err(VerifyError::DoubleSpend(_))));
}

#[test]
fn building_refuses_what_does_not_balance() {
    let mut rng = StdRng::seed_from_u64(79);
    let alice = Wallet::new(1);
    let bob = Wallet::new(2);
    let (ledger, _, note) = ledger_with_note(&alice, 500_0000, 10 * DAY, &mut rng);
    // the full nominal value, ignoring 10 days of decay
    let result = build(
        community_id(COMMUNITY),

        community_id(COMMUNITY),
        ledger.tree.root(),
        NOW,
        vec![note],
        vec![OutputInfo::new(bob.fvk.address([1u8; 11]), 500_0000)],
        None,
        &mut rng,
    );
    assert!(matches!(result, Err(BuildError::Unbalanced { .. })));
}

/// Everything below starts from one valid bundle and breaks one thing.
fn valid_bundle(rng: &mut StdRng) -> (Ledger, Bundle, Wallet) {
    let alice = Wallet::new(1);
    let bob = Wallet::new(2);
    let (ledger, _, note) = ledger_with_note(&alice, 800_0000, 100 * DAY, rng);
    let value = decay::decay(800_0000, 100 * DAY);
    let unauthorized = build(
        community_id(COMMUNITY),

        community_id(COMMUNITY),
        ledger.tree.root(),
        NOW,
        vec![note],
        vec![
            OutputInfo::new(bob.fvk.address([1u8; 11]), value / 2),
            OutputInfo::new(alice.fvk.address([2u8; 11]), value - value / 2),
        ],
        None,
        rng,
    )
    .unwrap();
    let bundle = sign_and_authorize(unauthorized, &alice, rng);
    (ledger, bundle, alice)
}

#[test]
fn a_valid_bundle_verifies() {
    let mut rng = StdRng::seed_from_u64(80);
    let (ledger, bundle, _) = valid_bundle(&mut rng);
    assert_eq!(ledger.verify(&bundle, &bundle.sighash()), Ok(()));
}

/// Trailing bytes would still verify (halo2 does not check that the transcript is used up), so
/// the length is part of the format.
#[test]
fn the_proof_has_a_fixed_size() {
    let mut rng = StdRng::seed_from_u64(86);
    let (ledger, mut bundle, _) = valid_bundle(&mut rng);
    assert_eq!(Some(bundle.proof.len()), proof_size(2));
    bundle.proof.push(0);
    assert_eq!(ledger.verify(&bundle, &bundle.sighash()), Err(VerifyError::Proof));
}

/// The proof has the community as public input; a node of another community cannot accept it.
#[test]
fn a_bundle_of_another_community_is_rejected() {
    let mut rng = StdRng::seed_from_u64(87);
    let (ledger, mut bundle, _) = valid_bundle(&mut rng);
    let sighash = bundle.sighash();
    bundle.community = community_id(COMMUNITY + 1);
    assert_eq!(ledger.verify(&bundle, &sighash), Err(VerifyError::Proof));
}

/// A wrong or missing device signature is reported by `authorize`, not only by the node.
#[test]
fn authorize_checks_the_device_signatures() {
    use crate::bundle::AuthorizeError;
    let mut rng = StdRng::seed_from_u64(88);
    let alice = Wallet::new(1);
    let mallory = SpendingKey::from_bytes([66u8; 32]);
    let build_one = |rng: &mut StdRng| {
        let (ledger, _, note) = ledger_with_note(&alice, 800_0000, 100 * DAY, rng);
        let value = decay::decay(800_0000, 100 * DAY);
        build(community_id(COMMUNITY), community_id(COMMUNITY), ledger.tree.root(), NOW, vec![note],
            vec![OutputInfo::new(alice.fvk.address([2u8; 11]), value)], None, rng).unwrap()
    };

    let unauthorized = build_one(&mut rng);
    let sighash = unauthorized.sighash();
    assert_eq!(
        unauthorized.authorize(&sighash, vec![], &mut rng).unwrap_err(),
        AuthorizeError::SignatureCount { expected: 1, got: 0 }
    );

    let unauthorized = build_one(&mut rng);
    let sighash = unauthorized.sighash();
    let i = unauthorized.real_spends()[0];
    let wrong = sign_spend(&mallory.spend_authorizing_key(), unauthorized.alphas[i], &sighash, &mut rng);
    assert_eq!(
        unauthorized.authorize(&sighash, vec![wrong], &mut rng).unwrap_err(),
        AuthorizeError::BadSignature(i)
    );
}

#[test]
fn an_unknown_anchor_is_rejected() {
    let mut rng = StdRng::seed_from_u64(81);
    let (_, bundle, _) = valid_bundle(&mut rng);
    assert_eq!(Ledger::new().verify(&bundle, &bundle.sighash()), Err(VerifyError::UnknownAnchor));
}

#[test]
fn a_swapped_note_commitment_breaks_the_proof() {
    let mut rng = StdRng::seed_from_u64(82);
    let (ledger, mut bundle, _) = valid_bundle(&mut rng);
    let sighash = bundle.sighash();
    bundle.actions[0].cm += Base::one();
    assert!(ledger.verify(&bundle, &sighash).is_err());
}

#[test]
fn a_changed_value_commitment_is_caught() {
    let mut rng = StdRng::seed_from_u64(83);
    let (ledger, mut bundle, _) = valid_bundle(&mut rng);
    // shift one unit of value from one action to the other, keeping the sum
    let v = crate::signature::value_base();
    bundle.actions[0].cv_net = (pallas::Point::from(bundle.actions[0].cv_net) + v).to_affine();
    bundle.actions[1].cv_net = (pallas::Point::from(bundle.actions[1].cv_net) - v).to_affine();
    assert!(ledger.verify(&bundle, &bundle.sighash()).is_err(), "the proof binds every cv_net to its action");
}

#[test]
fn a_spend_signed_by_someone_else_is_rejected() {
    let mut rng = StdRng::seed_from_u64(84);
    let (ledger, mut bundle, _) = valid_bundle(&mut rng);
    let mallory = SpendingKey::from_bytes([66u8; 32]);
    let sighash = bundle.sighash();
    bundle.spend_auth_sigs[0] =
        sign_spend(&mallory.spend_authorizing_key(), pallas::Scalar::random(&mut rng), &sighash, &mut rng);
    assert!(matches!(ledger.verify(&bundle, &sighash), Err(VerifyError::SpendAuth(0))));
}

#[test]
fn a_changed_ciphertext_invalidates_the_signatures() {
    let mut rng = StdRng::seed_from_u64(85);
    let (ledger, mut bundle, _) = valid_bundle(&mut rng);
    let signed_over = bundle.sighash();
    bundle.actions[1].encrypted.enc_ciphertext[3] ^= 1;
    // the node hashes what it received, so the signatures no longer match
    assert_ne!(bundle.sighash(), signed_over);
    assert!(ledger.verify(&bundle, &bundle.sighash()).is_err());
}

// ------------------------------------------------------------------------------ 8 actions

/// Alice merges `values`, 10 days old, into one note. Same seed, same ledger.
fn merge(values: &[u64], rng: &mut StdRng) -> (Ledger, WalletTree, Bundle, Wallet) {
    let alice = Wallet::new(1);
    let (ledger, tree, spends) = ledger_with_notes(&alice, values, 10 * DAY, rng);
    let total = values.iter().map(|v| decay::decay(*v, 10 * DAY)).sum();
    let outputs = vec![OutputInfo::new(alice.fvk.address([2u8; 11]), total)];
    let unauthorized =
        build(community_id(COMMUNITY), community_id(COMMUNITY), ledger.tree.root(), NOW, spends, outputs, Some(alice.fvk.ovk), rng).unwrap();
    let bundle = sign_and_authorize(unauthorized, &alice, rng);
    (ledger, tree, bundle, alice)
}

const SMALL_NOTES: [u64; 8] = [1_0000, 2_0000, 3_0000, 4_0000, 5_0000, 6_0000, 7_0000, 8_0001];

#[test]
fn eight_notes_merge_into_one_that_can_be_spent() {
    let mut rng = StdRng::seed_from_u64(100);
    let (mut ledger, mut tree, bundle, alice) = merge(&SMALL_NOTES, &mut rng);
    assert_eq!((bundle.actions.len(), Some(bundle.proof.len())), (8, proof_size(8)));

    // through the wire, as the node gets it
    let (body, auth) = crate::wire::encode(&bundle);
    let bundle = crate::wire::decode(&body, &auth, bundle.community, bundle.now).expect("decodes");
    ledger.apply(&bundle, &bundle.sighash()).expect("valid merge");

    let merged = find_notes(&bundle, &alice.fvk);
    assert_eq!(merged.len(), 1);
    let worth: u64 = SMALL_NOTES.iter().map(|v| decay::decay(*v, 10 * DAY)).sum();
    assert_eq!(merged[0].1.note.value, worth);

    let cms: Vec<Base> = bundle.actions.iter().map(|a| a.cm).collect();
    let position = tree.follow(&cms, &[merged[0].0])[0];
    let spend = SpendInfo {
        fvk: alice.fvk,
        note: merged[0].1,
        position,
        path: tree.tree.witness((position as u64).into()).unwrap(),
    };
    let to_bob = vec![OutputInfo::new(Wallet::new(2).fvk.address([1u8; 11]), worth)];
    let payment =
        build(community_id(COMMUNITY), community_id(COMMUNITY), ledger.tree.root(), NOW, vec![spend], to_bob, None, &mut rng).unwrap();
    let payment = sign_and_authorize(payment, &alice, &mut rng);
    assert_eq!(payment.actions.len(), 2, "a payment that fits takes the small size");
    assert_eq!(ledger.apply(&payment, &payment.sighash()), Ok(()));
}

/// Two notes still fit into the small size, a third needs the large one; more than 8 is refused.
#[test]
fn build_takes_the_smallest_size_that_fits() {
    let mut rng = StdRng::seed_from_u64(101);
    assert_eq!(merge(&SMALL_NOTES[..2], &mut rng).2.actions.len(), 2);
    let (ledger, _, three, alice) = merge(&SMALL_NOTES[..3], &mut rng);
    assert_eq!(three.actions.len(), 8);
    assert_eq!(ledger.verify(&three, &three.sighash()), Ok(()));

    let (ledger, _, spends) = ledger_with_notes(&alice, &[1_0000; 9], 0, &mut rng);
    let mut refused = |spends, outputs: usize| {
        let outputs = vec![OutputInfo::new(alice.fvk.address([2u8; 11]), 1_0000); outputs];
        build(community_id(COMMUNITY), community_id(COMMUNITY), ledger.tree.root(), NOW, spends, outputs, None, &mut rng).err()
    };
    assert_eq!(refused(spends, 9), Some(BuildError::TooManySpends));
    assert_eq!(refused(vec![], 9), Some(BuildError::TooManyOutputs));
}

/// Real notes in front and dummies behind would tell payment, change and padding apart.
#[test]
fn spends_and_outputs_are_shuffled() {
    let mut rng = StdRng::seed_from_u64(106);
    let alice = Wallet::new(1);
    let (ledger, _, spends) = ledger_with_notes(&alice, &[1_0000, 2_0000, 3_0000, 4_0000], 0, &mut rng);
    let outputs = vec![OutputInfo::new(alice.fvk.address([2u8; 11]), 2_5000); 4];
    let unauthorized =
        build(community_id(COMMUNITY), community_id(COMMUNITY), ledger.tree.root(), NOW, spends, outputs, None, &mut rng).unwrap();
    assert_ne!(unauthorized.real_spends(), [0, 1, 2, 3]);
    let bundle = sign_and_authorize(unauthorized, &alice, &mut rng);
    let found = find_notes(&bundle, &alice.fvk);
    assert_eq!(found.len(), 4);
    assert_ne!(found.iter().map(|(i, _)| *i).collect::<Vec<_>>(), [0, 1, 2, 3]);
    assert_eq!(ledger.verify(&bundle, &bundle.sighash()), Ok(()));
}

/// 2 and 8 are the only sizes, in the decoder and in the verifier.
#[test]
fn other_action_counts_are_rejected() {
    use crate::wire::{from_wire, to_wire, WireError};
    let mut rng = StdRng::seed_from_u64(102);
    let (ledger, _, bundle, _) = merge(&SMALL_NOTES, &mut rng);
    for count in [0, 1, 3, 4, 5, 6, 7, 9, 16] {
        let mut other = bundle.clone();
        other.actions = bundle.actions.iter().cycle().take(count).cloned().collect();
        other.spend_auth_sigs = bundle.spend_auth_sigs.iter().cycle().take(count).copied().collect();
        // the length the proof of that many actions would have
        other.proof.resize((7904 + 2528 * count).saturating_sub(2 * 2528), 0);
        assert_eq!(ledger.verify(&other, &other.sighash()), Err(VerifyError::WrongActionCount), "{count}");
        let (shielded, auth) = to_wire(&other);
        assert_eq!(
            from_wire(&shielded, &auth, other.community, other.now).unwrap_err(),
            WireError::WrongActionCount(count)
        );
    }

    // 8 actions with the signatures of 2
    let mut few_sigs = bundle.clone();
    few_sigs.spend_auth_sigs.truncate(2);
    assert_eq!(ledger.verify(&few_sigs, &few_sigs.sighash()), Err(VerifyError::WrongActionCount));
    let (shielded, auth) = to_wire(&few_sigs);
    assert_eq!(
        from_wire(&shielded, &auth, bundle.community, bundle.now).unwrap_err(),
        WireError::WrongActionCount(2)
    );
}

/// The proof of one size is no proof for the other, neither as it is nor cut or padded to the
/// length the other size has.
#[test]
fn a_proof_of_the_other_size_is_rejected() {
    use crate::wire::{from_wire, to_wire, WireError};
    let mut rng = StdRng::seed_from_u64(103);
    let (small_ledger, _, small, _) = merge(&SMALL_NOTES[..2], &mut rng);
    let (large_ledger, _, large, _) = merge(&SMALL_NOTES, &mut rng);
    for (ledger, bundle, foreign) in [(&small_ledger, &small, &large.proof), (&large_ledger, &large, &small.proof)] {
        let mut swapped = bundle.clone();
        swapped.proof = foreign.clone();
        assert_eq!(ledger.verify(&swapped, &swapped.sighash()), Err(VerifyError::Proof));
        let (shielded, auth) = to_wire(&swapped);
        assert_eq!(
            from_wire(&shielded, &auth, bundle.community, bundle.now).unwrap_err(),
            WireError::WrongLength("proof")
        );
        swapped.proof.resize(bundle.proof.len(), 0);
        assert_eq!(ledger.verify(&swapped, &swapped.sighash()), Err(VerifyError::Proof));
    }
}

/// Every action is proven on its own: a note spent in two actions of one bundle gives a valid
/// proof and valid signatures. Only the comparison of the nullifiers catches it, and it has to
/// do so without the ledger, because the node verifies through the C ABI.
#[test]
fn a_note_spent_twice_within_a_bundle_is_rejected() {
    let mut rng = StdRng::seed_from_u64(104);
    let alice = Wallet::new(1);
    let (ledger, _, mut spends) = ledger_with_notes(&alice, &SMALL_NOTES[..7], 10 * DAY, &mut rng);
    spends.push(spends[2].clone());
    let total = spends.iter().map(|s| decay::decay(s.note.note.value, 10 * DAY)).sum();
    let outputs = vec![OutputInfo::new(alice.fvk.address([2u8; 11]), total)];
    let unauthorized =
        build(community_id(COMMUNITY), community_id(COMMUNITY), ledger.tree.root(), NOW, spends, outputs, None, &mut rng).unwrap();
    let bundle = sign_and_authorize(unauthorized, &alice, &mut rng);
    let distinct: std::collections::HashSet<_> = bundle.nullifiers().iter().map(|n| format!("{n:?}")).collect();
    assert_eq!(distinct.len(), 7);
    assert!(matches!(ledger.verify(&bundle, &bundle.sighash()), Err(VerifyError::DoubleSpend(_))));
    assert_eq!(ffi_verify(&bundle, usize::MAX).0, crate::ffi::GRDZK_ERR_DOUBLE_SPEND);
}

/// Calls the C ABI with a buffer said to be `size` bytes (at most the real one) and returns the
/// code, the number of actions and the whole buffer, which starts out as 0xaa.
fn ffi_verify(bundle: &Bundle, size: usize) -> (i32, usize, Vec<u8>) {
    let (body, auth) = crate::wire::encode(bundle);
    let mut effects = vec![0xaa; crate::ffi::GRDZK_BUNDLE_MAX_EFFECTS_SIZE + 64];
    let mut actions = 99;
    let rc = unsafe {
        crate::ffi::grdzk_bundle_verify(
            body.as_ptr(),
            body.len(),
            auth.as_ptr(),
            auth.len(),
            bundle.community.0.as_ptr(),
            bundle.now,
            bundle.sighash().as_ptr(),
            effects.as_mut_ptr(),
            size.min(effects.len()),
            &mut actions,
        )
    };
    (rc, actions, effects)
}

/// The caller learns the number of actions, and nothing is written beyond the size it gave.
#[test]
fn the_c_abi_respects_the_callers_buffer() {
    use crate::ffi::{GRDZK_BUNDLE_MAX_EFFECTS_SIZE, GRDZK_ERR_BUFFER_TOO_SMALL, GRDZK_OK};
    use ff::PrimeField;
    let mut rng = StdRng::seed_from_u64(105);
    for count in [2usize, 8] {
        let (_, _, bundle, _) = merge(&SMALL_NOTES[..count], &mut rng);
        let needed = 48 + 64 * count;
        for size in [needed, GRDZK_BUNDLE_MAX_EFFECTS_SIZE] {
            let (rc, actions, effects) = ffi_verify(&bundle, size);
            assert_eq!((rc, actions), (GRDZK_OK, count));
            let mut expected = bundle.anchor.to_repr().to_vec();
            expected.extend(bundle.coin_community.0);
            for a in &bundle.actions {
                expected.extend(a.nullifier.to_repr());
                expected.extend(a.cm.to_repr());
            }
            assert_eq!(effects[..needed], expected);
            assert!(effects[needed..].iter().all(|b| *b == 0xaa));
        }
        for size in [0, needed - 1] {
            let (rc, actions, effects) = ffi_verify(&bundle, size);
            assert_eq!((rc, actions), (GRDZK_ERR_BUFFER_TOO_SMALL, count));
            assert!(effects.iter().all(|b| *b == 0xaa));
        }
        let mut broken = bundle.clone();
        broken.proof[100] ^= 1;
        let (rc, actions, effects) = ffi_verify(&broken, needed);
        assert!(rc != GRDZK_OK && actions == 0 && effects.iter().all(|b| *b == 0xaa));
    }
}

// ------------------------------------------------------------------------------ origin of the coins

const FOREIGN: u64 = 8;

/// A coin of another community moves like any other and stays what it is.
#[test]
fn a_foreign_coin_keeps_its_origin() {
    let mut rng = StdRng::seed_from_u64(110);
    let (alice, bob) = (Wallet::new(1), Wallet::new(2));
    let (community, foreign) = (community_id(COMMUNITY), community_id(FOREIGN));
    let (mut ledger, mut tree, spends) = ledger_with_coins(&alice, &[(FOREIGN, 100_0000)], 10 * DAY, &mut rng);
    let worth = decay::decay(100_0000, 10 * DAY);
    let to = |who: &Wallet| vec![OutputInfo::new(who.fvk.address([1u8; 11]), worth)];

    let anchor = ledger.tree.root();
    let as_own = build(community, community, anchor, NOW, spends.clone(), to(&bob), None, &mut rng);
    assert_eq!(as_own.err(), Some(BuildError::WrongCoinCommunity));

    let unauthorized = build(community, foreign, anchor, NOW, spends, to(&bob), None, &mut rng).unwrap();
    let bundle = sign_and_authorize(unauthorized, &alice, &mut rng);
    let (body, auth) = crate::wire::encode(&bundle);
    let bundle = crate::wire::decode(&body, &auth, community, NOW).unwrap();
    assert_eq!(bundle.coin_community, foreign);
    assert_eq!(ledger.apply(&bundle, &bundle.sighash()), Ok(()));

    let found = find_notes(&bundle, &bob.fvk);
    assert_eq!(found[0].1.note.coin_community, foreign);

    // and Bob can pass it on
    let cms: Vec<Base> = bundle.actions.iter().map(|a| a.cm).collect();
    let position = tree.follow(&cms, &[found[0].0])[0];
    let spend = SpendInfo {
        fvk: bob.fvk,
        note: found[0].1,
        position,
        path: tree.tree.witness((position as u64).into()).unwrap(),
    };
    let next = build(community, foreign, ledger.tree.root(), NOW, vec![spend], to(&alice), None, &mut rng).unwrap();
    let next = sign_and_authorize(next, &bob, &mut rng);
    assert_eq!(ledger.apply(&next, &next.sighash()), Ok(()));
}

#[test]
fn build_refuses_coins_of_different_origin() {
    let mut rng = StdRng::seed_from_u64(111);
    let alice = Wallet::new(1);
    let (ledger, _, spends) =
        ledger_with_coins(&alice, &[(COMMUNITY, 1_0000), (FOREIGN, 1_0000)], 0, &mut rng);
    for coin in [COMMUNITY, FOREIGN] {
        let outputs = vec![OutputInfo::new(alice.fvk.address([2u8; 11]), 2_0000)];
        let result = build(community_id(COMMUNITY), community_id(coin), ledger.tree.root(), NOW, spends.clone(),
            outputs, None, &mut rng);
        assert_eq!(result.err(), Some(BuildError::WrongCoinCommunity));
    }
}

/// Relabelling a finished transfer fails at the signatures, which cover the origin, and, signed
/// again, at the proof.
#[test]
fn the_origin_of_a_bundle_cannot_be_changed() {
    let mut rng = StdRng::seed_from_u64(112);
    let (ledger, mut bundle, _) = valid_bundle(&mut rng);
    let signed_over = bundle.sighash();
    bundle.coin_community = community_id(FOREIGN);
    assert_ne!(bundle.sighash(), signed_over);
    assert!(matches!(ledger.verify(&bundle, &bundle.sighash()), Err(VerifyError::SpendAuth(_))));
    assert_eq!(ledger.verify(&bundle, &signed_over), Err(VerifyError::Proof));
}

/// The attack the public origin exists for, with a real proof: one action spends a real note of
/// this community and creates nothing, the other spends a dummy of a foreign coin and creates a
/// note of that coin with the value. Each action is valid for its own origin and the values
/// balance, so only the one origin for the whole bundle stops it.
#[test]
fn actions_of_different_origin_do_not_make_a_bundle() {
    use crate::bundle::{setup, Action, ActionCircuit};
    use crate::circuit::action_slice::INSTANCE_COIN_COMMUNITY;
    use crate::note_encryption::encrypt;
    use crate::signature;
    use halo2_proofs::plonk::{create_proof, verify_proof, SingleVerifier};
    use halo2_proofs::transcript::{Blake2bRead, Blake2bWrite, Challenge255};
    use pasta_curves::vesta;

    let mut rng = StdRng::seed_from_u64(113);
    let alice = Wallet::new(1);
    let (community, foreign) = (community_id(COMMUNITY), community_id(FOREIGN));
    let (ledger, _, mut spends) =
        ledger_with_coins(&alice, &[(COMMUNITY, 100_0000), (FOREIGN, 0)], 0, &mut rng);
    let anchor = ledger.tree.root();
    let dummy = spends.pop().unwrap();
    let real = spends.pop().unwrap();

    let (mut circuits, mut instances, mut actions, mut alphas, mut rcvs) = (vec![], vec![], vec![], vec![], vec![]);
    for (spend, coin, created) in [(real, community, 0), (dummy, foreign, 100_0000u64)] {
        let old = spend.note.note;
        let nf = old.nullifier(alice.fvk.nk);
        let rseed = RandomSeed::random(&mut rng);
        let new = from_parts(community, coin, created, NOW, NoteKind::Normal, 0, &alice.fvk.address([2u8; 11]), nf,
            Base::zero(), rseed).unwrap();
        let (alpha, rcv) = (pallas::Scalar::random(&mut rng), pallas::Scalar::random(&mut rng));
        let rk = (pallas::Point::from(alice.fvk.ak) + signature::spend_auth_base() * alpha).to_affine();
        let cv = signature::value_commitment(old.value as i128 - created as i128, rcv);
        circuits.push(ActionCircuit::new(&old, &alice.fvk, spend.position, spend.path, &new, rcv, alpha));
        instances.push(ActionCircuit::instance(community, coin, anchor, nf, rk, new.commitment(), cv.to_affine(), NOW));
        let domain = GradidoDomain { community, coin_community: coin, rho: nf };
        let encrypted = encrypt(domain, &NoteWithSeed { note: new, rseed }, [0; crate::note_encryption::FREE_MEMO_SIZE],
            None, cv, &mut rng);
        actions.push(Action { cv_net: cv.to_affine(), nullifier: nf, rk, cm: new.commitment(), encrypted });
        alphas.push(alpha);
        rcvs.push(rcv);
    }
    let s = setup();
    // proves for the given public inputs and says whether the proof holds for them
    let prove = |instances: &[Vec<Base>]| {
        let columns: Vec<[&[Base]; 1]> = instances.iter().map(|i| [i.as_slice()]).collect();
        let columns: Vec<&[&[Base]]> = columns.iter().map(|c| c.as_slice()).collect();
        let mut transcript = Blake2bWrite::<_, vesta::Affine, Challenge255<_>>::init(vec![]);
        create_proof(&s.params, &s.pk, &circuits, &columns, StdRng::seed_from_u64(114), &mut transcript).unwrap();
        let proof = transcript.finalize();
        let mut transcript = Blake2bRead::<_, vesta::Affine, Challenge255<_>>::init(&proof[..]);
        let valid =
            verify_proof(&s.params, &s.vk, SingleVerifier::new(&s.params), &columns, &mut transcript).is_ok();
        (proof, valid)
    };

    // the control: with an origin per action the proof is valid
    assert!(prove(&instances).1);

    for coin_community in [community, foreign] {
        // the attacker proves for the one origin the bundle will name; the proof depends on its
        // public inputs, so one made for other inputs would fail for that reason alone
        for instance in &mut instances {
            instance[INSTANCE_COIN_COMMUNITY] = coin_community.to_base();
        }
        let (proof, _) = prove(&instances);
        let mut bundle = Bundle {
            cross: crate::bundle::Cross::Local,
            anchor,
            now: NOW,
            community,
            coin_community,
            actions: actions.clone(),
            proof,
            spend_auth_sigs: vec![],
            binding_sig: [0u8; 64].into(),
        };
        let sighash = bundle.sighash();
        bundle.spend_auth_sigs =
            alphas.iter().map(|a| sign_spend(&alice.sk.spend_authorizing_key(), *a, &sighash, &mut rng)).collect();
        bundle.binding_sig = signature::sign_binding(&rcvs, &sighash, &mut rng);
        // signatures and balance hold, the proof does not
        assert_eq!(ledger.verify(&bundle, &sighash), Err(VerifyError::Proof));
    }
}

// ------------------------------------------------------------------------------ wire format

#[test]
fn a_bundle_survives_the_wire() {
    let mut rng = StdRng::seed_from_u64(90);
    let (ledger, bundle, _) = valid_bundle(&mut rng);
    let (body, auth) = crate::wire::encode(&bundle);
    println!("ShieldedBundle {} bytes, ShieldedAuthorization {} bytes", body.len(), auth.len());

    let decoded = crate::wire::decode(&body, &auth, bundle.community, bundle.now).expect("decodes");
    assert_eq!(decoded.sighash(), bundle.sighash());
    assert_eq!(ledger.verify(&decoded, &decoded.sighash()), Ok(()));
}

#[test]
fn the_wire_decoder_is_strict() {
    use crate::wire::{from_wire, to_wire, WireError};
    let mut rng = StdRng::seed_from_u64(91);
    let (_, bundle, _) = valid_bundle(&mut rng);
    let (shielded, auth) = to_wire(&bundle);
    let (community, now) = (bundle.community, bundle.now);

    let mut short = shielded.clone();
    short.actions[0].cv.pop();
    assert_eq!(from_wire(&short, &auth, community, now).unwrap_err(), WireError::WrongLength("cv"));

    let mut not_canonical = shielded.clone();
    not_canonical.actions[1].nullifier = vec![0xff; 32];
    assert_eq!(
        from_wire(&not_canonical, &auth, community, now).unwrap_err(),
        WireError::NotCanonical("nullifier")
    );

    let mut one_action = shielded.clone();
    one_action.actions.pop();
    assert_eq!(from_wire(&one_action, &auth, community, now).unwrap_err(), WireError::WrongActionCount(1));

    // the origin is always written out, so there is one encoding for the community's own coins
    let mut no_origin = shielded.clone();
    no_origin.coin_community.clear();
    assert_eq!(
        from_wire(&no_origin, &auth, community, now).unwrap_err(),
        WireError::WrongLength("coin_community")
    );
    // wider than 128 bits it would spill into the fields it is packed with in the commitment
    no_origin.coin_community = [shielded.coin_community.as_slice(), &[1]].concat();
    assert_eq!(
        from_wire(&no_origin, &auth, community, now).unwrap_err(),
        WireError::WrongLength("coin_community")
    );

    let mut other_version = shielded.clone();
    other_version.circuit_version = 99;
    assert_eq!(
        from_wire(&other_version, &auth, community, now).unwrap_err(),
        WireError::WrongCircuitVersion(99)
    );

    assert_eq!(crate::wire::decode(&[0xff, 0xff], &[], community, now).unwrap_err(), WireError::Protobuf);
}

/// One bundle, one encoding: anything the decoder would accept besides the canonical bytes could
/// be read differently by another parser, or changed by whoever relays the authorisation.
#[test]
fn only_the_canonical_encoding_is_accepted() {
    use crate::wire::{decode, encode, WireError};
    let mut rng = StdRng::seed_from_u64(94);
    let (_, bundle, _) = valid_bundle(&mut rng);
    let (body, auth) = encode(&bundle);
    let (community, now) = (bundle.community, bundle.now);
    assert!(decode(&body, &auth, community, now).is_ok());

    // an unknown field (tag 15, varint 1) appended
    let mut unknown = auth.clone();
    unknown.extend_from_slice(&[0x78, 0x01]);
    assert_eq!(decode(&body, &unknown, community, now).unwrap_err(), WireError::NotCanonical("ShieldedAuthorization"));

    // binding_sig (tag 3) repeated: a zero signature first, the real one last
    let mut duplicate = vec![0x1a, 64];
    duplicate.extend_from_slice(&[0u8; 64]);
    let mut twice = auth.clone();
    let tail = twice.split_off(twice.len() - 66);
    twice.extend_from_slice(&duplicate);
    twice.extend_from_slice(&tail);
    assert_eq!(decode(&body, &twice, community, now).unwrap_err(), WireError::NotCanonical("ShieldedAuthorization"));

    // the anchor sub-message twice, the second without tree_epoch: prost merges, pbtools replaces
    let mut merged = body.clone();
    assert_eq!(&body[..2], &[0x0a, 34], "anchor comes first: root only, tree_epoch 0 is omitted");
    merged.extend_from_slice(&body[..36]);
    assert_eq!(decode(&merged, &auth, community, now).unwrap_err(), WireError::NotCanonical("ShieldedBundle"));

    // trailing bytes inside the proof field
    let (shielded_msg, mut auth_msg) = crate::wire::to_wire(&bundle);
    auth_msg.proof.push(0);
    assert_eq!(
        crate::wire::from_wire(&shielded_msg, &auth_msg, community, now).unwrap_err(),
        WireError::WrongLength("proof")
    );

    // a tree epoch that does not exist yet
    let (mut shielded_msg, auth_msg) = crate::wire::to_wire(&bundle);
    shielded_msg.anchor.as_mut().unwrap().tree_epoch = 7;
    assert_eq!(
        crate::wire::from_wire(&shielded_msg, &auth_msg, community, now).unwrap_err(),
        WireError::UnsupportedTreeEpoch(7)
    );

    // the identity as rk
    let (mut shielded_msg, auth_msg) = crate::wire::to_wire(&bundle);
    shielded_msg.actions[0].rk = vec![0u8; 32];
    assert_eq!(
        crate::wire::from_wire(&shielded_msg, &auth_msg, community, now).unwrap_err(),
        WireError::NotCanonical("rk")
    );

    assert_eq!(decode(&vec![0u8; 100_000], &auth, community, now).unwrap_err(), WireError::TooLarge);
}

#[test]
fn a_bundle_decoded_with_another_time_is_rejected() {
    let mut rng = StdRng::seed_from_u64(92);
    let (ledger, bundle, _) = valid_bundle(&mut rng);
    let (body, auth) = crate::wire::encode(&bundle);
    // `now` comes from the transaction's created_at; a different value changes the decay the
    // proof computed, so the proof no longer fits
    let shifted = crate::wire::decode(&body, &auth, bundle.community, bundle.now + 3600).unwrap();
    assert!(ledger.verify(&shifted, &bundle.sighash()).is_err());
}

// ------------------------------------------------------------------------------ creation

/// A public creation (E7): the node computes the commitment from the published fields through the
/// C ABI, the recipient rebuilds the same note from those fields and can spend it right away.
#[test]
fn a_creation_can_be_spent() {
    use ff::PrimeField;
    let mut rng = StdRng::seed_from_u64(93);
    let community = community_id(COMMUNITY);
    let member = Wallet::new(4);
    let shop = Wallet::new(5);

    // March creation to the member's monthly creation address
    let address = member.fvk.creation_address(2026, 3).unwrap();
    let created_at = NOW - 20 * DAY;
    let mut ledger = Ledger::new();
    // the creation's rho comes from the leaf position it gets
    let position = ledger.tree.size();
    let rseed = RandomSeed::random(&mut rng);
    let memo_cm = crate::memo::commit(&crate::memo::pad(b"Gartenpflege").unwrap(), Base::from(5));

    let mut cm_bytes = [0u8; 32];
    let rc = unsafe {
        crate::ffi::grdzk_creation_commitment(
            community.0.as_ptr(),
            1_000_0000,
            created_at,
            0,
            address.to_raw().as_ptr(),
            position,
            rseed.to_bytes().as_ptr(),
            memo_cm.to_repr().as_ptr(),
            cm_bytes.as_mut_ptr(),
        )
    };
    assert_eq!(rc, crate::ffi::GRDZK_OK);
    let cm = Base::from_repr(cm_bytes).unwrap();

    // the member rebuilds the note from the public fields
    let rho = crate::note::creation_rho(community, position);
    let note = from_parts(community, community, 1_000_0000, created_at, NoteKind::Normal, 0, &address, rho, memo_cm, rseed)
        .unwrap();
    assert_eq!(note.commitment(), cm, "node and wallet agree on the creation");

    ledger.add_note(cm).unwrap();
    let mut member_tree = WalletTree::new();
    let position = member_tree.follow(&[cm], &[0])[0];

    // 20 days later the member pays everything to a shop
    let worth = decay::decay(1_000_0000, 20 * DAY);
    let spend = SpendInfo {
        fvk: member.fvk,
        note: NoteWithSeed { note, rseed },
        position,
        path: member_tree.tree.witness((position as u64).into()).unwrap(),
    };
    let unauthorized = build(
        community,
        community,
        ledger.tree.root(),
        NOW,
        vec![spend],
        vec![OutputInfo::new(shop.fvk.address([1u8; 11]), worth)],
        None,
        &mut rng,
    )
    .unwrap();
    let bundle = sign_and_authorize(unauthorized, &member, &mut rng);
    assert_eq!(ledger.apply(&bundle, &bundle.sighash()), Ok(()));
    assert_eq!(find_notes(&bundle, &shop.fvk)[0].1.note.value, worth);
}

/// Two creations with the same public fields (same member, month and amount, the same rseed on a
/// repeated migration) still get different commitments, because rho comes from the position.
#[test]
fn identical_creations_stay_distinct() {
    let community = community_id(COMMUNITY);
    let member = Wallet::new(6);
    let address = member.fvk.creation_address(2026, 4).unwrap().to_raw();
    let zero = [0u8; 32];
    let commitment = |position: u64, value: u64, created_at: u64| {
        let mut cm = [0u8; 32];
        let rc = unsafe {
            crate::ffi::grdzk_creation_commitment(
                community.0.as_ptr(),
                value,
                created_at,
                0,
                address.as_ptr(),
                position,
                zero.as_ptr(),
                zero.as_ptr(),
                cm.as_mut_ptr(),
            )
        };
        (rc, cm)
    };
    let (rc_a, a) = commitment(10, 1_000_0000, NOW);
    let (rc_b, b) = commitment(11, 1_000_0000, NOW);
    assert_eq!((rc_a, rc_b), (crate::ffi::GRDZK_OK, crate::ffi::GRDZK_OK));
    assert_ne!(a, b);

    // fields no proof could open are refused instead of burning the creation
    assert_eq!(commitment(12, 1 << 63, NOW).0, crate::ffi::GRDZK_ERR_BAD_VALUE);
    assert_eq!(commitment(12, 1_000_0000, 1 << 40).0, crate::ffi::GRDZK_ERR_BAD_VALUE);
}
