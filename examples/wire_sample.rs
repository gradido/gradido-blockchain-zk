//! Writes a shielded bundle of each size to files (`*_8.bin` for the one with 8 actions) and the two
//! halves of a cross community transfer (`outbound_*.bin`, `inbound_*.bin`), to check
//! that other decoders read the same bytes:
//! `cargo run --release --example wire_sample <dir>`
use ff::Field;
use pasta_curves::pallas;
use rand::{rngs::StdRng, SeedableRng};

use gradido_blockchain_zk::bundle::{body_sighash, build, sign_spend, Ledger, OutputInfo, SpendInfo};
use gradido_blockchain_zk::cross::build_cross;
use gradido_blockchain_zk::keys::SpendingKey;
use gradido_blockchain_zk::note::{from_parts, CommunityId, NoteKind, RandomSeed};
use gradido_blockchain_zk::note_encryption::NoteWithSeed;
use gradido_blockchain_zk::tree::CommitmentTree;
use gradido_blockchain_zk::{decay, wire};

fn main() {
    let dir = std::env::args().nth(1).unwrap_or_else(|| ".".into());
    let mut rng = StdRng::seed_from_u64(1);
    let community = CommunityId([7; 16]);
    let now = 1_800_000_000u64;
    let alice = SpendingKey::from_bytes([1u8; 32]);
    let fvk = alice.full_viewing_key();
    let bob = SpendingKey::from_bytes([2u8; 32]).full_viewing_key();

    let rseed = RandomSeed::random(&mut rng);
    let note = from_parts(community, community, 1_000_0000, now - 86_400, NoteKind::Normal, 0,
        &fvk.address([9u8; 11]), pallas::Base::random(&mut rng), pallas::Base::zero(), rseed).unwrap();
    let mut ledger = Ledger::new();
    ledger.add_note(note.commitment()).unwrap();
    let mut tree = CommitmentTree::default();
    let position = tree.append(note.commitment(), true).unwrap();
    tree.checkpoint();

    let value = decay::decay(1_000_0000, 86_400);
    // one output fits into 2 actions, three need 8
    for (suffix, outputs) in [("", vec![value]), ("_8", vec![1_0000, 2_0000, value - 3_0000])] {
        let outputs = outputs.into_iter().map(|v| OutputInfo::new(bob.address([1u8; 11]), v)).collect();
        let unauthorized = build(community, community, ledger.tree.root(), now,
            vec![SpendInfo { fvk, note: NoteWithSeed { note, rseed },
                position: u64::from(position) as u32, path: tree.witness(position).unwrap() }],
            outputs, None, &mut rng).unwrap();
        let sighash = unauthorized.sighash();
        let sigs = unauthorized.real_spends().into_iter()
            .map(|i| sign_spend(&alice.spend_authorizing_key(), unauthorized.alphas[i], &sighash, &mut rng))
            .collect();
        let bundle = unauthorized.authorize(&sighash, sigs, &mut rng).unwrap();
        ledger.verify(&bundle, &bundle.sighash()).expect("valid");

        let (body, auth) = wire::encode(&bundle);
        std::fs::write(format!("{dir}/shielded_bundle{suffix}.bin"), &body).unwrap();
        std::fs::write(format!("{dir}/shielded_authorization{suffix}.bin"), &auth).unwrap();
        std::fs::write(format!("{dir}/sighash{suffix}.bin"), bundle.sighash()).unwrap();
        println!("wrote {} + {} bytes to {dir}", body.len(), auth.len());
    }

    // everything to Bob in another community
    let to = CommunityId([8; 16]);
    let spend = SpendInfo { fvk, note: NoteWithSeed { note, rseed },
        position: u64::from(position) as u32, path: tree.witness(position).unwrap() };
    let transfer = build_cross(community, to, community, ledger.tree.root(), now, vec![spend], vec![],
        vec![OutputInfo::new(bob.address([1u8; 11]), value)], None,
        |shielded| wire::encode_transfer_body(now, 4, wire::Route::Inbound { from: community }, shielded),
        &mut rng).unwrap();
    let out_body = wire::encode_transfer_body(now, 4, wire::Route::Outbound { to }, &transfer.outbound.shielded_bytes());
    let in_body = transfer.inbound_body.clone();
    let sigs = transfer.outbound.real_spends().into_iter()
        .map(|i| sign_spend(&alice.spend_authorizing_key(), transfer.outbound.alphas[i], &body_sighash(&out_body), &mut rng))
        .collect();
    let (outbound, inbound) = transfer.authorize(&out_body, sigs, &mut rng).unwrap();
    for (name, body, bundle) in [("outbound", out_body, outbound), ("inbound", in_body, inbound)] {
        let auth = wire::encode(&bundle).1;
        println!("wrote {name}: {} + {} bytes", body.len(), auth.len());
        std::fs::write(format!("{dir}/{name}_body.bin"), body).unwrap();
        std::fs::write(format!("{dir}/{name}_authorization.bin"), auth).unwrap();
    }
    std::fs::write(format!("{dir}/other_community.bin"), to.0).unwrap();
    std::fs::write(format!("{dir}/community.bin"), community.0).unwrap();
}
