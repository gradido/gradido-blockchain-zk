//! Cost of a shielded transfer in both sizes: a payment with 2 actions, and 8 notes merged into
//! one with 8 actions.
//! `RAYON_NUM_THREADS=4 cargo run --release --example bundle_timing`
use std::time::Instant;

use ff::Field;
use pasta_curves::pallas;
use rand::{rngs::StdRng, SeedableRng};

use gradido_blockchain_zk::bundle::{build, setup, sign_spend, Ledger, OutputInfo, SpendInfo};
use gradido_blockchain_zk::keys::SpendingKey;
use gradido_blockchain_zk::note::{from_parts, CommunityId, NoteKind, RandomSeed};
use gradido_blockchain_zk::note_encryption::NoteWithSeed;
use gradido_blockchain_zk::tree::CommitmentTree;
use gradido_blockchain_zk::{decay, wire};

/// Peak memory of the process so far, from Linux' /proc.
fn peak_memory() -> String {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| s.lines().find_map(|l| l.strip_prefix("VmHWM:")?.trim().strip_suffix(" kB")?.parse::<u64>().ok()))
        .map_or("unknown".into(), |kb| format!("{} MB", kb / 1024))
}

fn main() {
    let mut rng = StdRng::seed_from_u64(1);
    let community = CommunityId([7; 16]);
    let now = 1_800_000_000u64;
    let age = 400 * 86_400;
    let alice = SpendingKey::from_bytes([1u8; 32]);
    let fvk = alice.full_viewing_key();
    let bob = SpendingKey::from_bytes([2u8; 32]).full_viewing_key();

    let t = Instant::now();
    setup();
    println!("keygen:           {:>8.2?}, peak memory {}", t.elapsed(), peak_memory());

    let mut ledger = Ledger::new();
    let mut tree = CommitmentTree::default();
    let notes: Vec<_> = (0..8)
        .map(|_| {
            let rseed = RandomSeed::random(&mut rng);
            let note = from_parts(community, community, 1_000_0000, now - age, NoteKind::Normal, 0,
                &fvk.address([9u8; 11]), pallas::Base::random(&mut rng), pallas::Base::zero(), rseed).unwrap();
            ledger.add_note(note.commitment()).unwrap();
            let position = tree.append(note.commitment(), true).unwrap();
            tree.checkpoint();
            (position, NoteWithSeed { note, rseed })
        })
        .collect();
    let value = decay::decay(1_000_0000, age);
    let spends = |count: usize| -> Vec<SpendInfo> {
        notes[..count].iter()
            .map(|(position, note)| SpendInfo { fvk, note: *note, position: u64::from(*position) as u32,
                path: tree.witness(*position).unwrap() })
            .collect()
    };

    let payment = (spends(1), vec![
        OutputInfo::new(bob.address([1u8; 11]), 300_0000),
        OutputInfo::new(fvk.address([2u8; 11]), value - 300_0000),
    ]);
    let merge = (spends(8), vec![OutputInfo::new(fvk.address([2u8; 11]), 8 * value)]);
    // the small size first: the peak memory only ever grows
    for (spends, outputs) in [payment, merge] {
        let mut prove_times = Vec::new();
        let mut verify_times = Vec::new();
        let mut sizes = (0, 0, 0, 0);
        for _ in 0..3 {
            let t = Instant::now();
            let unauthorized = build(community, community, ledger.tree.root(), now, spends.clone(), outputs.clone(),
                Some(fvk.ovk), &mut rng).unwrap();
            let sighash = unauthorized.sighash();
            let sigs = unauthorized.real_spends().into_iter()
                .map(|i| sign_spend(&alice.spend_authorizing_key(), unauthorized.alphas[i], &sighash, &mut rng)).collect();
            let bundle = unauthorized.authorize(&sighash, sigs, &mut rng).unwrap();
            prove_times.push(t.elapsed());

            let (body, auth) = wire::encode(&bundle);
            sizes = (bundle.actions.len(), bundle.proof.len(), body.len(), auth.len());
            let t = Instant::now();
            let decoded = wire::decode(&body, &auth, community, now).unwrap();
            ledger.verify(&decoded, &sighash).expect("valid");
            verify_times.push(t.elapsed());
        }
        prove_times.sort();
        verify_times.sort();
        let (actions, proof, body, auth) = sizes;
        println!("{actions} actions");
        println!("  build + prove:    {:>8.2?} (median of 3)", prove_times[1]);
        println!("  decode + verify:  {:>8.2?}", verify_times[1]);
        println!("  proof:            {proof} B");
        println!("  wire size:        {body} B body + {auth} B authorisation = {} B", body + auth);
        println!("  peak memory:      {}", peak_memory());
    }
}
