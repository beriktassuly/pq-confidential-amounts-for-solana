use super::{
    fixture::{accept, chunk_ix, instruction, Decision, Fixture, Wallet},
    measurements::{assert_baselines, measure, Stats},
    public_opening,
};
use bytemuck::Zeroable;
use pedx_core::{
    journal, points,
    wire::{self, ExcludedEntry, OwnerTrailer},
};
use solana_address::Address;
use solana_message::v1::MAX_TRANSACTION_SIZE;
use solana_zk_elgamal_proof_interface::proof_data::BatchedRangeProofU128Data;

fn record(source: Address, incarnation: [u8; 8]) -> ExcludedEntry {
    ExcludedEntry {
        commitment: points::public_commitment(1).unwrap(),
        kind: journal::TRANSFER_KIND,
        src: source.to_bytes(),
        src_inc: incarnation,
        rest: [31; 32],
    }
}

fn chunk_size(vm: &Fixture, dst: &Wallet, excluded: u8, accepted: bool, together: bool) -> usize {
    let sources: Vec<_> = (40..40 + excluded)
        .map(|id| Address::new_from_array([id; 32]))
        .collect();
    let mut choices: Vec<_> = sources
        .iter()
        .map(|&address| Decision::Exclude(record(address, [0; 8])))
        .collect();
    if accepted {
        choices.push(accept(&record(dst.address, [0; 8])));
    }
    let mut instructions = Vec::new();
    if together {
        instructions.push(instruction(dst, wire::SEAL, &[]));
    }
    instructions.push(chunk_ix(
        dst,
        &[0; 32],
        &choices,
        &sources,
        accepted.then(OwnerTrailer::zeroed),
    ));
    wincode::serialize(&vm.transaction(&dst.signer, &instructions))
        .unwrap()
        .len()
}

fn capacity(vm: &Fixture, dst: &Wallet, together: bool) -> (usize, usize, usize) {
    let mut previous = 0;
    for excluded in 1..=60 {
        let bytes = chunk_size(vm, dst, excluded, false, together);
        if bytes > MAX_TRANSACTION_SIZE {
            return (usize::from(excluded) - 1, previous, bytes);
        }
        previous = bytes;
    }
    panic!("v1 capacity search did not reach the size limit");
}

fn process_batch(n: usize, excluded: bool, together: bool) -> Stats {
    let mut vm = Fixture::new();
    let dst = vm.wallet(21, 0);
    let mut wallets = Vec::new();
    let mut records = Vec::with_capacity(n);
    let mut sources = Vec::new();
    for i in 0..n {
        if excluded {
            let wallet = vm.wallet(40 + u8::try_from(i).unwrap(), 0);
            let state = vm.state(&wallet).state;
            records.push(record(wallet.address, state.incarnation));
            sources.push(wallet.address);
            wallets.push(wallet);
        } else {
            let state = vm.state(&dst).state;
            let mut deposit = record(dst.address, state.incarnation);
            deposit.kind = journal::DEPOSIT_KIND;
            deposit.rest = journal::deposit_rest(1);
            records.push(deposit);
        }
    }
    let prefix = vm.seed_pending(&dst, &records);
    let choices: Vec<_> = records
        .iter()
        .map(|item| {
            if excluded {
                Decision::Exclude(*item)
            } else {
                accept(item)
            }
        })
        .collect();
    let seal = instruction(&dst, wire::SEAL, &[]);
    let mut instructions = Vec::new();
    if together {
        instructions.push(seal);
    } else {
        vm.run(&dst.signer, &[seal]).unwrap();
    }
    let opening = public_opening(if excluded { 0 } else { n as u64 });
    let trailer = (!excluded).then(|| OwnerTrailer {
        expected_incarnation: vm.state(&dst).state.incarnation,
        exp_available: opening.commitment().to_bytes(),
        owner: vm.owner_write(&dst, &opening),
    });
    instructions.push(chunk_ix(&dst, &prefix, &choices, &sources, trailer));
    let stats = measure(&mut vm, &dst.signer, &instructions);
    let state = vm.state(&dst).state;
    assert_eq!(state.sealed.log.count, [0; 8]);
    assert_eq!(state.cursor.remaining, [0; 8]);
    assert_eq!(state.parked.count, [0; 8]);
    assert_eq!(state.available, opening.commitment().to_bytes());
    for wallet in &wallets {
        let pending = vm.state(wallet).state.pending;
        assert_eq!(pending.return_count, 1u64.to_le_bytes());
        assert_eq!(pending.log.aggregate, records[0].commitment);
    }
    stats
}

#[test]
#[ignore = "requires the SBF program"]
fn h5_v1_capacity_cost_and_transaction_ratio() {
    let mut vm = Fixture::new();
    let dst = vm.wallet(21, 0);
    let (n, size, oversize) = capacity(&vm, &dst, false);
    let (combined_n, combined_size, combined_oversize) = capacity(&vm, &dst, true);
    for (together, expected) in [(false, (4013, 4151, 4059)), (true, (4021, 4159, 4067))] {
        let excluded_27 = chunk_size(&vm, &dst, 27, false, together);
        let excluded_28 = chunk_size(&vm, &dst, 28, false, together);
        let mixed_27 = chunk_size(&vm, &dst, 26, true, together);
        println!("H5 sizes: seal={together} excluded_27={excluded_27} excluded_28={excluded_28} excluded_26_accepted_1={mixed_27}");
        assert_eq!((excluded_27, excluded_28, mixed_27), expected);
        assert!(excluded_27 <= MAX_TRANSACTION_SIZE);
        assert!(mixed_27 <= MAX_TRANSACTION_SIZE);
        assert!(excluded_28 > MAX_TRANSACTION_SIZE);
    }
    assert_eq!((n, combined_n), (27, 27));
    let accepted_one = process_batch(1, false, false);
    let accepted = process_batch(n, false, false);
    let excluded_one = process_batch(1, true, false);
    let excluded = process_batch(n, true, false);
    let combined = process_batch(combined_n, true, true);
    assert_eq!(excluded.bytes, size);
    assert_eq!(combined.bytes, combined_size);

    let accepted_marginal = (accepted.cu - accepted_one.cu) as f64 / (n - 1) as f64;
    let excluded_marginal = (excluded.cu - excluded_one.cu) as f64 / (n - 1) as f64;
    let accepted_average = accepted.cu as f64 / n as f64;
    let excluded_average = excluded.cu as f64 / n as f64;

    // Even with all addresses deduplicated, two proof/transfer pairs exceed
    // v1 using instruction data alone. The payer count follows from the
    // confirmed combined transaction on the recipient's side.
    let two_credits =
        2 * (2 + size_of::<wire::Transfer>() + size_of::<BatchedRangeProofU128Data>());
    assert!(two_credits > MAX_TRANSACTION_SIZE);
    println!("H5 capacity: process={n} bytes={size} next={oversize}; seal_process={combined_n} bytes={combined_size} next={combined_oversize}");
    println!("H5 CU: accepted_marginal={accepted_marginal:.3} excluded_marginal={excluded_marginal:.3} accepted_average={accepted_average:.3} excluded_average={excluded_average:.3}");
    println!("H5 accepted_one: {accepted_one:?}; accepted_batch: {accepted:?}");
    println!("H5 excluded_one: {excluded_one:?}; excluded_batch: {excluded:?}; seal_process: {combined:?}");
    println!("H5 transaction ratio: process={n}:1 seal_process={combined_n}:1; two_sender_pairs_min_bytes={two_credits}");
    assert!(accepted_marginal <= 2.0 * 823.0 && accepted_average <= 2.0 * 823.0);
    assert!(excluded_marginal <= 2.0 * 1600.0 && excluded_average <= 2.0 * 1600.0);
    assert_baselines(&[
        ("process_accept_one", accepted_one),
        ("process_accept_max", accepted),
        ("process_exclude_live_one", excluded_one),
        ("process_exclude_live_max", excluded),
        ("seal_process_exclude_live_max", combined),
    ]);
}
