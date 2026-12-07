use super::{
    fixture::{instruction, mode_ix, Fixture},
    fund, public_opening,
};
use bytemuck::bytes_of;
use pedx_core::wire::{self, Withdraw};
use solana_instruction::{AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_message::v1::MAX_TRANSACTION_SIZE as V1_LIMIT;
use solana_signer::Signer;
use solana_transaction_error::TransactionError;
use solana_zk_elgamal_proof_interface::instruction::ProofInstruction;
use solana_zk_sdk::zk_elgamal_proof_program::build_batched_range_proof_u64_data;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Stats {
    pub cu: u64,
    pub data: usize,
    pub bytes: usize,
}

pub(super) fn measure(vm: &mut Fixture, signer: &Keypair, instructions: &[Instruction]) -> Stats {
    let (stats, result) = measure_result(vm, signer, instructions);
    result.unwrap();
    stats
}

pub(super) fn measure_result(
    vm: &mut Fixture,
    signer: &Keypair,
    instructions: &[Instruction],
) -> (Stats, Result<(), TransactionError>) {
    vm.svm.expire_blockhash();
    let signed = vm.transaction(signer, instructions);
    assert_eq!(signed.signatures.len(), 1);
    let bytes = wincode::serialize(&signed).unwrap().len();
    assert!(bytes <= V1_LIMIT, "{bytes} bytes exceeds the v1 limit");
    let (cu, result) = match vm.svm.send_transaction(signed) {
        Ok(metadata) => (metadata.compute_units_consumed, Ok(())),
        Err(failure) => (failure.meta.compute_units_consumed, Err(failure.err)),
    };
    (
        Stats {
            cu,
            data: instructions.last().unwrap().data.len(),
            bytes,
        },
        result,
    )
}

pub(super) fn assert_baseline(label: &str, stats: Stats) {
    assert_baselines(&[(label, stats)]);
}

pub(super) fn assert_baselines(rows: &[(&str, Stats)]) {
    for (label, stats) in rows {
        println!(
            "baseline {label}\t{}\t{}\t{}",
            stats.cu, stats.data, stats.bytes
        );
    }
    for &(label, stats) in rows {
        compare_baseline(label, stats);
    }
}

fn compare_baseline(label: &str, stats: Stats) {
    let mut row = include_str!("../../baselines/stage3a.tsv")
        .lines()
        .find_map(|line| {
            let mut fields = line.split_whitespace();
            (fields.next() == Some(label)).then_some(fields)
        })
        .unwrap_or_else(|| panic!("Missing stage 3a baseline for {label}"));
    let expected = Stats {
        cu: row.next().unwrap().parse().unwrap(),
        data: row.next().unwrap().parse().unwrap(),
        bytes: row.next().unwrap().parse().unwrap(),
    };
    assert!(row.next().is_none(), "Extra baseline column for {label}");
    assert_eq!(stats, expected, "{label}");
}

#[test]
#[ignore = "requires the SBF program"]
fn h1_transfer_v1_size() {
    let mut vm = Fixture::new();
    let src = vm.wallet(20, 200);
    let dst = vm.wallet(21, 0);
    let initial = fund(&mut vm, &src, 200);
    let plan = vm.transfer(&src, &dst, &initial, 65);
    let stats = measure(&mut vm, &src.signer, &plan.instructions);
    let falcon_model = stats.bytes - 64 + 666;
    println!(
        "H1: data={} proof={} ed25519={} falcon_model={} cu={}",
        stats.data,
        plan.instructions[0].data.len(),
        stats.bytes,
        falcon_model,
        stats.cu,
    );
    assert_eq!(stats.data, 1333);
    assert!(stats.bytes <= 2690 + 100 && falcon_model <= 3292 + 100 && falcon_model <= V1_LIMIT);
    assert_baseline("transfer_u128", stats);
}

#[test]
#[ignore = "requires the SBF program"]
fn instruction_cu_and_v1_size() {
    let mut vm = Fixture::new();
    let (wallet, init) = vm.uninitialized_wallet(20, 200);
    let stats = measure(&mut vm, &wallet.signer, &[init]);
    let init_stats = stats;

    let deposit = instruction(&wallet, wire::DEPOSIT, &200u64.to_le_bytes());
    let stats = measure(&mut vm, &wallet.signer, &[deposit]);
    let deposit_stats = stats;

    let apply = vm.apply_ix(&wallet, &public_opening(200));
    let stats = measure(&mut vm, &wallet.signer, &[apply]);
    let apply_stats = stats;

    let remaining = public_opening(183);
    let proof = build_batched_range_proof_u64_data(
        vec![&remaining.commitment()],
        vec![remaining.amount],
        vec![64],
        vec![&remaining.blinding],
    )
    .unwrap();
    let verify = ProofInstruction::VerifyBatchedRangeProofU64.encode_verify_proof(None, &proof);
    let withdraw = Withdraw {
        amount: 17u64.to_le_bytes(),
        exp_available: remaining.commitment().to_bytes(),
        owner: vm.owner_write(&wallet, &remaining),
    };
    let mut ix = instruction(&wallet, wire::WITHDRAW, bytes_of(&withdraw));
    ix.accounts.push(AccountMeta::new_readonly(
        solana_sdk_ids::sysvar::instructions::id(),
        false,
    ));
    let stats = measure(&mut vm, &wallet.signer, &[verify, ix]);
    let withdraw_u64_stats = stats;

    let withdraw = Withdraw {
        amount: remaining.amount.to_le_bytes(),
        exp_available: pedx_core::points::IDENTITY,
        owner: vm.owner_write(&wallet, &public_opening(0)),
    };
    let ix = instruction(&wallet, wire::WITHDRAW, bytes_of(&withdraw));
    let stats = measure(&mut vm, &wallet.signer, &[ix]);
    let withdraw_full_stats = stats;

    vm.run(
        &wallet.signer,
        &[instruction(&wallet, wire::DEPOSIT, &1u64.to_le_bytes())],
    )
    .unwrap();
    let seal = instruction(&wallet, wire::SEAL, &[]);
    let stats = measure(&mut vm, &wallet.signer, &[seal]);
    let seal_stats = stats;

    let mode = mode_ix(vm.authority.pubkey(), wire::GRACE);
    let tx = vm.transaction(&vm.authority, std::slice::from_ref(&mode));
    let bytes = wincode::serialize(&tx).unwrap().len();
    let cu = vm.svm.send_transaction(tx).unwrap().compute_units_consumed;
    assert_baselines(&[
        ("init", init_stats),
        ("deposit", deposit_stats),
        ("apply", apply_stats),
        ("withdraw_u64", withdraw_u64_stats),
        ("withdraw_full", withdraw_full_stats),
        ("seal", seal_stats),
        (
            "set_mode",
            Stats {
                cu,
                data: mode.data.len(),
                bytes,
            },
        ),
    ]);
}
