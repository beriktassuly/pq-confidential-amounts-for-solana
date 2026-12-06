use agave_feature_set::{reenable_zk_elgamal_proof_program, zk_elgamal_proof_program_enabled};
use bytemuck::{bytes_of, Pod, Zeroable};
use curve25519_dalek::scalar::Scalar;
use litesvm::LiteSVM;
use solana_account::Account;
use solana_address::Address;
use solana_instruction::{error::InstructionError, AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_message::{v1, VersionedMessage};
use solana_signer::Signer;
use solana_transaction::versioned::VersionedTransaction;
use solana_transaction_error::TransactionError;
use solana_zk_elgamal_proof_interface::{
    self as proof_program,
    instruction::ProofInstruction,
    proof_data::{BatchedRangeProofContext, PercentageWithCapProofContext, ZkProofData},
};
use solana_zk_sdk::{
    encryption::pedersen::{Pedersen, PedersenCommitment, PedersenOpening},
    zk_elgamal_proof_program::{
        build_batched_range_proof_u128_data, build_batched_range_proof_u256_data,
        build_batched_range_proof_u64_data, build_percentage_with_cap_proof_data,
        errors::{ProofGenerationError, ProofVerificationError},
        VerifyZkProof,
    },
};
use solana_zk_sdk_pod::encryption::pedersen::PodPedersenCommitment;
use std::path::Path;

const PEDX_ID: Address = Address::new_from_array([9; 32]);

struct ProofCase {
    instruction: Instruction,
    expected_context: Vec<u8>,
    probe_opcode: u8,
    model_cu: u64,
}

impl ProofCase {
    fn checked<T, U>(
        instruction: ProofInstruction,
        proof: T,
        expected_context: U,
        probe_opcode: u8,
        model_cu: u64,
    ) -> Self
    where
        T: Pod + ZkProofData<U> + VerifyZkProof,
        U: Pod,
    {
        proof.verify_proof().unwrap();
        assert_eq!(bytes_of(proof.context_data()), bytes_of(&expected_context));
        Self {
            instruction: instruction.encode_verify_proof(None, &proof),
            expected_context: bytes_of(&expected_context).to_vec(),
            probe_opcode,
            model_cu,
        }
    }
}

fn opening(value: u64) -> PedersenOpening {
    PedersenOpening::new(Scalar::from(value))
}

fn range_context<const N: usize>(
    commitments: [&PedersenCommitment; N],
    bit_lengths: [u8; N],
) -> BatchedRangeProofContext {
    let mut context = BatchedRangeProofContext::zeroed();
    for (index, commitment) in commitments.into_iter().enumerate() {
        context.commitments[index] = PodPedersenCommitment(commitment.to_bytes());
        context.bit_lengths[index] = bit_lengths[index];
    }
    context
}

fn transfer_case() -> ProofCase {
    let available_opening = opening(11);
    let credit_opening = opening(3);
    let available = Pedersen::with(200u64, &available_opening);
    let credit = Pedersen::with(47u64, &credit_opening);
    let remaining = available - credit;
    let remaining_opening = available_opening - &credit_opening;
    let proof = build_batched_range_proof_u128_data(
        vec![&remaining, &credit],
        vec![153, 47],
        vec![64, 64],
        vec![&remaining_opening, &credit_opening],
    )
    .unwrap();
    ProofCase::checked(
        ProofInstruction::VerifyBatchedRangeProofU128,
        proof,
        range_context([&remaining, &credit], [64, 64]),
        0xf0,
        200_000,
    )
}

fn withdraw_case() -> ProofCase {
    let available_opening = opening(11);
    let available = Pedersen::with(200u64, &available_opening);
    let remaining = available - Pedersen::with(17u64, &PedersenOpening::default());
    let proof = build_batched_range_proof_u64_data(
        vec![&remaining],
        vec![183],
        vec![64],
        vec![&available_opening],
    )
    .unwrap();
    ProofCase::checked(
        ProofInstruction::VerifyBatchedRangeProofU64,
        proof,
        range_context([&remaining], [64]),
        0xf1,
        111_000,
    )
}

fn fee_cases(max_fee: u64) -> (ProofCase, ProofCase) {
    let amount = 1_234_567u64;
    let available = amount + 150;
    let bps = 375u64;
    let denominator = 10_000u64;
    let tariff = (bps * amount).div_ceil(denominator);
    let fee = tariff.min(max_fee);
    let claimed_delta = if fee < tariff {
        0
    } else {
        denominator * fee - bps * amount
    };
    let complement = denominator - 1 - claimed_delta;

    let available_opening = opening(19);
    let x_lo_opening = opening(3);
    let x_hi_opening = opening(5);
    let f_lo_opening = opening(7);
    let f_hi_opening = opening(9);
    let claimed_opening = opening(13);

    let radix = 1u64 << 16;
    let x_lo = Pedersen::with(amount % radix, &x_lo_opening);
    let x_hi = Pedersen::with(amount / radix, &x_hi_opening);
    let f_lo = Pedersen::with(fee % radix, &f_lo_opening);
    let f_hi = Pedersen::with(fee / radix, &f_hi_opening);
    let x = x_lo + x_hi * radix;
    let f = f_lo + f_hi * radix;
    let x_opening = &x_lo_opening + &x_hi_opening * Scalar::from(radix);
    let f_opening = &f_lo_opening + &f_hi_opening * Scalar::from(radix);
    let delta = f * denominator - x * bps;
    let delta_opening = &f_opening * Scalar::from(denominator) - &x_opening * Scalar::from(bps);
    let claimed = Pedersen::with(claimed_delta, &claimed_opening);
    let pwc_proof = build_percentage_with_cap_proof_data(
        &f,
        &f_opening,
        fee,
        &delta,
        &delta_opening,
        claimed_delta,
        &claimed,
        &claimed_opening,
        max_fee,
    )
    .unwrap();
    let pwc = ProofCase::checked(
        ProofInstruction::VerifyPercentageWithCap,
        pwc_proof,
        PercentageWithCapProofContext {
            percentage_commitment: PodPedersenCommitment(f.to_bytes()),
            delta_commitment: PodPedersenCommitment(delta.to_bytes()),
            claimed_commitment: PodPedersenCommitment(claimed.to_bytes()),
            max_value: max_fee.into(),
        },
        0xf2,
        6_500,
    );

    let remaining = Pedersen::with(available, &available_opening) - x;
    let remaining_opening = available_opening - &x_opening;
    let net = x - f;
    let net_opening = x_opening - f_opening;
    let compl = Pedersen::with(denominator - 1, &PedersenOpening::default()) - claimed;
    let compl_opening = PedersenOpening::default() - &claimed_opening;
    let commitments = [
        &remaining, &x_lo, &x_hi, &claimed, &compl, &f_lo, &f_hi, &net,
    ];
    let bits = [64, 16, 32, 16, 16, 16, 32, 64];
    let range_proof = build_batched_range_proof_u256_data(
        commitments.to_vec(),
        vec![
            available - amount,
            amount % radix,
            amount / radix,
            claimed_delta,
            complement,
            fee % radix,
            fee / radix,
            amount - fee,
        ],
        bits.map(usize::from).to_vec(),
        vec![
            &remaining_opening,
            &x_lo_opening,
            &x_hi_opening,
            &claimed_opening,
            &compl_opening,
            &f_lo_opening,
            &f_hi_opening,
            &net_opening,
        ],
    )
    .unwrap();
    let range = ProofCase::checked(
        ProofInstruction::VerifyBatchedRangeProofU256,
        range_proof,
        range_context(commitments, bits),
        0xf3,
        368_000,
    );
    (pwc, range)
}

#[test]
fn bare_commitment_proofs_verify_off_chain() {
    transfer_case();
    withdraw_case();
    fee_cases(70_000);
    fee_cases(10_000);
}

fn test_vm() -> (LiteSVM, Keypair) {
    let features = LiteSVM::mainnet_feature_set();
    assert!(features.is_active(&zk_elgamal_proof_program_enabled::id()));
    assert!(features.is_active(&reenable_zk_elgamal_proof_program::id()));
    let mut svm = LiteSVM::new();
    assert!(svm.get_account(&proof_program::id()).unwrap().executable);
    let payer = Keypair::new_from_array([7; 32]);
    svm.airdrop(&payer.pubkey(), 1_000_000).unwrap();
    let program = Path::new(env!("CARGO_MANIFEST_DIR")).join("../target/deploy/pedx_program.so");
    svm.add_program_from_file(PEDX_ID, program).unwrap();
    (svm, payer)
}

fn transaction(
    svm: &LiteSVM,
    payer: &Keypair,
    instructions: &[Instruction],
) -> VersionedTransaction {
    let config = v1::TransactionConfig {
        compute_unit_limit: Some(450_000),
        loaded_accounts_data_size_limit: Some(1_000_000),
        ..v1::TransactionConfig::empty()
    };
    let message = v1::Message::try_compile_with_config(
        &payer.pubkey(),
        instructions,
        svm.latest_blockhash(),
        config,
    )
    .unwrap();
    VersionedTransaction::try_new(VersionedMessage::V1(message), &[payer]).unwrap()
}

fn load_expected(svm: &mut LiteSVM, address: Address, data: Vec<u8>, opcode: u8) -> Instruction {
    svm.set_account(
        address,
        Account {
            lamports: 10_000_000,
            data,
            owner: PEDX_ID,
            ..Account::default()
        },
    )
    .unwrap();
    Instruction {
        program_id: PEDX_ID,
        accounts: vec![
            AccountMeta::new_readonly(address, false),
            AccountMeta::new_readonly(solana_sdk_ids::sysvar::instructions::id(), false),
        ],
        data: vec![opcode],
    }
}

fn measure(case: ProofCase, label: &str) {
    let (mut svm, payer) = test_vm();
    let proof_tx = transaction(&svm, &payer, std::slice::from_ref(&case.instruction));
    let proof_tx_bytes = wincode::serialize(&proof_tx).unwrap().len();
    let proof = svm.send_transaction(proof_tx).unwrap();
    assert_eq!(proof.compute_units_consumed, case.model_cu);

    let proof_bytes = case.instruction.data.len();
    let context_bytes = case.expected_context.len();
    let probe = load_expected(
        &mut svm,
        Address::new_from_array([11; 32]),
        case.expected_context,
        case.probe_opcode,
    );
    let combined_tx = transaction(&svm, &payer, &[case.instruction, probe]);
    let combined_tx_bytes = wincode::serialize(&combined_tx).unwrap().len();
    let combined = svm.send_transaction(combined_tx).unwrap();
    let native_cu = proof.compute_units_consumed;
    let probe_cu = combined.compute_units_consumed - native_cu;
    println!("{label}: native_cu={native_cu} probe_cu={probe_cu} proof_ix_bytes={proof_bytes} context_bytes={context_bytes} proof_tx_bytes={proof_tx_bytes} combined_tx_bytes={combined_tx_bytes}");

    let expected: Vec<u64> = include_str!("../baselines/h2.tsv")
        .lines()
        .filter_map(|line| line.split_once(' '))
        .find(|(case, _)| *case == label)
        .unwrap()
        .1
        .split_whitespace()
        .map(|value| value.parse().unwrap())
        .collect();
    assert_eq!(
        [
            native_cu,
            probe_cu,
            proof_bytes as u64,
            context_bytes as u64,
            proof_tx_bytes as u64,
            combined_tx_bytes as u64
        ],
        expected.as_slice(),
        "{label} CU or wire size changed",
    );
}

#[test]
#[ignore = "requires the SBF probe"]
fn verify_u128() {
    measure(transfer_case(), "U128");
}

#[test]
#[ignore = "requires the SBF probe"]
fn verify_u64() {
    measure(withdraw_case(), "U64");
}

#[test]
#[ignore = "requires the SBF probe"]
fn verify_percentage_with_cap() {
    measure(fee_cases(70_000).0, "PwC");
}

#[test]
#[ignore = "requires the SBF probe"]
fn verify_u256() {
    measure(fee_cases(70_000).1, "U256");
}

#[test]
#[ignore = "requires the SBF probe"]
fn proof_for_other_commitment_is_rejected() {
    let (mut svm, payer) = test_vm();
    let mut case = transfer_case();
    let different_credit = Pedersen::with(48u64, &opening(3));
    case.expected_context[32..64].copy_from_slice(&different_credit.to_bytes());
    let probe = load_expected(
        &mut svm,
        Address::new_from_array([11; 32]),
        case.expected_context,
        case.probe_opcode,
    );
    let tx = transaction(&svm, &payer, &[case.instruction, probe]);
    let failure = svm.send_transaction(tx).unwrap_err();
    assert_eq!(
        failure.err,
        TransactionError::InstructionError(
            1,
            InstructionError::Custom(pedx_core::error::PedxError::ProofProbeMismatch.code())
        )
    );
}

#[test]
#[ignore = "requires the native proof program in LiteSVM"]
fn full_withdrawal_from_public_deposit_has_no_u64_context() {
    let zero_opening = PedersenOpening::default();
    let deposit = 200u64;
    let available = Pedersen::with(deposit, &zero_opening);
    let withdrawal = Pedersen::with(deposit, &zero_opening);
    let remaining = available - withdrawal;
    assert_eq!(remaining.to_bytes(), [0; 32]);

    let generation = build_batched_range_proof_u64_data(
        vec![&remaining],
        vec![0],
        vec![64],
        vec![&zero_opening],
    );
    assert!(matches!(
        generation,
        Err(ProofGenerationError::InvalidCommitment)
    ));

    // Use a valid partial withdrawal as the control. Only its context changes
    // in the negative test, which must fail before the proof body is examined.
    let partial_remaining = available - Pedersen::with(17u64, &zero_opening);
    let mut proof = build_batched_range_proof_u64_data(
        vec![&partial_remaining],
        vec![183],
        vec![64],
        vec![&zero_opening],
    )
    .unwrap();
    proof.verify_proof().unwrap();
    let control = ProofInstruction::VerifyBatchedRangeProofU64.encode_verify_proof(None, &proof);

    proof.context = range_context([&remaining], [64]);
    assert!(matches!(
        proof.verify_proof(),
        Err(ProofVerificationError::IllegalCommitmentLength)
    ));
    let identity = ProofInstruction::VerifyBatchedRangeProofU64.encode_verify_proof(None, &proof);

    let (mut svm, payer) = test_vm();
    let tx = transaction(&svm, &payer, &[control]);
    svm.send_transaction(tx).unwrap();
    let tx = transaction(&svm, &payer, &[identity]);
    let failure = svm.send_transaction(tx).unwrap_err();
    assert_eq!(
        failure.err,
        TransactionError::InstructionError(0, InstructionError::InvalidInstructionData)
    );
    assert!(failure
        .meta
        .logs
        .iter()
        .any(|line| line.contains("proof verification failed: IllegalCommitmentLength")));
    println!("H2 full withdrawal: generator InvalidCommitment, native verifier IllegalCommitmentLength; {} CU", failure.meta.compute_units_consumed);
}
