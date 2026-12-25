use bytemuck::{bytes_of, Pod, Zeroable};
use curve25519_dalek::scalar::Scalar;
use litesvm::{types::TransactionMetadata, LiteSVM};
use pedx_core::{
    points,
    wire::{self, Apply, Init, MintConfig, MockAccount, OwnerWrite, Transfer, Withdraw},
};
use solana_account::Account;
use solana_address::Address;
use solana_instruction::{error::InstructionError, AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_message::{v1, VersionedMessage};
use solana_signer::Signer;
use solana_transaction::versioned::VersionedTransaction;
use solana_transaction_error::TransactionError;
use solana_zk_elgamal_proof_interface::instruction::ProofInstruction;
use solana_zk_sdk::{
    encryption::pedersen::{Pedersen, PedersenOpening},
    zk_elgamal_proof_program::build_batched_range_proof_u64_data,
};
use std::path::Path;

const PEDX: Address = Address::new_from_array([9; 32]);
const TOKEN_ACCOUNT: Address = Address::new_from_array([10; 32]);
const MINT: Address = Address::new_from_array([11; 32]);
use pedx_core::error::PedxError;

const MISSING_PROOF_ACCOUNT: InstructionError =
    InstructionError::Custom(PedxError::RangeProofUnavailable.code());

struct Fixture {
    svm: LiteSVM,
    owner: Keypair,
}

impl Fixture {
    fn new(public_balance: u64) -> Self {
        let mut svm = LiteSVM::new();
        let owner = Keypair::new_from_array([7; 32]);
        svm.airdrop(&owner.pubkey(), 1_000_000).unwrap();
        let program =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../target/deploy/pedx_program.so");
        svm.add_program_from_file(PEDX, program).unwrap();
        let mut fixture = Self { svm, owner };
        fixture.store(
            MINT,
            &MintConfig {
                authority: fixture.owner.pubkey().to_bytes(),
                mode: wire::ACTIVE,
            },
        );
        fixture.store(
            TOKEN_ACCOUNT,
            &MockAccount {
                mint: MINT.to_bytes(),
                owner: fixture.owner.pubkey().to_bytes(),
                public_balance: public_balance.to_le_bytes(),
                ..MockAccount::zeroed()
            },
        );
        let init = Init {
            max_pending: 20u64.to_le_bytes(),
            ..Init::zeroed()
        };
        fixture
            .send(&[fixture.instruction(wire::INIT, &init)])
            .unwrap();
        fixture
    }

    fn store(&mut self, address: Address, value: &impl Pod) {
        self.svm
            .set_account(
                address,
                Account {
                    lamports: 10_000_000,
                    owner: PEDX,
                    data: bytes_of(value).to_vec(),
                    ..Account::default()
                },
            )
            .unwrap();
    }

    fn state(&self) -> MockAccount {
        *bytemuck::from_bytes(&self.svm.get_account(&TOKEN_ACCOUNT).unwrap().data)
    }

    fn instruction(&self, op: u8, payload: &impl Pod) -> Instruction {
        let mut data = vec![op];
        data.extend_from_slice(bytes_of(payload));
        Instruction {
            program_id: PEDX,
            accounts: vec![
                AccountMeta::new(TOKEN_ACCOUNT, false),
                AccountMeta::new_readonly(self.owner.pubkey(), true),
                AccountMeta::new_readonly(MINT, false),
            ],
            data,
        }
    }

    fn send(
        &mut self,
        instructions: &[Instruction],
    ) -> Result<TransactionMetadata, TransactionError> {
        let config = v1::TransactionConfig {
            compute_unit_limit: Some(450_000),
            loaded_accounts_data_size_limit: Some(1_000_000),
            ..v1::TransactionConfig::empty()
        };
        let message = v1::Message::try_compile_with_config(
            &self.owner.pubkey(),
            instructions,
            self.svm.latest_blockhash(),
            config,
        )
        .unwrap();
        let tx =
            VersionedTransaction::try_new(VersionedMessage::V1(message), &[&self.owner]).unwrap();
        self.svm.send_transaction(tx).map_err(|failure| failure.err)
    }

    fn apply_public_deposit(&mut self) {
        self.send(&[self.instruction(wire::DEPOSIT, &200u64.to_le_bytes())])
            .unwrap();
        let state = self.state().state;
        let apply = Apply {
            expected_incarnation: state.incarnation,
            count: state.pending.log.count,
            digest: state.pending.log.digest,
            exp_available: state.pending.log.aggregate,
            owner: OwnerWrite::zeroed(),
        };
        self.send(&[self.instruction(wire::APPLY, &apply)]).unwrap();
        assert_eq!(
            self.state().state.available,
            points::public_commitment(200).unwrap()
        );
        assert_eq!(self.state().public_balance, [0; 8]);
    }

    fn withdrawal(&self, amount: u64) -> Instruction {
        self.instruction(
            wire::WITHDRAW,
            &Withdraw {
                expected_incarnation: self.state().state.incarnation,
                amount: amount.to_le_bytes(),
                exp_available: points::subtract(
                    self.state().state.available,
                    points::public_commitment(amount).unwrap(),
                )
                .unwrap(),
                owner: OwnerWrite {
                    expected_seq: self.state().state.anchor_seq,
                    ..OwnerWrite::zeroed()
                },
            },
        )
    }
}

#[test]
#[ignore = "requires the SBF program"]
fn public_deposit_apply_and_full_withdrawal_without_proof() {
    let mut vm = Fixture::new(200);
    vm.apply_public_deposit();
    let result = vm.send(&[vm.withdrawal(200)]).unwrap();
    let account = vm.state();
    assert_eq!(account.state.available, points::IDENTITY);
    assert_eq!(account.state.anchor_seq, 2u64.to_le_bytes());
    assert_eq!(account.public_balance, 200u64.to_le_bytes());
    println!("S16 full withdrawal CU: {}", result.compute_units_consumed);
    let expected = include_str!("../baselines/withdraw_full.cu")
        .trim()
        .parse::<u64>()
        .unwrap();
    assert_eq!(result.compute_units_consumed, expected);
}

#[test]
#[ignore = "requires the SBF program"]
fn full_amount_with_nonzero_opening_requires_proof() {
    let mut vm = Fixture::new(0);
    let mut account = vm.state();
    account.state.available =
        Pedersen::with(200u64, &PedersenOpening::new(Scalar::from(23u64))).to_bytes();
    vm.store(TOKEN_ACCOUNT, &account);
    let error = vm.send(&[vm.withdrawal(200)]).unwrap_err();
    assert_eq!(
        error,
        TransactionError::InstructionError(0, MISSING_PROOF_ACCOUNT)
    );
    assert_eq!(bytes_of(&vm.state()), bytes_of(&account));
}

#[test]
#[ignore = "requires the SBF program"]
fn partial_withdrawal_requires_linked_u64() {
    let mut vm = Fixture::new(200);
    vm.apply_public_deposit();
    let old_state = vm.state();
    let error = vm.send(&[vm.withdrawal(17)]).unwrap_err();
    assert_eq!(
        error,
        TransactionError::InstructionError(0, MISSING_PROOF_ACCOUNT)
    );
    assert_eq!(bytes_of(&vm.state()), bytes_of(&old_state));

    let opening = PedersenOpening::default();
    let remaining = Pedersen::with(183u64, &opening);
    let proof =
        build_batched_range_proof_u64_data(vec![&remaining], vec![183], vec![64], vec![&opening])
            .unwrap();
    let verify = ProofInstruction::VerifyBatchedRangeProofU64.encode_verify_proof(None, &proof);
    let mut withdraw = vm.withdrawal(17);
    withdraw.accounts.push(AccountMeta::new_readonly(
        solana_sdk_ids::sysvar::instructions::id(),
        false,
    ));
    let mut wrong = withdraw.clone();
    wrong.data[9..41].copy_from_slice(&points::IDENTITY);
    assert_eq!(
        vm.send(&[verify.clone(), wrong]).unwrap_err(),
        TransactionError::InstructionError(1, InstructionError::Custom(6029)),
    );
    assert_eq!(bytes_of(&vm.state()), bytes_of(&old_state));
    let result = vm.send(&[verify, withdraw]).unwrap();
    let account = vm.state();
    assert_eq!(account.state.available, remaining.to_bytes());
    assert_eq!(account.public_balance, 17u64.to_le_bytes());
    println!(
        "S16 partial withdrawal with U64 CU: {}",
        result.compute_units_consumed
    );
    let expected = include_str!("../baselines/withdraw_u64.cu")
        .trim()
        .parse::<u64>()
        .unwrap();
    assert_eq!(result.compute_units_consumed, expected);
}

#[test]
#[ignore = "requires the SBF program"]
fn full_withdrawal_rejects_wrong_available() {
    let mut vm = Fixture::new(200);
    vm.apply_public_deposit();
    let before = vm.state();
    let mut withdraw = vm.withdrawal(200);
    withdraw.data[9..41].copy_from_slice(&points::public_commitment(1).unwrap());
    assert_eq!(
        vm.send(&[withdraw]).unwrap_err(),
        TransactionError::InstructionError(0, InstructionError::Custom(6029)),
    );
    assert_eq!(bytes_of(&vm.state()), bytes_of(&before));
}

#[test]
#[ignore = "requires the SBF program"]
fn zero_withdrawal_is_rejected() {
    let mut vm = Fixture::new(0);
    let error = vm.send(&[vm.withdrawal(0)]).unwrap_err();
    assert_eq!(
        error,
        TransactionError::InstructionError(
            0,
            InstructionError::Custom(PedxError::ZeroWithdraw.code())
        )
    );
}

#[test]
#[ignore = "requires the SBF program"]
fn transfer_rejects_identity_credit() {
    let mut vm = Fixture::new(0);
    let mut transfer = vm.instruction(wire::TRANSFER, &Transfer::zeroed());
    transfer
        .accounts
        .insert(1, AccountMeta::new(TOKEN_ACCOUNT, false));
    transfer.accounts.push(AccountMeta::new_readonly(
        solana_sdk_ids::sysvar::instructions::id(),
        false,
    ));
    let error = vm.send(&[transfer]).unwrap_err();
    assert_eq!(
        error,
        TransactionError::InstructionError(
            0,
            InstructionError::Custom(PedxError::IdentityCredit.code())
        )
    );
}
