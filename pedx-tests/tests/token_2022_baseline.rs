//! Uses the Token-2022 release binary and the Rust client's instruction builders.
//! Each context is created and verified in one transaction, then closed in a
//! separate transaction, as in the Rust client's context-state helpers.

use bytemuck::Pod;
use litesvm::LiteSVM;
use solana_address::Address;
use solana_instruction::Instruction;
use solana_keypair::Keypair;
use solana_message::{v1, VersionedMessage};
use solana_signer::Signer;
use solana_system_interface::instruction::create_account;
use solana_transaction::versioned::VersionedTransaction;
use solana_zk_elgamal_proof_interface::{
    self as zk,
    instruction::{close_context_state, ContextStateInfo},
    proof_data::ZkProofData,
    state::ProofContextState,
};
use solana_zk_sdk::{
    encryption::{
        auth_encryption::AeKey,
        elgamal::{ElGamalCiphertext, ElGamalKeypair},
    },
    zk_elgamal_proof_program::build_pubkey_validity_proof_data,
};
use spl_token_2022_interface::{
    extension::{
        confidential_transfer::{instruction as ct, ConfidentialTransferAccount},
        BaseStateWithExtensions, ExtensionType, StateWithExtensions,
    },
    id as token_id, instruction as token,
    state::{Account, Mint},
};
use spl_token_confidential_transfer_proof_extraction::instruction::{
    zk_proof_type_to_instruction, ProofLocation,
};
use spl_token_confidential_transfer_proof_generation::{
    transfer::transfer_split_proof_data, withdraw::withdraw_proof_data,
};
use std::{env, fs, mem::size_of, num::NonZeroI8};

const DECIMALS: u8 = 0;
const DEPOSIT: u64 = 200;
const TRANSFER: u64 = 67;
const WITHDRAW: u64 = 17;
const TOKEN_SHA256: &str = "3dde54d202caa2d10514fd58a154df5f26f07643f9f5fd0402ff08084f0cb954";

struct Wallet {
    owner: Keypair,
    token: Address,
    elgamal: ElGamalKeypair,
    aes: AeKey,
}

struct Fixture {
    svm: LiteSVM,
    mint: Address,
    transactions: usize,
}

impl Fixture {
    fn transaction(
        &self,
        payer: &Keypair,
        others: &[&Keypair],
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
            self.svm.latest_blockhash(),
            config,
        )
        .unwrap();
        let mut signers = vec![payer];
        signers.extend_from_slice(others);
        VersionedTransaction::try_new(VersionedMessage::V1(message), &signers).unwrap()
    }

    fn run(
        &mut self,
        label: &str,
        payer: &Keypair,
        others: &[&Keypair],
        instructions: &[Instruction],
    ) {
        self.svm.expire_blockhash();
        let tx = self.transaction(payer, others, instructions);
        let size = wincode::serialize(&tx).unwrap().len();
        let signatures = tx.signatures.len();
        let data: usize = instructions.iter().map(|ix| ix.data.len()).sum();
        assert!(size <= 4096, "{label}: {size} bytes");
        let meta = self
            .svm
            .send_transaction(tx)
            .unwrap_or_else(|err| panic!("{label}: {err:#?}"));
        self.transactions += 1;
        println!(
            "{label}\t{}\t{data}\t{size}\t{signatures}",
            meta.compute_units_consumed
        );
        if label.ends_with("/inline/execute") {
            self.print_inline_costs(label, payer, instructions, &meta);
        }
    }

    fn print_inline_costs(
        &self,
        label: &str,
        payer: &Keypair,
        instructions: &[Instruction],
        meta: &litesvm::types::TransactionMetadata,
    ) {
        let token_prefix = format!("Program {} consumed ", token_id());
        let token_cu = meta
            .logs
            .iter()
            .find_map(|line| {
                line.strip_prefix(&token_prefix)?
                    .split_once(" of ")?
                    .0
                    .parse::<u64>()
                    .ok()
            })
            .expect("Token-2022 consumption log");
        println!("{label}/Token-2022\t{token_cu} CU (runtime log)");

        // The native proof program logs each proof name but omits "consumed"
        // lines. Simulate the same proof instructions separately to measure
        // their CU, then check the breakdown against the inline transaction.
        let proof_instructions = &instructions[1..];
        let proof_names: Vec<_> = meta
            .logs
            .iter()
            .filter(|line| line.starts_with("Verify"))
            .collect();
        assert_eq!(proof_names.len(), proof_instructions.len());
        let mut total = token_cu;
        for (name, instruction) in proof_names.into_iter().zip(proof_instructions) {
            assert_eq!(instruction.program_id, zk::id());
            let transaction = self.transaction(payer, &[], std::slice::from_ref(instruction));
            let simulated = self
                .svm
                .simulate_transaction(transaction)
                .unwrap_or_else(|err| panic!("{label}/{name}: {err:#?}"));
            assert!(simulated.meta.logs.contains(name));
            let cu = simulated.meta.compute_units_consumed;
            println!("{label}/{name}\t{cu} CU (isolated simulation)");
            total += cu;
        }
        assert_eq!(total, meta.compute_units_consumed, "{label}: CU breakdown");
    }

    fn allocate(
        &self,
        payer: &Keypair,
        address: Address,
        size: usize,
        owner: Address,
    ) -> Instruction {
        create_account(
            &payer.pubkey(),
            &address,
            self.svm.minimum_balance_for_rent_exemption(size),
            size as u64,
            &owner,
        )
    }

    fn wallet(&mut self, label: &str) -> Wallet {
        let owner = Keypair::new();
        self.svm.airdrop(&owner.pubkey(), 100_000_000).unwrap();
        let token = Keypair::new();
        let address = token.pubkey();
        let size = ExtensionType::try_calculate_account_len::<Account>(&[
            ExtensionType::ConfidentialTransferAccount,
        ])
        .unwrap();
        let create = self.allocate(&owner, address, size, token_id());
        let initialize =
            token::initialize_account3(&token_id(), &address, &self.mint, &owner.pubkey()).unwrap();
        self.run(
            &format!("{label}/create"),
            &owner,
            &[&token],
            &[create, initialize],
        );
        let elgamal = ElGamalKeypair::new_rand();
        let aes = AeKey::new_rand();
        let proof = build_pubkey_validity_proof_data(&elgamal).unwrap();
        let configure = ct::configure_account(
            &token_id(),
            &address,
            &self.mint,
            &aes.encrypt(0).into(),
            65536,
            &owner.pubkey(),
            &[],
            inline(1, &proof),
        )
        .unwrap();
        self.run(&format!("{label}/configure"), &owner, &[], &configure);
        assert_eq!(self.svm.get_account(&address).unwrap().data.len(), size);
        Wallet {
            owner,
            token: address,
            elgamal,
            aes,
        }
    }

    fn balance(&self, wallet: &Wallet) -> (u64, ConfidentialTransferAccount) {
        let data = self.svm.get_account(&wallet.token).unwrap().data;
        let state = StateWithExtensions::<Account>::unpack(&data).unwrap();
        let extension = *state
            .get_extension::<ConfidentialTransferAccount>()
            .unwrap();
        (state.base.amount, extension)
    }

    fn check_balance(&self, wallet: &Wallet, public: u64, available: u64) {
        let (amount, extension) = self.balance(wallet);
        assert_eq!(amount, public);
        let ciphertext: ElGamalCiphertext = extension.available_balance.try_into().unwrap();
        assert_eq!(
            ciphertext.decrypt_u32(wallet.elgamal.secret()),
            Some(available)
        );
    }

    fn apply(&mut self, label: &str, wallet: &Wallet, available: u64) {
        let (_, extension) = self.balance(wallet);
        let instruction = ct::apply_pending_balance(
            &token_id(),
            &wallet.token,
            extension.pending_balance_credit_counter.into(),
            &wallet.aes.encrypt(available).into(),
            &wallet.owner.pubkey(),
            &[],
        )
        .unwrap();
        self.run(label, &wallet.owner, &[], &[instruction]);
    }

    fn verify_context<U: Pod, P: Pod + ZkProofData<U>>(
        &mut self,
        label: &str,
        payer: &Keypair,
        proof: &P,
    ) -> Address {
        let key = Keypair::new();
        let address = key.pubkey();
        let authority = payer.pubkey();
        let create = self.allocate(payer, address, size_of::<ProofContextState<U>>(), zk::id());
        let verify = zk_proof_type_to_instruction(P::PROOF_TYPE)
            .unwrap()
            .encode_verify_proof(
                Some(ContextStateInfo {
                    context_state_account: &address,
                    context_state_authority: &authority,
                }),
                proof,
            );
        self.run(label, payer, &[&key], &[create, verify]);
        address
    }

    fn close_context(&mut self, label: &str, payer: &Keypair, context: Address) {
        let authority = payer.pubkey();
        let close = close_context_state(
            ContextStateInfo {
                context_state_account: &context,
                context_state_authority: &authority,
            },
            &authority,
        );
        self.run(label, payer, &[], &[close]);
        assert!(self
            .svm
            .get_account(&context)
            .is_none_or(|account| account.lamports == 0));
    }

    fn transfer(&mut self, source: &Wallet, receiver: &Wallet, context: bool) {
        let (_, state) = self.balance(source);
        let proof = transfer_split_proof_data(
            &state.available_balance.try_into().unwrap(),
            &state.decryptable_available_balance.try_into().unwrap(),
            TRANSFER,
            &source.elgamal,
            &source.aes,
            receiver.elgamal.pubkey(),
            None,
        )
        .unwrap();
        let validity = &proof.ciphertext_validity_proof_data_with_ciphertext;
        let accounts = context.then(|| {
            [
                self.verify_context(
                    "transfer/context/create+verify/equality",
                    &source.owner,
                    &proof.equality_proof_data,
                ),
                self.verify_context(
                    "transfer/context/create+verify/validity",
                    &source.owner,
                    &validity.proof_data,
                ),
                self.verify_context(
                    "transfer/context/create+verify/range",
                    &source.owner,
                    &proof.range_proof_data,
                ),
            ]
        });
        let instructions = ct::transfer(
            &token_id(),
            &source.token,
            &self.mint,
            &receiver.token,
            &source.aes.encrypt(DEPOSIT - TRANSFER).into(),
            &validity.ciphertext_lo,
            &validity.ciphertext_hi,
            &source.owner.pubkey(),
            &[],
            locate(
                accounts.as_ref().map(|addresses| &addresses[0]),
                1,
                &proof.equality_proof_data,
            ),
            locate(
                accounts.as_ref().map(|addresses| &addresses[1]),
                2,
                &validity.proof_data,
            ),
            locate(
                accounts.as_ref().map(|addresses| &addresses[2]),
                3,
                &proof.range_proof_data,
            ),
        )
        .unwrap();
        self.run(
            if context {
                "transfer/context/execute"
            } else {
                "transfer/inline/execute"
            },
            &source.owner,
            &[],
            &instructions,
        );
        if let Some([equality, validity, range]) = accounts {
            self.close_context("transfer/context/close/equality", &source.owner, equality);
            self.close_context("transfer/context/close/validity", &source.owner, validity);
            self.close_context("transfer/context/close/range", &source.owner, range);
        }
    }

    fn withdraw(&mut self, wallet: &Wallet, context: bool) {
        let (_, state) = self.balance(wallet);
        let proof = withdraw_proof_data(
            &state.available_balance.try_into().unwrap(),
            TRANSFER,
            WITHDRAW,
            &wallet.elgamal,
        )
        .unwrap();
        let accounts = context.then(|| {
            [
                self.verify_context(
                    "withdraw/context/create+verify/equality",
                    &wallet.owner,
                    &proof.equality_proof_data,
                ),
                self.verify_context(
                    "withdraw/context/create+verify/range",
                    &wallet.owner,
                    &proof.range_proof_data,
                ),
            ]
        });
        let instructions = ct::withdraw(
            &token_id(),
            &wallet.token,
            &self.mint,
            WITHDRAW,
            DECIMALS,
            &wallet.aes.encrypt(TRANSFER - WITHDRAW).into(),
            &wallet.owner.pubkey(),
            &[],
            locate(
                accounts.as_ref().map(|addresses| &addresses[0]),
                1,
                &proof.equality_proof_data,
            ),
            locate(
                accounts.as_ref().map(|addresses| &addresses[1]),
                2,
                &proof.range_proof_data,
            ),
        )
        .unwrap();
        self.run(
            if context {
                "withdraw/context/execute"
            } else {
                "withdraw/inline/execute"
            },
            &wallet.owner,
            &[],
            &instructions,
        );
        if let Some([equality, range]) = accounts {
            self.close_context("withdraw/context/close/equality", &wallet.owner, equality);
            self.close_context("withdraw/context/close/range", &wallet.owner, range);
        }
    }
}

fn inline<T>(offset: i8, proof: &T) -> ProofLocation<'_, T> {
    ProofLocation::InstructionOffset(NonZeroI8::new(offset).unwrap(), proof)
}

fn locate<'a, T>(address: Option<&'a Address>, offset: i8, proof: &'a T) -> ProofLocation<'a, T> {
    address.map_or_else(|| inline(offset, proof), ProofLocation::ContextStateAccount)
}

fn flow(program: &[u8], context: bool) {
    let mut svm = LiteSVM::new();
    svm.add_program(token_id(), program).unwrap();
    let mint = Keypair::new();
    let authority = Keypair::new();
    svm.airdrop(&authority.pubkey(), 100_000_000).unwrap();
    let mut fixture = Fixture {
        svm,
        mint: mint.pubkey(),
        transactions: 0,
    };
    let size = ExtensionType::try_calculate_account_len::<Mint>(&[
        ExtensionType::ConfidentialTransferMint,
    ])
    .unwrap();
    let create = fixture.allocate(&authority, mint.pubkey(), size, token_id());
    let confidential = ct::initialize_mint(
        &token_id(),
        &mint.pubkey(),
        Some(authority.pubkey()),
        true,
        None,
    )
    .unwrap();
    let initialize = token::initialize_mint2(
        &token_id(),
        &mint.pubkey(),
        &authority.pubkey(),
        None,
        DECIMALS,
    )
    .unwrap();
    println!("path={}", if context { "context-state" } else { "inline" });
    println!("transaction\tCU\tinstruction_data_B\tv1_transaction_B\tsignatures");
    fixture.run(
        "mint/create",
        &authority,
        &[&mint],
        &[create, confidential, initialize],
    );
    let source = fixture.wallet("sender");
    let receiver = fixture.wallet("receiver");
    let mint_to = token::mint_to_checked(
        &token_id(),
        &mint.pubkey(),
        &source.token,
        &authority.pubkey(),
        &[],
        DEPOSIT,
        DECIMALS,
    )
    .unwrap();
    fixture.run("mint/to-sender", &authority, &[], &[mint_to]);
    let deposit = ct::deposit(
        &token_id(),
        &source.token,
        &mint.pubkey(),
        DEPOSIT,
        DECIMALS,
        &source.owner.pubkey(),
        &[],
    )
    .unwrap();
    fixture.run("deposit", &source.owner, &[], &[deposit]);
    fixture.apply("apply/sender", &source, DEPOSIT);
    fixture.check_balance(&source, 0, DEPOSIT);
    let before_transfer = fixture.transactions;
    fixture.transfer(&source, &receiver, context);
    let transfer_transactions = fixture.transactions - before_transfer;
    fixture.check_balance(&source, 0, DEPOSIT - TRANSFER);
    fixture.apply("apply/receiver", &receiver, TRANSFER);
    fixture.check_balance(&receiver, 0, TRANSFER);
    let before_withdraw = fixture.transactions;
    fixture.withdraw(&receiver, context);
    let withdraw_transactions = fixture.transactions - before_withdraw;
    fixture.check_balance(&receiver, WITHDRAW, TRANSFER - WITHDRAW);
    let account = fixture.svm.get_account(&receiver.token).unwrap();
    let state = StateWithExtensions::<Account>::unpack(&account.data).unwrap();
    let extension_len = state
        .get_extension_bytes::<ConfidentialTransferAccount>()
        .unwrap()
        .len();
    println!(
        "confidential_token_account_B={} confidential_transfer_extension_tlv_value_B={extension_len}",
        account.data.len()
    );
    println!("transfer_transactions={transfer_transactions} withdraw_transactions={withdraw_transactions}");
}

#[test]
#[ignore = "run via scripts/check.sh token-2022-baseline to fetch the pinned program"]
fn token_2022_baseline() {
    use sha2::{Digest, Sha256};
    let program = fs::read(env::var_os("PEDX_TOKEN_2022_PROGRAM").unwrap()).unwrap();
    assert_eq!(format!("{:x}", Sha256::digest(&program)), TOKEN_SHA256);
    println!("spl-token-2022 11.1.0 sha256={TOKEN_SHA256}");
    println!("spl-token-2022-interface 3.1.0, proof-generation 0.6.1, proof-extraction 0.6.1, solana-zk-sdk 7.0.1");
    println!("LiteSVM 0.18.2 / Agave 4.3.2, v1 transactions");
    flow(&program, false);
    flow(&program, true);
}
