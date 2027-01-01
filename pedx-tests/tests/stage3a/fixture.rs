use bytemuck::{bytes_of, Pod, Zeroable};
use litesvm::{types::TransactionMetadata, LiteSVM};
use pedx_core::{
    crypto::{Channel, Opening, Payment, PreparedCredit, RootKeys},
    journal::{self, Domain},
    wire::{self, AcceptedEntry, Apply, ExcludedEntry, Init, MintConfig, MockAccount, OwnerWrite},
    Bytes32,
};
use solana_account::Account;
use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_message::{v1, VersionedMessage};
use solana_signer::Signer;
use solana_transaction::versioned::VersionedTransaction;
use solana_transaction_error::TransactionError;
use solana_zk_elgamal_proof_interface::instruction::ProofInstruction;
use std::path::Path;

pub const PEDX: Address = Address::new_from_array([9; 32]);
pub const MINT: Address = Address::new_from_array([11; 32]);

pub struct Wallet {
    pub address: Address,
    pub signer: Keypair,
    pub keys: RootKeys,
}

pub struct TransferPlan {
    pub instructions: [Instruction; 2],
    pub credit: PreparedCredit,
    pub entry: ExcludedEntry,
    pub remaining: Opening,
    pub channel: Channel,
}

pub enum Decision {
    Accept(AcceptedEntry),
    Exclude(ExcludedEntry),
}

pub fn meta(entry: &ExcludedEntry) -> Bytes32 {
    journal::meta(entry.kind, &entry.src, &entry.src_inc, &entry.rest)
}

pub fn accept(entry: &ExcludedEntry) -> Decision {
    Decision::Accept(AcceptedEntry {
        commitment: entry.commitment,
        meta: meta(entry),
    })
}

pub fn fold(prefix: &Bytes32, entry: &ExcludedEntry) -> Bytes32 {
    Domain::Pending.fold(prefix, &entry.commitment, &meta(entry))
}

pub struct Fixture {
    pub svm: LiteSVM,
    pub authority: Keypair,
}

impl Fixture {
    pub fn new() -> Self {
        let program =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../target/deploy/pedx_program.so");
        Self::from_program(&program)
    }

    pub fn from_program(program: &Path) -> Self {
        let mut svm = LiteSVM::new();
        svm.add_program_from_file(PEDX, program).unwrap();
        let authority = Keypair::new_from_array([6; 32]);
        svm.airdrop(&authority.pubkey(), 10_000_000).unwrap();
        let mut fixture = Self { svm, authority };
        fixture.store(
            MINT,
            &MintConfig {
                mode: wire::ACTIVE,
                authority: fixture.authority.pubkey().to_bytes(),
            },
        );
        fixture
    }

    pub fn store(&mut self, address: Address, value: &impl Pod) {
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

    pub fn wallet(&mut self, id: u8, balance: u64) -> Wallet {
        let (wallet, init) = self.uninitialized_wallet(id, balance);
        self.run(&wallet.signer, &[init]).unwrap();
        wallet
    }

    pub fn uninitialized_wallet(&mut self, id: u8, balance: u64) -> (Wallet, Instruction) {
        let wallet = Wallet {
            address: Address::new_from_array([id; 32]),
            signer: Keypair::new_from_array([id; 32]),
            keys: RootKeys::derive(&[id; 64]),
        };
        self.svm
            .airdrop(&wallet.signer.pubkey(), 10_000_000)
            .unwrap();
        self.store(
            wallet.address,
            &MockAccount {
                owner: wallet.signer.pubkey().to_bytes(),
                mint: MINT.to_bytes(),
                public_balance: balance.to_le_bytes(),
                ..MockAccount::zeroed()
            },
        );
        let init = Init {
            ek_hash: wallet.keys.receiver_key(1).fingerprint(),
            ek_version: 1u32.to_le_bytes(),
            max_pending: 64u64.to_le_bytes(),
        };
        let ix = instruction(&wallet, wire::INIT, bytes_of(&init));
        (wallet, ix)
    }

    pub fn state(&self, wallet: &Wallet) -> MockAccount {
        *bytemuck::from_bytes(
            &self.svm.get_account(&wallet.address).unwrap().data
                [..std::mem::size_of::<MockAccount>()],
        )
    }

    pub fn seed_pending(&mut self, wallet: &Wallet, entries: &[ExcludedEntry]) -> Bytes32 {
        // Install authenticated prestate for isolated journal-route tests.
        let mut account = self.state(wallet);
        let pending = &mut account.state.pending;
        assert_eq!(pending.log.count, [0; 8]);
        let prefix = pending.log.digest;
        for entry in entries {
            pending
                .log
                .append(Domain::Pending, entry.commitment, meta(entry))
                .unwrap();
        }
        pending.return_count = (entries
            .iter()
            .filter(|entry| entry.kind == journal::RETURN_KIND)
            .count() as u64)
            .to_le_bytes();
        self.store(wallet.address, &account);
        prefix
    }

    pub fn owner_write(&self, wallet: &Wallet, opening: &Opening) -> OwnerWrite {
        let state = self.state(wallet).state;
        wallet
            .keys
            .owner_write(
                MINT.as_array(),
                wallet.address.as_array(),
                &state.incarnation,
                u64::from_le_bytes(state.anchor_seq),
                opening,
            )
            .unwrap()
    }

    pub fn assert_opening(&self, wallet: &Wallet, opening: &Opening) {
        let state = self.state(wallet).state;
        let seq = u64::from_le_bytes(state.anchor_seq);
        assert_eq!(state.available, opening.commitment().to_bytes());
        assert_eq!(
            wallet
                .keys
                .recover_balance(MINT.as_array(), wallet.address.as_array(), &state)
                .as_ref(),
            Some(opening),
        );
        assert_eq!(
            wallet
                .keys
                .open_balance(
                    MINT.as_array(),
                    wallet.address.as_array(),
                    &state.incarnation,
                    seq,
                    &state.available,
                    &state.ae
                )
                .as_ref(),
            Some(opening),
        );
        assert_eq!(
            state.anchor,
            wallet.keys.balance_anchor(
                MINT.as_array(),
                wallet.address.as_array(),
                &state.incarnation,
                seq,
                opening
            )
        );
    }

    pub fn apply_ix(&self, wallet: &Wallet, opening: &Opening) -> Instruction {
        let pending = self.state(wallet).state.pending.log;
        let apply = Apply {
            expected_incarnation: self.state(wallet).state.incarnation,
            count: pending.count,
            digest: pending.digest,
            exp_available: opening.commitment().to_bytes(),
            owner: self.owner_write(wallet, opening),
        };
        instruction(wallet, wire::APPLY, bytes_of(&apply))
    }

    pub fn transaction(
        &self,
        signer: &Keypair,
        instructions: &[Instruction],
    ) -> VersionedTransaction {
        let config = v1::TransactionConfig {
            compute_unit_limit: Some(450_000),
            loaded_accounts_data_size_limit: Some(1_000_000),
            ..v1::TransactionConfig::empty()
        };
        let message = v1::Message::try_compile_with_config(
            &signer.pubkey(),
            instructions,
            self.svm.latest_blockhash(),
            config,
        )
        .unwrap();
        VersionedTransaction::try_new(VersionedMessage::V1(message), &[signer]).unwrap()
    }

    pub fn run(
        &mut self,
        signer: &Keypair,
        instructions: &[Instruction],
    ) -> Result<TransactionMetadata, TransactionError> {
        self.svm.expire_blockhash();
        let tx = self.transaction(signer, instructions);
        self.svm.send_transaction(tx).map_err(|failure| failure.err)
    }

    pub fn apply(&mut self, wallet: &Wallet, opening: &Opening) {
        self.run(&wallet.signer, &[self.apply_ix(wallet, opening)])
            .unwrap();
        self.assert_opening(wallet, opening);
    }

    pub fn set_mode(&mut self, mode: u8) {
        self.svm.expire_blockhash();
        let tx = self.transaction(&self.authority, &[mode_ix(self.authority.pubkey(), mode)]);
        self.svm.send_transaction(tx).unwrap();
    }

    pub fn transfer(
        &self,
        src: &Wallet,
        dst: &Wallet,
        available: &Opening,
        amount: u64,
    ) -> TransferPlan {
        let state = self.state(src).state;
        let available_commitment = available.commitment();
        assert_eq!(state.available, available_commitment.to_bytes());
        let channel = Channel {
            mint: MINT.to_bytes(),
            src: src.address.to_bytes(),
            dst: dst.address.to_bytes(),
            version: 1,
        };
        let dst_key = dst.keys.receiver_key(channel.version);
        let credit = src
            .keys
            .encrypt_registered_credit(
                &Payment {
                    channel: &channel,
                    receiver_key: &dst_key.public_key(),
                    ek_hash: self.state(dst).state.ek_hash,
                    available: &available_commitment,
                    amount,
                    out_counter: u64::from_le_bytes(state.out_counter),
                },
                dst.address.as_array(),
                &self.state(dst),
            )
            .unwrap();
        let remaining = Opening {
            amount: available.amount.checked_sub(amount).unwrap(),
            blinding: &available.blinding - &credit.opening.blinding,
        };
        let proof = src.keys.prove_transfer(&remaining, &credit).unwrap();
        let verify =
            ProofInstruction::VerifyBatchedRangeProofU128.encode_verify_proof(None, &proof);
        let envelope = &credit.envelope;
        let payload = wire::Transfer {
            commitment: envelope.commitment,
            ek_version: channel.version.to_le_bytes(),
            src_inc: state.incarnation,
            ct: envelope.ct,
            enc: envelope.enc,
            nonce: envelope.nonce,
            credit_anchor: envelope.anchor,
            owner: self.owner_write(src, &remaining),
        };
        let entry = ExcludedEntry {
            commitment: envelope.commitment,
            kind: journal::TRANSFER_KIND,
            src: src.address.to_bytes(),
            src_inc: state.incarnation,
            rest: journal::transfer_rest(
                &payload.ek_version,
                &envelope.ct,
                &envelope.enc,
                &envelope.nonce,
                &envelope.anchor,
            ),
        };
        let mut transfer = instruction(src, wire::TRANSFER, bytes_of(&payload));
        transfer
            .accounts
            .insert(1, AccountMeta::new(dst.address, false));
        transfer.accounts.push(AccountMeta::new_readonly(
            solana_sdk_ids::sysvar::instructions::id(),
            false,
        ));
        TransferPlan {
            instructions: [verify, transfer],
            credit,
            entry,
            remaining,
            channel,
        }
    }
}

pub fn instruction(wallet: &Wallet, op: u8, payload: &[u8]) -> Instruction {
    let mut data = vec![op];
    data.extend_from_slice(payload);
    Instruction {
        program_id: PEDX,
        accounts: vec![
            AccountMeta::new(wallet.address, false),
            AccountMeta::new_readonly(wallet.signer.pubkey(), true),
            AccountMeta::new_readonly(MINT, false),
        ],
        data,
    }
}

pub fn mode_ix(signer: Address, mode: u8) -> Instruction {
    Instruction {
        program_id: PEDX,
        accounts: vec![
            AccountMeta::new(MINT, false),
            AccountMeta::new_readonly(signer, true),
        ],
        data: vec![wire::SET_MODE, mode],
    }
}

pub fn chunk_ix(
    wallet: &Wallet,
    prefix: &Bytes32,
    entries: &[Decision],
    sources: &[Address],
    trailer: Option<wire::OwnerTrailer>,
) -> Instruction {
    assert_eq!(
        trailer.is_some(),
        entries
            .iter()
            .any(|entry| matches!(entry, Decision::Accept(_))),
    );
    let count = u8::try_from(entries.len()).unwrap();
    let mut payload = prefix.to_vec();
    payload.push(count);
    let bitmap = payload.len();
    payload.resize(bitmap + entries.len().div_ceil(8), 0);
    for (i, entry) in entries.iter().enumerate() {
        match entry {
            Decision::Accept(entry) => payload.extend_from_slice(bytes_of(entry)),
            Decision::Exclude(entry) => {
                payload[bitmap + i / 8] |= 1 << (i % 8);
                payload.extend_from_slice(bytes_of(entry));
            }
        }
    }
    if let Some(trailer) = trailer {
        payload.extend_from_slice(bytes_of(&trailer));
    }
    let mut ix = instruction(wallet, wire::PROCESS, &payload);
    ix.accounts.extend(
        sources
            .iter()
            .map(|address| AccountMeta::new(*address, false)),
    );
    ix
}
