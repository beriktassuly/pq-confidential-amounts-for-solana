use super::fixture::{
    accept, chunk_ix, fold, instruction, meta, mode_ix, Decision, Fixture, Wallet, MINT,
};
use super::{negative::error, public_opening};
use bytemuck::{bytes_of, from_bytes};
use pedx_core::{
    crypto::Opening,
    error::PedxError,
    journal::{self, Domain, HashLog},
    points,
    wire::{self, ExcludedEntry, MintConfig, Withdraw},
};
use proptest::{prelude::*, test_runner::FileFailurePersistence};
use solana_instruction::Instruction;
use solana_signer::Signer;
use solana_zk_elgamal_proof_interface::instruction::ProofInstruction;

const USERS: usize = 3;
const INITIAL: u64 = 250;

#[derive(Clone)]
struct Credit {
    entry: ExcludedEntry,
    opening: Opening,
}

impl Credit {
    fn returned(&self, by: &Wallet, incarnation: [u8; 8]) -> Self {
        Self {
            entry: ExcludedEntry {
                kind: journal::RETURN_KIND,
                src: by.address.to_bytes(),
                src_inc: incarnation,
                rest: meta(&self.entry),
                ..self.entry
            },
            opening: self.opening.clone(),
        }
    }
}

#[derive(Clone)]
struct Balance {
    available: Opening,
    public: u64,
    pending: Vec<Credit>,
    sealed: Vec<Credit>,
    parked: Vec<Credit>,
    seq: u64,
    out: u64,
    bucket: u64,
    sealed_bucket: u64,
}

impl Balance {
    fn initial() -> Self {
        Self {
            available: public_opening(0),
            public: INITIAL,
            pending: vec![],
            sealed: vec![],
            parked: vec![],
            seq: 0,
            out: 0,
            bucket: 0,
            sealed_bucket: 0,
        }
    }
}

fn add(balance: &mut Opening, credit: &Opening) {
    balance.amount += credit.amount;
    balance.blinding = &balance.blinding + &credit.blinding;
}

fn aggregate(credits: &[Credit]) -> Opening {
    let mut opening = public_opening(0);
    for credit in credits {
        add(&mut opening, &credit.opening);
    }
    opening
}

fn digest(log: &[Credit], domain: Domain, wallet: &Wallet, inc: &[u8; 8], seq: u64) -> [u8; 32] {
    log.iter().fold(
        domain.genesis(wallet.address.as_array(), inc, seq),
        |prefix, c| domain.fold(&prefix, &c.entry.commitment, &meta(&c.entry)),
    )
}

fn assert_log(log: &HashLog, entries: &[Credit]) {
    assert_eq!(log.aggregate, aggregate(entries).commitment().to_bytes());
    assert_eq!(u64::from_le_bytes(log.count), entries.len() as u64);
}

fn check(vm: &Fixture, wallets: &[Wallet; USERS], model: &[Balance; USERS], mode: u8) {
    let config = vm.svm.get_account(&MINT).unwrap();
    assert_eq!(from_bytes::<MintConfig>(&config.data).mode, mode);
    let mut total = 0;
    for (wallet, expected) in wallets.iter().zip(model) {
        let account = vm.state(wallet);
        let actual = &account.state;
        assert_eq!(u64::from_le_bytes(account.public_balance), expected.public);
        assert_eq!(u64::from_le_bytes(actual.anchor_seq), expected.seq);
        assert_eq!(u64::from_le_bytes(actual.out_counter), expected.out);
        assert_eq!(
            u64::from_le_bytes(actual.pending.bucket_seq),
            expected.bucket
        );
        vm.assert_opening(wallet, &expected.available);
        assert!(
            u64::from_le_bytes(actual.pending.log.count) <= u64::from_le_bytes(actual.max_pending)
        );
        // This generator starts with capacity 64 and creates at most 48 records.
        assert_eq!(actual.return_overflow.count, [0; 8]);
        assert_eq!(actual.return_overflow.aggregate, points::IDENTITY);
        assert_eq!(
            actual.return_overflow.digest,
            Domain::Overflow.genesis(wallet.address.as_array(), &actual.incarnation, 0)
        );

        assert_log(&actual.pending.log, &expected.pending);
        assert_log(&actual.parked, &expected.parked);
        assert_eq!(
            actual.pending.log.digest,
            digest(
                &expected.pending,
                Domain::Pending,
                wallet,
                &actual.incarnation,
                expected.bucket
            )
        );
        assert_eq!(
            actual.parked.digest,
            digest(
                &expected.parked,
                Domain::Parked,
                wallet,
                &actual.incarnation,
                0
            )
        );
        assert_eq!(
            u64::from_le_bytes(actual.pending.return_count),
            expected
                .pending
                .iter()
                .filter(|c| c.entry.kind == journal::RETURN_KIND)
                .count() as u64
        );
        assert_eq!(
            u64::from_le_bytes(actual.cursor.remaining),
            expected.sealed.len() as u64
        );
        assert_eq!(
            actual.sealed.log.aggregate,
            aggregate(&expected.sealed).commitment().to_bytes()
        );
        if !expected.sealed.is_empty() {
            assert_eq!(
                u64::from_le_bytes(actual.sealed.bucket_seq),
                expected.sealed_bucket
            );
            assert_eq!(
                actual.cursor.target,
                digest(
                    &expected.sealed,
                    Domain::Pending,
                    wallet,
                    &actual.incarnation,
                    expected.sealed_bucket
                )
            );
        }

        // Every abstract value is tied to the actual on-chain commitment above.
        total += expected.public
            + expected.available.amount
            + aggregate(&expected.pending).amount
            + aggregate(&expected.sealed).amount
            + aggregate(&expected.parked).amount;
    }
    assert_eq!(total, INITIAL * USERS as u64);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ChunkFault {
    None,
    Prefix,
    Record,
    Order,
}

#[derive(Clone, Debug)]
enum Command {
    Deposit(u64),
    Pay {
        offset: usize,
        amount: u64,
        unreadable: bool,
    },
    Apply,
    Seal,
    Process {
        size: usize,
        bitmap: u8,
        fault: ChunkFault,
    },
    Withdraw(u64),
    Mode(u8),
}

fn commands() -> impl Strategy<Value = (usize, Command)> {
    let action = prop_oneof![
        3 => (1u64..30).prop_map(Command::Deposit),
        4 => (1..USERS, 1u64..30, any::<bool>()).prop_map(|(offset, amount, unreadable)| Command::Pay {offset, amount, unreadable}),
        3 => Just(Command::Apply),
        3 => Just(Command::Seal),
        4 => (1usize..=5, any::<u8>(), prop_oneof![
            5 => Just(ChunkFault::None),
            1 => Just(ChunkFault::Prefix),
            1 => Just(ChunkFault::Record),
            1 => Just(ChunkFault::Order),
        ]).prop_map(|(size, bitmap, fault)| Command::Process {size, bitmap, fault}),
        3 => (1u64..30).prop_map(Command::Withdraw),
        1 => (wire::ACTIVE..=wire::FROZEN).prop_map(Command::Mode),
    ];
    (0..USERS, action)
}

fn withdraw(vm: &Fixture, wallet: &Wallet, after: &Opening, amount: u64) -> Vec<Instruction> {
    let mut ix = instruction(
        wallet,
        wire::WITHDRAW,
        bytes_of(&Withdraw {
            expected_incarnation: vm.state(wallet).state.incarnation,
            amount: amount.to_le_bytes(),
            exp_available: after.commitment().to_bytes(),
            owner: vm.owner_write(wallet, after),
        }),
    );
    let commitment = after.commitment();
    if commitment.to_bytes() == pedx_core::points::IDENTITY {
        return vec![ix];
    }
    ix.accounts
        .push(solana_instruction::AccountMeta::new_readonly(
            solana_sdk_ids::sysvar::instructions::id(),
            false,
        ));
    let proof = wallet.keys.prove_range_u64(&[(after, 64)]).unwrap();
    vec![
        ProofInstruction::VerifyBatchedRangeProofU64.encode_verify_proof(None, &proof),
        ix,
    ]
}

fn step(
    vm: &mut Fixture,
    wallets: &[Wallet; USERS],
    model: &mut [Balance; USERS],
    mode: &mut u8,
    actor: usize,
    command: Command,
    replay: bool,
) {
    if let Command::Mode(next) = command {
        vm.svm.expire_blockhash();
        let tx = vm.transaction(&vm.authority, &[mode_ix(vm.authority.pubkey(), next)]);
        let result = vm.svm.send_transaction(tx).map_err(|failure| failure.err);
        if next < *mode {
            assert_eq!(result.unwrap_err(), error(0, PedxError::ModeRollback));
        } else {
            result.unwrap();
        }
        *mode = (*mode).max(next);
        check(vm, wallets, model, *mode);
        return;
    }
    let wallet = &wallets[actor];
    let inc = vm.state(wallet).state.incarnation;
    let current = &model[actor];
    let mut next = model.clone();
    let updated = &mut next[actor];
    let can_settle = *mode < wire::FROZEN;
    let (instructions, rejection) = match command {
        Command::Deposit(amount) => {
            let rejection = if *mode != wire::ACTIVE {
                Some(PedxError::ModeBlocked)
            } else if current.public < amount {
                Some(PedxError::PublicFunds)
            } else {
                None
            };
            if rejection.is_none() {
                let opening = public_opening(amount);
                updated.public -= amount;
                updated.pending.push(Credit {
                    entry: ExcludedEntry {
                        commitment: opening.commitment().to_bytes(),
                        kind: journal::DEPOSIT_KIND,
                        src: wallet.address.to_bytes(),
                        src_inc: inc,
                        rest: journal::deposit_rest(amount),
                    },
                    opening,
                });
            }
            (
                vec![instruction(wallet, wire::DEPOSIT, &amount.to_le_bytes())],
                rejection,
            )
        }
        Command::Pay {
            offset,
            amount,
            unreadable,
        } => {
            let recipient = (actor + offset) % USERS;
            let dst = &wallets[recipient];
            let mut plan = vm.transfer(
                wallet,
                dst,
                &current.available,
                amount.min(current.available.amount),
            );
            if unreadable {
                let mut envelope = plan.credit.envelope;
                envelope.ct.fill(0xa5);
                envelope.enc.fill(0x5a);
                assert!(dst
                    .keys
                    .receiver_key(plan.channel.version)
                    .open_credit(&plan.channel, &envelope)
                    .is_none());
                let transfer: &mut wire::Transfer =
                    bytemuck::from_bytes_mut(&mut plan.instructions[1].data[1..]);
                transfer.ct = envelope.ct;
                transfer.enc = envelope.enc;
                plan.entry.rest = journal::transfer_rest(
                    &plan.channel.version.to_le_bytes(),
                    &envelope.ct,
                    &envelope.enc,
                    &envelope.nonce,
                    &envelope.anchor,
                );
            } else {
                assert_eq!(
                    dst.keys
                        .receiver_key(plan.channel.version)
                        .open_credit(&plan.channel, &plan.credit.envelope)
                        .as_ref(),
                    Some(&plan.credit.opening)
                );
            }
            updated.available = plan.remaining;
            updated.seq += 1;
            updated.out += 1;
            let ordinary = model[recipient]
                .pending
                .iter()
                .filter(|c| c.entry.kind != journal::RETURN_KIND)
                .count();
            let rejection = if *mode != wire::ACTIVE {
                Some(PedxError::ModeBlocked)
            } else if ordinary >= 64 {
                Some(PedxError::PendingFull)
            } else {
                None
            };
            next[recipient].pending.push(Credit {
                entry: plan.entry,
                opening: plan.credit.opening,
            });
            (plan.instructions.into(), rejection)
        }
        Command::Apply => {
            add(&mut updated.available, &aggregate(&current.pending));
            updated.pending.clear();
            updated.bucket += 1;
            updated.seq += 1;
            (
                vec![vm.apply_ix(wallet, &updated.available)],
                (!can_settle).then_some(PedxError::ModeBlocked),
            )
        }
        Command::Seal => {
            updated.sealed = std::mem::take(&mut updated.pending);
            updated.sealed_bucket = updated.bucket;
            updated.bucket += 1;
            (
                vec![instruction(wallet, wire::SEAL, &[])],
                if !can_settle {
                    Some(PedxError::ModeBlocked)
                } else {
                    (!current.sealed.is_empty()).then_some(PedxError::SealedOccupied)
                },
            )
        }
        Command::Process {
            size,
            bitmap,
            fault,
        } => {
            let remaining = current.sealed.len().saturating_sub(size);
            updated.sealed.truncate(remaining);
            let mut prefix = journal::Domain::Pending.genesis(
                wallet.address.as_array(),
                &inc,
                current.sealed_bucket,
            );
            for credit in &current.sealed[..remaining] {
                prefix = fold(&prefix, &credit.entry);
            }
            if fault == ChunkFault::Prefix {
                prefix[0] ^= 1;
            }
            let mut decisions = Vec::new();
            let mut sources = Vec::new();
            let mut returns = Vec::new();
            let mut accepts = false;
            let mut forbidden = false;
            for (i, credit) in current.sealed[remaining..].iter().enumerate() {
                if bitmap & (1 << i) == 0 {
                    add(&mut updated.available, &credit.opening);
                    decisions.push(accept(&credit.entry));
                    accepts = true;
                } else {
                    decisions.push(Decision::Exclude(credit.entry));
                    match credit.entry.kind {
                        journal::DEPOSIT_KIND => forbidden = true,
                        journal::RETURN_KIND => updated.parked.push(credit.clone()),
                        journal::TRANSFER_KIND => {
                            let src = wallets
                                .iter()
                                .position(|w| w.address.as_array() == &credit.entry.src)
                                .unwrap();
                            if !sources.contains(&wallets[src].address) {
                                sources.push(wallets[src].address);
                            }
                            returns.push((src, credit.returned(wallet, inc)));
                        }
                        _ => unreachable!(),
                    }
                }
            }
            let nonempty = !decisions.is_empty();
            let mut corrupted = fault == ChunkFault::Prefix;
            if fault == ChunkFault::Record && nonempty {
                // Alter a claimed record while keeping its layout well formed.
                let mut record = current.sealed[remaining].entry;
                record.rest[0] ^= 1;
                decisions[0] = accept(&record);
                corrupted = true;
            }
            if fault == ChunkFault::Order && decisions.len() > 1 {
                let first = &current.sealed[remaining].entry;
                let last = &current.sealed.last().unwrap().entry;
                if bytes_of(first) != bytes_of(last) {
                    let end = decisions.len() - 1;
                    decisions.swap(0, end);
                    corrupted = true;
                }
            }
            if !nonempty {
                // Empty chunk, encoded to exercise the instruction rejection.
                prefix = [0; 32];
            }
            updated.seq += u64::from(accepts);
            let trailer = decisions
                .iter()
                .any(|entry| matches!(entry, Decision::Accept(_)))
                .then(|| wire::OwnerTrailer {
                    expected_incarnation: vm.state(wallet).state.incarnation,
                    exp_available: updated.available.commitment().to_bytes(),
                    owner: vm.owner_write(wallet, &updated.available),
                });
            let ix = chunk_ix(wallet, &prefix, &decisions, &sources, trailer);
            for (src, credit) in returns {
                next[src].pending.push(credit);
            }
            let rejection = if !nonempty {
                Some(PedxError::InvalidWire)
            } else if !can_settle {
                Some(PedxError::ModeBlocked)
            } else if corrupted {
                Some(PedxError::ChunkDigest)
            } else {
                forbidden.then_some(PedxError::DepositExclusion)
            };
            (vec![ix], rejection)
        }
        Command::Withdraw(amount) => {
            let amount = amount.min(current.available.amount);
            updated.available.amount -= amount;
            updated.public += amount;
            updated.seq += 1;
            (
                withdraw(vm, wallet, &updated.available, amount),
                if !can_settle {
                    Some(PedxError::ModeBlocked)
                } else {
                    (amount == 0).then_some(PedxError::ZeroWithdraw)
                },
            )
        }
        Command::Mode(_) => unreachable!(),
    };
    vm.svm.expire_blockhash();
    let tx = vm.transaction(&wallet.signer, &instructions);
    let result = vm.svm.send_transaction(tx.clone());
    match rejection {
        Some(reason) => {
            let index = u8::try_from(instructions.len() - 1).unwrap();
            assert_eq!(result.unwrap_err().err, error(index, reason), "{command:?}");
        }
        None => {
            result.unwrap();
            *model = next;
        }
    }
    check(vm, wallets, model, *mode);
    if rejection.is_none() && replay {
        let failure = vm.svm.send_transaction(tx).unwrap_err();
        assert_eq!(
            failure.err,
            solana_transaction_error::TransactionError::AlreadyProcessed
        );
        check(vm, wallets, model, *mode);
    }
}

proptest! {
    #![proptest_config(ProptestConfig {
        failure_persistence: Some(Box::new(FileFailurePersistence::Direct(concat!(
            env!("CARGO_MANIFEST_DIR"), "/proptest-regressions/state_machine.txt"
        )))),
        ..ProptestConfig::default()
    })]

    #[test]
    #[ignore = "requires the SBF program"]
    fn state_machine_preserves_value_and_owner_records(
        active in prop::collection::vec(commands(), 12..30),
        grace in prop::collection::vec(commands(), 3..12),
        frozen in prop::collection::vec(commands(), 2..7),
        replay_mask in any::<u64>(),
    ) {
        let mut vm = Fixture::new();
        let wallets = std::array::from_fn(|id| vm.wallet(40 + id as u8, INITIAL));
        let mut model = std::array::from_fn(|_| Balance::initial());
        let mut mode = wire::ACTIVE;
        check(&vm, &wallets, &model, mode);
        for (index, (actor, cmd)) in active.into_iter()
            .map(|(actor, cmd)| (actor, if matches!(cmd, Command::Mode(_)) { Command::Mode(wire::ACTIVE) } else {cmd}))
            .chain([(0, Command::Mode(wire::GRACE))])
            .chain(grace.into_iter().map(|(actor, cmd)| (actor, if let Command::Mode(m) = cmd {Command::Mode(m.min(wire::GRACE))} else {cmd})))
            .chain([(0, Command::Mode(wire::FROZEN))])
            .chain(frozen)
            .enumerate()
        {
            let replay = replay_mask & (1 << index) != 0;
            step(&mut vm, &wallets, &mut model, &mut mode, actor, cmd, replay);
        }
    }
}
