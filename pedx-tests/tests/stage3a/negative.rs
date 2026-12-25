use super::{
    fixture::{accept, chunk_ix, instruction, meta, mode_ix, Decision, Fixture, Wallet},
    fund,
    measurements::{assert_baseline, assert_baselines, measure, measure_result},
    public_opening,
};
use bytemuck::{bytes_of, Zeroable};
use pedx_core::{
    crypto::Opening,
    error::PedxError,
    journal::{self, Domain},
    points,
    wire::{self, ExcludedEntry, Init, OwnerWrite, Withdraw},
    Bytes32,
};
use solana_account::Account;
use solana_instruction::{error::InstructionError, AccountMeta, Instruction};
use solana_signer::Signer;
use solana_transaction_error::TransactionError;
use solana_zk_elgamal_proof_interface::instruction::ProofInstruction;

pub(super) fn error(index: u8, reason: PedxError) -> TransactionError {
    TransactionError::InstructionError(index, InstructionError::Custom(reason.code()))
}

fn entry(vm: &Fixture, source: &Wallet, kind: u8) -> ExcludedEntry {
    ExcludedEntry {
        commitment: points::public_commitment(9).unwrap(),
        kind,
        src: source.address.to_bytes(),
        src_inc: vm.state(source).state.incarnation,
        rest: [47; 32],
    }
}

fn seal(vm: &mut Fixture, dst: &Wallet, entries: &[ExcludedEntry]) -> Bytes32 {
    let prefix = vm.seed_pending(dst, entries);
    vm.run(&dst.signer, &[instruction(dst, wire::SEAL, &[])])
        .unwrap();
    prefix
}

#[test]
#[ignore = "requires the SBF program"]
fn s13_rejects_unauthenticated_suffix_atomically() {
    let mut vm = Fixture::new();
    let src = vm.wallet(20, 0);
    let dst = vm.wallet(21, 0);
    let original = entry(&vm, &src, journal::TRANSFER_KIND);
    let prefix = seal(&mut vm, &dst, &[original]);
    let before = [vm.state(&src), vm.state(&dst)];
    let mut unrelated = original;
    unrelated.rest[0] ^= 1;
    let ix = chunk_ix(
        &dst,
        &prefix,
        &[Decision::Exclude(unrelated)],
        &[src.address],
        None,
    );
    assert_eq!(
        vm.run(&dst.signer, &[ix]).unwrap_err(),
        error(0, PedxError::ChunkDigest)
    );
    assert_eq!(
        bytes_of(&[vm.state(&src), vm.state(&dst)]),
        bytes_of(&before)
    );
}

#[test]
#[ignore = "requires the SBF program"]
fn s14_requires_writable_source() {
    let mut vm = Fixture::new();
    let src = vm.wallet(20, 0);
    let dst = vm.wallet(21, 0);
    let record = entry(&vm, &src, journal::TRANSFER_KIND);
    let prefix = seal(&mut vm, &dst, &[record]);
    let before = [vm.state(&src), vm.state(&dst)];
    let entries = [Decision::Exclude(record)];
    let absent = chunk_ix(&dst, &prefix, &entries, &[], None);
    assert_eq!(
        vm.run(&dst.signer, &[absent]).unwrap_err(),
        error(0, PedxError::MissingReturnSource)
    );
    let mut readonly = chunk_ix(&dst, &prefix, &entries, &[src.address], None);
    readonly.accounts.last_mut().unwrap().is_writable = false;
    assert_eq!(
        vm.run(&dst.signer, &[readonly]).unwrap_err(),
        error(0, PedxError::ReturnSourceReadOnly)
    );
    assert_eq!(
        bytes_of(&[vm.state(&src), vm.state(&dst)]),
        bytes_of(&before)
    );
}

#[test]
#[ignore = "requires the SBF program"]
fn closed_or_recreated_source_parks_credit() {
    let mut rows = Vec::new();
    for recreate in [false, true] {
        let mut vm = Fixture::new();
        let src = vm.wallet(20, 0);
        let dst = vm.wallet(21, 0);
        let record = entry(&vm, &src, journal::TRANSFER_KIND);
        let prefix = seal(&mut vm, &dst, &[record]);
        vm.svm.set_account(src.address, Account::default()).unwrap();
        if recreate {
            vm.svm.warp_to_slot(42);
            vm.wallet(20, 0);
            assert_ne!(vm.state(&src).state.incarnation, record.src_inc);
        }
        let before = vm.state(&dst).state;
        let ix = chunk_ix(
            &dst,
            &prefix,
            &[Decision::Exclude(record)],
            &[src.address],
            None,
        );
        let stats = measure(&mut vm, &dst.signer, &[ix]);
        let case = if recreate {
            "process_park_recreated"
        } else {
            "process_park_closed"
        };
        rows.push((case, stats));
        assert_parked(&vm, &dst, &before, &record);
        if recreate {
            assert_eq!(vm.state(&src).state.pending.log.count, [0; 8]);
        }
    }
    assert_baselines(&rows);
}

#[test]
#[ignore = "requires the SBF program"]
fn deposit_cannot_be_excluded() {
    let mut vm = Fixture::new();
    let dst = vm.wallet(21, 9);
    let mut record = entry(&vm, &dst, journal::DEPOSIT_KIND);
    record.rest = journal::deposit_rest(9);
    let prefix = vm.state(&dst).state.pending.log.digest;
    vm.run(
        &dst.signer,
        &[instruction(&dst, wire::DEPOSIT, &9u64.to_le_bytes())],
    )
    .unwrap();
    vm.run(&dst.signer, &[instruction(&dst, wire::SEAL, &[])])
        .unwrap();
    let before = vm.state(&dst);
    let ix = chunk_ix(&dst, &prefix, &[Decision::Exclude(record)], &[], None);
    let (stats, result) = measure_result(&mut vm, &dst.signer, &[ix]);
    assert_eq!(result.unwrap_err(), error(0, PedxError::DepositExclusion));
    assert_baseline("process_reject_deposit", stats);
    assert_eq!(bytes_of(&vm.state(&dst)), bytes_of(&before));
}

#[test]
#[ignore = "requires the SBF program"]
fn excluded_return_parks_without_forwarding() {
    let mut vm = Fixture::new();
    let src = vm.wallet(20, 0);
    let dst = vm.wallet(21, 0);
    let record = entry(&vm, &src, journal::RETURN_KIND);
    let prefix = seal(&mut vm, &dst, &[record]);
    let before = vm.state(&dst).state;
    let source_before = vm.state(&src);
    let ix = chunk_ix(&dst, &prefix, &[Decision::Exclude(record)], &[], None);
    let stats = measure(&mut vm, &dst.signer, &[ix]);
    assert_baseline("process_park_return", stats);
    assert_parked(&vm, &dst, &before, &record);
    assert_eq!(bytes_of(&vm.state(&src)), bytes_of(&source_before));
}

fn assert_parked(vm: &Fixture, dst: &Wallet, before: &wire::AccountState, record: &ExcludedEntry) {
    let state = vm.state(dst).state;
    assert_eq!(state.parked.aggregate, record.commitment);
    assert_eq!(state.parked.count, 1u64.to_le_bytes());
    assert_eq!(
        state.parked.digest,
        Domain::Parked.fold(&before.parked.digest, &record.commitment, &meta(record))
    );
    assert_eq!(
        (state.available, state.anchor_seq),
        (before.available, before.anchor_seq)
    );
    assert_eq!(state.cursor.remaining, [0; 8]);
}

#[test]
#[ignore = "requires the SBF program"]
fn mint_modes_require_authority_and_move_forward() {
    let mut vm = Fixture::new();
    let src = vm.wallet(20, 15);
    let dst = vm.wallet(21, 0);
    let initial = fund(&mut vm, &src, 15);
    let plan = vm.transfer(&src, &dst, &initial, 5);
    let set = mode_ix(src.signer.pubkey(), wire::GRACE);
    assert_eq!(
        vm.run(&src.signer, &[set]).unwrap_err(),
        error(0, PedxError::WrongAuthority)
    );
    vm.set_mode(wire::GRACE);
    assert_eq!(
        vm.run(
            &src.signer,
            &[instruction(&src, wire::DEPOSIT, &1u64.to_le_bytes())]
        )
        .unwrap_err(),
        error(0, PedxError::ModeBlocked),
    );
    assert_eq!(
        vm.run(&src.signer, &plan.instructions).unwrap_err(),
        error(1, PedxError::ModeBlocked)
    );
    let withdraw = Withdraw {
        expected_incarnation: vm.state(&src).state.incarnation,
        amount: 15u64.to_le_bytes(),
        exp_available: points::IDENTITY,
        owner: vm.owner_write(&src, &super::public_opening(0)),
    };
    vm.run(
        &src.signer,
        &[instruction(&src, wire::WITHDRAW, bytes_of(&withdraw))],
    )
    .unwrap();
    assert_eq!(vm.state(&src).public_balance, 15u64.to_le_bytes());
    vm.set_mode(wire::FROZEN);

    let frozen = [
        instruction(&dst, wire::INIT, bytes_of(&Init::zeroed())),
        instruction(&dst, wire::DEPOSIT, &1u64.to_le_bytes()),
        vm.apply_ix(&dst, &super::public_opening(0)),
        instruction(&dst, wire::SEAL, &[]),
        chunk_ix(
            &dst,
            &[0; 32],
            &[accept(&plan.entry)],
            &[],
            Some(wire::OwnerTrailer::zeroed()),
        ),
        instruction(&dst, wire::WITHDRAW, bytes_of(&withdraw)),
        instruction(
            &dst,
            wire::REQUEUE_RETURN,
            bytes_of(&wire::RequeueReturn::zeroed()),
        ),
    ];
    let before = vm.state(&dst);
    for ix in frozen {
        assert_eq!(
            vm.run(&dst.signer, &[ix]).unwrap_err(),
            error(0, PedxError::ModeBlocked)
        );
    }
    assert_eq!(
        vm.run(&src.signer, &plan.instructions).unwrap_err(),
        error(1, PedxError::ModeBlocked)
    );
    assert_eq!(bytes_of(&vm.state(&dst)), bytes_of(&before));
    let backwards = vm.transaction(
        &vm.authority,
        &[mode_ix(vm.authority.pubkey(), wire::GRACE)],
    );
    assert_eq!(
        vm.svm.send_transaction(backwards).unwrap_err().err,
        error(0, PedxError::ModeRollback)
    );
}

#[test]
#[ignore = "requires the SBF program"]
fn stale_owner_sequence_has_its_own_error() {
    let mut vm = Fixture::new();
    let wallet = vm.wallet(20, 0);
    let opening = super::public_opening(0);
    let stale_owner = vm.owner_write(&wallet, &opening);
    vm.apply(&wallet, &opening);
    let before = vm.state(&wallet);
    let mut update = vm.apply_ix(&wallet, &opening);
    bytemuck::from_bytes_mut::<wire::Apply>(&mut update.data[1..]).owner = stale_owner;
    assert_eq!(
        vm.run(&wallet.signer, &[update]).unwrap_err(),
        error(0, PedxError::OwnerSeq)
    );
    assert_eq!(bytes_of(&vm.state(&wallet)), bytes_of(&before));
}

#[test]
#[ignore = "requires the SBF program"]
fn initial_record_recovers_and_rejects_mixed_snapshots() {
    let mut vm = Fixture::new();
    let wallet = vm.wallet(20, 0);
    let state = vm.state(&wallet).state;
    let restored = pedx_core::crypto::RootKeys::derive(&[20; 64]);
    let recover = |snapshot: &wire::AccountState| {
        restored.recover_balance(
            super::fixture::MINT.as_array(),
            wallet.address.as_array(),
            snapshot,
        )
    };
    assert_eq!(state.anchor_seq, [0; 8]);
    assert_eq!(recover(&state), Some(public_opening(0)));
    let mut bad = state;
    bad.incarnation[0] ^= 1;
    assert_eq!(recover(&bad), None);
    bad = state;
    bad.ae[0] ^= 1;
    assert_eq!(recover(&bad), None);
    bad = state;
    bad.available = points::public_commitment(1).unwrap();
    assert_eq!(recover(&bad), None);
    bad = state;
    bad.anchor[0] ^= 1;
    assert_eq!(recover(&bad), None);
    vm.apply(&wallet, &public_opening(0));
    let mut stale = vm.state(&wallet).state;
    assert_eq!(recover(&stale), Some(public_opening(0)));
    stale.anchor = state.anchor;
    assert_eq!(recover(&stale), None);
}

#[test]
#[ignore = "requires the SBF program"]
fn apply_and_accept_require_current_incarnation() {
    let mut vm = Fixture::new();
    let dst = vm.wallet(20, 0);
    let src = vm.wallet(21, 0);
    let before = vm.state(&dst);
    let mut wrong = before.state.incarnation;
    wrong[0] ^= 1;
    let mut update = vm.apply_ix(&dst, &public_opening(0));
    bytemuck::from_bytes_mut::<wire::Apply>(&mut update.data[1..]).expected_incarnation = wrong;
    assert_eq!(
        vm.run(&dst.signer, &[update]).unwrap_err(),
        error(0, PedxError::OwnerIncarnation)
    );
    assert_eq!(bytes_of(&vm.state(&dst)), bytes_of(&before));
    let original = entry(&vm, &src, journal::TRANSFER_KIND);
    let prefix = seal(&mut vm, &dst, &[original]);
    let before = vm.state(&dst);
    let trailer = wire::OwnerTrailer {
        exp_available: original.commitment,
        owner: vm.owner_write(&dst, &public_opening(9)),
        expected_incarnation: wrong,
    };
    let ix = chunk_ix(&dst, &prefix, &[accept(&original)], &[], Some(trailer));
    assert_eq!(
        vm.run(&dst.signer, &[ix]).unwrap_err(),
        error(0, PedxError::OwnerIncarnation)
    );
    assert_eq!(bytes_of(&vm.state(&dst)), bytes_of(&before));
}

#[test]
#[ignore = "requires the SBF program"]
fn withdrawal_signed_before_recreation_cannot_update_the_new_record() {
    let mut vm = Fixture::new();
    let original = vm.wallet(20, 10);
    fund(&mut vm, &original, 10);
    let old = vm.state(&original).state;
    let withdraw = Withdraw {
        amount: 10u64.to_le_bytes(),
        exp_available: points::IDENTITY,
        owner: vm.owner_write(&original, &public_opening(0)),
        expected_incarnation: old.incarnation,
    };
    let ix = instruction(&original, wire::WITHDRAW, bytes_of(&withdraw));
    let signed = vm.transaction(&original.signer, &[ix]);
    // Build the replacement through Init and Apply in a separate fixture.
    // Fixture::run expires the preceding blockhash, which would otherwise
    // reject the old signature before it reaches the program.
    let mut replacement = Fixture::new();
    replacement.svm.warp_to_slot(42);
    let recreated = replacement.wallet(20, 10);
    replacement.assert_opening(&recreated, &public_opening(0));
    fund(&mut replacement, &recreated, 10);
    let before = replacement.state(&recreated);
    vm.svm.warp_to_slot(42);
    vm.store(original.address, &before);
    assert_ne!(before.state.incarnation, old.incarnation);
    assert_eq!(before.state.available, old.available);
    assert_eq!(before.state.anchor_seq, old.anchor_seq);
    assert_eq!(
        vm.svm.send_transaction(signed).unwrap_err().err,
        error(0, PedxError::OwnerIncarnation)
    );
    assert_eq!(bytes_of(&vm.state(&recreated)), bytes_of(&before));
}

#[test]
#[ignore = "requires the SBF program"]
fn live_return_when_full_survives_until_owner_requeues() {
    let mut vm = Fixture::new();
    let (src, mut init) = vm.uninitialized_wallet(20, 10);
    bytemuck::from_bytes_mut::<Init>(&mut init.data[1..]).max_pending = 1u64.to_le_bytes();
    vm.run(&src.signer, &[init]).unwrap();
    let dst = vm.wallet(21, 0);
    let deposit = instruction(&src, wire::DEPOSIT, &1u64.to_le_bytes());
    vm.run(&src.signer, std::slice::from_ref(&deposit)).unwrap();
    let original = entry(&vm, &src, journal::TRANSFER_KIND);
    let prefix = seal(&mut vm, &dst, &[original]);
    let old = vm.state(&src).state;
    let dst_inc = vm.state(&dst).state.incarnation;
    let ix = chunk_ix(
        &dst,
        &prefix,
        &[Decision::Exclude(original)],
        &[src.address],
        None,
    );
    let push = measure(&mut vm, &dst.signer, &[ix]);
    let item = wire::RequeueReturn {
        expected_incarnation: old.incarnation,
        prefix: old.return_overflow.digest,
        commitment: original.commitment,
        meta: journal::meta(
            journal::RETURN_KIND,
            dst.address.as_array(),
            &dst_inc,
            &meta(&original),
        ),
    };
    let pushed = vm.state(&src);
    let log = pushed.state.return_overflow;
    assert_eq!(log.count, 1u64.to_le_bytes());
    assert_eq!(log.aggregate, original.commitment);
    assert_eq!(
        log.digest,
        Domain::Overflow.fold(&item.prefix, &item.commitment, &item.meta)
    );
    assert_eq!(bytes_of(&pushed.state.pending), bytes_of(&old.pending));
    assert_eq!(vm.state(&dst).state.parked.count, [0; 8]);
    let requeue = instruction(&src, wire::REQUEUE_RETURN, bytes_of(&item));
    assert_eq!(
        vm.run(&src.signer, std::slice::from_ref(&requeue))
            .unwrap_err(),
        error(0, PedxError::PendingFull)
    );
    assert_eq!(bytes_of(&vm.state(&src)), bytes_of(&pushed));
    vm.set_mode(wire::GRACE);
    vm.apply(&src, &public_opening(1));
    let mut corrupt = item;
    corrupt.meta[0] ^= 1;
    let wrong = instruction(&src, wire::REQUEUE_RETURN, bytes_of(&corrupt));
    assert_eq!(
        vm.run(&src.signer, &[wrong]).unwrap_err(),
        error(0, PedxError::OverflowDigest)
    );
    let pop = measure(&mut vm, &src.signer, std::slice::from_ref(&requeue));
    let after = vm.state(&src).state;
    assert_eq!(
        bytes_of(&after.return_overflow),
        bytes_of(&old.return_overflow)
    );
    assert_eq!(after.pending.log.count, 1u64.to_le_bytes());
    assert_eq!(after.pending.return_count, 1u64.to_le_bytes());
    assert_eq!(after.pending.log.aggregate, original.commitment);
    vm.assert_opening(&src, &public_opening(1));
    assert_eq!(
        vm.run(&src.signer, &[requeue]).unwrap_err(),
        error(0, PedxError::OverflowEmpty)
    );
    vm.apply(&src, &public_opening(10));
    assert_baselines(&[("process_overflow_live_one", push), ("requeue_return", pop)]);
}

#[test]
#[ignore = "requires the SBF program"]
fn pending_capacity_has_its_own_error() {
    let mut vm = Fixture::new();
    let (wallet, mut init) = vm.uninitialized_wallet(20, 10);
    bytemuck::from_bytes_mut::<wire::Init>(&mut init.data[1..]).max_pending = 1u64.to_le_bytes();
    vm.run(&wallet.signer, &[init]).unwrap();
    let deposit = instruction(&wallet, wire::DEPOSIT, &1u64.to_le_bytes());
    vm.run(&wallet.signer, std::slice::from_ref(&deposit))
        .unwrap();
    let before = vm.state(&wallet);
    assert_eq!(
        vm.run(&wallet.signer, &[deposit]).unwrap_err(),
        error(0, PedxError::PendingFull)
    );
    assert_eq!(bytes_of(&vm.state(&wallet)), bytes_of(&before));
}

#[test]
#[ignore = "requires the SBF program"]
fn transfer_rejects_missing_or_unlinked_range_proof() {
    let mut vm = Fixture::new();
    let src = vm.wallet(20, 32);
    let dst = vm.wallet(21, 0);
    let opening = fund(&mut vm, &src, 32);
    let first = vm.transfer(&src, &dst, &opening, 4);
    let other = vm.transfer(&src, &dst, &opening, 5);
    let before = [vm.state(&src), vm.state(&dst)];
    assert_eq!(
        vm.run(&src.signer, &first.instructions[1..]).unwrap_err(),
        error(0, PedxError::RangeProofUnavailable)
    );
    assert_eq!(
        vm.run(
            &src.signer,
            &[other.instructions[0].clone(), first.instructions[1].clone()]
        )
        .unwrap_err(),
        error(1, PedxError::RangeContextMismatch)
    );
    assert_eq!(
        bytes_of(&[vm.state(&src), vm.state(&dst)]),
        bytes_of(&before)
    );
}

fn bare_transfer(src: &Wallet, dst: &Wallet, payload: &wire::Transfer) -> Instruction {
    let mut ix = instruction(src, wire::TRANSFER, bytes_of(payload));
    ix.accounts.insert(1, AccountMeta::new(dst.address, false));
    ix.accounts.push(AccountMeta::new_readonly(
        solana_sdk_ids::sysvar::instructions::id(),
        false,
    ));
    ix
}

#[test]
#[ignore = "requires the SBF program"]
fn transfer_rejects_identity_remainder_and_invalid_point() {
    let mut vm = Fixture::new();
    let src = vm.wallet(20, 32);
    let dst = vm.wallet(21, 0);
    fund(&mut vm, &src, 32);
    let state = vm.state(&src).state;
    let before = [vm.state(&src), vm.state(&dst)];
    let owner = OwnerWrite {
        expected_seq: state.anchor_seq,
        ..OwnerWrite::zeroed()
    };
    for (commitment, reason) in [
        // The whole balance as the credit leaves the identity as remainder.
        (state.available, PedxError::IdentityRemainder),
        // 32 bytes of 0xff are not a canonical Ristretto encoding.
        ([0xff; 32], PedxError::InvalidTransferPoint),
    ] {
        let payload = wire::Transfer {
            commitment,
            owner,
            ..wire::Transfer::zeroed()
        };
        assert_eq!(
            vm.run(&src.signer, &[bare_transfer(&src, &dst, &payload)])
                .unwrap_err(),
            error(0, reason)
        );
    }
    assert_eq!(
        bytes_of(&[vm.state(&src), vm.state(&dst)]),
        bytes_of(&before)
    );
}

#[test]
#[ignore = "requires the SBF program"]
fn transfer_rejects_mismatched_recipient() {
    let mut vm = Fixture::new();
    let src = vm.wallet(20, 32);
    let dst = vm.wallet(21, 0);
    let opening = fund(&mut vm, &src, 32);

    // A key version other than the receiver's.
    let mut plan = vm.transfer(&src, &dst, &opening, 4);
    bytemuck::from_bytes_mut::<wire::Transfer>(&mut plan.instructions[1].data[1..]).ek_version =
        2u32.to_le_bytes();
    let before = [vm.state(&src), vm.state(&dst)];
    assert_eq!(
        vm.run(&src.signer, &plan.instructions).unwrap_err(),
        error(1, PedxError::RecipientMismatch)
    );
    assert_eq!(
        bytes_of(&[vm.state(&src), vm.state(&dst)]),
        bytes_of(&before)
    );

    // A receiver that belongs to another mint.
    let plan = vm.transfer(&src, &dst, &opening, 4);
    let mut foreign = vm.state(&dst);
    foreign.mint = [12; 32];
    vm.store(dst.address, &foreign);
    let before = [vm.state(&src), vm.state(&dst)];
    assert_eq!(
        vm.run(&src.signer, &plan.instructions).unwrap_err(),
        error(1, PedxError::RecipientMismatch)
    );
    assert_eq!(
        bytes_of(&[vm.state(&src), vm.state(&dst)]),
        bytes_of(&before)
    );
}

#[test]
#[ignore = "requires the SBF program"]
fn transfer_requires_the_source_incarnation() {
    let mut vm = Fixture::new();
    let src = vm.wallet(20, 32);
    let dst = vm.wallet(21, 0);
    let opening = fund(&mut vm, &src, 32);
    let mut plan = vm.transfer(&src, &dst, &opening, 4);
    bytemuck::from_bytes_mut::<wire::Transfer>(&mut plan.instructions[1].data[1..]).src_inc[0] ^= 1;
    let before = [vm.state(&src), vm.state(&dst)];
    assert_eq!(
        vm.run(&src.signer, &plan.instructions).unwrap_err(),
        error(1, PedxError::SourceIncarnation)
    );
    assert_eq!(
        bytes_of(&[vm.state(&src), vm.state(&dst)]),
        bytes_of(&before)
    );
}

#[test]
#[ignore = "requires the SBF program"]
fn transfer_to_the_source_account_is_rejected() {
    let mut vm = Fixture::new();
    let wallet = vm.wallet(20, 32);
    let opening = fund(&mut vm, &wallet, 32);
    // Valid in every other respect: opening, range proof, owner record.
    let plan = vm.transfer(&wallet, &wallet, &opening, 4);
    let before = vm.state(&wallet);
    assert_eq!(
        vm.run(&wallet.signer, &plan.instructions).unwrap_err(),
        error(1, PedxError::SelfTransfer)
    );
    assert_eq!(bytes_of(&vm.state(&wallet)), bytes_of(&before));
}

#[test]
#[ignore = "requires the SBF program"]
fn init_requires_max_pending_in_range() {
    let mut vm = Fixture::new();
    for (id, max_pending, accepted) in [
        (20, 0, false),
        (21, 1, true),
        (22, wire::MAX_PENDING_LIMIT, true),
        (23, wire::MAX_PENDING_LIMIT + 1, false),
    ] {
        let (wallet, mut init) = vm.uninitialized_wallet(id, 0);
        bytemuck::from_bytes_mut::<Init>(&mut init.data[1..]).max_pending =
            max_pending.to_le_bytes();
        let before = vm.state(&wallet);
        let result = vm.run(&wallet.signer, &[init]);
        if accepted {
            result.unwrap();
            assert_eq!(
                vm.state(&wallet).state.max_pending,
                max_pending.to_le_bytes()
            );
        } else {
            assert_eq!(result.unwrap_err(), error(0, PedxError::MaxPendingRange));
            assert_eq!(bytes_of(&vm.state(&wallet)), bytes_of(&before));
        }
    }
}

#[test]
#[ignore = "requires the SBF program"]
fn zero_deposit_is_rejected() {
    let mut vm = Fixture::new();
    let wallet = vm.wallet(20, 10);
    let before = vm.state(&wallet);
    assert_eq!(
        vm.run(
            &wallet.signer,
            &[instruction(&wallet, wire::DEPOSIT, &0u64.to_le_bytes())]
        )
        .unwrap_err(),
        error(0, PedxError::ZeroDeposit)
    );
    assert_eq!(bytes_of(&vm.state(&wallet)), bytes_of(&before));
}

fn withdrawal_with_proof(
    vm: &Fixture,
    wallet: &Wallet,
    amount: u64,
    remaining: &Opening,
) -> [Instruction; 2] {
    let commitment = remaining.commitment();
    let proof = wallet.keys.prove_range_u64(&[(remaining, 64)]).unwrap();
    let data = Withdraw {
        expected_incarnation: vm.state(wallet).state.incarnation,
        amount: amount.to_le_bytes(),
        exp_available: commitment.to_bytes(),
        owner: vm.owner_write(wallet, remaining),
    };
    let mut withdraw = instruction(wallet, wire::WITHDRAW, bytes_of(&data));
    withdraw.accounts.push(AccountMeta::new_readonly(
        solana_sdk_ids::sysvar::instructions::id(),
        false,
    ));
    [
        ProofInstruction::VerifyBatchedRangeProofU64.encode_verify_proof(None, &proof),
        withdraw,
    ]
}

#[test]
#[ignore = "requires the SBF program"]
fn apply_rejects_a_stale_balance_after_a_replacement_withdrawal() {
    let mut vm = Fixture::new();
    let wallet = vm.wallet(20, 100);
    fund(&mut vm, &wallet, 100);
    let expected_seq = vm.state(&wallet).state.anchor_seq;
    let first = withdrawal_with_proof(&vm, &wallet, 19, &public_opening(81));
    let second = withdrawal_with_proof(&vm, &wallet, 31, &public_opening(69));
    for instructions in [&first, &second] {
        let Some(wire::Instruction::Withdraw(data)) =
            wire::Instruction::parse(&instructions[1].data)
        else {
            panic!("expected a withdrawal");
        };
        assert_eq!(data.owner.expected_seq, expected_seq);
    }
    vm.run(&wallet.signer, &second).unwrap();
    vm.assert_opening(&wallet, &public_opening(69));
    vm.run(
        &wallet.signer,
        &[instruction(&wallet, wire::DEPOSIT, &7u64.to_le_bytes())],
    )
    .unwrap();

    let before = vm.state(&wallet);
    assert_eq!(
        u64::from_le_bytes(before.state.anchor_seq),
        u64::from_le_bytes(expected_seq) + 1,
    );
    let stale = vm.apply_ix(&wallet, &public_opening(88));
    assert_eq!(
        vm.run(&wallet.signer, &[stale]).unwrap_err(),
        error(0, PedxError::AvailableMismatch),
    );
    assert_eq!(bytes_of(&vm.state(&wallet)), bytes_of(&before));

    let actual = public_opening(76);
    vm.apply(&wallet, &actual);
    vm.assert_opening(&wallet, &actual);
}

#[test]
#[ignore = "requires the SBF program"]
fn full_withdrawal_with_proof_rejects_wrong_available() {
    let mut vm = Fixture::new();
    let wallet = vm.wallet(20, 100);
    fund(&mut vm, &wallet, 100);
    let before = vm.state(&wallet);
    assert_eq!(
        before.state.available,
        points::public_commitment(100).unwrap()
    );
    let instructions = withdrawal_with_proof(&vm, &wallet, 100, &public_opening(10));
    assert_eq!(
        vm.run(&wallet.signer, &instructions).unwrap_err(),
        error(1, PedxError::AvailableMismatch),
    );
    assert_eq!(bytes_of(&vm.state(&wallet)), bytes_of(&before));
}
