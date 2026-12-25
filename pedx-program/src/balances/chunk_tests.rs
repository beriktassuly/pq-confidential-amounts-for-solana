//! Host tests for SealPending and ProcessSealedChunk (§5.2 v0.3, S13–S15).

use super::test_support::*;
use super::*;
use bytemuck::{bytes_of, Zeroable};
use pedx_core::wire::{Cursor, Sealed};

fn destination() -> MockAccount {
    mock(&DST, DST_INC)
}

fn assert_closed(account: &MockAccount) {
    assert_eq!(bytes_of(&account.state.sealed), bytes_of(&Sealed::zeroed()));
    assert_eq!(bytes_of(&account.state.cursor), bytes_of(&Cursor::zeroed()));
}

fn parked_after(records: &[Rec]) -> HashLog {
    let mut log = HashLog::empty(Domain::Parked, DST.as_array(), &DST_INC, 0);
    for record in records {
        log.append(Domain::Parked, record.commitment, record.meta())
            .unwrap();
    }
    log
}

fn source_pending_after(key: &Address, inc: [u8; 8], bucket: u64, returned: &[Rec]) -> HashLog {
    let mut log = HashLog::empty(Domain::Pending, key.as_array(), &inc, bucket);
    for record in returned {
        log.append(
            Domain::Pending,
            record.commitment,
            record.return_meta(&DST, DST_INC),
        )
        .unwrap();
    }
    log
}

#[test]
fn seal_moves_pending_and_opens_the_next_bucket() {
    let mut account = destination();
    account.state.pending.bucket_seq = 4u64.to_le_bytes();
    account.state.pending.log = HashLog::empty(Domain::Pending, DST.as_array(), &DST_INC, 4);
    for record in [transfer_rec(3, &SRC_A, A_INC), deposit_rec(5)] {
        account
            .state
            .pending
            .log
            .append(Domain::Pending, record.commitment, record.meta())
            .unwrap();
    }
    account.state.pending.return_count = 1u64.to_le_bytes();
    let pending = account.state.pending;

    sealed::seal(&mut account.state, DST.as_array()).unwrap();

    assert_eq!(bytes_of(&account.state.sealed.log), bytes_of(&pending.log));
    assert_eq!(account.state.sealed.bucket_seq, 4u64.to_le_bytes());
    assert_eq!(account.state.cursor.target, pending.log.digest);
    assert_eq!(account.state.cursor.remaining, 2u64.to_le_bytes());
    let fresh = HashLog::empty(Domain::Pending, DST.as_array(), &DST_INC, 5);
    assert_eq!(bytes_of(&account.state.pending.log), bytes_of(&fresh));
    assert_eq!(account.state.pending.bucket_seq, 5u64.to_le_bytes());
    assert_eq!(account.state.pending.return_count, [0; 8]);
}

#[test]
fn seal_refuses_while_a_bucket_is_being_processed() {
    let mut occupied = destination();
    seal_bucket(&mut occupied, &DST, &[deposit_rec(2)]);
    let before = occupied;
    assert_eq!(
        sealed::seal(&mut occupied.state, DST.as_array()),
        Err(reject(PedxError::SealedOccupied))
    );
    assert_eq!(bytes_of(&occupied), bytes_of(&before));

    // Defensive halves of the check, each on a constructed state: an open
    // cursor over an empty sealed log, and records with a cleared cursor.
    let mut open_cursor = destination();
    open_cursor.state.cursor.remaining = 1u64.to_le_bytes();
    let mut stray_records = destination();
    stray_records.state.sealed.log.count = 1u64.to_le_bytes();
    for mut account in [open_cursor, stray_records] {
        let before = account;
        assert_eq!(
            sealed::seal(&mut account.state, DST.as_array()),
            Err(reject(PedxError::SealedOccupied))
        );
        assert_eq!(bytes_of(&account), bytes_of(&before));
    }
}

#[test]
fn whole_bucket_in_one_chunk_credits_accepted_value() {
    let mut account = destination();
    let records = [
        transfer_rec(5, &SRC_A, A_INC),
        transfer_rec(7, &SRC_B, B_INC),
        deposit_rec(11),
    ];
    let prefixes = seal_bucket(&mut account, &DST, &records);
    let picks = records.map(Pick::Accept);
    run_chunk(
        &mut account,
        &mut [],
        &chunk_data_with_available(&prefixes[0], &picks, &owner_write(0, 0xaa), pt(23)),
    )
    .unwrap();

    assert_eq!(account.state.available, pt(23));
    assert_eq!(account.state.anchor_seq, 1u64.to_le_bytes());
    assert_eq!(account.state.ae, [0xaa; 40]);
    assert_eq!(account.state.anchor, [0xaa; 32]);
    assert_eq!(account.state.parked.count, [0; 8]);
    assert_closed(&account);
}

#[test]
fn backward_chunks_peel_the_bucket_down_to_genesis() {
    let mut account = destination();
    let mut sources = [Source::live(&SRC_A, A_INC), Source::live(&SRC_B, B_INC)];
    let records = [
        transfer_rec(2, &SRC_A, A_INC),
        transfer_rec(3, &SRC_B, B_INC),
        return_rec(4, &SRC_A, A_INC),
        transfer_rec(5, &SRC_A, A_INC),
        transfer_rec(6, &SRC_B, B_INC),
        deposit_rec(7),
    ];
    let plan = [
        Pick::Accept(records[0]),
        Pick::Exclude(records[1]),
        Pick::Exclude(records[2]),
        Pick::Exclude(records[3]),
        Pick::Accept(records[4]),
        Pick::Accept(records[5]),
    ];
    let prefixes = seal_bucket(&mut account, &DST, &records);

    // Newest chunk first; the middle chunk holds only exclusions and does
    // not touch the owner record. (start, end, marker, expected_seq, seq_after)
    let steps = [
        (4, 6, 0x14, 0, 1, 13),
        (2, 4, 0x12, 1, 1, 13),
        (0, 2, 0x10, 1, 2, 15),
    ];
    for (start, end, marker, expected_seq, seq_after, available) in steps {
        let write = owner_write(expected_seq, marker);
        run_chunk(
            &mut account,
            &mut sources,
            &chunk_data_with_available(&prefixes[start], &plan[start..end], &write, pt(available)),
        )
        .unwrap();
        assert_eq!(account.state.anchor_seq, u64::to_le_bytes(seq_after));
        if start > 0 {
            let unprocessed: Vec<Bytes32> = records[..start].iter().map(|r| r.commitment).collect();
            assert_eq!(account.state.cursor.target, prefixes[start]);
            assert_eq!(account.state.cursor.remaining, (start as u64).to_le_bytes());
            assert_eq!(account.state.sealed.log.aggregate, sum(&unprocessed));
        }
    }

    // The exclusion-only chunk left the owner record of the first chunk.
    assert_eq!(account.state.ae, [0x10; 40]);
    assert_eq!(account.state.available, pt(2 + 6 + 7));
    assert_eq!(
        bytes_of(&account.state.parked),
        bytes_of(&parked_after(&records[2..3]))
    );
    assert_closed(&account);

    let a = sources[0].state();
    let b = sources[1].state();
    assert_eq!(
        bytes_of(&a.state.pending.log),
        bytes_of(&source_pending_after(&SRC_A, A_INC, 0, &records[3..4]))
    );
    assert_eq!(
        bytes_of(&b.state.pending.log),
        bytes_of(&source_pending_after(&SRC_B, B_INC, 0, &records[1..2]))
    );
    assert_eq!(a.state.pending.return_count, 1u64.to_le_bytes());
    assert_eq!(b.state.pending.return_count, 1u64.to_le_bytes());
}

#[test]
fn forged_or_reordered_records_are_rejected_before_any_state_change() {
    let mut account = destination();
    let records = [
        transfer_rec(4, &SRC_A, A_INC),
        transfer_rec(9, &SRC_A, A_INC),
    ];
    let prefixes = seal_bucket(&mut account, &DST, &records);
    let genuine = records[1];
    let mut wrong_prefix = prefixes[1];
    wrong_prefix[0] ^= 1;
    let forgeries = [
        // S13: a larger value under a genuine-looking exclusion.
        (
            prefixes[1],
            vec![Pick::Exclude(Rec {
                commitment: pt(90),
                ..genuine
            })],
        ),
        (
            prefixes[1],
            vec![Pick::Accept(Rec {
                commitment: pt(90),
                ..genuine
            })],
        ),
        (
            prefixes[1],
            vec![Pick::Exclude(Rec {
                kind: journal::RETURN_KIND,
                ..genuine
            })],
        ),
        (
            prefixes[1],
            vec![Pick::Exclude(Rec {
                src: SRC_B.to_bytes(),
                ..genuine
            })],
        ),
        (
            prefixes[1],
            vec![Pick::Exclude(Rec {
                src_inc: B_INC,
                ..genuine
            })],
        ),
        (
            prefixes[1],
            vec![Pick::Exclude(Rec {
                rest: [0xee; 32],
                ..genuine
            })],
        ),
        (
            prefixes[1],
            vec![Pick::Exclude(transfer_rec(9, &SRC_B, B_INC))],
        ),
        (wrong_prefix, vec![Pick::Exclude(genuine)]),
        (
            prefixes[0],
            vec![Pick::Exclude(records[1]), Pick::Exclude(records[0])],
        ),
    ];
    for (prefix, picks) in forgeries {
        let before = account;
        let mut sources = [Source::live(&SRC_A, A_INC), Source::live(&SRC_B, B_INC)];
        let sources_before: Vec<Vec<u8>> = sources.iter().map(|s| s.data.clone()).collect();
        assert_eq!(
            run_chunk(
                &mut account,
                &mut sources,
                &chunk_data(&prefix, &picks, &owner_write(0, 1))
            ),
            Err(reject(PedxError::ChunkDigest)),
            "{picks:?}"
        );
        assert_eq!(bytes_of(&account), bytes_of(&before));
        for (source, original) in sources.iter().zip(&sources_before) {
            assert_eq!(&source.data, original);
        }
    }
}

#[test]
fn last_chunk_must_reach_the_genesis_of_the_sealed_bucket() {
    let mut account = destination();
    // Chain built from the genesis of bucket 1 while the bucket number is 0 (S15).
    account.state.pending.log = HashLog::empty(Domain::Pending, DST.as_array(), &DST_INC, 1);
    let records = [transfer_rec(4, &SRC_A, A_INC), deposit_rec(6)];
    let prefixes = seal_bucket(&mut account, &DST, &records);
    let before = account;

    // A non-final chunk does not reach genesis and is accepted.
    let mut partial = account;
    run_chunk(
        &mut partial,
        &mut [],
        &chunk_data_with_available(
            &prefixes[1],
            &[Pick::Accept(records[1])],
            &owner_write(0, 1),
            pt(6),
        ),
    )
    .unwrap();

    let picks = records.map(Pick::Accept);
    assert_eq!(
        run_chunk(
            &mut account,
            &mut [],
            &chunk_data(&prefixes[0], &picks, &owner_write(0, 1))
        ),
        Err(reject(PedxError::ChunkGenesis))
    );
    assert_eq!(bytes_of(&account), bytes_of(&before));
}

#[test]
fn chunk_cannot_claim_more_records_than_remain() {
    let mut account = destination();
    let records = [deposit_rec(4)];
    let prefixes = seal_bucket(&mut account, &DST, &records);
    let before = account;
    let picks = [Pick::Accept(records[0]), Pick::Accept(deposit_rec(5))];
    assert_eq!(
        run_chunk(
            &mut account,
            &mut [],
            &chunk_data(&prefixes[0], &picks, &owner_write(0, 1))
        ),
        Err(reject(PedxError::ChunkCount))
    );
    assert_eq!(bytes_of(&account), bytes_of(&before));

    let mut idle = destination();
    let before = idle;
    assert_eq!(
        run_chunk(
            &mut idle,
            &mut [],
            &chunk_data(
                &prefixes[0],
                &[Pick::Accept(records[0])],
                &owner_write(0, 1)
            )
        ),
        Err(reject(PedxError::ChunkCount))
    );
    assert_eq!(bytes_of(&idle), bytes_of(&before));
}

#[test]
fn sealed_aggregate_must_close_at_identity() {
    let mut account = destination();
    let records = [deposit_rec(4), deposit_rec(6)];
    let prefixes = seal_bucket(&mut account, &DST, &records);
    account.state.sealed.log.aggregate =
        points::add(account.state.sealed.log.aggregate, pt(1)).unwrap();
    let before = account;
    let picks = records.map(Pick::Accept);
    assert_eq!(
        run_chunk(
            &mut account,
            &mut [],
            &chunk_data(&prefixes[0], &picks, &owner_write(0, 1))
        ),
        Err(reject(PedxError::SealedAggregate))
    );
    assert_eq!(bytes_of(&account), bytes_of(&before));
}

#[test]
fn accepted_value_requires_the_current_owner_sequence() {
    let mut account = destination();
    account.state.anchor_seq = 3u64.to_le_bytes();
    let records = [deposit_rec(4)];
    let prefixes = seal_bucket(&mut account, &DST, &records);
    let before = account;
    let data = chunk_data(
        &prefixes[0],
        &[Pick::Accept(records[0])],
        &owner_write(2, 1),
    );
    assert_eq!(
        run_chunk(&mut account, &mut [], &data),
        Err(reject(PedxError::OwnerSeq))
    );
    assert_eq!(bytes_of(&account), bytes_of(&before));

    let data = chunk_data(
        &prefixes[0],
        &[Pick::Accept(records[0])],
        &owner_write(3, 1),
    );
    assert_eq!(
        run_chunk(&mut account, &mut [], &data),
        Err(reject(PedxError::AvailableMismatch))
    );
    assert_eq!(bytes_of(&account), bytes_of(&before));

    let data = chunk_data_with_available(
        &prefixes[0],
        &[Pick::Accept(records[0])],
        &owner_write(3, 1),
        pt(4),
    );
    let mut wrong_incarnation = data.clone();
    *wrong_incarnation.last_mut().unwrap() ^= 1;
    assert_eq!(
        run_chunk(&mut account, &mut [], &wrong_incarnation),
        Err(reject(PedxError::OwnerIncarnation))
    );
    assert_eq!(bytes_of(&account), bytes_of(&before));
    run_chunk(&mut account, &mut [], &data).unwrap();
    assert_eq!(account.state.anchor_seq, 4u64.to_le_bytes());
}

#[test]
fn exclusion_only_chunk_keeps_available_and_owner_record() {
    let mut account = destination();
    account.state.available = pt(10);
    account.state.ae = [0x55; 40];
    account.state.anchor = [0x55; 32];
    account.state.anchor_seq = 7u64.to_le_bytes();
    let records = [return_rec(3, &SRC_A, A_INC)];
    let prefixes = seal_bucket(&mut account, &DST, &records);
    // The owner write is ignored, so a stale sequence is not an error here.
    let data = chunk_data(
        &prefixes[0],
        &[Pick::Exclude(records[0])],
        &owner_write(0, 0x66),
    );
    run_chunk(&mut account, &mut [], &data).unwrap();
    assert_eq!(account.state.available, pt(10));
    assert_eq!(account.state.ae, [0x55; 40]);
    assert_eq!(account.state.anchor, [0x55; 32]);
    assert_eq!(account.state.anchor_seq, 7u64.to_le_bytes());
    assert_eq!(
        bytes_of(&account.state.parked),
        bytes_of(&parked_after(&records))
    );
}

#[test]
fn excluded_deposit_and_unknown_kinds_are_rejected() {
    let mut odd = transfer_rec(4, &SRC_A, A_INC);
    odd.kind = 9;
    for (record, error) in [
        (deposit_rec(4), PedxError::DepositExclusion),
        (odd, PedxError::UnknownExclusionKind),
    ] {
        let mut account = destination();
        let prefixes = seal_bucket(&mut account, &DST, &[record]);
        let mut sources = [Source::live(&SRC_A, A_INC)];
        assert_eq!(
            run_chunk(
                &mut account,
                &mut sources,
                &chunk_data(&prefixes[0], &[Pick::Exclude(record)], &owner_write(0, 1))
            ),
            Err(reject(error))
        );
    }
}

#[test]
fn excluded_return_is_parked_even_when_the_returner_is_present() {
    let mut account = destination();
    let records = [return_rec(8, &SRC_A, A_INC)];
    let prefixes = seal_bucket(&mut account, &DST, &records);
    let mut sources = [Source::live(&SRC_A, A_INC)];
    let returner = sources[0].data.clone();
    run_chunk(
        &mut account,
        &mut sources,
        &chunk_data(
            &prefixes[0],
            &[Pick::Exclude(records[0])],
            &owner_write(0, 1),
        ),
    )
    .unwrap();
    assert_eq!(
        bytes_of(&account.state.parked),
        bytes_of(&parked_after(&records))
    );
    assert_eq!(sources[0].data, returner);
    assert_closed(&account);
}

#[test]
fn returns_find_their_sources_in_any_order() {
    for order in [[0, 1], [1, 0]] {
        let mut account = destination();
        let records = [
            transfer_rec(2, &SRC_A, A_INC),
            transfer_rec(3, &SRC_B, B_INC),
            transfer_rec(4, &SRC_A, A_INC),
        ];
        let prefixes = seal_bucket(&mut account, &DST, &records);
        let pool = [(SRC_A, A_INC), (SRC_B, B_INC)];
        let mut sources = order.map(|i| Source::live(&pool[i].0, pool[i].1));
        let picks = records.map(Pick::Exclude);
        run_chunk(
            &mut account,
            &mut sources,
            &chunk_data(&prefixes[0], &picks, &owner_write(0, 1)),
        )
        .unwrap();
        let state_of = |key: &Address| {
            sources
                .iter()
                .find(|source| source.key == *key)
                .unwrap()
                .state()
        };
        let a = state_of(&SRC_A);
        let b = state_of(&SRC_B);
        assert_eq!(
            bytes_of(&a.state.pending.log),
            bytes_of(&source_pending_after(
                &SRC_A,
                A_INC,
                0,
                &[records[0], records[2]]
            ))
        );
        assert_eq!(a.state.pending.return_count, 2u64.to_le_bytes());
        assert_eq!(
            bytes_of(&b.state.pending.log),
            bytes_of(&source_pending_after(&SRC_B, B_INC, 0, &records[1..2]))
        );
        assert_eq!(b.state.pending.return_count, 1u64.to_le_bytes());
        assert_eq!(account.state.parked.count, [0; 8]);
    }
}

#[test]
fn full_source_queues_all_excess_returns_in_authenticated_order() {
    let mut account = destination();
    let records = [2, 3, 4].map(|amount| transfer_rec(amount, &SRC_A, A_INC));
    let prefixes = seal_bucket(&mut account, &DST, &records);
    let mut original = mock(&SRC_A, A_INC);
    original.state.max_pending = 1u64.to_le_bytes();
    let mut sources = [Source::with_state(&SRC_A, &original)];
    run_chunk(
        &mut account,
        &mut sources,
        &chunk_data(
            &prefixes[0],
            &records.map(Pick::Exclude),
            &owner_write(0, 1),
        ),
    )
    .unwrap();
    assert_closed(&account);
    assert_eq!(account.state.parked.count, [0; 8]);
    let mut source = sources[0].state().state;
    assert_eq!(source.pending.log.aggregate, pt(2));
    assert_eq!(source.pending.log.count, 1u64.to_le_bytes());
    assert_eq!(source.pending.return_count, 1u64.to_le_bytes());
    let mut overflow = original.state.return_overflow;
    let [bottom, top] = [records[1], records[2]].map(|record| {
        let item = wire::RequeueReturn {
            expected_incarnation: A_INC,
            commitment: record.commitment,
            meta: record.return_meta(&DST, DST_INC),
            prefix: overflow.digest,
        };
        overflow
            .append(Domain::Overflow, item.commitment, item.meta)
            .unwrap();
        item
    });
    assert_eq!(bytes_of(&source.return_overflow), bytes_of(&overflow));
    assert_eq!(overflow.aggregate, pt(7));
    let pop = |state: &mut AccountState, item: &wire::RequeueReturn| {
        sealed::requeue_return(state, SRC_A.as_array(), item)
    };
    let mut wrong = top;
    wrong.expected_incarnation[0] ^= 1;
    for (item, error) in [
        (top, PedxError::PendingFull),
        (bottom, PedxError::OverflowDigest),
        (wrong, PedxError::OwnerIncarnation),
    ] {
        let before = source;
        assert_eq!(pop(&mut source, &item), Err(reject(error)));
        assert_eq!(bytes_of(&before), bytes_of(&source));
    }
    sealed::seal(&mut source, SRC_A.as_array()).unwrap();
    pop(&mut source, &top).unwrap();
    assert_eq!(source.sealed.log.aggregate, pt(2));
    assert_eq!(source.pending.log.aggregate, pt(4));
    assert_eq!(source.pending.return_count, 1u64.to_le_bytes());
    assert_eq!(source.return_overflow.aggregate, pt(3));
    assert_eq!(source.return_overflow.count, 1u64.to_le_bytes());
    assert_eq!(source.return_overflow.digest, top.prefix);
    assert_eq!(
        pop(&mut source, &top),
        Err(reject(PedxError::OverflowDigest))
    );
    let apply = wire::Apply {
        expected_incarnation: A_INC,
        count: source.pending.log.count,
        digest: source.pending.log.digest,
        exp_available: pt(4),
        owner: owner_write(0, 7),
    };
    apply_pending(&mut source, SRC_A.as_array(), &apply).unwrap();
    let mut corrupt = source;
    corrupt.return_overflow.aggregate = pt(5);
    assert_eq!(
        pop(&mut corrupt, &bottom),
        Err(reject(PedxError::OverflowAggregate))
    );
    let mut corrupt = source;
    let mut forged = bottom;
    forged.prefix[0] ^= 1;
    corrupt.return_overflow.digest =
        Domain::Overflow.fold(&forged.prefix, &forged.commitment, &forged.meta);
    assert_eq!(
        pop(&mut corrupt, &forged),
        Err(reject(PedxError::OverflowGenesis))
    );
    pop(&mut source, &bottom).unwrap();
    assert_eq!(source.available, pt(4));
    assert_eq!(source.pending.log.aggregate, pt(3));
    assert_eq!(source.sealed.log.aggregate, pt(2));
    assert_eq!(
        bytes_of(&source.return_overflow),
        bytes_of(&original.state.return_overflow)
    );
    assert_eq!(
        pop(&mut source, &bottom),
        Err(reject(PedxError::OverflowEmpty))
    );
}

#[test]
fn missing_or_read_only_source_is_rejected() {
    let records = [transfer_rec(4, &SRC_A, A_INC)];
    let mut account = destination();
    let prefixes = seal_bucket(&mut account, &DST, &records);
    let data = chunk_data(
        &prefixes[0],
        &[Pick::Exclude(records[0])],
        &owner_write(0, 1),
    );

    let mut unrelated = [Source::live(&SRC_B, A_INC)];
    assert_eq!(
        run_chunk(&mut account, &mut unrelated, &data),
        Err(reject(PedxError::MissingReturnSource))
    );
    assert_eq!(
        run_chunk(&mut account, &mut [], &data),
        Err(reject(PedxError::MissingReturnSource))
    );

    let mut read_only = [Source::live(&SRC_A, A_INC)];
    read_only[0].writable = false;
    assert_eq!(
        run_chunk(&mut account, &mut read_only, &data),
        Err(reject(PedxError::ReturnSourceReadOnly))
    );
}

type Spoil = fn(&mut Source);

#[test]
fn unusable_sources_park_the_credit() {
    let record = transfer_rec(4, &SRC_A, A_INC);
    let cases: [(&str, Spoil); 6] = [
        ("closed", |s| s.lamports = 0),
        ("foreign owner", |s| s.owner = STRANGER),
        ("foreign layout", |s| s.data.truncate(10)),
        ("uninitialised", |s| {
            let mut account = mock(&SRC_A, A_INC);
            account.state.flags = [0; 4];
            s.data = bytes_of(&account).to_vec();
        }),
        ("other mint", |s| {
            let mut account = mock(&SRC_A, A_INC);
            account.mint = STRANGER.to_bytes();
            s.data = bytes_of(&account).to_vec();
        }),
        ("recreated", |s| {
            s.data = bytes_of(&mock(&SRC_A, B_INC)).to_vec()
        }),
    ];
    for (name, spoil) in cases {
        let mut account = destination();
        let prefixes = seal_bucket(&mut account, &DST, &[record]);
        let mut sources = [Source::live(&SRC_A, A_INC)];
        spoil(&mut sources[0]);
        let source_before = sources[0].data.clone();
        run_chunk(
            &mut account,
            &mut sources,
            &chunk_data(&prefixes[0], &[Pick::Exclude(record)], &owner_write(0, 1)),
        )
        .unwrap();
        assert_eq!(
            bytes_of(&account.state.parked),
            bytes_of(&parked_after(&[record])),
            "{name}"
        );
        assert_eq!(sources[0].data, source_before, "{name}");
    }
}

#[test]
fn own_transfer_returns_to_own_pending() {
    let mut account = destination();
    let own = transfer_rec(4, &DST, DST_INC);
    let stale = transfer_rec(5, &DST, A_INC);
    let prefixes = seal_bucket(&mut account, &DST, &[own, stale]);
    run_chunk(
        &mut account,
        &mut [],
        &chunk_data(
            &prefixes[0],
            &[Pick::Exclude(own), Pick::Exclude(stale)],
            &owner_write(0, 1),
        ),
    )
    .unwrap();
    // Seal opened bucket 1. The own return occupies one of its slots.
    let mut expected = HashLog::empty(Domain::Pending, DST.as_array(), &DST_INC, 1);
    expected
        .append(
            Domain::Pending,
            own.commitment,
            own.return_meta(&DST, DST_INC),
        )
        .unwrap();
    assert_eq!(bytes_of(&account.state.pending.log), bytes_of(&expected));
    assert_eq!(account.state.pending.return_count, 1u64.to_le_bytes());
    assert_eq!(
        bytes_of(&account.state.parked),
        bytes_of(&parked_after(&[stale]))
    );
    assert_closed(&account);
}

/// Random buckets, exclusion bits and chunk splits. Value that leaves the
/// sealed bucket must reappear exactly once in available, parked or a
/// sender's pending log.
#[test]
fn random_backward_schedules_conserve_value() {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    for _ in 0..400 {
        let mut account = destination();
        account.state.available = pt(1000);
        let mut sources = [
            Source::live(&SRC_A, A_INC),
            Source::live(&SRC_B, B_INC),
            Source::live(&SRC_C, C_INC),
        ];
        sources[2].lamports = 0;
        let len = 1 + rng.below(12) as usize;
        let mut plan = Vec::with_capacity(len);
        let mut expected = [0u64; 6]; // available, parked, own pending, A, B, C
        expected[0] = 1000;
        for _ in 0..len {
            let amount = 1 + rng.below(500);
            let (record, sink) = match rng.below(6) {
                0 => (transfer_rec(amount, &SRC_A, A_INC), 3),
                1 => (transfer_rec(amount, &SRC_B, B_INC), 4),
                2 => (transfer_rec(amount, &SRC_C, C_INC), 1),
                3 => (return_rec(amount, &SRC_A, A_INC), 1),
                4 => (transfer_rec(amount, &DST, DST_INC), 2),
                _ => (deposit_rec(amount), 0),
            };
            if record.kind == journal::DEPOSIT_KIND || rng.below(2) == 0 {
                plan.push(Pick::Accept(record));
                expected[0] += amount;
            } else {
                plan.push(Pick::Exclude(record));
                expected[sink] += amount;
            }
        }
        let records: Vec<Rec> = plan
            .iter()
            .map(|pick| match pick {
                Pick::Accept(record) | Pick::Exclude(record) => *record,
            })
            .collect();
        let prefixes = seal_bucket(&mut account, &DST, &records);

        let mut end = len;
        let mut seq = 0;
        while end > 0 {
            let start = end - 1 - rng.below(end as u64) as usize;
            let chunk = &plan[start..end];
            let available =
                chunk
                    .iter()
                    .fold(account.state.available, |available, pick| match pick {
                        Pick::Accept(record) => points::add(available, record.commitment).unwrap(),
                        Pick::Exclude(_) => available,
                    });
            run_chunk(
                &mut account,
                &mut sources,
                &chunk_data_with_available(
                    &prefixes[start],
                    chunk,
                    &owner_write(seq, 1),
                    available,
                ),
            )
            .unwrap();
            if chunk.iter().any(|pick| matches!(pick, Pick::Accept(_))) {
                seq += 1;
            }
            assert_eq!(account.state.anchor_seq, seq.to_le_bytes());
            assert_eq!(account.state.cursor.remaining, (start as u64).to_le_bytes());
            end = start;
        }

        assert_closed(&account);
        let observed = [
            account.state.available,
            account.state.parked.aggregate,
            account.state.pending.log.aggregate,
            sources[0].state().state.pending.log.aggregate,
            sources[1].state().state.pending.log.aggregate,
            sources[2].state().state.pending.log.aggregate,
        ];
        let wanted = expected.map(pt);
        assert_eq!(observed, wanted, "{plan:?}");
        assert_eq!(sources[2].state().state.pending.log.count, [0; 8]);
    }
}
