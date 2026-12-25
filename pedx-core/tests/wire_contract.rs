use bytemuck::bytes_of;
use pedx_core::{
    error::PedxError,
    wire::{self, ChunkEntry, Instruction},
};

fn chunk(choices: &[bool]) -> Vec<u8> {
    let mut packet = vec![5];
    packet.extend([70; 32]);
    packet.push(u8::try_from(choices.len()).unwrap());
    packet.resize(34 + choices.len().div_ceil(8), 0);
    for (i, excluded) in choices.iter().copied().enumerate() {
        if excluded {
            packet[34 + i / 8] |= 1 << (i % 8);
        }
        let byte = u8::try_from(i + 1).unwrap();
        packet.extend(vec![byte; if excluded { 105 } else { 64 }]);
    }
    if choices.contains(&false) {
        packet.extend([81; 32]);
        packet.extend([90; 80]);
        packet.extend([91; 8]);
    }
    packet
}

fn check_chunk(choices: &[bool]) {
    let packet = chunk(choices);
    let Some(Instruction::Process(decoded)) = Instruction::parse(&packet) else {
        panic!("canonical chunk rejected");
    };
    assert_eq!(usize::from(decoded.count()), choices.len());
    assert_eq!(decoded.prefix, &[70; 32]);
    if choices.contains(&false) {
        let trailer = decoded.trailer.unwrap();
        assert_eq!(trailer.exp_available, [81; 32]);
        assert_eq!(bytes_of(&trailer.owner), &[90; 80]);
        assert_eq!(trailer.expected_incarnation, [91; 8]);
    } else {
        assert!(decoded.trailer.is_none());
    }
    let entries: Vec<_> = decoded.entries().collect();
    assert_eq!(entries.len(), choices.len());
    for (i, (&excluded, entry)) in choices.iter().zip(entries).enumerate() {
        let byte = u8::try_from(i + 1).unwrap();
        match (excluded, entry) {
            (false, ChunkEntry::Accepted(entry)) => assert_eq!(bytes_of(entry), &[byte; 64]),
            (true, ChunkEntry::Excluded(entry)) => assert_eq!(bytes_of(entry), &[byte; 105]),
            _ => panic!("bitmap variant mismatch at {i}"),
        }
    }
}

#[test]
fn chunk_decodes_both_record_widths_in_bitmap_order() {
    for count in 1..=10 {
        for mask in 0..(1 << count) {
            let choices: Vec<_> = (0..count).map(|i| mask & (1 << i) != 0).collect();
            check_chunk(&choices);
        }
    }
    check_chunk(&[false; 255]);
    check_chunk(&[true; 255]);
    let mut maximum = [true; 255];
    maximum[254] = false;
    check_chunk(&maximum);
    assert_eq!(chunk(&maximum).len(), 26_920);
}

#[test]
fn chunk_rejects_noncanonical_counts_padding_and_lengths() {
    assert!(Instruction::parse(&chunk(&[])).is_none());
    for count in 1..=16 {
        let choices: Vec<_> = (0..count).map(|i| i % 2 == 0).collect();
        let mut packet = chunk(&choices);
        for len in 0..packet.len() {
            assert!(
                Instruction::parse(&packet[..len]).is_none(),
                "{count}, {len}"
            );
        }
        packet.push(0);
        assert!(Instruction::parse(&packet).is_none());
        packet.pop();
        if count % 8 != 0 {
            let offset = 34 + count / 8;
            let free_bit = 1 << (count % 8);
            packet[offset] |= free_bit;
            assert!(Instruction::parse(&packet).is_none());
            let trailer_len = if choices.contains(&false) { 120 } else { 0 };
            let end = packet.len() - trailer_len;
            packet.splice(end..end, [0; 41]);
            assert!(Instruction::parse(&packet).is_none());
        }
    }
}

#[test]
fn chunk_trailer_is_required_exactly_when_an_entry_is_accepted() {
    let mut excludes_only = chunk(&[true, true]);
    excludes_only.extend([0; 120]);
    assert!(Instruction::parse(&excludes_only).is_none());

    let mut mixed = chunk(&[true, false]);
    mixed.truncate(mixed.len() - 120);
    assert!(Instruction::parse(&mixed).is_none());
}

#[test]
fn fixed_instructions_decode_only_their_documented_shapes() {
    for (opcode, payload_len) in [
        (0, 44),
        (1, 8),
        (2, 1332),
        (3, 160),
        (4, 0),
        (6, 128),
        (7, 1),
        (8, 104),
    ] {
        let mut packet = vec![opcode];
        packet.resize(payload_len + 1, 0);
        let decoded = Instruction::parse(&packet).unwrap();
        assert!(match decoded {
            Instruction::Init(_) => opcode == wire::INIT,
            Instruction::Deposit(amount) => opcode == wire::DEPOSIT && amount == 0,
            Instruction::Transfer(_) => opcode == wire::TRANSFER,
            Instruction::Apply(_) => opcode == wire::APPLY,
            Instruction::Seal => opcode == wire::SEAL,
            Instruction::Withdraw(_) => opcode == wire::WITHDRAW,
            Instruction::SetMode(mode) => opcode == wire::SET_MODE && mode == wire::ACTIVE,
            Instruction::RequeueReturn(_) => opcode == wire::REQUEUE_RETURN,
            Instruction::Process(_) => false,
        });
        assert!(Instruction::parse(&packet[..payload_len]).is_none());
        packet.push(0);
        assert!(Instruction::parse(&packet).is_none());
    }
    for mode in 0..=u8::MAX {
        assert_eq!(Instruction::parse(&[7, mode]).is_some(), mode < 3);
    }
    assert!(Instruction::parse(&[9]).is_none());
}

#[test]
fn diagnostic_numbers_are_stable_and_distinct() {
    for (error, code) in [
        (PedxError::InvalidWire, 6000),
        (PedxError::ModeBlocked, 6001),
        (PedxError::ModeRollback, 6002),
        (PedxError::WrongAuthority, 6003),
        (PedxError::PendingFull, 6004),
        (PedxError::OwnerSeq, 6005),
        (PedxError::PendingSnapshot, 6006),
        (PedxError::ZeroWithdraw, 6007),
        (PedxError::RangeProofUnavailable, 6008),
        (PedxError::RangeContextMismatch, 6009),
        (PedxError::IdentityCredit, 6010),
        (PedxError::IdentityRemainder, 6011),
        (PedxError::InvalidTransferPoint, 6012),
        (PedxError::RecipientMismatch, 6013),
        (PedxError::SealedOccupied, 6014),
        (PedxError::ChunkCount, 6015),
        (PedxError::ChunkDigest, 6016),
        (PedxError::ChunkGenesis, 6017),
        (PedxError::MissingReturnSource, 6018),
        (PedxError::ReturnSourceReadOnly, 6019),
        (PedxError::DepositExclusion, 6020),
        (PedxError::UnknownExclusionKind, 6021),
        (PedxError::SealedAggregate, 6022),
        (PedxError::ProofProbeMismatch, 6023),
        (PedxError::PublicFunds, 6024),
        (PedxError::SourceIncarnation, 6025),
        (PedxError::SelfTransfer, 6026),
        (PedxError::MaxPendingRange, 6027),
        (PedxError::ZeroDeposit, 6028),
        (PedxError::AvailableMismatch, 6029),
        (PedxError::OwnerIncarnation, 6030),
        (PedxError::OverflowEmpty, 6031),
        (PedxError::OverflowDigest, 6032),
        (PedxError::OverflowGenesis, 6033),
        (PedxError::OverflowAggregate, 6034),
    ] {
        assert_eq!(error.code(), code, "{error:?}");
    }
}

#[test]
fn initial_record_has_a_context_bound_anchor() {
    // SHA-256 of length-prefixed domain, mint, account, incarnation and
    // canonical zero sequence, opening and salt, in wire order.
    assert_eq!(
        wire::initial_anchor(&[1; 32], &[2; 32], &[3; 8]),
        [
            14, 100, 162, 61, 199, 2, 154, 162, 238, 46, 102, 184, 46, 116, 166, 84, 81, 54, 73, 1,
            192, 185, 149, 56, 132, 155, 144, 245, 43, 21, 169, 26
        ]
    );
}
