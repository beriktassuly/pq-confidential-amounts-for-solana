#![no_main]

use bytemuck::bytes_of;
use libfuzzer_sys::fuzz_target;
use pedx_core::wire::{self, ChunkEntry, Instruction};

fuzz_target!(|data: &[u8]| {
    let Some(decoded) = Instruction::parse(data) else {
        return;
    };
    let (opcode, payload) = data.split_first().unwrap();
    match decoded {
        Instruction::Init(fields) => assert_eq!((*opcode, payload), (wire::INIT, bytes_of(fields))),
        Instruction::Deposit(amount) => {
            assert_eq!(
                (*opcode, payload),
                (wire::DEPOSIT, amount.to_le_bytes().as_slice())
            );
        }
        Instruction::Transfer(fields) => {
            assert_eq!((*opcode, payload), (wire::TRANSFER, bytes_of(fields)));
        }
        Instruction::Apply(fields) => {
            assert_eq!((*opcode, payload), (wire::APPLY, bytes_of(fields)))
        }
        Instruction::Seal => assert_eq!((*opcode, payload), (wire::SEAL, &[][..])),
        Instruction::Withdraw(fields) => {
            assert_eq!((*opcode, payload), (wire::WITHDRAW, bytes_of(fields)));
        }
        Instruction::RequeueReturn(fields) => {
            assert_eq!((*opcode, payload), (wire::REQUEUE_RETURN, bytes_of(fields)));
        }
        Instruction::SetMode(mode) => {
            assert!(mode <= wire::FROZEN);
            assert_eq!((*opcode, payload), (wire::SET_MODE, &[mode][..]));
        }
        Instruction::Process(chunk) => {
            assert_eq!(*opcode, wire::PROCESS);
            let count = usize::from(chunk.count());
            let (header, body) = payload.split_at(33 + count.div_ceil(8));
            assert_eq!(&header[..32], chunk.prefix);
            assert_eq!(usize::from(header[32]), count);
            let mut consumed = 0;
            let mut decoded_count = 0;
            for (index, entry) in chunk.entries().enumerate() {
                let (excluded, encoded) = match entry {
                    ChunkEntry::Accepted(entry) => (false, bytes_of(entry)),
                    ChunkEntry::Excluded(entry) => (true, bytes_of(entry)),
                };
                let expected = header[33 + index / 8] & (1 << (index % 8)) != 0;
                assert_eq!(excluded, expected);
                assert_eq!(&body[consumed..consumed + encoded.len()], encoded);
                consumed += encoded.len();
                decoded_count += 1;
            }
            assert_eq!(decoded_count, count);
            let has_accepted = (0..count).any(|i| header[33 + i / 8] & (1 << (i % 8)) == 0);
            assert_eq!(chunk.trailer.is_some(), has_accepted);
            if let Some(trailer) = chunk.trailer {
                assert_eq!(&body[consumed..], bytes_of(trailer));
            } else {
                assert!(body[consumed..].is_empty());
            }
        }
    }
});
