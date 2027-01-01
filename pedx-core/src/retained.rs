//! Optional storage for the exclusion witnesses of pending and sealed credits.
//! See RETAINED.md for the funding, account provenance and archive assumptions.
use crate::{
    journal, sha256, tag,
    wire::{self, ExcludedEntry, MockAccount},
    Bytes32,
};
use bytemuck::{Pod, Zeroable};
use core::mem::size_of;

pub const INIT: u8 = 9;
pub const REQUEUE: u8 = 10;

#[repr(C)]
#[derive(Clone, Copy, Pod, Zeroable)]
pub struct Requeue {
    pub expected_incarnation: [u8; 8],
    pub prefix: Bytes32,
    pub entry: ExcludedEntry,
}

#[repr(C)]
#[derive(Clone, Copy, Pod, Zeroable)]
pub struct Header {
    magic: [u8; 5],
    pending: u8,
    capacity: [u8; 2],
    binding: Bytes32,
}

const _: () = assert!(size_of::<MockAccount>() == 600);
const _: () = assert!(size_of::<Header>() == 40);
const _: () = assert!(size_of::<Requeue>() == 145);

/// The allocation is for two banks of full capacity, including empty slots.
pub fn account_len(capacity: u64) -> Option<usize> {
    if !(1..=wire::MAX_PENDING_LIMIT).contains(&capacity) {
        return None;
    }
    Some(
        size_of::<MockAccount>()
            + size_of::<Header>()
            + 2 * capacity as usize * size_of::<ExcludedEntry>(),
    )
}

pub fn meta(entry: &ExcludedEntry) -> Bytes32 {
    journal::meta(entry.kind, &entry.src, &entry.src_inc, &entry.rest)
}

impl Header {
    pub fn new(account: &MockAccount, key: &Bytes32, pending: u8) -> Option<Self> {
        let state = &account.state;
        let capacity = u64::from_le_bytes(state.max_pending);
        let sealed = u64::from_le_bytes(state.sealed.log.count);
        let remaining = u64::from_le_bytes(state.cursor.remaining);
        let occupied = u64::from_le_bytes(state.pending.log.count);
        if state.flags != 1u32.to_le_bytes()
            || pending > 1
            || account_len(capacity).is_none()
            || occupied > capacity
            || u64::from_le_bytes(state.pending.return_count) > occupied
            || remaining > sealed
            || sealed > capacity
            || (remaining == 0 && sealed != 0)
        {
            return None;
        }
        let capacity = (capacity as u16).to_le_bytes();
        let binding = sha256(&[
            &tag::<15>(b"pedx1/retained"),
            &account.mint,
            key,
            &state.incarnation,
            &capacity,
            &[pending],
        ]);
        Some(Self {
            magic: *b"PKR29",
            pending,
            capacity,
            binding,
        })
    }

    /// A consistency check inside a program-owned account. Anyone can compute
    /// the binding, so callers must authenticate the account read separately.
    pub fn validate(&self, account: &MockAccount, key: &Bytes32, len: usize) -> Option<()> {
        let expected = Self::new(account, key, self.pending)?;
        (bytemuck::bytes_of(self) == bytemuck::bytes_of(&expected)
            && len == account_len(u64::from_le_bytes(account.state.max_pending))?)
        .then_some(())
    }

    pub fn pending_bank(&self) -> u8 {
        self.pending
    }
}

#[cfg(feature = "client")]
pub use client::Retained;

#[cfg(feature = "client")]
mod client {
    use super::*;
    use crate::{
        journal::{Domain, HashLog},
        points,
    };

    /// A checked view of a trusted, single-slot account read. Read the expected
    /// identity from the wallet or authenticated account configuration.
    pub struct Retained<'a> {
        pub account: &'a MockAccount,
        pub pending: &'a [ExcludedEntry],
        /// Active prefix only, in append order. Process consumes from its end.
        pub sealed: &'a [ExcludedEntry],
        key: Bytes32,
    }

    fn active(bank: &[ExcludedEntry], count: [u8; 8]) -> Option<&[ExcludedEntry]> {
        let (entries, free) =
            bank.split_at_checked(usize::try_from(u64::from_le_bytes(count)).ok()?)?;
        bytemuck::cast_slice::<_, u8>(free)
            .iter()
            .all(|&x| x == 0)
            .then_some(entries)
    }

    fn replay(
        entries: &[ExcludedEntry],
        key: &Bytes32,
        incarnation: &[u8; 8],
        seq: [u8; 8],
    ) -> Option<HashLog> {
        let mut log = HashLog::empty(Domain::Pending, key, incarnation, u64::from_le_bytes(seq));
        for entry in entries {
            match entry.kind {
                journal::DEPOSIT_KIND if entry.src == *key && entry.src_inc == *incarnation => {}
                journal::TRANSFER_KIND | journal::RETURN_KIND => {}
                _ => return None,
            }
            if entry.commitment == points::IDENTITY {
                return None;
            }
            log.append(Domain::Pending, entry.commitment, meta(entry))?;
        }
        Some(log)
    }

    impl<'a> Retained<'a> {
        pub fn parse(
            data: &'a [u8],
            key: &Bytes32,
            mint: &Bytes32,
            incarnation: &[u8; 8],
        ) -> Option<Self> {
            let (prefix, storage) = data.split_at_checked(size_of::<MockAccount>())?;
            let account = bytemuck::try_from_bytes::<MockAccount>(prefix).ok()?;
            let state = &account.state;
            if account.mint != *mint || state.incarnation != *incarnation {
                return None;
            }
            let (header, banks) = storage.split_at_checked(size_of::<Header>())?;
            let header = bytemuck::try_from_bytes::<Header>(header).ok()?;
            header.validate(account, key, data.len())?;
            let banks = bytemuck::try_cast_slice::<_, ExcludedEntry>(banks).ok()?;
            let (a, b) = banks.split_at(banks.len() / 2);
            let (p, s) = if header.pending_bank() == 0 {
                (a, b)
            } else {
                (b, a)
            };
            let pending = active(p, state.pending.log.count)?;
            let sealed = active(s, state.cursor.remaining)?;
            let log = replay(pending, key, incarnation, state.pending.bucket_seq)?;
            let returns = pending
                .iter()
                .filter(|e| e.kind == journal::RETURN_KIND)
                .count();
            if bytemuck::bytes_of(&log) != bytemuck::bytes_of(&state.pending.log)
                || returns as u64 != u64::from_le_bytes(state.pending.return_count)
            {
                return None;
            }
            // Empty Seal retains genesis. Completing the last chunk clears both
            // structures. A partial drain keeps the original digest and count.
            let cleared = bytemuck::bytes_of(&state.sealed).iter().all(|&x| x == 0)
                && bytemuck::bytes_of(&state.cursor).iter().all(|&x| x == 0);
            if !cleared {
                let log = replay(sealed, key, incarnation, state.sealed.bucket_seq)?;
                if u64::from_le_bytes(state.sealed.bucket_seq)
                    >= u64::from_le_bytes(state.pending.bucket_seq)
                    || log.digest != state.cursor.target
                    || log.aggregate != state.sealed.log.aggregate
                    || (state.cursor.remaining == state.sealed.log.count
                        && log.digest != state.sealed.log.digest)
                {
                    return None;
                }
            }
            Some(Self {
                account,
                pending,
                sealed,
                key: *key,
            })
        }

        /// Fold the first count remaining sealed entries from this bucket's genesis.
        pub fn prefix(&self, count: usize) -> Option<Bytes32> {
            let state = &self.account.state;
            let mut digest = Domain::Pending.genesis(
                &self.key,
                &state.incarnation,
                u64::from_le_bytes(state.sealed.bucket_seq),
            );
            for entry in self.sealed.get(..count)? {
                digest = Domain::Pending.fold(&digest, &entry.commitment, &meta(entry));
            }
            Some(digest)
        }

        /// Encode a canonical all-excluded PROCESS instruction, including opcode.
        /// The caller must provide writable sources and check the transaction size.
        pub fn exclusion_chunk(&self, count: u8) -> Option<Vec<u8>> {
            let start = self.sealed.len().checked_sub(usize::from(count))?;
            let suffix = &self.sealed[start..];
            if count == 0 || suffix.iter().any(|e| e.kind == journal::DEPOSIT_KIND) {
                return None;
            }
            let mut data = vec![wire::PROCESS];
            data.extend(self.prefix(start)?);
            data.push(count);
            for byte in 0..count.div_ceil(8) {
                data.push(u8::MAX >> 8u8.saturating_sub(count - byte * 8));
            }
            data.extend_from_slice(bytemuck::cast_slice(suffix));
            Some(data)
        }
    }
}

#[cfg(all(test, feature = "client"))]
mod tests {
    use super::*;
    use crate::{
        journal::{Domain, HashLog},
        points,
        wire::{ChunkEntry, Instruction},
    };
    use bytemuck::{bytes_of, from_bytes_mut};

    const KEY: Bytes32 = [7; 32];
    const MINT: Bytes32 = [8; 32];
    const INC: [u8; 8] = 31u64.to_le_bytes();
    const FIRST: usize = 640;

    fn read(data: &[u8]) -> Option<Retained<'_>> {
        Retained::parse(data, &KEY, &MINT, &INC)
    }

    fn account_mut(data: &mut [u8]) -> &mut MockAccount {
        from_bytes_mut(&mut data[..size_of::<MockAccount>()])
    }

    fn entry(i: u64) -> ExcludedEntry {
        ExcludedEntry {
            commitment: points::public_commitment(i + 1).unwrap(),
            kind: journal::TRANSFER_KIND,
            src: [i as u8; 32],
            src_inc: (1000 + i).to_le_bytes(),
            rest: [42; 32],
        }
    }

    // Construct account bytes independently of the program writers.
    fn fixture(
        capacity: u64,
        pending: &[ExcludedEntry],
        sealed: &[ExcludedEntry],
        removed: usize,
    ) -> Vec<u8> {
        let mut account = MockAccount::zeroed();
        account.mint = MINT;
        let state = &mut account.state;
        state.flags = 1u32.to_le_bytes();
        state.max_pending = capacity.to_le_bytes();
        state.incarnation = INC;
        state.pending.bucket_seq = 5u64.to_le_bytes();
        state.pending.log = HashLog::empty(Domain::Pending, &KEY, &INC, 5);
        for e in pending {
            state
                .pending
                .log
                .append(Domain::Pending, e.commitment, meta(e))
                .unwrap();
        }
        state.pending.return_count = (pending
            .iter()
            .filter(|e| e.kind == journal::RETURN_KIND)
            .count() as u64)
            .to_le_bytes();
        state.sealed.bucket_seq = 3u64.to_le_bytes();
        let mut log = HashLog::empty(Domain::Pending, &KEY, &INC, 3);
        let left = sealed.len() - removed;
        for e in &sealed[..left] {
            log.append(Domain::Pending, e.commitment, meta(e)).unwrap();
        }
        state.cursor.remaining = log.count;
        state.cursor.target = log.digest;
        let current_sum = log.aggregate;
        for e in &sealed[left..] {
            log.append(Domain::Pending, e.commitment, meta(e)).unwrap();
        }
        log.aggregate = current_sum;
        state.sealed.log = log;
        let mut bytes = bytes_of(&account).to_vec();
        bytes.extend_from_slice(bytes_of(&Header::new(&account, &KEY, 1).unwrap()));
        bytes.extend_from_slice(bytemuck::cast_slice(&sealed[..left]));
        bytes.resize(FIRST + capacity as usize * 105, 0);
        bytes.extend_from_slice(bytemuck::cast_slice(pending));
        bytes.resize(account_len(capacity).unwrap(), 0);
        bytes
    }

    #[test]
    fn boundaries_and_layout_are_exact() {
        assert_eq!(account_len(0), None);
        assert_eq!(account_len(1), Some(850));
        assert_eq!(account_len(256), Some(54_400));
        assert_eq!(account_len(257), None);
        assert_eq!(account_len(u64::MAX), None);
        let e = entry(17);
        let mut expected = e.commitment.to_vec();
        expected.push(e.kind);
        expected.extend(e.src);
        expected.extend(e.src_inc);
        expected.extend(e.rest);
        assert_eq!(bytes_of(&e), &expected);
        assert_eq!(bytes_of(&e).len(), 105);
        assert_eq!(size_of::<Requeue>(), 145);
        assert_eq!(size_of::<Header>(), 40);
        assert!(Instruction::parse(&[INIT]).is_none());
        assert!(Instruction::parse(&[REQUEUE]).is_none());
    }

    #[test]
    fn partial_seal_restarts_from_live_bytes_and_reconstructs_wire_suffix() {
        let returned = ExcludedEntry {
            kind: journal::RETURN_KIND,
            ..entry(8)
        };
        let sealed = [entry(1), entry(2), returned, entry(4)];
        let bytes = fixture(4, &[entry(5), returned], &sealed, 1);
        let view = read(&bytes).unwrap();
        assert_eq!(view.pending.len(), 2);
        assert_eq!(view.sealed.len(), 3);
        assert_ne!(
            view.account.state.sealed.log.digest,
            view.account.state.cursor.target
        );
        assert_eq!(view.prefix(3), Some(view.account.state.cursor.target));
        assert!(view.prefix(4).is_none());
        assert!(view.exclusion_chunk(0).is_none());
        assert!(view.exclusion_chunk(4).is_none());
        let encoded = view.exclusion_chunk(2).unwrap();
        assert_eq!(encoded.len(), 35 + 2 * 105);
        assert_eq!(encoded[34], 3);
        let Some(Instruction::Process(chunk)) = Instruction::parse(&encoded) else {
            panic!()
        };
        let first = Domain::Pending.fold(
            &Domain::Pending.genesis(&KEY, &INC, 3),
            &sealed[0].commitment,
            &meta(&sealed[0]),
        );
        assert_eq!(*chunk.prefix, first);
        assert!(chunk.trailer.is_none());
        for (expected, actual) in sealed[1..3].iter().zip(chunk.entries()) {
            let ChunkEntry::Excluded(actual) = actual else {
                panic!()
            };
            assert_eq!(bytes_of(actual), bytes_of(expected));
        }
        assert_eq!(view.prefix(0), Some(Domain::Pending.genesis(&KEY, &INC, 3)));
    }

    #[test]
    fn no_deposit_exclusion_and_empty_bucket_states() {
        let deposit = ExcludedEntry {
            kind: journal::DEPOSIT_KIND,
            src: KEY,
            src_inc: INC,
            rest: journal::deposit_rest(3),
            ..entry(2)
        };
        let bytes = fixture(3, &[], &[deposit, entry(1)], 0);
        let view = read(&bytes).unwrap();
        assert!(view.exclusion_chunk(1).is_some());
        assert!(view.exclusion_chunk(2).is_none());
        let mut empty = fixture(1, &[], &[], 0);
        assert!(read(&empty).unwrap().exclusion_chunk(1).is_none());
        let state = &mut account_mut(&mut empty).state;
        state.sealed = Zeroable::zeroed();
        state.cursor = Zeroable::zeroed();
        assert!(read(&empty).is_some());
        let foreign = ExcludedEntry {
            src: [0; 32],
            ..deposit
        };
        assert!(read(&fixture(1, &[foreign], &[], 0)).is_none());
        let stale = ExcludedEntry {
            src_inc: [0; 8],
            ..deposit
        };
        assert!(read(&fixture(1, &[stale], &[], 0)).is_none());
    }

    #[test]
    fn empty_seal_and_cursor_must_be_cleared_together() {
        // Empty Seal still authenticates a genesis digest. No entry bytes change here.
        let bytes = fixture(1, &[], &[], 0);
        assert!(read(&bytes).is_some());
        let mut without_seal = bytes.clone();
        account_mut(&mut without_seal).state.sealed = Zeroable::zeroed();
        assert!(read(&without_seal).is_none());
        let mut without_cursor = bytes;
        account_mut(&mut without_cursor).state.cursor = Zeroable::zeroed();
        assert!(read(&without_cursor).is_none());
        account_mut(&mut without_cursor).state.sealed = Zeroable::zeroed();
        assert!(read(&without_cursor).is_some());
    }

    #[test]
    fn reject_bad_identity_header_length_positions_and_contents() {
        let bytes = fixture(5, &[entry(9)], &[entry(1), entry(2), entry(3), entry(4)], 0);
        assert!(read(&bytes).is_some());
        assert!(Retained::parse(&bytes, &[6; 32], &MINT, &INC).is_none());
        assert!(Retained::parse(&bytes, &KEY, &[6; 32], &INC).is_none());
        assert!(Retained::parse(&bytes, &KEY, &MINT, &[6; 8]).is_none());
        for end in [0, 599, 600, 639, 640, bytes.len() - 1] {
            assert!(read(&bytes[..end]).is_none());
        }
        let mut extra = bytes.clone();
        extra.push(0);
        assert!(read(&extra).is_none());
        for at in (600..640).chain([FIRST + 4 * 105, bytes.len() - 1]) {
            let mut corrupt = bytes.clone();
            corrupt[at] ^= 1;
            assert!(read(&corrupt).is_none(), "offset {at}");
        }
        for pos in [0, 1, 2, 3, 5] {
            for offset in [0, 31, 32, 33, 64, 65, 72, 73, 104] {
                let mut corrupt = bytes.clone();
                corrupt[FIRST + pos * 105 + offset] ^= 1;
                assert!(read(&corrupt).is_none(), "entry {pos} offset {offset}");
            }
            let mut gap = bytes.clone();
            gap[FIRST + pos * 105..FIRST + (pos + 1) * 105].fill(0);
            assert!(read(&gap).is_none());
        }
        let mut duplicate = bytes.clone();
        duplicate.copy_within(FIRST..FIRST + 105, FIRST + 105);
        assert!(read(&duplicate).is_none());
        let mut reordered = bytes.clone();
        reordered[FIRST..FIRST + 210].rotate_left(105);
        assert!(read(&reordered).is_none());
        // Equal witnesses at different authenticated positions are legitimate.
        assert!(read(&fixture(2, &[], &[entry(1), entry(1)], 0)).is_some());
    }

    #[test]
    fn reject_invalid_snapshot_and_even_authenticated_invalid_kinds() {
        let returned = ExcludedEntry {
            kind: journal::RETURN_KIND,
            ..entry(3)
        };
        let bytes = fixture(2, &[returned], &[entry(1)], 0);
        type Edit = fn(&mut wire::AccountState);
        let edits: [Edit; 14] = [
            |s| s.flags = [0; 4],
            |s| s.max_pending = 1u64.to_le_bytes(),
            |s| s.pending.log.aggregate[0] ^= 1,
            |s| s.pending.log.digest[0] ^= 1,
            |s| s.pending.log.count = [255; 8],
            |s| s.pending.return_count = [0; 8],
            |s| s.pending.bucket_seq = s.sealed.bucket_seq,
            |s| s.sealed.log.aggregate[0] ^= 1,
            |s| s.sealed.log.digest[0] ^= 1,
            |s| s.sealed.log.count = [0; 8],
            |s| s.sealed.bucket_seq = [0; 8],
            |s| s.cursor.remaining = [255; 8],
            |s| s.cursor.remaining = [0; 8],
            |s| s.cursor.target[0] ^= 1,
        ];
        for edit in edits {
            let mut bad = bytes.clone();
            edit(&mut account_mut(&mut bad).state);
            assert!(read(&bad).is_none());
        }
        let bad = ExcludedEntry {
            kind: 255,
            ..entry(0)
        };
        assert!(read(&fixture(1, &[], &[bad], 0)).is_none());
        let bad = ExcludedEntry {
            commitment: points::IDENTITY,
            ..entry(0)
        };
        assert!(read(&fixture(1, &[bad], &[], 0)).is_none());
    }

    #[test]
    fn byte_count_limits_a_chunk_even_when_the_bank_holds_256_entries() {
        let entries = vec![entry(12); 256];
        let bytes = fixture(256, &entries, &entries, 0);
        let view = read(&bytes).unwrap();
        for n in [1u8, 7, 8, 9, 16, 255] {
            let encoded = view.exclusion_chunk(n).unwrap();
            let Some(Instruction::Process(chunk)) = Instruction::parse(&encoded) else {
                panic!()
            };
            assert_eq!(chunk.count(), n);
            assert_eq!(chunk.entries().count(), usize::from(n));
            assert_eq!(
                encoded.len(),
                34 + usize::from(n).div_ceil(8) + 105 * usize::from(n)
            );
            assert!(chunk
                .entries()
                .all(|e| matches!(e, ChunkEntry::Excluded(_))));
        }
    }
}
