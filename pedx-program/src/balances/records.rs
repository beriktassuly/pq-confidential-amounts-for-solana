//! Program-side operations on the two preallocated account-local banks.
use super::*;
use core::mem::size_of;
use pedx_core::{
    retained::{self, Header},
    wire::{Chunk, ChunkEntry, ExcludedEntry},
};

const BAD: ProgramError = ProgramError::InvalidAccountData;

pub(super) fn raw<'a, 'info>(
    program_id: &Address,
    info: &'a AccountInfo<'info>,
) -> Result<RefMut<'a, &'info mut [u8]>, ProgramError> {
    if info.owner != program_id {
        return Err(ProgramError::IncorrectProgramId);
    }
    if !info.is_writable {
        return Err(ProgramError::InvalidArgument);
    }
    info.try_borrow_mut_data()
}

pub(super) struct Banks<'a> {
    header: &'a mut Header,
    pending: &'a mut [ExcludedEntry],
    sealed: &'a mut [ExcludedEntry],
}

/// Replaced and unrelated accounts are ineligible for returns. For a live
/// matching prefix, a malformed extension must instead abort the transaction.
#[inline(always)]
pub(super) fn live_prefix(data: &[u8], mint: &Bytes32, incarnation: &[u8; 8]) -> Option<()> {
    let (prefix, _) = data.split_at_checked(size_of::<MockAccount>())?;
    let src = bytemuck::from_bytes::<MockAccount>(prefix);
    if src.state.flags != INITIALIZED || src.mint != *mint || src.state.incarnation != *incarnation
    {
        return None;
    }
    Some(())
}

pub(super) fn split<'a>(
    bytes: &'a mut [u8],
    key: &Bytes32,
) -> Result<(&'a mut MockAccount, Option<Banks<'a>>), ProgramError> {
    let len = bytes.len();
    let (prefix, storage) = bytes
        .split_at_mut_checked(size_of::<MockAccount>())
        .ok_or(BAD)?;
    let account = bytemuck::try_from_bytes_mut::<MockAccount>(prefix).map_err(|_| BAD)?;
    if storage.is_empty() {
        return Ok((account, None));
    }
    let (header, slots) = storage
        .split_at_mut_checked(size_of::<Header>())
        .ok_or(BAD)?;
    let header = bytemuck::try_from_bytes_mut::<Header>(header).map_err(|_| BAD)?;
    header.validate(account, key, len).ok_or(BAD)?;
    let slots = bytemuck::try_cast_slice_mut::<_, ExcludedEntry>(slots).map_err(|_| BAD)?;
    let (a, b) = slots.split_at_mut(slots.len() / 2);
    let (pending, sealed) = if header.pending_bank() == 0 {
        (a, b)
    } else {
        (b, a)
    };
    Ok((
        account,
        Some(Banks {
            header,
            pending,
            sealed,
        }),
    ))
}

impl Banks<'_> {
    /// Called after a successful authenticated append.
    pub(super) fn push(&mut self, state: &AccountState, entry: ExcludedEntry) -> ProgramResult {
        let at = u64::from_le_bytes(state.pending.log.count)
            .checked_sub(1)
            .ok_or(BAD)?;
        *self.pending.get_mut(at as usize).ok_or(BAD)? = entry;
        Ok(())
    }

    pub(super) fn clear_pending(&mut self, count: [u8; 8]) -> ProgramResult {
        let used = self
            .pending
            .get_mut(..u64::from_le_bytes(count) as usize)
            .ok_or(BAD)?;
        bytemuck::cast_slice_mut::<_, u8>(used).fill(0);
        Ok(())
    }

    pub(super) fn rotate(self, account: &MockAccount, key: &Bytes32) -> ProgramResult {
        *self.header = Header::new(account, key, self.header.pending_bank() ^ 1).ok_or(BAD)?;
        Ok(())
    }

    pub(super) fn check_suffix(&self, start: u64, chunk: &Chunk<'_>) -> ProgramResult {
        let start = start as usize;
        let entries = self
            .sealed
            .get(start..start + usize::from(chunk.count()))
            .ok_or(BAD)?;
        for (witness, claim) in entries.iter().zip(chunk.entries()) {
            let matches = match claim {
                ChunkEntry::Accepted(e) => {
                    e.commitment == witness.commitment && e.meta == retained::meta(witness)
                }
                ChunkEntry::Excluded(e) => bytemuck::bytes_of(e) == bytemuck::bytes_of(witness),
            };
            if !matches {
                return Err(BAD);
            }
        }
        Ok(())
    }

    pub(super) fn clear_suffix(self, start: u64, count: u8) -> ProgramResult {
        let start = start as usize;
        let entries = self
            .sealed
            .get_mut(start..start + usize::from(count))
            .ok_or(BAD)?;
        bytemuck::cast_slice_mut::<_, u8>(entries).fill(0);
        Ok(())
    }
}

pub(crate) fn init(
    program_id: &Address,
    accounts: &[AccountInfo],
    payload: &[u8],
) -> ProgramResult {
    let init = bytemuck::try_from_bytes::<wire::Init>(payload)
        .map_err(|_| reject(PedxError::InvalidWire))?;
    let [info, owner, mint] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    let mut data = raw(program_id, info)?;
    let len = retained::account_len(u64::from_le_bytes(init.max_pending))
        .ok_or(reject(PedxError::MaxPendingRange))?;
    if data.len() != len {
        return Err(BAD);
    }
    let (prefix, storage) = data.split_at_mut(size_of::<MockAccount>());
    let account = bytemuck::try_from_bytes_mut::<MockAccount>(prefix).map_err(|_| BAD)?;
    if account.state.flags != [0; 4] {
        return Err(ProgramError::AccountAlreadyInitialized);
    }
    // A preloaded mock uses its existing authority. Completely zero accounts
    // from CreateAccount additionally require a signature by the account key.
    if account.owner == [0; 32] && account.mint == [0; 32] {
        if !info.is_signer || !owner.is_signer {
            return Err(ProgramError::MissingRequiredSignature);
        }
        if bytemuck::bytes_of(account).iter().any(|&b| b != 0) {
            return Err(BAD);
        }
        account.owner = owner.key.to_bytes();
        account.mint = mint.key.to_bytes();
    }
    if authorize(program_id, account, owner, mint)? != wire::ACTIVE {
        return Err(reject(PedxError::ModeBlocked));
    }
    // Fixed-size comparisons use memcmp and avoid scanning 53 KiB bytewise in SBF.
    static ZERO: [u8; 1024] = [0; 1024];
    if storage
        .chunks(ZERO.len())
        .any(|part| part != &ZERO[..part.len()])
    {
        return Err(BAD);
    }
    initialize(
        &mut account.state,
        mint.key.as_array(),
        info.key.as_array(),
        init,
    )?;
    let header = Header::new(account, info.key.as_array(), 0).ok_or(BAD)?;
    storage[..size_of::<Header>()].copy_from_slice(bytemuck::bytes_of(&header));
    Ok(())
}

pub(crate) fn requeue(
    program_id: &Address,
    accounts: &[AccountInfo],
    payload: &[u8],
) -> ProgramResult {
    let item = bytemuck::try_from_bytes::<retained::Requeue>(payload)
        .map_err(|_| reject(PedxError::InvalidWire))?;
    let [info, owner, mint] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    let mut data = raw(program_id, info)?;
    let (account, banks) = split(&mut data, info.key.as_array())?;
    let mut banks = banks.ok_or(BAD)?;
    if authorize(program_id, account, owner, mint)? >= wire::FROZEN {
        return Err(reject(PedxError::ModeBlocked));
    }
    if item.entry.kind != journal::RETURN_KIND {
        return Err(reject(PedxError::InvalidWire));
    }
    let proof = wire::RequeueReturn {
        expected_incarnation: item.expected_incarnation,
        prefix: item.prefix,
        commitment: item.entry.commitment,
        meta: retained::meta(&item.entry),
    };
    sealed::requeue_return(&mut account.state, info.key.as_array(), &proof)?;
    banks.push(&account.state, item.entry)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{balances::test_support::*, process_instruction};
    use bytemuck::{bytes_of, bytes_of_mut, Zeroable};

    fn wrapped() -> Source {
        let mut account = mock(&DST, DST_INC);
        account.state.max_pending = 2u64.to_le_bytes();
        account.public_balance = 20u64.to_le_bytes();
        let mut source = Source::with_state(&DST, &account);
        let header = Header::new(&account, DST.as_array(), 0).unwrap();
        source.data.extend_from_slice(bytes_of(&header));
        source.data.resize(retained::account_len(2).unwrap(), 0);
        source
    }

    fn send(source: &mut Source, signer: bool, mode: u8, data: &[u8]) -> ProgramResult {
        let owner = Address::new_from_array(OWNER_KEY);
        let mut config = wire::MintConfig {
            mode,
            authority: AUTHORITY.to_bytes(),
        };
        let mut owner_lamports = 1;
        let mut mint_lamports = 1;
        let accounts = [
            source.info(),
            AccountInfo::new(
                &owner,
                signer,
                false,
                &mut owner_lamports,
                &mut [],
                &PROGRAM,
                false,
            ),
            AccountInfo::new(
                &MINT,
                false,
                false,
                &mut mint_lamports,
                bytes_of_mut(&mut config),
                &PROGRAM,
                false,
            ),
        ];
        process_instruction(&PROGRAM, &accounts, data)
    }

    fn ix(op: u8, value: &impl bytemuck::Pod) -> Vec<u8> {
        let mut bytes = vec![op];
        bytes.extend_from_slice(bytes_of(value));
        bytes
    }

    #[test]
    fn malformed_or_existing_storage_cannot_be_initialized() {
        let mut dst = wrapped();
        let init = wire::Init {
            max_pending: 2u64.to_le_bytes(),
            ..wire::Init::zeroed()
        };
        let retained = ix(retained::INIT, &init);
        let basic = ix(wire::INIT, &init);
        let before = dst.data.clone();
        for data in [&basic, &retained] {
            assert_eq!(
                send(&mut dst, true, wire::ACTIVE, data),
                Err(ProgramError::AccountAlreadyInitialized)
            );
            assert_eq!(dst.data, before);
        }
        dst.data[600..].fill(0);
        dst.data[..size_of::<AccountState>()].fill(0);
        let before = dst.data.clone();
        assert_eq!(send(&mut dst, true, wire::ACTIVE, &basic), Err(BAD));
        assert_eq!(
            send(&mut dst, false, wire::ACTIVE, &retained),
            Err(ProgramError::MissingRequiredSignature)
        );
        assert_eq!(
            send(&mut dst, true, wire::GRACE, &retained),
            Err(reject(PedxError::ModeBlocked))
        );
        dst.writable = false;
        assert_eq!(
            send(&mut dst, true, wire::ACTIVE, &retained),
            Err(ProgramError::InvalidArgument)
        );
        dst.writable = true;
        dst.owner = STRANGER;
        assert_eq!(
            send(&mut dst, true, wire::ACTIVE, &retained),
            Err(ProgramError::IncorrectProgramId)
        );
        dst.owner = PROGRAM;
        assert_eq!(dst.data, before);
        *dst.data.last_mut().unwrap() = 1;
        assert_eq!(send(&mut dst, true, wire::ACTIVE, &retained), Err(BAD));
        dst.data.truncate(600);
        assert_eq!(send(&mut dst, true, wire::ACTIVE, &retained), Err(BAD));
        assert_eq!(
            send(&mut dst, true, wire::ACTIVE, &[retained::INIT]),
            Err(reject(PedxError::InvalidWire))
        );
    }

    #[test]
    fn legacy_pop_cannot_write_a_return_without_a_witness() {
        let mut dst = wrapped();
        let entry = return_rec(3, &SRC_A, A_INC).excluded();
        let (account, _) = split(&mut dst.data, DST.as_array()).unwrap();
        let log = &mut account.state.return_overflow;
        let prefix = log.digest;
        let meta = retained::meta(&entry);
        log.append(Domain::Overflow, entry.commitment, meta)
            .unwrap();
        let pop = retained::Requeue {
            expected_incarnation: DST_INC,
            prefix,
            entry,
        };
        let legacy = wire::RequeueReturn {
            expected_incarnation: DST_INC,
            prefix,
            commitment: entry.commitment,
            meta,
        };
        let before = dst.data.clone();
        let good = ix(retained::REQUEUE, &pop);
        let mut bad = pop;
        bad.entry.kind = journal::TRANSFER_KIND;
        for data in [
            ix(wire::REQUEUE_RETURN, &legacy),
            ix(retained::REQUEUE, &bad),
            vec![retained::REQUEUE],
        ] {
            assert_eq!(
                send(&mut dst, true, wire::ACTIVE, &data),
                Err(reject(PedxError::InvalidWire))
            );
        }
        assert_eq!(
            send(&mut dst, false, wire::ACTIVE, &good),
            Err(ProgramError::MissingRequiredSignature)
        );
        assert_eq!(
            send(&mut dst, true, wire::FROZEN, &good),
            Err(reject(PedxError::ModeBlocked))
        );
        assert_eq!(dst.data, before);
        send(&mut dst, true, wire::GRACE, &good).unwrap();
        let (account, banks) = split(&mut dst.data, DST.as_array()).unwrap();
        assert_eq!(bytes_of(&banks.unwrap().pending[0]), bytes_of(&entry));
        assert_eq!(account.state.pending.return_count, 1u64.to_le_bytes());
        assert_eq!(account.state.return_overflow.count, [0; 8]);
        dst.data.truncate(600);
        assert_eq!(send(&mut dst, true, wire::GRACE, &good), Err(BAD));
    }

    #[test]
    fn process_compares_both_entry_encodings_to_stored_suffix() {
        let mut dst = wrapped();
        let genesis = Domain::Pending.genesis(DST.as_array(), &DST_INC, 0);
        send(
            &mut dst,
            true,
            wire::ACTIVE,
            &ix(wire::DEPOSIT, &2u64.to_le_bytes()),
        )
        .unwrap();
        send(&mut dst, true, wire::ACTIVE, &[wire::SEAL]).unwrap();
        let (account, banks) = split(&mut dst.data, DST.as_array()).unwrap();
        let banks = banks.unwrap();
        assert_eq!(account.state.cursor.remaining, 1u64.to_le_bytes());
        assert_eq!(
            bytes_of(&banks.sealed[0]),
            bytes_of(&deposit_rec(2).excluded())
        );
        banks.sealed[0].rest[0] ^= 1;
        for pick in [Pick::Accept(deposit_rec(2)), Pick::Exclude(deposit_rec(2))] {
            let data = chunk_data_with_available(&genesis, &[pick], &owner_write(0, 1), pt(2));
            let before = dst.data.clone();
            assert_eq!(send(&mut dst, true, wire::ACTIVE, &data), Err(BAD));
            assert_eq!(dst.data, before);
        }
    }

    #[test]
    fn reject_truncated_extended_layout_and_header_substitution() {
        let deposit = ix(wire::DEPOSIT, &2u64.to_le_bytes());
        for offset in [600, 605, 606, 608, 639] {
            let mut dst = wrapped();
            dst.data[offset] ^= 1;
            let before = dst.data.clone();
            assert_eq!(send(&mut dst, true, wire::ACTIVE, &deposit), Err(BAD));
            assert_eq!(dst.data, before);
        }
        let mut dst = wrapped();
        dst.key = SRC_A;
        assert_eq!(send(&mut dst, true, wire::ACTIVE, &deposit), Err(BAD));
        dst.key = DST;
        dst.data.pop();
        assert_eq!(send(&mut dst, true, wire::ACTIVE, &deposit), Err(BAD));
    }

    #[test]
    fn only_a_matching_live_prefix_reaches_the_bank_parser() {
        let mut dst = wrapped();
        let validate = |data: &[u8]| live_prefix(data, MINT.as_array(), &DST_INC);
        assert!(validate(&dst.data[..599]).is_none());
        assert!(validate(&dst.data[..600]).is_some());
        assert!(live_prefix(&dst.data, STRANGER.as_array(), &DST_INC).is_none());
        assert!(live_prefix(&dst.data, MINT.as_array(), &A_INC).is_none());
        dst.data[600] ^= 1;
        assert!(validate(&dst.data).is_some());
        assert!(split(&mut dst.data, DST.as_array()).is_err());
        dst.data[0] = 0;
        assert!(validate(&dst.data).is_none());
    }
}
