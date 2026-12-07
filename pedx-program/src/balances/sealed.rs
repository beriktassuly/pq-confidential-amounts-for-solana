use super::{next_owner_seq, reset_pending, save_available, INITIALIZED};
use crate::reject;
use pedx_core::{
    error::PedxError,
    journal::{self, Domain},
    points,
    wire::{AccountState, Chunk, ChunkEntry, Cursor, ExcludedEntry, MockAccount, Sealed},
    Bytes32,
};
use solana_account_info::AccountInfo;
use solana_address::Address;
use solana_program_error::ProgramError;

pub(super) fn seal(state: &mut AccountState, key: &Bytes32) -> Result<(), ProgramError> {
    if state.cursor.remaining != [0; 8] || state.sealed.log.count != [0; 8] {
        return Err(reject(PedxError::SealedOccupied));
    }
    state.sealed = Sealed {
        log: state.pending.log,
        bucket_seq: state.pending.bucket_seq,
    };
    state.cursor = Cursor {
        target: state.sealed.log.digest,
        remaining: state.sealed.log.count,
    };
    reset_pending(state, key)
}

pub(super) fn process_chunk<'info>(
    program_id: &Address,
    account: &AccountInfo<'info>,
    destination: &mut MockAccount,
    extra: &[AccountInfo<'info>],
    chunk: &Chunk<'_>,
) -> Result<(), ProgramError> {
    let state = &mut destination.state;
    let remaining = u64::from_le_bytes(state.cursor.remaining)
        .checked_sub(u64::from(chunk.count()))
        .ok_or(reject(PedxError::ChunkCount))?;
    let mut digest = *chunk.prefix;
    for entry in chunk.entries() {
        let (commitment, meta) = match entry {
            ChunkEntry::Accepted(entry) => (&entry.commitment, entry.meta),
            ChunkEntry::Excluded(entry) => (&entry.commitment, exclusion_meta(entry)),
        };
        digest = Domain::Pending.fold(&digest, commitment, &meta);
    }
    if digest != state.cursor.target {
        return Err(reject(PedxError::ChunkDigest));
    }
    if remaining == 0
        && *chunk.prefix
            != Domain::Pending.genesis(
                account.key.as_array(),
                &state.incarnation,
                u64::from_le_bytes(state.sealed.bucket_seq),
            )
    {
        return Err(reject(PedxError::ChunkGenesis));
    }

    // One aggregate per class lets homogeneous chunks subtract from sealed
    // and, where applicable, add to available once per chunk.
    let mut accepted = None;
    let mut excluded = None;
    for entry in chunk.entries() {
        match entry {
            ChunkEntry::Accepted(entry) => collect(&mut accepted, entry.commitment)?,
            ChunkEntry::Excluded(entry) => collect(&mut excluded, entry.commitment)?,
        }
    }
    let mut sealed_agg = state.sealed.log.aggregate;
    for amount in [accepted, excluded].into_iter().flatten() {
        sealed_agg =
            points::subtract(sealed_agg, amount).ok_or(ProgramError::InvalidAccountData)?;
    }
    if remaining == 0 && sealed_agg != points::IDENTITY {
        return Err(reject(PedxError::SealedAggregate));
    }
    let owner_update = if let Some(amount) = accepted {
        let trailer = chunk.trailer.ok_or(reject(PedxError::InvalidWire))?;
        let seq = next_owner_seq(state, &trailer.owner)?;
        let available =
            points::add(state.available, amount).ok_or(ProgramError::InvalidAccountData)?;
        if available != trailer.exp_available {
            return Err(reject(PedxError::AvailableMismatch));
        }
        Some((available, &trailer.owner, seq))
    } else {
        None
    };

    let mut next_source = extra.iter().peekable();
    let mint = destination.mint;
    let incarnation = destination.state.incarnation;
    if excluded.is_some() {
        for entry in chunk.entries() {
            if let ChunkEntry::Excluded(entry) = entry {
                let meta = exclusion_meta(entry);
                let returned = match entry.kind {
                    journal::RETURN_KIND => false,
                    journal::TRANSFER_KIND if entry.src == *account.key.as_array() => {
                        return_credit(
                            destination,
                            &mint,
                            account.key.as_array(),
                            incarnation,
                            entry,
                            meta,
                        )?
                    }
                    journal::TRANSFER_KIND => {
                        let source = if next_source
                            .peek()
                            .is_some_and(|a| a.key.as_array() == &entry.src)
                        {
                            next_source.next()
                        } else {
                            extra.iter().find(|a| a.key.as_array() == &entry.src)
                        }
                        .ok_or(reject(PedxError::MissingReturnSource))?;
                        try_return(
                            program_id,
                            source,
                            destination,
                            account.key.as_array(),
                            entry,
                            meta,
                        )?
                    }
                    journal::DEPOSIT_KIND => return Err(reject(PedxError::DepositExclusion)),
                    _ => return Err(reject(PedxError::UnknownExclusionKind)),
                };
                if !returned {
                    destination
                        .state
                        .parked
                        .append(Domain::Parked, entry.commitment, meta)
                        .ok_or(ProgramError::InvalidAccountData)?;
                }
            }
        }
    }

    let state = &mut destination.state;
    if let Some((available, owner, seq)) = owner_update {
        save_available(state, available, owner, seq);
    }
    if remaining == 0 {
        state.cursor = bytemuck::Zeroable::zeroed();
        state.sealed = bytemuck::Zeroable::zeroed();
    } else {
        state.sealed.log.aggregate = sealed_agg;
        state.cursor = Cursor {
            target: *chunk.prefix,
            remaining: remaining.to_le_bytes(),
        };
    }
    Ok(())
}

fn collect(aggregate: &mut Option<Bytes32>, point: Bytes32) -> Result<(), ProgramError> {
    *aggregate = Some(match *aggregate {
        Some(value) => points::add(value, point).ok_or(ProgramError::InvalidInstructionData)?,
        None => point,
    });
    Ok(())
}

fn exclusion_meta(entry: &ExcludedEntry) -> Bytes32 {
    journal::meta(entry.kind, &entry.src, &entry.src_inc, &entry.rest)
}

fn try_return(
    program_id: &Address,
    info: &AccountInfo,
    destination: &MockAccount,
    destination_key: &Bytes32,
    entry: &ExcludedEntry,
    meta: Bytes32,
) -> Result<bool, ProgramError> {
    if !info.is_writable {
        return Err(reject(PedxError::ReturnSourceReadOnly));
    }
    if info.owner != program_id || info.lamports() == 0 {
        return Ok(false);
    }
    let mut data = info.try_borrow_mut_data()?;
    let Ok(source) = bytemuck::try_from_bytes_mut::<MockAccount>(&mut data) else {
        return Ok(false);
    };
    return_credit(
        source,
        &destination.mint,
        destination_key,
        destination.state.incarnation,
        entry,
        meta,
    )
}

fn return_credit(
    source: &mut MockAccount,
    mint: &Bytes32,
    destination_key: &Bytes32,
    destination_inc: [u8; 8],
    entry: &ExcludedEntry,
    meta: Bytes32,
) -> Result<bool, ProgramError> {
    if source.state.flags != INITIALIZED
        || source.mint != *mint
        || source.state.incarnation != entry.src_inc
    {
        return Ok(false);
    }
    let pending = &mut source.state.pending;
    let count = u64::from_le_bytes(pending.return_count)
        .checked_add(1)
        .ok_or(ProgramError::ArithmeticOverflow)?;
    let return_meta = journal::meta(
        journal::RETURN_KIND,
        destination_key,
        &destination_inc,
        &meta,
    );
    pending
        .log
        .append(Domain::Pending, entry.commitment, return_meta)
        .ok_or(ProgramError::InvalidAccountData)?;
    pending.return_count = count.to_le_bytes();
    Ok(true)
}
