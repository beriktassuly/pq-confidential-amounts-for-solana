use super::*;

pub(super) fn withdraw_pq(
    account: &mut MockAccount,
    withdraw: &wire::Withdraw,
    extra: &[AccountInfo],
) -> Result<(), ProgramError> {
    let amount = u64::from_le_bytes(withdraw.amount);
    if amount == 0 {
        return Err(reject(PedxError::ZeroWithdraw));
    }
    let state = &mut account.state;
    require_incarnation(state, withdraw.expected_incarnation)?;
    let new_seq = next_owner_seq(state, &withdraw.owner)?;
    let commitment = points::public_commitment(amount).ok_or(ProgramError::InvalidArgument)?;
    let remaining =
        points::subtract(state.available, commitment).ok_or(ProgramError::InvalidAccountData)?;
    if remaining != points::IDENTITY {
        let instructions = extra
            .first()
            .ok_or(reject(PedxError::RangeProofUnavailable))?;
        check_range::<BatchedRangeProofU64Data>(instructions, &[remaining])?;
    }
    if remaining != withdraw.exp_available {
        return Err(reject(PedxError::AvailableMismatch));
    }
    let public = u64::from_le_bytes(account.public_balance)
        .checked_add(amount)
        .ok_or(ProgramError::ArithmeticOverflow)?;
    save_available(state, remaining, &withdraw.owner, new_seq);
    account.public_balance = public.to_le_bytes();
    Ok(())
}

pub(super) fn transfer_pq(
    program_id: &Address,
    accounts: &[AccountInfo],
    transfer: &wire::Transfer,
) -> Result<(), ProgramError> {
    let [src, dst, owner, mint, instructions] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    #[cfg(not(feature = "retained"))]
    let source = &mut *account_state(program_id, src)?;
    #[cfg(feature = "retained")]
    let mut source_data = records::raw(program_id, src)?;
    #[cfg(feature = "retained")]
    let (source, _) = records::split(&mut source_data, src.key.as_array())?;
    if authorize(program_id, source, owner, mint)? != wire::ACTIVE {
        return Err(reject(PedxError::ModeBlocked));
    }
    require_initialized(&source.state)?;
    let new_seq = next_owner_seq(&source.state, &transfer.owner)?;
    let commitment = transfer.commitment;
    if commitment == points::IDENTITY {
        return Err(reject(PedxError::IdentityCredit));
    }
    let remaining = points::subtract(source.state.available, commitment)
        .ok_or(reject(PedxError::InvalidTransferPoint))?;
    if remaining == points::IDENTITY {
        return Err(reject(PedxError::IdentityRemainder));
    }
    check_range::<BatchedRangeProofU128Data>(instructions, &[remaining, commitment])?;
    if transfer.src_inc != source.state.incarnation {
        return Err(reject(PedxError::SourceIncarnation));
    }
    let counter = u64::from_le_bytes(source.state.out_counter)
        .checked_add(1)
        .ok_or(ProgramError::ArithmeticOverflow)?;
    let rest = journal::transfer_rest(
        &transfer.ek_version,
        &transfer.ct,
        &transfer.enc,
        &transfer.nonce,
        &transfer.credit_anchor,
    );
    let meta = journal::meta(
        journal::TRANSFER_KIND,
        src.key.as_array(),
        &source.state.incarnation,
        &rest,
    );
    if src.key == dst.key {
        return Err(reject(PedxError::SelfTransfer));
    }
    #[cfg(not(feature = "retained"))]
    let receiver = &mut *account_state(program_id, dst)?;
    #[cfg(feature = "retained")]
    let mut receiver_data = records::raw(program_id, dst)?;
    #[cfg(feature = "retained")]
    let (receiver, banks) = records::split(&mut receiver_data, dst.key.as_array())?;
    require_initialized(&receiver.state)?;
    if receiver.mint != *mint.key.as_array() || receiver.state.ek_version != transfer.ek_version {
        return Err(reject(PedxError::RecipientMismatch));
    }
    append_credit(&mut receiver.state, commitment, meta)?;
    #[cfg(feature = "retained")]
    if let Some(mut banks) = banks {
        banks.push(
            &receiver.state,
            wire::ExcludedEntry {
                commitment,
                kind: journal::TRANSFER_KIND,
                src: src.key.to_bytes(),
                src_inc: transfer.src_inc,
                rest,
            },
        )?;
    }
    save_available(&mut source.state, remaining, &transfer.owner, new_seq);
    source.state.out_counter = counter.to_le_bytes();
    Ok(())
}

fn check_range<T>(instructions: &AccountInfo, commitments: &[Bytes32]) -> ProgramResult
where
    T: bytemuck::Pod + ZkProofData<BatchedRangeProofContext>,
{
    let context = verify_and_extract_context::<T, _>(&mut [].iter(), -1, Some(instructions))
        .map_err(|_| reject(PedxError::RangeProofUnavailable))?;
    for (i, expected) in commitments.iter().enumerate() {
        if context.commitments[i].0 != *expected || context.bit_lengths[i] != 64 {
            return Err(reject(PedxError::RangeContextMismatch));
        }
    }
    Ok(())
}
