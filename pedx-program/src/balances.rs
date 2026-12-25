use crate::{reject, verify_and_extract_context};
use core::cell::RefMut;
use pedx_core::{
    error::PedxError,
    journal::{self, Domain, HashLog},
    points, sha256,
    wire::{self, AccountState, Instruction, MintConfig, MockAccount, OwnerWrite, Pending},
    Bytes32,
};
use solana_account_info::AccountInfo;
use solana_address::Address;
use solana_clock::Clock;
use solana_program_error::{ProgramError, ProgramResult};
use solana_sysvar::Sysvar;
use solana_zk_elgamal_proof_interface::proof_data::{
    BatchedRangeProofContext, BatchedRangeProofU128Data, BatchedRangeProofU64Data, ZkProofData,
};

mod owner;
mod sealed;

#[cfg(test)]
mod chunk_tests;
#[cfg(test)]
mod dispatch_tests;
#[cfg(test)]
mod host_tests;
#[cfg(test)]
mod test_support;

const INITIALIZED: [u8; 4] = 1u32.to_le_bytes();

pub(super) fn process(
    program_id: &Address,
    accounts: &[AccountInfo],
    instruction: Instruction<'_>,
) -> Result<(), ProgramError> {
    match instruction {
        Instruction::Transfer(transfer) => {
            return owner::transfer_pq(program_id, accounts, transfer);
        }
        Instruction::SetMode(mode) => return set_mode(program_id, accounts, mode),
        _ => {}
    }
    let [account, owner, mint, extra @ ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    let mut account_data = account_state(program_id, account)?;
    let mode = authorize(program_id, &account_data, owner, mint)?;
    if let Instruction::Init(init) = instruction {
        if mode != wire::ACTIVE {
            return Err(reject(PedxError::ModeBlocked));
        }
        return initialize(
            &mut account_data.state,
            mint.key.as_array(),
            account.key.as_array(),
            init,
        );
    }
    require_initialized(&account_data.state)?;
    match instruction {
        Instruction::Deposit(amount) if mode == wire::ACTIVE => {
            deposit(&mut account_data, account.key.as_array(), amount)
        }
        Instruction::Apply(apply) if mode < wire::FROZEN => {
            apply_pending(&mut account_data.state, account.key.as_array(), apply)
        }
        Instruction::Seal if mode < wire::FROZEN => {
            sealed::seal(&mut account_data.state, account.key.as_array())
        }
        Instruction::Process(chunk) if mode < wire::FROZEN => {
            sealed::process_chunk(program_id, account, &mut account_data, extra, &chunk)
        }
        Instruction::Withdraw(withdraw) if mode < wire::FROZEN => {
            owner::withdraw_pq(&mut account_data, withdraw, extra)
        }
        Instruction::RequeueReturn(item) if mode < wire::FROZEN => {
            sealed::requeue_return(&mut account_data.state, account.key.as_array(), item)
        }
        _ => Err(reject(PedxError::ModeBlocked)),
    }
}

fn account_state<'a>(
    program_id: &Address,
    info: &'a AccountInfo,
) -> Result<RefMut<'a, MockAccount>, ProgramError> {
    if info.owner != program_id {
        return Err(ProgramError::IncorrectProgramId);
    }
    if !info.is_writable {
        return Err(ProgramError::InvalidArgument);
    }
    RefMut::filter_map(info.try_borrow_mut_data()?, |bytes| {
        bytemuck::try_from_bytes_mut(bytes).ok()
    })
    .map_err(|_| ProgramError::InvalidAccountData)
}

fn authorize(
    program_id: &Address,
    account: &MockAccount,
    owner: &AccountInfo,
    mint: &AccountInfo,
) -> Result<u8, ProgramError> {
    if !owner.is_signer || owner.key.as_array() != &account.owner {
        return Err(ProgramError::MissingRequiredSignature);
    }
    if mint.owner != program_id || mint.key.as_array() != &account.mint {
        return Err(ProgramError::IncorrectProgramId);
    }
    let data = mint.try_borrow_data()?;
    let config = bytemuck::try_from_bytes::<MintConfig>(&data)
        .map_err(|_| ProgramError::InvalidAccountData)?;
    if config.mode > wire::FROZEN {
        return Err(ProgramError::InvalidAccountData);
    }
    Ok(config.mode)
}

fn set_mode(program_id: &Address, accounts: &[AccountInfo], mode: u8) -> Result<(), ProgramError> {
    let [mint, authority] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if mint.owner != program_id {
        return Err(ProgramError::IncorrectProgramId);
    }
    if !mint.is_writable {
        return Err(ProgramError::InvalidArgument);
    }
    let mut data = mint.try_borrow_mut_data()?;
    let config = bytemuck::try_from_bytes_mut::<MintConfig>(&mut data)
        .map_err(|_| ProgramError::InvalidAccountData)?;
    if !authority.is_signer || authority.key.as_array() != &config.authority {
        return Err(reject(PedxError::WrongAuthority));
    }
    if mode < config.mode {
        return Err(reject(PedxError::ModeRollback));
    }
    config.mode = mode;
    Ok(())
}
fn require_initialized(state: &AccountState) -> Result<(), ProgramError> {
    if state.flags != INITIALIZED {
        return Err(ProgramError::UninitializedAccount);
    }
    Ok(())
}

fn initialize(
    state: &mut AccountState,
    mint: &Bytes32,
    key: &Bytes32,
    init: &wire::Init,
) -> ProgramResult {
    if state.flags != [0; 4] {
        return Err(ProgramError::AccountAlreadyInitialized);
    }
    let slot = Clock::get()?.slot.to_le_bytes();
    write_initial_state(state, mint, key, init, &slot)
}

/// Fills a fresh account. Split from `initialize` so that host tests can
/// supply the slot that the Clock sysvar provides on chain.
fn write_initial_state(
    state: &mut AccountState,
    mint: &Bytes32,
    key: &Bytes32,
    init: &wire::Init,
    slot: &[u8; 8],
) -> Result<(), ProgramError> {
    if !(1..=wire::MAX_PENDING_LIMIT).contains(&u64::from_le_bytes(init.max_pending)) {
        return Err(reject(PedxError::MaxPendingRange));
    }
    let digest = sha256(&[key, slot]);
    let incarnation = *digest
        .first_chunk()
        .ok_or(ProgramError::InvalidAccountData)?;
    *state = AccountState {
        flags: INITIALIZED,
        ek_hash: init.ek_hash,
        ek_version: init.ek_version,
        max_pending: init.max_pending,
        anchor: wire::initial_anchor(mint, key, &incarnation),
        pending: Pending {
            log: HashLog::empty(Domain::Pending, key, &incarnation, 0),
            return_count: [0; 8],
            bucket_seq: [0; 8],
        },
        parked: HashLog::empty(Domain::Parked, key, &incarnation, 0),
        return_overflow: HashLog::empty(Domain::Overflow, key, &incarnation, 0),
        incarnation,
        ..bytemuck::Zeroable::zeroed()
    };
    Ok(())
}
fn deposit(account: &mut MockAccount, key: &Bytes32, amount: u64) -> Result<(), ProgramError> {
    if amount == 0 {
        return Err(reject(PedxError::ZeroDeposit));
    }
    let public = u64::from_le_bytes(account.public_balance)
        .checked_sub(amount)
        .ok_or(reject(PedxError::PublicFunds))?;
    let commitment = points::public_commitment(amount).ok_or(ProgramError::InvalidArgument)?;
    let state = &mut account.state;
    let meta = journal::meta(
        journal::DEPOSIT_KIND,
        key,
        &state.incarnation,
        &journal::deposit_rest(amount),
    );
    append_credit(state, commitment, meta)?;
    account.public_balance = public.to_le_bytes();
    Ok(())
}

fn append_credit(
    state: &mut AccountState,
    commitment: Bytes32,
    meta: Bytes32,
) -> Result<(), ProgramError> {
    if pending_full(state) {
        return Err(reject(PedxError::PendingFull));
    }
    state
        .pending
        .log
        .append(Domain::Pending, commitment, meta)
        .ok_or(ProgramError::InvalidAccountData)
}

fn pending_full(state: &AccountState) -> bool {
    u64::from_le_bytes(state.pending.log.count) >= u64::from_le_bytes(state.max_pending)
}

fn require_incarnation(state: &AccountState, expected: [u8; 8]) -> ProgramResult {
    if expected != state.incarnation {
        return Err(reject(PedxError::OwnerIncarnation));
    }
    Ok(())
}

fn next_owner_seq(state: &AccountState, write: &OwnerWrite) -> Result<[u8; 8], ProgramError> {
    if state.anchor_seq != write.expected_seq {
        return Err(reject(PedxError::OwnerSeq));
    }
    Ok(u64::from_le_bytes(state.anchor_seq)
        .checked_add(1)
        .ok_or(ProgramError::ArithmeticOverflow)?
        .to_le_bytes())
}

fn save_available(state: &mut AccountState, value: Bytes32, write: &OwnerWrite, new_seq: [u8; 8]) {
    state.available = value;
    state.ae = write.ae;
    state.anchor = write.anchor;
    state.anchor_seq = new_seq;
}

fn apply_pending(
    state: &mut AccountState,
    key: &Bytes32,
    apply: &wire::Apply,
) -> Result<(), ProgramError> {
    require_incarnation(state, apply.expected_incarnation)?;
    if (apply.count, apply.digest) != (state.pending.log.count, state.pending.log.digest) {
        return Err(reject(PedxError::PendingSnapshot));
    }
    let new_seq = next_owner_seq(state, &apply.owner)?;
    let available = points::add(state.available, state.pending.log.aggregate)
        .ok_or(ProgramError::InvalidAccountData)?;
    if available != apply.exp_available {
        return Err(reject(PedxError::AvailableMismatch));
    }
    reset_pending(state, key)?;
    save_available(state, available, &apply.owner, new_seq);
    Ok(())
}

fn reset_pending(state: &mut AccountState, key: &Bytes32) -> Result<(), ProgramError> {
    let bucket_seq = u64::from_le_bytes(state.pending.bucket_seq)
        .checked_add(1)
        .ok_or(ProgramError::ArithmeticOverflow)?;
    state.pending = Pending {
        log: HashLog::empty(Domain::Pending, key, &state.incarnation, bucket_seq),
        return_count: [0; 8],
        bucket_seq: bucket_seq.to_le_bytes(),
    };
    Ok(())
}
