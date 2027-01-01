//! Token-2022 escrow for the single registered local mint. The trusted genesis
//! fixes the configuration and binding addresses. No instruction writes them
//! except the original monotone SetMode on the configuration.
use crate::{balances, reject};
use bytemuck::{bytes_of, try_from_bytes, try_from_bytes_mut, Zeroable};
use pedx_core::{
    error::PedxError,
    points,
    wire::{self, MintConfig, MockAccount},
};
use solana_account_info::AccountInfo;
use solana_address::Address;
use solana_cpi::invoke_signed;
use solana_program_error::{ProgramError, ProgramResult};
use spl_token_2022_interface::{
    extension::{BaseStateWithExtensions, ExtensionType, StateWithExtensions},
    id as token_id,
    instruction::transfer_checked,
    state::{Account, Mint},
};

const CONFIG: Address = Address::new_from_array([11; 32]);
const BINDING: Address = Address::new_from_array([12; 32]);
const SEED: &[u8] = b"pedx1/vault";
const LIVE: [u8; 4] = 1u32.to_le_bytes();
const CLOSED: [u8; 4] = 2u32.to_le_bytes();
const SHAPE: ProgramError = ProgramError::Custom(6400);
const AUTH: ProgramError = ProgramError::Custom(6401);
const LINK: ProgramError = ProgramError::Custom(6402);
const EXTENSION: ProgramError = ProgramError::Custom(6403);
const VALUE: ProgramError = ProgramError::Custom(6404);
const OCCUPIED: ProgramError = ProgramError::Custom(6405);
const INCARNATION: ProgramError = ProgramError::Custom(6406);

pub(super) fn process(program: &Address, accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    let [side, signer, config, rest @ ..] = accounts else {
        return Err(SHAPE);
    };
    if side.owner != program
        || !side.is_writable
        || config.key != &CONFIG
        || config.owner != program
    {
        return Err(LINK);
    }
    if !signer.is_signer {
        return Err(AUTH);
    }
    let mode = try_from_bytes::<MintConfig>(&config.try_borrow_data()?)
        .map_err(|_| SHAPE)?
        .mode;
    let [op, body @ ..] = data else {
        return Err(SHAPE);
    };
    if mode >= wire::FROZEN || (mode != wire::ACTIVE && matches!(op, 0x40 | 0x41)) {
        return Err(reject(PedxError::ModeBlocked));
    }
    match (*op, body) {
        (0x40, payload) if rest.is_empty() => {
            let init = try_from_bytes::<wire::Init>(payload).map_err(|_| SHAPE)?;
            if !side.is_signer || init.ek_hash == [0; 32] || init.ek_version == [0; 4] {
                return Err(AUTH);
            }
            let old = {
                let mut bytes = side.try_borrow_mut_data()?;
                let record = try_from_bytes_mut::<MockAccount>(&mut bytes).map_err(|_| SHAPE)?;
                if record.state.flags == CLOSED
                    && record.owner == signer.key.to_bytes()
                    && record.mint == CONFIG.to_bytes()
                    && record.public_balance == [0; 8]
                {
                    record.state.flags = [0; 4];
                    Some(record.state.incarnation)
                } else if bytes_of(record).iter().all(|v| *v == 0) {
                    record.owner = signer.key.to_bytes();
                    record.mint = CONFIG.to_bytes();
                    None
                } else {
                    return Err(OCCUPIED);
                }
            };
            balances::process(program, accounts, wire::Instruction::Init(init))?;
            let bytes = side.try_borrow_data()?;
            let record = try_from_bytes::<MockAccount>(&bytes).map_err(|_| SHAPE)?;
            if Some(record.state.incarnation) == old {
                return Err(INCARNATION);
            }
            Ok(())
        }
        (0x43, incarnation) if rest.is_empty() && incarnation.len() == 8 => {
            let mut bytes = side.try_borrow_mut_data()?;
            let record = try_from_bytes_mut::<MockAccount>(&mut bytes).map_err(|_| SHAPE)?;
            if record.owner != signer.key.to_bytes() || record.mint != CONFIG.to_bytes() {
                return Err(AUTH);
            }
            let s = &record.state;
            if s.flags != LIVE || s.incarnation != incarnation {
                return Err(INCARNATION);
            }
            if record.public_balance != [0; 8]
                || s.available != points::IDENTITY
                || s.pending.log.count != [0; 8]
                || s.sealed.log.count != [0; 8]
                || s.cursor.remaining != [0; 8]
                || s.parked.count != [0; 8]
                || s.return_overflow.count != [0; 8]
            {
                return Err(OCCUPIED);
            }
            // Logical close. Retain the last incarnation and the address owner.
            record.state = wire::AccountState {
                flags: CLOSED,
                incarnation: s.incarnation,
                ..wire::AccountState::zeroed()
            };
            Ok(())
        }
        (0x41 | 0x42, body) if body.len() == 16 => {
            let mut bytes = side.try_borrow_mut_data()?;
            let record = try_from_bytes_mut::<MockAccount>(&mut bytes).map_err(|_| SHAPE)?;
            if record.state.flags != LIVE || record.mint != CONFIG.to_bytes() {
                return Err(LINK);
            }
            if record.state.incarnation != body[..8] {
                return Err(INCARNATION);
            }
            let amount = u64::from_le_bytes(body[8..].try_into().map_err(|_| SHAPE)?);
            if amount == 0 {
                return Err(VALUE);
            }
            let incoming = *op == 0x41;
            let current = u64::from_le_bytes(record.public_balance);
            let next = if incoming {
                current.checked_add(amount)
            } else {
                current.checked_sub(amount)
            };
            record.public_balance = next.ok_or(VALUE)?.to_le_bytes();
            // All effects, including this tentative write, roll back on error.
            exchange(program, signer, rest, &record.owner, incoming, amount)
        }
        _ => Err(SHAPE),
    }
}

fn token_account(info: &AccountInfo, mint: &Address) -> Result<Account, ProgramError> {
    if info.owner != &token_id() || !info.is_writable {
        return Err(LINK);
    }
    let bytes = info.try_borrow_data()?;
    let record = StateWithExtensions::<Account>::unpack(&bytes)?;
    if record.base.mint != *mint || record.base.is_native.is_some() {
        return Err(LINK);
    }
    if record
        .get_extension_types()?
        .iter()
        .any(|x| *x != ExtensionType::ImmutableOwner)
    {
        return Err(EXTENSION);
    }
    Ok(record.base)
}

fn exchange<'a>(
    program: &Address,
    signer: &AccountInfo<'a>,
    rest: &[AccountInfo<'a>],
    owner: &[u8; 32],
    incoming: bool,
    amount: u64,
) -> ProgramResult {
    let [binding, mint, vault, user, authority, token] = rest else {
        return Err(SHAPE);
    };
    if binding.key != &BINDING
        || binding.owner != program
        || token.key != &token_id()
        || !token.executable
        || mint.owner != &token_id()
        || vault.key == user.key
    {
        return Err(LINK);
    }
    let config = binding.try_borrow_data()?;
    if config.len() != 64
        || config[..32] != mint.key.to_bytes()
        || config[32..] != vault.key.to_bytes()
    {
        return Err(LINK);
    }
    let decimals = {
        let bytes = mint.try_borrow_data()?;
        let record = StateWithExtensions::<Mint>::unpack(&bytes)?;
        if !record.get_extension_types()?.is_empty() {
            return Err(EXTENSION);
        }
        record.base.decimals
    };
    let seeds = [SEED, CONFIG.as_ref(), mint.key.as_ref(), vault.key.as_ref()];
    let (pda, bump) = Address::find_program_address(&seeds, program);
    let escrow = token_account(vault, mint.key)?;
    let wallet = token_account(user, mint.key)?;
    if authority.key != &pda
        || escrow.owner != pda
        || escrow.delegate.is_some()
        || escrow.close_authority.is_some()
        || wallet.owner.as_array() != owner
    {
        return Err(LINK);
    }
    // Native Token-2022 enforces delegated allowances for incoming transfers.
    // A delegate may only fund the token owner's own side account.
    if !incoming && signer.key.as_array() != owner {
        return Err(AUTH);
    }
    let (src, dst, auth) = if incoming {
        (user, vault, signer)
    } else {
        (vault, user, authority)
    };
    let ix = transfer_checked(
        token.key,
        src.key,
        mint.key,
        dst.key,
        auth.key,
        &[],
        amount,
        decimals,
    )?;
    let pda_seeds: &[&[u8]] = &[
        SEED,
        CONFIG.as_ref(),
        mint.key.as_ref(),
        vault.key.as_ref(),
        &[bump],
    ];
    let signatures = [pda_seeds];
    invoke_signed(
        &ix,
        &[
            src.clone(),
            mint.clone(),
            dst.clone(),
            auth.clone(),
            token.clone(),
        ],
        if incoming { &[] } else { &signatures },
    )?;
    let v = token_account(vault, mint.key)?.amount;
    let u = token_account(user, mint.key)?.amount;
    let (debit, credit) = if incoming {
        (wallet.amount.checked_sub(u), v.checked_sub(escrow.amount))
    } else {
        (escrow.amount.checked_sub(v), u.checked_sub(wallet.amount))
    };
    if (debit, credit) != (Some(amount), Some(amount)) {
        return Err(VALUE);
    }
    Ok(())
}
