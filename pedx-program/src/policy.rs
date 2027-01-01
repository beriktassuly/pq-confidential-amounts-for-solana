//! One controlled, isolated mock mint. Program-owned terms are provisioned in
//! the local genesis. The mint authority can revise them and collect fees.
use crate::balances;
use pedx_core::{
    policy::*,
    wire::{self, Instruction, MintConfig, MockAccount, Transfer},
};
use solana_account_info::AccountInfo;
use solana_address::Address;
use solana_program_error::{ProgramError as E, ProgramResult};

pub(super) fn process(id: &Address, accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    let (info, rest) = accounts.split_last().ok_or(E::NotEnoughAccountKeys)?;
    if info.key.as_array() != &ACCOUNT
        || info.owner != id
        || !info.is_writable
        || info.executable
        || info.lamports() == 0
    {
        return Err(E::Custom(6400));
    }
    let mut storage = info.try_borrow_mut_data()?;
    let p =
        bytemuck::try_from_bytes_mut::<Policy>(&mut storage).map_err(|_| E::InvalidAccountData)?;
    match data {
        [SEND, body @ ..] => {
            let [src, _, _, mint, _] = rest else {
                return Err(E::NotEnoughAccountKeys);
            };
            if mint.key.as_array() != &p.mint {
                return Err(E::Custom(6401));
            }
            let (raw, extra) = body
                .split_at_checked(core::mem::size_of::<Transfer>())
                .ok_or(E::InvalidInstructionData)?;
            let t =
                bytemuck::try_from_bytes::<Transfer>(raw).map_err(|_| E::InvalidInstructionData)?;
            let fee = p.check(t, extra).ok_or(E::Custom(6402))?;
            let total = u64::from_le_bytes(p.withheld)
                .checked_add(fee)
                .ok_or(E::ArithmeticOverflow)?;
            // The original path enforces the exact source, signature, mode, range
            // context, recipient and next sequence. Any later error rolls it back.
            balances::process(id, rest, Instruction::Transfer(t))?;
            let mut src_data = src.try_borrow_mut_data()?;
            let source = bytemuck::try_from_bytes_mut::<MockAccount>(&mut src_data)
                .map_err(|_| E::InvalidAccountData)?;
            source.public_balance = u64::from_le_bytes(source.public_balance)
                .checked_sub(fee)
                .ok_or(E::InsufficientFunds)?
                .to_le_bytes();
            p.withheld = total.to_le_bytes();
            Ok(())
        }
        [op @ (CONFIGURE | COLLECT), payload @ ..] => {
            let [mint, admin, tail @ ..] = rest else {
                return Err(E::NotEnoughAccountKeys);
            };
            if mint.key.as_array() != &p.mint || mint.owner != id {
                return Err(E::Custom(6401));
            }
            let m = mint.try_borrow_data()?;
            let config =
                bytemuck::try_from_bytes::<MintConfig>(&m).map_err(|_| E::InvalidAccountData)?;
            if !admin.is_signer
                || admin.key.as_array() != &config.authority
                || config.mode != wire::ACTIVE
            {
                return Err(E::Custom(6403));
            }
            match (*op, tail) {
                (CONFIGURE, []) => {
                    let (expected, raw) = payload
                        .split_at_checked(8)
                        .ok_or(E::InvalidInstructionData)?;
                    let terms = bytemuck::try_from_bytes::<Terms>(raw)
                        .map_err(|_| E::InvalidInstructionData)?;
                    if expected != p.revision || terms.fee(0).is_none() {
                        return Err(E::Custom(6404));
                    }
                    p.revision = u64::from_le_bytes(p.revision)
                        .checked_add(1)
                        .ok_or(E::ArithmeticOverflow)?
                        .to_le_bytes();
                    p.terms = *terms;
                    Ok(())
                }
                (COLLECT, [dest]) => {
                    if !payload.is_empty()
                        || !dest.is_writable
                        || dest.owner != id
                        || p.withheld == [0; 8]
                    {
                        return Err(E::Custom(6405));
                    }
                    let mut buf = dest.try_borrow_mut_data()?;
                    let to = bytemuck::try_from_bytes_mut::<MockAccount>(&mut buf)
                        .map_err(|_| E::InvalidAccountData)?;
                    if to.owner != config.authority
                        || to.mint != p.mint
                        || to.state.flags != 1u32.to_le_bytes()
                    {
                        return Err(E::Custom(6406));
                    }
                    to.public_balance = u64::from_le_bytes(to.public_balance)
                        .checked_add(u64::from_le_bytes(p.withheld))
                        .ok_or(E::ArithmeticOverflow)?
                        .to_le_bytes();
                    p.withheld = [0; 8];
                    Ok(())
                }
                _ => Err(E::InvalidInstructionData),
            }
        }
        _ => Err(E::Custom(6407)),
    }
}
