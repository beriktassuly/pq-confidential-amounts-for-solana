//! No authority, payout or replay state. Load the authenticated frozen view
//! directly from the runtime. No account bytes are accepted as instruction data.
use pedx_core::{
    claim::{Claim, Error, Snapshot},
    wire::{MintConfig, MockAccount},
};
use solana_account_info::AccountInfo;
use solana_address::Address;
use solana_program_error::{ProgramError, ProgramResult};

pub(super) fn process(
    program: &Address,
    accounts: &[AccountInfo],
    payload: &[u8],
) -> ProgramResult {
    let [mint, account] = accounts else {
        return Err(ProgramError::Custom(Error::Accounts as u32));
    };
    for info in [mint, account] {
        if info.owner != program || info.executable || info.is_writable || info.lamports() == 0 {
            return Err(ProgramError::Custom(Error::Accounts as u32));
        }
    }
    let claim = bytemuck::try_from_bytes::<Claim>(payload)
        .map_err(|_| ProgramError::Custom(Error::Wire as u32))?;
    let mint_data = mint.try_borrow_data()?;
    let account_data = account.try_borrow_data()?;
    let config = bytemuck::try_from_bytes::<MintConfig>(&mint_data)
        .map_err(|_| ProgramError::Custom(Error::Record as u32))?;
    let record = bytemuck::try_from_bytes::<MockAccount>(&account_data)
        .map_err(|_| ProgramError::Custom(Error::Record as u32))?;
    Snapshot::from_records(mint.key.to_bytes(), account.key.to_bytes(), config, record)
        .and_then(|view| view.verify(claim))
        .map_err(|e| ProgramError::Custom(e as u32))
}
