//! Devnet-only setup of the mock fields that LiteSVM tests write directly.
//!
//! On a real cluster a program-owned account starts zeroed and only the
//! program can write it, so the mock owner, mint and public balance of an
//! account and the authority of a mint configuration need an instruction.
//! The module exists only with the `devnet-bootstrap` feature; the default
//! build, on which the CU baselines are measured, does not contain it.

use bytemuck::Zeroable;
use pedx_core::wire::{self, MintConfig, MockAccount};
use solana_account_info::AccountInfo;
use solana_address::Address;
use solana_program_error::ProgramError;

/// `[ACCOUNT] ‖ u64(public_balance)`; accounts: account (w), owner (s), mint.
pub const ACCOUNT: u8 = 0xe0;
/// `[MINT]`; accounts: mint configuration (w), authority (s).
pub const MINT: u8 = 0xe1;

fn fresh<'a, 'info>(
    program_id: &Address,
    info: &'a AccountInfo<'info>,
    len: usize,
) -> Result<core::cell::RefMut<'a, &'info mut [u8]>, ProgramError> {
    if info.owner != program_id {
        return Err(ProgramError::IncorrectProgramId);
    }
    if !info.is_writable {
        return Err(ProgramError::InvalidArgument);
    }
    let data = info.try_borrow_mut_data()?;
    if data.len() != len {
        return Err(ProgramError::InvalidAccountData);
    }
    if data.iter().any(|byte| *byte != 0) {
        return Err(ProgramError::AccountAlreadyInitialized);
    }
    Ok(data)
}

/// Writes owner, mint and public balance into a zeroed account.
pub fn account(
    program_id: &Address,
    accounts: &[AccountInfo],
    payload: &[u8],
) -> Result<(), ProgramError> {
    let [account, owner, mint] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    let balance: [u8; 8] = payload
        .try_into()
        .map_err(|_| ProgramError::InvalidInstructionData)?;
    if !owner.is_signer {
        return Err(ProgramError::MissingRequiredSignature);
    }
    if mint.owner != program_id {
        return Err(ProgramError::IncorrectProgramId);
    }
    {
        let config = mint.try_borrow_data()?;
        let config = bytemuck::try_from_bytes::<MintConfig>(&config)
            .map_err(|_| ProgramError::InvalidAccountData)?;
        if config.authority == [0; 32] {
            return Err(ProgramError::UninitializedAccount);
        }
    }
    let mut data = fresh(program_id, account, core::mem::size_of::<MockAccount>())?;
    let mock = MockAccount {
        mint: mint.key.to_bytes(),
        owner: owner.key.to_bytes(),
        public_balance: balance,
        ..MockAccount::zeroed()
    };
    data.copy_from_slice(bytemuck::bytes_of(&mock));
    Ok(())
}

/// Writes the authority into a zeroed mint configuration in Active mode.
pub fn mint(
    program_id: &Address,
    accounts: &[AccountInfo],
    payload: &[u8],
) -> Result<(), ProgramError> {
    let [mint, authority] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if !payload.is_empty() {
        return Err(ProgramError::InvalidInstructionData);
    }
    if !authority.is_signer {
        return Err(ProgramError::MissingRequiredSignature);
    }
    let mut data = fresh(program_id, mint, core::mem::size_of::<MintConfig>())?;
    let config = MintConfig {
        mode: wire::ACTIVE,
        authority: authority.key.to_bytes(),
    };
    data.copy_from_slice(bytemuck::bytes_of(&config));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::balances;
    use bytemuck::bytes_of;
    use pedx_core::wire::Instruction;

    static PROGRAM: Address = Address::new_from_array([1; 32]);
    static MINT_KEY: Address = Address::new_from_array([2; 32]);
    static ACCOUNT_KEY: Address = Address::new_from_array([3; 32]);
    static OWNER: Address = Address::new_from_array([4; 32]);
    static STRANGER: Address = Address::new_from_array([5; 32]);

    struct Slot {
        key: Address,
        owner: Address,
        signer: bool,
        writable: bool,
        lamports: u64,
        data: Vec<u8>,
    }

    impl Slot {
        fn new(key: &Address, signer: bool, writable: bool, data: Vec<u8>) -> Self {
            Self {
                key: *key,
                owner: PROGRAM,
                signer,
                writable,
                lamports: 1,
                data,
            }
        }

        fn info(&mut self) -> AccountInfo<'_> {
            AccountInfo::new(
                &self.key,
                self.signer,
                self.writable,
                &mut self.lamports,
                &mut self.data[..],
                &self.owner,
                false,
            )
        }
    }

    type Entry = fn(&Address, &[AccountInfo], &[u8]) -> Result<(), ProgramError>;

    fn call(entry: Entry, slots: &mut [Slot], payload: &[u8]) -> Result<(), ProgramError> {
        let infos: Vec<AccountInfo> = slots.iter_mut().map(|slot| slot.info()).collect();
        entry(&PROGRAM, &infos, payload)
    }

    fn zeroed_mint() -> Slot {
        Slot::new(
            &MINT_KEY,
            false,
            true,
            vec![0; core::mem::size_of::<MintConfig>()],
        )
    }

    fn ready_mint() -> Slot {
        let config = MintConfig {
            mode: wire::ACTIVE,
            authority: OWNER.to_bytes(),
        };
        Slot::new(&MINT_KEY, false, false, bytes_of(&config).to_vec())
    }

    fn account_slots() -> [Slot; 3] {
        [
            Slot::new(
                &ACCOUNT_KEY,
                false,
                true,
                vec![0; core::mem::size_of::<MockAccount>()],
            ),
            Slot::new(&OWNER, true, false, Vec::new()),
            ready_mint(),
        ]
    }

    #[test]
    fn mint_bootstrap_sets_the_signer_as_authority_once() {
        let mut slots = [zeroed_mint(), Slot::new(&OWNER, true, false, Vec::new())];
        call(mint, &mut slots, &[]).unwrap();
        let config = *bytemuck::from_bytes::<MintConfig>(&slots[0].data);
        assert_eq!(config.mode, wire::ACTIVE);
        assert_eq!(config.authority, OWNER.to_bytes());
        assert_eq!(
            call(mint, &mut slots, &[]),
            Err(ProgramError::AccountAlreadyInitialized)
        );
    }

    #[test]
    fn mint_bootstrap_checks_signer_owner_layout_and_payload() {
        type Spoil = fn(&mut [Slot; 2]);
        let cases: [(Spoil, ProgramError); 5] = [
            (
                |s| s[1].signer = false,
                ProgramError::MissingRequiredSignature,
            ),
            (|s| s[0].owner = STRANGER, ProgramError::IncorrectProgramId),
            (|s| s[0].writable = false, ProgramError::InvalidArgument),
            (|s| s[0].data.push(0), ProgramError::InvalidAccountData),
            (
                |s| s[0].data[0] = 1,
                ProgramError::AccountAlreadyInitialized,
            ),
        ];
        for (spoil, expected) in cases {
            let mut slots = [zeroed_mint(), Slot::new(&OWNER, true, false, Vec::new())];
            spoil(&mut slots);
            let before = slots[0].data.clone();
            assert_eq!(call(mint, &mut slots, &[]), Err(expected));
            assert_eq!(slots[0].data, before);
        }
        let mut slots = [zeroed_mint(), Slot::new(&OWNER, true, false, Vec::new())];
        assert_eq!(
            call(mint, &mut slots, &[0]),
            Err(ProgramError::InvalidInstructionData)
        );
    }

    #[test]
    fn account_bootstrap_writes_only_the_mock_fields() {
        let mut slots = account_slots();
        call(account, &mut slots, &500u64.to_le_bytes()).unwrap();
        let mock = *bytemuck::from_bytes::<MockAccount>(&slots[0].data);
        let expected = MockAccount {
            mint: MINT_KEY.to_bytes(),
            owner: OWNER.to_bytes(),
            public_balance: 500u64.to_le_bytes(),
            ..MockAccount::zeroed()
        };
        assert_eq!(bytes_of(&mock), bytes_of(&expected));
        assert_eq!(
            call(account, &mut slots, &500u64.to_le_bytes()),
            Err(ProgramError::AccountAlreadyInitialized)
        );
    }

    #[test]
    fn account_bootstrap_checks_signer_mint_layout_and_payload() {
        type Spoil = fn(&mut [Slot; 3]);
        let cases: [(Spoil, ProgramError); 8] = [
            (
                |s| s[1].signer = false,
                ProgramError::MissingRequiredSignature,
            ),
            (|s| s[2].owner = STRANGER, ProgramError::IncorrectProgramId),
            (
                |s| s[2].data = vec![0; core::mem::size_of::<MintConfig>()],
                ProgramError::UninitializedAccount,
            ),
            (|s| s[2].data.push(0), ProgramError::InvalidAccountData),
            (|s| s[0].owner = STRANGER, ProgramError::IncorrectProgramId),
            (|s| s[0].writable = false, ProgramError::InvalidArgument),
            (|s| s[0].data.truncate(10), ProgramError::InvalidAccountData),
            (
                |s| s[0].data[100] = 7,
                ProgramError::AccountAlreadyInitialized,
            ),
        ];
        for (spoil, expected) in cases {
            let mut slots = account_slots();
            spoil(&mut slots);
            let before = slots[0].data.clone();
            assert_eq!(
                call(account, &mut slots, &1u64.to_le_bytes()),
                Err(expected)
            );
            assert_eq!(slots[0].data, before);
        }
        let mut slots = account_slots();
        assert_eq!(
            call(account, &mut slots, &[1, 2, 3]),
            Err(ProgramError::InvalidInstructionData)
        );
        let mut short = account_slots();
        let infos: Vec<AccountInfo> = short[..2].iter_mut().map(|slot| slot.info()).collect();
        assert_eq!(
            account(&PROGRAM, &infos, &1u64.to_le_bytes()),
            Err(ProgramError::NotEnoughAccountKeys)
        );
    }

    /// After both bootstraps the regular instructions accept the owner and
    /// the mint: a deposit before InitAccount fails only on initialisation.
    #[test]
    fn bootstrapped_accounts_pass_owner_and_mint_checks() {
        let mut mint_slots = [zeroed_mint(), Slot::new(&OWNER, true, false, Vec::new())];
        call(mint, &mut mint_slots, &[]).unwrap();
        let [mint_slot, _] = mint_slots;
        let mut slots = [
            Slot::new(
                &ACCOUNT_KEY,
                false,
                true,
                vec![0; core::mem::size_of::<MockAccount>()],
            ),
            Slot::new(&OWNER, true, false, Vec::new()),
            mint_slot,
        ];
        slots[2].writable = false;
        call(account, &mut slots, &9u64.to_le_bytes()).unwrap();

        let mut data = vec![wire::DEPOSIT];
        data.extend_from_slice(&1u64.to_le_bytes());
        let instruction = Instruction::parse(&data).unwrap();
        let infos: Vec<AccountInfo> = slots.iter_mut().map(|slot| slot.info()).collect();
        assert_eq!(
            balances::process(&PROGRAM, &infos, instruction),
            Err(ProgramError::UninitializedAccount)
        );
        drop(infos);

        // A stranger cannot use the owner's account.
        slots[1].key = STRANGER;
        let instruction = Instruction::parse(&data).unwrap();
        let infos: Vec<AccountInfo> = slots.iter_mut().map(|slot| slot.info()).collect();
        assert_eq!(
            balances::process(&PROGRAM, &infos, instruction),
            Err(ProgramError::MissingRequiredSignature)
        );
    }
}
