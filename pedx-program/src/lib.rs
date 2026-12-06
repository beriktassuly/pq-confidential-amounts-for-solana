use pedx_core::{error::PedxError, wire::Instruction};
use solana_account_info::AccountInfo;
use solana_address::Address;
use solana_msg::msg;
use solana_program_entrypoint::entrypoint;
use solana_program_error::{ProgramError, ProgramResult};
use solana_zk_elgamal_proof_interface::proof_data::{
    BatchedRangeProofContext, BatchedRangeProofU128Data, BatchedRangeProofU256Data,
    BatchedRangeProofU64Data, PercentageWithCapProofContext, PercentageWithCapProofData,
    ZkProofData,
};
use spl_token_confidential_transfer_proof_extraction::instruction::verify_and_extract_context;

entrypoint!(process_instruction);

mod balances;
#[cfg(feature = "devnet-bootstrap")]
mod bootstrap;

fn reject(error: PedxError) -> ProgramError {
    ProgramError::Custom(error.code())
}

fn process_instruction(
    program_id: &Address,
    accounts: &[AccountInfo],
    data: &[u8],
) -> ProgramResult {
    match data {
        [] if accounts.is_empty() => {
            msg!("PedX hello");
            Ok(())
        }
        #[cfg(feature = "devnet-bootstrap")]
        [bootstrap::ACCOUNT, payload @ ..] => bootstrap::account(program_id, accounts, payload),
        #[cfg(feature = "devnet-bootstrap")]
        [bootstrap::MINT, payload @ ..] => bootstrap::mint(program_id, accounts, payload),
        [0xf0] => check_context::<BatchedRangeProofU128Data, BatchedRangeProofContext>(
            program_id, accounts,
        ),
        [0xf1] => check_context::<BatchedRangeProofU64Data, BatchedRangeProofContext>(
            program_id, accounts,
        ),
        [0xf2] => check_context::<PercentageWithCapProofData, PercentageWithCapProofContext>(
            program_id, accounts,
        ),
        [0xf3] => check_context::<BatchedRangeProofU256Data, BatchedRangeProofContext>(
            program_id, accounts,
        ),
        _ => {
            let instruction = Instruction::parse(data).ok_or(reject(PedxError::InvalidWire))?;
            balances::process(program_id, accounts, instruction)
        }
    }
}

fn check_context<T, U>(program_id: &Address, accounts: &[AccountInfo]) -> ProgramResult
where
    T: bytemuck::Pod + ZkProofData<U>,
    U: bytemuck::Pod + PartialEq,
{
    // The experimental fixture is program-owned and preloaded only in LiteSVM.
    let [expected, instructions] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if expected.owner != program_id {
        return Err(ProgramError::IncorrectProgramId);
    }
    let data = expected.try_borrow_data()?;
    let expected =
        bytemuck::try_from_bytes::<U>(&data).map_err(|_| ProgramError::InvalidAccountData)?;
    // The preceding instruction is executed by the native verifier. The SPL
    // helper checks its program ID and proof type before reading the context.
    let context = verify_and_extract_context::<T, U>(&mut [].iter(), -1, Some(instructions))?;
    if context != *expected {
        return Err(reject(PedxError::ProofProbeMismatch));
    }
    Ok(())
}
