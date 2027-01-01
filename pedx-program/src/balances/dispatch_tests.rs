//! Host tests for instruction dispatch, mint modes, account checks and the
//! pending-log helpers in `balances.rs`.

use super::test_support::*;
use super::*;
use bytemuck::{bytes_of, bytes_of_mut, Zeroable};

fn funded() -> MockAccount {
    let mut account = mock(&DST, DST_INC);
    account.public_balance = 10u64.to_le_bytes();
    account
}

fn check(blocked: bool, result: Result<(), ProgramError>) {
    if blocked {
        assert_eq!(result, Err(reject(PedxError::ModeBlocked)));
    } else {
        result.unwrap();
    }
}

#[test]
fn deposit_runs_only_in_active_mode() {
    for mode in [wire::ACTIVE, wire::GRACE, wire::FROZEN] {
        let mut account = funded();
        let result = dispatch(&Setup::new(mode), &mut account, &deposit_data(3), &mut []);
        check(mode != wire::ACTIVE, result);
    }
}

#[test]
fn settlement_instructions_run_until_frozen() {
    for mode in [wire::ACTIVE, wire::GRACE, wire::FROZEN] {
        let blocked = mode == wire::FROZEN;
        let setup = Setup::new(mode);

        let mut account = mock(&DST, DST_INC);
        let data = apply_data(&account, owner_write(0, 1));
        check(blocked, dispatch(&setup, &mut account, &data, &mut []));

        let mut account = mock(&DST, DST_INC);
        check(
            blocked,
            dispatch(&setup, &mut account, &[wire::SEAL], &mut []),
        );

        let mut account = mock(&DST, DST_INC);
        let record = deposit_rec(4);
        let prefixes = seal_bucket(&mut account, &DST, &[record]);
        let data = chunk_data_with_available(
            &prefixes[0],
            &[Pick::Accept(record)],
            &owner_write(0, 1),
            record.commitment,
        );
        check(blocked, dispatch(&setup, &mut account, &data, &mut []));

        let mut account = mock(&DST, DST_INC);
        let item = wire::RequeueReturn {
            expected_incarnation: DST_INC,
            prefix: account.state.return_overflow.digest,
            commitment: pt(3),
            meta: [7; 32],
        };
        account
            .state
            .return_overflow
            .append(Domain::Overflow, item.commitment, item.meta)
            .unwrap();
        let mut data = vec![wire::REQUEUE_RETURN];
        data.extend_from_slice(bytes_of(&item));
        check(blocked, dispatch(&setup, &mut account, &data, &mut []));
        if !blocked {
            assert_eq!(account.state.pending.log.aggregate, pt(3));
            assert_eq!(account.state.return_overflow.count, [0; 8]);
        }

        let mut account = mock(&DST, DST_INC);
        account.state.available = pt(6);
        let data = withdraw_data(6, owner_write(0, 1));
        check(blocked, dispatch(&setup, &mut account, &data, &mut []));
        if !blocked {
            assert_eq!(account.state.available, points::IDENTITY);
            assert_eq!(account.public_balance, 6u64.to_le_bytes());
        }
    }
}

#[test]
fn withdraw_requires_current_incarnation() {
    let mut account = mock(&DST, DST_INC);
    account.state.available = pt(6);
    let before = account;
    let mut data = withdraw_data(6, owner_write(0, 1));
    *data.last_mut().unwrap() ^= 1;
    assert_eq!(
        dispatch(&Setup::new(wire::ACTIVE), &mut account, &data, &mut []),
        Err(reject(PedxError::OwnerIncarnation))
    );
    assert_eq!(bytes_of(&account), bytes_of(&before));
}

#[test]
fn init_is_gated_by_mode_before_reinitialisation_is_refused() {
    let mut data = vec![wire::INIT];
    data.extend_from_slice(bytes_of(&wire::Init {
        ek_hash: [1; 32],
        ek_version: [0; 4],
        max_pending: [8; 8],
    }));
    for (mode, expected) in [
        (wire::ACTIVE, ProgramError::AccountAlreadyInitialized),
        (wire::GRACE, reject(PedxError::ModeBlocked)),
        (wire::FROZEN, reject(PedxError::ModeBlocked)),
    ] {
        let mut account = mock(&DST, DST_INC);
        let before = account;
        assert_eq!(
            dispatch(&Setup::new(mode), &mut account, &data, &mut []),
            Err(expected)
        );
        assert_eq!(bytes_of(&account), bytes_of(&before));
    }
}

#[test]
fn uninitialised_account_is_refused() {
    let mut account = funded();
    account.state.flags = [0; 4];
    let before = account;
    assert_eq!(
        dispatch(
            &Setup::new(wire::ACTIVE),
            &mut account,
            &deposit_data(1),
            &mut []
        ),
        Err(ProgramError::UninitializedAccount)
    );
    assert_eq!(bytes_of(&account), bytes_of(&before));
}

type Tweak = fn(&mut Setup);

#[test]
fn owner_mint_and_account_must_match() {
    let cases: [(Tweak, ProgramError); 8] = [
        (
            |s| s.owner_signer = false,
            ProgramError::MissingRequiredSignature,
        ),
        (
            |s| s.owner_key = STRANGER,
            ProgramError::MissingRequiredSignature,
        ),
        (
            |s| s.mint_owner = STRANGER,
            ProgramError::IncorrectProgramId,
        ),
        (|s| s.mint_key = STRANGER, ProgramError::IncorrectProgramId),
        (|s| s.mode = 3, ProgramError::InvalidAccountData),
        (|s| s.mode = u8::MAX, ProgramError::InvalidAccountData),
        (
            |s| s.account_owner = STRANGER,
            ProgramError::IncorrectProgramId,
        ),
        (
            |s| s.account_writable = false,
            ProgramError::InvalidArgument,
        ),
    ];
    for (tweak, expected) in cases {
        let mut setup = Setup::new(wire::ACTIVE);
        tweak(&mut setup);
        let mut account = funded();
        let before = account;
        assert_eq!(
            dispatch(&setup, &mut account, &deposit_data(1), &mut []),
            Err(expected)
        );
        assert_eq!(bytes_of(&account), bytes_of(&before));
    }
}

#[test]
fn fixed_accounts_are_required() {
    let mut lamports = 1;
    let mut no_data: [u8; 0] = [];
    let owner = AccountInfo::new(
        &DST,
        true,
        false,
        &mut lamports,
        &mut no_data,
        &PROGRAM,
        false,
    );
    assert_eq!(
        process(&PROGRAM, &[owner], Instruction::Seal),
        Err(ProgramError::NotEnoughAccountKeys)
    );
}

fn set_mode_with(
    current: u8,
    next: u8,
    mint_owner: &Address,
    writable: bool,
    authority: (&Address, bool),
) -> (Result<(), ProgramError>, u8) {
    let mut config = MintConfig {
        mode: current,
        authority: AUTHORITY.to_bytes(),
    };
    let mut lamports = [1u64; 2];
    let [mint_lamports, authority_lamports] = &mut lamports;
    let mut no_data: [u8; 0] = [];
    let result = {
        let accounts = [
            AccountInfo::new(
                &MINT,
                false,
                writable,
                mint_lamports,
                bytes_of_mut(&mut config),
                mint_owner,
                false,
            ),
            AccountInfo::new(
                authority.0,
                authority.1,
                false,
                authority_lamports,
                &mut no_data,
                &PROGRAM,
                false,
            ),
        ];
        set_mode(&PROGRAM, &accounts, next)
    };
    (result, config.mode)
}

#[test]
fn modes_move_forward_under_the_authority() {
    let ok = (&AUTHORITY, true);
    assert_eq!(set_mode_with(0, 1, &PROGRAM, true, ok), (Ok(()), 1));
    assert_eq!(set_mode_with(1, 1, &PROGRAM, true, ok), (Ok(()), 1));
    assert_eq!(set_mode_with(1, 2, &PROGRAM, true, ok), (Ok(()), 2));
    assert_eq!(
        set_mode_with(2, 1, &PROGRAM, true, ok),
        (Err(reject(PedxError::ModeRollback)), 2)
    );
    assert_eq!(
        set_mode_with(0, 1, &PROGRAM, true, (&STRANGER, true)),
        (Err(reject(PedxError::WrongAuthority)), 0)
    );
    assert_eq!(
        set_mode_with(0, 1, &PROGRAM, true, (&AUTHORITY, false)),
        (Err(reject(PedxError::WrongAuthority)), 0)
    );
    assert_eq!(
        set_mode_with(0, 1, &STRANGER, true, ok),
        (Err(ProgramError::IncorrectProgramId), 0)
    );
    assert_eq!(
        set_mode_with(0, 1, &PROGRAM, false, ok),
        (Err(ProgramError::InvalidArgument), 0)
    );
}

fn fixed_deposit(account: &mut MockAccount, amount: u64) -> ProgramResult {
    deposit(
        account,
        DST.as_array(),
        amount,
        #[cfg(feature = "retained")]
        None,
    )
}

#[test]
fn deposit_moves_public_funds_into_the_pending_log() {
    let mut account = funded();
    fixed_deposit(&mut account, 4).unwrap();
    assert_eq!(account.public_balance, 6u64.to_le_bytes());
    let mut expected = HashLog::empty(Domain::Pending, DST.as_array(), &DST_INC, 0);
    let record = deposit_rec(4);
    expected
        .append(Domain::Pending, record.commitment, record.meta())
        .unwrap();
    assert_eq!(bytes_of(&account.state.pending.log), bytes_of(&expected));

    let before = account;
    assert_eq!(
        fixed_deposit(&mut account, 7),
        Err(reject(PedxError::PublicFunds))
    );
    assert_eq!(bytes_of(&account), bytes_of(&before));
    fixed_deposit(&mut account, 6).unwrap();
    assert_eq!(account.public_balance, [0; 8]);
}

#[test]
fn zero_deposit_is_refused() {
    let mut account = funded();
    let before = account;
    assert_eq!(
        fixed_deposit(&mut account, 0),
        Err(reject(PedxError::ZeroDeposit))
    );
    assert_eq!(bytes_of(&account), bytes_of(&before));
}

#[test]
fn pending_quota_counts_all_credits() {
    let mut account = mock(&DST, DST_INC);
    account.state.max_pending = 2u64.to_le_bytes();
    let state = &mut account.state;
    append_credit(state, pt(1), [1; 32]).unwrap();
    append_credit(state, pt(2), [2; 32]).unwrap();
    assert_eq!(
        append_credit(state, pt(3), [3; 32]),
        Err(reject(PedxError::PendingFull))
    );
    assert_eq!(state.pending.log.count, 2u64.to_le_bytes());

    // A return takes the only slot in this bucket.
    let mut account = mock(&DST, DST_INC);
    account.state.max_pending = 1u64.to_le_bytes();
    let state = &mut account.state;
    state
        .pending
        .log
        .append(Domain::Pending, pt(4), [4; 32])
        .unwrap();
    state.pending.return_count = 1u64.to_le_bytes();
    assert_eq!(
        append_credit(state, pt(7), [7; 32]),
        Err(reject(PedxError::PendingFull))
    );
    assert_eq!(state.pending.log.count, 1u64.to_le_bytes());
}

#[test]
fn apply_requires_the_exact_pending_snapshot_and_sequence() {
    let mut account = mock(&DST, DST_INC);
    account.state.available = pt(3);
    account.state.anchor_seq = 5u64.to_le_bytes();
    account.state.pending.bucket_seq = 2u64.to_le_bytes();
    account.state.pending.log = HashLog::empty(Domain::Pending, DST.as_array(), &DST_INC, 2);
    for amount in [4, 5] {
        let record = deposit_rec(amount);
        account
            .state
            .pending
            .log
            .append(Domain::Pending, record.commitment, record.meta())
            .unwrap();
    }
    account.state.pending.return_count = 1u64.to_le_bytes();
    let snapshot = |state: &AccountState, seq: u64| wire::Apply {
        expected_incarnation: state.incarnation,
        count: state.pending.log.count,
        digest: state.pending.log.digest,
        exp_available: pt(12),
        owner: owner_write(seq, 0x77),
    };

    let mut wrong_count = snapshot(&account.state, 5);
    let mut wrong_inc = snapshot(&account.state, 5);
    wrong_inc.expected_incarnation[0] ^= 1;
    wrong_count.count = 1u64.to_le_bytes();
    let mut wrong_digest = snapshot(&account.state, 5);
    wrong_digest.digest[0] ^= 1;
    let mut wrong_available = snapshot(&account.state, 5);
    wrong_available.exp_available = pt(13);
    for (apply, error) in [
        (wrong_inc, PedxError::OwnerIncarnation),
        (wrong_available, PedxError::AvailableMismatch),
        (wrong_count, PedxError::PendingSnapshot),
        (wrong_digest, PedxError::PendingSnapshot),
        (snapshot(&account.state, 4), PedxError::OwnerSeq),
    ] {
        let before = account;
        assert_eq!(
            apply_pending(&mut account.state, DST.as_array(), &apply),
            Err(reject(error))
        );
        assert_eq!(bytes_of(&account), bytes_of(&before));
    }

    let apply = snapshot(&account.state, 5);
    apply_pending(&mut account.state, DST.as_array(), &apply).unwrap();
    assert_eq!(account.state.available, pt(12));
    assert_eq!(account.state.anchor_seq, 6u64.to_le_bytes());
    assert_eq!(account.state.ae, [0x77; 40]);
    assert_eq!(account.state.anchor, [0x77; 32]);
    let fresh = HashLog::empty(Domain::Pending, DST.as_array(), &DST_INC, 3);
    assert_eq!(bytes_of(&account.state.pending.log), bytes_of(&fresh));
    assert_eq!(account.state.pending.bucket_seq, 3u64.to_le_bytes());
    assert_eq!(account.state.pending.return_count, [0; 8]);
}

#[test]
fn transfer_and_set_mode_are_routed_before_the_owner_accounts() {
    // Transfer: [source, destination, owner, mint, instructions].
    let mut source = mock(&SRC_A, A_INC);
    let mut target = mock(&DST, DST_INC);
    let mut config = MintConfig {
        mode: wire::ACTIVE,
        authority: AUTHORITY.to_bytes(),
    };
    let owner_key = Address::new_from_array(OWNER_KEY);
    let mut lamports = [1u64; 5];
    let [l0, l1, l2, l3, l4] = &mut lamports;
    let (mut no_owner_data, mut no_sysvar_data) = ([0u8; 0], [0u8; 0]);
    let accounts = [
        AccountInfo::new(
            &SRC_A,
            false,
            true,
            l0,
            bytes_of_mut(&mut source),
            &PROGRAM,
            false,
        ),
        AccountInfo::new(
            &DST,
            false,
            true,
            l1,
            bytes_of_mut(&mut target),
            &PROGRAM,
            false,
        ),
        AccountInfo::new(
            &owner_key,
            true,
            false,
            l2,
            &mut no_owner_data,
            &PROGRAM,
            false,
        ),
        AccountInfo::new(
            &MINT,
            false,
            false,
            l3,
            bytes_of_mut(&mut config),
            &PROGRAM,
            false,
        ),
        AccountInfo::new(
            &STRANGER,
            false,
            false,
            l4,
            &mut no_sysvar_data,
            &PROGRAM,
            false,
        ),
    ];
    let transfer = wire::Transfer::zeroed();
    assert_eq!(
        process(&PROGRAM, &accounts, Instruction::Transfer(&transfer)),
        Err(reject(PedxError::IdentityCredit))
    );

    // SetMode: [mint, authority].
    let mut config = MintConfig {
        mode: wire::ACTIVE,
        authority: AUTHORITY.to_bytes(),
    };
    let mut lamports = [1u64; 2];
    let [m0, m1] = &mut lamports;
    let mut no_data = [0u8; 0];
    let result = {
        let accounts = [
            AccountInfo::new(
                &MINT,
                false,
                true,
                m0,
                bytes_of_mut(&mut config),
                &PROGRAM,
                false,
            ),
            AccountInfo::new(&AUTHORITY, true, false, m1, &mut no_data, &PROGRAM, false),
        ];
        process(&PROGRAM, &accounts, Instruction::SetMode(wire::GRACE))
    };
    assert_eq!(result, Ok(()));
    assert_eq!(config.mode, wire::GRACE);
}

#[test]
fn initial_state_sets_every_field_and_clears_the_rest() {
    let mut state = AccountState::zeroed();
    bytes_of_mut(&mut state).fill(0xff);
    let init = wire::Init {
        ek_hash: [1; 32],
        ek_version: 7u32.to_le_bytes(),
        max_pending: 9u64.to_le_bytes(),
    };
    let slot = 1234u64.to_le_bytes();
    write_initial_state(&mut state, MINT.as_array(), DST.as_array(), &init, &slot).unwrap();

    let digest = sha256(&[DST.as_array(), &slot]);
    let incarnation = *digest.first_chunk::<8>().unwrap();
    let mut expected = AccountState::zeroed();
    expected.flags = INITIALIZED;
    expected.ek_hash = init.ek_hash;
    expected.ek_version = init.ek_version;
    expected.max_pending = init.max_pending;
    expected.anchor = wire::initial_anchor(MINT.as_array(), DST.as_array(), &incarnation);
    expected.pending.log = HashLog::empty(Domain::Pending, DST.as_array(), &incarnation, 0);
    expected.parked = HashLog::empty(Domain::Parked, DST.as_array(), &incarnation, 0);
    expected.return_overflow = HashLog::empty(Domain::Overflow, DST.as_array(), &incarnation, 0);
    expected.incarnation = incarnation;
    assert_eq!(bytes_of(&state), bytes_of(&expected));

    // The test changes the slot. Reinitialization is forbidden in the program.
    let mut later = AccountState::zeroed();
    write_initial_state(
        &mut later,
        MINT.as_array(),
        DST.as_array(),
        &init,
        &1235u64.to_le_bytes(),
    )
    .unwrap();
    assert_ne!(later.incarnation, state.incarnation);
    assert_ne!(later.anchor, state.anchor);
}

#[test]
fn initial_state_requires_max_pending_in_range() {
    let slot = 1234u64.to_le_bytes();
    for (max_pending, accepted) in [
        (0, false),
        (1, true),
        (wire::MAX_PENDING_LIMIT, true),
        (wire::MAX_PENDING_LIMIT + 1, false),
        (u64::MAX, false),
    ] {
        let init = wire::Init {
            ek_hash: [1; 32],
            ek_version: 7u32.to_le_bytes(),
            max_pending: max_pending.to_le_bytes(),
        };
        let mut state = AccountState::zeroed();
        let result = write_initial_state(&mut state, MINT.as_array(), DST.as_array(), &init, &slot);
        if accepted {
            result.unwrap();
            assert_eq!(state.max_pending, init.max_pending);
        } else {
            assert_eq!(result, Err(reject(PedxError::MaxPendingRange)));
            assert_eq!(bytes_of(&state), bytes_of(&AccountState::zeroed()));
        }
    }
}
