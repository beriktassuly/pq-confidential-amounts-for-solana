use super::*;
use bytemuck::{bytes_of_mut, Zeroable};

fn account(mint: Address, owner: Address) -> MockAccount {
    let mut account = MockAccount::zeroed();
    account.mint = mint.to_bytes();
    account.owner = owner.to_bytes();
    account.state.flags = INITIALIZED;
    account.state.max_pending = 2u64.to_le_bytes();
    account
}

#[test]
fn authenticated_exclusion_returns_to_the_live_source() {
    let program = Address::new_from_array([1; 32]);
    let mint = Address::new_from_array([2; 32]);
    let dst = Address::new_from_array([3; 32]);
    let src = Address::new_from_array([4; 32]);
    let mut destination = account(mint, dst);
    let mut source = account(mint, src);
    let commitment = points::public_commitment(9).unwrap();
    let record = wire::ExcludedEntry {
        commitment,
        kind: journal::TRANSFER_KIND,
        src: src.to_bytes(),
        src_inc: source.state.incarnation,
        rest: [8; 32],
    };
    let meta = journal::meta(record.kind, &record.src, &record.src_inc, &record.rest);
    let prefix = Domain::Pending.genesis(dst.as_array(), &destination.state.incarnation, 0);
    destination.state.pending.log = HashLog::empty(
        Domain::Pending,
        dst.as_array(),
        &destination.state.incarnation,
        0,
    );
    destination
        .state
        .pending
        .log
        .append(Domain::Pending, commitment, meta)
        .unwrap();
    sealed::seal(&mut destination.state, dst.as_array()).unwrap();

    let mut payload = vec![wire::PROCESS];
    payload.extend(prefix);
    payload.extend([1, 1]);
    payload.extend(bytemuck::bytes_of(&record));
    payload.extend([0; 32]);
    payload.extend(bytemuck::bytes_of(&OwnerWrite::zeroed()));
    let Some(Instruction::Process(chunk)) = Instruction::parse(&payload) else {
        panic!("expected a canonical process instruction");
    };
    let mut dst_lamports = 1;
    let mut src_lamports = 1;
    let dst_account = AccountInfo::new(
        &dst,
        false,
        true,
        &mut dst_lamports,
        &mut [],
        &program,
        false,
    );
    let src_account = AccountInfo::new(
        &src,
        false,
        true,
        &mut src_lamports,
        bytes_of_mut(&mut source),
        &program,
        false,
    );
    sealed::process_chunk(
        &program,
        &dst_account,
        &mut destination,
        &[src_account],
        &chunk,
    )
    .unwrap();
    assert_eq!(destination.state.parked.count, [0; 8]);
    assert_eq!(destination.state.cursor.remaining, [0; 8]);
    assert_eq!(source.state.pending.return_count, 1u64.to_le_bytes());
    assert_eq!(source.state.pending.log.aggregate, commitment);
}

#[test]
fn identity_remainder_withdraws_but_zero_amount_is_a_distinct_rejection() {
    let mut account = MockAccount::zeroed();
    let mut withdraw = wire::Withdraw::zeroed();
    assert_eq!(
        owner::withdraw_pq(&mut account, &withdraw, &[]),
        Err(reject(PedxError::ZeroWithdraw))
    );
    account.state.available = points::public_commitment(17).unwrap();
    withdraw.amount = 17u64.to_le_bytes();
    owner::withdraw_pq(&mut account, &withdraw, &[]).unwrap();
    assert_eq!(account.public_balance, 17u64.to_le_bytes());
    assert_eq!(account.state.available, points::IDENTITY);
    assert_eq!(account.state.anchor_seq, 1u64.to_le_bytes());
}

#[test]
fn identity_transfer_has_its_own_rejection_before_proof_extraction() {
    let program = Address::new_from_array([1; 32]);
    let mint = Address::new_from_array([2; 32]);
    let src = Address::new_from_array([3; 32]);
    let owner = Address::new_from_array([4; 32]);
    let instructions = Address::new_from_array([5; 32]);
    let mut source = account(mint, owner);
    let mut config = wire::MintConfig {
        mode: wire::ACTIVE,
        authority: owner.to_bytes(),
    };
    let [mut src_lamports, mut owner_lamports, mut mint_lamports, mut instructions_lamports] =
        [1; 4];
    let source = AccountInfo::new(
        &src,
        false,
        true,
        &mut src_lamports,
        bytes_of_mut(&mut source),
        &program,
        false,
    );
    let owner = AccountInfo::new(
        &owner,
        true,
        false,
        &mut owner_lamports,
        &mut [],
        &program,
        false,
    );
    let mint = AccountInfo::new(
        &mint,
        false,
        false,
        &mut mint_lamports,
        bytes_of_mut(&mut config),
        &program,
        false,
    );
    let instructions = AccountInfo::new(
        &instructions,
        false,
        false,
        &mut instructions_lamports,
        &mut [],
        &program,
        false,
    );
    assert_eq!(
        owner::transfer_pq(
            &program,
            &[source.clone(), source, owner, mint, instructions],
            &wire::Transfer::zeroed()
        ),
        Err(reject(PedxError::IdentityCredit))
    );
}
