//! Local bridge integration. Only the configuration and registry are supplied
//! by trusted genesis. Token accounts, mint and sidecars are real allocations.
#[allow(dead_code)]
#[path = "stage3a/fixture.rs"]
mod fixture;

use bytemuck::bytes_of;
use fixture::{chunk_ix, instruction, mode_ix, Decision, Fixture, Wallet, MINT, PEDX};
use pedx_core::{
    crypto::{Channel, CreditError, Opening, Payment, RootKeys},
    error::PedxError,
    points,
    wire::{self, Init, Withdraw},
};
use sha2::{Digest, Sha256};
use solana_address::Address;
use solana_instruction::{error::InstructionError, AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_message::{v1, VersionedMessage};
use solana_signer::Signer;
use solana_system_interface::instruction::create_account;
use solana_transaction::versioned::VersionedTransaction;
use solana_transaction_error::TransactionError;
use solana_zk_elgamal_proof_interface::instruction::ProofInstruction;
use solana_zk_sdk::encryption::pedersen::PedersenOpening;
use spl_token_2022_interface::{
    error::TokenError as T,
    extension::{
        transfer_fee::instruction::initialize_transfer_fee_config, BaseStateWithExtensions,
        ExtensionType as X, StateWithExtensions,
    },
    id as token_id, instruction as token,
    state::{Account, Mint},
};
use std::{fs, mem::size_of, path::Path};

const REGISTRY: Address = Address::new_from_array([12; 32]);
const TOKEN_SHA: &str = "3dde54d202caa2d10514fd58a154df5f26f07643f9f5fd0402ff08084f0cb954";
const LOCK: u8 = 0x41;
const RELEASE: u8 = 0x42;

struct Market {
    admin: Keypair,
    mint: Address,
    vault: Address,
    pda: Address,
    fee: bool,
}

struct User {
    wallet: Wallet,
    side: Keypair,
    token: Keypair,
}

fn key(id: u8) -> Keypair {
    Keypair::new_from_array([id; 32])
}

fn submit(
    vm: &mut Fixture,
    label: &str,
    payer: &Keypair,
    extra: &[&Keypair],
    ixs: &[Instruction],
    fail: Option<(u8, u32)>,
) {
    let observed = |vm: &Fixture| {
        ixs.iter()
            .flat_map(|ix| &ix.accounts)
            .filter(|m| m.is_writable && m.pubkey != payer.pubkey())
            .map(|m| vm.svm.get_account(&m.pubkey))
            .collect::<Vec<_>>()
    };
    let before = observed(vm);
    vm.svm.expire_blockhash();
    let message = v1::Message::try_compile_with_config(
        &payer.pubkey(),
        ixs,
        vm.svm.latest_blockhash(),
        v1::TransactionConfig {
            compute_unit_limit: Some(450_000),
            loaded_accounts_data_size_limit: Some(1_000_000),
            ..v1::TransactionConfig::empty()
        },
    )
    .unwrap();
    let mut signers = vec![payer];
    signers.extend_from_slice(extra);
    let tx = VersionedTransaction::try_new(VersionedMessage::V1(message), &signers).unwrap();
    let size = wincode::serialize(&tx).unwrap().len();
    assert!(size <= v1::MAX_TRANSACTION_SIZE);
    let data = ixs.iter().map(|ix| ix.data.len()).sum::<usize>();
    let (meta, err) = match vm.svm.send_transaction(tx) {
        Ok(ok) => (ok, None),
        Err(f) => (f.meta, Some(f.err)),
    };
    let expected =
        fail.map(|(i, code)| TransactionError::InstructionError(i, InstructionError::Custom(code)));
    assert_eq!(err, expected, "{label}: {:?}", meta.logs);
    if fail.is_some() {
        assert_eq!(before, observed(vm), "{label}: rollback");
    }
    let nested = format!("Program {} invoke [2]", token_id());
    let cpi = meta.logs.iter().filter(|line| **line == nested).count();
    if fail.is_none()
        && ixs.iter().any(|ix| {
            ix.program_id == PEDX && matches!(ix.data.first(), Some(&LOCK) | Some(&RELEASE))
        })
    {
        assert_eq!(cpi, 1, "{label}");
    }
    if cpi == 1 && fail.is_none() {
        let prefix = format!("Program {} consumed ", token_id());
        let inner = meta
            .logs
            .iter()
            .find_map(|line| line.strip_prefix(&prefix))
            .unwrap()
            .split_whitespace()
            .next()
            .unwrap()
            .parse::<u64>()
            .unwrap();
        assert!(inner < meta.compute_units_consumed);
        println!("S5_INNER\t{label}\t{inner}");
    }
    let code = fail.map_or(0, |(_, code)| code);
    println!(
        "S5\t{label}\t{}\t{data}\t{size}\t{}\t{}\t{cpi}\t{code}",
        meta.compute_units_consumed,
        signers.len(),
        ixs.len()
    );
}

fn tx(vm: &mut Fixture, label: &str, payer: &Keypair, ix: Instruction, error: Option<u32>) {
    submit(vm, label, payer, &[], &[ix], error.map(|code| (0, code)));
}

fn allocate(
    vm: &Fixture,
    payer: &Keypair,
    account: &Keypair,
    len: usize,
    program: Address,
) -> Instruction {
    create_account(
        &payer.pubkey(),
        &account.pubkey(),
        vm.svm.minimum_balance_for_rent_exemption(len),
        len as u64,
        &program,
    )
}

fn token_account(
    vm: &mut Fixture,
    m: &Market,
    label: &str,
    address: &Keypair,
    owner: Address,
    immutable: bool,
) {
    let mut ext = vec![];
    if immutable {
        ext.push(X::ImmutableOwner);
    }
    if m.fee {
        ext.push(X::TransferFeeAmount);
    }
    let len = X::try_calculate_account_len::<Account>(&ext).unwrap();
    let mut ixs = vec![allocate(vm, &m.admin, address, len, token_id())];
    if immutable {
        ixs.push(token::initialize_immutable_owner(&token_id(), &address.pubkey()).unwrap());
    }
    ixs.push(token::initialize_account3(&token_id(), &address.pubkey(), &m.mint, &owner).unwrap());
    submit(vm, label, &m.admin, &[address], &ixs, None);
    let info = vm.svm.get_account(&address.pubkey()).unwrap();
    assert_eq!(info.owner, token_id());
    assert_eq!(info.data.len(), len);
    let state = StateWithExtensions::<Account>::unpack(&info.data).unwrap();
    assert_eq!(state.base.owner, owner);
    assert_eq!(state.base.mint, m.mint);
    assert_eq!(
        state
            .get_extension_types()
            .unwrap()
            .contains(&X::ImmutableOwner),
        immutable
    );
}

fn setup(prefix: &str, fee: bool) -> (Fixture, Market) {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../target");
    let mut vm = Fixture::from_program(&path.join("bridge/pedx_program.so"));
    let elf = fs::read(path.join("token-2022-baseline/spl_token_2022-11.1.0.so")).unwrap();
    assert_eq!(format!("{:x}", Sha256::digest(&elf)), TOKEN_SHA);
    vm.svm.add_program(token_id(), &elf).unwrap();
    let admin = key(6);
    assert_eq!(vm.authority.pubkey(), admin.pubkey());
    vm.svm.airdrop(&admin.pubkey(), 500_000_000).unwrap();
    let mint = key(71);
    let vault = key(72);
    let (pda, _) = Address::find_program_address(
        &[
            b"pedx1/vault",
            MINT.as_ref(),
            mint.pubkey().as_ref(),
            vault.pubkey().as_ref(),
        ],
        &PEDX,
    );
    let market = Market {
        admin,
        mint: mint.pubkey(),
        vault: vault.pubkey(),
        pda,
        fee,
    };
    let len = X::try_calculate_account_len::<Mint>(if fee { &[X::TransferFeeConfig] } else { &[] })
        .unwrap();
    let mut ixs = vec![allocate(&vm, &market.admin, &mint, len, token_id())];
    let a = market.admin.pubkey();
    if fee {
        ixs.push(
            initialize_transfer_fee_config(&token_id(), &market.mint, Some(&a), Some(&a), 100, 5)
                .unwrap(),
        );
    }
    ixs.push(token::initialize_mint2(&token_id(), &market.mint, &a, Some(&a), 0).unwrap());
    submit(
        &mut vm,
        &format!("{prefix}/mint"),
        &market.admin,
        &[&mint],
        &ixs,
        None,
    );
    token_account(
        &mut vm,
        &market,
        &format!("{prefix}/vault"),
        &vault,
        pda,
        true,
    );
    // Trusted genesis pins the real mint and vault. No program path updates it.
    vm.store(REGISTRY, &[market.mint.to_bytes(), market.vault.to_bytes()]);
    (vm, market)
}

fn init(user: &User, version: u32) -> Instruction {
    let w = &user.wallet;
    let payload = Init {
        ek_hash: w.keys.receiver_key(version).fingerprint(),
        ek_version: version.to_le_bytes(),
        max_pending: 64u64.to_le_bytes(),
    };
    let mut ix = instruction(w, 0x40, bytes_of(&payload));
    ix.accounts[0].is_signer = true;
    ix
}

fn user(vm: &mut Fixture, m: &Market, id: u8, label: &str, immutable: bool) -> User {
    let side = key(id + 60);
    let wallet = Wallet {
        address: side.pubkey(),
        signer: key(id),
        keys: RootKeys::derive(&[id; 64]),
    };
    vm.svm
        .airdrop(&wallet.signer.pubkey(), 100_000_000)
        .unwrap();
    let u = User {
        wallet,
        side,
        token: key(id + 90),
    };
    token_account(
        vm,
        m,
        &format!("{label}/token"),
        &u.token,
        u.wallet.signer.pubkey(),
        immutable,
    );
    let create = allocate(
        vm,
        &u.wallet.signer,
        &u.side,
        size_of::<wire::MockAccount>(),
        PEDX,
    );
    submit(
        vm,
        &format!("{label}/side"),
        &u.wallet.signer,
        &[&u.side],
        &[create, init(&u, 1)],
        None,
    );
    let state = vm.state(&u.wallet);
    assert_eq!(state.owner, u.wallet.signer.pubkey().to_bytes());
    assert_eq!(state.public_balance, [0; 8]);
    assert_eq!(
        state.state.ek_hash,
        u.wallet.keys.receiver_key(1).fingerprint()
    );
    vm.assert_opening(&u.wallet, &public(0));
    u
}

fn issue(vm: &mut Fixture, m: &Market, u: &User, n: u64, label: &str) {
    let ix = token::mint_to_checked(
        &token_id(),
        &m.mint,
        &u.token.pubkey(),
        &m.admin.pubkey(),
        &[],
        n,
        0,
    )
    .unwrap();
    tx(vm, label, &m.admin, ix, None);
}

fn exchange(vm: &Fixture, m: &Market, u: &User, op: u8, signer: &Keypair, n: u64) -> Instruction {
    let mut payload = vm.state(&u.wallet).state.incarnation.to_vec();
    payload.extend_from_slice(&n.to_le_bytes());
    let mut ix = instruction(&u.wallet, op, &payload);
    ix.accounts[1].pubkey = signer.pubkey();
    ix.accounts.extend([
        AccountMeta::new_readonly(REGISTRY, false),
        AccountMeta::new_readonly(m.mint, false),
        AccountMeta::new(m.vault, false),
        AccountMeta::new(u.token.pubkey(), false),
        AccountMeta::new_readonly(m.pda, false),
        AccountMeta::new_readonly(token_id(), false),
    ]);
    ix
}

fn close(vm: &Fixture, u: &User) -> Instruction {
    instruction(&u.wallet, 0x43, &vm.state(&u.wallet).state.incarnation)
}

fn public(amount: u64) -> Opening {
    Opening {
        amount,
        blinding: PedersenOpening::default(),
    }
}

fn balance(vm: &Fixture, address: Address) -> u64 {
    let info = vm.svm.get_account(&address).unwrap();
    StateWithExtensions::<Account>::unpack(&info.data)
        .unwrap()
        .base
        .amount
}

// Count each outstanding aggregate once. The residual sealed aggregate already
// excludes processed entries, even while the original sealed count is retained.
fn conserved(vm: &Fixture, m: &Market, users: &[&User], expected: u64) {
    let vault = balance(vm, m.vault);
    assert_eq!(vault, expected);
    let mut total = vault;
    let mut sum = points::IDENTITY;
    for user in users {
        let record = vm.state(&user.wallet);
        let s = record.state;
        for point in [
            points::public_commitment(u64::from_le_bytes(record.public_balance)).unwrap(),
            s.available,
            s.pending.log.aggregate,
            s.sealed.log.aggregate,
            s.parked.aggregate,
            s.return_overflow.aggregate,
        ] {
            sum = points::add(sum, point).unwrap();
        }
        total += balance(vm, user.token.pubkey());
    }
    let mint = vm.svm.get_account(&m.mint).unwrap();
    assert_eq!(
        StateWithExtensions::<Mint>::unpack(&mint.data)
            .unwrap()
            .base
            .supply,
        total
    );
    assert_eq!(sum, points::public_commitment(vault).unwrap());
}

#[test]
#[ignore = "requires bridge and Token-2022 SBF programs"]
fn bridge_end_to_end() {
    let (mut vm, m) = setup("flow", false);
    let a = user(&mut vm, &m, 20, "flow/a", true);
    let b = user(&mut vm, &m, 21, "flow/b", false);
    let aw = &a.wallet;
    let bw = &b.wallet;
    let both = [&a, &b];
    for (label, addr) in [
        ("mint", m.mint),
        ("vault", m.vault),
        ("immutable", a.token.pubkey()),
        ("plain", b.token.pubkey()),
        ("side", aw.address),
        ("config", MINT),
        ("binding", REGISTRY),
    ] {
        let info = vm.svm.get_account(&addr).unwrap();
        let bytes = info.data.len();
        println!(
            "S5_RENT\t{label}\t{bytes}\t{}\t{}",
            vm.svm.minimum_balance_for_rent_exemption(bytes),
            info.lamports
        );
    }
    issue(&mut vm, &m, &a, 250, "flow/issue");
    // Unchanged native public transfers on the very same accounts.
    for (label, src, dst) in [("native/send", &a, &b), ("native/back", &b, &a)] {
        let ix = token::transfer_checked(
            &token_id(),
            &src.token.pubkey(),
            &m.mint,
            &dst.token.pubkey(),
            &src.wallet.signer.pubkey(),
            &[],
            67,
            0,
        )
        .unwrap();
        tx(&mut vm, label, &src.wallet.signer, ix, None);
        conserved(&vm, &m, &both, 0);
    }
    assert_eq!(balance(&vm, a.token.pubkey()), 250);
    let lock = exchange(&vm, &m, &a, LOCK, &aw.signer, 200);
    tx(&mut vm, "flow/lock", &aw.signer, lock, None);
    assert_eq!(balance(&vm, a.token.pubkey()), 50);
    assert_eq!(u64::from_le_bytes(vm.state(aw).public_balance), 200);
    conserved(&vm, &m, &both, 200);
    // Replay the identical signed instruction contents against an ordinary
    // control ELF. Only this comparison bank receives copied prestates.
    let mut control = Fixture::from_program(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("../target/bridge-control/pedx_program.so"),
    );
    for w in [aw, bw] {
        control
            .svm
            .airdrop(&w.signer.pubkey(), 100_000_000)
            .unwrap();
        control
            .svm
            .set_account(w.address, vm.svm.get_account(&w.address).unwrap())
            .unwrap();
    }
    let mut pair = |vm: &mut Fixture, label: &str, signer: &Keypair, ixs: &[Instruction]| {
        submit(vm, &format!("flow/{label}"), signer, &[], ixs, None);
        submit(
            &mut control,
            &format!("mock/{label}"),
            signer,
            &[],
            ixs,
            None,
        );
        for w in [aw, bw] {
            assert_eq!(
                bytes_of(&vm.state(w)),
                bytes_of(&control.state(w)),
                "{label}"
            );
        }
    };
    pair(
        &mut vm,
        "deposit",
        &aw.signer,
        &[instruction(aw, wire::DEPOSIT, &200u64.to_le_bytes())],
    );
    conserved(&vm, &m, &both, 200);
    let apply = vm.apply_ix(aw, &public(200));
    pair(&mut vm, "apply", &aw.signer, &[apply]);
    vm.assert_opening(aw, &public(200));
    conserved(&vm, &m, &both, 200);
    let send = vm.transfer(aw, bw, &public(200), 67);
    pair(&mut vm, "send", &aw.signer, &send.instructions);
    vm.assert_opening(aw, &send.remaining);
    conserved(&vm, &m, &both, 200);
    let credit = bw
        .keys
        .receiver_key(1)
        .open_credit(&send.channel, &send.credit.envelope)
        .unwrap();
    assert_eq!(credit.amount, 67);
    let accept = vm.apply_ix(bw, &credit);
    pair(&mut vm, "accept", &bw.signer, &[accept]);
    vm.assert_opening(bw, &credit);
    conserved(&vm, &m, &both, 200);

    let rejected = vm.transfer(aw, bw, &send.remaining, 11);
    let prefix = vm.state(bw).state.pending.log.digest;
    pair(&mut vm, "send_rejected", &aw.signer, &rejected.instructions);
    conserved(&vm, &m, &both, 200);
    pair(
        &mut vm,
        "seal",
        &bw.signer,
        &[instruction(bw, wire::SEAL, &[])],
    );
    conserved(&vm, &m, &both, 200);
    let reject = chunk_ix(
        bw,
        &prefix,
        &[Decision::Exclude(rejected.entry)],
        &[aw.address],
        None,
    );
    pair(&mut vm, "reject", &bw.signer, &[reject]);
    vm.assert_opening(aw, &rejected.remaining);
    assert_eq!(vm.state(aw).state.pending.return_count, 1u64.to_le_bytes());
    assert_eq!(
        vm.state(aw).state.pending.log.aggregate,
        rejected.entry.commitment
    );
    conserved(&vm, &m, &both, 200);
    let returned = vm.apply_ix(aw, &send.remaining);
    pair(&mut vm, "return_apply", &aw.signer, &[returned]);
    vm.assert_opening(aw, &send.remaining);
    assert_eq!(send.remaining.amount, 133);
    conserved(&vm, &m, &both, 200);

    let remain = Opening {
        amount: 50,
        blinding: credit.blinding.clone(),
    };
    let proof = bw.keys.prove_range_u64(&[(&remain, 64)]).unwrap();
    let data = Withdraw {
        expected_incarnation: vm.state(bw).state.incarnation,
        amount: 17u64.to_le_bytes(),
        exp_available: remain.commitment().to_bytes(),
        owner: vm.owner_write(bw, &remain),
    };
    let mut withdrawal = instruction(bw, wire::WITHDRAW, bytes_of(&data));
    withdrawal.accounts.push(AccountMeta::new_readonly(
        solana_sdk_ids::sysvar::instructions::id(),
        false,
    ));
    let verify = ProofInstruction::VerifyBatchedRangeProofU64.encode_verify_proof(None, &proof);
    pair(&mut vm, "withdraw", &bw.signer, &[verify, withdrawal]);
    vm.assert_opening(bw, &remain);
    conserved(&vm, &m, &both, 200);
    let release = exchange(&vm, &m, &b, RELEASE, &bw.signer, 17);
    tx(&mut vm, "flow/release", &bw.signer, release, None);
    assert_eq!(balance(&vm, b.token.pubkey()), 17);
    assert_eq!(vm.state(bw).public_balance, [0; 8]);
    conserved(&vm, &m, &both, 183);
    let denied = close(&vm, &b);
    tx(
        &mut vm,
        "flow/close_nonempty",
        &bw.signer,
        denied,
        Some(6405),
    );
    println!("S5_STATE\t50\t17\t183\t133\t50");
}

#[test]
#[ignore = "requires bridge and Token-2022 SBF programs"]
fn bridge_authorities_delegates_and_rollback() {
    let (mut vm, m) = setup("auth", false);
    let a = user(&mut vm, &m, 25, "auth/a", true);
    let aw = &a.wallet;
    let delegate = key(35);
    vm.svm.airdrop(&delegate.pubkey(), 100_000_000).unwrap();
    issue(&mut vm, &m, &a, 25, "auth/issue");
    let unbacked = instruction(aw, wire::DEPOSIT, &1u64.to_le_bytes());
    tx(
        &mut vm,
        "auth/unbacked",
        &aw.signer,
        unbacked,
        Some(PedxError::PublicFunds.code()),
    );
    for (op, label) in [
        (wire::INIT, "auth/mock_init"),
        (0xe0, "auth/bootstrap"),
        (9, "auth/retained"),
    ] {
        tx(
            &mut vm,
            label,
            &aw.signer,
            instruction(aw, op, &[]),
            Some(6407),
        );
    }
    let denied = token::set_authority(
        &token_id(),
        &a.token.pubkey(),
        Some(&delegate.pubkey()),
        token::AuthorityType::AccountOwner,
        &aw.signer.pubkey(),
        &[],
    )
    .unwrap();
    tx(
        &mut vm,
        "auth/immutable",
        &aw.signer,
        denied,
        Some(T::ImmutableOwner as u32),
    );
    let misissue = token::mint_to_checked(
        &token_id(),
        &m.mint,
        &a.token.pubkey(),
        &delegate.pubkey(),
        &[],
        10,
        0,
    )
    .unwrap();
    tx(
        &mut vm,
        "auth/bad_mint_admin",
        &delegate,
        misissue,
        Some(T::OwnerMismatch as u32),
    );
    let wrong_mode = mode_ix(delegate.pubkey(), wire::GRACE);
    tx(
        &mut vm,
        "auth/bad_mode_admin",
        &delegate,
        wrong_mode,
        Some(PedxError::WrongAuthority.code()),
    );
    let wrong_lock = exchange(&vm, &m, &a, LOCK, &delegate, 5);
    tx(
        &mut vm,
        "auth/unsigned_owner",
        &delegate,
        wrong_lock,
        Some(T::OwnerMismatch as u32),
    );
    let good = exchange(&vm, &m, &a, LOCK, &aw.signer, 5);
    for (label, index, key) in [
        ("auth/wrong_binding", 3, MINT),
        ("auth/wrong_vault", 5, a.token.pubkey()),
        ("auth/wrong_pda", 7, delegate.pubkey()),
        ("auth/wrong_program", 8, MINT),
    ] {
        let mut bad = good.clone();
        bad.accounts[index].pubkey = key;
        tx(&mut vm, label, &aw.signer, bad, Some(6402));
    }
    let zero = exchange(&vm, &m, &a, LOCK, &aw.signer, 0);
    tx(&mut vm, "auth/zero", &aw.signer, zero, Some(6404));
    let too_much = instruction(aw, wire::DEPOSIT, &6u64.to_le_bytes());
    // A real successful inner transfer precedes a later rejected instruction.
    submit(
        &mut vm,
        "auth/rollback_after_cpi",
        &aw.signer,
        &[],
        &[good, too_much],
        Some((1, PedxError::PublicFunds.code())),
    );
    conserved(&vm, &m, &[&a], 0);
    let approve = token::approve_checked(
        &token_id(),
        &a.token.pubkey(),
        &m.mint,
        &delegate.pubkey(),
        &aw.signer.pubkey(),
        &[],
        10,
        0,
    )
    .unwrap();
    tx(&mut vm, "auth/approve", &aw.signer, approve, None);
    let excessive = exchange(&vm, &m, &a, LOCK, &delegate, 11);
    tx(
        &mut vm,
        "auth/allowance",
        &delegate,
        excessive,
        Some(T::InsufficientFunds as u32),
    );
    let delegated = exchange(&vm, &m, &a, LOCK, &delegate, 10);
    tx(&mut vm, "auth/delegated_lock", &delegate, delegated, None);
    conserved(&vm, &m, &[&a], 10);
    let info = vm.svm.get_account(&a.token.pubkey()).unwrap();
    let record = StateWithExtensions::<Account>::unpack(&info.data).unwrap();
    assert_eq!(record.base.delegated_amount, 0);
    assert!(record.base.delegate.is_none());
    // Issuance and freeze powers do not supply the PDA's spend authority.
    let vault = vm.svm.get_account(&m.vault).unwrap();
    let escrow = StateWithExtensions::<Account>::unpack(&vault.data).unwrap();
    assert_eq!(escrow.base.owner, m.pda);
    assert!(escrow.base.delegate.is_none() && escrow.base.close_authority.is_none());
    let native_spend = token::transfer_checked(
        &token_id(),
        &m.vault,
        &m.mint,
        &a.token.pubkey(),
        &m.admin.pubkey(),
        &[],
        1,
        0,
    )
    .unwrap();
    tx(
        &mut vm,
        "auth/vault_spend",
        &m.admin,
        native_spend,
        Some(T::OwnerMismatch as u32),
    );
    let native_approve = token::approve_checked(
        &token_id(),
        &m.vault,
        &m.mint,
        &delegate.pubkey(),
        &m.admin.pubkey(),
        &[],
        1,
        0,
    )
    .unwrap();
    tx(
        &mut vm,
        "auth/vault_approve",
        &m.admin,
        native_approve,
        Some(T::OwnerMismatch as u32),
    );
    let freeze_vault =
        token::freeze_account(&token_id(), &m.vault, &m.mint, &m.admin.pubkey(), &[]).unwrap();
    tx(&mut vm, "auth/vault_freeze", &m.admin, freeze_vault, None);
    let blocked = exchange(&vm, &m, &a, RELEASE, &aw.signer, 10);
    tx(
        &mut vm,
        "auth/vault_blocked",
        &aw.signer,
        blocked,
        Some(T::AccountFrozen as u32),
    );
    let thaw_vault =
        token::thaw_account(&token_id(), &m.vault, &m.mint, &m.admin.pubkey(), &[]).unwrap();
    tx(&mut vm, "auth/vault_thaw", &m.admin, thaw_vault, None);
    conserved(&vm, &m, &[&a], 10);

    let denied = exchange(&vm, &m, &a, RELEASE, &delegate, 10);
    tx(
        &mut vm,
        "auth/delegate_release",
        &delegate,
        denied,
        Some(6401),
    );
    let mut forbidden = instruction(aw, wire::DEPOSIT, &1u64.to_le_bytes());
    forbidden.accounts[1].pubkey = delegate.pubkey();
    assert_eq!(
        vm.run(&delegate, &[forbidden]),
        Err(TransactionError::InstructionError(
            0,
            InstructionError::MissingRequiredSignature
        ))
    );
    conserved(&vm, &m, &[&a], 10);
    let excess = exchange(&vm, &m, &a, RELEASE, &aw.signer, 11);
    tx(
        &mut vm,
        "auth/excess_release",
        &aw.signer,
        excess,
        Some(6404),
    );
    let freeze = token::freeze_account(
        &token_id(),
        &a.token.pubkey(),
        &m.mint,
        &m.admin.pubkey(),
        &[],
    )
    .unwrap();
    tx(&mut vm, "auth/freeze", &m.admin, freeze, None);
    let release = exchange(&vm, &m, &a, RELEASE, &aw.signer, 10);
    tx(
        &mut vm,
        "auth/frozen_native",
        &aw.signer,
        release.clone(),
        Some(T::AccountFrozen as u32),
    );
    conserved(&vm, &m, &[&a], 10);
    let thaw = token::thaw_account(
        &token_id(),
        &a.token.pubkey(),
        &m.mint,
        &m.admin.pubkey(),
        &[],
    )
    .unwrap();
    tx(&mut vm, "auth/thaw", &m.admin, thaw, None);
    vm.set_mode(wire::GRACE);
    let denied = exchange(&vm, &m, &a, LOCK, &aw.signer, 1);
    tx(
        &mut vm,
        "auth/grace_lock",
        &aw.signer,
        denied,
        Some(PedxError::ModeBlocked.code()),
    );
    tx(
        &mut vm,
        "auth/grace_release",
        &aw.signer,
        release.clone(),
        None,
    );
    conserved(&vm, &m, &[&a], 0);
    vm.set_mode(wire::FROZEN);
    tx(
        &mut vm,
        "auth/frozen_release",
        &aw.signer,
        release,
        Some(PedxError::ModeBlocked.code()),
    );
}

#[test]
#[ignore = "requires bridge and Token-2022 SBF programs"]
fn bridge_close_reopen_and_keys() {
    let (mut vm, m) = setup("life", false);
    let a = user(&mut vm, &m, 26, "life/a", false);
    let aw = &a.wallet;
    let token_reinit =
        token::initialize_account3(&token_id(), &a.token.pubkey(), &m.mint, &aw.signer.pubkey())
            .unwrap();
    tx(
        &mut vm,
        "life/token_reinit",
        &aw.signer,
        token_reinit,
        Some(T::AlreadyInUse as u32),
    );
    let mint_reinit = token::initialize_mint2(
        &token_id(),
        &m.mint,
        &m.admin.pubkey(),
        Some(&m.admin.pubkey()),
        0,
    )
    .unwrap();
    tx(
        &mut vm,
        "life/mint_reinit",
        &m.admin,
        mint_reinit,
        Some(T::AlreadyInUse as u32),
    );
    submit(
        &mut vm,
        "life/reinit",
        &aw.signer,
        &[&a.side],
        &[init(&a, 1)],
        Some((0, 6405)),
    );
    issue(&mut vm, &m, &a, 30, "life/issue");
    let native_close = token::close_account(
        &token_id(),
        &a.token.pubkey(),
        &aw.signer.pubkey(),
        &aw.signer.pubkey(),
        &[],
    )
    .unwrap();
    tx(
        &mut vm,
        "life/close_nonempty",
        &aw.signer,
        native_close.clone(),
        Some(T::NonNativeHasBalance as u32),
    );
    let change = token::set_authority(
        &token_id(),
        &a.token.pubkey(),
        Some(&m.admin.pubkey()),
        token::AuthorityType::AccountOwner,
        &aw.signer.pubkey(),
        &[],
    )
    .unwrap();
    tx(
        &mut vm,
        "life/change_native_owner",
        &aw.signer,
        change,
        None,
    );
    let mismatch = exchange(&vm, &m, &a, LOCK, &m.admin, 30);
    tx(
        &mut vm,
        "life/owner_mismatch",
        &m.admin,
        mismatch,
        Some(6402),
    );
    let restore = token::set_authority(
        &token_id(),
        &a.token.pubkey(),
        Some(&aw.signer.pubkey()),
        token::AuthorityType::AccountOwner,
        &m.admin.pubkey(),
        &[],
    )
    .unwrap();
    tx(&mut vm, "life/restore_owner", &m.admin, restore, None);
    let lock = exchange(&vm, &m, &a, LOCK, &aw.signer, 30);
    tx(&mut vm, "life/lock", &aw.signer, lock.clone(), None);
    let side_close = close(&vm, &a);
    tx(
        &mut vm,
        "life/side_nonempty",
        &aw.signer,
        side_close.clone(),
        Some(6405),
    );
    tx(&mut vm, "life/native_close", &aw.signer, native_close, None);
    assert!(vm
        .svm
        .get_account(&a.token.pubkey())
        .is_none_or(|a| a.lamports == 0));
    assert_eq!(balance(&vm, m.vault), 30);
    token_account(
        &mut vm,
        &m,
        "life/native_reopen",
        &a.token,
        aw.signer.pubkey(),
        false,
    );
    conserved(&vm, &m, &[&a], 30);
    let release = exchange(&vm, &m, &a, RELEASE, &aw.signer, 30);
    tx(&mut vm, "life/release", &aw.signer, release, None);
    conserved(&vm, &m, &[&a], 0);
    let old = vm.state(aw);
    let stale = vm.apply_ix(aw, &public(0));
    tx(&mut vm, "life/side_close", &aw.signer, side_close, None);
    let closed = vm.state(aw);
    assert_eq!(closed.state.flags, 2u32.to_le_bytes());
    assert_eq!(closed.state.incarnation, old.state.incarnation);
    assert!(aw
        .keys
        .recover_balance(MINT.as_array(), aw.address.as_array(), &closed.state)
        .is_none());
    submit(
        &mut vm,
        "life/same_slot",
        &aw.signer,
        &[&a.side],
        &[init(&a, 2)],
        Some((0, 6406)),
    );
    vm.svm.warp_to_slot(2);
    let mut invalid = init(&a, 2);
    invalid.data[1..33].fill(0);
    submit(
        &mut vm,
        "life/zero_key",
        &aw.signer,
        &[&a.side],
        &[invalid],
        Some((0, 6401)),
    );
    submit(
        &mut vm,
        "life/reopen",
        &aw.signer,
        &[&a.side],
        &[init(&a, 2)],
        None,
    );
    let now = vm.state(aw);
    assert_ne!(now.state.incarnation, old.state.incarnation);
    assert_ne!(now.state.ek_hash, old.state.ek_hash);
    assert_eq!(now.state.ek_hash, aw.keys.receiver_key(2).fingerprint());
    assert_eq!(now.state.ek_version, 2u32.to_le_bytes());
    // Stale version and key must fail against the current local registration.
    let sender = RootKeys::derive(&[58; 64]);
    let old_payment = Payment {
        channel: &Channel {
            mint: MINT.to_bytes(),
            src: m.admin.pubkey().to_bytes(),
            dst: aw.address.to_bytes(),
            version: 1,
        },
        receiver_key: &aw.keys.receiver_key(1).public_key(),
        ek_hash: old.state.ek_hash,
        available: &public(10).commitment(),
        amount: 1,
        out_counter: 0,
    };
    assert!(matches!(
        sender.encrypt_registered_credit(&old_payment, aw.address.as_array(), &now),
        Err(CreditError::RegistrationMismatch)
    ));
    let valid = Payment {
        channel: &Channel {
            version: 2,
            ..*old_payment.channel
        },
        receiver_key: &aw.keys.receiver_key(2).public_key(),
        ek_hash: now.state.ek_hash,
        ..old_payment
    };
    let current = sender
        .encrypt_registered_credit(&valid, aw.address.as_array(), &now)
        .unwrap();
    let opened = aw
        .keys
        .receiver_key(2)
        .open_credit(valid.channel, &current.envelope)
        .unwrap();
    assert_eq!(opened.amount, 1);
    assert!(aw
        .keys
        .receiver_key(1)
        .open_credit(valid.channel, &current.envelope)
        .is_none());
    vm.assert_opening(aw, &public(0));
    tx(
        &mut vm,
        "life/stale_apply",
        &aw.signer,
        stale,
        Some(PedxError::OwnerIncarnation.code()),
    );
    tx(&mut vm, "life/stale_lock", &aw.signer, lock, Some(6406));
    conserved(&vm, &m, &[&a], 0);
}

#[test]
#[ignore = "requires bridge and Token-2022 SBF programs"]
fn bridge_declines_a_real_transfer_fee_mint() {
    let (mut vm, m) = setup("fee", true);
    let a = user(&mut vm, &m, 27, "fee/a", true);
    issue(&mut vm, &m, &a, 100, "fee/issue");
    let info = vm.svm.get_account(&m.mint).unwrap();
    assert!(StateWithExtensions::<Mint>::unpack(&info.data)
        .unwrap()
        .get_extension_types()
        .unwrap()
        .contains(&X::TransferFeeConfig));
    let lock = exchange(&vm, &m, &a, LOCK, &a.wallet.signer, 100);
    tx(
        &mut vm,
        "fee/reject_lock",
        &a.wallet.signer,
        lock,
        Some(6403),
    );
    conserved(&vm, &m, &[&a], 0);
}

#[test]
#[ignore = "requires bridge and Token-2022 SBF programs"]
fn bridge_declines_account_extensions_outside_profile() {
    let (mut vm, m) = setup("guard", false);
    let a = user(&mut vm, &m, 29, "guard/a", false);
    let special = key(125);
    let len = X::try_calculate_account_len::<Account>(&[X::CpiGuard]).unwrap();
    let init = [
        allocate(&vm, &m.admin, &special, len, token_id()),
        token::initialize_account3(
            &token_id(),
            &special.pubkey(),
            &m.mint,
            &a.wallet.signer.pubkey(),
        )
        .unwrap(),
    ];
    submit(
        &mut vm,
        "guard/allocate",
        &m.admin,
        &[&special],
        &init,
        None,
    );
    let enable = spl_token_2022_interface::extension::cpi_guard::instruction::enable_cpi_guard(
        &token_id(),
        &special.pubkey(),
        &a.wallet.signer.pubkey(),
        &[],
    )
    .unwrap();
    tx(&mut vm, "guard/enable", &a.wallet.signer, enable, None);
    let account = vm.svm.get_account(&special.pubkey()).unwrap();
    assert!(StateWithExtensions::<Account>::unpack(&account.data)
        .unwrap()
        .get_extension_types()
        .unwrap()
        .contains(&X::CpiGuard));
    let mut lock = exchange(&vm, &m, &a, LOCK, &a.wallet.signer, 1);
    lock.accounts[6].pubkey = special.pubkey();
    tx(
        &mut vm,
        "guard/reject_lock",
        &a.wallet.signer,
        lock,
        Some(6403),
    );
    conserved(&vm, &m, &[&a], 0);
}
