//! Public E.1 predicate in LiteSVM. No payment, claimant identity or redemption.
#[allow(dead_code)]
#[path = "stage3a/fixture.rs"]
mod fixture;

use bytemuck::{bytes_of, Zeroable};
use curve25519_dalek::scalar::Scalar;
use fixture::{instruction, Fixture, Wallet, MINT, PEDX};
use pedx_core::{
    claim::{Claim, Error as E, Snapshot},
    crypto::Opening,
    error::PedxError,
    points, wire,
};
use sha2::{Digest, Sha256};
use solana_instruction::{error::InstructionError, AccountMeta, Instruction};
use solana_message::v1::MAX_TRANSACTION_SIZE;
use solana_signer::Signer;
use solana_transaction_error::TransactionError;
use solana_zk_sdk::encryption::pedersen::PedersenOpening;
use std::path::Path;

fn env() -> Fixture {
    Fixture::from_program(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("../target/claim/pedx_program.so"),
    )
}

fn opening(amount: u64) -> Opening {
    Opening {
        amount,
        blinding: PedersenOpening::default(),
    }
}

fn deposit(vm: &mut Fixture, w: &Wallet, amount: u64) {
    vm.run(
        &w.signer,
        &[instruction(w, wire::DEPOSIT, &amount.to_le_bytes())],
    )
    .unwrap();
}

fn config(vm: &Fixture) -> wire::MintConfig {
    let mint = vm.svm.get_account(&MINT).unwrap();
    assert_eq!(mint.owner, PEDX);
    *bytemuck::from_bytes(&mint.data)
}

fn view<'a>(vm: &Fixture, w: &Wallet, record: &'a wire::MockAccount) -> Snapshot<'a> {
    Snapshot::from_records(MINT.to_bytes(), w.address.to_bytes(), &config(vm), record).unwrap()
}

fn prepare(vm: &Fixture, w: &Wallet) -> Claim {
    // In this experiment the client reads the same trusted bank directly.
    let authenticated = vm.svm.get_account(&w.address).unwrap();
    assert_eq!(authenticated.owner, PEDX);
    let record: &wire::MockAccount = bytemuck::from_bytes(&authenticated.data);
    assert_eq!(record.owner, w.signer.pubkey().to_bytes());
    let snapshot = view(vm, w, record);
    let claim = snapshot.prepare(&w.keys).unwrap();
    assert_eq!(snapshot.verify(&claim), Ok(()));
    // Independent tag framing, field order and SHA-256 implementation.
    let mut anchor = Sha256::new();
    anchor.update(b"\x0cpedx1/anchor");
    anchor.update(MINT.as_array());
    anchor.update(w.address.as_array());
    anchor.update(record.state.incarnation);
    anchor.update(record.state.anchor_seq);
    anchor.update(claim.amount);
    anchor.update(claim.blinding);
    anchor.update(claim.salt);
    assert_eq!(<[u8; 32]>::from(anchor.finalize()), record.state.anchor);
    claim
}

fn ix(w: &Wallet, claim: &Claim) -> Instruction {
    Instruction {
        program_id: PEDX,
        accounts: vec![
            AccountMeta::new_readonly(MINT, false),
            AccountMeta::new_readonly(w.address, false),
        ],
        data: claim.instruction_data().to_vec(),
    }
}

fn error(code: u32) -> TransactionError {
    TransactionError::InstructionError(0, InstructionError::Custom(code))
}

fn check(
    vm: &mut Fixture,
    payer: &Wallet,
    label: &str,
    instruction: Instruction,
    expected: Option<E>,
) {
    let keys: Vec<_> = instruction.accounts.iter().map(|m| m.pubkey).collect();
    let records = |vm: &Fixture| {
        keys.iter()
            .map(|key| vm.svm.get_account(key))
            .collect::<Vec<_>>()
    };
    let initial = records(vm);
    vm.svm.expire_blockhash();
    let tx = vm.transaction(&payer.signer, std::slice::from_ref(&instruction));
    assert_eq!(tx.signatures.len(), 1);
    let size = wincode::serialize(&tx).unwrap().len();
    assert!(size <= MAX_TRANSACTION_SIZE);
    let (cu, status) = match vm.svm.send_transaction(tx) {
        Ok(meta) => (meta.compute_units_consumed, None),
        Err(failure) => (failure.meta.compute_units_consumed, Some(failure.err)),
    };
    assert_eq!(status, expected.map(|e| error(e as u32)), "{label}");
    assert_eq!(initial, records(vm), "{label}");
    let code = expected.map_or(0, |e| e as u32);
    println!(
        "S3\t{label}\t{cu}\t{}\t{size}\t{code}",
        instruction.data.len()
    );
}

#[test]
#[ignore = "requires the claim SBF program"]
fn frozen_public_claim_and_replay() {
    let mut vm = env();
    let src = vm.wallet(20, 5000);
    let w = vm.wallet(21, 7);
    let observer = vm.wallet(22, 0);
    deposit(&mut vm, &src, 5000);
    vm.apply(&src, &opening(5000));
    let payment = vm.transfer(&src, &w, &opening(5000), 0x1234);
    vm.run(&src.signer, &payment.instructions).unwrap();
    let received = w
        .keys
        .receiver_key(payment.channel.version)
        .open_credit(&payment.channel, &payment.credit.envelope)
        .unwrap();
    vm.apply(&w, &received);
    let before_deposit = vm.state(&w);
    assert_eq!(
        Snapshot::from_records(
            MINT.to_bytes(),
            w.address.to_bytes(),
            &config(&vm),
            &before_deposit
        )
        .err(),
        Some(E::NotFrozen)
    );
    deposit(&mut vm, &w, 7);
    let public = Claim::zeroed();
    check(
        &mut vm,
        &observer,
        "active",
        ix(&w, &public),
        Some(E::NotFrozen),
    );
    vm.set_mode(wire::GRACE);
    check(
        &mut vm,
        &observer,
        "grace",
        ix(&w, &public),
        Some(E::NotFrozen),
    );
    vm.set_mode(wire::FROZEN);
    let frozen = vm.state(&w);
    assert_eq!(frozen.state.pending.log.count, 1u64.to_le_bytes());
    assert_eq!(
        frozen.state.pending.log.aggregate,
        points::public_commitment(7).unwrap()
    );
    let claim = prepare(&vm, &w);
    assert_eq!(claim.amount, 0x1234u64.to_le_bytes());
    assert_ne!(claim.blinding, [0; 32]);
    let valid = ix(&w, &claim);
    assert_eq!(valid.data.len(), 185);
    assert_eq!(valid.data[113..121], 0x1234u64.to_le_bytes());
    check(&mut vm, &w, "valid", valid.clone(), None);
    // Fresh signed transaction, identical public claim, unrelated fee payer.
    check(&mut vm, &observer, "replay", valid.clone(), None);
    let replay_tx = vm.transaction(&observer.signer, std::slice::from_ref(&valid));
    let replay = vm.svm.send_transaction(replay_tx).unwrap_err();
    assert_eq!(replay.err, TransactionError::AlreadyProcessed);
    check(
        &mut vm,
        &observer,
        "other_account",
        ix(&src, &claim),
        Some(E::Context),
    );
    // Only pending changed. Even with the same available point and sequence,
    // substituting an older account slice for the frozen record does not work.
    let old = view(&vm, &w, &before_deposit).prepare(&w.keys).unwrap();
    assert_ne!(old.snapshot, claim.snapshot);
    assert_eq!(old.sequence, claim.sequence);
    assert_eq!(old.amount, claim.amount);
    check(&mut vm, &observer, "stale", ix(&w, &old), Some(E::Snapshot));

    // Actual balance writes are blocked after freeze.
    let updated = Opening {
        amount: received.amount + 7,
        blinding: received.blinding.clone(),
    };
    let apply = vm.apply_ix(&w, &updated);
    assert_eq!(
        vm.run(&w.signer, &[apply]),
        Err(error(PedxError::ModeBlocked.code()))
    );
    assert_eq!(bytes_of(&vm.state(&w)), bytes_of(&frozen));

    // Fault injection only: replace the bank record outside the instruction.
    // The old selector fails, then an updated selector exposes the point error.
    let mut altered = frozen;
    altered.state.available = updated.commitment().to_bytes();
    vm.store(w.address, &altered);
    check(
        &mut vm,
        &observer,
        "altered_record",
        valid,
        Some(E::Snapshot),
    );
    let mut rebound = claim;
    rebound.snapshot = view(&vm, &w, &altered).id();
    check(
        &mut vm,
        &observer,
        "wrong_point",
        ix(&w, &rebound),
        Some(E::Point),
    );
    assert_eq!(
        view(&vm, &w, &altered).prepare(&w.keys).err(),
        Some(E::Recovery)
    );
}

#[test]
#[ignore = "requires the claim SBF program"]
fn selectors_encodings_and_runtime_provenance() {
    let mut vm = env();
    let w = vm.wallet(31, 777);
    let payer = vm.wallet(32, 0);
    deposit(&mut vm, &w, 777);
    vm.apply(&w, &opening(777));
    vm.set_mode(wire::FROZEN);
    let claim = prepare(&vm, &w);
    let valid = ix(&w, &claim);
    check(&mut vm, &payer, "public_deposit", valid.clone(), None);
    // First byte of each fixed-width field in the actual instruction.
    for (label, offset, expected) in [
        ("mint", 1, E::Context),
        ("account", 33, E::Context),
        ("incarnation", 65, E::Context),
        ("sequence", 73, E::Context),
        ("snapshot", 81, E::Snapshot),
        ("amount", 113, E::Point),
        ("blinding", 121, E::Point),
        ("salt", 153, E::Anchor),
    ] {
        let mut bad = valid.clone();
        bad.data[offset] ^= 1;
        check(&mut vm, &payer, label, bad, Some(expected));
    }
    let mut big = claim;
    big.amount.reverse();
    check(&mut vm, &payer, "big_endian", ix(&w, &big), Some(E::Point));
    let mut noncanonical = claim;
    noncanonical.blinding = (-Scalar::ONE).to_bytes();
    noncanonical.blinding[0] += 1; // first encoding outside the scalar field
    check(
        &mut vm,
        &payer,
        "noncanonical",
        ix(&w, &noncanonical),
        Some(E::Scalar),
    );
    let mut shortened = valid.clone();
    shortened.data.pop();
    check(&mut vm, &payer, "truncated", shortened, Some(E::Wire));
    let mut padded = valid.clone();
    padded.data.push(0);
    check(&mut vm, &payer, "trailing", padded, Some(E::Wire));
    let mut writable = valid.clone();
    writable.accounts[1].is_writable = true;
    check(&mut vm, &payer, "writable", writable, Some(E::Accounts));
    let mut missing = valid.clone();
    missing.accounts.pop();
    check(&mut vm, &payer, "missing", missing, Some(E::Accounts));

    // Synthetic fixtures below test the validation boundary independently
    // of normal signed updates. Keep the selector current in each case.
    let frozen = vm.state(&w);
    let mut wrong_domain = frozen;
    let mut hash = Sha256::new();
    hash.update(b"pedx1/anchor"); // missing the required one-byte length
    hash.update(claim.mint);
    hash.update(claim.account);
    hash.update(claim.incarnation);
    hash.update(claim.sequence);
    hash.update(claim.amount);
    hash.update(claim.blinding);
    hash.update(claim.salt);
    wrong_domain.state.anchor = hash.finalize().into();
    vm.store(w.address, &wrong_domain);
    let mut rebound = claim;
    rebound.snapshot = view(&vm, &w, &wrong_domain).id();
    check(&mut vm, &payer, "domain", ix(&w, &rebound), Some(E::Anchor));
    let mut invalid = frozen;
    invalid.state.available = [0xff; 32];
    vm.store(w.address, &invalid);
    rebound.snapshot = view(&vm, &w, &invalid).id();
    check(
        &mut vm,
        &payer,
        "invalid_point",
        ix(&w, &rebound),
        Some(E::Point),
    );

    let mut wrong_mint = frozen;
    wrong_mint.mint[0] ^= 1;
    vm.store(w.address, &wrong_mint);
    check(
        &mut vm,
        &payer,
        "wrong_mint_record",
        valid.clone(),
        Some(E::Record),
    );
    let mut uninitialized = frozen;
    uninitialized.state.flags = [0; 4];
    vm.store(w.address, &uninitialized);
    check(
        &mut vm,
        &payer,
        "uninitialized",
        valid.clone(),
        Some(E::Record),
    );
    vm.store(w.address, &frozen);
    for (label, key) in [("foreign_mint", MINT), ("foreign_record", w.address)] {
        let stored = vm.svm.get_account(&key).unwrap();
        let mut foreign = stored.clone();
        foreign.owner = payer.address;
        vm.svm.set_account(key, foreign).unwrap();
        check(&mut vm, &payer, label, valid.clone(), Some(E::Accounts));
        vm.svm.set_account(key, stored).unwrap();
    }
    let mut wrong_shape = vm.svm.get_account(&w.address).unwrap();
    wrong_shape.data.push(0);
    vm.svm.set_account(w.address, wrong_shape).unwrap();
    check(&mut vm, &payer, "record_size", valid, Some(E::Record));
}

#[test]
#[ignore = "requires the claim SBF program"]
fn sequence_zero_is_distinct_from_a_later_zero_balance() {
    let mut vm = env();
    let w = vm.wallet(40, 0);
    let later = vm.wallet(41, 0);
    vm.apply(&later, &opening(0));
    vm.set_mode(wire::FROZEN);
    let initial = prepare(&vm, &w);
    let ordinary = prepare(&vm, &later);
    assert_eq!(initial.sequence, [0; 8]);
    assert_eq!(initial.amount, [0; 8]);
    assert_eq!(initial.blinding, [0; 32]);
    assert_eq!(initial.salt, [0; 32]);
    assert_eq!(ordinary.sequence, 1u64.to_le_bytes());
    assert_eq!(ordinary.amount, [0; 8]);
    assert_ne!(ordinary.salt, [0; 32]);
    check(&mut vm, &later, "initial", ix(&w, &initial), None);
    check(&mut vm, &w, "later_zero", ix(&later, &ordinary), None);
    let mut bad = ordinary;
    bad.salt = [0; 32];
    check(
        &mut vm,
        &w,
        "later_zero_salt",
        ix(&later, &bad),
        Some(E::Anchor),
    );
    for (label, offset) in [
        ("zero_amount", 113),
        ("zero_blinding", 121),
        ("zero_salt", 153),
    ] {
        let mut bad = ix(&w, &initial);
        bad.data[offset] = 1;
        check(&mut vm, &later, label, bad, Some(E::Zero));
    }
    let initial_record = vm.state(&w);
    let mut bad = initial_record;
    bad.state.available = points::public_commitment(1).unwrap();
    vm.store(w.address, &bad);
    let mut claim = initial;
    claim.snapshot = view(&vm, &w, &bad).id();
    check(&mut vm, &later, "zero_point", ix(&w, &claim), Some(E::Zero));
    bad = initial_record;
    bad.state.anchor[0] ^= 1;
    vm.store(w.address, &bad);
    claim.snapshot = view(&vm, &w, &bad).id();
    check(
        &mut vm,
        &later,
        "zero_anchor",
        ix(&w, &claim),
        Some(E::Anchor),
    );
}
