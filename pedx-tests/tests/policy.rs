//! One signed transfer through different tariff/audit settings.
//! Program-owned policy and mock balances are genesis fixtures. All subsequent
//! balance changes, quotes, credits and collections run in SBF.
#[allow(dead_code)]
#[path = "stage3a/fixture.rs"]
mod fixture;

use bytemuck::{bytes_of, Zeroable};
use fixture::{chunk_ix, instruction, Decision, Fixture, Wallet, MINT, PEDX};
use pedx_core::{
    audit::{self, Context},
    crypto::{Opening, RootKeys},
    policy::*,
    wire,
};
use solana_address::Address;
use solana_instruction::{error::InstructionError, AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_message::v1::MAX_TRANSACTION_SIZE;
use solana_signer::Signer;
use solana_transaction_error::TransactionError;
use solana_zk_sdk::encryption::pedersen::PedersenOpening;
use std::path::Path;
const POLICY: Address = Address::new_from_array(ACCOUNT);
const START: u64 = 200;
const AMOUNT: u64 = 81;

fn clear(amount: u64) -> Opening {
    Opening {
        amount,
        blinding: PedersenOpening::default(),
    }
}
fn read(vm: &Fixture) -> Policy {
    *bytemuck::from_bytes(&vm.svm.get_account(&POLICY).unwrap().data)
}
fn public(vm: &Fixture, w: &Wallet) -> u64 {
    u64::from_le_bytes(vm.state(w).public_balance)
}
fn total(vm: &Fixture) -> u64 {
    u64::from_le_bytes(read(vm).withheld)
}
fn meta() -> AccountMeta {
    AccountMeta::new(POLICY, false)
}

fn tx(
    vm: &mut Fixture,
    signer: &Keypair,
    ixs: &[Instruction],
    label: &str,
) -> Result<(), TransactionError> {
    vm.svm.expire_blockhash();
    let signed = vm.transaction(signer, ixs);
    let size = wincode::serialize(&signed).unwrap().len();
    assert!(size <= MAX_TRANSACTION_SIZE);
    let n = ixs.iter().map(|ix| ix.data.len()).sum::<usize>();
    let (cu, result) = match vm.svm.send_transaction(signed) {
        Ok(m) => (m.compute_units_consumed, Ok(())),
        Err(e) => (e.meta.compute_units_consumed, Err(e.err)),
    };
    println!("PROFILE\t{label}\t{cu}\t{n}\t{size}\t{result:?}");
    result
}
fn configure(signer: &Keypair, t: Terms, revision: u64) -> Instruction {
    let mut data = vec![CONFIGURE];
    data.extend_from_slice(&revision.to_le_bytes());
    data.extend_from_slice(bytes_of(&t));
    Instruction {
        program_id: PEDX,
        accounts: vec![
            AccountMeta::new_readonly(MINT, false),
            AccountMeta::new_readonly(signer.pubkey(), true),
            meta(),
        ],
        data,
    }
}
fn collect(signer: &Keypair, dst: &Wallet) -> Instruction {
    Instruction {
        program_id: PEDX,
        accounts: vec![
            AccountMeta::new_readonly(MINT, false),
            AccountMeta::new_readonly(signer.pubkey(), true),
            AccountMeta::new(dst.address, false),
            meta(),
        ],
        data: vec![COLLECT],
    }
}
fn genesis(control: bool, free: u64) -> (Fixture, Wallet, Wallet) {
    let mut vm = Fixture::from_program(&Path::new(env!("CARGO_MANIFEST_DIR")).join(if control {
        "../target/control/pedx_program.so"
    } else {
        "../target/policy/pedx_program.so"
    }));
    let a = vm.wallet(63, START + free);
    let b = vm.wallet(64, 0);
    if !control {
        vm.store(
            POLICY,
            &Policy {
                mint: MINT.to_bytes(),
                ..Policy::zeroed()
            },
        );
    }
    let dep = instruction(&a, wire::DEPOSIT, &START.to_le_bytes());
    vm.run(&a.signer, &[dep]).unwrap();
    vm.apply(&a, &clear(START));
    (vm, a, b)
}
fn custom(code: u32) -> InstructionError {
    InstructionError::Custom(code)
}
fn reject(
    vm: &mut Fixture,
    who: &Keypair,
    ixs: &[Instruction],
    err: InstructionError,
    reason: &str,
) {
    let keys = [
        POLICY,
        Address::new_from_array([63; 32]),
        Address::new_from_array([64; 32]),
    ];
    let snap = |f: &Fixture| keys.map(|k| f.svm.get_account(&k).unwrap().data);
    let before = snap(vm);
    assert_eq!(
        tx(vm, who, ixs, reason),
        Err(TransactionError::InstructionError(
            (ixs.len() - 1) as u8,
            err
        ))
    );
    assert_eq!(before, snap(vm));
}
#[test]
#[ignore = "requires target/control and target/policy"]
fn policy_and_audit_on_the_same_transfer() {
    let (mut control, a, b) = genesis(true, 9);
    let plan = control.transfer(&a, &b, &clear(START), AMOUNT);
    let base = &plan.instructions;
    let transfer = bytemuck::from_bytes::<wire::Transfer>(&base[1].data[1..]);
    let opened = b
        .keys
        .receiver_key(1)
        .open_credit(&plan.channel, &plan.credit.envelope)
        .unwrap();
    assert_eq!(opened, plan.credit.opening);
    tx(&mut control, &a.signer, base, "control").unwrap();
    let auditor = RootKeys::derive(&[70; 64]).receiver_key(9);
    let hash = auditor.fingerprint();
    let ctx = Context {
        mint: MINT.as_array(),
        src: a.address.as_array(),
        dst: b.address.as_array(),
        transfer,
        auditor_hash: &hash,
        auditor_version: 9,
    };
    let envelope = audit::seal(&ctx, &auditor.public_key(), &opened).unwrap();
    for (label, rate, min, cap, audited, fee, exclude) in [
        ("off", 0u16, 0u64, 0u64, false, 0u64, false),
        ("audit", 0, 0, 0, true, 0, false),
        ("fee", 250, 2, 7, false, 3, false),
        ("both-fixed", 0, 2, 2, true, 2, false),
        ("both", 250, 2, 7, true, 3, false),
        ("corrupt-audit", 0, 0, 0, true, 0, false),
        ("return", 250, 2, 7, true, 3, true),
        ("cap", 10_000, 2, 7, false, 7, false),
        ("floor", 1, 2, 7, false, 2, false),
        ("insufficient", 250, 2, 7, false, 3, false),
        ("overflow", 250, 2, 7, false, 3, false),
    ] {
        let free = if label == "insufficient" { 2 } else { 9 };
        let (mut vm, a, b) = genesis(false, free);
        let admin = Keypair::new_from_array([6; 32]);
        let treasury = vm.wallet(6, 0);
        let mut terms = Terms {
            basis_points: rate.to_le_bytes(),
            minimum: min.to_le_bytes(),
            maximum: cap.to_le_bytes(),
            ..Terms::zeroed()
        };
        if audited {
            terms.auditor_version = 9u32.to_le_bytes();
            terms.auditor_hash = hash;
        }
        let config = configure(&admin, terms, 0);
        if label == "both" {
            reject(
                &mut vm,
                &a.signer,
                &[configure(&a.signer, terms, 0)],
                custom(6403),
                "wrong-admin",
            );
            let mut broken = terms;
            broken.basis_points = 10_001u16.to_le_bytes();
            reject(
                &mut vm,
                &admin,
                &[configure(&admin, broken, 0)],
                custom(6404),
                "bad-rate",
            );
        }
        tx(&mut vm, &admin, std::slice::from_ref(&config), "set").unwrap();
        if label == "overflow" {
            let mut p = read(&vm);
            p.withheld = u64::MAX.to_le_bytes();
            vm.store(POLICY, &p);
        }
        let p = read(&vm);
        assert_eq!(p.terms.fee(AMOUNT), Some(fee));
        let mut ixs = base.clone();
        ixs[1].accounts.push(meta());
        ixs[1].data = p
            .encode(
                transfer,
                (rate > 0).then_some(&opened),
                audited.then_some(&envelope),
            )
            .unwrap();
        if label == "corrupt-audit" {
            *ixs[1].data.last_mut().unwrap() ^= 1;
        }
        if label == "both" {
            reject(&mut vm, &admin, &[config], custom(6404), "stale-admin");
            reject(&mut vm, &a.signer, base, custom(6407), "direct");
            for (idx, reason) in [
                (1333, "bad-quote"),
                (1365, "bad-amount"),
                (1373, "bad-blinding"),
            ] {
                let mut bad = ixs.clone();
                bad[1].data[idx] ^= 1;
                reject(&mut vm, &a.signer, &bad, custom(6402), reason);
            }
            let mut bad = ixs.clone();
            let n = bad[1].data.len() - AUDIT_LEN;
            bad[1].data.truncate(n);
            reject(&mut vm, &a.signer, &bad, custom(6402), "missing-audit");
            let mut bad = ixs.clone();
            bad[1].accounts.last_mut().unwrap().is_writable = false;
            reject(&mut vm, &a.signer, &bad, custom(6400), "readonly");
        }
        if label == "off" {
            let mut bad = ixs.clone();
            bad[1].data.extend_from_slice(&envelope);
            reject(&mut vm, &a.signer, &bad, custom(6402), "unexpected-audit");
        }
        if label == "insufficient" {
            reject(
                &mut vm,
                &a.signer,
                &ixs,
                InstructionError::InsufficientFunds,
                label,
            );
            continue;
        }
        if label == "overflow" {
            reject(
                &mut vm,
                &a.signer,
                &ixs,
                InstructionError::ArithmeticOverflow,
                label,
            );
            continue;
        }
        tx(&mut vm, &a.signer, &ixs, label).unwrap();
        assert_eq!((public(&vm, &a), total(&vm)), (free - fee, fee));
        vm.assert_opening(&a, &plan.remaining);
        assert_eq!(bytes_of(&control.state(&b)), bytes_of(&vm.state(&b)));
        let log = vm.state(&b).state.pending.log;
        assert_eq!(u64::from_le_bytes(log.count), 1);
        assert_eq!(log.aggregate, opened.commitment().to_bytes());
        assert_eq!(
            plan.remaining.amount + opened.amount + public(&vm, &a) + total(&vm),
            START + free
        );
        if audited {
            let received: &audit::Envelope = ixs[1].data.last_chunk().unwrap();
            let view = audit::open(&ctx, &auditor, received);
            if label == "corrupt-audit" {
                assert!(view.is_err());
            } else {
                assert_eq!(view.unwrap(), opened);
            }
        }
        if label == "both" {
            reject(&mut vm, &a.signer, &ixs, custom(6005), "replay-payment");
        }
        let (available, received) = if exclude {
            let before = vm.state(&b).state;
            let genesis = pedx_core::journal::Domain::Pending.genesis(
                b.address.as_array(),
                &before.incarnation,
                0,
            );
            tx(
                &mut vm,
                &b.signer,
                &[instruction(&b, wire::SEAL, &[])],
                "seal",
            )
            .unwrap();
            let chunk = chunk_ix(
                &b,
                &genesis,
                &[Decision::Exclude(plan.entry)],
                &[a.address],
                None,
            );
            tx(&mut vm, &b.signer, &[chunk], "exclude").unwrap();
            assert_eq!(vm.state(&a).state.pending.log.aggregate, log.aggregate);
            assert_eq!(
                u64::from_le_bytes(vm.state(&a).state.pending.return_count),
                1
            );
            assert_eq!(total(&vm), fee);
            let apply = vm.apply_ix(&a, &clear(START));
            tx(&mut vm, &a.signer, &[apply], "payer-apply").unwrap();
            vm.assert_opening(&a, &clear(START));
            assert_eq!(vm.state(&b).state.available, [0; 32]);
            (START, 0)
        } else {
            let apply = vm.apply_ix(&b, &opened);
            tx(&mut vm, &b.signer, &[apply], "accept").unwrap();
            vm.assert_opening(&b, &opened);
            (plan.remaining.amount, opened.amount)
        };
        assert_eq!(
            available + received + public(&vm, &a) + total(&vm),
            START + free
        );
        assert_eq!(total(&vm), fee);
        empty_queues(&vm, &a);
        empty_queues(&vm, &b);
        assert_eq!(public(&vm, &b), 0);
        if fee > 0 {
            if label == "both" {
                reject(
                    &mut vm,
                    &a.signer,
                    &[collect(&a.signer, &a)],
                    custom(6403),
                    "wrong-collector",
                );
                reject(
                    &mut vm,
                    &admin,
                    &[collect(&admin, &b)],
                    custom(6406),
                    "wrong-treasury",
                );
            }
            let claim = collect(&admin, &treasury);
            tx(&mut vm, &admin, std::slice::from_ref(&claim), "collect").unwrap();
            reject(&mut vm, &admin, &[claim], custom(6405), "replay-collect");
        }
        assert_eq!((public(&vm, &treasury), total(&vm)), (fee, 0));
        assert_eq!(
            available + received + public(&vm, &a) + public(&vm, &treasury),
            START + free
        );
        println!(
            "LEDGER\t{label}\t{}\t{available}\t{received}\t{}\t{fee}\t{}",
            START + free,
            public(&vm, &a),
            public(&vm, &treasury)
        );
    }
}

fn empty_queues(vm: &Fixture, w: &Wallet) {
    let s = vm.state(w).state;
    for n in [
        s.pending.log.count,
        s.pending.return_count,
        s.sealed.log.count,
        s.cursor.remaining,
        s.parked.count,
        s.return_overflow.count,
    ] {
        assert_eq!(n, [0; 8]);
    }
    for c in [
        s.pending.log.aggregate,
        s.sealed.log.aggregate,
        s.parked.aggregate,
        s.return_overflow.aggregate,
    ] {
        assert_eq!(c, [0; 32]);
    }
}

#[test]
#[ignore = "requires target/policy"]
fn cumulative_charges_and_atomic_collection() {
    let (mut vm, a, b) = genesis(false, 9);
    let admin = Keypair::new_from_array([6; 32]);
    let treasury = vm.wallet(6, 0);
    let terms = Terms {
        basis_points: 250u16.to_le_bytes(),
        minimum: 2u64.to_le_bytes(),
        maximum: 7u64.to_le_bytes(),
        ..Terms::zeroed()
    };
    let mut src = clear(START);
    let mut dst = clear(0);
    tx(
        &mut vm,
        &admin,
        &[configure(&admin, terms, 0)],
        "first-terms",
    )
    .unwrap();
    for (i, n) in [81u64, 1].into_iter().enumerate() {
        let plan = vm.transfer(&a, &b, &src, n);
        let transfer = bytemuck::from_bytes::<wire::Transfer>(&plan.instructions[1].data[1..]);
        let credit = b
            .keys
            .receiver_key(1)
            .open_credit(&plan.channel, &plan.credit.envelope)
            .unwrap();
        let mut ixs = plan.instructions.clone();
        ixs[1].accounts.push(meta());
        ixs[1].data = read(&vm).encode(transfer, Some(&credit), None).unwrap();
        if i == 1 {
            tx(
                &mut vm,
                &admin,
                &[configure(&admin, terms, 1)],
                "new-revision",
            )
            .unwrap();
            reject(&mut vm, &a.signer, &ixs, custom(6402), "signed-old-terms");
            ixs[1].data = read(&vm).encode(transfer, Some(&credit), None).unwrap();
        }
        tx(&mut vm, &a.signer, &ixs, "cumulative").unwrap();
        src = plan.remaining;
        dst = Opening {
            amount: dst.amount + credit.amount,
            blinding: &dst.blinding + &credit.blinding,
        };
        vm.assert_opening(&a, &src);
        let target = vm.state(&b).state.pending.log;
        assert_eq!(u64::from_le_bytes(target.count), i as u64 + 1);
        assert_eq!(target.aggregate, dst.commitment().to_bytes());
        assert_eq!(total(&vm), [3, 5][i]);
        assert_eq!(src.amount + dst.amount + public(&vm, &a) + total(&vm), 209);
    }
    vm.apply(&b, &dst);
    empty_queues(&vm, &a);
    empty_queues(&vm, &b);
    assert_eq!(
        (src.amount, dst.amount, public(&vm, &a), total(&vm)),
        (118, 82, 4, 5)
    );
    let clean = vm.state(&treasury);
    // A deliberately injected boundary fixture, outside the conservation trace.
    let mut full = clean;
    full.public_balance = u64::MAX.to_le_bytes();
    vm.store(treasury.address, &full);
    let claim = collect(&admin, &treasury);
    reject(
        &mut vm,
        &admin,
        std::slice::from_ref(&claim),
        InstructionError::ArithmeticOverflow,
        "treasury-overflow",
    );
    assert_eq!(bytes_of(&vm.state(&treasury)), bytes_of(&full));
    vm.store(treasury.address, &clean);
    tx(&mut vm, &admin, &[claim], "collect-two").unwrap();
    assert_eq!((total(&vm), public(&vm, &treasury)), (0, 5));
    println!("LEDGER\ttwo\t209\t118\t82\t4\t5\t5");
}
