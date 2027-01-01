//! Real SBF checks of the two-bank account. Only mock account provisioning uses
//! set_account. Every append in these tests goes through a signed instruction.
#[allow(dead_code)]
#[path = "stage3a/fixture.rs"]
mod fixture;
use bytemuck::bytes_of;
use fixture::{accept, chunk_ix, fold, instruction, meta, Decision, Fixture, Wallet, MINT};
use pedx_core::{
    crypto::Opening,
    error::PedxError as E,
    journal::{self, Domain},
    points,
    retained::{self, Retained},
    wire::{self, ExcludedEntry as Entry, OwnerTrailer},
    Bytes32,
};
use solana_address::Address;
use solana_instruction::{error::InstructionError, Instruction};
use solana_message::v1::MAX_TRANSACTION_SIZE;
use solana_transaction_error::TransactionError;
use solana_zk_sdk::encryption::pedersen::PedersenOpening;
use std::{mem::size_of, path::Path};

fn env(retain: bool) -> Fixture {
    Fixture::from_program(&Path::new(env!("CARGO_MANIFEST_DIR")).join(if retain {
        "../target/retained/pedx_program.so"
    } else {
        "../target/control/pedx_program.so"
    }))
}
fn open(n: u64) -> Opening {
    Opening {
        amount: n,
        blinding: PedersenOpening::default(),
    }
}
fn bytes(vm: &Fixture, w: &Wallet) -> Vec<u8> {
    vm.svm.get_account(&w.address).unwrap().data
}
fn num(n: [u8; 8]) -> u64 {
    u64::from_le_bytes(n)
}
fn point(n: u64) -> Bytes32 {
    open(n).commitment().to_bytes()
}
fn read<'a>(data: &'a [u8], w: &Wallet) -> Retained<'a> {
    let account =
        bytemuck::from_bytes::<wire::MockAccount>(&data[..size_of::<wire::MockAccount>()]);
    Retained::parse(
        data,
        w.address.as_array(),
        MINT.as_array(),
        &account.state.incarnation,
    )
    .expect("authenticated prefix")
}
fn record(
    vm: &mut Fixture,
    w: &Wallet,
    ixs: &[Instruction],
    label: &str,
) -> Result<(), TransactionError> {
    vm.svm.expire_blockhash();
    let signed = vm.transaction(&w.signer, ixs);
    let tx = wincode::serialize(&signed).unwrap().len();
    assert!(tx <= MAX_TRANSACTION_SIZE, "{label}/{tx}");
    let data = ixs.iter().map(|ix| ix.data.len()).sum::<usize>();
    let (cu, status) = match vm.svm.send_transaction(signed) {
        Ok(v) => (v.compute_units_consumed, Ok(())),
        Err(e) => (e.meta.compute_units_consumed, Err(e.err)),
    };
    let size = bytes(vm, w).len();
    let rent = vm.svm.minimum_balance_for_rent_exemption(size);
    println!(
        "OBS\t{label}\t{cu}\t{data}\t{tx}\t{}\t{size}\t{rent}\t{status:?}",
        ixs.len()
    );
    status
}
fn wallet(vm: &mut Fixture, id: u8, cap: u64, ret: bool, tag: &str) -> Wallet {
    let (w, mut ix) = vm.uninitialized_wallet(id, 1024);
    let mut ac = vm.svm.get_account(&w.address).unwrap();
    if ret {
        ac.data.resize(retained::account_len(cap).unwrap(), 0);
        ix.data[0] = retained::INIT;
    }
    let rent = vm.svm.minimum_balance_for_rent_exemption(ac.data.len());
    ac.lamports = rent;
    vm.svm.set_account(w.address, ac).unwrap();
    bytemuck::from_bytes_mut::<wire::Init>(&mut ix.data[1..]).max_pending = cap.to_le_bytes();
    record(vm, &w, &[ix], &format!("{tag}/init")).unwrap();
    assert_eq!(num(vm.state(&w).state.max_pending), cap);
    w
}
fn dep(w: &Wallet, v: u64) -> Instruction {
    instruction(w, wire::DEPOSIT, &v.to_le_bytes())
}
fn err(reason: E) -> TransactionError {
    TransactionError::InstructionError(0, InstructionError::Custom(reason.code()))
}
fn rejected(vm: &mut Fixture, w: &Wallet, ix: Instruction, reason: E) {
    let before = bytes(vm, w);
    assert_eq!(vm.run(&w.signer, &[ix]), Err(err(reason)));
    assert_eq!(before, bytes(vm, w));
}
fn check(vm: &Fixture, w: &Wallet, available: u64, pending: u64, sealed: u64, spent: u64) {
    let a = vm.state(w);
    assert_eq!(num(a.public_balance), 1024 - spent);
    assert_eq!(a.state.available, point(available));
    assert_eq!(num(a.state.pending.log.count), pending);
    assert_eq!(num(a.state.cursor.remaining), sealed);
    assert_eq!(a.state.pending.log.aggregate, point(pending));
    assert_eq!(a.state.sealed.log.aggregate, point(sealed));
    assert_eq!(pending + available + sealed, spent);
}
fn trailer(vm: &Fixture, w: &Wallet, value: u64) -> OwnerTrailer {
    OwnerTrailer {
        expected_incarnation: vm.state(w).state.incarnation,
        exp_available: point(value),
        owner: vm.owner_write(w, &open(value)),
    }
}
fn deposit_entry(vm: &Fixture, w: &Wallet, amount: u64) -> Entry {
    Entry {
        commitment: point(amount),
        kind: journal::DEPOSIT_KIND,
        src: w.address.to_bytes(),
        src_inc: vm.state(w).state.incarnation,
        rest: journal::deposit_rest(amount),
    }
}
fn size(vm: &Fixture, w: &Wallet, ix: &Instruction) -> usize {
    wincode::serialize(&vm.transaction(&w.signer, std::slice::from_ref(ix)))
        .unwrap()
        .len()
}

#[test]
#[ignore = "build control and retained ELF first"]
fn paired_storage_and_chunks() {
    assert_eq!(size_of::<Entry>(), 105);
    assert_eq!(size_of::<wire::MockAccount>(), 600);
    assert!(retained::account_len(257).is_none());
    assert!(retained::account_len(0).is_none());
    for n in [0u64, 1, 8, 16, 32, 64, 128, 256] {
        for ret in [false, true] {
            let mut vm = env(ret);
            let tag = format!("store/{ret}/{n}");
            let cap = n.max(1);
            let w = wallet(&mut vm, 20, cap, ret, &tag);
            let genesis = vm.state(&w).state.pending.log.digest;
            let entry = deposit_entry(&vm, &w, 1);
            let prefix: Vec<_> = std::iter::successors(Some(genesis), |d| Some(fold(d, &entry)))
                .take(n as usize + 1)
                .collect();
            let rate = vm.svm.minimum_balance_for_rent_exemption(1)
                - vm.svm.minimum_balance_for_rent_exemption(0);
            let len = bytes(&vm, &w).len();
            println!(
                "ALLOC\t{tag}\t{cap}\t{len}\t{rate}\t{}\t{}",
                vm.svm.minimum_balance_for_rent_exemption(0),
                vm.svm.minimum_balance_for_rent_exemption(len)
            );
            check(&vm, &w, 0, 0, 0, 0);
            for i in 1..=n {
                record(&mut vm, &w, &[dep(&w, 1)], &format!("{tag}/deposit")).unwrap();
                check(&vm, &w, 0, i, 0, i);
                assert_eq!(vm.state(&w).state.pending.log.digest, prefix[i as usize]);
            }
            if n == 0 {
                continue;
            }
            rejected(&mut vm, &w, dep(&w, 1), E::PendingFull);
            record(
                &mut vm,
                &w,
                &[instruction(&w, wire::SEAL, &[])],
                &format!("{tag}/seal"),
            )
            .unwrap();
            rejected(
                &mut vm,
                &w,
                instruction(&w, wire::SEAL, &[]),
                E::SealedOccupied,
            );
            check(&vm, &w, 0, 0, n, n);
            for i in 1..=n {
                record(&mut vm, &w, &[dep(&w, 1)], &format!("{tag}/second")).unwrap();
                check(&vm, &w, 0, i, n, n + i);
            }
            if ret {
                let data = bytes(&vm, &w);
                let view = read(&data, &w);
                assert_eq!(
                    (view.pending.len(), view.sealed.len()),
                    (n as usize, n as usize)
                );
                for item in view.pending.iter().chain(view.sealed) {
                    assert_eq!(bytes_of(item), bytes_of(&entry));
                }
                assert_eq!(view.prefix(0), Some(genesis));
                assert_eq!(view.prefix(n as usize), prefix.last().copied());
                assert!(view.prefix(n as usize + 1).is_none());
            }
            let exclude = chunk_ix(
                &w,
                &prefix[n as usize - 1],
                &[Decision::Exclude(entry)],
                &[],
                None,
            );
            rejected(&mut vm, &w, exclude, E::DepositExclusion);
            let mut left = n;
            let mut ops = 0;
            while left > 0 {
                let mut k = left.min(100);
                let ix = loop {
                    let to = (left - k) as usize;
                    let proof = if ret {
                        read(&bytes(&vm, &w), &w).prefix(to).unwrap()
                    } else {
                        prefix[to]
                    };
                    let ix = chunk_ix(
                        &w,
                        &proof,
                        &(0..k).map(|_| accept(&entry)).collect::<Vec<_>>(),
                        &[],
                        Some(trailer(&vm, &w, n - left + k)),
                    );
                    let s = size(&vm, &w, &ix);
                    if s <= MAX_TRANSACTION_SIZE {
                        break ix;
                    }
                    if k == 1 {
                        panic!("single entry too large");
                    }
                    println!("OVER\t{tag}/accept\t{k}\t{s}");
                    k -= 1;
                };
                record(&mut vm, &w, &[ix], &format!("{tag}/accept/{k}")).unwrap();
                left -= k;
                ops += 1;
                check(&vm, &w, n - left, n, left, 2 * n);
                if ret {
                    assert_eq!(read(&bytes(&vm, &w), &w).sealed.len(), left as usize);
                }
            }
            let apply = vm.apply_ix(&w, &open(2 * n));
            record(
                &mut vm,
                &w,
                std::slice::from_ref(&apply),
                &format!("{tag}/apply"),
            )
            .unwrap();
            check(&vm, &w, 2 * n, 0, 0, 2 * n);
            let before = bytes(&vm, &w);
            assert!(vm.run(&w.signer, &[apply]).is_err());
            assert_eq!(before, bytes(&vm, &w));
            vm.assert_opening(&w, &open(2 * n));
            assert_eq!(len, bytes(&vm, &w).len());
            println!("DONE\t{tag}\t{ops}\t{}", 2 * n + ops + 3);
        }
    }
}

fn auth_chunk(data: &[u8], w: &Wallet, k: u8) -> Instruction {
    // The recovery client receives just the authenticated state and owner.
    let view = read(data, w);
    let payload = view.exclusion_chunk(k).unwrap();
    let entries = &view.sealed[view.sealed.len() - usize::from(k)..];
    let sources: Vec<_> = entries
        .iter()
        .filter(|e| e.kind == journal::TRANSFER_KIND)
        .map(|e| Address::new_from_array(e.src))
        .collect();
    let mut ix = instruction(w, wire::PROCESS, &[]);
    ix.data = payload;
    ix.accounts.extend(
        sources
            .into_iter()
            .map(|a| solana_instruction::AccountMeta::new(a, false)),
    );
    ix
}
fn seed(vm: &mut Fixture, w: &Wallet, v: u64) {
    vm.run(&w.signer, &[dep(w, v)]).unwrap();
    vm.apply(w, &open(v));
}
#[test]
#[ignore = "build control and retained ELF first"]
fn interrupted_return_and_missing_history() {
    let mut vm = env(true);
    let a = wallet(&mut vm, 20, 2, true, "history/src");
    let b = wallet(&mut vm, 21, 8, true, "history/dst");
    seed(&mut vm, &a, 100);
    seed(&mut vm, &b, 6);
    let mut old = open(100);
    let mut archive = vec![];
    let mut hidden = vec![];
    for n in [2, 3, 5, 7, 11] {
        let p = vm.transfer(&a, &b, &old, n);
        vm.run(&a.signer, &p.instructions).unwrap();
        old = p.remaining;
        hidden.push(p.credit.opening);
        archive.push(p.entry);
        vm.assert_opening(&a, &old);
        vm.assert_opening(&b, &open(6));
    }
    vm.run(&b.signer, &[instruction(&b, wire::SEAL, &[])])
        .unwrap();
    vm.run(&b.signer, &[dep(&b, 1)]).unwrap();
    let data = bytes(&vm, &b);
    let view = read(&data, &b);
    let s = view.account.state;
    assert_eq!(view.pending.len(), 1);
    assert_eq!(view.sealed.len(), 5);
    for (i, e) in view.sealed.iter().enumerate() {
        assert_eq!(bytes_of(e), bytes_of(&archive[i]));
    }
    // The archive caller can only authenticate the exact ordered list.
    let ok = |log: &[Entry]| {
        log.len() == num(s.cursor.remaining) as usize
            && log.iter().fold(view.prefix(0).unwrap(), |p, e| fold(&p, e)) == s.cursor.target
    };
    assert!(ok(&archive));
    for mask in [1, 4, 16, 10, 31] {
        let partial: Vec<_> = archive
            .iter()
            .enumerate()
            .filter_map(|(i, e)| ((mask >> i) & 1 == 0).then_some(*e))
            .collect();
        assert!(!ok(&partial));
    }
    archive.swap(0, 1);
    assert!(!ok(&archive));
    archive[1] = archive[0];
    assert!(!ok(&archive));
    drop(archive);
    for j in [0usize, 32, 33, 65, 73] {
        let mut bad = data.clone();
        let offset = data
            .windows(105)
            .position(|v| v == bytes_of(&view.sealed[0]))
            .unwrap();
        bad[offset + j] ^= 1;
        assert!(
            Retained::parse(&bad, b.address.as_array(), MINT.as_array(), &s.incarnation).is_none()
        );
    }
    assert!(
        Retained::parse(&data, a.address.as_array(), MINT.as_array(), &s.incarnation).is_none()
    );
    assert!(Retained::parse(&data, b.address.as_array(), &[0; 32], &s.incarnation).is_none());
    assert!(Retained::parse(&data, b.address.as_array(), MINT.as_array(), &[0; 8]).is_none());
    assert!(view.exclusion_chunk(0).is_none() && view.exclusion_chunk(6).is_none());
    let ix = auth_chunk(&data, &b, 1);
    let mut missing = ix.clone();
    missing.accounts.pop();
    rejected(&mut vm, &b, missing, E::MissingReturnSource);
    let mut ro = ix.clone();
    ro.accounts.last_mut().unwrap().is_writable = false;
    rejected(&mut vm, &b, ro, E::ReturnSourceReadOnly);
    let mut bad = ix.clone();
    bad.data[1] ^= 1;
    rejected(&mut vm, &b, bad, E::ChunkDigest);
    record(&mut vm, &b, std::slice::from_ref(&ix), "history/first").unwrap();
    rejected(&mut vm, &b, ix, E::ChunkDigest);
    let top = vm.state(&a).state.pending.log.aggregate;
    assert_eq!(top, hidden[4].commitment().to_bytes());
    // No cached cursor in the resumed client.
    let again = auth_chunk(&bytes(&vm, &b), &b, 4);
    record(&mut vm, &b, &[again], "history/resume").unwrap();
    let src = vm.state(&a).state;
    assert_eq!(num(src.pending.return_count), 2);
    assert_eq!(num(src.return_overflow.count), 3);
    assert_eq!(num(vm.state(&b).state.cursor.remaining), 0);
    let sum = |list: &[usize]| {
        list.iter().fold(points::IDENTITY, |p, i| {
            points::add(p, hidden[*i].commitment().to_bytes()).unwrap()
        })
    };
    assert_eq!(src.pending.log.aggregate, sum(&[4, 0]));
    assert_eq!(src.return_overflow.aggregate, sum(&[1, 2, 3]));
    vm.assert_opening(&b, &open(6));
    vm.assert_opening(&a, &old);
    vm.run(&a.signer, &[instruction(&a, wire::SEAL, &[])])
        .unwrap();
    let park = auth_chunk(&bytes(&vm, &a), &a, 2);
    record(&mut vm, &a, &[park], "history/park").unwrap();
    assert_eq!(vm.state(&a).state.parked.aggregate, sum(&[4, 0]));
    let mut stack = Domain::Overflow.genesis(a.address.as_array(), &src.incarnation, 0);
    let mut pops = vec![];
    for i in [1, 2, 3] {
        let entry = Entry {
            kind: journal::RETURN_KIND,
            src: b.address.to_bytes(),
            src_inc: s.incarnation,
            rest: meta(&view.sealed[i]),
            commitment: view.sealed[i].commitment,
        };
        pops.push(retained::Requeue {
            expected_incarnation: src.incarnation,
            prefix: stack,
            entry,
        });
        stack = Domain::Overflow.fold(&stack, &entry.commitment, &meta(&entry));
    }
    assert_eq!(stack, src.return_overflow.digest);
    // The verifier alone kept the overflow witnesses. The banks cannot supply them.
    let pop = pops.last().unwrap();
    let good = instruction(&a, retained::REQUEUE, bytes_of(pop));
    let mut wrong = good.clone();
    *wrong.data.last_mut().unwrap() ^= 1;
    assert!(vm.run(&a.signer, &[wrong]).is_err());
    record(&mut vm, &a, std::slice::from_ref(&good), "history/requeue").unwrap();
    assert!(vm.run(&a.signer, &[good]).is_err());
    assert_eq!(vm.state(&a).state.return_overflow.aggregate, sum(&[1, 2]));
    assert_eq!(vm.state(&a).state.pending.log.aggregate, sum(&[3]));
    let total = [
        old.commitment().to_bytes(),
        sum(&[4, 0]),
        sum(&[1, 2]),
        sum(&[3]),
    ]
    .into_iter()
    .fold(points::IDENTITY, |p, x| points::add(p, x).unwrap());
    assert_eq!(total, point(100));
    println!("HISTORY\tfull,first,middle,last,multi,empty,swap,duplicate,changed-fields,restart,park,requeue\tok");
}

#[test]
#[ignore = "build control and retained ELF first"]
fn paired_distinct_senders() {
    distinct_senders(32);
}

#[test]
#[ignore = "build control and retained ELF first"]
fn regression_return_boundary() {
    // With a 27-credit suffix, the final genesis and sum checks only run
    // in the first case. Keep the account allocation fixed in both.
    for count in [27, 28] {
        println!("ENTRIES={count}, CAPACITY=32");
        distinct_senders(count);
    }
}

fn distinct_senders(count: u8) {
    let mut legacy = env(false);
    let mut kept = env(true);
    let dst = wallet(&mut legacy, 22, 32, false, "batch/false");
    let dst2 = wallet(&mut kept, 22, 32, true, "batch/true");
    let mut senders = vec![];
    let mut entries = vec![];
    let mut digests = vec![legacy.state(&dst).state.pending.log.digest];
    for i in 0..count {
        let a = wallet(&mut legacy, 40 + i, 1, false, "payer/false");
        let b = wallet(&mut kept, 40 + i, 1, true, "payer/true");
        seed(&mut legacy, &a, 5);
        seed(&mut kept, &b, 5);
        let plan = legacy.transfer(&a, &dst, &open(5), 1);
        let opened = dst
            .keys
            .receiver_key(1)
            .open_credit(&plan.channel, &plan.credit.envelope)
            .unwrap();
        assert_eq!(opened, plan.credit.opening);
        let mut altered = plan.credit.envelope;
        altered.enc[0] ^= 1;
        assert!(dst
            .keys
            .receiver_key(1)
            .open_credit(&plan.channel, &altered)
            .is_none());
        let mut same = plan.instructions;
        if i == 0 {
            // A record can be present yet fail to open. Bind the submitted
            // bytes in the history. The proof and the point are unchanged.
            let p = bytemuck::from_bytes_mut::<wire::Transfer>(&mut same[1].data[1..]);
            p.enc = altered.enc;
        }
        let payload = bytemuck::from_bytes::<wire::Transfer>(&same[1].data[1..]);
        let e = Entry {
            rest: journal::transfer_rest(
                &payload.ek_version,
                &payload.ct,
                &payload.enc,
                &payload.nonce,
                &payload.credit_anchor,
            ),
            ..plan.entry
        };
        record(&mut legacy, &a, &same, "batch/false/transfer").unwrap();
        record(&mut kept, &b, &same, "batch/true/transfer").unwrap();
        assert_eq!(bytes_of(&legacy.state(&dst)), bytes_of(&kept.state(&dst2)));
        legacy.assert_opening(&a, &plan.remaining);
        kept.assert_opening(&b, &plan.remaining);
        digests.push(fold(digests.last().unwrap(), &e));
        senders.push(a);
        entries.push(e);
    }
    for (vm, ret) in [(&mut legacy, false), (&mut kept, true)] {
        record(
            vm,
            &dst,
            &[instruction(&dst, wire::SEAL, &[])],
            &format!("batch/{ret}/seal"),
        )
        .unwrap();
    }
    let raw = bytes(&legacy, &dst);
    let account = legacy.state(&dst);
    assert!(Retained::parse(
        &raw,
        dst.address.as_array(),
        MINT.as_array(),
        &account.state.incarnation
    )
    .is_none());
    let mut left = entries.len();
    while left > 0 {
        let mut k = left;
        let ix = loop {
            let start = left - k;
            let group = &entries[start..left];
            let keys = group
                .iter()
                .map(|e| Address::new_from_array(e.src))
                .collect::<Vec<_>>();
            let decisions = group
                .iter()
                .copied()
                .map(Decision::Exclude)
                .collect::<Vec<_>>();
            let full = chunk_ix(&dst, &digests[start], &decisions, &keys, None);
            let recovered = auth_chunk(&bytes(&kept, &dst2), &dst2, k as u8);
            assert_eq!(full, recovered);
            let n = size(&legacy, &dst, &full);
            println!("BOUNDARY\tbatch\t{k}\t{n}\t{MAX_TRANSACTION_SIZE}");
            if n <= MAX_TRANSACTION_SIZE {
                break full;
            }
            k -= 1;
        };
        assert!(k > 0);
        for (vm, ret) in [(&mut legacy, false), (&mut kept, true)] {
            record(
                vm,
                &dst,
                std::slice::from_ref(&ix),
                &format!("batch/{ret}/return/{k}"),
            )
            .unwrap();
            for (e, w) in entries[left - k..left].iter().zip(&senders[left - k..left]) {
                let src = vm.state(w).state;
                assert_eq!(num(src.pending.return_count), 1);
                assert_eq!(src.pending.log.aggregate, e.commitment);
                assert_eq!(points::add(src.available, e.commitment), Some(point(5)));
                if ret {
                    assert_eq!(read(&bytes(vm, w), w).pending[0].kind, journal::RETURN_KIND);
                }
            }
        }
        left -= k;
        assert_eq!(num(kept.state(&dst2).state.cursor.remaining), left as u64);
        assert_eq!(bytes_of(&legacy.state(&dst)), bytes_of(&kept.state(&dst2)));
        let outstanding = entries[..left].iter().fold(points::IDENTITY, |p, e| {
            points::add(p, e.commitment).unwrap()
        });
        assert_eq!(kept.state(&dst2).state.sealed.log.aggregate, outstanding);
    }
}

#[test]
#[ignore = "requires retained SBF"]
fn ineligible_and_revived_source() {
    for revive in [false, true] {
        let mut vm = env(true);
        let a = wallet(&mut vm, 20, 1, true, "ineligible/source");
        let b = wallet(&mut vm, 21, 1, true, "ineligible/target");
        seed(&mut vm, &a, 11);
        let plan = vm.transfer(&a, &b, &open(11), 3);
        vm.run(&a.signer, &plan.instructions).unwrap();
        vm.run(&b.signer, &[instruction(&b, wire::SEAL, &[])])
            .unwrap();
        // Simulate lifecycle changes outside the mock protocol.
        if revive {
            vm.svm.warp_to_slot(100);
            let fresh = wallet(&mut vm, 20, 1, true, "ineligible/replacement");
            assert_ne!(vm.state(&fresh).state.incarnation, plan.entry.src_inc);
        } else {
            let mut old = vm.svm.get_account(&a.address).unwrap();
            old.owner = solana_sdk_ids::system_program::id();
            old.data.clear();
            vm.svm.set_account(a.address, old).unwrap();
        }
        let before = bytes(&vm, &a);
        let ix = auth_chunk(&bytes(&vm, &b), &b, 1);
        record(&mut vm, &b, &[ix], &format!("ineligible/{revive}/park")).unwrap();
        assert_eq!(vm.state(&b).state.parked.aggregate, plan.entry.commitment);
        assert_eq!(num(vm.state(&b).state.parked.count), 1);
        assert_eq!(before, bytes(&vm, &a));
    }
}

#[test]
#[ignore = "requires retained SBF"]
fn funded_create_and_double_signature() {
    use solana_keypair::Keypair;
    use solana_message::{v1, VersionedMessage};
    use solana_signer::Signer;
    use solana_system_interface::instruction::create_account;
    use solana_transaction::versioned::VersionedTransaction;
    let mut vm = env(true);
    let (mut w, mut init) = vm.uninitialized_wallet(31, 0);
    let key = Keypair::new_from_array([91; 32]);
    w.address = key.pubkey();
    init.accounts[0].pubkey = w.address;
    init.data[0] = retained::INIT;
    bytemuck::from_bytes_mut::<wire::Init>(&mut init.data[1..]).max_pending = 256u64.to_le_bytes();
    let n = retained::account_len(256).unwrap();
    let rent = vm.svm.minimum_balance_for_rent_exemption(n);
    vm.svm.airdrop(&w.signer.pubkey(), rent + 100000).unwrap();
    let create = create_account(
        &w.signer.pubkey(),
        &w.address,
        rent,
        n as u64,
        &fixture::PEDX,
    );
    let send = |vm: &mut Fixture, ix: &Instruction| {
        vm.svm.expire_blockhash();
        let message = v1::Message::try_compile_with_config(
            &w.signer.pubkey(),
            std::slice::from_ref(ix),
            vm.svm.latest_blockhash(),
            v1::TransactionConfig {
                compute_unit_limit: Some(450_000),
                loaded_accounts_data_size_limit: Some(1_000_000),
                ..v1::TransactionConfig::empty()
            },
        )
        .unwrap();
        let tx = VersionedTransaction::try_new(VersionedMessage::V1(message), &[&w.signer, &key])
            .unwrap();
        let len = wincode::serialize(&tx).unwrap().len();
        assert!(len <= MAX_TRANSACTION_SIZE);
        let cu = vm.svm.send_transaction(tx).unwrap().compute_units_consumed;
        println!("CREATE\t{n}\t{rent}\t{}\t{len}\t{cu}", ix.data.len());
    };
    send(&mut vm, &create);
    assert_eq!(bytes(&vm, &w), vec![0; n]);
    assert!(vm.run(&w.signer, std::slice::from_ref(&init)).is_err());
    assert_eq!(bytes(&vm, &w), vec![0; n]);
    init.accounts[0].is_signer = true;
    send(&mut vm, &init);
    let data = bytes(&vm, &w);
    assert_eq!(read(&data, &w).account.owner, w.signer.pubkey().to_bytes());
    assert_eq!(vm.svm.get_account(&w.address).unwrap().lamports, rent);
    assert_eq!(vm.state(&w).public_balance, [0; 8]);
}

#[test]
#[ignore = "requires control and retained"]
fn capacity_and_allocation_boundaries() {
    for ret in [false, true] {
        let mut vm = env(ret);
        let (w, mut init) = vm.uninitialized_wallet(90, 0);
        if ret {
            init.data[0] = retained::INIT;
        }
        let mut ac = vm.svm.get_account(&w.address).unwrap();
        let expected = if ret { 54_400 } else { 600 };
        ac.data.resize(expected, 0);
        ac.lamports = vm.svm.minimum_balance_for_rent_exemption(expected);
        vm.svm.set_account(w.address, ac.clone()).unwrap();
        for cap in [0u64, 257, u64::MAX] {
            bytemuck::from_bytes_mut::<wire::Init>(&mut init.data[1..]).max_pending =
                cap.to_le_bytes();
            rejected(&mut vm, &w, init.clone(), E::MaxPendingRange);
            println!("LIMIT\t{ret}\t{cap}\t{expected}\t6027");
        }
        if ret {
            bytemuck::from_bytes_mut::<wire::Init>(&mut init.data[1..]).max_pending =
                256u64.to_le_bytes();
            for size in [54_399usize, 54_401] {
                ac.data.resize(size, 0);
                ac.lamports = vm.svm.minimum_balance_for_rent_exemption(size);
                vm.svm.set_account(w.address, ac.clone()).unwrap();
                let before = bytes(&vm, &w);
                assert_eq!(
                    vm.run(&w.signer, std::slice::from_ref(&init)),
                    Err(TransactionError::InstructionError(
                        0,
                        InstructionError::InvalidAccountData
                    ))
                );
                assert_eq!(before, bytes(&vm, &w));
                println!("LIMIT\t{ret}\t256\t{size}\tInvalidAccountData");
            }
        }
    }
}

#[test]
#[ignore = "local retained SBF and LiteSVM"]
fn regression_archive_loss_and_return_partitions() {
    // 31 nonempty loss masks under the 1+4 split, then all
    // other ordered partitions of 5 when the whole archive is gone.
    let cases = (1u8..32)
        .map(|mask| (mask, 1u8))
        .chain((0u8..16).filter(|&cuts| cuts != 1).map(|cuts| (31u8, cuts)));
    let mut complete = 0;
    for (mask, cuts) in cases {
        let mut vm = env(true);
        let a = wallet(&mut vm, 20, 2, true, "loss/src");
        let b = wallet(&mut vm, 21, 8, true, "loss/dst");
        seed(&mut vm, &a, 100);
        seed(&mut vm, &b, 6);
        let mut old = open(100);
        let mut archive = Vec::new();
        for (i, amount) in [2, 3, 5, 7, 11].into_iter().enumerate() {
            let p = vm.transfer(&a, &b, &old, amount);
            vm.run(&a.signer, &p.instructions).unwrap();
            old = p.remaining;
            if mask & (1 << i) == 0 {
                archive.push((i, p.entry));
            }
        }
        vm.run(&b.signer, &[instruction(&b, wire::SEAL, &[])])
            .unwrap();
        vm.run(&b.signer, &[dep(&b, 1)]).unwrap();
        assert_eq!(archive.len(), 5 - mask.count_ones() as usize);
        {
            let snapshot = bytes(&vm, &b);
            let v = read(&snapshot, &b);
            assert_eq!(v.sealed.len(), 5);
            assert_eq!(v.pending.len(), 1);
            for (i, entry) in &archive {
                assert_eq!(bytes_of(entry), bytes_of(&v.sealed[*i]));
            }
        }
        drop(archive);
        let mut done = 0usize;
        let mut calls = 0;
        for stop in 1usize..=5 {
            if stop < 5 && cuts & (1 << (stop - 1)) == 0 {
                continue;
            }
            // Fresh account read for every chunk. No journal or payer input.
            let ix = auth_chunk(&bytes(&vm, &b), &b, (stop - done) as u8);
            vm.svm.expire_blockhash();
            vm.run(&b.signer, &[ix]).unwrap();
            let dst = vm.state(&b).state;
            let src = vm.state(&a).state;
            assert_eq!(num(dst.cursor.remaining), (5 - stop) as u64);
            assert_eq!(num(dst.pending.log.count), 1);
            assert_eq!(dst.pending.log.aggregate, point(1));
            assert_eq!(num(src.pending.return_count), stop.min(2) as u64);
            assert_eq!(
                num(src.return_overflow.count),
                stop.saturating_sub(2) as u64
            );
            let total = [
                src.available,
                src.pending.log.aggregate,
                src.return_overflow.aggregate,
                dst.sealed.log.aggregate,
            ]
            .into_iter()
            .fold(points::IDENTITY, |p, e| points::add(p, e).unwrap());
            assert_eq!(total, point(100));
            vm.assert_opening(&b, &open(6));
            vm.assert_opening(&a, &old);
            assert_eq!(read(&bytes(&vm, &b), &b).sealed.len(), 5 - stop);
            done = stop;
            calls += 1;
        }
        assert_eq!(done, 5);
        assert_eq!(calls, 1 + cuts.count_ones());
        println!("LOSS_CASE\t{mask}\t{cuts}\t{calls}\t5\t2\t3");
        complete += 1;
    }
    assert_eq!(complete, 46);
}
