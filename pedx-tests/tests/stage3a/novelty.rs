// Three incoming transfers from two payers in Active mode. The fixture supplies
// the complete instruction history. There is no RPC or automatic wallet policy.
use super::{
    accept, chunk_ix,
    fixture::{meta, Decision, Fixture, Wallet, MINT, PEDX},
    fold, fund, instruction,
    measurements::{measure_result, Stats},
    negative::error,
};
use bytemuck::{bytes_of, from_bytes_mut, Zeroable};
use pedx_core::{
    crypto::{Channel, CreditEnvelope, Opening},
    error::PedxError,
    journal::{self, Domain},
    points, wire,
};
use solana_instruction::Instruction;

fn add(x: &Opening, y: &Opening) -> Opening {
    Opening {
        amount: x.amount + y.amount,
        blinding: &x.blinding + &y.blinding,
    }
}

// The receiver sees only the submitted wire data and account addresses.
// In particular, do not use the sender's pre-mutation envelope or entry B.
fn receive(dst: &Wallet, ix: &Instruction) -> (wire::ExcludedEntry, Option<Opening>) {
    assert_eq!(ix.program_id, PEDX);
    assert_eq!(ix.accounts[1].pubkey, dst.address);
    assert_eq!(ix.accounts[3].pubkey, MINT);
    let Some(wire::Instruction::Transfer(t)) = wire::Instruction::parse(&ix.data) else {
        panic!("expected Transfer");
    };
    let channel = Channel {
        mint: ix.accounts[3].pubkey.to_bytes(),
        src: ix.accounts[0].pubkey.to_bytes(),
        dst: ix.accounts[1].pubkey.to_bytes(),
        version: u32::from_le_bytes(t.ek_version),
    };
    let envelope = CreditEnvelope {
        commitment: t.commitment,
        ct: t.ct,
        enc: t.enc,
        nonce: t.nonce,
        anchor: t.credit_anchor,
    };
    let entry = wire::ExcludedEntry {
        commitment: t.commitment,
        kind: journal::TRANSFER_KIND,
        src: channel.src,
        src_inc: t.src_inc,
        rest: journal::transfer_rest(&t.ek_version, &t.ct, &t.enc, &t.nonce, &t.credit_anchor),
    };
    let key = dst.keys.receiver_key(channel.version);
    (entry, key.open_credit(&channel, &envelope))
}

fn record(label: &str, stats: Stats, ixs: &[Instruction]) {
    let total_data: usize = ixs.iter().map(|ix| ix.data.len()).sum();
    println!(
        "S1\t{label}\t{}\t{}\t{total_data}\t{}",
        stats.cu, stats.data, stats.bytes
    );
}

fn submit(vm: &mut Fixture, signer: &Wallet, label: &str, ixs: &[Instruction]) {
    let (stats, result) = measure_result(vm, &signer.signer, ixs);
    result.unwrap();
    record(label, stats, ixs);
}

fn reject_snapshot(vm: &mut Fixture, wallets: [&Wallet; 4], label: &str, ix: Instruction) {
    let snapshot = |vm: &Fixture| wallets.map(|w| vm.state(w));
    let before = snapshot(vm);
    let ixs = [ix];
    let (stats, result) = measure_result(vm, &wallets[0].signer, &ixs);
    assert_eq!(PedxError::PendingSnapshot.code(), 6006);
    assert_eq!(result.unwrap_err(), error(0, PedxError::PendingSnapshot));
    assert_eq!(bytes_of(&snapshot(vm)), bytes_of(&before));
    record(label, stats, &ixs);
}

fn assert_reset(vm: &Fixture, wallet: &Wallet, previous: wire::Pending) {
    let state = vm.state(wallet).state;
    let next = u64::from_le_bytes(previous.bucket_seq) + 1;
    let empty = journal::HashLog::empty(
        Domain::Pending,
        wallet.address.as_array(),
        &state.incarnation,
        next,
    );
    assert_eq!(state.pending.bucket_seq, next.to_le_bytes());
    assert_eq!(state.pending.return_count, [0; 8]);
    assert_eq!(bytes_of(&state.pending.log), bytes_of(&empty));
}

#[test]
#[ignore = "requires the ordinary SBF program"]
fn two_payers_one_unreadable_middle_record() {
    let mut vm = Fixture::new();
    let payer = vm.wallet(20, 200);
    let other = vm.wallet(21, 50);
    let dst = vm.wallet(22, 5);
    let shop = vm.wallet(23, 0);
    let wallets = [&dst, &payer, &other, &shop];
    let p = fund(&mut vm, &payer, 200);
    let q = fund(&mut vm, &other, 50);
    let old = fund(&mut vm, &dst, 5);
    let genesis = vm.state(&dst).state.pending.log.digest;

    let a = vm.transfer(&payer, &dst, &p, 7);
    submit(&mut vm, &payer, "transfer_A", &a.instructions);
    let (ea, oa) = receive(&dst, &a.instructions[1]);
    let oa = oa.unwrap();
    assert_eq!(oa.amount, 7);
    vm.assert_opening(&payer, &a.remaining);
    assert_eq!(a.remaining.amount, 193);
    let prefix = fold(&genesis, &ea);
    let lone = vm.state(&dst).state.pending.log;
    assert_eq!(lone.count, 1u64.to_le_bytes());
    assert_eq!(lone.digest, prefix);
    assert_eq!(lone.aggregate, ea.commitment);

    // Establish a valid control without consuming A. Mutate one field per
    // rejection while the owner write and expected balance are still current.
    let stale = vm.apply_ix(&dst, &add(&old, &oa));
    let tx = vm.transaction(&dst.signer, std::slice::from_ref(&stale));
    vm.svm.simulate_transaction(tx).unwrap();
    let mut wrong_count = stale.clone();
    from_bytes_mut::<wire::Apply>(&mut wrong_count.data[1..]).count = [0; 8];
    reject_snapshot(&mut vm, wallets, "count_only_6006", wrong_count);
    let mut wrong_digest = stale.clone();
    from_bytes_mut::<wire::Apply>(&mut wrong_digest.data[1..]).digest[0] ^= 1;
    reject_snapshot(&mut vm, wallets, "digest_only_6006", wrong_digest);

    let mut b = vm.transfer(&other, &dst, &q, 11);
    let transfer = from_bytes_mut::<wire::Transfer>(&mut b.instructions[1].data[1..]);
    transfer.ct.fill(0xa5);
    transfer.enc.fill(0x5a);
    submit(&mut vm, &other, "transfer_B", &b.instructions);
    let (eb, ob) = receive(&dst, &b.instructions[1]);
    assert!(ob.is_none());
    vm.assert_opening(&other, &b.remaining);
    assert_eq!(b.remaining.amount, 39);
    let pair = vm.state(&dst).state.pending.log;
    assert_eq!(pair.count, 2u64.to_le_bytes());
    assert_eq!(pair.digest, fold(&prefix, &eb));
    assert_ne!(pair.digest, prefix);
    assert_eq!(
        Some(pair.aggregate),
        points::add(ea.commitment, eb.commitment)
    );
    // The original Apply instruction is now stale in both snapshot fields.
    reject_snapshot(&mut vm, wallets, "stale_AB_6006", stale);
    vm.assert_opening(&dst, &old);

    let c = vm.transfer(&payer, &dst, &a.remaining, 23);
    submit(&mut vm, &payer, "transfer_C", &c.instructions);
    let (ec, oc) = receive(&dst, &c.instructions[1]);
    let oc = oc.unwrap();
    assert_eq!(oc.amount, 23);
    vm.assert_opening(&payer, &c.remaining);
    assert_eq!(c.remaining.amount, 170);
    let payer_final = vm.state(&payer);
    assert_eq!(payer_final.state.out_counter, 2u64.to_le_bytes());
    assert_eq!(payer_final.state.pending.log.count, [0; 8]);
    let pending = vm.state(&dst).state.pending;
    assert_eq!(pending.log.digest, fold(&pair.digest, &ec));
    assert_eq!(pending.log.count, 3u64.to_le_bytes());
    assert_eq!(pending.return_count, [0; 8]);
    assert_eq!(
        Some(pending.log.aggregate),
        points::add(pair.aggregate, ec.commitment)
    );
    vm.assert_opening(&dst, &old);
    println!("A=7, B unreadable, C=23. All three Apply rejections returned 6006.");

    let purchase = vm.transfer(&dst, &shop, &old, 2);
    submit(
        &mut vm,
        &dst,
        "existing_balance_spend",
        &purchase.instructions,
    );
    vm.assert_opening(&dst, &purchase.remaining);
    assert_eq!(purchase.remaining.amount, 3);
    assert_eq!(bytes_of(&vm.state(&dst).state.pending), bytes_of(&pending));
    let (purchase_entry, purchase_opening) = receive(&shop, &purchase.instructions[1]);
    let purchased = purchase_opening.unwrap();
    assert_eq!(purchased.amount, 2);
    let shop_final = vm.state(&shop);
    assert_eq!(shop_final.state.pending.log.count, 1u64.to_le_bytes());
    assert_eq!(
        shop_final.state.pending.log.aggregate,
        purchase_entry.commitment
    );
    println!("Before Seal: spent 2 from 5, available 3, pending unchanged.");

    submit(&mut vm, &dst, "seal", &[instruction(&dst, wire::SEAL, &[])]);
    assert_reset(&vm, &dst, pending);
    let sealed = vm.state(&dst).state;
    assert_eq!(bytes_of(&sealed.sealed.log), bytes_of(&pending.log));
    assert_eq!(sealed.sealed.bucket_seq, pending.bucket_seq);
    assert_eq!(sealed.cursor.target, pending.log.digest);
    assert_eq!(sealed.cursor.remaining, pending.log.count);
    vm.assert_opening(&dst, &purchase.remaining);

    let before_return = vm.state(&other).state;
    assert_eq!(before_return.pending.log.count, [0; 8]);
    assert_eq!(before_return.out_counter, 1u64.to_le_bytes());
    let after_c = add(&purchase.remaining, &oc);
    let decision = match ob {
        None => Decision::Exclude(eb),
        Some(_) => panic!("expected unreadable test input"),
    };
    let last = chunk_ix(
        &dst,
        &prefix,
        &[decision, accept(&ec)],
        &[other.address],
        Some(wire::OwnerTrailer {
            expected_incarnation: sealed.incarnation,
            exp_available: after_c.commitment().to_bytes(),
            owner: vm.owner_write(&dst, &after_c),
        }),
    );
    submit(&mut vm, &dst, "process_BC", &[last]);
    vm.assert_opening(&dst, &after_c);
    assert_eq!(after_c.amount, 26);
    let at_dst = vm.state(&dst).state;
    assert_eq!(at_dst.cursor.target, prefix);
    assert_eq!(at_dst.cursor.remaining, 1u64.to_le_bytes());
    assert_eq!(at_dst.sealed.log.aggregate, ea.commitment);
    assert_eq!(at_dst.sealed.log.count, pending.log.count);
    assert_eq!(at_dst.sealed.log.digest, pending.log.digest);
    assert_eq!(at_dst.parked.count, [0; 8]);
    let returned = wire::ExcludedEntry {
        kind: journal::RETURN_KIND,
        src: dst.address.to_bytes(),
        src_inc: at_dst.incarnation,
        rest: meta(&eb),
        ..eb
    };
    let waiting = vm.state(&other);
    let mut expected = before_return;
    expected
        .pending
        .log
        .append(Domain::Pending, eb.commitment, meta(&returned))
        .unwrap();
    expected.pending.return_count = 1u64.to_le_bytes();
    assert_eq!(bytes_of(&waiting.state), bytes_of(&expected));
    assert_eq!(waiting.state.pending.log.count, 1u64.to_le_bytes());
    assert_eq!(
        waiting.state.pending.log.aggregate,
        b.credit.opening.commitment().to_bytes()
    );
    assert_eq!(waiting.state.return_overflow.count, [0; 8]);
    vm.assert_opening(&other, &b.remaining);
    println!("Process(B,C): available 26. B payer available 39, one Return for 11 pending.");

    let done = add(&after_c, &oa);
    let first = chunk_ix(
        &dst,
        &genesis,
        &[accept(&ea)],
        &[],
        Some(wire::OwnerTrailer {
            expected_incarnation: at_dst.incarnation,
            exp_available: done.commitment().to_bytes(),
            owner: vm.owner_write(&dst, &done),
        }),
    );
    submit(&mut vm, &dst, "process_A", &[first]);
    vm.assert_opening(&dst, &done);
    assert_eq!(done.amount, 33);
    let dst_final = vm.state(&dst);
    assert_eq!(
        bytes_of(&dst_final.state.cursor),
        bytes_of(&wire::Cursor::zeroed())
    );
    assert_eq!(
        bytes_of(&dst_final.state.sealed),
        bytes_of(&wire::Sealed::zeroed())
    );
    assert_eq!(
        bytes_of(&dst_final.state.pending),
        bytes_of(&sealed.pending)
    );
    assert_eq!(bytes_of(&vm.state(&other)), bytes_of(&waiting));

    // Only the sender uses the retained opening for B.
    assert_eq!(b.credit.opening.amount, 11);
    let restored = add(&b.remaining, &b.credit.opening);
    let back = vm.apply_ix(&other, &restored);
    submit(&mut vm, &other, "sender_apply", &[back]);
    vm.assert_opening(&other, &restored);
    assert_eq!(restored.amount, 50);
    assert_reset(&vm, &other, waiting.state.pending);
    assert_eq!(bytes_of(&vm.state(&dst)), bytes_of(&dst_final));
    assert_eq!(bytes_of(&vm.state(&payer)), bytes_of(&payer_final));
    assert_eq!(bytes_of(&vm.state(&shop)), bytes_of(&shop_final));
    assert_eq!(
        c.remaining.amount + restored.amount + done.amount + purchased.amount,
        p.amount + q.amount + old.amount
    );
    println!("Process(A): available 33. B payer after separate Apply: 50. Shop pending: 2.");
}
