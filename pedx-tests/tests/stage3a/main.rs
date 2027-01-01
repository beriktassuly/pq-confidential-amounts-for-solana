mod fixture;
mod h5;
mod measurements;
mod negative;
mod novelty;
mod properties;

use fixture::{accept, chunk_ix, fold, instruction, Fixture, Wallet};
use measurements::{assert_baseline, measure};
use pedx_core::{crypto::Opening, journal, points, wire};
use solana_zk_sdk::encryption::pedersen::PedersenOpening;

fn fund(vm: &mut Fixture, wallet: &Wallet, amount: u64) -> Opening {
    vm.run(
        &wallet.signer,
        &[instruction(wallet, wire::DEPOSIT, &amount.to_le_bytes())],
    )
    .unwrap();
    let opening = public_opening(amount);
    vm.apply(wallet, &opening);
    opening
}

fn public_opening(amount: u64) -> Opening {
    Opening {
        amount,
        blinding: PedersenOpening::default(),
    }
}

#[test]
#[ignore = "requires the SBF program"]
fn deposit_transfer_and_apply() {
    let mut vm = Fixture::new();
    let src = vm.wallet(20, 200);
    let dst = vm.wallet(21, 0);
    let initial = fund(&mut vm, &src, 200);
    let plan = vm.transfer(&src, &dst, &initial, 65);
    vm.run(&src.signer, &plan.instructions).unwrap();
    vm.assert_opening(&src, &plan.remaining);
    let received = dst
        .keys
        .receiver_key(plan.channel.version)
        .open_credit(&plan.channel, &plan.credit.envelope)
        .unwrap();
    assert_eq!(received, plan.credit.opening);
    assert_eq!(u64::from_le_bytes(vm.state(&src).state.out_counter), 1);
    assert_eq!(
        vm.state(&dst).state.pending.log.aggregate,
        plan.entry.commitment
    );
    vm.apply(&dst, &received);
    assert_eq!(vm.state(&dst).state.pending.log.count, [0; 8]);
    assert_eq!(
        points::add(
            vm.state(&src).state.available,
            vm.state(&dst).state.available
        ),
        Some(initial.commitment().to_bytes()),
    );
}

#[test]
#[ignore = "requires the SBF program"]
fn mixed_suffixes_return_credit_to_sender_in_grace() {
    let mut vm = Fixture::new();
    let src = vm.wallet(20, 200);
    let dst = vm.wallet(21, 0);
    let initial = fund(&mut vm, &src, 200);
    let genesis = vm.state(&dst).state.pending.log.digest;
    let a = vm.transfer(&src, &dst, &initial, 7);
    vm.run(&src.signer, &a.instructions).unwrap();
    let b = vm.transfer(&src, &dst, &a.remaining, 11);
    vm.run(&src.signer, &b.instructions).unwrap();
    let c = vm.transfer(&src, &dst, &b.remaining, 23);
    vm.run(&src.signer, &c.instructions).unwrap();
    vm.set_mode(wire::GRACE);

    vm.run(&dst.signer, &[instruction(&dst, wire::SEAL, &[])])
        .unwrap();
    let first_digest = fold(&genesis, &a.entry);
    let last = chunk_ix(
        &dst,
        &first_digest,
        &[fixture::Decision::Exclude(b.entry), accept(&c.entry)],
        &[src.address],
        Some(wire::OwnerTrailer {
            expected_incarnation: vm.state(&dst).state.incarnation,
            exp_available: c.credit.opening.commitment().to_bytes(),
            owner: vm.owner_write(&dst, &c.credit.opening),
        }),
    );
    let stats = measure(&mut vm, &dst.signer, &[last]);
    assert_baseline("process_mixed", stats);
    vm.assert_opening(&dst, &c.credit.opening);
    let recipient = vm.state(&dst).state;
    assert_eq!(recipient.cursor.target, first_digest);
    assert_eq!(recipient.cursor.remaining, 1u64.to_le_bytes());
    assert_eq!(recipient.sealed.log.aggregate, a.entry.commitment);
    let return_entry = wire::ExcludedEntry {
        kind: journal::RETURN_KIND,
        src: dst.address.to_bytes(),
        src_inc: recipient.incarnation,
        rest: fixture::meta(&b.entry),
        ..b.entry
    };
    let sender = vm.state(&src).state;
    let sender_genesis = journal::Domain::Pending.genesis(
        src.address.as_array(),
        &sender.incarnation,
        u64::from_le_bytes(sender.pending.bucket_seq),
    );
    assert_eq!(
        sender.pending.log.digest,
        fold(&sender_genesis, &return_entry)
    );
    assert_eq!(sender.pending.return_count, 1u64.to_le_bytes());
    assert_eq!(sender.pending.log.aggregate, b.entry.commitment);

    let recipient_opening = Opening {
        amount: a.credit.opening.amount + c.credit.opening.amount,
        blinding: &a.credit.opening.blinding + &c.credit.opening.blinding,
    };
    let first = chunk_ix(
        &dst,
        &genesis,
        &[accept(&a.entry)],
        &[],
        Some(wire::OwnerTrailer {
            expected_incarnation: vm.state(&dst).state.incarnation,
            exp_available: recipient_opening.commitment().to_bytes(),
            owner: vm.owner_write(&dst, &recipient_opening),
        }),
    );
    vm.run(&dst.signer, &[first]).unwrap();
    vm.assert_opening(&dst, &recipient_opening);
    assert_eq!(vm.state(&dst).state.cursor.remaining, [0; 8]);
    assert_eq!(vm.state(&dst).state.sealed.log.aggregate, points::IDENTITY);

    let sender_opening = Opening {
        amount: c.remaining.amount + b.credit.opening.amount,
        blinding: &c.remaining.blinding + &b.credit.opening.blinding,
    };
    vm.apply(&src, &sender_opening);
    assert_eq!(vm.state(&src).state.pending.return_count, [0; 8]);
    assert_eq!(
        points::add(
            vm.state(&src).state.available,
            vm.state(&dst).state.available
        ),
        Some(initial.commitment().to_bytes()),
    );
}
