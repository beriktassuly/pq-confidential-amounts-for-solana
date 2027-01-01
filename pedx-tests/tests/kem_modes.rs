//! Compare both client calls on the same local SBF program.
#[allow(dead_code)]
#[path = "stage3a/fixture.rs"]
mod fixture;

use bytemuck::bytes_of;
use fixture::{instruction, Fixture, MINT};
use pedx_core::{
    crypto::{Channel, CreditEnvelope, Opening, Payment},
    error::PedxError,
    points, wire,
};
use sha2::{Digest, Sha256};
use solana_instruction::{error::InstructionError, AccountMeta};
use solana_transaction_error::TransactionError;
use solana_zk_elgamal_proof_interface::instruction::ProofInstruction;
use solana_zk_sdk::encryption::pedersen::PedersenOpening;
use std::path::Path;

#[derive(Debug, PartialEq, Eq)]
struct Measurements {
    verify_only: u64,
    mismatch: u64,
    transfer: u64,
    apply: u64,
    proof_data: usize,
    transfer_data: usize,
    signed_bytes: usize,
}

fn measure(program: &Path, randomized: bool, amount: u64) -> Measurements {
    let mut vm = Fixture::from_program(program);
    let src = vm.wallet(20, 200);
    let dst = vm.wallet(21, 0);
    vm.run(
        &src.signer,
        &[instruction(&src, wire::DEPOSIT, &200u64.to_le_bytes())],
    )
    .unwrap();
    let initial = Opening {
        amount: 200,
        blinding: PedersenOpening::default(),
    };
    vm.apply(&src, &initial);
    let snapshot = vm.state(&dst);
    let state = vm.state(&src).state;
    let channel = Channel {
        mint: MINT.to_bytes(),
        src: src.address.to_bytes(),
        dst: dst.address.to_bytes(),
        version: u32::from_le_bytes(snapshot.state.ek_version),
    };
    let receiver = dst.keys.receiver_key(channel.version);
    let payment = Payment {
        channel: &channel,
        receiver_key: &receiver.public_key(),
        ek_hash: snapshot.state.ek_hash,
        available: &initial.commitment(),
        amount,
        out_counter: u64::from_le_bytes(state.out_counter),
    };
    let credit = if randomized {
        src.keys
            .encrypt_registered_credit_randomized(&payment, dst.address.as_array(), &snapshot)
    } else {
        src.keys
            .encrypt_registered_credit(&payment, dst.address.as_array(), &snapshot)
    }
    .unwrap();
    let remaining = Opening {
        amount: initial.amount.checked_sub(amount).unwrap(),
        blinding: &initial.blinding - &credit.opening.blinding,
    };
    let proof = src.keys.prove_transfer(&remaining, &credit).unwrap();
    let verify = ProofInstruction::VerifyBatchedRangeProofU128.encode_verify_proof(None, &proof);
    let payload = wire::Transfer {
        commitment: credit.envelope.commitment,
        ek_version: channel.version.to_le_bytes(),
        src_inc: state.incarnation,
        ct: credit.envelope.ct,
        enc: credit.envelope.enc,
        nonce: credit.envelope.nonce,
        credit_anchor: credit.envelope.anchor,
        owner: vm.owner_write(&src, &remaining),
    };
    let mut transfer = instruction(&src, wire::TRANSFER, bytes_of(&payload));
    transfer
        .accounts
        .insert(1, AccountMeta::new(dst.address, false));
    transfer.accounts.push(AccountMeta::new_readonly(
        solana_sdk_ids::sysvar::instructions::id(),
        false,
    ));
    let verify_only = vm
        .run(&src.signer, std::slice::from_ref(&verify))
        .unwrap()
        .compute_units_consumed;
    let pair = [verify, transfer];
    let mut stale = pair.clone();
    bytemuck::from_bytes_mut::<wire::Transfer>(&mut stale[1].data[1..]).ek_version =
        2u32.to_le_bytes();
    let before = [vm.state(&src), vm.state(&dst)];
    vm.svm.expire_blockhash();
    let failure = vm
        .svm
        .send_transaction(vm.transaction(&src.signer, &stale))
        .unwrap_err();
    assert_eq!(
        failure.err,
        TransactionError::InstructionError(
            1,
            InstructionError::Custom(PedxError::RecipientMismatch.code())
        )
    );
    assert_eq!(
        bytes_of(&before),
        bytes_of(&[vm.state(&src), vm.state(&dst)])
    );
    vm.svm.expire_blockhash();
    let tx = vm.transaction(&src.signer, &pair);
    assert_eq!(tx.signatures.len(), 1);
    let signed_bytes = wincode::serialize(&tx).unwrap().len();
    let transfer = vm.svm.send_transaction(tx).unwrap().compute_units_consumed;
    vm.assert_opening(&src, &remaining);
    let wire = bytemuck::from_bytes::<wire::Transfer>(&pair[1].data[1..]);
    let received = receiver
        .open_credit(
            &channel,
            &CreditEnvelope {
                commitment: wire.commitment,
                ct: wire.ct,
                enc: wire.enc,
                nonce: wire.nonce,
                anchor: wire.credit_anchor,
            },
        )
        .unwrap();
    assert_eq!(received, credit.opening);
    assert_eq!(received.amount, amount);
    assert_eq!(vm.state(&dst).state.pending.log.aggregate, wire.commitment);
    let apply = vm
        .run(&dst.signer, &[vm.apply_ix(&dst, &received)])
        .unwrap()
        .compute_units_consumed;
    vm.assert_opening(&dst, &received);
    assert_eq!(vm.state(&dst).state.pending.log.count, [0; 8]);
    assert_eq!(
        points::add(
            vm.state(&src).state.available,
            vm.state(&dst).state.available
        ),
        Some(initial.commitment().to_bytes()),
    );
    Measurements {
        verify_only,
        mismatch: failure.meta.compute_units_consumed,
        transfer,
        apply,
        proof_data: pair[0].data.len(),
        transfer_data: pair[1].data.len(),
        signed_bytes,
    }
}

#[test]
#[ignore = "requires the SBF program"]
fn registered_modes_share_the_verifier_and_wire_sizes() {
    let program = Path::new(env!("CARGO_MANIFEST_DIR")).join("../target/deploy/pedx_program.so");
    let elf = std::fs::read(&program).unwrap();
    let sha = format!("{:x}", Sha256::digest(&elf));
    if let Ok(expected) = std::env::var("S4_PROGRAM_SHA256") {
        assert_eq!(sha, expected);
    }
    println!("S4 program {sha} bytes={}", elf.len());
    for (index, amount) in [65, 1, 200, 99].into_iter().enumerate() {
        let r_first = index % 2 == 1;
        let mut pair = Vec::new();
        for r in [r_first, !r_first] {
            let m = measure(&program, r, amount);
            let mode = if r { "R" } else { "D" };
            println!(
                "S4CU\t{index}\t{mode}\t{amount}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
                m.verify_only,
                m.mismatch,
                m.transfer,
                m.apply,
                m.proof_data,
                m.transfer_data,
                m.signed_bytes
            );
            assert_eq!(m.transfer_data, 1333);
            assert_eq!(m.signed_bytes, 2685);
            pair.push(m);
        }
        assert_eq!(pair[0], pair[1]);
    }
}
