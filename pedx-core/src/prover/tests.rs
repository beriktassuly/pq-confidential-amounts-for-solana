use super::*;
use bytemuck::bytes_of;
use curve25519_dalek::scalar::Scalar;
use solana_zk_sdk::{
    encryption::pedersen::PedersenOpening, zk_elgamal_proof_program::VerifyZkProof,
};
use solana_zk_sdk_pod::range_proof::{PodRangeProofU128, PodRangeProofU64};

fn opening(amount: u64, blinding: u64) -> Opening {
    Opening {
        amount,
        blinding: PedersenOpening::new(Scalar::from(blinding)),
    }
}

fn prove_u64(
    keys: &RootKeys,
    entries: &[(&Opening, u8)],
    rho: &[u8; 64],
) -> BatchedRangeProofU64Data {
    let (context, proof, count): (_, PodRangeProofU64, _) =
        keys.prove_range_with_entropy(entries, 64, rho).unwrap();
    assert_eq!(count, 132);
    let data = BatchedRangeProofU64Data { context, proof };
    data.verify_proof().unwrap();
    data
}

#[test]
fn u128_verifies_with_the_sdk() {
    let keys = RootKeys::derive(&[1; 64]);
    let first = opening(42, 7);
    let second = opening(12, 8);
    let (context, proof, count): (_, PodRangeProofU128, _) = keys
        .prove_range_with_entropy(&[(&first, 64), (&second, 64)], 128, &[0; 64])
        .unwrap();
    assert_eq!(count, 260);
    BatchedRangeProofU128Data { context, proof }
        .verify_proof()
        .unwrap();
}

#[test]
fn u64_proof_binds_statement_witness_key_and_entropy() {
    let keys = RootKeys::derive(&[1; 64]);
    let other_keys = RootKeys::derive(&[2; 64]);
    let first = opening(42, 7);
    let second = opening(12, 8);
    let other_opening = opening(42, 9);
    let entries = [(&first, 32), (&second, 32)];
    let changed_statement = [(&first, 31), (&second, 33)];
    let changed_witness = [(&other_opening, 32), (&second, 32)];
    let zero = Zeroizing::new([0; 64]);
    let base = prove_u64(&keys, &entries, &zero);
    let repeat = prove_u64(&keys, &entries, &zero);
    assert_eq!(bytes_of(&base), bytes_of(&repeat));
    for proof in [
        prove_u64(&keys, &entries, &Zeroizing::new([1; 64])),
        prove_u64(&keys, &changed_statement, &zero),
        prove_u64(&keys, &changed_witness, &zero),
        prove_u64(&other_keys, &entries, &zero),
    ] {
        assert_ne!(bytes_of(&base.proof), bytes_of(&proof.proof));
    }

    let statement = prover_statement(cast_ref(&base.context), &entries);
    let statement_context = proof_context(&changed_statement, 64).unwrap();
    let changed_statement_statement = prover_statement(cast_ref(&statement_context), &entries);
    // Hold the context fixed to exercise the witness component in isolation.
    let changed_witness_statement = prover_statement(cast_ref(&base.context), &changed_witness);
    let mut source = ScalarSource::new(keys.prover_key(), &statement, &zero);
    let mut public_changed =
        ScalarSource::new(keys.prover_key(), &changed_statement_statement, &zero);
    let mut witness_changed =
        ScalarSource::new(keys.prover_key(), &changed_witness_statement, &zero);
    let mut key_changed = ScalarSource::new(other_keys.prover_key(), &statement, &zero);
    for _ in 0..132 {
        let scalar = source.next();
        assert_ne!(*scalar, *public_changed.next());
        assert_ne!(*scalar, *witness_changed.next());
        assert_ne!(*scalar, *key_changed.next());
    }
}

#[test]
fn native_range_shapes_round_trip_and_reject_invalid_inputs() {
    use solana_zk_sdk::encryption::pedersen::H;

    assert!(!H.is_identity());
    let keys = RootKeys::derive(&[23; 64]);
    let remainder = opening(0, 7);
    let transfer = opening(u64::MAX, 8);
    let rho = [29; 64];
    let inputs = [(&remainder, 64), (&transfer, 64)];
    let (ctx64, p64, n64): (_, PodRangeProofU64, _) = keys
        .prove_range_with_entropy(&inputs[..1], 64, &rho)
        .unwrap();
    let (ctx128, p128, n128): (_, PodRangeProofU128, _) =
        keys.prove_range_with_entropy(&inputs, 128, &rho).unwrap();
    assert_eq!((n64, n128), (132, 260));
    assert_eq!((p64.0.len(), p128.0.len()), (672, 736));
    for (count, context) in [(1, &ctx64), (2, &ctx128)] {
        assert_eq!(bytes_of(context).len(), 264);
        for (i, (entry, bits)) in inputs.iter().take(count).enumerate() {
            assert_eq!(context.commitments[i].0, entry.commitment().to_bytes());
            assert_eq!(context.bit_lengths[i], *bits);
        }
        assert!(context.commitments[count..].iter().all(|v| v.0 == [0; 32]));
        assert!(context.bit_lengths[count..].iter().all(|&x| x == 0));
    }
    let a = BatchedRangeProofU64Data {
        context: ctx64,
        proof: p64,
    };
    let b = BatchedRangeProofU128Data {
        context: ctx128,
        proof: p128,
    };
    a.verify_proof().unwrap();
    b.verify_proof().unwrap();
    for position in [0, 1, 2, 3, 7, 8, 17, 18] {
        let mut bad = a;
        bad.proof.0[position * 32..(position + 1) * 32].fill(0);
        assert!(bad.verify_proof().is_err());
    }
    for position in [0, 1, 2, 3, 7, 8, 19, 20] {
        let mut bad = b;
        bad.proof.0[position * 32..(position + 1) * 32].fill(0);
        assert!(bad.verify_proof().is_err());
    }
    for position in [4, 5, 6, 19, 20] {
        let mut bad = a;
        bad.proof.0[position * 32..(position + 1) * 32].fill(0xff);
        assert!(bad.verify_proof().is_err());
    }
    for position in [4, 5, 6, 21, 22] {
        let mut bad = b;
        bad.proof.0[position * 32..(position + 1) * 32].fill(0xff);
        assert!(bad.verify_proof().is_err());
    }
    let mut bad_padding = a;
    bad_padding.context.bit_lengths[7] = 1;
    assert!(bad_padding.verify_proof().is_err());
    let mut reversed = b;
    reversed.context.commitments.swap(0, 1);
    assert!(reversed.verify_proof().is_err());
    assert!(matches!(
        proof_context(&[(&opening(0, 0), 64)], 64),
        Err(ProverError::IdentityCommitment)
    ));
}
