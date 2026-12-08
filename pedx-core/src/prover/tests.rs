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
