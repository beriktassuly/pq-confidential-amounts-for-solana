use bytemuck::{cast_ref, try_pod_read_unaligned, Pod, Zeroable};
use curve25519_dalek::traits::IsIdentity;
use solana_zk_elgamal_proof_interface::proof_data::{
    BatchedRangeProofContext, BatchedRangeProofU128Data, BatchedRangeProofU64Data, MAX_COMMITMENTS,
};
use solana_zk_sdk_pod::encryption::pedersen::PodPedersenCommitment;
use zeroize::Zeroizing;

use crate::crypto::{Opening, PreparedCredit, RootKeys};

#[cfg(test)]
pub(crate) use scalars::prover_scalar;
pub(crate) use scalars::prover_statement;
use scalars::ScalarSource;

mod generators;
mod inner_product;
mod range;
mod scalars;
mod transcript;
mod util;

const _: () = assert!(core::mem::size_of::<BatchedRangeProofContext>() == 264);

#[derive(Debug, thiserror::Error)]
pub enum ProverError {
    #[error("could not draw proof entropy: {0}")]
    Entropy(getrandom::Error),
    #[error("invalid commitment count or vector length")]
    VectorLengthMismatch,
    #[error("invalid range proof bit size")]
    InvalidBitSize,
    #[error("range proof amount exceeds its bit length")]
    AmountOutOfRange,
    #[error("identity commitment in range proof")]
    IdentityCommitment,
    #[error("maximum generator length exceeded")]
    MaximumGeneratorLengthExceeded,
    #[error("insufficient generators for the proof")]
    GeneratorLengthMismatch,
    #[error("inner product length mismatch")]
    InnerProductLengthMismatch,
    #[error("unexpected proof length or scalar count")]
    ProofLength,
}

impl RootKeys {
    /// Prove ranges whose bit lengths sum to 64, in commitment order.
    pub fn prove_range_u64(
        &self,
        entries: &[(&Opening, u8)],
    ) -> Result<BatchedRangeProofU64Data, ProverError> {
        let (context, proof) = self.prove_range(entries, 64)?;
        Ok(BatchedRangeProofU64Data { context, proof })
    }

    /// Prove the two 64-bit ranges using the proof entropy bound into this credit.
    pub fn prove_transfer(
        &self,
        remaining: &Opening,
        credit: &PreparedCredit,
    ) -> Result<BatchedRangeProofU128Data, ProverError> {
        let entries = [(remaining, 64), (&credit.opening, 64)];
        let (context, proof, _) = self.prove_range_with_entropy(&entries, 128, &credit.rho_pr)?;
        Ok(BatchedRangeProofU128Data { context, proof })
    }

    /// Standalone U128 proof with fresh entropy. Use `prove_transfer` for TransferPq.
    pub fn prove_range_u128(
        &self,
        entries: &[(&Opening, u8)],
    ) -> Result<BatchedRangeProofU128Data, ProverError> {
        let (context, proof) = self.prove_range(entries, 128)?;
        Ok(BatchedRangeProofU128Data { context, proof })
    }

    fn prove_range<P: Pod>(
        &self,
        entries: &[(&Opening, u8)],
        dimension: usize,
    ) -> Result<(BatchedRangeProofContext, P), ProverError> {
        let mut rho_pr = Zeroizing::new([0; 64]);
        getrandom::fill(&mut *rho_pr).map_err(ProverError::Entropy)?;
        let (context, proof, _) = self.prove_range_with_entropy(entries, dimension, &rho_pr)?;
        Ok((context, proof))
    }

    pub(crate) fn prove_range_with_entropy<P: Pod>(
        &self,
        entries: &[(&Opening, u8)],
        dimension: usize,
        rho_pr: &[u8; 64],
    ) -> Result<(BatchedRangeProofContext, P, u32), ProverError> {
        let context = proof_context(entries, dimension)?;
        let statement = prover_statement(cast_ref(&context), entries);
        let mut scalars = ScalarSource::new(self.prover_key(), &statement, rho_pr);
        let mut transcript = transcript::batched_range_proof_transcript(&context);
        let amounts = Zeroizing::new(
            entries
                .iter()
                .map(|(opening, _)| opening.amount)
                .collect::<Vec<_>>(),
        );
        let bit_lengths: Vec<_> = entries.iter().map(|(_, bits)| usize::from(*bits)).collect();
        let openings: Vec<_> = entries
            .iter()
            .map(|(opening, _)| &opening.blinding)
            .collect();
        let proof =
            range::RangeProof::new(&amounts, &bit_lengths, &openings, &mut transcript, || {
                scalars.next()
            })?;
        if scalars.index as usize != 2 * dimension + 4 {
            return Err(ProverError::ProofLength);
        }
        let proof =
            try_pod_read_unaligned(&proof.to_bytes()).map_err(|_| ProverError::ProofLength)?;
        Ok((context, proof, scalars.index))
    }
}

pub(crate) fn proof_context(
    entries: &[(&Opening, u8)],
    dimension: usize,
) -> Result<BatchedRangeProofContext, ProverError> {
    if entries.is_empty() || entries.len() > MAX_COMMITMENTS {
        return Err(ProverError::VectorLengthMismatch);
    }
    if entries
        .iter()
        .map(|(_, bits)| usize::from(*bits))
        .sum::<usize>()
        != dimension
    {
        return Err(ProverError::InvalidBitSize);
    }
    let mut context = BatchedRangeProofContext::zeroed();
    for (i, (opening, bits)) in entries.iter().copied().enumerate() {
        if !(1..=64).contains(&bits) {
            return Err(ProverError::InvalidBitSize);
        }
        if opening.amount.checked_shr(u32::from(bits)).unwrap_or(0) != 0 {
            return Err(ProverError::AmountOutOfRange);
        }
        let commitment = opening.commitment();
        if commitment.get_point().is_identity() {
            return Err(ProverError::IdentityCommitment);
        }
        context.commitments[i] = PodPedersenCommitment(commitment.to_bytes());
        context.bit_lengths[i] = bits;
    }
    Ok(context)
}

#[cfg(test)]
mod tests;
