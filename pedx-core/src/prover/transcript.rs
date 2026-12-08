// Modified for PedKEM: blinding scalars are taken from a caller-supplied source.
// Ported from solana-zk-sdk 7.0.1 (Apache-2.0).

use bytemuck::bytes_of;
use curve25519_dalek::{ristretto::CompressedRistretto, scalar::Scalar};
use merlin::Transcript;
use solana_zk_elgamal_proof_interface::proof_data::BatchedRangeProofContext;
use solana_zk_sdk::TRANSCRIPT_DOMAIN;

pub(super) fn batched_range_proof_transcript(context: &BatchedRangeProofContext) -> Transcript {
    let mut transcript = Transcript::new_zk_elgamal_transcript(b"batched-range-proof-instruction");
    transcript.append_message(b"commitments", bytes_of(&context.commitments));
    transcript.append_message(b"bit-lengths", bytes_of(&context.bit_lengths));
    transcript
}

pub trait TranscriptProtocol {
    /// Create a new transcript with the global domain separator and a specific label.
    fn new_zk_elgamal_transcript(label: &'static [u8]) -> Transcript;

    /// Append a `scalar` with the given `label`.
    fn append_scalar(&mut self, label: &'static [u8], scalar: &Scalar);

    /// Append a `point` with the given `label`.
    fn append_point(&mut self, label: &'static [u8], point: &CompressedRistretto);

    /// Append a domain separator for an `n`-bit range proof
    fn range_proof_domain_separator(&mut self, n: u64);

    /// Append a domain separator for a length-`n` inner product proof.
    fn inner_product_proof_domain_separator(&mut self, n: u64);

    /// Compute a `label`ed challenge variable.
    fn challenge_scalar(&mut self, label: &'static [u8]) -> Scalar;
}

impl TranscriptProtocol for Transcript {
    fn new_zk_elgamal_transcript(label: &'static [u8]) -> Transcript {
        let mut transcript = Transcript::new(TRANSCRIPT_DOMAIN);
        transcript.append_message(b"dom-sep", label);
        transcript
    }

    fn append_scalar(&mut self, label: &'static [u8], scalar: &Scalar) {
        self.append_message(label, scalar.as_bytes());
    }

    fn append_point(&mut self, label: &'static [u8], point: &CompressedRistretto) {
        self.append_message(label, point.as_bytes());
    }

    fn range_proof_domain_separator(&mut self, n: u64) {
        self.append_message(b"dom-sep", b"range-proof");
        self.append_u64(b"n", n);
    }

    fn inner_product_proof_domain_separator(&mut self, n: u64) {
        self.append_message(b"dom-sep", b"inner-product");
        self.append_u64(b"n", n);
    }

    fn challenge_scalar(&mut self, label: &'static [u8]) -> Scalar {
        let mut buf = [0u8; 64];
        self.challenge_bytes(label, &mut buf);

        Scalar::from_bytes_mod_order_wide(&buf)
    }
}
