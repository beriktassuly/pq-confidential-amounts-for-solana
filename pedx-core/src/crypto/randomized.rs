//! Explicit randomized X-Wing profile. The original entry points keep their schedule.
use super::*;
use crate::wire::MockAccount;
use std::convert::Infallible;
use x_wing::{
    kem::{self, common::rand_core::TryRng},
    Encapsulate, TryCryptoRng, ENCAPSULATION_RANDOMNESS_SIZE,
};

impl RootKeys {
    /// Prepare one credit with independent OS randomness for X-Wing.
    ///
    /// Apply the snapshot requirements of [Self::encrypt_registered_credit].
    /// A failed tuple draw returns [CreditError::Entropy]. A failed subsequent
    /// encapsulation draw returns [CreditError::EncapsulationEntropy].
    /// Neither request is retried by this method. For a retry start a new attempt.
    /// Requires fresh, private and independent encapsulation randomness even
    /// when the tuple source malfunctions. See `RANDOMIZED.md`.
    pub fn encrypt_registered_credit_randomized(
        &self,
        payment: &Payment<'_>,
        address: &Bytes32,
        receiver: &MockAccount,
    ) -> Result<PreparedCredit, CreditError> {
        self.randomized_with_entropy(payment, address, receiver, getrandom::fill, getrandom::fill)
    }

    pub(super) fn randomized_with_entropy(
        &self,
        payment: &Payment<'_>,
        address: &Bytes32,
        receiver: &MockAccount,
        fill_tuple: impl FnOnce(&mut [u8]) -> Result<(), getrandom::Error>,
        fill_kem: impl FnOnce(&mut [u8]) -> Result<(), getrandom::Error>,
    ) -> Result<PreparedCredit, CreditError> {
        payment.check_registration(address, receiver)?;
        // The shared preflight must run before either draw. The second one
        // happens only after the identity checks, inside the sealing closure.
        self.prepare_credit(
            payment,
            |out| fill_tuple(out).map_err(CreditError::Entropy),
            |ek, opening, nonce, commitment| {
                let mut fresh = Zeroizing::new([0; ENCAPSULATION_RANDOMNESS_SIZE]);
                fill_kem(&mut fresh[..]).map_err(CreditError::EncapsulationEntropy)?;
                let (ct, ss) = encapsulate(ek, &fresh[..]);
                Ok(Self::finish_credit(
                    payment.channel,
                    &sha256(&[&ek.to_bytes().0]),
                    opening,
                    nonce,
                    commitment,
                    ct,
                    ss,
                ))
            },
        )
    }
}

// kem 0.3 takes an infallible CryptoRng. Draw all bytes fallibly *before*
// invoking that API. This private single-use reader only serves those bytes.
// A size mismatch is a dependency contract change and must fail closed.
struct Draw<'a>(&'a [u8]);

impl TryRng for Draw<'_> {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        let mut bytes = [0; 4];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u32::from_le_bytes(bytes))
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let mut bytes = [0; 8];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u64::from_le_bytes(bytes))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        let (bytes, tail) = self.0.split_at(dst.len());
        dst.copy_from_slice(bytes);
        self.0 = tail;
        Ok(())
    }
}

impl TryCryptoRng for Draw<'_> {}

pub(crate) fn encapsulate<E: Encapsulate>(
    ek: &E,
    bytes: &[u8],
) -> (kem::Ciphertext<E::Kem>, kem::SharedKey<E::Kem>) {
    let mut rng = Draw(bytes);
    let out = ek.encapsulate_with_rng(&mut rng);
    assert!(rng.0.is_empty(), "KEM consumed fewer bytes than expected");
    out
}

#[cfg(test)]
pub(super) fn from_bytes_for_test<E: Encapsulate>(
    ek: &E,
    bytes: &[u8],
) -> (kem::Ciphertext<E::Kem>, kem::SharedKey<E::Kem>) {
    encapsulate(ek, bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mixed_reads_consume_one_stream_in_little_endian_order() {
        let bytes = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
        let mut draw = Draw(&bytes);
        assert_eq!(draw.try_next_u32().unwrap(), 0x0403_0201);
        assert_eq!(draw.0, &bytes[4..]);
        let mut middle = [0; 3];
        draw.try_fill_bytes(&mut middle).unwrap();
        assert_eq!(middle, [5, 6, 7]);
        assert_eq!(draw.try_next_u64().unwrap(), 0x0f0e_0d0c_0b0a_0908);
        assert!(draw.0.is_empty());
    }

    #[test]
    #[should_panic]
    fn incomplete_word_is_never_padded_or_reused() {
        let mut draw = Draw(&[9; 11]);
        draw.try_next_u32().unwrap();
        draw.try_next_u64().unwrap();
    }
}
