use curve25519_dalek::scalar::Scalar;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{
    crypto::{prf, Opening},
    tag, Bytes32,
};

const PROVER_DIGEST: [u8; 20] = tag(b"pedx1/prover-digest");
const PROVER_SCALAR: [u8; 20] = tag(b"pedx1/prover-scalar");

pub(crate) fn prover_digest(context: &[u8; 264], entries: &[(&Opening, u8)]) -> Zeroizing<Bytes32> {
    let mut digest = Sha256::new();
    digest.update(PROVER_DIGEST);
    digest.update(context);
    for (opening, _) in entries {
        digest.update(opening.amount.to_le_bytes());
        digest.update(opening.blinding.as_bytes());
    }
    Zeroizing::new(digest.finalize().into())
}

pub(crate) fn prover_scalar(
    key: &[u8; 64],
    digest: &Bytes32,
    rho_pr: &[u8; 64],
    index: u32,
) -> Zeroizing<Scalar> {
    let wide = Zeroizing::new(prf(
        key,
        &PROVER_SCALAR,
        &[digest, rho_pr, &index.to_le_bytes()],
    ));
    Zeroizing::new(Scalar::from_bytes_mod_order_wide(&wide))
}

pub(super) struct ScalarSource<'a> {
    key: &'a [u8; 64],
    digest: &'a Bytes32,
    rho_pr: &'a [u8; 64],
    pub(super) index: u32,
}

impl<'a> ScalarSource<'a> {
    pub(super) fn new(key: &'a [u8; 64], digest: &'a Bytes32, rho_pr: &'a [u8; 64]) -> Self {
        Self {
            key,
            digest,
            rho_pr,
            index: 0,
        }
    }

    pub(super) fn next(&mut self) -> Zeroizing<Scalar> {
        let scalar = prover_scalar(self.key, self.digest, self.rho_pr, self.index);
        self.index += 1;
        scalar
    }
}
