use curve25519_dalek::scalar::Scalar;
use zeroize::Zeroizing;

use crate::{
    crypto::{prf, Opening},
    tag,
};

const PROVER_SCALAR: [u8; 20] = tag(b"pedx1/prover-scalar");

pub(crate) fn prover_statement(
    context: &[u8; 264],
    entries: &[(&Opening, u8)],
) -> Zeroizing<Vec<u8>> {
    let mut statement = Zeroizing::new(Vec::with_capacity(context.len() + 40 * entries.len()));
    statement.extend_from_slice(context);
    for (opening, _) in entries {
        statement.extend_from_slice(&opening.amount.to_le_bytes());
        statement.extend_from_slice(opening.blinding.as_bytes());
    }
    statement
}

pub(crate) fn prover_scalar(
    key: &[u8; 64],
    statement: &[u8],
    rho_pr: &[u8; 64],
    index: u32,
) -> Zeroizing<Scalar> {
    let wide = Zeroizing::new(prf(
        key,
        &PROVER_SCALAR,
        &[statement, rho_pr, &index.to_le_bytes()],
    ));
    Zeroizing::new(Scalar::from_bytes_mod_order_wide(&wide))
}

pub(super) struct ScalarSource<'a> {
    key: &'a [u8; 64],
    statement: &'a [u8],
    rho_pr: &'a [u8; 64],
    pub(super) index: u32,
}

impl<'a> ScalarSource<'a> {
    pub(super) fn new(key: &'a [u8; 64], statement: &'a [u8], rho_pr: &'a [u8; 64]) -> Self {
        Self {
            key,
            statement,
            rho_pr,
            index: 0,
        }
    }

    pub(super) fn next(&mut self) -> Zeroizing<Scalar> {
        let scalar = prover_scalar(self.key, self.statement, self.rho_pr, self.index);
        self.index += 1;
        scalar
    }
}
