//! PedX client cryptography and wire formats.
#![cfg_attr(not(feature = "client"), no_std)]

#[cfg(feature = "client")]
pub mod audit;
pub mod claim;
#[cfg(feature = "client")]
pub mod crypto;
pub mod error;
pub mod journal;
pub mod points;
pub mod policy;
#[cfg(feature = "client")]
pub mod prover;
pub mod retained;
pub mod wire;

pub type Bytes32 = [u8; 32];

pub const fn tag<const N: usize>(label: &[u8]) -> [u8; N] {
    assert!(label.len() < 256 && N == label.len() + 1);
    let mut result = [0; N];
    result[0] = label.len() as u8;
    let mut i = 0;
    while i < label.len() {
        result[i + 1] = label[i];
        i += 1;
    }
    result
}

pub fn sha256(parts: &[&[u8]]) -> Bytes32 {
    solana_sha256_hasher::hashv(parts).to_bytes()
}
