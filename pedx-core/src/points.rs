use crate::Bytes32;
use solana_curve25519::{
    ristretto::{self, PodRistrettoPoint},
    scalar::PodScalar,
};

pub const IDENTITY: Bytes32 = [0; 32];

// Compressed Ristretto base point from curve25519-dalek.
const G: PodRistrettoPoint = PodRistrettoPoint([
    0xe2, 0xf2, 0xae, 0x0a, 0x6a, 0xbc, 0x4e, 0x71, 0xa8, 0x84, 0xa9, 0x61, 0xc5, 0x00, 0x51, 0x5f,
    0x58, 0xe3, 0x0b, 0x6a, 0xa5, 0x82, 0xdd, 0x8d, 0xb6, 0xa6, 0x59, 0x45, 0xe0, 0x8d, 0x2d, 0x76,
]);

pub fn public_commitment(amount: u64) -> Option<Bytes32> {
    let mut scalar = [0; 32];
    scalar[..8].copy_from_slice(&amount.to_le_bytes());
    ristretto::multiply_ristretto(&PodScalar(scalar), &G).map(|point| point.0)
}

pub fn add(left: Bytes32, right: Bytes32) -> Option<Bytes32> {
    ristretto::add_ristretto(&PodRistrettoPoint(left), &PodRistrettoPoint(right))
        .map(|point| point.0)
}

pub fn subtract(left: Bytes32, right: Bytes32) -> Option<Bytes32> {
    ristretto::subtract_ristretto(&PodRistrettoPoint(left), &PodRistrettoPoint(right))
        .map(|point| point.0)
}
