use crate::{points, sha256, tag, Bytes32};
use bytemuck::{Pod, Zeroable};

const PENDING_GENESIS: [u8; 19] = tag(b"pedx1/pend-genesis");
const PARKED_GENESIS: [u8; 19] = tag(b"pedx1/park-genesis");
const OVERFLOW_GENESIS: [u8; 23] = tag(b"pedx1/overflow-genesis");
const PENDING_APPEND: [u8; 11] = tag(b"pedx1/pend");
const PARKED_APPEND: [u8; 11] = tag(b"pedx1/park");
const OVERFLOW_APPEND: [u8; 15] = tag(b"pedx1/overflow");
const DEPOSIT: [u8; 14] = tag(b"pedx1/deposit");
const TRANSFER: [u8; 15] = tag(b"pedx1/transfer");
const TRANSFER_BODY: [u8; 20] = tag(b"pedx1/transfer-body");
const META: [u8; 11] = tag(b"pedx1/meta");

#[derive(Clone, Copy)]
pub enum Domain {
    Pending,
    Parked,
    Overflow,
}

impl Domain {
    pub fn genesis(self, account: &Bytes32, incarnation: &[u8; 8], seq: u64) -> Bytes32 {
        let tag: &[u8] = match self {
            Self::Pending => &PENDING_GENESIS,
            Self::Parked => &PARKED_GENESIS,
            Self::Overflow => &OVERFLOW_GENESIS,
        };
        sha256(&[tag, account, incarnation, &seq.to_le_bytes()])
    }

    pub fn fold(self, prefix: &Bytes32, commitment: &Bytes32, meta: &Bytes32) -> Bytes32 {
        let tag: &[u8] = match self {
            Self::Pending => &PENDING_APPEND,
            Self::Parked => &PARKED_APPEND,
            Self::Overflow => &OVERFLOW_APPEND,
        };
        sha256(&[tag, prefix, commitment, meta])
    }
}

#[derive(Clone, Copy, Pod, Zeroable)]
#[repr(C)]
pub struct HashLog {
    pub aggregate: Bytes32,
    pub digest: Bytes32,
    pub count: [u8; 8],
}

impl HashLog {
    pub fn empty(domain: Domain, account: &Bytes32, incarnation: &[u8; 8], seq: u64) -> Self {
        Self {
            aggregate: points::IDENTITY,
            digest: domain.genesis(account, incarnation, seq),
            count: [0; 8],
        }
    }

    pub fn append(&mut self, domain: Domain, commitment: Bytes32, meta: Bytes32) -> Option<()> {
        let count = u64::from_le_bytes(self.count).checked_add(1)?;
        let aggregate = points::add(self.aggregate, commitment)?;
        self.digest = domain.fold(&self.digest, &commitment, &meta);
        self.aggregate = aggregate;
        self.count = count.to_le_bytes();
        Some(())
    }
}

pub const DEPOSIT_KIND: u8 = 1;
pub const TRANSFER_KIND: u8 = 2;
pub const RETURN_KIND: u8 = 3;

pub fn deposit_rest(amount: u64) -> Bytes32 {
    sha256(&[&DEPOSIT, &amount.to_le_bytes()])
}

pub fn transfer_rest(
    ek_version: &[u8; 4],
    ct: &[u8; 1120],
    enc: &[u8; 40],
    nonce: &[u8; 16],
    a: &Bytes32,
) -> Bytes32 {
    let body = sha256(&[&TRANSFER_BODY, ek_version, ct, enc, nonce]);
    sha256(&[&TRANSFER, &body, a])
}

pub fn meta(kind: u8, src: &Bytes32, incarnation: &[u8; 8], rest: &Bytes32) -> Bytes32 {
    sha256(&[&META, &[kind], src, incarnation, rest])
}
