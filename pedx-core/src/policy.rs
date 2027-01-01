//! Optional local fee and auditor profile. No changes to the ordinary transfer.
use crate::{points, wire, Bytes32};
use bytemuck::{bytes_of, Pod, Zeroable};
use solana_curve25519::{ristretto::multiply_ristretto, scalar::PodScalar};

pub const SEND: u8 = 0x30;
pub const CONFIGURE: u8 = 0x31;
pub const COLLECT: u8 = 0x32;
/// One program-owned, trusted policy per test universe. No allocation opcode.
pub const ACCOUNT: Bytes32 = [47; 32];
pub const AUDIT_LEN: usize = 1176;

#[repr(C)]
#[derive(Clone, Copy, Zeroable, Pod)]
pub struct Terms {
    pub basis_points: [u8; 2],
    pub minimum: [u8; 8],
    pub maximum: [u8; 8],
    pub auditor_hash: Bytes32,
    pub auditor_version: [u8; 4],
}

#[repr(C)]
#[derive(Clone, Copy, Zeroable, Pod)]
pub struct Policy {
    pub mint: Bytes32,
    pub terms: Terms,
    pub revision: [u8; 8],
    pub withheld: [u8; 8],
}

impl Terms {
    /// At zero rate equal limits specify a fixed charge, including zero.
    /// At positive rate this experimental tariff explicitly discloses the opening.
    pub fn fee(&self, amount: u64) -> Option<u64> {
        let b = u16::from_le_bytes(self.basis_points);
        let min = u64::from_le_bytes(self.minimum);
        let max = u64::from_le_bytes(self.maximum);
        if b > 10_000
            || min > max
            || (b == 0 && min != max)
            || (self.auditor_version == [0; 4]) != (self.auditor_hash == [0; 32])
        {
            return None;
        }
        let scaled = u128::from(amount) * u128::from(b);
        Some(u64::try_from(scaled.div_ceil(10_000)).ok()?.clamp(min, max))
    }

    pub fn audited(&self) -> bool {
        self.auditor_version != [0; 4]
    }

    pub fn variable(&self) -> bool {
        self.basis_points != [0; 2]
    }
}

impl Policy {
    /// Signing a quote binds both the selected terms and their revision.
    /// The running total is deliberately excluded.
    pub fn quote(&self) -> Bytes32 {
        crate::sha256(&[
            b"pedkem29-fee-v1",
            &self.mint,
            &self.revision,
            bytes_of(&self.terms),
        ])
    }

    /// Returns the fee or fails closed on format, context or point mismatch.
    pub fn check(&self, transfer: &wire::Transfer, extra: &[u8]) -> Option<u64> {
        let (quote, tail) = extra.split_at_checked(32)?;
        if quote != self.quote() {
            return None;
        }
        let (value, audit) = if self.terms.variable() {
            let (o, audit) = tail.split_at_checked(40)?;
            let amount = u64::from_le_bytes(o[..8].try_into().ok()?);
            let r = PodScalar(o[8..].try_into().ok()?);
            let mask = multiply_ristretto(&r, &crate::claim::H)?;
            if points::add(points::public_commitment(amount)?, mask.0)? != transfer.commitment {
                return None;
            }
            (amount, audit)
        } else {
            (0, tail)
        };
        if audit.len() != (if self.terms.audited() { AUDIT_LEN } else { 0 }) {
            return None;
        }
        self.terms.fee(value)
    }

    /// The caller authenticates the policy and checks the auditor's key before sealing.
    #[cfg(feature = "client")]
    pub fn encode(
        &self,
        transfer: &wire::Transfer,
        opening: Option<&crate::crypto::Opening>,
        envelope: Option<&[u8; AUDIT_LEN]>,
    ) -> Option<Vec<u8>> {
        if self.terms.variable() != opening.is_some() || self.terms.audited() != envelope.is_some()
        {
            return None;
        }
        let mut data = vec![SEND];
        data.extend_from_slice(bytes_of(transfer));
        let i = data.len();
        data.extend_from_slice(&self.quote());
        if let Some(o) = opening {
            data.extend_from_slice(&o.to_bytes());
        }
        if let Some(e) = envelope {
            data.extend_from_slice(e);
        }
        self.check(transfer, &data[i..])?;
        Some(data)
    }
}

#[test]
fn tariff_domain_and_integer_endpoints() {
    let mut t = Terms::zeroed();
    assert_eq!(t.fee(u64::MAX), Some(0));
    t.minimum = 2u64.to_le_bytes();
    assert_eq!(t.fee(1), None);
    t.maximum = 7u64.to_le_bytes();
    assert_eq!(t.fee(1), None);
    t.basis_points = 250u16.to_le_bytes();
    for (n, fee) in [
        (0, 2),
        (1, 2),
        (79, 2),
        (80, 2),
        (81, 3),
        (119, 3),
        (120, 3),
        (121, 4),
        (240, 6),
        (241, 7),
        (280, 7),
        (281, 7),
        (u64::MAX, 7),
    ] {
        assert_eq!(t.fee(n), Some(fee));
    }
    t.maximum = u64::MAX.to_le_bytes();
    t.basis_points = 10_000u16.to_le_bytes();
    assert_eq!(t.fee(u64::MAX), Some(u64::MAX));
    t.basis_points = 10_001u16.to_le_bytes();
    assert_eq!(t.fee(1), None);
    t.basis_points = 1u16.to_le_bytes();
    t.auditor_hash = [42; 32];
    assert_eq!(t.fee(1), None);
    t.auditor_version = 1u32.to_le_bytes();
    assert_eq!(t.fee(1), Some(2));
}

#[test]
fn policy_checks_quote_revision_and_exact_audit_length() {
    let transfer = wire::Transfer::zeroed();
    let mut policy = Policy {
        mint: [7; 32],
        terms: Terms {
            minimum: 3u64.to_le_bytes(),
            maximum: 3u64.to_le_bytes(),
            ..Terms::zeroed()
        },
        revision: 9u64.to_le_bytes(),
        withheld: [0; 8],
    };
    let quote = policy.quote();
    assert_eq!(policy.check(&transfer, &quote), Some(3));
    assert_eq!(policy.check(&transfer, &quote[..31]), None);
    policy.withheld = 42u64.to_le_bytes();
    assert_eq!(policy.check(&transfer, &quote), Some(3));
    policy.revision = 10u64.to_le_bytes();
    assert_eq!(policy.check(&transfer, &quote), None);
    let mut extra = [0x5a; 32 + AUDIT_LEN + 1];
    extra[..32].copy_from_slice(&policy.quote());
    assert_eq!(policy.check(&transfer, &extra[..32]), Some(3));
    assert_eq!(policy.check(&transfer, &extra[..33]), None);

    // Only the envelope length is public policy input. Its content is opaque here.
    policy.terms.auditor_hash = [23; 32];
    policy.terms.auditor_version = 1u32.to_le_bytes();
    extra[..32].copy_from_slice(&policy.quote());
    let end = 32 + AUDIT_LEN;
    assert_eq!(policy.check(&transfer, &extra[..end]), Some(3));
    for len in [32, end - 1, end + 1] {
        assert_eq!(policy.check(&transfer, &extra[..len]), None);
    }
}

#[test]
fn variable_fee_checks_the_disclosed_amount_against_the_transfer() {
    let policy = Policy {
        terms: Terms {
            basis_points: 250u16.to_le_bytes(),
            maximum: 7u64.to_le_bytes(),
            ..Terms::zeroed()
        },
        ..Policy::zeroed()
    };
    let transfer = wire::Transfer {
        commitment: points::public_commitment(81).unwrap(),
        ..wire::Transfer::zeroed()
    };
    let mut extra = [0; 32 + 8 + 32];
    extra[..32].copy_from_slice(&policy.quote());
    extra[32..40].copy_from_slice(&81u64.to_le_bytes());
    assert_eq!(policy.check(&transfer, &extra), Some(3));
    assert_eq!(policy.check(&transfer, &extra[..71]), None);
    extra[32..40].copy_from_slice(&80u64.to_le_bytes());
    assert_eq!(policy.check(&transfer, &extra), None);
}
