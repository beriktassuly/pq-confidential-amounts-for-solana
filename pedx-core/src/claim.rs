//! Public, read-only verification of one available balance in a frozen mock mint.
//! The runtime must authenticate both records. The snapshot hash selects their
//! exact bytes and is not a substitute for authenticating the account owners.
use crate::{
    points, sha256, tag,
    wire::{self, MintConfig, MockAccount},
    Bytes32,
};
use bytemuck::{bytes_of, Pod, Zeroable};
use solana_curve25519::{
    ristretto::{multiply_ristretto, PodRistrettoPoint},
    scalar::PodScalar,
};

pub const VERIFY: u8 = 11;
const ANCHOR: [u8; 13] = tag(b"pedx1/anchor");
const SNAPSHOT: [u8; 21] = tag(b"pedx1/claim-snapshot");

// solana-zk-sdk 7.0.1 encryption::pedersen::H.compress().to_bytes().
// Checked against the host SDK, which is absent from the SBF dependency set.
pub(crate) const H: PodRistrettoPoint = PodRistrettoPoint([
    140, 146, 64, 180, 86, 169, 230, 220, 101, 195, 119, 161, 4, 141, 116, 95, 148, 160, 140, 219,
    127, 68, 203, 205, 123, 70, 243, 64, 72, 135, 17, 52,
]);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum Error {
    Accounts = 6300,
    Wire = 6301,
    NotFrozen = 6302,
    Record = 6303,
    Context = 6304,
    Snapshot = 6305,
    Zero = 6306,
    Scalar = 6307,
    Point = 6308,
    Anchor = 6309,
    Recovery = 6310,
}

/// All fields, including the amount, blinding and salt, become public on use.
#[derive(Clone, Copy, Pod, Zeroable)]
#[repr(C)]
pub struct Claim {
    pub mint: Bytes32,
    pub account: Bytes32,
    pub incarnation: [u8; 8],
    pub sequence: [u8; 8],
    pub snapshot: Bytes32,
    pub amount: [u8; 8],
    pub blinding: Bytes32,
    pub salt: Bytes32,
}

const _: () = assert!(core::mem::size_of::<Claim>() == 184);

impl Claim {
    pub fn instruction_data(&self) -> [u8; 185] {
        let mut data = [VERIFY; 185];
        data[1..].copy_from_slice(bytes_of(self));
        data
    }
}

pub struct Snapshot<'a> {
    mint: Bytes32,
    account: Bytes32,
    id: Bytes32,
    record: &'a MockAccount,
}

impl<'a> Snapshot<'a> {
    /// The caller supplies authenticated, current records from the same view.
    /// The keys identify the selected statement, not a payee.
    pub fn from_records(
        mint: Bytes32,
        account: Bytes32,
        config: &MintConfig,
        record: &'a MockAccount,
    ) -> Result<Self, Error> {
        if config.mode != wire::FROZEN {
            return Err(Error::NotFrozen);
        }
        if mint == account || record.mint != mint || record.state.flags != 1u32.to_le_bytes() {
            return Err(Error::Record);
        }
        let id = sha256(&[
            &SNAPSHOT,
            &mint,
            bytes_of(config),
            &account,
            bytes_of(record),
        ]);
        Ok(Self {
            mint,
            account,
            id,
            record,
        })
    }

    pub fn id(&self) -> Bytes32 {
        self.id
    }

    /// Recover and disclose only the selected available opening and its salt.
    /// The caller authenticates freshness and the expected mint, account and owner.
    #[cfg(feature = "client")]
    pub fn prepare(&self, keys: &crate::crypto::RootKeys) -> Result<Claim, Error> {
        let state = &self.record.state;
        let opening = keys
            .recover_balance(&self.mint, &self.account, state)
            .ok_or(Error::Recovery)?;
        let seq = u64::from_le_bytes(state.anchor_seq);
        let salt = if seq == 0 {
            [0; 32]
        } else {
            keys.balance_salt(&self.mint, &self.account, &state.incarnation, seq)
        };
        Ok(Claim {
            mint: self.mint,
            account: self.account,
            incarnation: state.incarnation,
            sequence: state.anchor_seq,
            snapshot: self.id,
            amount: opening.amount.to_le_bytes(),
            blinding: opening.blinding.to_bytes(),
            salt,
        })
    }

    /// The payload is public. All context fields for hashing are sourced from
    /// the authenticated records and addresses after checking the selectors.
    pub fn verify(&self, claim: &Claim) -> Result<(), Error> {
        let state = &self.record.state;
        if claim.mint != self.mint
            || claim.account != self.account
            || claim.incarnation != state.incarnation
            || claim.sequence != state.anchor_seq
        {
            return Err(Error::Context);
        }
        if claim.snapshot != self.id {
            return Err(Error::Snapshot);
        }
        if state.anchor_seq == [0; 8] {
            if state.available != points::IDENTITY
                || claim.amount != [0; 8]
                || claim.blinding != [0; 32]
                || claim.salt != [0; 32]
            {
                return Err(Error::Zero);
            }
        } else {
            // The Ristretto syscall rejects noncanonical scalars. Never reduce
            // an arbitrary input modulo the group order before verification.
            let mask = multiply_ristretto(&PodScalar(claim.blinding), &H).ok_or(Error::Scalar)?;
            let amount =
                points::public_commitment(u64::from_le_bytes(claim.amount)).ok_or(Error::Point)?;
            if points::add(amount, mask.0) != Some(state.available) {
                return Err(Error::Point);
            }
        }
        let anchor = sha256(&[
            &ANCHOR,
            &self.mint,
            &self.account,
            &state.incarnation,
            &state.anchor_seq,
            &claim.amount,
            &claim.blinding,
            &claim.salt,
        ]);
        if anchor != state.anchor {
            return Err(Error::Anchor);
        }
        Ok(())
    }
}

#[cfg(all(test, feature = "client"))]
mod tests {
    use super::*;
    use crate::crypto::{Opening, RootKeys};
    use curve25519_dalek::scalar::Scalar;
    use solana_zk_sdk::encryption::pedersen::{PedersenOpening, H as SDK_H};

    #[test]
    fn sdk_generator_and_context_round_trip() {
        assert_eq!(H.0, SDK_H.compress().to_bytes());
        let keys = RootKeys::derive(&[37; 64]);
        let mint = [11; 32];
        let account = [12; 32];
        let config = MintConfig {
            mode: wire::FROZEN,
            authority: [17; 32],
        };
        let mut record = MockAccount::zeroed();
        record.mint = mint;
        record.state.flags = 1u32.to_le_bytes();
        record.state.incarnation = 921u64.to_le_bytes();
        record.state.anchor = wire::initial_anchor(&mint, &account, &record.state.incarnation);
        let zero = Snapshot::from_records(mint, account, &config, &record).unwrap();
        let initial = zero.prepare(&keys).unwrap();
        assert_eq!(zero.verify(&initial), Ok(()));
        assert_eq!(initial.salt, [0; 32]);
        let mut wrong = initial;
        wrong.salt[0] = 1;
        assert_eq!(zero.verify(&wrong), Err(Error::Zero));

        for (amount, scalar) in [(0, Scalar::ZERO), (u64::MAX, -Scalar::ONE)] {
            let opening = Opening {
                amount,
                blinding: PedersenOpening::from_bytes(scalar.as_bytes()).unwrap(),
            };
            let s = &mut record.state;
            let w = keys
                .owner_write(&mint, &account, &s.incarnation, 256, &opening)
                .unwrap();
            s.anchor_seq = 257u64.to_le_bytes();
            s.available = opening.commitment().to_bytes();
            s.ae = w.ae;
            s.anchor = w.anchor;
            let view = Snapshot::from_records(mint, account, &config, &record).unwrap();
            let claim = view.prepare(&keys).unwrap();
            assert_eq!(claim.amount, amount.to_le_bytes());
            assert_eq!(claim.blinding, scalar.to_bytes());
            assert_ne!(claim.salt, [0; 32]);
            assert_eq!(view.verify(&claim), Ok(()));
            assert_eq!(view.verify(&initial), Err(Error::Context));
            assert_eq!(
                view.prepare(&RootKeys::derive(&[99; 64])).err(),
                Some(Error::Recovery)
            );
            let mut bad = claim;
            bad.blinding = [255; 32];
            assert_eq!(view.verify(&bad), Err(Error::Scalar));
        }
    }
}
