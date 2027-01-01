use crate::{points, sha256, tag, wire::OwnerWrite, Bytes32};
use curve25519_dalek::scalar::Scalar;
use hkdf::Hkdf;
use sha2::Sha512;
use solana_zk_sdk::encryption::pedersen::{Pedersen, PedersenCommitment, PedersenOpening};
use subtle::ConstantTimeEq;
use x_wing::{
    Ciphertext, Decapsulate, DecapsulationKey, Decapsulator, EncapsulationKey, KeyExport,
};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const ESEED: [u8; 12] = tag(b"pedx1/eseed");
const RHEDGE: [u8; 13] = tag(b"pedx1/rhedge");
const R: [u8; 8] = tag(b"pedx1/r");
const AE: [u8; 9] = tag(b"pedx1/ae");
const ANCHOR_SALT: [u8; 18] = tag(b"pedx1/anchor-salt");
const ANCHOR: [u8; 13] = tag(b"pedx1/anchor");
const CREDIT_ANCHOR: [u8; 20] = tag(b"pedx1/credit-anchor");
const PROVER: [u8; 13] = tag(b"pedx1/prover");
const XWING: [u8; 12] = tag(b"pedx1/xwing");

type Kdf = Hkdf<Sha512>;
pub const RECEIVER_KEY_BYTES: usize = x_wing::ENCAPSULATION_KEY_SIZE;

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct RootKeys {
    prk: [u8; 64],
    k_es: [u8; 64],
    k_r: [u8; 64],
    k_ae: [u8; 64],
    k_salt: [u8; 64],
    k_pr: [u8; 64],
}

impl RootKeys {
    /// Sample a new wallet secret. Persist it securely before using the wallet.
    pub fn sample_ikm() -> Result<Zeroizing<[u8; 64]>, getrandom::Error> {
        let mut ikm = Zeroizing::new([0; 64]);
        getrandom::fill(&mut *ikm)?;
        Ok(ikm)
    }

    /// Restore keys from a uniformly sampled, independent wallet secret.
    /// The type checks the length only. The caller is responsible for its origin.
    pub fn derive(ikm: &[u8; 64]) -> Self {
        let (prk, kdf) = Kdf::extract(Some(b"pedx1/root"), ikm);
        Self {
            prk: prk.into(),
            k_es: expand(&kdf, &[&ESEED]),
            k_r: expand(&kdf, &[&RHEDGE]),
            k_ae: expand(&kdf, &[&AE]),
            k_salt: expand(&kdf, &[&ANCHOR_SALT]),
            k_pr: expand(&kdf, &[&PROVER]),
        }
    }

    pub(crate) fn prover_key(&self) -> &[u8; 64] {
        &self.k_pr
    }

    fn receiver_seed(&self, version: u32) -> Bytes32 {
        prf(&self.prk, &XWING, &[&version.to_le_bytes()])
    }

    pub fn receiver_key(&self, version: u32) -> ReceiverKey {
        ReceiverKey(DecapsulationKey::from(self.receiver_seed(version)))
    }

    /// Check a proposed payment against a separate authenticated receiver snapshot.
    ///
    /// The caller authenticates the account address, owning program and snapshot
    /// freshness before the call. This method compares the registration and
    /// validates the supplied key before drawing entropy or encapsulating.
    pub fn encrypt_registered_credit(
        &self,
        payment: &Payment<'_>,
        address: &Bytes32,
        receiver: &crate::wire::MockAccount,
    ) -> Result<PreparedCredit, CreditError> {
        self.registered_with_entropy(payment, address, receiver, |entropy| {
            getrandom::fill(entropy).map_err(CreditError::Entropy)
        })
    }

    fn registered_with_entropy(
        &self,
        payment: &Payment<'_>,
        address: &Bytes32,
        receiver: &crate::wire::MockAccount,
        entropy: impl FnOnce(&mut [u8; 144]) -> Result<(), CreditError>,
    ) -> Result<PreparedCredit, CreditError> {
        payment.check_registration(address, receiver)?;
        self.encrypt_with_entropy(payment, entropy)
    }

    /// Prepare one attempt for an already checked registration.
    ///
    /// The caller must have authenticated the destination, mint, key hash
    /// and version together. This lower-level API has only one version.
    /// Prefer [Self::encrypt_registered_credit] when checking a payment.
    /// Use the returned credit with [Self::prove_transfer]. An identity
    /// ends this attempt. A retry requires a fresh call.
    pub fn encrypt_credit(&self, payment: &Payment<'_>) -> Result<PreparedCredit, CreditError> {
        self.encrypt_with_entropy(payment, |entropy| {
            getrandom::fill(entropy).map_err(CreditError::Entropy)
        })
    }

    fn encrypt_with_entropy(
        &self,
        payment: &Payment<'_>,
        entropy: impl FnOnce(&mut [u8; 144]) -> Result<(), CreditError>,
    ) -> Result<PreparedCredit, CreditError> {
        self.prepare_credit(payment, entropy, |ek, opening, nonce, commitment| {
            Ok(self.seal(payment.channel, ek, opening, nonce, commitment))
        })
    }

    fn prepare_credit(
        &self,
        payment: &Payment<'_>,
        entropy: impl FnOnce(&mut [u8; 144]) -> Result<(), CreditError>,
        seal: impl FnOnce(
            &EncapsulationKey,
            &Opening,
            [u8; 16],
            Bytes32,
        ) -> Result<CreditEnvelope, CreditError>,
    ) -> Result<PreparedCredit, CreditError> {
        if !bool::from(sha256(&[payment.receiver_key]).ct_eq(&payment.ek_hash)) {
            return Err(CreditError::InvalidReceiverKey);
        }
        let ek = EncapsulationKey::try_from(payment.receiver_key.as_slice())
            .map_err(|_| CreditError::InvalidReceiverKey)?;
        let mut random = Zeroizing::new([0; 144]);
        entropy(&mut random)?;
        let (rho, rest) = random.split_first_chunk::<64>().expect("fixed rho width");
        let (nonce, tail) = rest.split_first_chunk::<16>().expect("fixed nonce width");
        let rho_pr = Zeroizing::new(tail.try_into().expect("fixed prover entropy width"));
        let opening = self.hedge(payment, rho, nonce, &rho_pr);
        let commitment = opening.commitment();
        let remaining = payment.available - commitment;
        if !range_context_is_representable(&[remaining, commitment]) {
            return Err(CreditError::IdentityCommitment);
        }
        let envelope = seal(&ek, &opening, *nonce, commitment.to_bytes())?;
        Ok(PreparedCredit {
            opening,
            envelope,
            rho_pr,
        })
    }

    fn blinding_mask(
        &self,
        payment: &Payment<'_>,
        rho: &[u8; 64],
        nonce: &[u8; 16],
        rho_pr: &[u8; 64],
    ) -> [u8; 64] {
        let channel = payment.channel;
        prf(
            &self.k_r,
            &R,
            &[
                &channel.mint,
                &channel.src,
                &payment.out_counter.to_le_bytes(),
                &channel.dst,
                &payment.amount.to_le_bytes(),
                nonce,
                rho,
                rho_pr,
            ],
        )
    }

    fn hedge(
        &self,
        payment: &Payment<'_>,
        rho: &[u8; 64],
        nonce: &[u8; 16],
        rho_pr: &[u8; 64],
    ) -> Opening {
        let hedge = Zeroizing::new(self.blinding_mask(payment, rho, nonce, rho_pr));
        let wide = Zeroizing::new(xor(rho, &hedge));
        Opening {
            amount: payment.amount,
            blinding: PedersenOpening::new(Scalar::from_bytes_mod_order_wide(&wide)),
        }
    }

    fn encapsulation_seed(
        &self,
        channel: &Channel,
        ek_hash: &Bytes32,
        nonce: &[u8; 16],
        opening: &Opening,
    ) -> [u8; 64] {
        prf(
            &self.k_es,
            &ESEED,
            &[
                nonce,
                &channel.mint,
                &channel.src,
                &channel.dst,
                &opening.amount.to_le_bytes(),
                opening.blinding.as_bytes(),
                ek_hash,
                &channel.version.to_le_bytes(),
            ],
        )
    }

    fn seal(
        &self,
        channel: &Channel,
        ek: &EncapsulationKey,
        opening: &Opening,
        nonce: [u8; 16],
        commitment: Bytes32,
    ) -> CreditEnvelope {
        let ek_hash = sha256(&[&ek.to_bytes().0]);
        let eseed = Zeroizing::new(self.encapsulation_seed(channel, &ek_hash, &nonce, opening));
        let (ct, ss) = ek.encapsulate_deterministic(&(*eseed).into());
        Self::finish_credit(channel, &ek_hash, opening, nonce, commitment, ct, ss)
    }

    fn finish_credit(
        channel: &Channel,
        ek_hash: &Bytes32,
        opening: &Opening,
        nonce: [u8; 16],
        commitment: Bytes32,
        ct: Ciphertext,
        ss: x_wing::SharedKey,
    ) -> CreditEnvelope {
        let ss = Zeroizing::new(ss.0);
        let key = Zeroizing::new(channel_key(
            &ss,
            channel,
            ek_hash,
            &ct.0,
            &commitment,
            &nonce,
        ));
        let (pad, salt) = key
            .split_first_chunk::<40>()
            .expect("fixed channel key layout");
        CreditEnvelope {
            commitment,
            ct: ct.0,
            enc: xor(&opening.to_bytes(), pad),
            nonce,
            anchor: credit_anchor(&channel.dst, &commitment, opening, salt),
        }
    }

    pub fn owner_write(
        &self,
        mint: &Bytes32,
        account: &Bytes32,
        incarnation: &[u8; 8],
        expected_seq: u64,
        opening: &Opening,
    ) -> Option<OwnerWrite> {
        let seq = expected_seq.checked_add(1)?;
        let commitment = opening.commitment().to_bytes();
        let pad = self.balance_mask(mint, account, incarnation, seq, &commitment);
        Some(OwnerWrite {
            ae: xor(&opening.to_bytes(), &pad),
            anchor: self.balance_anchor(mint, account, incarnation, seq, opening),
            expected_seq: expected_seq.to_le_bytes(),
        })
    }

    fn balance_mask(
        &self,
        mint: &Bytes32,
        account: &Bytes32,
        incarnation: &[u8; 8],
        seq: u64,
        commitment: &Bytes32,
    ) -> [u8; 40] {
        prf(
            &self.k_ae,
            &AE,
            &[mint, account, incarnation, &seq.to_le_bytes(), commitment],
        )
    }

    pub(crate) fn balance_salt(
        &self,
        mint: &Bytes32,
        account: &Bytes32,
        incarnation: &[u8; 8],
        seq: u64,
    ) -> Bytes32 {
        prf(
            &self.k_salt,
            &ANCHOR_SALT,
            &[mint, account, incarnation, &seq.to_le_bytes()],
        )
    }

    pub fn balance_anchor(
        &self,
        mint: &Bytes32,
        account: &Bytes32,
        incarnation: &[u8; 8],
        seq: u64,
        opening: &Opening,
    ) -> Bytes32 {
        let salt = if seq == 0 {
            [0; 32]
        } else {
            self.balance_salt(mint, account, incarnation, seq)
        };
        sha256(&[
            &ANCHOR,
            mint,
            account,
            incarnation,
            &seq.to_le_bytes(),
            &opening.amount.to_le_bytes(),
            opening.blinding.as_bytes(),
            &salt,
        ])
    }

    pub fn open_balance(
        &self,
        mint: &Bytes32,
        account: &Bytes32,
        incarnation: &[u8; 8],
        seq: u64,
        commitment: &Bytes32,
        ae: &[u8; 40],
    ) -> Option<Opening> {
        if seq == 0 {
            return (*commitment == points::IDENTITY && *ae == [0; 40]).then(|| Opening {
                amount: 0,
                blinding: PedersenOpening::default(),
            });
        }
        let pad = self.balance_mask(mint, account, incarnation, seq, commitment);
        open_masked(ae, &pad, commitment)
    }

    /// Verify the complete owner record from one authenticated snapshot.
    /// This checks internal consistency, not the origin or freshness of the RPC response.
    pub fn recover_balance(
        &self,
        mint: &Bytes32,
        account: &Bytes32,
        state: &crate::wire::AccountState,
    ) -> Option<Opening> {
        if state.flags != 1u32.to_le_bytes() {
            return None;
        }
        let seq = u64::from_le_bytes(state.anchor_seq);
        let opening = self.open_balance(
            mint,
            account,
            &state.incarnation,
            seq,
            &state.available,
            &state.ae,
        )?;
        let expected = self.balance_anchor(mint, account, &state.incarnation, seq, &opening);
        bool::from(expected.ct_eq(&state.anchor)).then_some(opening)
    }
}

pub struct ReceiverKey(DecapsulationKey);

impl ReceiverKey {
    pub fn public_key(&self) -> [u8; RECEIVER_KEY_BYTES] {
        self.0.encapsulation_key().to_bytes().0
    }

    pub fn fingerprint(&self) -> Bytes32 {
        sha256(&[&self.public_key()])
    }

    pub(crate) fn decapsulate_for_audit(&self, ct: &[u8; 1120]) -> Zeroizing<Bytes32> {
        Zeroizing::new(self.0.decapsulate(&Ciphertext::from(*ct)).0)
    }

    pub fn open_credit(&self, channel: &Channel, envelope: &CreditEnvelope) -> Option<Opening> {
        let ss = self.0.decapsulate(&Ciphertext::from(envelope.ct));
        open_credit_with_secret(&ss.0, &self.fingerprint(), channel, envelope)
    }
}

#[derive(Clone, Copy)]
pub struct Channel {
    pub mint: Bytes32,
    pub src: Bytes32,
    pub dst: Bytes32,
    pub version: u32,
}

pub struct Payment<'a> {
    pub channel: &'a Channel,
    pub ek_hash: Bytes32,
    pub receiver_key: &'a [u8; RECEIVER_KEY_BYTES],
    pub available: &'a PedersenCommitment,
    pub amount: u64,
    pub out_counter: u64,
}

impl Payment<'_> {
    fn check_registration(
        &self,
        address: &Bytes32,
        receiver: &crate::wire::MockAccount,
    ) -> Result<(), CreditError> {
        if self.channel.dst != *address
            || self.channel.mint != receiver.mint
            || receiver.state.flags != 1u32.to_le_bytes()
            || self.channel.version.to_le_bytes() != receiver.state.ek_version
            || !bool::from(self.ek_hash.ct_eq(&receiver.state.ek_hash))
        {
            return Err(CreditError::RegistrationMismatch);
        }
        Ok(())
    }
}

#[derive(Clone)]
pub struct CreditEnvelope {
    pub commitment: Bytes32,
    pub ct: [u8; 1120],
    pub enc: [u8; 40],
    pub nonce: [u8; 16],
    pub anchor: Bytes32,
}

pub struct PreparedCredit {
    pub opening: Opening,
    pub envelope: CreditEnvelope,
    pub(crate) rho_pr: Zeroizing<[u8; 64]>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Opening {
    pub amount: u64,
    pub blinding: PedersenOpening,
}

impl Opening {
    pub fn commitment(&self) -> PedersenCommitment {
        Pedersen::with(self.amount, &self.blinding)
    }

    pub fn to_bytes(&self) -> [u8; 40] {
        let mut bytes = [0; 40];
        bytes[..8].copy_from_slice(&self.amount.to_le_bytes());
        bytes[8..].copy_from_slice(self.blinding.as_bytes());
        bytes
    }
}

#[derive(Debug)]
pub enum CreditError {
    Entropy(getrandom::Error),
    /// The separate OS draw for randomized X-Wing failed.
    EncapsulationEntropy(getrandom::Error),
    InvalidReceiverKey,
    /// Local preflight failed against the supplied receiver snapshot.
    RegistrationMismatch,
    IdentityCommitment,
}

pub fn range_context_is_representable(commitments: &[PedersenCommitment]) -> bool {
    commitments
        .iter()
        .all(|commitment| commitment.to_bytes() != points::IDENTITY)
}

fn open_credit_with_secret(
    ss: &Bytes32,
    ek_hash: &Bytes32,
    channel: &Channel,
    envelope: &CreditEnvelope,
) -> Option<Opening> {
    let key = Zeroizing::new(channel_key(
        ss,
        channel,
        ek_hash,
        &envelope.ct,
        &envelope.commitment,
        &envelope.nonce,
    ));
    let (pad, salt) = key
        .split_first_chunk::<40>()
        .expect("fixed channel key layout");
    let opening = open_masked(&envelope.enc, pad, &envelope.commitment)?;
    let expected = credit_anchor(&channel.dst, &envelope.commitment, &opening, salt);
    bool::from(expected.ct_eq(&envelope.anchor)).then_some(opening)
}

pub(crate) fn open_masked(enc: &[u8; 40], pad: &[u8; 40], commitment: &Bytes32) -> Option<Opening> {
    let decoded = Zeroizing::new(xor(enc, pad));
    let (amount, scalar) = decoded.split_first_chunk::<8>()?;
    let opening = Opening {
        amount: u64::from_le_bytes(*amount),
        blinding: PedersenOpening::from_bytes(scalar)?,
    };
    bool::from(opening.commitment().to_bytes().ct_eq(commitment)).then_some(opening)
}

fn credit_anchor(dst: &Bytes32, commitment: &Bytes32, opening: &Opening, salt: &[u8]) -> Bytes32 {
    sha256(&[
        &CREDIT_ANCHOR,
        dst,
        commitment,
        &opening.amount.to_le_bytes(),
        opening.blinding.as_bytes(),
        salt,
    ])
}

fn channel_key(
    ss: &Bytes32,
    channel: &Channel,
    ek_hash: &Bytes32,
    ct: &[u8; 1120],
    commitment: &Bytes32,
    nonce: &[u8; 16],
) -> [u8; 72] {
    let kdf = Kdf::new(Some(b"pedx1/chan"), ss);
    expand(
        &kdf,
        &[
            &channel.mint,
            &channel.src,
            &channel.dst,
            commitment,
            &channel.version.to_le_bytes(),
            nonce,
            ek_hash,
            &sha256(&[ct]),
        ],
    )
}

pub(crate) fn prf<const N: usize>(key: &[u8; 64], domain: &[u8], data: &[&[u8]]) -> [u8; N] {
    let kdf = Kdf::from_prk(key).expect("SHA-512 PRK has 64 bytes");
    let info: Vec<&[u8]> = std::iter::once(domain)
        .chain(data.iter().copied())
        .collect();
    expand(&kdf, &info)
}

fn expand<const N: usize>(kdf: &Kdf, info: &[&[u8]]) -> [u8; N] {
    let mut output = [0; N];
    kdf.expand_multi_info(info, &mut output)
        .expect("fixed PedX KDF output size");
    output
}

fn xor<const N: usize>(left: &[u8; N], right: &[u8; N]) -> [u8; N] {
    std::array::from_fn(|i| left[i] ^ right[i])
}

pub(crate) mod randomized;

#[cfg(test)]
mod negative;
#[cfg(all(test, feature = "quantum-oracle"))]
mod quantum;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod vectors;
