//! Optional recipient-independent view of one transfer opening.
//!
//! The caller authenticates the signed transfer, program, accounts and
//! auditor registration at execution. The program treats these bytes as
//! opaque. A successful transaction alone gives no delivery guarantee.

use crate::{
    crypto::{open_masked, randomized, Opening, ReceiverKey, RECEIVER_KEY_BYTES},
    sha256, tag, wire, Bytes32,
};
use hkdf::{
    hmac::{Hmac, Mac},
    Hkdf,
};
use sha2::{Sha256, Sha512};
use subtle::ConstantTimeEq;
use x_wing::{EncapsulationKey, CIPHERTEXT_SIZE, ENCAPSULATION_RANDOMNESS_SIZE};
use zeroize::Zeroizing;

const CONTEXT: [u8; 20] = tag(b"pedx1/audit/context");
const KEYS: [u8; 17] = tag(b"pedx1/audit/keys");
const MAC: [u8; 16] = tag(b"pedx1/audit/tag");
const END: usize = CIPHERTEXT_SIZE + 40;
pub const AUDIT_BYTES: usize = END + 16;

/// X-Wing ciphertext, masked opening and truncated HMAC, in that order.
pub type Envelope = [u8; AUDIT_BYTES];

/// Bind the extra view to the exact base transfer and registered auditor.
/// Supply the effective registration for this transfer, including its version.
#[derive(Clone, Copy)]
pub struct Context<'a> {
    pub mint: &'a Bytes32,
    pub src: &'a Bytes32,
    pub dst: &'a Bytes32,
    pub transfer: &'a wire::Transfer,
    pub auditor_hash: &'a Bytes32,
    pub auditor_version: u32,
}

#[derive(Debug)]
pub enum AuditError {
    RegistrationMismatch,
    InvalidKey,
    InvalidOpening,
    Entropy(getrandom::Error),
    Authentication,
}

impl Context<'_> {
    fn digest(&self, ct: &[u8; CIPHERTEXT_SIZE]) -> Bytes32 {
        sha256(&[
            &CONTEXT,
            self.mint,
            self.src,
            self.dst,
            bytemuck::bytes_of(self.transfer),
            self.auditor_hash,
            &self.auditor_version.to_le_bytes(),
            ct,
        ])
    }
}

fn keys(ss: &Bytes32, digest: &Bytes32) -> Zeroizing<[u8; 104]> {
    let mut out = Zeroizing::new([0; 104]);
    Hkdf::<Sha512>::new(Some(&KEYS), ss)
        .expand(digest, &mut out[..])
        .expect("fixed audit key length");
    out
}

fn authenticate(key: &[u8], digest: &Bytes32, enc: &[u8]) -> [u8; 16] {
    let mut h = Hmac::<Sha256>::new_from_slice(key).expect("fixed audit MAC key length");
    h.update(&MAC);
    h.update(digest);
    h.update(enc);
    h.finalize().into_bytes()[..16].try_into().unwrap()
}

/// Encrypt a second view for an authenticated auditor. Call only when enabled.
/// Use an independent auditor wallet. Every attempt needs fresh OS entropy.
pub fn seal(
    context: &Context<'_>,
    auditor_key: &[u8; RECEIVER_KEY_BYTES],
    opening: &Opening,
) -> Result<Envelope, AuditError> {
    seal_with_entropy(context, auditor_key, opening, getrandom::fill)
}

fn seal_with_entropy(
    context: &Context<'_>,
    auditor_key: &[u8; RECEIVER_KEY_BYTES],
    opening: &Opening,
    fill: impl FnOnce(&mut [u8]) -> Result<(), getrandom::Error>,
) -> Result<Envelope, AuditError> {
    if !bool::from(sha256(&[auditor_key]).ct_eq(context.auditor_hash)) {
        return Err(AuditError::RegistrationMismatch);
    }
    let ek =
        EncapsulationKey::try_from(auditor_key.as_slice()).map_err(|_| AuditError::InvalidKey)?;
    if !bool::from(
        opening
            .commitment()
            .to_bytes()
            .ct_eq(&context.transfer.commitment),
    ) {
        return Err(AuditError::InvalidOpening);
    }
    let mut draw = Zeroizing::new([0; ENCAPSULATION_RANDOMNESS_SIZE]);
    fill(&mut draw[..]).map_err(AuditError::Entropy)?;
    let (ct, ss) = randomized::encapsulate(&ek, &draw[..]);
    let ss = Zeroizing::new(ss.0);
    let digest = context.digest(&ct.0);
    let material = keys(&ss, &digest);
    let mut result = [0; AUDIT_BYTES];
    result[..CIPHERTEXT_SIZE].copy_from_slice(&ct.0);
    let plain = Zeroizing::new(opening.to_bytes());
    for (i, value) in plain.iter().enumerate() {
        result[CIPHERTEXT_SIZE + i] = value ^ material[i];
    }
    let mac = authenticate(&material[40..], &digest, &result[CIPHERTEXT_SIZE..END]);
    result[END..].copy_from_slice(&mac);
    Ok(result)
}

/// Verify the extra view and recover the opening of the signed credit commitment.
/// This is a local check. Authenticate the transaction and its success separately.
pub fn open(
    context: &Context<'_>,
    auditor: &ReceiverKey,
    envelope: &Envelope,
) -> Result<Opening, AuditError> {
    if !bool::from(auditor.fingerprint().ct_eq(context.auditor_hash)) {
        return Err(AuditError::RegistrationMismatch);
    }
    let (ct, tail) = envelope.split_first_chunk::<CIPHERTEXT_SIZE>().unwrap();
    let (enc, mac) = tail.split_first_chunk::<40>().unwrap();
    let ss = auditor.decapsulate_for_audit(ct);
    let digest = context.digest(ct);
    let material = keys(&ss, &digest);
    let expected = authenticate(&material[40..], &digest, enc);
    if !bool::from(expected.as_slice().ct_eq(mac)) {
        return Err(AuditError::Authentication);
    }
    open_masked(
        enc,
        material[..40].try_into().unwrap(),
        &context.transfer.commitment,
    )
    .ok_or(AuditError::InvalidOpening)
}

#[cfg(test)]
mod tests;
