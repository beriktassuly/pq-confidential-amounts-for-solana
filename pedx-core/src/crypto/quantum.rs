use super::*;
use curve25519_dalek::ristretto::RistrettoPoint;
use shake::{ExtendableOutput, Shake256, Update, XofReader};
use std::collections::HashMap;
use x25519_dalek::{PublicKey, StaticSecret};

const TRIALS: usize = 10_000;
const CANDIDATES: [[u64; 2]; 2] = [[11, 29], [17, 23]];
const FIXTURE: [u8; 19] = tag(b"pedx1/test-quantum");

struct Oracle {
    h: Scalar,
    registry: HashMap<Bytes32, Scalar>,
}

impl Oracle {
    fn new() -> Self {
        Self {
            h: Scalar::from(19u64),
            registry: HashMap::new(),
        }
    }

    fn commitment(&mut self, opening: &Opening) -> Bytes32 {
        let log = Scalar::from(opening.amount) + self.h * opening.blinding.get_scalar();
        let point = RistrettoPoint::mul_base(&log).compress().to_bytes();
        self.registry.insert(point, log);
        point
    }

    fn dlog(&self, point: &Bytes32) -> Scalar {
        self.registry[point]
    }

    fn alternate_blinding(&self, point: &Bytes32, candidate: u64) -> Scalar {
        (self.dlog(point) - Scalar::from(candidate)) * self.h.invert()
    }
}

struct PublicTransfer {
    credit: CreditEnvelope,
    balance: Bytes32,
    seq: u64,
    ae: [u8; 40],
    anchor: Bytes32,
    executed: bool,
    x25519_ephemeral: Bytes32,
}

fn x25519_static(seed: &Bytes32) -> Bytes32 {
    let mut shake = Shake256::default();
    shake.update(seed);
    let mut expanded = Zeroizing::new([0; 96]);
    shake.finalize_xof().read(expanded.as_mut());
    expanded[64..].try_into().unwrap()
}

fn opening(amount: u64, blinding: Scalar) -> Opening {
    Opening {
        amount,
        blinding: PedersenOpening::new(blinding),
    }
}

fn guess(
    oracle: &Oracle,
    channel: &Channel,
    start: &Bytes32,
    receiver_x25519: &Bytes32,
    transfers: &[PublicTransfer; 2],
) -> usize {
    // Both candidate sequences are consistent with every commitment's log.
    let starting_amount = 100;
    for candidate in CANDIDATES {
        let mut remaining = starting_amount;
        let mut scalar = oracle.alternate_blinding(start, starting_amount);
        for (i, event) in transfers.iter().enumerate() {
            let credit = oracle.alternate_blinding(&event.credit.commitment, candidate[i]);
            remaining -= candidate[i];
            scalar -= credit;
            assert_eq!(
                oracle.dlog(&event.balance),
                Scalar::from(remaining) + scalar * oracle.h
            );
        }
    }

    // Tie-break using a public-transcript distinguisher with the supplied logs
    // and compromised X25519 secrets. This checks this model and distinguisher.
    let mut digest = sha256(&[
        &channel.mint,
        &channel.src,
        &channel.dst,
        &channel.version.to_le_bytes(),
        start,
        oracle.dlog(start).as_bytes(),
        receiver_x25519,
    ]);
    for event in transfers {
        let item = &event.credit;
        digest = sha256(&[
            &digest,
            &item.commitment,
            &item.ct,
            &item.enc,
            &item.nonce,
            &item.anchor,
            &event.balance,
            &event.seq.to_le_bytes(),
            &event.ae,
            &event.anchor,
            &[u8::from(event.executed)],
            &event.x25519_ephemeral,
            oracle.dlog(&item.commitment).as_bytes(),
            oracle.dlog(&event.balance).as_bytes(),
        ]);
    }
    usize::from(digest[0] & 1)
}

#[test]
fn equal_public_flows_with_disclosed_logs_and_x25519() {
    let keys = RootKeys::derive(&[0x31; 64]);
    let receiver_keys = RootKeys::derive(&[0x42; 64]);
    let channel = Channel {
        mint: [0x11; 32],
        src: [0x22; 32],
        dst: [0x33; 32],
        version: 1,
    };
    let receiver = receiver_keys.receiver_key(channel.version);
    let receiver_x25519 = x25519_static(&receiver_keys.receiver_seed(channel.version));
    let ek = receiver.0.encapsulation_key();
    let ek_hash = receiver.fingerprint();
    let incarnation = [0x24; 8];
    assert_eq!(
        PublicKey::from(&StaticSecret::from(receiver_x25519)).as_bytes(),
        &receiver.public_key()[1184..]
    );

    let mut score = 0;
    for trial in 0..TRIALS {
        let entropy: [u8; 225] = prf(&[0x79; 64], &FIXTURE, &[&(trial as u64).to_le_bytes()]);
        let hidden = usize::from(entropy[0] & 1);
        let mut oracle = Oracle::new();
        let initial = Scalar::from_bytes_mod_order_wide(entropy[1..65].try_into().unwrap());
        let start = oracle.commitment(&opening(100, initial));
        let mut available = 100;
        let mut available_r = initial;
        let transfers = std::array::from_fn(|i| {
            let amount = CANDIDATES[hidden][i];
            let start = 65 + i * 80;
            let r =
                Scalar::from_bytes_mod_order_wide(entropy[start..start + 64].try_into().unwrap());
            let nonce = entropy[start + 64..start + 80].try_into().unwrap();
            let credit_opening = opening(amount, r);
            let commitment = oracle.commitment(&credit_opening);
            let eseed = keys.encapsulation_seed(&channel, &ek_hash, &nonce, &credit_opening);
            let credit = keys.seal(&channel, ek, &credit_opening, nonce, commitment);
            let x25519_ephemeral: Bytes32 = eseed[32..].try_into().unwrap();
            assert_eq!(
                PublicKey::from(&StaticSecret::from(x25519_ephemeral)).as_bytes(),
                &credit.ct[1088..],
            );
            available -= amount;
            available_r -= r;
            let balance_opening = opening(available, available_r);
            let balance = oracle.commitment(&balance_opening);
            let seq = i as u64 + 1;
            let pad = keys.balance_mask(&channel.mint, &channel.src, &incarnation, seq, &balance);
            let ae = xor(&balance_opening.to_bytes(), &pad);
            let anchor = keys.balance_anchor(
                &channel.mint,
                &channel.src,
                &incarnation,
                seq,
                &balance_opening,
            );
            PublicTransfer {
                credit,
                balance,
                seq,
                ae,
                anchor,
                executed: i == 0,
                x25519_ephemeral,
            }
        });
        score +=
            usize::from(guess(&oracle, &channel, &start, &receiver_x25519, &transfers) == hidden);
    }
    println!("quantum model: {score}/{TRIALS} correct guesses");
    assert!(
        (4850..=5150).contains(&score),
        "{score} guesses outside ±3σ"
    );
}

#[test]
fn compromised_x25519_without_ml_kem_cannot_open_credit() {
    let sender = RootKeys::derive(&[5; 64]);
    let receiver_keys = RootKeys::derive(&[6; 64]);
    let channel = Channel {
        mint: [1; 32],
        src: [2; 32],
        dst: [3; 32],
        version: 7,
    };
    let authentic = receiver_keys.receiver_key(channel.version);
    let other = RootKeys::derive(&[8; 64]).receiver_key(channel.version);
    let honest_ek = authentic.public_key();
    let known_static =
        StaticSecret::from(x25519_static(&receiver_keys.receiver_seed(channel.version)));
    let honest_x = PublicKey::from(&known_static);
    assert_eq!(honest_x.as_bytes(), &honest_ek[1184..]);

    let nonce = [0x44; 16];
    let opening = opening(100, Scalar::from(9u64));
    let commitment = opening.commitment().to_bytes();
    let credit = sender.seal(
        &channel,
        authentic.0.encapsulation_key(),
        &opening,
        nonce,
        commitment,
    );
    assert_eq!(
        authentic.open_credit(&channel, &credit),
        Some(opening.clone())
    );

    let eseed = sender.encapsulation_seed(&channel, &authentic.fingerprint(), &nonce, &opening);
    let known_ephemeral: Bytes32 = eseed[32..].try_into().unwrap();
    let attacker_eph = StaticSecret::from(known_ephemeral);
    let eph_x = PublicKey::from(&attacker_eph);
    assert_eq!(eph_x.as_bytes(), &credit.ct[1088..]);
    assert_eq!(
        attacker_eph.diffie_hellman(&honest_x).as_bytes(),
        known_static.diffie_hellman(&eph_x).as_bytes(),
    );

    // Keep the authentic public and ciphertext X25519 components. The candidate
    // ML-KEM secret comes from an independent encapsulation with another key.
    // The stock X-Wing API supplies the combiner in both paths.
    let mut hybrid_ek = other.public_key();
    hybrid_ek[1184..].copy_from_slice(honest_x.as_bytes());
    let mut alternative = [0x27; 64];
    alternative[32..].copy_from_slice(&known_ephemeral);
    let candidate = EncapsulationKey::try_from(hybrid_ek.as_slice()).unwrap();
    let (candidate_ct, candidate_ss) = candidate.encapsulate_deterministic(&alternative.into());
    assert_eq!(candidate_ct.0[1088..], credit.ct[1088..]);
    assert_ne!(candidate_ct.0[..1088], credit.ct[..1088]);
    assert_ne!(
        candidate_ss,
        authentic.0.decapsulate(&Ciphertext::from(credit.ct))
    );
    assert!(
        open_credit_with_secret(&candidate_ss.0, &authentic.fingerprint(), &channel, &credit)
            .is_none()
    );
}
