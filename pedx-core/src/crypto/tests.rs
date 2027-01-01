use super::*;

fn test_channel() -> Channel {
    Channel {
        mint: [0x11; 32],
        src: [0x22; 32],
        dst: [0x33; 32],
        version: 7,
    }
}

fn test_opening(amount: u64, scalar: u64) -> Opening {
    Opening {
        amount,
        blinding: PedersenOpening::new(Scalar::from(scalar)),
    }
}

#[test]
fn identity_ends_one_attempt_and_a_retry_draws_a_new_tuple() {
    let keys = RootKeys::derive(&[7; 64]);
    let channel = test_channel();
    let receiver = RootKeys::derive(&[8; 64]).receiver_key(channel.version);
    let receiver_key = receiver.public_key();
    let before = test_opening(200, 9).commitment();
    let first_nonce = [0x55; 16];
    let retry_nonce = [0x56; 16];
    let rho = [0x44; 64];
    let mut payment = Payment {
        channel: &channel,
        receiver_key: &receiver_key,
        ek_hash: sha256(&[&receiver_key]),
        available: &before,
        amount: 200,
        out_counter: 5,
    };
    let first = keys.hedge(&payment, &rho, &first_nonce, &[0x63; 64]);
    let available = first.commitment();
    payment.available = &available;
    assert_eq!(
        (available - first.commitment()).to_bytes(),
        points::IDENTITY
    );

    let attempt = |nonce: &[u8; 16]| {
        keys.encrypt_with_entropy(&payment, |bytes| {
            bytes[..64].copy_from_slice(&rho);
            bytes[64..80].copy_from_slice(nonce);
            bytes[80..].fill(0x63);
            Ok(())
        })
    };
    assert!(matches!(
        attempt(&first_nonce),
        Err(CreditError::IdentityCommitment)
    ));
    let result = attempt(&retry_nonce).unwrap();
    assert_eq!(result.envelope.nonce, retry_nonce);
    assert_ne!(result.opening.blinding, first.blinding);
    assert!(range_context_is_representable(&[
        available - result.opening.commitment(),
        result.opening.commitment(),
    ]));
    assert_eq!(
        receiver.open_credit(&channel, &result.envelope),
        Some(result.opening)
    );
}

#[test]
fn transfer_uses_one_tuple_for_credit_and_proof() {
    use bytemuck::bytes_of;
    use solana_zk_sdk::zk_elgamal_proof_program::VerifyZkProof;
    use solana_zk_sdk_pod::range_proof::PodRangeProofU128;

    let keys = RootKeys::derive(&[7; 64]);
    let channel = test_channel();
    let receiver = RootKeys::derive(&[8; 64]).receiver_key(channel.version);
    let available = test_opening(100, 11);
    let payment = Payment {
        channel: &channel,
        receiver_key: &receiver.public_key(),
        ek_hash: receiver.fingerprint(),
        available: &available.commitment(),
        amount: 7,
        out_counter: 1,
    };
    let attempt = |draw: [u8; 144]| {
        keys.encrypt_with_entropy(&payment, |bytes| {
            *bytes = draw;
            Ok(())
        })
        .unwrap()
    };
    let draw = [0x37; 144];
    let first = attempt(draw);
    let repeat = attempt(draw);
    assert_eq!(first.opening, repeat.opening);
    assert_eq!(first.envelope.commitment, repeat.envelope.commitment);
    assert_eq!(first.envelope.nonce, repeat.envelope.nonce);
    assert_eq!(first.envelope.ct, repeat.envelope.ct);
    assert_eq!(first.envelope.enc, repeat.envelope.enc);
    assert_eq!(first.envelope.anchor, repeat.envelope.anchor);
    for i in [0, 63, 64, 79, 80, 143] {
        let mut changed = draw;
        changed[i] ^= 1;
        let other = attempt(changed);
        assert_ne!(other.opening.blinding, first.opening.blinding);
        assert_ne!(other.envelope.commitment, first.envelope.commitment);
        assert_eq!(
            receiver.open_credit(&channel, &other.envelope),
            Some(other.opening)
        );
    }
    let remaining = Opening {
        amount: available.amount - payment.amount,
        blinding: &available.blinding - &first.opening.blinding,
    };
    let proof = keys.prove_transfer(&remaining, &first).unwrap();
    proof.verify_proof().unwrap();
    let entries = [(&remaining, 64), (&first.opening, 64)];
    let (_, expected, _): (_, PodRangeProofU128, _) = keys
        .prove_range_with_entropy(&entries, 128, draw[80..].try_into().unwrap())
        .unwrap();
    assert_eq!(bytes_of(&proof.proof), bytes_of(&expected));
}

#[test]
fn credit_and_owner_opening_round_trip() {
    let keys = RootKeys::derive(&[7; 64]);
    let receiver_keys = RootKeys::derive(&[8; 64]);
    let channel = test_channel();
    let receiver = receiver_keys.receiver_key(channel.version);
    let available = test_opening(200, 9).commitment();
    let payment = Payment {
        channel: &channel,
        receiver_key: &receiver.public_key(),
        ek_hash: receiver.fingerprint(),
        available: &available,
        amount: 7,
        out_counter: 1,
    };
    let credit = keys
        .encrypt_with_entropy(&payment, |bytes| {
            bytes.fill(0x77);
            Ok(())
        })
        .unwrap();
    assert_eq!(
        receiver.open_credit(&channel, &credit.envelope),
        Some(credit.opening.clone())
    );
    assert!(receiver_keys
        .receiver_key(channel.version + 1)
        .open_credit(&channel, &credit.envelope)
        .is_none());
    assert_ne!(
        receiver.fingerprint(),
        receiver_keys
            .receiver_key(channel.version + 1)
            .fingerprint()
    );

    let incarnation = [0x66; 8];
    let write = keys
        .owner_write(
            &channel.mint,
            &channel.dst,
            &incarnation,
            8,
            &credit.opening,
        )
        .unwrap();
    let opened = keys
        .open_balance(
            &channel.mint,
            &channel.dst,
            &incarnation,
            9,
            &credit.envelope.commitment,
            &write.ae,
        )
        .unwrap();
    assert_eq!(opened, credit.opening);
    assert_eq!(
        write.anchor,
        keys.balance_anchor(&channel.mint, &channel.dst, &incarnation, 9, &opened)
    );
    // The record of another incarnation of the same address does not open.
    assert!(keys
        .open_balance(
            &channel.mint,
            &channel.dst,
            &[0x67; 8],
            9,
            &credit.envelope.commitment,
            &write.ae,
        )
        .is_none());
}

#[test]
fn coins_and_channel_key_bind_receiver_key_version_and_ciphertext() {
    let keys = RootKeys::derive(&[7; 64]);
    let channel = test_channel();
    let opening = test_opening(7, 9);
    let commitment = opening.commitment().to_bytes();
    let nonce = [0x55; 16];
    let (ek_hash, ct) = ([0xb2; 32], [0xc3; 1120]);

    let eseed = keys.encapsulation_seed(&channel, &ek_hash, &nonce, &opening);
    let next_version = Channel {
        version: channel.version + 1,
        ..channel
    };
    assert_ne!(
        eseed,
        keys.encapsulation_seed(&channel, &[0xb3; 32], &nonce, &opening)
    );
    assert_ne!(
        eseed,
        keys.encapsulation_seed(&next_version, &ek_hash, &nonce, &opening)
    );

    let ss = [0xa1; 32];
    let key = channel_key(&ss, &channel, &ek_hash, &ct, &commitment, &nonce);
    let mut other_ct = ct;
    other_ct[1119] ^= 1;
    assert_ne!(
        key,
        channel_key(&ss, &channel, &[0xb3; 32], &ct, &commitment, &nonce)
    );
    assert_ne!(
        key,
        channel_key(&ss, &channel, &ek_hash, &other_ct, &commitment, &nonce)
    );
}

#[test]
fn rejects_receiver_key_with_a_different_fingerprint() {
    let keys = RootKeys::derive(&[1; 64]);
    let channel = Channel {
        mint: [0x11; 32],
        src: [0x22; 32],
        dst: [0x33; 32],
        version: 1,
    };
    let receiver_key = keys.receiver_key(channel.version).public_key();
    let ek_hash = RootKeys::derive(&[2; 64])
        .receiver_key(channel.version)
        .fingerprint();
    let payment = Payment {
        channel: &channel,
        receiver_key: &receiver_key,
        ek_hash,
        available: &test_opening(100, 9).commitment(),
        amount: 7,
        out_counter: 1,
    };
    assert!(matches!(
        keys.encrypt_with_entropy(&payment, |_| panic!("unexpected entropy draw")),
        Err(CreditError::InvalidReceiverKey)
    ));
}

fn registration(channel: &Channel, hash: Bytes32) -> crate::wire::MockAccount {
    use bytemuck::Zeroable;
    let mut account = crate::wire::MockAccount::zeroed();
    account.mint = channel.mint;
    account.state.flags = 1u32.to_le_bytes();
    account.state.ek_version = channel.version.to_le_bytes();
    account.state.ek_hash = hash;
    account
}

#[test]
fn randomized_preflight_and_failures_never_fall_back() {
    let sender = RootKeys::derive(&[11; 64]);
    let channel = test_channel();
    let receiver = RootKeys::derive(&[12; 64]).receiver_key(channel.version);
    let snapshot = registration(&channel, receiver.fingerprint());
    let mut payment = Payment {
        channel: &channel,
        receiver_key: &receiver.public_key(),
        ek_hash: receiver.fingerprint(),
        available: &test_opening(21, 9).commitment(),
        amount: 5,
        out_counter: 3,
    };
    let no_draw = |_: &mut [u8]| panic!("unexpected draw");
    assert!(matches!(
        sender.randomized_with_entropy(&payment, &[0; 32], &snapshot, no_draw, no_draw),
        Err(CreditError::RegistrationMismatch)
    ));
    let malformed = Payment {
        receiver_key: &[0xff; RECEIVER_KEY_BYTES],
        ek_hash: sha256(&[&[0xff; RECEIVER_KEY_BYTES]]),
        ..payment
    };
    assert!(matches!(
        sender.randomized_with_entropy(
            &malformed,
            &channel.dst,
            &registration(&channel, malformed.ek_hash),
            no_draw,
            no_draw,
        ),
        Err(CreditError::InvalidReceiverKey)
    ));
    let mut calls = Vec::new();
    let fail = |bytes: &mut [u8]| {
        bytes[0] = 1;
        Err(getrandom::Error::UNSUPPORTED)
    };
    assert!(matches!(
        sender.randomized_with_entropy(&payment, &channel.dst, &snapshot, fail, no_draw),
        Err(CreditError::Entropy(_))
    ));
    let draw = |bytes: &mut [u8]| {
        assert_eq!(bytes.len(), 144);
        bytes.fill(17);
        Ok(())
    };
    assert!(matches!(
        sender.randomized_with_entropy(&payment, &channel.dst, &snapshot, draw, |bytes| {
            calls.push(bytes.len());
            fail(bytes)
        }),
        Err(CreditError::EncapsulationEntropy(_))
    ));
    assert_eq!(calls, [64]);
    let credit = sender.hedge(&payment, &[17; 64], &[17; 16], &[17; 64]);
    let available = credit.commitment();
    payment.available = &available;
    assert!(matches!(
        sender.randomized_with_entropy(&payment, &channel.dst, &snapshot, draw, no_draw),
        Err(CreditError::IdentityCommitment)
    ));
}

#[test]
fn randomized_uses_separate_coins_and_the_same_credit_format() {
    let sender = RootKeys::derive(&[11; 64]);
    let channel = test_channel();
    let receiver = RootKeys::derive(&[12; 64]).receiver_key(channel.version);
    let snapshot = registration(&channel, receiver.fingerprint());
    let payment = Payment {
        channel: &channel,
        receiver_key: &receiver.public_key(),
        ek_hash: receiver.fingerprint(),
        available: &test_opening(21, 9).commitment(),
        amount: 5,
        out_counter: 3,
    };
    let draw = |bytes: &mut [u8]| {
        assert_eq!(bytes.len(), 144);
        bytes.fill(17);
        Ok(())
    };
    let attempt = |coins: &[u8; 64]| {
        sender
            .randomized_with_entropy(&payment, &channel.dst, &snapshot, draw, |bytes| {
                bytes.copy_from_slice(coins);
                Ok(())
            })
            .unwrap()
    };
    let a = attempt(&[1; 64]);
    let mut coins = [1; 64];
    coins[0] ^= 1;
    let b = attempt(&coins);
    coins[61] ^= 1;
    let c = attempt(&coins);
    let public = sender
        .encrypt_registered_credit_randomized(&payment, &channel.dst, &snapshot)
        .unwrap();
    for credit in [&a, &b, &c, &public] {
        assert_eq!(credit.envelope.ct.len(), 1120);
        assert_eq!(
            receiver.open_credit(&channel, &credit.envelope).as_ref(),
            Some(&credit.opening)
        );
        let mut damaged = credit.envelope.clone();
        damaged.anchor[0] ^= 1;
        assert!(receiver.open_credit(&channel, &damaged).is_none());
    }
    assert_eq!(a.opening, b.opening);
    assert_eq!(a.envelope.nonce, b.envelope.nonce);
    assert_ne!(a.envelope.ct[..1088], b.envelope.ct[..1088]);
    assert_eq!(a.envelope.ct[1088..], b.envelope.ct[1088..]);
    assert_eq!(b.envelope.ct[..1088], c.envelope.ct[..1088]);
    assert_ne!(b.envelope.ct[1088..], c.envelope.ct[1088..]);
    assert_ne!(a.envelope.enc, b.envelope.enc);
    assert_ne!(b.envelope.anchor, c.envelope.anchor);
    // Replay public test coins through the RNG API to check the full wire image.
    let old = sender
        .registered_with_entropy(&payment, &channel.dst, &snapshot, |bytes| {
            bytes.fill(17);
            Ok(())
        })
        .unwrap();
    let matching = attempt(&sender.encapsulation_seed(
        &channel,
        &payment.ek_hash,
        &old.envelope.nonce,
        &old.opening,
    ));
    assert_eq!(old.opening, matching.opening);
    assert_eq!(old.envelope.ct, matching.envelope.ct);
    assert_eq!(old.envelope.enc, matching.envelope.enc);
    assert_eq!(old.envelope.commitment, matching.envelope.commitment);
    assert_eq!(old.envelope.nonce, matching.envelope.nonce);
    assert_eq!(old.envelope.anchor, matching.envelope.anchor);
}

#[test]
fn registration_key_and_encoding_checks_precede_entropy() {
    let sender = RootKeys::derive(&[11; 64]);
    let channel = test_channel();
    let receiver = RootKeys::derive(&[12; 64]).receiver_key(channel.version);
    let snapshot = registration(&channel, receiver.fingerprint());
    let key = receiver.public_key();
    let mut payment = Payment {
        channel: &channel,
        receiver_key: &key,
        ek_hash: receiver.fingerprint(),
        available: &test_opening(21, 9).commitment(),
        amount: 5,
        out_counter: 3,
    };
    let no_draw = |_: &mut [u8; 144]| panic!("preflight consumed entropy");
    for i in 0..5 {
        let mut address = channel.dst;
        let mut state = snapshot;
        match i {
            0 => address[31] ^= 1,
            1 => state.mint[31] ^= 1,
            2 => state.state.flags[0] = 0,
            3 => state.state.ek_version[3] ^= 1,
            _ => state.state.ek_hash[31] ^= 1,
        }
        assert!(matches!(
            sender.registered_with_entropy(&payment, &address, &state, no_draw),
            Err(CreditError::RegistrationMismatch)
        ));
    }
    // A substituted but parseable key can match its own supplied digest.
    let other = sender.receiver_key(channel.version);
    let other_key = other.public_key();
    payment.receiver_key = &other_key;
    payment.ek_hash = other.fingerprint();
    assert!(matches!(
        sender.registered_with_entropy(&payment, &channel.dst, &snapshot, no_draw),
        Err(CreditError::RegistrationMismatch)
    ));
    // Now the supplied digest is authentic, but the supplied bytes are wrong.
    payment.ek_hash = receiver.fingerprint();
    assert!(matches!(
        sender.registered_with_entropy(&payment, &channel.dst, &snapshot, no_draw),
        Err(CreditError::InvalidReceiverKey)
    ));
    // Even a digest match cannot skip key parsing.
    payment.receiver_key = &[0xff; RECEIVER_KEY_BYTES];
    payment.ek_hash = sha256(&[payment.receiver_key]);
    let malformed = registration(&channel, payment.ek_hash);
    assert!(matches!(
        sender.registered_with_entropy(&payment, &channel.dst, &malformed, no_draw),
        Err(CreditError::InvalidReceiverKey)
    ));
    payment.receiver_key = &key;
    payment.ek_hash = receiver.fingerprint();
    let mut calls = 0;
    assert!(matches!(
        sender.registered_with_entropy(&payment, &channel.dst, &snapshot, |_| {
            calls += 1;
            Err(CreditError::Entropy(getrandom::Error::UNSUPPORTED))
        }),
        Err(CreditError::Entropy(_))
    ));
    assert_eq!(calls, 1);
    let mut stale = snapshot;
    stale.state.ek_version = (channel.version + 1).to_le_bytes();
    assert!(matches!(
        sender.encrypt_registered_credit(&payment, &channel.dst, &stale),
        Err(CreditError::RegistrationMismatch)
    ));
    let credit = sender
        .encrypt_registered_credit(&payment, &channel.dst, &snapshot)
        .unwrap();
    assert_eq!(
        receiver.open_credit(&channel, &credit.envelope),
        Some(credit.opening)
    );
}
