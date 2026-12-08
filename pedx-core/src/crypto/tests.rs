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
fn full_transfer_retries_equal_openings() {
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
    let first = keys.hedge(&payment, &rho, &first_nonce);
    let available = first.commitment();
    payment.available = &available;
    assert_eq!(
        (available - first.commitment()).to_bytes(),
        points::IDENTITY
    );

    let mut nonces = [first_nonce, retry_nonce].into_iter();
    let result = keys
        .encrypt_with_entropy(&payment, |bytes| {
            bytes[..64].copy_from_slice(&rho);
            bytes[64..].copy_from_slice(&nonces.next().expect("one retry"));
            Ok(())
        })
        .unwrap();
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
            *bytes = [0x77; 80];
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
