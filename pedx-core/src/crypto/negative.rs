use super::*;
use crate::journal::{self, Domain};

fn channel() -> Channel {
    Channel {
        mint: [1; 32],
        src: [2; 32],
        dst: [3; 32],
        version: 1,
    }
}

fn opening(amount: u64, scalar: u64) -> Opening {
    Opening {
        amount,
        blinding: PedersenOpening::new(Scalar::from(scalar)),
    }
}

#[test]
fn repeated_rho_does_not_cancel_blindings() {
    let keys = RootKeys::derive(&[3; 64]);
    let channel = channel();
    let ek = keys.receiver_key(channel.version).public_key();
    let available = opening(100, 17).commitment();
    let rho = [0x51; 64];
    let nonce = [0x91; 16];
    let commitments = [13, 25].map(|amount| {
        let payment = Payment {
            channel: &channel,
            receiver_key: &ek,
            ek_hash: sha256(&[&ek]),
            available: &available,
            amount,
            out_counter: 5,
        };
        let credit = if cfg!(feature = "vuln-reused-r") {
            Opening {
                amount,
                blinding: PedersenOpening::new(Scalar::from_bytes_mod_order_wide(&rho)),
            }
        } else {
            keys.hedge(&payment, &rho, &nonce, &[0x63; 64])
        };
        credit.commitment()
    });
    let observed = (commitments[1] - commitments[0]).to_bytes();
    assert_ne!(
        observed,
        points::public_commitment(12).unwrap(),
        "PEDX: repeated rho cancelled the blindings",
    );
}

#[test]
fn complementary_rho_does_not_cancel_blindings() {
    let keys = RootKeys::derive(&[3; 64]);
    let channel = channel();
    let ek = keys.receiver_key(channel.version).public_key();
    let available = opening(100, 17).commitment();
    let payment = Payment {
        channel: &channel,
        receiver_key: &ek,
        ek_hash: sha256(&[&ek]),
        available: &available,
        amount: 13,
        out_counter: 5,
    };
    let rho = [0x51; 64];
    let complement = rho.map(|byte| !byte);
    let nonce = [0x91; 16];
    assert_ne!(
        keys.blinding_mask(&payment, &rho, &nonce, &[0x63; 64]),
        keys.blinding_mask(&payment, &complement, &nonce, &[0x63; 64]),
    );
    let first = keys.hedge(&payment, &rho, &nonce, &[0x63; 64]);
    let second = keys.hedge(&payment, &complement, &nonce, &[0x63; 64]);
    // For this fixed amount, check the equivalent relation on the two opening scalars.
    assert_ne!(
        first.blinding.get_scalar() + second.blinding.get_scalar(),
        Scalar::from_bytes_mod_order_wide(&[0xff; 64]),
    );
}

#[test]
fn blinding_mask_depends_on_rho() {
    let keys = RootKeys::derive(&[3; 64]);
    let channel = channel();
    let ek = keys.receiver_key(channel.version).public_key();
    let available = opening(100, 17).commitment();
    let payment = Payment {
        channel: &channel,
        receiver_key: &ek,
        ek_hash: sha256(&[&ek]),
        available: &available,
        amount: 13,
        out_counter: 5,
    };
    let nonce = [0x91; 16];
    assert_ne!(
        keys.blinding_mask(&payment, &[0x51; 64], &nonce, &[0x63; 64]),
        keys.blinding_mask(&payment, &[0x52; 64], &nonce, &[0x63; 64]),
    );
}

#[test]
fn repeated_nonce_does_not_reuse_kem_ciphertext() {
    let keys = RootKeys::derive(&[4; 64]);
    let channel = channel();
    let receiver = RootKeys::derive(&[7; 64]).receiver_key(channel.version);
    let ek = receiver.0.encapsulation_key();
    let nonce = [0x61; 16];
    let payments = [opening(7, 17), opening(11, 21)];
    let ciphertexts = payments.each_ref().map(|opening| {
        if cfg!(feature = "vuln-nonce-only") {
            let eseed: [u8; 64] = prf(&keys.k_es, &ESEED, &[&nonce]);
            let (ct, _) = ek.encapsulate_deterministic(&eseed.into());
            ct.0
        } else {
            keys.seal(
                &channel,
                ek,
                opening,
                nonce,
                opening.commitment().to_bytes(),
            )
            .ct
        }
    });

    // The historical nonce-only seed repeats the KEM secret. The current
    // channel KDF still separates different commitments even in this control.
    let reused_ss = [0xa1; 32];
    let masks = payments.each_ref().map(|opening| {
        channel_key(
            &reused_ss,
            &channel,
            &[0xb2; 32],
            &[0xc3; 1120],
            &opening.commitment().to_bytes(),
            &nonce,
        )
    });
    assert_ne!(masks[0][..40], masks[1][..40]);
    assert_ne!(
        ciphertexts[0], ciphertexts[1],
        "PEDX: repeated nonce reused the X-Wing ciphertext"
    );
}

#[test]
fn repeated_seq_does_not_reveal_balance_xor() {
    let keys = RootKeys::derive(&[5; 64]);
    let channel = channel();
    let seq = 8u64;
    let incarnation = [0x24; 8];
    let encode = |opening: &Opening| {
        if cfg!(feature = "vuln-ae-no-commitment") {
            let pad = prf(
                &keys.k_ae,
                &AE,
                &[
                    &channel.mint,
                    &channel.src,
                    &incarnation,
                    &seq.to_le_bytes(),
                ],
            );
            xor(&opening.to_bytes(), &pad)
        } else {
            keys.owner_write(&channel.mint, &channel.src, &incarnation, seq - 1, opening)
                .unwrap()
                .ae
        }
    };
    for index in 0..128 {
        let first = opening(31 + 3 * index, 9 + index);
        let second = opening(63 + 4 * index, 11 + index);
        let first_masked = encode(&first);
        let second_masked = encode(&second);
        assert_eq!(first_masked.len(), 40);
        assert_eq!(68 - first_masked.len(), 28);
        let observed = xor(&first_masked, &second_masked);
        assert_ne!(
            observed[..8],
            (first.amount ^ second.amount).to_le_bytes(),
            "PEDX: repeated seq revealed the balance XOR",
        );
        assert_eq!(
            keys.open_balance(
                &channel.mint,
                &channel.src,
                &incarnation,
                seq,
                &first.commitment().to_bytes(),
                &first_masked
            ),
            Some(first),
        );
        assert_eq!(
            keys.open_balance(
                &channel.mint,
                &channel.src,
                &incarnation,
                seq,
                &second.commitment().to_bytes(),
                &second_masked
            ),
            Some(second),
        );
    }
}

#[test]
fn journal_binds_kind_and_source() {
    let channel = channel();
    let incarnation = 4u64.to_le_bytes();
    let rest = [0x47; 32];
    let commitment = opening(19, 29).commitment().to_bytes();
    let digest = Domain::Pending.genesis(&channel.dst, &incarnation, 1);
    let fold = |kind, src: &Bytes32| {
        let meta = if cfg!(feature = "vuln-meta-fields") {
            const TAG: [u8; 11] = tag(b"pedx1/meta");
            sha256(&[&TAG, &incarnation, &rest])
        } else {
            journal::meta(kind, src, &incarnation, &rest)
        };
        Domain::Pending.fold(&digest, &commitment, &meta)
    };
    let original = fold(journal::TRANSFER_KIND, &channel.src);
    let unchanged = [
        original == fold(journal::DEPOSIT_KIND, &channel.src),
        original == fold(journal::TRANSFER_KIND, &[7; 32]),
    ];
    assert_eq!(
        unchanged,
        [false, false],
        "PEDX: journal accepted a changed kind or source"
    );
}

#[test]
fn channel_rejects_changed_commitment_or_recipient() {
    let keys = RootKeys::derive(&[7; 64]);
    let receiver = RootKeys::derive(&[11; 64]).receiver_key(1);
    let channel = channel();
    let opening = opening(83, 5);
    let credit = keys.seal(
        &channel,
        receiver.0.encapsulation_key(),
        &opening,
        [0x46; 16],
        opening.commitment().to_bytes(),
    );
    assert_eq!(receiver.open_credit(&channel, &credit), Some(opening));
    let mut changed = credit.clone();
    changed.commitment = points::public_commitment(83).unwrap();
    assert!(receiver.open_credit(&channel, &changed).is_none());
    assert!(receiver
        .open_credit(
            &Channel {
                dst: [19; 32],
                ..channel
            },
            &credit
        )
        .is_none());
    let mutations: [fn(&mut CreditEnvelope); 4] = [
        |envelope: &mut CreditEnvelope| envelope.ct[0] ^= 1,
        |envelope: &mut CreditEnvelope| envelope.enc[0] ^= 1,
        |envelope: &mut CreditEnvelope| envelope.nonce[0] ^= 1,
        |envelope: &mut CreditEnvelope| envelope.anchor[0] ^= 1,
    ];
    for mutate in mutations {
        let mut changed = credit.clone();
        mutate(&mut changed);
        assert!(receiver.open_credit(&channel, &changed).is_none());
    }
}
