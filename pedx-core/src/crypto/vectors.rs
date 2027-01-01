use super::*;
use crate::journal::{self, Domain, HashLog};
use std::fmt::Write;

fn field<const N: usize>(line: &str, name: &str) -> [u8; N] {
    let (label, encoded) = line.split_once(' ').unwrap();
    assert_eq!(label, name);
    let mut bytes = [0; N];
    hex::decode_to_slice(encoded, &mut bytes).unwrap();
    bytes
}

#[test]
fn official_x_wing_draft_11_vectors() {
    let lines: Vec<_> = include_str!("../../vectors/x-wing-draft-11.txt")
        .lines()
        .filter(|line| !line.is_empty())
        .collect();
    assert_eq!(lines.len(), 3 * 5);
    for vector in lines.chunks_exact(5) {
        let dk = DecapsulationKey::from(field::<32>(vector[0], "seed"));
        let eseed = field::<64>(vector[1], "eseed");
        let ek = dk.encapsulation_key();
        assert_eq!(ek.to_bytes().0, field::<1216>(vector[2], "ek"));
        let (ct, ss) = ek.encapsulate_deterministic(&eseed.into());
        let (fresh_ct, fresh_ss) = randomized::from_bytes_for_test(ek, &eseed);
        assert_eq!((fresh_ct, fresh_ss), (ct, ss));
        assert_eq!(ct.0, field::<1120>(vector[3], "ct"));
        assert_eq!(ss.0, field::<32>(vector[4], "ss"));
        assert_eq!(dk.decapsulate(&ct), ss);
    }
}

#[test]
#[allow(deprecated)]
fn official_ml_kem_768_keygen_vectors() {
    use ml_kem::{ml_kem_768::DecapsulationKey, ExpandedKeyEncoding};
    let lines: Vec<_> = include_str!("../../vectors/ml-kem-768-keygen.txt")
        .lines()
        .filter(|line| !line.is_empty())
        .collect();
    assert_eq!(lines.len(), 3 * 5);
    for vector in lines.chunks_exact(5) {
        let mut seed = [0; 64];
        seed[..32].copy_from_slice(&field::<32>(vector[1], "d"));
        seed[32..].copy_from_slice(&field::<32>(vector[2], "z"));
        let dk = DecapsulationKey::from_seed(seed.into());
        assert_eq!(
            dk.encapsulation_key().to_bytes().0,
            field::<1184>(vector[3], "ek"),
            "{}",
            vector[0]
        );
        assert_eq!(
            dk.to_expanded_bytes().0,
            field::<2400>(vector[4], "dk"),
            "{}",
            vector[0]
        );
    }
}

#[test]
#[allow(deprecated)]
fn official_ml_kem_768_encapsulation_vectors() {
    use ml_kem::{
        ml_kem_768::{DecapsulationKey, EncapsulationKey},
        ExpandedKeyEncoding,
    };
    let lines: Vec<_> = include_str!("../../vectors/ml-kem-768-encap.txt")
        .lines()
        .filter(|line| !line.is_empty())
        .collect();
    assert_eq!(lines.len(), 3 * 6);
    for vector in lines.chunks_exact(6) {
        let ek = EncapsulationKey::new(&field::<1184>(vector[1], "ek").into()).unwrap();
        let dk =
            DecapsulationKey::from_expanded_bytes(&field::<2400>(vector[2], "dk").into()).unwrap();
        let coins = field::<32>(vector[3], "m");
        let (ct, ss) = ek.encapsulate_deterministic(&coins.into());
        let (fresh_ct, fresh_ss) = randomized::from_bytes_for_test(&ek, &coins);
        assert_eq!((fresh_ct, fresh_ss), (ct, ss));
        assert_eq!(ct.0, field::<1088>(vector[4], "c"), "{}", vector[0]);
        assert_eq!(ss.0, field::<32>(vector[5], "k"), "{}", vector[0]);
        assert_eq!(dk.decapsulate(&ct), ss, "{}", vector[0]);
    }
}

#[test]
fn pedx_protocol_vector() {
    let vectors = make_pedx_vectors();
    let expected = include_str!("../../vectors/pedx-protocol.txt");
    assert_eq!(vectors, expected);
}

fn make_pedx_vectors() -> String {
    let keys = RootKeys::derive(&std::array::from_fn(|i| i as u8));
    let channel = Channel {
        mint: [0x11; 32],
        src: [0x22; 32],
        dst: [0x33; 32],
        version: 7,
    };
    let rho = [0x44; 64];
    let nonce = [0x55; 16];
    let transfer_entropy = [0x66; 64];
    let rx = keys.receiver_key(channel.version);
    let ek = rx.public_key();
    let available = Pedersen::with(101u64, &PedersenOpening::new(Scalar::from(1001u64)));
    let payment = Payment {
        channel: &channel,
        receiver_key: &ek,
        ek_hash: rx.fingerprint(),
        available: &available,
        amount: 67,
        out_counter: 5,
    };
    let mut receiver = <crate::wire::MockAccount as bytemuck::Zeroable>::zeroed();
    receiver.mint = channel.mint;
    receiver.state.flags = 1u32.to_le_bytes();
    receiver.state.ek_version = 7u32.to_le_bytes();
    receiver.state.ek_hash = rx.fingerprint();
    let prepared = keys
        .registered_with_entropy(&payment, &channel.dst, &receiver, |bytes| {
            bytes[..64].copy_from_slice(&rho);
            bytes[64..80].copy_from_slice(&nonce);
            bytes[80..].copy_from_slice(&transfer_entropy);
            Ok(())
        })
        .unwrap();
    let r_mask = keys.blinding_mask(&payment, &rho, &nonce, &transfer_entropy);
    let remainder = Opening {
        amount: 101 - payment.amount,
        blinding: &PedersenOpening::new(Scalar::from(1001u64)) - &prepared.opening.blinding,
    };
    let entries = [(&remainder, 64), (&prepared.opening, 64)];
    let context = crate::prover::proof_context(&entries, 128).unwrap();
    let statement = crate::prover::prover_statement(bytemuck::cast_ref(&context), &entries);
    let transfer_scalars = [0, 1, 259]
        .map(|i| crate::prover::prover_scalar(keys.prover_key(), &statement, &prepared.rho_pr, i));
    let credit = prepared.envelope;
    let opening = prepared.opening;
    let ek_hash = rx.fingerprint();
    let eseed = keys.encapsulation_seed(&channel, &ek_hash, &nonce, &opening);
    let (direct_ct, ss) =
        rx.0.encapsulation_key()
            .encapsulate_deterministic(&eseed.into());
    let key = channel_key(
        &ss.0,
        &channel,
        &ek_hash,
        &credit.ct,
        &credit.commitment,
        &nonce,
    );
    assert_eq!(credit.ct, direct_ct.0);
    assert_eq!(rx.open_credit(&channel, &credit), Some(opening.clone()));
    let incarnation = 0x1020_3040_5060_7080u64.to_le_bytes();
    let initial_anchor = crate::wire::initial_anchor(&channel.mint, &channel.dst, &incarnation);
    let owner = keys
        .owner_write(&channel.mint, &channel.dst, &incarnation, 8, &opening)
        .unwrap();
    let salt = keys.balance_salt(&channel.mint, &channel.dst, &incarnation, 9);
    let owner_pad = keys.balance_mask(
        &channel.mint,
        &channel.dst,
        &incarnation,
        9,
        &credit.commitment,
    );

    let deposit_rest = journal::deposit_rest(13);
    let transfer_rest = journal::transfer_rest(
        &channel.version.to_le_bytes(),
        &credit.ct,
        &credit.enc,
        &nonce,
        &credit.anchor,
    );
    let deposit_meta = journal::meta(
        journal::DEPOSIT_KIND,
        &channel.dst,
        &incarnation,
        &deposit_rest,
    );
    let transfer_meta = journal::meta(
        journal::TRANSFER_KIND,
        &channel.src,
        &incarnation,
        &transfer_rest,
    );
    let return_meta = journal::meta(
        journal::RETURN_KIND,
        &channel.dst,
        &incarnation,
        &transfer_meta,
    );
    let mut log = HashLog::empty(Domain::Pending, &channel.dst, &incarnation, 42);
    let genesis = log.digest;
    log.append(
        Domain::Pending,
        points::public_commitment(13).unwrap(),
        deposit_meta,
    )
    .unwrap();
    let append_1 = log.digest;
    log.append(Domain::Pending, credit.commitment, transfer_meta)
        .unwrap();
    let append_2 = log.digest;
    log.append(Domain::Pending, credit.commitment, return_meta)
        .unwrap();
    let mut parked = HashLog::empty(Domain::Parked, &channel.dst, &incarnation, 0);
    let park_genesis = parked.digest;
    parked
        .append(Domain::Parked, credit.commitment, return_meta)
        .unwrap();
    let mut overflow = HashLog::empty(Domain::Overflow, &channel.src, &incarnation, 0);
    let overflow_genesis = overflow.digest;
    overflow
        .append(Domain::Overflow, credit.commitment, return_meta)
        .unwrap();

    let prover_opening = Opening {
        amount: 42,
        blinding: PedersenOpening::new(Scalar::from(7u64)),
    };
    let prover_entries = [(&prover_opening, 64)];
    let rho_pr = Zeroizing::new([0x63; 64]);
    let (context, proof, count): (_, solana_zk_sdk_pod::range_proof::PodRangeProofU64, _) = keys
        .prove_range_with_entropy(&prover_entries, 64, &rho_pr)
        .unwrap();
    assert_eq!(count, 132);
    let prover_statement =
        crate::prover::prover_statement(bytemuck::cast_ref(&context), &prover_entries);
    let prover_scalar =
        |i| crate::prover::prover_scalar(keys.prover_key(), &prover_statement, &rho_pr, i);
    let scalars = [prover_scalar(0), prover_scalar(1), prover_scalar(131)];
    let proof_hash = sha256(&[bytemuck::bytes_of(&proof)]);
    assert_eq!(
        proof_hash,
        field::<32>(
            include_str!("../../vectors/proof-u64.txt").trim(),
            "proof_u64_sha256"
        )
    );

    let values: &[(&str, &[u8])] = &[
        ("prk", &keys.prk),
        ("k_es", &keys.k_es),
        ("k_r", &keys.k_r),
        ("k_ae", &keys.k_ae),
        ("k_salt", &keys.k_salt),
        ("k_pr", keys.prover_key()),
        ("seed_X", &keys.receiver_seed(channel.version)),
        ("ek", &ek),
        ("ek_hash", &ek_hash),
        ("r_mask", &r_mask),
        ("r", opening.blinding.as_bytes()),
        ("C", &credit.commitment),
        ("eseed", &eseed),
        ("ct", &credit.ct),
        ("ss", &ss.0),
        ("K", &key),
        ("enc", &credit.enc),
        ("credit_anchor", &credit.anchor),
        ("rest_deposit", &deposit_rest),
        ("rest_transfer", &transfer_rest),
        ("meta_deposit", &deposit_meta),
        ("meta_transfer", &transfer_meta),
        ("meta_return", &return_meta),
        ("genesis", &genesis),
        ("append_1", &append_1),
        ("append_2", &append_2),
        ("append_3", &log.digest),
        ("pending_agg", &log.aggregate),
        ("park_genesis", &park_genesis),
        ("park_append", &parked.digest),
        ("overflow_genesis", &overflow_genesis),
        ("overflow_append", &overflow.digest),
        ("A0", &initial_anchor),
        ("owner_pad", &owner_pad),
        ("ae", &owner.ae),
        ("salt", &salt),
        ("A", &owner.anchor),
        ("s_0", scalars[0].as_bytes()),
        ("s_1", scalars[1].as_bytes()),
        ("s_131", scalars[2].as_bytes()),
        ("transfer_s_0", transfer_scalars[0].as_bytes()),
        ("transfer_s_1", transfer_scalars[1].as_bytes()),
        ("transfer_s_259", transfer_scalars[2].as_bytes()),
    ];
    let mut result = String::new();
    for (name, value) in values {
        writeln!(&mut result, "{name} {}", hex::encode(value)).unwrap();
    }
    result
}

#[test]
fn historical_source_incarnation_selects_transfer_metadata() {
    use crate::wire::Transfer;

    let data = include_str!("../../vectors/pedx-protocol.txt");
    let get = |name: &str| {
        data.lines()
            .find(|s| s.split_once(' ').unwrap().0 == name)
            .unwrap()
    };
    let src = [0x22; 32];
    let recorded = 0x0102_0304_0506_0708u64.to_le_bytes();
    let reopened = 0x090a_0b0c_0d0e_0f10u64.to_le_bytes();
    let recipient = 0x1020_3040_5060_7080u64.to_le_bytes();
    // Decode the public TransferPq body. The owner trailer is unused here.
    let mut body = [0; 1332];
    body[..32].copy_from_slice(&field::<32>(get("C"), "C"));
    body[32..36].copy_from_slice(&7u32.to_le_bytes());
    body[36..44].copy_from_slice(&recorded);
    body[44..1164].copy_from_slice(&field::<1120>(get("ct"), "ct"));
    body[1164..1204].copy_from_slice(&field::<40>(get("enc"), "enc"));
    body[1204..1220].fill(0x55);
    body[1220..1252].copy_from_slice(&field::<32>(get("credit_anchor"), "credit_anchor"));
    let t = bytemuck::from_bytes::<Transfer>(&body);
    assert_eq!(t.src_inc, recorded);
    let rest = journal::transfer_rest(&t.ek_version, &t.ct, &t.enc, &t.nonce, &t.credit_anchor);
    assert_eq!(rest, field::<32>(get("rest_transfer"), "rest_transfer"));
    let prefix = field::<32>(get("append_1"), "append_1");
    let fold = |inc| {
        let meta = journal::meta(journal::TRANSFER_KIND, &src, inc, &rest);
        Domain::Pending.fold(&prefix, &t.commitment, &meta)
    };
    let expected =
        hex::decode("14e6cb37e1672d0820084d373b64592293599f8e097cc0e50e3242446ebfd95e").unwrap();
    assert_eq!(fold(&t.src_inc).as_slice(), expected);
    assert_ne!(fold(&reopened), fold(&t.src_inc));
    assert_ne!(fold(&recipient), fold(&t.src_inc));
    assert_eq!(fold(&recipient), field::<32>(get("append_2"), "append_2"));
}
