use super::*;
use crate::{
    crypto::{Channel, Payment, RootKeys},
    wire::MockAccount,
};
use bytemuck::{bytes_of_mut, Zeroable};
use solana_zk_sdk::encryption::pedersen::PedersenOpening;

fn example() -> (Channel, wire::Transfer, Opening, ReceiverKey) {
    let sender = RootKeys::derive(&[12; 64]);
    let channel = Channel {
        mint: [1; 32],
        src: [2; 32],
        dst: [3; 32],
        version: 7,
    };
    let receiver = RootKeys::derive(&[13; 64]).receiver_key(channel.version);
    let auditor = RootKeys::derive(&[14; 64]).receiver_key(3);
    let mut state = MockAccount::zeroed();
    state.mint = channel.mint;
    state.state.flags = 1u32.to_le_bytes();
    state.state.ek_version = channel.version.to_le_bytes();
    state.state.ek_hash = receiver.fingerprint();
    let initial = Opening {
        amount: 100,
        blinding: PedersenOpening::default(),
    };
    let proposal = Payment {
        channel: &channel,
        receiver_key: &receiver.public_key(),
        ek_hash: receiver.fingerprint(),
        available: &initial.commitment(),
        amount: 23,
        out_counter: 2,
    };
    let prepared = sender
        .encrypt_registered_credit(&proposal, &channel.dst, &state)
        .unwrap();
    let opening = receiver.open_credit(&channel, &prepared.envelope).unwrap();
    assert_eq!(opening, prepared.opening);
    let remaining = Opening {
        amount: initial.amount - opening.amount,
        blinding: &initial.blinding - &opening.blinding,
    };
    let inc = 9u64.to_le_bytes();
    let base = wire::Transfer {
        commitment: prepared.envelope.commitment,
        ek_version: channel.version.to_le_bytes(),
        src_inc: inc,
        ct: prepared.envelope.ct,
        enc: prepared.envelope.enc,
        nonce: prepared.envelope.nonce,
        credit_anchor: prepared.envelope.anchor,
        owner: sender
            .owner_write(&channel.mint, &channel.src, &inc, 2, &remaining)
            .unwrap(),
    };
    (channel, base, opening, auditor)
}

fn context<'a>(channel: &'a Channel, base: &'a wire::Transfer, hash: &'a Bytes32) -> Context<'a> {
    Context {
        mint: &channel.mint,
        src: &channel.src,
        dst: &channel.dst,
        transfer: base,
        auditor_hash: hash,
        auditor_version: 3,
    }
}

#[test]
fn honest_view_is_bound_to_the_accounts_registration_and_base_transfer() {
    let (channel, base, opening, auditor) = example();
    let hash = auditor.fingerprint();
    let ctx = context(&channel, &base, &hash);
    let envelope = seal(&ctx, &auditor.public_key(), &opening).unwrap();
    assert_eq!(envelope.len(), 1176);
    assert_eq!(open(&ctx, &auditor, &envelope).unwrap(), opening);
    let other = RootKeys::derive(&[13; 64]).receiver_key(channel.version);
    assert!(matches!(
        open(&ctx, &other, &envelope),
        Err(AuditError::RegistrationMismatch)
    ));
    for changed in [
        Context {
            mint: &[8; 32],
            ..ctx
        },
        Context {
            src: &[8; 32],
            ..ctx
        },
        Context {
            dst: &[8; 32],
            ..ctx
        },
        Context {
            auditor_version: 4,
            ..ctx
        },
    ] {
        assert!(matches!(
            open(&changed, &auditor, &envelope),
            Err(AuditError::Authentication)
        ));
    }
    let mut changed = base;
    for i in 0..std::mem::size_of::<wire::Transfer>() {
        bytes_of_mut(&mut changed)[i] ^= 1;
        let edited = Context {
            transfer: &changed,
            ..ctx
        };
        assert_ne!(edited.digest(&[0; 1120]), ctx.digest(&[0; 1120]));
        bytes_of_mut(&mut changed)[i] ^= 1;
    }
    changed.owner.anchor[31] ^= 1;
    let replaced = Context {
        transfer: &changed,
        ..ctx
    };
    assert!(matches!(
        open(&replaced, &auditor, &envelope),
        Err(AuditError::Authentication)
    ));
    for i in [0, 1087, 1088, 1119, 1120, 1159, 1160, 1175] {
        let mut damaged = envelope;
        damaged[i] ^= 1;
        assert!(matches!(
            open(&ctx, &auditor, &damaged),
            Err(AuditError::Authentication)
        ));
    }
}

#[test]
fn rejected_preflight_draw_failure_and_authenticated_inconsistent_opening() {
    let (channel, base, opening, auditor) = example();
    let hash = auditor.fingerprint();
    let ctx = context(&channel, &base, &hash);
    let key = auditor.public_key();
    let no_draw = |_: &mut [u8]| panic!("unexpected draw");
    assert!(matches!(
        seal_with_entropy(&ctx, &[0; RECEIVER_KEY_BYTES], &opening, no_draw),
        Err(AuditError::RegistrationMismatch)
    ));
    let bad = [0xff; RECEIVER_KEY_BYTES];
    let malformed = Context {
        auditor_hash: &sha256(&[&bad]),
        ..ctx
    };
    assert!(matches!(
        seal_with_entropy(&malformed, &bad, &opening, no_draw),
        Err(AuditError::InvalidKey)
    ));
    let mut wrong = opening.clone();
    wrong.amount += 1;
    assert!(matches!(
        seal_with_entropy(&ctx, &key, &wrong, no_draw),
        Err(AuditError::InvalidOpening)
    ));
    assert!(matches!(
        seal_with_entropy(&ctx, &key, &opening, |bytes| {
            assert_eq!(bytes.len(), 64);
            bytes[0] = 2;
            Err(getrandom::Error::UNSUPPORTED)
        }),
        Err(AuditError::Entropy(_))
    ));
    // Generate a well-authenticated test message with the wrong opening.
    // Opening must independently compare the signed commitment.
    let mut envelope = seal(&ctx, &key, &opening).unwrap();
    let ct = envelope[..1120].try_into().unwrap();
    let ss = auditor.decapsulate_for_audit(ct);
    let digest = ctx.digest(ct);
    let material = keys(&ss, &digest);
    for (i, value) in wrong.to_bytes().iter().enumerate() {
        envelope[1120 + i] = value ^ material[i];
    }
    let mac = authenticate(&material[40..], &digest, &envelope[1120..END]);
    envelope[END..].copy_from_slice(&mac);
    assert!(matches!(
        open(&ctx, &auditor, &envelope),
        Err(AuditError::InvalidOpening)
    ));
}

#[test]
fn independent_audit_vector() {
    fn field<const N: usize>(text: &str, label: &str) -> [u8; N] {
        let line = text
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(' ')?;
                (name == label).then_some(value)
            })
            .unwrap();
        let mut output = [0; N];
        hex::decode_to_slice(line, &mut output).unwrap();
        output
    }
    let p = include_str!("../../vectors/pedx-protocol.txt");
    let x = include_str!("../../vectors/x-wing-draft-11.txt");
    let channel = Channel {
        mint: [17; 32],
        src: [34; 32],
        dst: [51; 32],
        version: 7,
    };
    let base = wire::Transfer {
        commitment: field(p, "C"),
        ek_version: channel.version.to_le_bytes(),
        src_inc: 9u64.to_le_bytes(),
        ct: field(p, "ct"),
        enc: field(p, "enc"),
        nonce: [0x55; 16],
        credit_anchor: field(p, "credit_anchor"),
        owner: wire::OwnerWrite::zeroed(),
    };
    let key = field::<RECEIVER_KEY_BYTES>(x, "ek");
    let hash = sha256(&[&key]);
    let ctx = context(&channel, &base, &hash);
    let opening = Opening {
        amount: 67,
        blinding: PedersenOpening::from_bytes(&field::<32>(p, "r")).unwrap(),
    };
    let envelope = seal_with_entropy(&ctx, &key, &opening, |bytes| {
        bytes.copy_from_slice(&field::<64>(x, "eseed"));
        Ok(())
    })
    .unwrap();
    assert_eq!(
        hex::encode(sha256(&[&envelope])),
        include_str!("../../vectors/audit.sha256").trim()
    );
}
