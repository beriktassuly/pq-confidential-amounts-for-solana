//! Additional local audit work. No proof generation, signing or execution.
#![cfg(feature = "client")]

use bytemuck::Zeroable;
use pedx_core::{
    audit::{self, Context},
    crypto::{Channel, Opening, Payment, RootKeys},
    wire::{MockAccount, Transfer},
};
use solana_zk_sdk::encryption::pedersen::PedersenOpening;
use std::{hint::black_box, time::Instant};

fn timed<T>(f: impl FnOnce() -> T) -> (T, u128) {
    let start = Instant::now();
    let value = black_box(f());
    (value, start.elapsed().as_nanos())
}

#[test]
#[ignore = "paired release timings"]
fn paired_sender_and_standalone_auditor() {
    let sender = RootKeys::derive(&[12; 64]);
    let channel = Channel {
        mint: [1; 32],
        src: [2; 32],
        dst: [3; 32],
        version: 7,
    };
    let receiver = RootKeys::derive(&[13; 64]).receiver_key(channel.version);
    let auditor = RootKeys::derive(&[14; 64]).receiver_key(3);
    let auditor_key = auditor.public_key();
    let expected = auditor.fingerprint();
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
    fn ctx<'a>(
        channel: &'a Channel,
        expected: &'a [u8; 32],
        transfer: &'a Transfer,
    ) -> Context<'a> {
        Context {
            mint: &channel.mint,
            src: &channel.src,
            dst: &channel.dst,
            transfer,
            auditor_hash: expected,
            auditor_version: 3,
        }
    }
    for i in 0..144 {
        let enabled_first = i % 2 == 1;
        let mut sender_ns = [0; 2];
        let mut auditor_ns = 0;
        let mut recipient = Vec::new();
        for enabled in [enabled_first, !enabled_first] {
            let ((credit, base, extra), ns) = timed(|| {
                let credit = sender
                    .encrypt_registered_credit(&proposal, &channel.dst, &state)
                    .unwrap();
                let remaining = Opening {
                    amount: initial.amount - credit.opening.amount,
                    blinding: &initial.blinding - &credit.opening.blinding,
                };
                let inc = 9u64.to_le_bytes();
                let base = Transfer {
                    commitment: credit.envelope.commitment,
                    ek_version: channel.version.to_le_bytes(),
                    src_inc: inc,
                    ct: credit.envelope.ct,
                    enc: credit.envelope.enc,
                    nonce: credit.envelope.nonce,
                    credit_anchor: credit.envelope.anchor,
                    owner: sender
                        .owner_write(&channel.mint, &channel.src, &inc, 2, &remaining)
                        .unwrap(),
                };
                let extra = enabled.then(|| {
                    audit::seal(
                        &ctx(&channel, &expected, &base),
                        &auditor_key,
                        &credit.opening,
                    )
                    .unwrap()
                });
                (credit, base, extra)
            });
            sender_ns[usize::from(enabled)] = ns;
            recipient.push((credit, base, extra));
        }
        for (credit, base, extra) in recipient {
            let received = receiver.open_credit(&channel, &credit.envelope).unwrap();
            assert_eq!(received, credit.opening);
            if let Some(envelope) = extra {
                let (opened, ns) = timed(|| {
                    audit::open(&ctx(&channel, &expected, &base), &auditor, &envelope).unwrap()
                });
                assert_eq!(opened, received);
                auditor_ns = ns;
            }
        }
        assert!(auditor_ns > 0);
        let order = if enabled_first { "ED" } else { "DE" };
        let phase = if i < 16 { "warm" } else { "measure" };
        println!(
            "S6\t{phase}\t{i}\t{order}\t{}\t{}\t{auditor_ns}",
            sender_ns[0], sender_ns[1]
        );
    }
}
