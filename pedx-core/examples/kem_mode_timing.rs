//! Paired client measurements. One thread, one operation per sample.
#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_env = "gnu",
    target_pointer_width = "64"
))]
mod linux {
    use bytemuck::Zeroable;
    use curve25519_dalek::scalar::Scalar;
    use pedx_core::{
        crypto::{Channel, Opening, Payment, RootKeys},
        wire::MockAccount,
    };
    use solana_zk_sdk::{
        encryption::pedersen::PedersenOpening, zk_elgamal_proof_program::VerifyZkProof,
    };
    use std::{hint::black_box, os::raw::c_long, time::Instant};

    // Linux x86-64 glibc ABI. Keep this timing-only FFI outside the wallet.
    #[repr(C)]
    struct Timespec {
        seconds: c_long,
        nanos: c_long,
    }
    unsafe extern "C" {
        fn clock_gettime(id: i32, out: *mut Timespec) -> i32;
    }

    fn cpu_ns() -> i64 {
        const CLOCK_THREAD_CPUTIME_ID: i32 = 3;
        let mut out = Timespec {
            seconds: 0,
            nanos: 0,
        };
        // SAFETY: out is an aligned writable struct timespec for this ABI,
        // valid throughout the synchronous call. No pointer is retained.
        let status = unsafe { clock_gettime(CLOCK_THREAD_CPUTIME_ID, &mut out) };
        assert_eq!(status, 0);
        out.seconds * 1_000_000_000 + out.nanos
    }

    fn sample<T>(f: impl FnOnce() -> T) -> (T, i64, u128) {
        let wall = Instant::now();
        let start = cpu_ns();
        let result = black_box(f());
        let cpu = cpu_ns() - start;
        let elapsed = wall.elapsed().as_nanos();
        (result, cpu, elapsed)
    }

    fn pair<T>(i: usize, operation: &str, f: impl Fn(bool) -> T) -> [T; 2] {
        let r_first = i % 2 == 1;
        let first = sample(|| f(r_first));
        let second = sample(|| f(!r_first));
        let ((d, dc, dw), (r, rc, rw)) = if r_first {
            (second, first)
        } else {
            (first, second)
        };
        let order = if r_first { "RD" } else { "DR" };
        let phase = if i < WARM { "warm" } else { "measure" };
        println!("S4\t{phase}\t{i}\t{order}\t{operation}\t{dc}\t{rc}\t{dw}\t{rw}");
        [d, r]
    }

    const WARM: usize = 16;
    const MEASURE: usize = 128;

    pub fn run() {
        let sender = RootKeys::derive(&[11; 64]);
        let channel = Channel {
            mint: [4; 32],
            src: [5; 32],
            dst: [6; 32],
            version: 1,
        };
        let receiver = RootKeys::derive(&[12; 64]).receiver_key(channel.version);
        let mut registration = MockAccount::zeroed();
        registration.mint = channel.mint;
        registration.state.flags = 1u32.to_le_bytes();
        registration.state.ek_hash = receiver.fingerprint();
        registration.state.ek_version = channel.version.to_le_bytes();
        let available = Opening {
            amount: 200,
            blinding: PedersenOpening::new(Scalar::from(7u64)),
        };
        let payment = Payment {
            channel: &channel,
            ek_hash: registration.state.ek_hash,
            receiver_key: &receiver.public_key(),
            available: &available.commitment(),
            amount: 65,
            out_counter: 0,
        };
        for i in 0..(WARM + MEASURE) {
            let credits = pair(i, "prepare", |r| {
                if r {
                    sender.encrypt_registered_credit_randomized(
                        &payment,
                        &channel.dst,
                        &registration,
                    )
                } else {
                    sender.encrypt_registered_credit(&payment, &channel.dst, &registration)
                }
                .unwrap()
            });
            let opened = pair(i, "open", |r| {
                receiver
                    .open_credit(&channel, &credits[usize::from(r)].envelope)
                    .unwrap()
            });
            for (received, credit) in opened.iter().zip(&credits) {
                assert_eq!(received, &credit.opening);
            }
            let remain = credits.each_ref().map(|credit| Opening {
                amount: available.amount - payment.amount,
                blinding: &available.blinding - &credit.opening.blinding,
            });
            let proofs = pair(i, "prove", |r| {
                let j = usize::from(r);
                sender.prove_transfer(&remain[j], &credits[j]).unwrap()
            });
            for proof in proofs {
                proof.verify_proof().unwrap();
            }
        }
    }
}

#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_env = "gnu",
    target_pointer_width = "64"
))]
fn main() {
    linux::run();
}

#[cfg(not(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_env = "gnu",
    target_pointer_width = "64"
)))]
fn main() {
    eprintln!("This timing example requires 64-bit GNU/Linux x86_64.");
    std::process::exit(2);
}
