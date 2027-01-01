use curve25519_dalek::scalar::Scalar;
use pedx_core::crypto::{Opening, RootKeys};
use solana_zk_sdk::{
    encryption::pedersen::PedersenOpening,
    zk_elgamal_proof_program::{
        build_batched_range_proof_u128_data, build_batched_range_proof_u64_data,
    },
};
use std::{
    hint::black_box,
    time::{Duration, Instant},
};

const WARMUP_RUNS: usize = 10;
const MEASURED_RUNS: usize = 200;

fn sample<T>(f: &mut impl FnMut() -> T) -> Duration {
    let start = Instant::now();
    let proof = black_box(f());
    let duration = start.elapsed();
    drop(proof);
    duration
}
fn median_us(values: &mut [Duration]) -> f64 {
    values.sort_unstable();
    let i = values.len() / 2;
    (values[i - 1] + values[i]).as_secs_f64() * 500_000.0
}
fn median_pair_ratio(client: &[Duration], sdk: &[Duration]) -> f64 {
    let mut ratios: Vec<_> = client
        .iter()
        .zip(sdk)
        .map(|(client, sdk)| client.as_secs_f64() / sdk.as_secs_f64())
        .collect();
    ratios.sort_unstable_by(f64::total_cmp);
    let i = ratios.len() / 2;
    (ratios[i - 1] + ratios[i]) / 2.0
}
fn compare<A, B>(label: &str, mut client: impl FnMut() -> A, mut sdk: impl FnMut() -> B) {
    for _ in 0..WARMUP_RUNS {
        sample(&mut client);
        sample(&mut sdk);
    }
    let mut client_samples = [Duration::ZERO; MEASURED_RUNS];
    let mut sdk_samples = [Duration::ZERO; MEASURED_RUNS];
    for i in 0..client_samples.len() {
        if i % 2 == 0 {
            client_samples[i] = sample(&mut client);
            sdk_samples[i] = sample(&mut sdk);
        } else {
            sdk_samples[i] = sample(&mut sdk);
            client_samples[i] = sample(&mut client);
        }
    }
    for (i, (client, sdk)) in client_samples.iter().zip(&sdk_samples).enumerate() {
        let first = if i % 2 == 0 { "client" } else { "sdk" };
        println!(
            "PAIR\t{label}\t{i}\t{first}\t{}\t{}",
            client.as_nanos(),
            sdk.as_nanos()
        );
    }
    let pair_ratio = median_pair_ratio(&client_samples, &sdk_samples);
    println!(
        "{label}: PedKEM {:.3} us, SDK {:.3} us ({} runs each), median paired PedKEM/SDK {:.4}x ({:+.2}%)",
        median_us(&mut client_samples),
        median_us(&mut sdk_samples),
        client_samples.len(),
        pair_ratio,
        (pair_ratio - 1.0) * 100.0
    );
}
fn main() {
    let keys = RootKeys::derive(&[42; 64]);
    let a = Opening {
        amount: 42,
        blinding: PedersenOpening::new(Scalar::from(7u64)),
    };
    let b = Opening {
        amount: 12,
        blinding: PedersenOpening::new(Scalar::from(8u64)),
    };
    let ca = a.commitment();
    let cb = b.commitment();
    compare(
        "U64",
        || keys.prove_range_u64(&[(&a, 64)]).unwrap(),
        || {
            build_batched_range_proof_u64_data(
                vec![&ca],
                vec![a.amount],
                vec![64],
                vec![&a.blinding],
            )
            .unwrap()
        },
    );
    compare(
        "U128",
        || keys.prove_range_u128(&[(&a, 64), (&b, 64)]).unwrap(),
        || {
            build_batched_range_proof_u128_data(
                vec![&ca, &cb],
                vec![a.amount, b.amount],
                vec![64, 64],
                vec![&a.blinding, &b.blinding],
            )
            .unwrap()
        },
    );
}
