use std::{
    hint::black_box,
    time::{Duration, Instant},
};
use x_wing::{Decapsulate, DecapsulationKey, Decapsulator, EncapsulationKey};

const WARMUP: u64 = 256;
const SAMPLES: u64 = 10_000;

fn sample(ek: &EncapsulationKey, dk: &DecapsulationKey, index: u64) -> Duration {
    let mut coins = [0x41; 64];
    coins[..8].copy_from_slice(&index.to_le_bytes());
    coins[32..40].copy_from_slice(&index.rotate_left(17).to_le_bytes());
    let coins = coins.into();
    let start = Instant::now();
    let (ct, sender) = ek.encapsulate_deterministic(black_box(&coins));
    let receiver = dk.decapsulate(black_box(&ct));
    let elapsed = start.elapsed();
    assert_eq!(black_box(sender), black_box(receiver));
    elapsed
}

fn main() {
    let dk = DecapsulationKey::from([0x82; 32]);
    let ek = dk.encapsulation_key();
    for index in 0..WARMUP {
        black_box(sample(ek, &dk, index));
    }
    let mut times: Vec<_> = (WARMUP..WARMUP + SAMPLES)
        .map(|index| sample(ek, &dk, index).as_secs_f64() * 1e3)
        .collect();
    let mean = times.iter().sum::<f64>() / times.len() as f64;
    times.sort_unstable_by(f64::total_cmp);
    let p50 = times[times.len() / 2];
    let p99 = times[(99 * times.len()).div_ceil(100) - 1];
    println!(
        "X-Wing encaps+decaps: n={SAMPLES} p50={p50:.6} ms p99={p99:.6} ms mean={mean:.6} ms max={:.6} ms",
        times[times.len() - 1],
    );
}
