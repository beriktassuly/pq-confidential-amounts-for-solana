use crate::{
    history::{block_signatures, transaction},
    rpc::{is_retryable, Rejected, Rpc},
    write_json,
};
use anyhow::{ensure, Context, Result};
use serde_json::{json, Value};
use std::{
    path::Path,
    thread,
    time::{Duration, Instant},
};

fn stats(values: &[i64], slot_seconds: f64) -> Value {
    if values.is_empty() {
        return Value::Null;
    }
    let mut values = values.to_vec();
    values.sort_unstable();
    let n = values.len();
    let median = (values[(n - 1) / 2] as f64 + values[n / 2] as f64) / 2.0;
    let p99 = values[(99 * n).div_ceil(100) - 1];
    json!({"median_slots":median,"p99_slots":p99,"median_seconds":median*slot_seconds,
        "p99_seconds":p99 as f64*slot_seconds})
}

pub fn measure(provider: &str, output: &Path) -> Result<()> {
    let rpc = Rpc::new(true, provider)?;
    let samples = rpc.call("getRecentPerformanceSamples", json!([30]))?;
    let mut seconds = 0;
    let mut slots = 0;
    for sample in samples.as_array().context("missing performance samples")? {
        seconds += sample["samplePeriodSecs"]
            .as_u64()
            .context("missing sample duration")?;
        slots += sample["numSlots"]
            .as_u64()
            .context("missing sample slot count")?;
    }
    ensure!(slots > 0 && seconds > 0, "empty slot performance sample");
    let slot_seconds = seconds as f64 / slots as f64;
    let now = rpc
        .call("getSlot", json!([{"commitment":"finalized"}]))?
        .as_u64()
        .context("missing finalized slot")?;
    let mut history = Vec::new();
    for (label, age) in [
        ("1h", 3600),
        ("1d", 86400),
        ("2d", 172800),
        ("7d", 604800),
        ("30d", 2592000),
        ("90d", 7776000),
        ("180d", 15552000),
        ("1y", 31536000),
    ] {
        let slot = now.saturating_sub((age as f64 / slot_seconds).round() as u64);
        let mut probe_slot = slot;
        let mut block_error = None;
        let mut found = None;
        let mut skipped = Vec::new();
        // At most five consecutive slots per age: a skipped slot moves to the next one,
        // but a gap in the provider's storage must not eat the budget of the other ages.
        // The 196 cap keeps 1 800 calls for the 600 lag samples.
        while skipped.len() < 5 && rpc.calls.get() < 196 && probe_slot <= now {
            match block_signatures(&rpc, probe_slot) {
                Ok(block) if !block.is_null() => {
                    found = Some(block);
                    break;
                }
                Ok(_) => skipped.push(json!("null")),
                // -32007: skipped or ledger jump to a snapshot; -32009: skipped or missing
                // in long-term storage. Both may mean "no block here", so try the next slot.
                Err(error) => match error.downcast_ref::<Rejected>().map(|e| e.0) {
                    Some(code @ (-32007 | -32009)) => skipped.push(json!(code)),
                    _ => {
                        block_error = Some(error.to_string());
                        break;
                    }
                },
            }
            probe_slot += 1;
        }
        let signature = found
            .as_ref()
            .and_then(|block| block["signatures"][0].as_str());
        let (available, tx_error) = match signature {
            Some(signature) => match transaction(&rpc, signature) {
                Ok(tx) => (Some(!tx.is_null()), None),
                Err(error) => (Some(false), Some(error.to_string())),
            },
            None => (None, None),
        };
        history.push(json!({"age":label,"estimated_slot":slot,"block_slot":found.is_some().then_some(probe_slot),"skipped":skipped,"block_available":found.is_some(),
            "block_error":block_error,"transaction_available":available,"transaction_error":tx_error}));
    }
    let mut batch = true;
    let mut lag = [Vec::new(), Vec::new()];
    let elapsed = Instant::now();
    let mut next = Duration::ZERO;
    for _ in 0..600 {
        if !rpc.budget(3) {
            break;
        }
        thread::sleep(next.saturating_sub(elapsed.elapsed()));
        next = elapsed.elapsed() + Duration::from_secs(1);
        let mut sample = rpc.slots(batch);
        if batch
            && lag[0].is_empty()
            && sample.as_ref().is_err_and(|e| !is_retryable(e))
            && rpc.budget(3)
        {
            batch = false;
            sample = rpc.slots(false);
        }
        if let Ok([processed, confirmed, finalized]) = sample {
            lag[0].push(processed - confirmed);
            lag[1].push(processed - finalized);
        }
    }
    write_json(
        output,
        &json!({"provider":provider,"mean_slot_seconds":slot_seconds,"history":history,
        "mode":if batch {"batch"} else {"parallel"},"lag_samples":lag[0].len(),
        "processed_minus_confirmed":stats(&lag[0],slot_seconds),"processed_minus_finalized":stats(&lag[1],slot_seconds),
        "calls":rpc.calls.get(),"failures":rpc.failures.get(),"retries":rpc.retries.get()}),
    )
}
