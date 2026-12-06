use crate::{read_json, write_json};
use anyhow::{bail, ensure, Context, Result};
use serde_json::{json, Value};
use std::{collections::BTreeMap, path::Path};

/// Stands for "finalized later than the 60 s polling window".
const CENSORED: u64 = u64::MAX;

fn shown(value: u64) -> Value {
    if value == CENSORED {
        json!("> 60 s")
    } else {
        json!(value)
    }
}

fn metrics(mut values: Vec<u64>) -> Value {
    values.sort_unstable();
    let n = values.len();
    if n == 0 {
        return Value::Null;
    }
    let (a, b) = (values[(n - 1) / 2], values[n / 2]);
    let median = if a == CENSORED || b == CENSORED {
        json!("> 60 s")
    } else {
        json!((a as f64 + b as f64) / 2.0)
    };
    json!({"median_ms": median, "p99_ms": shown(values[(99 * n).div_ceil(100) - 1])})
}

/// A `timeout` whose polls failed at the end of the window observed nothing. Logs
/// written before the `unobserved` outcome existed mark such sends `timeout`; the
/// same 5 s rule applies, by `tail_ms` when present, else by at least 17 failed polls
/// (17 × 300 ms > 5 s).
fn polls_failed_at_end(row: &Value) -> bool {
    let polls = &row["polls"];
    match polls["tail_ms"].as_u64() {
        Some(tail) => tail > 5_000,
        None => polls["failed"].as_u64().is_some_and(|failed| failed >= 17),
    }
}

fn summarize(rows: &BTreeMap<String, Value>) -> Result<Value> {
    let mut lower = Vec::new();
    let mut upper = Vec::new();
    let mut censored = 0;
    let mut unobserved = 0;
    let mut excluded = Vec::new();
    // Window width = upper − lower bound of a finalized sample: the resolution of the
    // measurement. Reported only; it does not enter the H4 decision.
    let mut widths = Vec::new();
    let (mut failed_polls, mut rate_limited_polls) = (0, 0);
    for (signature, row) in rows {
        let bounds = &row["finalized"];
        let outcome = match row["outcome"].as_str().context("send row lacks outcome")? {
            "timeout" if polls_failed_at_end(row) => "unobserved",
            other => other,
        };
        match outcome {
            "finalized" => {
                let lo = bounds["lower_ms"]
                    .as_u64()
                    .context("missing finalized lower bound")?;
                let hi = bounds["upper_ms"]
                    .as_u64()
                    .context("missing finalized upper bound")?;
                ensure!(lo <= hi, "reversed finalized bounds");
                lower.push(lo);
                upper.push(hi);
                widths.push(hi - lo);
            }
            // Not finalized within 60 s: the true latency is at least the last
            // "not yet" poll and unbounded above. Dropping it would bias the median down.
            "timeout" => {
                lower.push(
                    bounds["lower_ms"]
                        .as_u64()
                        .context("missing finalized lower bound")?,
                );
                upper.push(CENSORED);
                censored += 1;
            }
            // The instrument, not the network: polls failed at the end of the window.
            "unobserved" => {
                unobserved += 1;
                excluded.push(json!({"signature": signature, "outcome": "unobserved"}));
            }
            outcome @ ("send_failed" | "execution_failed") => {
                excluded.push(json!({"signature": signature, "outcome": outcome}));
            }
            other => bail!("unknown send outcome {other}"),
        }
        // Older send logs have no poll statistics.
        failed_polls += row["polls"]["failed"].as_u64().unwrap_or(0);
        rate_limited_polls += row["polls"]["rate_limited"].as_u64().unwrap_or(0);
    }
    let wide = widths.iter().filter(|&&w| w > 600).count();
    widths.sort_unstable();
    let median_width = match widths.len() {
        0 => Value::Null,
        n => json!((widths[(n - 1) / 2] as f64 + widths[n / 2] as f64) / 2.0),
    };
    let samples = lower.len();
    // The upper median bounds the true median from above, the lower median from below.
    // "> 60 s" has no numeric value and reads as infinity.
    let median = |v: &Value| v["median_ms"].as_f64().unwrap_or(f64::INFINITY);
    let lower = metrics(lower);
    let upper = metrics(upper);
    let status = if samples == 0 {
        "undetermined"
    } else if median(&upper) <= 1_000.0 {
        "confirmed"
    } else if median(&lower) > 1_000.0 {
        "refuted"
    } else {
        "undetermined"
    };
    Ok(json!({
        "status": status,
        "samples": samples,
        "censored_over_60s": censored,
        "unobserved": unobserved,
        "excluded": excluded,
        "lower": lower,
        "upper": upper,
        "window": {"median_ms": median_width, "over_600_ms": wide},
        "polls": {"failed": failed_polls, "rate_limited": rate_limited_polls},
    }))
}

pub fn h4(output: &Path, inputs: &[String]) -> Result<()> {
    let mut providers = BTreeMap::<String, BTreeMap<String, Value>>::new();
    for input in inputs {
        let rows: Vec<Value> = read_json(Path::new(input))?;
        for row in rows {
            let signature = row["signature"]
                .as_str()
                .context("send row lacks signature")?
                .to_owned();
            let provider = row["provider"]
                .as_str()
                .context("send row lacks provider")?
                .to_owned();
            ensure!(
                matches!(provider.as_str(), "public" | "helius"),
                "unknown provider in send log"
            );
            providers
                .entry(provider)
                .or_default()
                .insert(signature, row);
        }
    }
    let mut summary = BTreeMap::new();
    for (name, rows) in providers {
        summary.insert(name, summarize(&rows)?);
    }
    write_json(output, &summary)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(outcome: &str, lower: u64, upper: Option<u64>) -> Value {
        json!({"outcome": outcome, "finalized": {"lower_ms": lower, "upper_ms": upper}})
    }

    fn rows(list: Vec<Value>) -> BTreeMap<String, Value> {
        list.into_iter()
            .enumerate()
            .map(|(i, r)| (format!("sig{i}"), r))
            .collect()
    }

    #[test]
    fn fast_finality_is_confirmed_by_the_upper_bound() {
        let s = summarize(&rows(vec![
            row("finalized", 300, Some(600)),
            row("finalized", 600, Some(900)),
            row("finalized", 0, Some(300)),
        ]))
        .unwrap();
        assert_eq!(s["status"], "confirmed");
        assert_eq!(s["upper"]["median_ms"], 600.0);
        assert_eq!(s["lower"]["median_ms"], 300.0);
    }

    #[test]
    fn slow_finality_is_refuted_by_the_lower_bound() {
        let s = summarize(&rows(vec![
            row("finalized", 12_600, Some(12_900)),
            row("finalized", 13_000, Some(13_300)),
        ]))
        .unwrap();
        assert_eq!(s["status"], "refuted");
    }

    #[test]
    fn a_window_straddling_one_second_is_undetermined() {
        let s = summarize(&rows(vec![row("finalized", 900, Some(1_200))])).unwrap();
        assert_eq!(s["status"], "undetermined");
    }

    #[test]
    fn timeouts_count_as_slow_samples_not_as_missing_data() {
        // Without the two censored rows the median would be 500 ms and "confirmed".
        let s = summarize(&rows(vec![
            row("finalized", 400, Some(500)),
            row("timeout", 59_800, None),
            row("timeout", 59_900, None),
        ]))
        .unwrap();
        assert_eq!(s["samples"], 3);
        assert_eq!(s["censored_over_60s"], 2);
        assert_eq!(s["upper"]["median_ms"], "> 60 s");
        assert_eq!(s["lower"]["median_ms"], 59_800.0);
        assert_eq!(s["status"], "refuted");
    }

    #[test]
    fn rejected_and_failed_sends_are_listed_but_not_measured() {
        let s = summarize(&rows(vec![
            row("finalized", 0, Some(300)),
            row("send_failed", 0, None),
            row("execution_failed", 0, None),
        ]))
        .unwrap();
        assert_eq!(s["samples"], 1);
        assert_eq!(s["excluded"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn window_widths_and_poll_failures_are_reported_not_judged() {
        let mut slow = row("finalized", 300, Some(2_700));
        slow["polls"] = json!({"failed": 1, "rate_limited": 1});
        let s = summarize(&rows(vec![
            row("finalized", 300, Some(600)),
            row("finalized", 600, Some(900)),
            slow,
        ]))
        .unwrap();
        assert_eq!(s["window"]["median_ms"], 300.0);
        assert_eq!(s["window"]["over_600_ms"], 1);
        assert_eq!(s["polls"]["rate_limited"], 1);
        assert_eq!(s["status"], "confirmed");
    }

    #[test]
    fn unobserved_sends_are_excluded_not_counted_as_slow() {
        let mut new_style = row("unobserved", 361, None);
        new_style["polls"] = json!({"failed": 198, "tail_ms": 59_600});
        // A log from before `unobserved` existed: 198 of 200 polls got 429.
        let mut old_style = row("timeout", 361, None);
        old_style["polls"] = json!({"total": 200, "failed": 198, "rate_limited": 198});
        let mut slow = row("timeout", 59_800, None);
        slow["polls"] = json!({"failed": 0, "tail_ms": 300});
        let s = summarize(&rows(vec![
            row("finalized", 661, Some(1_021)),
            new_style,
            old_style,
            slow,
        ]))
        .unwrap();
        assert_eq!(s["unobserved"], 2);
        assert_eq!(s["censored_over_60s"], 1);
        assert_eq!(s["samples"], 2);
        assert_eq!(s["excluded"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn unknown_outcomes_are_rejected() {
        assert!(summarize(&rows(vec![row("lost", 0, None)])).is_err());
    }
}
