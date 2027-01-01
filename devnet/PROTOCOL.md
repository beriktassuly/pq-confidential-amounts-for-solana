# Devnet and read-only mainnet measurements

This is the measurement protocol: what was run, with which rules, and how a verdict is reached. It covers the two hypotheses that LiteSVM cannot answer and the data that devnet cannot give. Results are in [MEASUREMENTS.md](../MEASUREMENTS.md).

- **H3.** The receiver recovers every credit in its pending log from RPC history, without the sender's logs. As run: 200 transfer credits from one sender, in the receiver's first bucket.
- **H4.** Latency from send to `finalized`. Devnet ran the Alpenglow consensus protocol during the runs; the 1 s threshold has no meaning under the earlier protocol.
- **Mainnet, read only.** History depth of RPC providers and the lag of `finalized` behind `processed`.

The original runs used release v0.1.0. Read the archived deployment in [`deployment.json`](deployment.json) with the `v0.1.0` client. The current client uses the [v0.3.2 account and instruction formats](../SPEC.md#versions). The archived H3 and H4 runs do not measure this release.

Thresholds were fixed before collecting data. The method changed after data began to arrive, on 1 and 2 December 2026; each change is dated where it applies.

On 9 and 13 December 2026 H3 was repeated on the v0.3.1 formats, with the same procedure and thresholds and on the public RPC only ([MEASUREMENTS.md](../MEASUREMENTS.md#h3-repeated-on-v031)). For that deployment use [`data/devnet-v0.3.1/deployment.json`](../data/devnet-v0.3.1/deployment.json) and the client at `b60d4b1`. Its recovery step 2 reads the source incarnation from the TransferPq data. The original v0.1.0 client read that field from the source account.

## Rules

- Transactions go to devnet only. Mainnet is read-only: no keys, no signatures, no transactions; the client allows only `getSlot`, `getRecentPerformanceSamples`, `getBlock`, `getTransaction` there.
- The client reads secrets from environment variables; in the measurement runs they came from GitHub secrets. Secrets never appear in the repository, logs, outputs or reports. A URL containing a key is never printed.

  | Variable | Contents |
  | --- | --- |
  | `PEDX_RPC_KEY` | Helius API key |
  | `PEDX_DEVNET_PAYER` | devnet payer keypair, `solana-keygen` JSON array |
  | `PEDX_DEVNET_SENDER_IKM`, `PEDX_DEVNET_RECEIVER_IKM` | 64 random bytes, hex |

- Public data (program id, account addresses, signatures) is committed in [`deployment.json`](deployment.json).
- The client is a separate workspace, [`devnet/client`](client), with its own `Cargo.lock`.
- RPC endpoints: public `api.devnet.solana.com` / `api.mainnet-beta.solana.com` and Helius devnet / mainnet.
- Public endpoints allow 100 requests per 10 s per IP and 40 per 10 s per method ([solana.com](https://solana.com/docs/references/clusters)). Polling intervals below stay inside these limits; Helius uses the same intervals so the providers are comparable.

## Setup (once)

1. `bash scripts/check.sh devnet-build` → `target/devnet/pedx_program.so`, built with the devnet-only instructions ([SPEC.md](../SPEC.md#devnet-only-instructions)).
2. Fund the payer on devnet, then `solana program deploy target/devnet/pedx_program.so --url devnet` with the payer as upgrade authority.
3. `pedx-devnet install PROGRAM OUT DEPLOY_SIGNATURE` creates, in one transaction, the mint configuration (BootstrapMint), the sender and receiver accounts (528 B each in the archived runs, 600 B in v0.3.2, BootstrapAccount + InitAccount, both owned by the payer) and a sender DepositPq of 10^6, then sends ApplyPendingPq. Sender public balance 10^9; receiver `max_pending = 256`, `ek_version = 1`.

## Credit series (H3, H4)

The measurements ran as GitHub Actions jobs in the private working repository, each calling the client with secrets from the environment. That workflow is not part of this repository; raw outputs are in [`data`](../data).

`pedx-devnet series RPC DEPLOYMENT OUT [COUNT]`. The workflow was dispatched manually or scheduled twice an hour (minutes 7 and 37). Scheduled events never fired, so the series was sent in manual bursts.

- Each run sends `count` transfers (1–50, default 5) sender → receiver with random amounts 1–1000, until the receiver's `pending.count` reaches 200 (read from chain).
- Each run sets `count` and the provider (alternating by UTC hour, or `public` / `helius` explicitly). Credit spacing is not part of H3 or H4, so bursts are valid. Limitation: H4 samples cluster around burst times instead of spreading over the day.
- A burst does not stop on `timeout`, `unobserved` or `send_failed`: after 90 s the transaction's blockhash has expired, state is re-read from chain and the next credit is built on it. It stops after three such sends in a row or on `execution_failed`.
- Runs are stateless: the sender's opening comes from `ae` via `RootKeys::open_balance`; `expected_seq` and `out_counter` come from the account.
- A transfer is built as in `Fixture::transfer`: `build_batched_range_proof_u128_data`, then `VerifyBatchedRangeProofU128` and TransferPq in one v1 transaction. Only `pedx-core` cryptography.
- After sending, `getSignatureStatuses` is polled every 300 ms (about 33 calls per 10 s, below the 40 limit) until `finalized`, for at most 60 s. A failed poll (429, transport error, 1.5 s timeout) keeps the cadence. Until 1 December 2026 a 429 paused polling for 2 s; three of the five samples of the first manual run got 2.4–13 s windows from it. They stay in the data.
- Runs alternate providers: even UTC hours public, odd hours Helius.
- Each transaction records signature, provider, send time, slot, outcome (`finalized`, `timeout`, `unobserved`, `send_failed`, `execution_failed`), and for each of `processed`, `confirmed`, `finalized` two bounds: the last poll where the level was not yet reached and the first poll where it was; plus poll statistics (total, failed, rate-limited, largest gap between successful polls, time from the last successful poll to the end). Saved as `devnet-sends-<run>.json` ([`data/devnet/sends`](../data/devnet/sends)).

## H4

`pedx-devnet h4 OUT SEND_LOG...` computes, per provider, the median and p99 of send → `finalized` over both bounds. The true median lies between the median of lower bounds and the median of upper bounds.

- **Confirmed** if the median of upper bounds is ≤ 1 s.
- **Refuted** if the median of lower bounds is > 1 s.
- **Undetermined** otherwise; both medians are reported.
- Also reported: median window width (upper − lower) and the number of windows wider than 600 ms. This is instrument resolution and does not enter the decision.
- `timeout`: polls kept answering but `finalized` did not appear within 60 s. It counts as a sample slower than 60 s, not as missing data.
- `unobserved`: polls failed for the last 5 s or more before the deadline. The instrument saw nothing, so the send is excluded from the medians and counted separately. `send_failed` and `execution_failed` are listed separately too.
- The `unobserved` rule was added on 1 December 2026 after a public burst where 198 of 200 polls of the third send got 429 while the transaction landed. That send is reclassified by the same rule; in logs written before it, the criterion is at least 17 failed polls (17 × 300 ms > 5 s).
- Limitation: the public devnet RPC blocks an IP for about 60 s after the third send in a row at about one-second spacing. In the 1 December burst exactly every third send was unobserved (12 of 36), while all 36 transactions landed. The rest of the series was therefore sent through Helius; public has 31 samples.
- Target p99: < 2 s on upper bounds.

## Recovery (H3)

`pedx-devnet recover RPC PROGRAM RECEIVER OUT`, per provider, once `pending.count = 200` and at least 48 hours have passed since the first credit.

With `--preliminary`, the client runs the same recovery and checks without the 48-hour rule, to find problems early. It is not an H3 verdict: the result is `preliminary-pass` or `preliminary-fail` with the age of the first credit in hours, reported separately as a baseline.

Inputs: the receiver's root keys, its account address, the program id and an RPC endpoint. Send logs are not used.

1. `getSignaturesForAddress` on the receiver, paginated to account creation; `getTransaction` for each signature, sequentially: at most 3 per second on Helius, 1 per second on public. On 429, up to 6 attempts: first pause 2 s, then 65 s, because the public devnet RPC blocks an IP for about 60 s. The client does not stop at the last ApplyPendingPq or SealPending: it takes every transfer in the receiver's history as part of the current pending bucket, which holds for this receiver.
2. Select PedKEM TransferPq instructions with the receiver as the second account; parse `wire::Transfer`. Deposit and Return records are not reconstructed; the measured log held transfers only. For the [v0.1.0 decoder](https://github.com/beriktassuly/pq-confidential-amounts-for-solana/blob/41f96dc09bd2b904ae118306d63f74de85120254/devnet/client/src/history.rs#L197-L203), the record lacked a source incarnation and recovery read it from the source account. For the [v0.3.1-format H3 repeat](https://github.com/beriktassuly/pq-confidential-amounts-for-solana/blob/b60d4b1efeda7c6dc84fd535d737586ebb0cd925/devnet/client/src/history.rs#L219-L225) and [v0.3.2](client/src/history.rs#L219-L225), use the historical `src_inc` and `ek_version` in the parsed instruction. Never substitute a current source account value when decoding these later formats offline. The source may have closed or been initialized again. These instructions describe version-specific decoding. The local profile tests do not repeat either network run.
3. Order by slot, and within a slot by position in the block (`getBlock`) when a slot holds more than one credit.
4. Fold the log from the bucket genesis.

Checks: exactly `pending.count` credits found; fold equals `pending.log.digest`; every credit opens with the receiver key (decapsulation, `C`, credit anchor); sum of commitments equals `pending.log.aggregate`. Credits that do not open stay in the fold and are listed separately.

**H3 is refuted** on a provider if any of the 200 credits is missing or any check fails. Missing means `null` or an error other than rate limiting. A transaction that could not be fetched only because of 429 after all attempts (`unfetched`) says nothing about history; if every problem is of that kind and `found + unfetched ≥ 200`, the result is **undetermined**, not refuted. This rule, the 65 s back-off and the public pacing were added on 2 December 2026 after the preliminary run (public: 199 of 200, one 429 after four 2-s retries; Helius: all 200 found and opened), before the run that decides H3. Time is reported, not judged: wall time, clean time (wall minus own pacing and 429 back-off), RPC calls, retries. Target clean time ≤ 30 s. Rate limits, transport errors and HTTP 5xx are retried: a request is attempted up to four times, `getTransaction` on devnet up to six.

## Mainnet, read only

`pedx-devnet mainnet RPC OUT`, per provider, budget 2,000 calls.

1. **History depth** at ages 1 h, 1 d, 2 d, 7 d, 30 d, 90 d, 180 d, 1 y. Slot ≈ current − age / mean slot time (`getRecentPerformanceSamples`). `getBlock` (signatures only), skipping at most 5 consecutive missing slots (`-32007`, `-32009`), then `getTransaction` for one signature in that block. Result: age → block available / transaction available.
2. **Finalized lag.** 10 minutes of `getSlot` at `processed`, `confirmed`, `finalized` once per second: 600 samples, 1,800 calls. The three calls go in one JSON-RPC batch, or in parallel if the provider rejects batches (reported). Lag is measured in slots and converted to seconds by mean slot time; median and p99.
3. **Budget.** 429 responses pause and retry; retries are counted. If the budget runs out, the number of samples taken is reported.

The probes fetch blocks and transactions by slot. The client does not call `getSignaturesForAddress` on mainnet, so the per-address index that recovery uses is not probed there.

## Report

Results are in [MEASUREMENTS.md](../MEASUREMENTS.md#h3-and-h4-devnet): H3 and H4 tables per provider, mainnet tables and limits. Raw outputs are in [`data`](../data).
