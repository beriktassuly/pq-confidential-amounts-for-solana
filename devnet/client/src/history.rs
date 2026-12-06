use crate::{
    devnet::{account, root},
    rpc::{is_rate_limit, Rpc},
    write_json,
};
use anyhow::{ensure, Context, Result};
use pedx_core::{
    crypto::{Channel, CreditEnvelope},
    journal::{self, Domain, HashLog},
    wire,
};
use serde_json::{json, Value};
use solana_address::Address;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    time::{Instant, SystemTime, UNIX_EPOCH},
};

pub fn transaction(rpc: &Rpc, signature: &str) -> Result<Value> {
    rpc.call("getTransaction", json!([signature, {"encoding":"json","commitment":"finalized","maxSupportedTransactionVersion":1}]))
}

pub fn block_signatures(rpc: &Rpc, slot: u64) -> Result<Value> {
    rpc.call(
        "getBlock",
        json!([slot, {"encoding":"json","transactionDetails":"signatures","rewards":false,
        "commitment":"finalized","maxSupportedTransactionVersion":1}]),
    )
}

struct Credit {
    slot: u64,
    timestamp: Option<u64>,
    signature: String,
    source: Address,
    transfer: wire::Transfer,
}

fn find_credit(
    tx: &Value,
    signature: &str,
    program: &Address,
    receiver: &Address,
) -> Result<Option<Credit>> {
    if !tx["meta"]["err"].is_null() {
        return Ok(None);
    }
    let message = &tx["transaction"]["message"];
    let keys = message["accountKeys"]
        .as_array()
        .context("RPC transaction lacks account keys")?;
    let key = |index: &Value| -> Option<&str> {
        keys.get(usize::try_from(index.as_u64()?).ok()?)?.as_str()
    };
    let program = program.to_string();
    let receiver = receiver.to_string();
    for ix in message["instructions"]
        .as_array()
        .context("RPC transaction lacks instructions")?
    {
        if key(&ix["programIdIndex"]) != Some(&program)
            || key(&ix["accounts"][1]) != Some(&receiver)
        {
            continue;
        }
        let data = bs58::decode(
            ix["data"]
                .as_str()
                .context("missing PedX instruction data")?,
        )
        .into_vec()?;
        if let Some(wire::Instruction::Transfer(transfer)) = wire::Instruction::parse(&data) {
            let source = key(&ix["accounts"][0])
                .context("missing source account")?
                .parse()?;
            return Ok(Some(Credit {
                slot: tx["slot"].as_u64().context("transaction slot missing")?,
                timestamp: tx["blockTime"].as_u64(),
                signature: signature.into(),
                source,
                transfer: *transfer,
            }));
        }
    }
    Ok(None)
}

/// `preliminary` skips the 48-hour rule: the same recovery and checks, run early to
/// find problems before the real H3 run. Its result is never an H3 verdict.
pub fn recover(
    provider: &str,
    program: Address,
    receiver: Address,
    output: &Path,
    preliminary: bool,
) -> Result<()> {
    let start = Instant::now();
    let rpc = Rpc::new(false, provider)?;
    let keys = root("PEDX_DEVNET_RECEIVER_IKM")?;
    let snapshot = account(&rpc, &program, &receiver)?;
    let state = snapshot.state;
    let count = u64::from_le_bytes(state.pending.log.count);
    ensure!(
        count == 200,
        "recovery requires 200 finalized pending credits"
    );
    let mut history = Vec::new();
    let mut before = None::<String>;
    let mut unique = BTreeSet::new();
    loop {
        let mut config = json!({"commitment":"finalized","limit":1000});
        if let Some(cursor) = &before {
            config["before"] = json!(cursor);
        }
        let page = rpc.call(
            "getSignaturesForAddress",
            json!([receiver.to_string(), config]),
        )?;
        let list = page.as_array().context("invalid signature history")?;
        if list.is_empty() {
            break;
        }
        for row in list {
            let signature = row["signature"]
                .as_str()
                .context("history signature missing")?
                .to_owned();
            ensure!(
                unique.insert(signature.clone()),
                "history pagination repeated a signature"
            );
            history.push(signature);
        }
        before = history.last().cloned();
        if list.len() < 1000 {
            break;
        }
    }
    let mut credits = Vec::new();
    let mut missing = Vec::new();
    // Still rate-limited after all retries: the instrument could not fetch it, which
    // says nothing about whether the history holds it.
    let mut unfetched = Vec::new();
    for signature in history {
        match transaction(&rpc, &signature) {
            Err(error) if is_rate_limit(&error) => unfetched.push(signature),
            Ok(tx) if !tx.is_null() => match find_credit(&tx, &signature, &program, &receiver) {
                Ok(Some(credit)) => credits.push(credit),
                Ok(None) => {}
                Err(error) => missing.push(json!({"signature":signature,"reason":error.to_string()})),
            },
            value => missing.push(json!({"signature":signature,"reason":value.err().map_or_else(|| "transaction unavailable".into(), |e| e.to_string())})),
        }
    }
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let first = credits.iter().filter_map(|credit| credit.timestamp).min();
    let age_hours = first.map(|first| now.saturating_sub(first) as f64 / 3600.0);
    ensure!(
        preliminary || age_hours.is_some_and(|age| age >= 48.0),
        "cannot verify that the first recoverable credit is at least 48 hours old"
    );
    let mut by_slot = BTreeMap::<u64, Vec<Credit>>::new();
    for credit in credits {
        by_slot.entry(credit.slot).or_default().push(credit);
    }
    let mut collisions = Vec::new();
    let mut unopened = Vec::new();
    let mut source_incarnations = BTreeMap::new();
    let mut log = HashLog::empty(
        Domain::Pending,
        receiver.as_array(),
        &state.incarnation,
        u64::from_le_bytes(state.pending.bucket_seq),
    );
    for (slot, mut group) in by_slot {
        if group.len() > 1 {
            collisions.push(slot);
            let block = block_signatures(&rpc, slot)?;
            let signatures = block["signatures"]
                .as_array()
                .context("block ordering unavailable")?;
            let order: BTreeMap<_, _> = signatures
                .iter()
                .enumerate()
                .filter_map(|(index, value)| value.as_str().map(|signature| (signature, index)))
                .collect();
            ensure!(
                group
                    .iter()
                    .all(|credit| order.contains_key(credit.signature.as_str())),
                "credit missing from finalized block"
            );
            group.sort_by_key(|credit| order[credit.signature.as_str()]);
        }
        for credit in group {
            let source_inc = match source_incarnations.entry(credit.source) {
                std::collections::btree_map::Entry::Occupied(entry) => *entry.get(),
                std::collections::btree_map::Entry::Vacant(entry) => {
                    *entry.insert(account(&rpc, &program, &credit.source)?.state.incarnation)
                }
            };
            let t = credit.transfer;
            let version = u32::from_le_bytes(t.ek_version);
            let channel = Channel {
                mint: snapshot.mint,
                src: credit.source.to_bytes(),
                dst: receiver.to_bytes(),
                version,
            };
            let envelope = CreditEnvelope {
                commitment: t.commitment,
                ct: t.ct,
                enc: t.enc,
                nonce: t.nonce,
                anchor: t.credit_anchor,
            };
            // A credit that does not open still belongs to the journal: append it anyway, so
            // that "history incomplete" (digest) and "cannot open" (this list) stay separate.
            if keys
                .receiver_key(version)
                .open_credit(&channel, &envelope)
                .is_none()
            {
                unopened.push(credit.signature.clone());
            }
            let meta = journal::meta(
                journal::TRANSFER_KIND,
                credit.source.as_array(),
                &source_inc,
                &journal::transfer_rest(&t.ct, &t.enc, &t.nonce, &t.credit_anchor),
            );
            log.append(Domain::Pending, t.commitment, meta)
                .context("invalid credit commitment")?;
        }
    }
    let total = start.elapsed();
    let found = u64::from_le_bytes(log.count);
    let complete =
        missing.is_empty() && unopened.is_empty() && log.count == state.pending.log.count;
    let digest_matches = log.digest == state.pending.log.digest;
    let aggregate_matches = log.aggregate == state.pending.log.aggregate;
    let clean = total.saturating_sub(rpc.pauses.get());
    let passed = complete && unfetched.is_empty() && digest_matches && aggregate_matches;
    // Only unfetched signatures stand between the result and a full check: no verdict.
    let instrument_limited = !passed
        && missing.is_empty()
        && unopened.is_empty()
        && !unfetched.is_empty()
        && found + unfetched.len() as u64 >= count;
    write_json(
        output,
        &json!({"provider":provider,
        "h3":match (preliminary, passed, instrument_limited) {
            (false, true, _) => "confirmed",
            (false, false, true) => "undetermined",
            (false, false, false) => "refuted",
            (true, true, _) => "preliminary-pass",
            (true, false, true) => "preliminary-undetermined",
            (true, false, false) => "preliminary-fail",
        },
        "first_credit_age_hours":age_hours,
        "expected":count,"found":found,"opened":found - unopened.len() as u64,"unopened":unopened,
        "missing":missing,"unfetched":unfetched,"digest_matches":digest_matches,
        "aggregate_matches":aggregate_matches,"slots_requiring_block_order":collisions,
        "wall_ms":total.as_millis(),"clean_ms":clean.as_millis(),"calls":rpc.calls.get(),"retries":rpc.retries.get(),"failures":rpc.failures.get()}),
    )
}
