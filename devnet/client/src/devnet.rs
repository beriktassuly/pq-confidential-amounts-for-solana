use crate::rpc::{is_rate_limit, Rpc};
use crate::{read_json, write_json};
use anyhow::{anyhow, bail, ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use bytemuck::bytes_of;
use pedx_core::{
    crypto::{Channel, Opening, Payment, RootKeys},
    wire::{self, Apply, Init, MintConfig, MockAccount, Transfer},
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use solana_address::Address;
use solana_hash::Hash;
use solana_instruction::{AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_message::{v1, VersionedMessage};
use solana_signer::Signer;
use solana_transaction::versioned::VersionedTransaction;
use solana_zk_elgamal_proof_interface::instruction::ProofInstruction;
use solana_zk_sdk::{
    encryption::pedersen::PedersenOpening,
    zk_elgamal_proof_program::build_batched_range_proof_u128_data,
};
use std::{
    path::Path,
    str::FromStr,
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

#[derive(Serialize, Deserialize)]
pub struct Deployment {
    pub program_id: String,
    pub mint: String,
    pub sender: String,
    pub receiver: String,
    pub payer: String,
    pub setup_signatures: Vec<String>,
}

pub fn root(name: &str) -> Result<RootKeys> {
    let value = Zeroizing::new(std::env::var(name).with_context(|| format!("{name} not set"))?);
    let mut ikm = Zeroizing::new([0u8; 64]);
    hex::decode_to_slice(value.trim(), &mut *ikm).map_err(|_| anyhow!("invalid {name}"))?;
    Ok(RootKeys::derive(&ikm))
}

fn payer() -> Result<Keypair> {
    let value =
        Zeroizing::new(std::env::var("PEDX_DEVNET_PAYER").context("PEDX_DEVNET_PAYER not set")?);
    let bytes = Zeroizing::new(
        serde_json::from_str::<Vec<u8>>(&value).map_err(|_| anyhow!("invalid payer JSON"))?,
    );
    Keypair::try_from(bytes.as_slice()).map_err(|_| anyhow!("invalid payer keypair"))
}

pub fn account(rpc: &Rpc, owner: &Address, address: &Address) -> Result<MockAccount> {
    let result = rpc.call(
        "getAccountInfo",
        json!([address.to_string(), {"encoding":"base64","commitment":"finalized"}]),
    )?;
    let view = &result["value"];
    ensure!(
        view["owner"].as_str() == Some(&owner.to_string()),
        "unexpected account owner"
    );
    let raw = STANDARD.decode(view["data"][0].as_str().context("missing account data")?)?;
    bytemuck::try_pod_read_unaligned(&raw).map_err(|_| anyhow!("unexpected account layout"))
}

fn ix(program: Address, accounts: Vec<AccountMeta>, opcode: u8, payload: &[u8]) -> Instruction {
    let mut data = Vec::with_capacity(1 + payload.len());
    data.push(opcode);
    data.extend_from_slice(payload);
    Instruction {
        program_id: program,
        accounts,
        data,
    }
}

fn owner_accounts(address: Address, payer: Address, mint: Address) -> Vec<AccountMeta> {
    vec![
        AccountMeta::new(address, false),
        AccountMeta::new_readonly(payer, true),
        AccountMeta::new_readonly(mint, false),
    ]
}

fn sign(
    rpc: &Rpc,
    payer: &Keypair,
    signers: &[&Keypair],
    instructions: &[Instruction],
) -> Result<VersionedTransaction> {
    let result = rpc.call("getLatestBlockhash", json!([{"commitment":"finalized"}]))?;
    let hash = Hash::from_str(
        result["value"]["blockhash"]
            .as_str()
            .context("missing blockhash")?,
    )
    .map_err(|_| anyhow!("invalid blockhash"))?;
    let config = v1::TransactionConfig {
        compute_unit_limit: Some(450_000),
        loaded_accounts_data_size_limit: Some(1_000_000),
        ..v1::TransactionConfig::empty()
    };
    let message =
        v1::Message::try_compile_with_config(&payer.pubkey(), instructions, hash, config)?;
    Ok(VersionedTransaction::try_new(
        VersionedMessage::V1(message),
        signers,
    )?)
}

#[derive(Clone, Serialize)]
struct Bounds {
    lower_ms: u128,
    upper_ms: Option<u128>,
}

/// How a measured send ended. `summary::h4` treats `timeout` as a censored sample
/// (finalized later than 60 s) and excludes the other non-`finalized` outcomes.
#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
enum Outcome {
    Finalized,
    /// Polls kept answering, but `finalized` did not appear within 60 s.
    Timeout,
    /// Polls failed for the last 5 s or more before the deadline: no latency observation.
    Unobserved,
    SendFailed,
    ExecutionFailed,
}

#[derive(Serialize)]
pub struct Send {
    signature: String,
    provider: String,
    outcome: Outcome,
    sent_unix_ms: u128,
    slot: Option<u64>,
    processed: Bounds,
    confirmed: Bounds,
    finalized: Bounds,
    polls: Polls,
    failure: Option<String>,
}

/// How the status polls of one send went. A failed poll widens the window between
/// the lower and upper bound, so these explain wide windows in the H4 data.
#[derive(Clone, Copy, Default, Serialize)]
struct Polls {
    total: u32,
    failed: u32,
    rate_limited: u32,
    /// Largest gap between the ends of two consecutive successful polls.
    max_gap_ms: u128,
    /// Time from the last successful poll (or the send) to the end of polling.
    tail_ms: u128,
}

fn send(rpc: &Rpc, tx: &VersionedTransaction) -> Result<Send> {
    let encoded = STANDARD.encode(wincode::serialize(tx)?);
    let signature = tx
        .signatures
        .first()
        .context("missing transaction signature")?
        .to_string();
    let sent_unix_ms = SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis();
    let start = Instant::now();
    let mut bounds = [(); 3].map(|_| Bounds {
        lower_ms: 0,
        upper_ms: None,
    });
    let mut slot = None;
    let mut failure = None;
    let response = rpc.call(
        "sendTransaction",
        json!([encoded, {"encoding":"base64","preflightCommitment":"finalized"}]),
    );
    match response {
        Ok(ack) => ensure!(
            ack.as_str() == Some(&signature),
            "signature differs from signed transaction"
        ),
        Err(error) => {
            failure = Some(error.to_string());
            let [processed, confirmed, finalized] = bounds;
            return Ok(Send {
                signature,
                provider: rpc.provider.clone(),
                outcome: Outcome::SendFailed,
                sent_unix_ms,
                slot,
                processed,
                confirmed,
                finalized,
                polls: Polls::default(),
                failure,
            });
        }
    }
    let deadline = Duration::from_secs(60);
    let mut outcome = Outcome::Timeout;
    let mut polls = Polls::default();
    let mut last_success: Option<Duration> = None;
    let mut next = Duration::ZERO;
    while start.elapsed().max(next) < deadline {
        thread::sleep(next.saturating_sub(start.elapsed()));
        let observed_from = start.elapsed();
        next = observed_from + Duration::from_millis(300);
        let response = rpc.call(
            "getSignatureStatuses",
            json!([[signature], {"searchTransactionHistory":false}]),
        );
        let observed_by = start.elapsed();
        if observed_by > deadline {
            break;
        }
        polls.total += 1;
        // A failed poll keeps the normal cadence: `next` is already one interval after
        // this poll started, so a 429 never pushes the call rate above 1 per 300 ms.
        let status = match response {
            Ok(response) => response["value"][0].clone(),
            Err(error) => {
                polls.failed += 1;
                if is_rate_limit(&error) {
                    polls.rate_limited += 1;
                    rpc.retries.set(rpc.retries.get() + 1);
                }
                continue;
            }
        };
        if let Some(previous) = last_success.replace(observed_by) {
            polls.max_gap_ms = polls.max_gap_ms.max((observed_by - previous).as_millis());
        }
        if !status["err"].is_null() {
            outcome = Outcome::ExecutionFailed;
            failure = Some("transaction execution failed".into());
            break;
        }
        let rank = match status["confirmationStatus"].as_str() {
            Some("processed") => 1,
            Some("confirmed") => 2,
            Some("finalized") => 3,
            _ if status.is_null() => 0,
            _ => continue,
        };
        slot = status["slot"].as_u64().or(slot);
        for (i, bound) in bounds.iter_mut().enumerate() {
            if bound.upper_ms.is_some() {
                continue;
            }
            if rank > i {
                bound.upper_ms = Some(observed_by.as_millis());
            } else {
                bound.lower_ms = observed_from.as_millis();
            }
        }
        if rank == 3 {
            outcome = Outcome::Finalized;
            break;
        }
    }
    let [processed, confirmed, finalized] = bounds;
    let tail = start
        .elapsed()
        .min(deadline)
        .saturating_sub(last_success.unwrap_or(Duration::ZERO));
    polls.tail_ms = tail.as_millis();
    if finalized.upper_ms.is_none() && failure.is_none() {
        if tail > Duration::from_secs(5) {
            outcome = Outcome::Unobserved;
            failure = Some(format!(
                "status not observable: polls failed for the last {} ms",
                tail.as_millis()
            ));
        } else {
            failure = Some("finalized not observed within 60 s".into());
        }
    }
    Ok(Send {
        signature,
        provider: rpc.provider.clone(),
        outcome,
        sent_unix_ms,
        slot,
        processed,
        confirmed,
        finalized,
        polls,
        failure,
    })
}

fn finish_setup(
    rpc: &Rpc,
    payer: &Keypair,
    signers: &[&Keypair],
    instructions: &[Instruction],
) -> Result<String> {
    let measured = send(rpc, &sign(rpc, payer, signers, instructions)?)?;
    ensure!(
        measured.failure.is_none(),
        "setup transaction {}: {}",
        measured.signature,
        measured.failure.unwrap_or_default()
    );
    Ok(measured.signature)
}

fn create(
    rpc: &Rpc,
    payer: Address,
    account: Address,
    size: usize,
    program: Address,
) -> Result<Instruction> {
    let rent = rpc
        .call(
            "getMinimumBalanceForRentExemption",
            json!([size, {"commitment":"finalized"}]),
        )?
        .as_u64()
        .context("missing rent exemption amount")?;
    Ok(solana_system_interface::instruction::create_account(
        &payer,
        &account,
        rent,
        size as u64,
        &program,
    ))
}

pub fn install(program: Address, output: &Path, deploy_signature: String) -> Result<()> {
    ensure!(!output.exists(), "deployment file already exists");
    let rpc = Rpc::new(false, "public")?;
    let payer = payer()?;
    let sender_keys = root("PEDX_DEVNET_SENDER_IKM")?;
    let receiver_keys = root("PEDX_DEVNET_RECEIVER_IKM")?;
    let mint = Keypair::new();
    let sender = Keypair::new();
    let receiver = Keypair::new();
    let payer_address = payer.pubkey();
    let mint_address = mint.pubkey();
    let sender_address = sender.pubkey();
    let receiver_address = receiver.pubkey();
    let mut instructions = vec![
        create(
            &rpc,
            payer_address,
            mint_address,
            std::mem::size_of::<MintConfig>(),
            program,
        )?,
        ix(
            program,
            vec![
                AccountMeta::new(mint_address, false),
                AccountMeta::new_readonly(payer_address, true),
            ],
            0xe1,
            &[],
        ),
    ];
    for (address, keys, balance) in [
        (sender_address, &sender_keys, 1_000_000_000u64),
        (receiver_address, &receiver_keys, 0),
    ] {
        let owner = owner_accounts(address, payer_address, mint_address);
        let init = Init {
            ek_hash: keys.receiver_key(1).fingerprint(),
            ek_version: 1u32.to_le_bytes(),
            max_pending: 256u64.to_le_bytes(),
        };
        instructions.push(create(
            &rpc,
            payer_address,
            address,
            std::mem::size_of::<MockAccount>(),
            program,
        )?);
        instructions.push(ix(program, owner.clone(), 0xe0, &balance.to_le_bytes()));
        instructions.push(ix(program, owner, wire::INIT, bytes_of(&init)));
    }
    let amount = 1_000_000u64;
    let owner = owner_accounts(sender_address, payer_address, mint_address);
    instructions.push(ix(
        program,
        owner.clone(),
        wire::DEPOSIT,
        &amount.to_le_bytes(),
    ));
    let setup = finish_setup(
        &rpc,
        &payer,
        &[&payer, &mint, &sender, &receiver],
        &instructions,
    )?;
    // Persist public addresses as soon as they exist so a later RPC failure is diagnosable.
    let mut deployment = Deployment {
        program_id: program.to_string(),
        mint: mint_address.to_string(),
        sender: sender_address.to_string(),
        receiver: receiver_address.to_string(),
        payer: payer_address.to_string(),
        setup_signatures: vec![deploy_signature, setup],
    };
    write_json(output, &deployment)?;
    let state = account(&rpc, &program, &sender_address)?.state;
    let opening = Opening {
        amount,
        blinding: PedersenOpening::default(),
    };
    ensure!(
        state.pending.log.aggregate == opening.commitment().to_bytes(),
        "unexpected setup deposit"
    );
    let apply = Apply {
        count: state.pending.log.count,
        digest: state.pending.log.digest,
        exp_available: opening.commitment().to_bytes(),
        owner: sender_keys
            .owner_write(
                mint_address.as_array(),
                sender_address.as_array(),
                &state.incarnation,
                u64::from_le_bytes(state.anchor_seq),
                &opening,
            )
            .context("invalid setup owner sequence")?,
    };
    deployment.setup_signatures.push(finish_setup(
        &rpc,
        &payer,
        &[&payer],
        &[ix(program, owner, wire::APPLY, bytes_of(&apply))],
    )?);
    let available = account(&rpc, &program, &sender_address)?.state.available;
    ensure!(
        available == opening.commitment().to_bytes(),
        "setup apply did not create the expected balance"
    );
    write_json(output, &deployment)
}

pub fn series(provider: &str, deployment: &Path, output: &Path, count: u32) -> Result<()> {
    // Credit spacing is not part of H3 or H4, so a run may send a burst; 50 keeps one
    // run well inside the 30-minute job limit.
    ensure!((1..=50).contains(&count), "count must be 1..=50");
    let rpc = Rpc::new(false, provider)?;
    let deployment: Deployment = read_json(deployment)?;
    ensure!(
        deployment.setup_signatures.len() == 3,
        "devnet installation is incomplete"
    );
    let program = deployment.program_id.parse::<Address>()?;
    let mint = deployment.mint.parse::<Address>()?;
    let src = deployment.sender.parse::<Address>()?;
    let dst = deployment.receiver.parse::<Address>()?;
    let payer = payer()?;
    ensure!(
        payer.pubkey().to_string() == deployment.payer,
        "unexpected payer"
    );
    let sender = root("PEDX_DEVNET_SENDER_IKM")?;
    let receiver = root("PEDX_DEVNET_RECEIVER_IKM")?;
    let mut results = Vec::new();
    write_json(output, &results)?;
    let mut misses = 0;
    for _ in 0..count {
        let recipient = account(&rpc, &program, &dst)?;
        if u64::from_le_bytes(recipient.state.pending.log.count) >= 200 {
            break;
        }
        let version = u32::from_le_bytes(recipient.state.ek_version);
        let recipient_key = receiver.receiver_key(version);
        ensure!(
            recipient_key.fingerprint() == recipient.state.ek_hash,
            "receiver key does not match account"
        );
        let state = account(&rpc, &program, &src)?.state;
        let seq = u64::from_le_bytes(state.anchor_seq);
        let available = sender
            .open_balance(
                mint.as_array(),
                src.as_array(),
                &state.incarnation,
                seq,
                &state.available,
                &state.ae,
            )
            .context("sender balance opening is invalid")?;
        ensure!(
            state.anchor
                == sender.balance_anchor(
                    mint.as_array(),
                    src.as_array(),
                    &state.incarnation,
                    seq,
                    &available,
                ),
            "sender anchor mismatch"
        );
        let channel = Channel {
            mint: mint.to_bytes(),
            src: src.to_bytes(),
            dst: dst.to_bytes(),
            version,
        };
        let amount = rand::random_range(1..=1_000u64);
        let credit = sender
            .encrypt_credit(&Payment {
                channel: &channel,
                receiver_key: &recipient_key.public_key(),
                available: &available.commitment(),
                amount,
                out_counter: u64::from_le_bytes(state.out_counter),
            })
            .map_err(|_| anyhow!("credit encryption failed"))?;
        let remaining = Opening {
            amount: available
                .amount
                .checked_sub(amount)
                .context("insufficient mock balance")?,
            blinding: &available.blinding - &credit.opening.blinding,
        };
        let proof = build_batched_range_proof_u128_data(
            vec![&remaining.commitment(), &credit.opening.commitment()],
            vec![remaining.amount, credit.opening.amount],
            vec![64, 64],
            vec![&remaining.blinding, &credit.opening.blinding],
        )
        .map_err(|_| anyhow!("range proof creation failed"))?;
        let verify =
            ProofInstruction::VerifyBatchedRangeProofU128.encode_verify_proof(None, &proof);
        let e = credit.envelope;
        let payload = Transfer {
            commitment: e.commitment,
            ek_version: version.to_le_bytes(),
            src_inc: state.incarnation,
            ct: e.ct,
            enc: e.enc,
            nonce: e.nonce,
            credit_anchor: e.anchor,
            owner: sender
                .owner_write(
                    mint.as_array(),
                    src.as_array(),
                    &state.incarnation,
                    seq,
                    &remaining,
                )
                .context("invalid owner sequence")?,
        };
        let mut accounts = owner_accounts(src, payer.pubkey(), mint);
        accounts.insert(1, AccountMeta::new(dst, false));
        accounts.push(AccountMeta::new_readonly(
            solana_sdk_ids::sysvar::instructions::id(),
            false,
        ));
        let transfer = ix(program, accounts, wire::TRANSFER, bytes_of(&payload));
        let result = send(&rpc, &sign(&rpc, &payer, &[&payer], &[verify, transfer])?)?;
        let outcome = result.outcome;
        let failure = result.failure.clone().unwrap_or_default();
        results.push(result);
        write_json(output, &results)?;
        match outcome {
            Outcome::Finalized => misses = 0,
            // The transaction may still land (or, for SendFailed, may have been accepted
            // before the error). 90 s later its blockhash has expired, so the finalized
            // state is settled either way and the next credit is built on it.
            Outcome::Timeout | Outcome::Unobserved | Outcome::SendFailed => {
                misses += 1;
                ensure!(
                    misses < 3,
                    "series stopped after {misses} unconfirmed sends in a row: {failure}"
                );
                thread::sleep(Duration::from_secs(90));
            }
            // The program rejected the transfer on settled state: stop and look.
            Outcome::ExecutionFailed => bail!("series stopped: {failure}"),
        }
    }
    Ok(())
}
