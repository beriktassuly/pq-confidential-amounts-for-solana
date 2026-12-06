use anyhow::{anyhow, bail, ensure, Context, Result};
use reqwest::{blocking::Client, StatusCode, Url};
use serde_json::{json, Value};
use std::{
    cell::Cell,
    thread,
    time::{Duration, Instant},
};

pub struct Rpc {
    client: Client,
    url: Url,
    mainnet: bool,
    pub provider: String,
    pub calls: Cell<usize>,
    pub retries: Cell<usize>,
    pub failures: Cell<usize>,
    pub pauses: Cell<Duration>,
    previous_transaction: Cell<Option<Instant>>,
}

#[derive(Debug)]
pub struct Rejected(pub i64);
impl std::fmt::Display for Rejected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "RPC rejected request with code {}", self.0)
    }
}
impl std::error::Error for Rejected {}

/// Transport failure, HTTP 5xx or an unreadable body: the request may be repeated.
/// The message never contains the URL, because the Helius URL carries the key.
#[derive(Debug)]
pub struct Transient(pub String);
impl std::fmt::Display for Transient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "RPC transient failure: {}", self.0)
    }
}
impl std::error::Error for Transient {}

pub fn result(value: &Value) -> Result<Value> {
    if let Some(error) = value.get("error") {
        return Err(Rejected(error["code"].as_i64().unwrap_or_default()).into());
    }
    value.get("result").cloned().context("missing RPC result")
}

pub fn request(id: usize, method: &str, params: Value) -> Value {
    json!({"jsonrpc":"2.0","id":id,"method":method,"params":params})
}

impl Rpc {
    pub fn new(mainnet: bool, provider: &str) -> Result<Self> {
        let host = match (mainnet, provider) {
            (false, "public") => "https://api.devnet.solana.com",
            (true, "public") => "https://api.mainnet-beta.solana.com",
            (false, "helius") => "https://devnet.helius-rpc.com",
            (true, "helius") => "https://mainnet.helius-rpc.com",
            _ => bail!("unknown RPC provider"),
        };
        let mut url = Url::parse(host)?;
        if provider == "helius" {
            let key = std::env::var("PEDX_RPC_KEY").context("PEDX_RPC_KEY not set")?;
            ensure!(!key.trim().is_empty(), "PEDX_RPC_KEY is empty");
            url.query_pairs_mut().append_pair("api-key", key.trim());
        }
        let client = Client::builder()
            .timeout(Duration::from_secs(6))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|_| anyhow!("cannot initialize HTTP client"))?;
        Ok(Self {
            client,
            url,
            mainnet,
            provider: provider.into(),
            calls: Cell::new(0),
            retries: Cell::new(0),
            failures: Cell::new(0),
            pauses: Cell::new(Duration::ZERO),
            previous_transaction: Cell::new(None),
        })
    }

    pub fn pause(&self, duration: Duration) {
        let start = Instant::now();
        thread::sleep(duration);
        self.pauses.set(self.pauses.get() + start.elapsed());
    }

    pub fn budget(&self, count: usize) -> bool {
        !self.mainnet || self.calls.get() + count <= 2_000
    }

    fn reserve(&self, count: usize) -> Result<()> {
        ensure!(self.budget(count), "RPC budget exhausted");
        self.calls.set(self.calls.get() + count);
        Ok(())
    }

    fn allow(&self, method: &str) -> Result<()> {
        ensure!(
            !self.mainnet
                || matches!(
                    method,
                    "getSlot" | "getRecentPerformanceSamples" | "getBlock" | "getTransaction"
                ),
            "mainnet method is not allowed"
        );
        Ok(())
    }

    fn post(client: &Client, url: &Url, data: &Value) -> Result<Value> {
        Self::post_within(client, url, data, None)
    }

    fn post_within(
        client: &Client,
        url: &Url,
        data: &Value,
        timeout: Option<Duration>,
    ) -> Result<Value> {
        let mut request = client.post(url.clone()).json(data);
        if let Some(timeout) = timeout {
            request = request.timeout(timeout);
        }
        let response = request
            .send()
            .map_err(|e| Transient(format!("transport (timeout={})", e.is_timeout())))?;
        let status = response.status();
        if status == StatusCode::TOO_MANY_REQUESTS {
            return Err(Rejected(429).into());
        }
        if status.is_server_error() {
            return Err(Transient(format!("HTTP {}", status.as_u16())).into());
        }
        ensure!(status.is_success(), "RPC HTTP {}", status.as_u16());
        response
            .json()
            .map_err(|_| Transient("unreadable JSON body".into()).into())
    }

    fn retry<T>(
        &self,
        cost: usize,
        attempts: usize,
        mut run: impl FnMut() -> Result<T>,
    ) -> Result<T> {
        for index in 0..attempts {
            self.reserve(cost)?;
            match run() {
                Ok(value) => return Ok(value),
                Err(error) => {
                    self.failures.set(self.failures.get() + 1);
                    if !is_retryable(&error) || index + 1 == attempts || !self.budget(cost) {
                        return Err(error);
                    }
                    self.retries.set(self.retries.get() + 1);
                    // The public devnet RPC blocks an IP for about 60 s; after the first
                    // 429, a short pause would only burn the remaining attempts.
                    let pause = if !self.mainnet && is_rate_limit(&error) && index > 0 {
                        Duration::from_secs(65)
                    } else {
                        Duration::from_secs(2)
                    };
                    self.pause(pause);
                }
            }
        }
        unreachable!()
    }

    pub fn call(&self, method: &str, params: Value) -> Result<Value> {
        self.allow(method)?;
        let body = request(1, method, params);
        let attempts = match method {
            "getSignatureStatuses" | "sendTransaction" => 1,
            // Recovery must not lose a credit to a temporary block: see `retry`.
            "getTransaction" if !self.mainnet => 6,
            _ => 4,
        };
        self.retry(1, attempts, || {
            if method == "getTransaction" && !self.mainnet {
                // The public endpoint blocked 3 calls per second in the preliminary run
                // on 2 December 2026, so it gets one per second.
                let interval = if self.provider == "public" { 1000 } else { 334 };
                if let Some(previous) = self.previous_transaction.get() {
                    let delay = Duration::from_millis(interval).saturating_sub(previous.elapsed());
                    if !delay.is_zero() {
                        self.pause(delay);
                    }
                }
                self.previous_transaction.set(Some(Instant::now()));
            }
            // A status poll that hangs would widen the H4 window; give up early and
            // let the next poll at the normal cadence try again.
            let timeout = if method == "getSignatureStatuses" {
                Some(Duration::from_millis(1500))
            } else {
                None
            };
            result(&Self::post_within(&self.client, &self.url, &body, timeout)?)
        })
    }

    pub fn slots(&self, batch: bool) -> Result<[i64; 3]> {
        let bodies: Vec<_> = ["processed", "confirmed", "finalized"]
            .iter()
            .enumerate()
            .map(|(i, commitment)| request(i + 1, "getSlot", json!([{"commitment":commitment}])))
            .collect();
        self.retry(3, 4, || {
            let replies = if batch {
                let reply = Self::post(&self.client, &self.url, &json!(bodies))?;
                if reply.get("error").is_some() {
                    result(&reply)?;
                }
                reply
                    .as_array()
                    .cloned()
                    .context("batch RPC did not return an array")?
            } else {
                let (client, url) = (&self.client, &self.url);
                thread::scope(|scope| -> Result<Vec<Value>> {
                    let requests: Vec<_> = bodies
                        .iter()
                        .map(|body| scope.spawn(move || Self::post(client, url, body)))
                        .collect();
                    requests
                        .into_iter()
                        .map(|handle| handle.join().map_err(|_| anyhow!("RPC worker failed"))?)
                        .collect()
                })?
            };
            let mut slots = [None; 3];
            for reply in replies {
                let id = reply["id"]
                    .as_u64()
                    .filter(|id| (1..=3).contains(id))
                    .context("bad getSlot id")?;
                slots[id as usize - 1] = result(&reply)?.as_i64();
            }
            match slots {
                [Some(processed), Some(confirmed), Some(finalized)] => {
                    Ok([processed, confirmed, finalized])
                }
                _ => bail!("incomplete getSlot sample"),
            }
        })
    }
}

pub fn is_rate_limit(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<Rejected>()
        .is_some_and(|err| matches!(err.0, 429 | -32429))
}

/// Rate limits and transient failures are repeated by `Rpc::retry`; anything else is final.
pub fn is_retryable(error: &anyhow::Error) -> bool {
    is_rate_limit(error) || error.downcast_ref::<Transient>().is_some()
}
