# Randomized encapsulation experiment

The default caller still uses `RootKeys::encrypt_registered_credit`. The additional client call is `RootKeys::encrypt_registered_credit_randomized(&payment, &address, &snapshot)`. Both belong to the existing `client` feature. Both return `Result<PreparedCredit, CreditError>` and use the same receiver, range prover and wire formats. No selector is sent on the wire. See [SPEC.md](SPEC.md) for registration and authenticated snapshot requirements.

## Attempts and errors

1. Obtain the correct authenticated receiver account and address. A mismatched address, mint, initialization flag, version or registered digest gives `RegistrationMismatch`. A wrong key digest or failed X-Wing parse gives `InvalidReceiverKey`. These checks precede both entropy requests.
2. The OS supplies 144 bytes through [getrandom 0.4.3](https://docs.rs/getrandom/0.4.3/getrandom/fn.fill.html). Failure gives `Entropy`. The common client uses this tuple for the opening, nonce and proof. An unrepresentable commitment gives `IdentityCommitment` before encapsulation.
3. **Default D** derives the 64-byte encapsulation input from the existing secret key and context. **Randomized R** requests 64 more bytes through a separate call to the same OS interface. Failure, even after a partial write, gives `EncapsulationEntropy` and no credit. R never calls the D seed derivation. No automatic retry or alternative mode is selected. Begin a whole new attempt to retry. Separate API calls do not isolate the two draws from a common generator failure.
4. Both clients use the same 1,216-byte receiver key, 1,120-byte ciphertext, 32-byte shared secret, 40-byte masked opening, 16-byte nonce, 32-byte commitment and 32-byte credit anchor. The receiver checks the opening and anchor. A successful program execution alone does not prove that the receiver can open a credit.

Wallet initialization is separate. `RootKeys::sample_ikm` requests 64 bytes and returns the OS error on failure. `derive` assumes secret independently sampled material. Both profiles derive the receiver seed in the original way. Neither repairs bad wallet setup. Exhaustive matches on `CreditError` in downstream code must cover the two added variants.

## Library boundary

The release [x-wing 0.1.1](https://static.crates.io/crates/x-wing/x-wing-0.1.1.crate) identifies [draft 06](https://www.ietf.org/archive/id/draft-connolly-cfrg-xwing-kem-06.html#section-5.4) in its README. The randomized wrapper in `src/lib.rs` lines 134–150 consumes 64 bytes and internally calls the deterministic primitive. Its first 32 bytes feed ML-KEM-768 and the other 32 feed X25519. This composition is also specified in [draft 11, §5.4.1](https://www.ietf.org/archive/id/draft-connolly-cfrg-xwing-kem-11.html#section-5.4.1). The receiving code retains the ordinary decapsulation type. Compatibility checks here cover specific algorithms and vectors, without asserting full conformance to either draft.

The public trait [kem 0.3.0](https://docs.rs/kem/0.3.0/kem/trait.Encapsulate.html) takes an infallible `CryptoRng` for `encapsulate_with_rng`. The client draws and checks all 64 bytes before invoking that method. Its private single-use reader consumes exactly the checked bytes. A changed library consumption contract would panic on overread or leftover bytes. That invariant is tested against the locked versions. A caller cannot supply test coins through this public API. The source's `zeroize` feature and local zeroizing buffers do not establish complete memory erasure.

The hybrid library uses [ml-kem 0.3.4](https://static.crates.io/crates/ml-kem/ml-kem-0.3.4.crate) internally. Its ML-KEM path passes the first half of the hybrid draw to `encapsulate_deterministic`. The standalone ML-KEM `encapsulate_with_rng` draws 32 bytes and then invokes that primitive. The Rust vector tests exercise both public randomized interfaces against the published inputs, including the direct ML-KEM interface separately. There is one hybrid encapsulation in the payment path.

[FIPS 203](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf) §§3.3, 6 and 7 distinguish internal functions from the checked public algorithms. The latter require appropriate fresh approved randomness for key generation and encapsulation and specify how to report failure. ML-KEM-768 requires an approved RBG with at least 192 bits of strength. We establish neither an approved generator nor a validated module, key generation procedure or erasure guarantee. The tests check functional agreement.

## What changes in the model

The original claims refer to D. A normal-randomness comparison for R requires an extra independent, secret uniform draw for each encapsulation, including those in attempts that later fail. This replaces the step that turns derived encapsulation coins into fresh coins. Subsequent receiver, proof and channel arguments retain their original assumptions, losses and attempt accounting. Any observable draw failure must be modeled, for example as a common schedule-independent stop. Actual OS calls are implementation choices, without a proof of this joint distribution.

The full supplied-randomness statement for D does not transfer to R. If all payment randomness is supplied, the independent-coins premise is absent. Even when only the 144-byte tuple is supplied and the extra draw stays sound, a repeated tuple does not force byte-identical credits in R. The credit commitment and nonce can repeat. A narrower proof would have to account for new encapsulations on all such repetitions. No robustness against compromise of the OS generator is claimed for R.

## Reproduction

On x86-64 GNU/Linux with the pinned toolchain and Cargo dependencies, use a fresh output directory. Build the ordinary control SBF program as described in the repository instructions and place it at `target/deploy/pedx_program.so`. The command for the recorded control is

```sh
S4_PROGRAM_SHA256=31601c2ebc7b5080467d592d37ba2706b0fe3cc8ec3a0618c112f93ded073539 bash scripts/kem-modes.sh
```

The script checks the ELF, runs library tests, executes four pairs in LiteSVM, prints the digest of each executable and writes the measurements under `target/kem-modes/` or the directory supplied as the first argument. For a new ELF, record its own digest and identify the run separately. The SBF test sets up two initialized accounts for each arm. It deposits and applies 200 units, performs an isolated proof check, expects rejection code 6013 and unchanged account bytes for the stale version, and then sends and applies the valid credit. These are separate emulator transactions. Transfer CU already includes U128 verification. The proof-only diagnostic is not added to it.

The release example measures one thread with [clock_gettime](https://man7.org/linux/man-pages/man2/clock_gettime.2.html) and independently records elapsed time with `Instant`. It uses 16 warm-up pairs and 128 measured pairs per operation. D and R alternate first position. Both start from identical public payment inputs and synthetic fixed wallets. The API draws fresh OS randomness for each arm. Each arm opens and proves its own credit. Preparations include validation, random draws, commitment work, encapsulation and sealing. Opening uses an existing receiver key. Proof timing covers `prove_transfer` only. Both proofs are checked outside the measured interval. Timing includes clock overhead and excludes fixture setup, logging and destruction of returned values.

The raw columns in `pairs.tsv` are S4, phase, zero-based pair index, order, operation, D and R thread CPU nanoseconds, then D and R elapsed nanoseconds. The summary reports marginal medians, the median paired difference R−D and the median within-pair ratio R/D. The descriptive 95% interval uses 5,000 resamples of 64 adjacent DR/RD blocks with replacement, Python seed 294, and one-based sorted ranks 125 and 4875. It measures within-run variation under the block resampling model. It cannot characterize other hosts or longer load drift. Both order-specific medians are included. Recompute with `python3 scripts/kem-modes.py target/kem-modes`.
