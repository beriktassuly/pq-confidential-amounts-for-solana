//! Host fixtures shared by the state-transition tests.
//!
//! The tests call program functions directly with in-memory accounts. On
//! the host an error does not roll back earlier writes, so tests that check
//! an unchanged state use rejections raised before the first write.
#![allow(dead_code)]

use super::*;
use bytemuck::{bytes_of, bytes_of_mut, Zeroable};
use pedx_core::wire::{AcceptedEntry, ExcludedEntry};

pub(super) static PROGRAM: Address = Address::new_from_array([1; 32]);
pub(super) static MINT: Address = Address::new_from_array([2; 32]);
pub(super) static DST: Address = Address::new_from_array([3; 32]);
pub(super) static SRC_A: Address = Address::new_from_array([4; 32]);
pub(super) static SRC_B: Address = Address::new_from_array([5; 32]);
pub(super) static SRC_C: Address = Address::new_from_array([6; 32]);
pub(super) static STRANGER: Address = Address::new_from_array([7; 32]);
pub(super) static AUTHORITY: Address = Address::new_from_array([8; 32]);
pub(super) const OWNER_KEY: Bytes32 = [9; 32];

pub(super) const DST_INC: [u8; 8] = [30; 8];
pub(super) const A_INC: [u8; 8] = [40; 8];
pub(super) const B_INC: [u8; 8] = [50; 8];
pub(super) const C_INC: [u8; 8] = [60; 8];

/// Public commitment `amount·G`; sums of these mirror sums of amounts.
pub(super) fn pt(amount: u64) -> Bytes32 {
    points::public_commitment(amount).unwrap()
}

pub(super) fn sum(values: &[Bytes32]) -> Bytes32 {
    values.iter().fold(points::IDENTITY, |acc, value| {
        points::add(acc, *value).unwrap()
    })
}

/// An initialised account of the test mint with empty pending and parked logs.
pub(super) fn mock(key: &Address, incarnation: [u8; 8]) -> MockAccount {
    let mut account = MockAccount::zeroed();
    account.mint = MINT.to_bytes();
    account.owner = OWNER_KEY;
    account.state.flags = INITIALIZED;
    account.state.max_pending = 64u64.to_le_bytes();
    account.state.incarnation = incarnation;
    account.state.anchor = wire::initial_anchor(MINT.as_array(), key.as_array(), &incarnation);
    account.state.pending.log = HashLog::empty(Domain::Pending, key.as_array(), &incarnation, 0);
    account.state.parked = HashLog::empty(Domain::Parked, key.as_array(), &incarnation, 0);
    account.state.return_overflow =
        HashLog::empty(Domain::Overflow, key.as_array(), &incarnation, 0);
    account
}

pub(super) fn owner_write(expected_seq: u64, marker: u8) -> OwnerWrite {
    OwnerWrite {
        ae: [marker; 40],
        anchor: [marker; 32],
        expected_seq: expected_seq.to_le_bytes(),
    }
}

/// One record of a pending bucket as the chain commits to it.
#[derive(Clone, Copy, Debug)]
pub(super) struct Rec {
    pub commitment: Bytes32,
    pub kind: u8,
    pub src: Bytes32,
    pub src_inc: [u8; 8],
    pub rest: Bytes32,
}

impl Rec {
    pub fn meta(&self) -> Bytes32 {
        journal::meta(self.kind, &self.src, &self.src_inc, &self.rest)
    }

    pub fn accepted(&self) -> AcceptedEntry {
        AcceptedEntry {
            commitment: self.commitment,
            meta: self.meta(),
        }
    }

    pub fn excluded(&self) -> ExcludedEntry {
        ExcludedEntry {
            commitment: self.commitment,
            kind: self.kind,
            src: self.src,
            src_inc: self.src_inc,
            rest: self.rest,
        }
    }

    /// The record a returned credit appends to the sender's pending log.
    pub fn return_meta(&self, returner: &Address, returner_inc: [u8; 8]) -> Bytes32 {
        journal::meta(
            journal::RETURN_KIND,
            returner.as_array(),
            &returner_inc,
            &self.meta(),
        )
    }
}

fn record(kind: u8, amount: u64, src: &Address, src_inc: [u8; 8], salt: u8) -> Rec {
    let mut rest = [salt; 32];
    rest[..8].copy_from_slice(&amount.to_le_bytes());
    Rec {
        commitment: pt(amount),
        kind,
        src: src.to_bytes(),
        src_inc,
        rest,
    }
}

pub(super) fn transfer_rec(amount: u64, src: &Address, src_inc: [u8; 8]) -> Rec {
    record(journal::TRANSFER_KIND, amount, src, src_inc, 0x21)
}

pub(super) fn return_rec(amount: u64, returner: &Address, returner_inc: [u8; 8]) -> Rec {
    record(journal::RETURN_KIND, amount, returner, returner_inc, 0x31)
}

pub(super) fn deposit_rec(amount: u64) -> Rec {
    Rec {
        commitment: pt(amount),
        kind: journal::DEPOSIT_KIND,
        src: DST.to_bytes(),
        src_inc: DST_INC,
        rest: journal::deposit_rest(amount),
    }
}

/// Appends `records` to the pending log of `account`, seals it and returns
/// the chain digest before each record; the last element is the sealed digest.
pub(super) fn seal_bucket(
    account: &mut MockAccount,
    key: &Address,
    records: &[Rec],
) -> Vec<Bytes32> {
    let mut prefixes = vec![account.state.pending.log.digest];
    for record in records {
        account
            .state
            .pending
            .log
            .append(Domain::Pending, record.commitment, record.meta())
            .unwrap();
        prefixes.push(account.state.pending.log.digest);
    }
    sealed::seal(&mut account.state, key.as_array()).unwrap();
    prefixes
}

#[derive(Clone, Copy, Debug)]
pub(super) enum Pick {
    Accept(Rec),
    Exclude(Rec),
}

/// ProcessSealedChunk instruction data in the SPEC wire format.
pub(super) fn chunk_data(prefix: &Bytes32, picks: &[Pick], owner: &OwnerWrite) -> Vec<u8> {
    chunk_data_with_available(prefix, picks, owner, points::IDENTITY)
}

pub(super) fn chunk_data_with_available(
    prefix: &Bytes32,
    picks: &[Pick],
    owner: &OwnerWrite,
    exp_available: Bytes32,
) -> Vec<u8> {
    let mut data = vec![wire::PROCESS];
    data.extend_from_slice(prefix);
    data.push(u8::try_from(picks.len()).unwrap());
    let mut bitmap = vec![0u8; picks.len().div_ceil(8)];
    for (index, pick) in picks.iter().enumerate() {
        if matches!(pick, Pick::Exclude(_)) {
            bitmap[index / 8] |= 1 << (index % 8);
        }
    }
    data.extend_from_slice(&bitmap);
    for pick in picks {
        match pick {
            Pick::Accept(record) => data.extend_from_slice(bytes_of(&record.accepted())),
            Pick::Exclude(record) => data.extend_from_slice(bytes_of(&record.excluded())),
        }
    }
    if picks.iter().any(|pick| matches!(pick, Pick::Accept(_))) {
        data.extend_from_slice(&exp_available);
        data.extend_from_slice(bytes_of(owner));
        data.extend_from_slice(&DST_INC);
    }
    data
}

/// An extra account passed to ProcessSealedChunk or after the fixed accounts.
pub(super) struct Source {
    pub key: Address,
    pub owner: Address,
    pub lamports: u64,
    pub writable: bool,
    pub data: Vec<u8>,
}

impl Source {
    pub fn live(key: &Address, incarnation: [u8; 8]) -> Self {
        Self::with_state(key, &mock(key, incarnation))
    }

    pub fn with_state(key: &Address, account: &MockAccount) -> Self {
        Self {
            key: *key,
            owner: PROGRAM,
            lamports: 1,
            writable: true,
            data: bytes_of(account).to_vec(),
        }
    }

    pub fn state(&self) -> MockAccount {
        *bytemuck::from_bytes::<MockAccount>(&self.data)
    }

    pub fn info(&mut self) -> AccountInfo<'_> {
        AccountInfo::new(
            &self.key,
            false,
            self.writable,
            &mut self.lamports,
            &mut self.data[..],
            &self.owner,
            false,
        )
    }
}

/// Runs ProcessSealedChunk for the account `DST` held in `destination`.
pub(super) fn run_chunk(
    destination: &mut MockAccount,
    sources: &mut [Source],
    data: &[u8],
) -> Result<(), ProgramError> {
    let Some(Instruction::Process(chunk)) = Instruction::parse(data) else {
        panic!("test chunk is not canonical");
    };
    let mut lamports = 1;
    let mut no_data: [u8; 0] = [];
    let account = AccountInfo::new(
        &DST,
        false,
        true,
        &mut lamports,
        &mut no_data,
        &PROGRAM,
        false,
    );
    let extra: Vec<AccountInfo> = sources.iter_mut().map(|source| source.info()).collect();
    sealed::process_chunk(
        &PROGRAM,
        &account,
        destination,
        &extra,
        &chunk,
        #[cfg(feature = "retained")]
        None,
    )
}

/// Account layout for a call through `process`.
pub(super) struct Setup {
    pub mode: u8,
    pub owner_signer: bool,
    pub owner_key: Address,
    pub mint_key: Address,
    pub mint_owner: Address,
    pub account_owner: Address,
    pub account_writable: bool,
}

impl Setup {
    pub fn new(mode: u8) -> Self {
        Self {
            mode,
            owner_signer: true,
            owner_key: Address::new_from_array(OWNER_KEY),
            mint_key: MINT,
            mint_owner: PROGRAM,
            account_owner: PROGRAM,
            account_writable: true,
        }
    }
}

/// Runs `process` with `[account DST, owner, mint, sources...]`.
pub(super) fn dispatch(
    setup: &Setup,
    account: &mut MockAccount,
    data: &[u8],
    sources: &mut [Source],
) -> Result<(), ProgramError> {
    let mut config = MintConfig {
        mode: setup.mode,
        authority: AUTHORITY.to_bytes(),
    };
    let mut lamports = [1u64; 3];
    let [account_lamports, owner_lamports, mint_lamports] = &mut lamports;
    let mut no_data: [u8; 0] = [];
    let mut infos = vec![
        AccountInfo::new(
            &DST,
            false,
            setup.account_writable,
            account_lamports,
            bytes_of_mut(account),
            &setup.account_owner,
            false,
        ),
        AccountInfo::new(
            &setup.owner_key,
            setup.owner_signer,
            false,
            owner_lamports,
            &mut no_data,
            &PROGRAM,
            false,
        ),
        AccountInfo::new(
            &setup.mint_key,
            false,
            false,
            mint_lamports,
            bytes_of_mut(&mut config),
            &setup.mint_owner,
            false,
        ),
    ];
    infos.extend(sources.iter_mut().map(|source| source.info()));
    let instruction = Instruction::parse(data).expect("test instruction is not canonical");
    process(&PROGRAM, &infos, instruction)
}

pub(super) fn deposit_data(amount: u64) -> Vec<u8> {
    let mut data = vec![wire::DEPOSIT];
    data.extend_from_slice(&amount.to_le_bytes());
    data
}

pub(super) fn apply_data(account: &MockAccount, owner: OwnerWrite) -> Vec<u8> {
    let apply = wire::Apply {
        expected_incarnation: account.state.incarnation,
        count: account.state.pending.log.count,
        digest: account.state.pending.log.digest,
        exp_available: points::add(account.state.available, account.state.pending.log.aggregate)
            .unwrap(),
        owner,
    };
    let mut data = vec![wire::APPLY];
    data.extend_from_slice(bytes_of(&apply));
    data
}

pub(super) fn withdraw_data(amount: u64, owner: OwnerWrite) -> Vec<u8> {
    let withdraw = wire::Withdraw {
        expected_incarnation: DST_INC,
        amount: amount.to_le_bytes(),
        exp_available: points::IDENTITY,
        owner,
    };
    let mut data = vec![wire::WITHDRAW];
    data.extend_from_slice(bytes_of(&withdraw));
    data
}

/// Small deterministic generator for schedule tests (xorshift64).
pub(super) struct Rng(pub u64);

impl Rng {
    pub fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    pub fn below(&mut self, bound: u64) -> u64 {
        self.next() % bound
    }
}
