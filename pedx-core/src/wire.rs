use crate::{journal::HashLog, Bytes32};
use bytemuck::{Pod, Zeroable};

pub const INIT: u8 = 0;
pub const DEPOSIT: u8 = 1;
pub const TRANSFER: u8 = 2;
pub const APPLY: u8 = 3;
pub const SEAL: u8 = 4;
pub const PROCESS: u8 = 5;
pub const WITHDRAW: u8 = 6;
pub const SET_MODE: u8 = 7;
pub const REQUEUE_RETURN: u8 = 8;

pub const ACTIVE: u8 = 0;
pub const GRACE: u8 = 1;
pub const FROZEN: u8 = 2;

/// Largest `max_pending` that InitAccount accepts; the smallest is 1.
pub const MAX_PENDING_LIMIT: u64 = 256;

/// Sequence zero is public. The owner signs Init, whose execution slot fixes
/// the incarnation. The opening and salt are both canonical all-zero strings.
pub fn initial_anchor(mint: &Bytes32, account: &Bytes32, incarnation: &[u8; 8]) -> Bytes32 {
    crate::sha256(&[
        &crate::tag::<13>(b"pedx1/anchor"),
        mint,
        account,
        incarnation,
        &[0; 8],
        &[0; 40],
        &[0; 32],
    ])
}

#[derive(Clone, Copy, Pod, Zeroable)]
#[repr(C)]
pub struct OwnerWrite {
    pub ae: [u8; 40],
    pub anchor: Bytes32,
    pub expected_seq: [u8; 8],
}

#[derive(Clone, Copy, Pod, Zeroable)]
#[repr(C)]
pub struct Init {
    pub ek_hash: Bytes32,
    pub ek_version: [u8; 4],
    pub max_pending: [u8; 8],
}

#[derive(Clone, Copy, Pod, Zeroable)]
#[repr(C)]
pub struct Transfer {
    pub commitment: Bytes32,
    pub ek_version: [u8; 4],
    pub src_inc: [u8; 8],
    pub ct: [u8; 1120],
    pub enc: [u8; 40],
    pub nonce: [u8; 16],
    pub credit_anchor: Bytes32,
    pub owner: OwnerWrite,
}

#[derive(Clone, Copy, Pod, Zeroable)]
#[repr(C)]
pub struct Apply {
    pub count: [u8; 8],
    pub digest: Bytes32,
    pub exp_available: Bytes32,
    pub owner: OwnerWrite,
    pub expected_incarnation: [u8; 8],
}

#[derive(Clone, Copy, Pod, Zeroable)]
#[repr(C)]
pub struct Withdraw {
    pub amount: [u8; 8],
    pub exp_available: Bytes32,
    pub owner: OwnerWrite,
    pub expected_incarnation: [u8; 8],
}

#[derive(Clone, Copy, Pod, Zeroable)]
#[repr(C)]
pub struct RequeueReturn {
    pub expected_incarnation: [u8; 8],
    pub prefix: Bytes32,
    pub commitment: Bytes32,
    pub meta: Bytes32,
}

#[derive(Clone, Copy, Pod, Zeroable)]
#[repr(C)]
pub struct AcceptedEntry {
    pub commitment: Bytes32,
    pub meta: Bytes32,
}

#[derive(Clone, Copy, Pod, Zeroable)]
#[repr(C)]
pub struct ExcludedEntry {
    pub commitment: Bytes32,
    pub kind: u8,
    pub src: Bytes32,
    pub src_inc: [u8; 8],
    pub rest: Bytes32,
}

pub enum ChunkEntry<'a> {
    Accepted(&'a AcceptedEntry),
    Excluded(&'a ExcludedEntry),
}

#[derive(Clone, Copy, Pod, Zeroable)]
#[repr(C)]
pub struct OwnerTrailer {
    pub exp_available: Bytes32,
    pub owner: OwnerWrite,
    pub expected_incarnation: [u8; 8],
}

pub struct Chunk<'a> {
    pub prefix: &'a Bytes32,
    pub trailer: Option<&'a OwnerTrailer>,
    count: u8,
    bitmap: &'a [u8],
    entries: &'a [u8],
}

impl<'a> Chunk<'a> {
    fn parse(payload: &'a [u8]) -> Option<Self> {
        let (prefix, rest) = payload.split_first_chunk()?;
        let (&count, rest) = rest.split_first()?;
        if count == 0 {
            return None;
        }
        let (bitmap, rest) = rest.split_at_checked(usize::from(count).div_ceil(8))?;
        if !count.is_multiple_of(8) && bitmap.last()? >> (count % 8) != 0 {
            return None;
        }
        let excluded = bitmap
            .iter()
            .map(|byte| byte.count_ones() as usize)
            .sum::<usize>();
        let accepted = usize::from(count) - excluded;
        let entry_len = accepted * core::mem::size_of::<AcceptedEntry>()
            + excluded * core::mem::size_of::<ExcludedEntry>();
        let (entries, trailer_bytes) = rest.split_at_checked(entry_len)?;
        let trailer = if accepted != 0 {
            Some(bytemuck::try_from_bytes(trailer_bytes).ok()?)
        } else if trailer_bytes.is_empty() {
            None
        } else {
            return None;
        };
        Some(Self {
            prefix,
            trailer,
            count,
            bitmap,
            entries,
        })
    }

    pub fn count(&self) -> u8 {
        self.count
    }

    pub fn entries(&self) -> impl Iterator<Item = ChunkEntry<'a>> + '_ {
        let mut bytes = self.entries;
        (0..usize::from(self.count)).map(move |index| {
            // Parsing validates the bitmap and total length. Both entry layouts
            // have byte alignment and their size follows the corresponding bit.
            if (self.bitmap[index / 8] >> (index % 8)) & 1 == 0 {
                let (entry, rest) = bytes.split_at(core::mem::size_of::<AcceptedEntry>());
                bytes = rest;
                ChunkEntry::Accepted(bytemuck::from_bytes(entry))
            } else {
                let (entry, rest) = bytes.split_at(core::mem::size_of::<ExcludedEntry>());
                bytes = rest;
                ChunkEntry::Excluded(bytemuck::from_bytes(entry))
            }
        })
    }
}

pub enum Instruction<'a> {
    Init(&'a Init),
    Deposit(u64),
    Transfer(&'a Transfer),
    Apply(&'a Apply),
    Seal,
    Process(Chunk<'a>),
    Withdraw(&'a Withdraw),
    SetMode(u8),
    RequeueReturn(&'a RequeueReturn),
}

impl<'a> Instruction<'a> {
    pub fn parse(data: &'a [u8]) -> Option<Self> {
        let (&opcode, payload) = data.split_first()?;
        match opcode {
            INIT => bytemuck::try_from_bytes(payload).ok().map(Self::Init),
            DEPOSIT => Some(Self::Deposit(u64::from_le_bytes(payload.try_into().ok()?))),
            TRANSFER => bytemuck::try_from_bytes(payload).ok().map(Self::Transfer),
            APPLY => bytemuck::try_from_bytes(payload).ok().map(Self::Apply),
            SEAL if payload.is_empty() => Some(Self::Seal),
            PROCESS => Chunk::parse(payload).map(Self::Process),
            WITHDRAW => bytemuck::try_from_bytes(payload).ok().map(Self::Withdraw),
            REQUEUE_RETURN => bytemuck::try_from_bytes(payload)
                .ok()
                .map(Self::RequeueReturn),
            SET_MODE => match payload {
                [mode @ ACTIVE..=FROZEN] => Some(Self::SetMode(*mode)),
                _ => None,
            },
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Pod, Zeroable)]
#[repr(C)]
pub struct Pending {
    pub log: HashLog,
    pub return_count: [u8; 8],
    pub bucket_seq: [u8; 8],
}

#[derive(Clone, Copy, Pod, Zeroable)]
#[repr(C)]
pub struct Sealed {
    pub log: HashLog,
    pub bucket_seq: [u8; 8],
}

#[derive(Clone, Copy, Pod, Zeroable)]
#[repr(C)]
pub struct Cursor {
    pub target: Bytes32,
    pub remaining: [u8; 8],
}

#[derive(Clone, Copy, Pod, Zeroable)]
#[repr(C)]
pub struct AccountState {
    pub flags: [u8; 4],
    pub ek_hash: Bytes32,
    pub ek_version: [u8; 4],
    pub available: Bytes32,
    pub ae: [u8; 40],
    pub anchor: Bytes32,
    pub anchor_seq: [u8; 8],
    pub pending: Pending,
    pub max_pending: [u8; 8],
    pub sealed: Sealed,
    pub cursor: Cursor,
    pub parked: HashLog,
    pub out_counter: [u8; 8],
    pub incarnation: [u8; 8],
    pub return_overflow: HashLog,
}

#[derive(Clone, Copy, Pod, Zeroable)]
#[repr(C)]
pub struct MockAccount {
    pub state: AccountState,
    pub mint: Bytes32,
    pub owner: Bytes32,
    pub public_balance: [u8; 8],
}

#[derive(Clone, Copy, Pod, Zeroable)]
#[repr(C)]
pub struct MintConfig {
    pub mode: u8,
    pub authority: Bytes32,
}

const _: () = assert!(core::mem::size_of::<AccountState>() == 528);
const _: () = assert!(core::mem::size_of::<Apply>() == 160);
const _: () = assert!(core::mem::size_of::<Withdraw>() == 128);
const _: () = assert!(core::mem::size_of::<OwnerTrailer>() == 120);
const _: () = assert!(core::mem::size_of::<RequeueReturn>() == 104);
const _: () = assert!(core::mem::size_of::<Transfer>() == 1332);
const _: () = assert!(core::mem::size_of::<AcceptedEntry>() == 64);
const _: () = assert!(core::mem::size_of::<ExcludedEntry>() == 105);
