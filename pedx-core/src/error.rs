/// Stable instruction rejection codes exposed as Solana custom errors.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum PedxError {
    InvalidWire = 6000,
    ModeBlocked = 6001,
    ModeRollback = 6002,
    WrongAuthority = 6003,
    PendingFull = 6004,
    OwnerSeq = 6005,
    PendingSnapshot = 6006,
    ZeroWithdraw = 6007,
    RangeProofUnavailable = 6008,
    RangeContextMismatch = 6009,
    IdentityCredit = 6010,
    IdentityRemainder = 6011,
    InvalidTransferPoint = 6012,
    RecipientMismatch = 6013,
    SealedOccupied = 6014,
    ChunkCount = 6015,
    ChunkDigest = 6016,
    ChunkGenesis = 6017,
    MissingReturnSource = 6018,
    ReturnSourceReadOnly = 6019,
    DepositExclusion = 6020,
    UnknownExclusionKind = 6021,
    SealedAggregate = 6022,
    ProofProbeMismatch = 6023,
    PublicFunds = 6024,
    SourceIncarnation = 6025,
    SelfTransfer = 6026,
    MaxPendingRange = 6027,
    ZeroDeposit = 6028,
    AvailableMismatch = 6029,
    OwnerIncarnation = 6030,
    OverflowEmpty = 6031,
    OverflowDigest = 6032,
    OverflowGenesis = 6033,
    OverflowAggregate = 6034,
}

impl PedxError {
    pub const fn code(self) -> u32 {
        self as u32
    }
}
