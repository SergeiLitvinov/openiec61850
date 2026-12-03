//! Owned and caller-memory MMS composition over the existing provisional OSI/ACSE profile.
#[cfg(feature = "alloc")]
mod owned;
#[cfg(feature = "alloc")]
pub use owned::{
    ExpiredOperation, IdentifyResult, LogicalNodePage, MmsDispatchError, MmsEvent, MmsRunner,
    MmsRunnerError, NameListPage, NegativeResponse, NegotiatedClientParameters, OwnedData,
    PreparedServerOutputKind, ReadResult, ReconnectDecision, ReconnectPolicy, RetryClass,
};
mod borrowed;
mod group;
pub use group::{
    CallerMmsConnection, CallerMmsEndpointConnection, CallerMmsEndpointGroup,
    CallerMmsGroupSchedule, CallerMmsGroupStop, CallerMmsGroupTurn, CallerMmsListenError,
    CallerMmsListenStatus, CallerMmsListenerGroup, CallerMmsPollEndpoint, CallerMmsPollGroup,
};
mod storage;
pub use storage::{CallerMmsBufferError, CallerMmsBufferLayout};
mod typed;
pub use borrowed::{
    BorrowedMmsDispatchError, BorrowedMmsEvent, BorrowedMmsNegative, BorrowedMmsRunner,
    BorrowedMmsRunnerError, CallerMmsDrainState, CallerMmsEngineeringLease, CallerMmsIoProgress,
    CallerMmsPollError, CallerMmsPollTurn, MmsBuffers, MmsEndpointBuffers, MmsPhase,
};
pub use typed::{
    BorrowedMmsClient, BorrowedMmsClientAttachError, BorrowedMmsRequest, BorrowedMmsResponse,
    BorrowedMmsResponseValue, CallerMmsDiscoveredVariable, CallerMmsDiscoveryBatch,
    CallerMmsDiscoveryBatchLimits, CallerMmsDiscoveryBatchResponse, CallerMmsDiscoveryBatchSession,
    CallerMmsDiscoveryBatchUsage, CallerMmsDiscoveryLimits, CallerMmsDiscoveryPlan,
    CallerMmsDiscoverySession, CallerMmsDiscoveryState, CallerMmsDiscoveryUsage,
    CallerMmsInvokeHistory, CallerMmsInvokePolicy, CallerMmsInvokeSequence,
    CallerMmsJournalSession, CallerMmsNameListSession, CallerMmsReadContract,
    CallerMmsReadScheduler, CallerMmsReadSession, CallerMmsReadState, CallerMmsSchemaSlot,
    MmsOperation, MmsOperationSlot, MmsResponseLimits, TypedMmsClientError,
};

#[cfg(feature = "alloc")]
pub(crate) use owned::try_copy_octets;
