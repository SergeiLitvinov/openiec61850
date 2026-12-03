//! Runtime-independent MMS server association and connection policy.
//!
//! Standard baseline: ISO 9506-1:2003 and ISO 9506-2:2003, Edition 2.
//! Verification: `PROVISIONAL`.

use crate::confirmed::ConfirmedError;
use crate::{BitString, InitiateRequest, MmsError, MmsSliceError};
use core::{error::Error, fmt};
/// Server-side ObtainFile in caller-owned memory.
pub mod obtain_file;
#[cfg(feature = "alloc")]
mod owned;
#[cfg(feature = "alloc")]
pub use owned::{
    ConfirmedPduHandler, ConfirmedServiceHandler, NegotiatedServerParameters, ServerAssociation,
    ServerServiceResponse,
};
/// Shared Direct/SBO control lifecycle and explicit caller-owned scheduled-command storage.
pub mod control;
/// Caller-owned CO wire endpoint bound to the original IED model.
pub mod control_service;
mod reengineering;
pub use reengineering::{
    CallerMmsBrcbHistoryReconfiguration, CallerMmsModelProducerEngineering,
    CallerMmsModelProducerError, CallerMmsModelProducerPublication, CallerMmsModelServicesError,
    publish_caller_model_control_bindings_drained, publish_caller_model_data_producers_drained,
    publish_caller_model_declarations_drained,
    publish_caller_model_producers_control_bindings_drained,
    publish_caller_model_producers_drained, publish_caller_model_producers_history_drained,
    publish_caller_model_service_declarations_drained, publish_caller_model_services_drained,
    rebind_caller_model_services_drained,
};
mod information;
pub use information::{CallerMmsInformationError, CallerMmsInformationServices};
mod directory_page;
pub use directory_page::CallerMmsDirectoryLimits;
mod model_attributes;
pub use model_attributes::{
    CallerMmsVariableAttributesAccess, CallerMmsVariableAttributesError,
    CallerMmsVariableAttributesLimits, CallerMmsVariableAttributesRequest,
};
mod model_directory;
pub use model_directory::{
    CallerMmsModelDirectoryCandidate, CallerMmsModelDirectoryDenyAll, CallerMmsModelDirectoryError,
    CallerMmsModelDirectoryPolicy, CallerMmsModelDirectoryRequest,
};
mod named_directory;
pub use named_directory::{
    CallerNamedListDirectoryDenyAll, CallerNamedListDirectoryEntryAccess,
    CallerNamedListDirectoryError, CallerNamedListDirectoryLimits, CallerNamedListDirectoryPolicy,
    CallerNamedListDirectoryRequest,
};
mod named_lists;
pub use named_lists::{
    CallerMmsBoundDataSet, CallerMmsNamedLogSampleError, CallerMmsNamedLogSnapshot,
    CallerNamedList, CallerNamedListAttachError, CallerNamedListAttributesAccess,
    CallerNamedListBatchError, CallerNamedListBindingError, CallerNamedListDefineAccess,
    CallerNamedListDeleteAccess, CallerNamedListDeleteMatch, CallerNamedListError,
    CallerNamedListIdentity, CallerNamedListLimits, CallerNamedListManagementDenyAll,
    CallerNamedListManagementPolicy, CallerNamedListPreparedBatch, CallerNamedListProjected,
    CallerNamedListRegistry, CallerNamedListSlot, CallerNamedListUpdate, CallerNamedListUpdateSlot,
};
mod model;
pub use model::{
    CallerMmsAccessBatch, CallerMmsAccessOperation, CallerMmsAccessPolicy, CallerMmsAccessRequest,
    CallerMmsCandidatePublication, CallerMmsCandidateReportError, CallerMmsCandidateReportPlan,
    CallerMmsDenyAll, CallerMmsDetachedService, CallerMmsEventBinding, CallerMmsEventError,
    CallerMmsEventTrigger, CallerMmsEventWorkspace, CallerMmsJournalRecord,
    CallerMmsLoggedWriteError, CallerMmsModel, CallerMmsModelAttachError, CallerMmsModelConsumer,
    CallerMmsModelError, CallerMmsModelLimits, CallerMmsModelPublicationError,
    CallerMmsModelVersion, CallerMmsNamedListAccess, CallerMmsPreparedWrite,
    CallerMmsPublicationError, CallerMmsReadLimits, CallerMmsReportMemberMapping,
    CallerMmsReportPublication, CallerMmsSelectionFailure, CallerMmsSnapshotMember,
    CallerMmsSnapshotPublication, CallerMmsSnapshotReportError, CallerMmsSnapshotReportPlan,
    CallerMmsVariable, CallerMmsWrite, CallerMmsWriteBuffer, CallerMmsWriteLimits,
};
mod log_control;
pub use log_control::{
    CallerMmsLcbAccessPolicy, CallerMmsLcbAttribute, CallerMmsLcbBinding, CallerMmsLcbDestination,
    CallerMmsLcbDestinationConfig, CallerMmsLcbGroupService, CallerMmsLcbGroupTarget,
    CallerMmsLcbGroupWorkspace, CallerMmsLcbMetadata, CallerMmsLcbNamedService,
    CallerMmsLcbReadTarget, CallerMmsLcbReconfiguration, CallerMmsLcbReconfigurationError,
    CallerMmsLcbReconfigurationSlot, CallerMmsLcbSelectionAccess, CallerMmsLcbService,
    CallerMmsLcbServiceContext, CallerMmsLcbServiceError, CallerMmsLcbServiceWorkspace,
    CallerMmsLogCommand,
};
mod brcb_history;
mod producer_reconfiguration;
mod publication_schedule;
mod rcb_service;
pub use brcb_history::{
    CallerBrcbDeliveryScheduleError, CallerBrcbDeliveryScheduler, CallerBrcbDeliverySelection,
    CallerBrcbDeliverySource, CallerBrcbHistory, CallerBrcbHistoryCursor,
    CallerBrcbHistoryDelivery, CallerBrcbHistoryError, CallerBrcbHistoryRecordInfo,
    CallerBrcbHistoryRelocationError, CallerBrcbHistorySlot, CallerBrcbPrincipal,
    CallerBrcbReportRuntime,
};
pub use producer_reconfiguration::*;
mod report_sampling;
pub use log_control::{
    CallerMmsLogControl, CallerMmsLogControlError, CallerMmsLogEventTarget,
    CallerMmsLogJournalDestination, CallerMmsLogSampleError, CallerMmsLogScheduleError,
    CallerMmsLogScheduler, CallerMmsLogSnapshot, CallerMmsLogSnapshotTarget,
    CallerMmsPreparedLogControl, CallerMmsPreparedLogEvent, CallerMmsPreparedLogTurn,
    CallerMmsRoutedLogEventTarget, CallerMmsRoutedLogGroup, CallerMmsRoutedLogPending,
    CallerMmsRoutedLogSource, CallerMmsSharedLogEventTarget, CallerMmsSharedLogGroup,
};
pub use publication_schedule::*;
pub use rcb_service::{
    CallerMmsIedLogSource, CallerMmsIedSettingCoordinator, CallerMmsProducerDataWorkspace,
    CallerMmsRcbAccessPolicy, CallerMmsRcbBinding, CallerMmsRcbDataError, CallerMmsRcbDataFailure,
    CallerMmsRcbDataWorkspace, CallerMmsRcbDenyAll, CallerMmsRcbGroupCandidate,
    CallerMmsRcbGroupService, CallerMmsRcbGroupTarget, CallerMmsRcbGroupWorkspace,
    CallerMmsRcbReadTarget, CallerMmsRcbService, CallerMmsRcbServiceContext,
    CallerMmsRcbServiceError, CallerMmsRcbServiceWorkspace, CallerMmsSettingDataSets,
    CallerMmsSettingWrite,
};
pub use report_sampling::{
    CallerMmsBufferedPublication, CallerMmsBufferedReportPlan, CallerMmsHistoryCapture,
    CallerMmsHistoryCaptureKind, CallerMmsHistoryGroupError, CallerMmsNamedHistoryError,
    CallerMmsNamedHistoryWorkspace, CallerMmsPreparedBufferedHistory,
    CallerMmsPreparedBufferedReport, CallerMmsPreparedReportChange, CallerMmsPreparedReportControl,
    CallerMmsPreparedReportSample, CallerMmsReportAssociation, CallerMmsReportChangeBuffer,
    CallerMmsReportChangeError, CallerMmsReportChangeSlot, CallerMmsReportChangeStaging,
    CallerMmsReportCommand, CallerMmsReportEventStaging, CallerMmsReportEventTarget,
    CallerMmsReportProvenance, CallerMmsReportProvenanceError, CallerMmsReportRuntime,
    CallerMmsReportRuntimeAttachError, CallerMmsReportRuntimeError, CallerMmsReportRuntimeWork,
    CallerMmsReportSampleClock, CallerMmsReportSampleConfig, CallerMmsReportSampleError,
    CallerMmsReportWork, commit_caller_buffered_history_group,
};
mod value;
pub use value::{
    CallerMmsInitializationError, CallerMmsInitializationFailure, CallerMmsInitializationLimits,
    CallerMmsValue, CallerMmsValueAttachError, CallerMmsValueError, CallerMmsVariableSeed,
    initialize_caller_model,
};
mod data_services;
mod error_responder;
mod typed;
pub use data_services::{
    CallerMmsControlDataWorkspace, CallerMmsControlDirectoryError, CallerMmsDataServiceBuffers,
    CallerMmsDataServiceError, CallerMmsDataServiceLimits, CallerMmsDirectoryDataServiceError,
    CallerMmsDirectoryDataServices, CallerMmsIedDirectoryError, CallerMmsLocalDataServices,
    CallerMmsSettingDataError,
};
pub use error_responder::{
    CallerMmsErrorResponder, CallerMmsErrorResponseError, CallerMmsErrorResponsePolicy,
    CallerMmsNegativeReply,
};
pub use typed::{
    BorrowedServerRequest, CallerMmsRequestRejectAdapter, CallerMmsRequestRejectError,
    CallerMmsRequestRejectPolicy, CallerMmsServiceAdapter, CallerMmsServiceHandler,
    ServerServiceError, ServerServiceLimits, TypedMmsHandlerError, decode_server_request,
    validate_server_response,
};
mod borrowed;
pub use borrowed::{
    BorrowedNegotiatedServerParameters, BorrowedServerAssociation, BorrowedServerBuffers,
    CallerConfirmedPduHandler,
};

/// Server-side MMS association state.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ServerState {
    /// No accepted MMS association exists.
    #[default]
    Idle,
    /// Initiate negotiation completed successfully.
    Associated,
}

/// Immutable server negotiation limits and capabilities.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ServerPolicy<'a> {
    /// Maximum accepted or emitted confirmed MMS PDU size.
    pub max_confirmed_pdu_size: usize,
    /// Optional implementation-specific maximum received PDU detail.
    pub local_detail_called: Option<u32>,
    /// Maximum simultaneous confirmed requests accepted from a client.
    pub max_outstanding_calling: u16,
    /// Maximum simultaneous confirmed requests initiated by the server.
    pub max_outstanding_called: u16,
    /// Maximum supported data nesting level.
    pub max_nesting_level: Option<u16>,
    /// Supported MMS version.
    pub version: u16,
    /// Supported MMS parameter capability bits.
    pub parameter_cbb: BitString<'a>,
    /// Services exposed by the server.
    pub services_supported: BitString<'a>,
}

/// Confirmed-service dispatch failure.
#[derive(Clone, Eq, PartialEq)]
pub enum DispatchError<E> {
    /// Association, framing, or resource-policy failure.
    Server(ServerError),
    /// Application handler rejected the request.
    Handler(E),
}
// Do not invoke opaque backend/application formatters through ordinary diagnostics.
impl<E: core::fmt::Debug> core::fmt::Debug for DispatchError<E> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Server(value_0) => f.debug_tuple("Server").field(value_0).finish(),
            Self::Handler(_) => f.debug_tuple("Handler").field(&"[REDACTED]").finish(),
        }
    }
}

impl<E: fmt::Display> fmt::Display for DispatchError<E> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Server(error) => error.fmt(formatter),
            Self::Handler(_) => formatter.write_str("MMS service handler failed"),
        }
    }
}

impl<E: Error + 'static> Error for DispatchError<E> {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Server(error) => Some(error),
            Self::Handler(error) => Some(error),
        }
    }
}

impl<E> From<ServerError> for DispatchError<E> {
    fn from(error: ServerError) -> Self {
        Self::Server(error)
    }
}

/// Server association or policy failure.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ServerError {
    /// An operation is invalid in the current state.
    InvalidState {
        /// Required state.
        expected: ServerState,
        /// Current state.
        actual: ServerState,
    },
    /// The peer proposed an unsupported MMS version.
    UnsupportedVersion {
        /// Server version.
        supported: u16,
        /// Peer version.
        proposed: u16,
    },
    /// A zero outstanding-request capacity cannot form an association.
    ZeroOutstandingCapacity,
    /// A confirmed PDU exceeds the configured connection policy.
    ConfirmedPduLimit(usize),
    /// Caller byte storage is smaller than the complete negotiated requirement.
    StorageTooSmall {
        /// Required storage resource.
        resource: &'static str,
        /// Complete required byte count.
        required: usize,
    },
    /// Handler reported a response length outside its supplied scratch slice.
    InvalidResponseLength {
        /// Handler reported bytes.
        returned: usize,
        /// Supplied response scratch capacity.
        capacity: usize,
    },
    /// Initiate encoding or decoding failed.
    Mms(MmsError),
    /// Confirmed-request tracking failed.
    Confirmed(ConfirmedError),
    /// A handler returned a malformed Confirmed-ErrorPDU.
    Negative(crate::error_pdu::ErrorPduError),
}

impl fmt::Display for ServerError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidState { expected, actual } => {
                write!(formatter, "MMS server is {actual:?}, expected {expected:?}")
            }
            Self::UnsupportedVersion {
                supported,
                proposed,
            } => write!(
                formatter,
                "unsupported MMS version {proposed}; server supports {supported}"
            ),
            Self::ZeroOutstandingCapacity => {
                formatter.write_str("MMS outstanding-request capacity is zero")
            }
            Self::ConfirmedPduLimit(limit) => {
                write!(formatter, "confirmed MMS PDU exceeds limit {limit}")
            }
            Self::StorageTooSmall { resource, required } => {
                write!(formatter, "MMS {resource} requires {required} bytes")
            }
            Self::InvalidResponseLength { returned, capacity } => write!(
                formatter,
                "MMS handler returned {returned} bytes for capacity {capacity}"
            ),
            Self::Mms(error) => error.fmt(formatter),
            Self::Confirmed(error) => error.fmt(formatter),
            Self::Negative(error) => error.fmt(formatter),
        }
    }
}

impl Error for ServerError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Mms(error) => Some(error),
            Self::Confirmed(error) => Some(error),
            Self::Negative(error) => Some(error),
            _ => None,
        }
    }
}

impl From<MmsError> for ServerError {
    fn from(error: MmsError) -> Self {
        Self::Mms(error)
    }
}

impl From<ConfirmedError> for ServerError {
    fn from(error: ConfirmedError) -> Self {
        Self::Confirmed(error)
    }
}

fn bit_len(value: BitString<'_>) -> usize {
    value
        .bytes
        .len()
        .saturating_mul(8)
        .saturating_sub(usize::from(value.unused_bits))
}

fn valid_bits(value: BitString<'_>) -> bool {
    value.unused_bits <= 7
        && (!value.bytes.is_empty() || value.unused_bits == 0)
        && (value.unused_bits == 0
            || value
                .bytes
                .last()
                .is_some_and(|last| last & ((1_u8 << value.unused_bits) - 1) == 0))
}

impl From<MmsSliceError> for ServerError {
    fn from(error: MmsSliceError) -> Self {
        Self::Mms(error.into())
    }
}
fn require_state(actual: ServerState, expected: ServerState) -> Result<(), ServerError> {
    if actual == expected {
        Ok(())
    } else {
        Err(ServerError::InvalidState { expected, actual })
    }
}
#[derive(Clone, Copy, Debug)]
struct Negotiation {
    local_detail_calling: Option<u32>,
    max_calling: u16,
    max_called: u16,
    nesting: Option<u16>,
}
fn negotiate(
    request: InitiateRequest<'_>,
    policy: ServerPolicy<'_>,
) -> Result<Negotiation, ServerError> {
    if request.proposed_version != policy.version {
        return Err(ServerError::UnsupportedVersion {
            supported: policy.version,
            proposed: request.proposed_version,
        });
    }
    if !valid_bits(policy.parameter_cbb) || !valid_bits(policy.services_supported) {
        return Err(ServerError::Mms(MmsError::InvalidBitString));
    }
    let max_calling = request
        .proposed_max_outstanding_calling
        .min(policy.max_outstanding_calling);
    let max_called = request
        .proposed_max_outstanding_called
        .min(policy.max_outstanding_called);
    if max_calling == 0 || max_called == 0 {
        return Err(ServerError::ZeroOutstandingCapacity);
    }
    let nesting = match (request.proposed_nesting_level, policy.max_nesting_level) {
        (Some(a), Some(b)) => Some(a.min(b)),
        _ => None,
    };
    Ok(Negotiation {
        local_detail_calling: request.local_detail_calling,
        max_calling,
        max_called,
        nesting,
    })
}
struct Intersection<'a> {
    left: BitString<'a>,
    right: BitString<'a>,
    octets: usize,
    unused: u8,
}
impl<'a> Intersection<'a> {
    fn new(left: BitString<'a>, right: BitString<'a>) -> Self {
        let bits = bit_len(left).min(bit_len(right));
        let octets = bits.div_ceil(8);
        let unused = u8::try_from(octets.saturating_mul(8).saturating_sub(bits)).unwrap_or(0);
        Self {
            left,
            right,
            octets,
            unused,
        }
    }
    fn byte(&self, index: usize) -> u8 {
        let value = self.left.bytes[index] & self.right.bytes[index];
        if index + 1 == self.octets && self.unused != 0 {
            value & (u8::MAX << self.unused)
        } else {
            value
        }
    }
}
fn validate_response(invoke_id: u32, response: &[u8]) -> Result<(), ServerError> {
    let response_id = if response.first() == Some(&0xa2) {
        crate::error_pdu::decode_confirmed_error(response)
            .map(|pdu| pdu.invoke_id)
            .map_err(ServerError::Negative)?
    } else if response.first() == Some(&0xa4) {
        crate::error_pdu::decode_reject(response)
            .map_err(ServerError::Negative)?
            .original_invoke_id
            .ok_or(ServerError::Negative(
                crate::error_pdu::ErrorPduError::MissingField("reject original invoke ID"),
            ))?
    } else {
        crate::confirmed::decode_confirmed_response(response)
            .map_err(ServerError::Confirmed)?
            .invoke_id
    };
    if response_id != invoke_id {
        return Err(ServerError::Confirmed(ConfirmedError::UnknownInvokeId(
            response_id,
        )));
    }
    Ok(())
}

mod static_services;
pub use static_services::{
    CallerMmsDataSetSeed, CallerMmsServiceInstallationError, definition_from_caller_types,
    install_caller_data_sets,
};

pub use static_services::{
    CallerMmsInstalledLog, CallerMmsInstalledReport, CallerMmsJournalSeed,
    CallerMmsJournalsStartupFailure, CallerMmsLogSeed, CallerMmsLogsStartupError,
    CallerMmsProducerStartupError, CallerMmsProducerStartupLimits, CallerMmsReportSeed,
    CallerMmsReportStartupFailure, CallerMmsReportsStartupFailure, install_caller_journals,
    install_caller_logs, install_caller_reports, validate_caller_static_data_set,
};

/// Shared SGCB lifecycle and typed caller-memory setting storage.
pub mod setting_group;

pub use value::{CallerMmsValueSeed, initialize_caller_value_sets, initialize_caller_values};
