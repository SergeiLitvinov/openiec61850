//! Retained machine-readable errors for client network operations.
use super::{
    OPENIEC61850_STATUS_INVALID_ARGUMENT, OPENIEC61850_STATUS_OPERATION_FAILED,
    OPENIEC61850_STATUS_REMOTE_ERROR, OpenIec61850IedClient, boundary, copy_result, handle, mem,
    ranges_overlap,
};
use openiec61850_mms::{
    client::{MmsClientError, discovery::DiscoveryError},
    ied::blocking::IedError,
    runner::NegativeResponse,
};
use openiec61850_platform::OperationStop;
/// Last client network-operation error. Zero means no recorded failure.
/// Optional byte details are retrieved separately without I/O.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850ClientError {
    /// 0=none, 1=data access, 2=service error, 3=reject, 4=cancelled, 5=deadline,
    /// 6=local/transport/protocol, 7=close refused. No value implies safe command replay.
    pub kind: u32,
    /// Service error class (including structured Conclude refusal) or rejected PDU category.
    pub category: u32,
    /// Remote data-access/error/reject value, zero otherwise.
    pub code: i64,
    /// Bit 0 additional code present; bit 1 modifier position present.
    pub flags: u32,
    /// Optional service additional code.
    pub additional_code: i64,
    /// Optional modifier position.
    pub modifier_position: u32,
}
#[derive(Default)]
pub(super) struct ClientFailure {
    pub info: OpenIec61850ClientError,
    description: Vec<u8>,
    specific: Vec<u8>,
}
impl ClientFailure {
    pub(super) fn bytes(&self, field: u32) -> Option<&[u8]> {
        match field {
            0 => Some(&self.description),
            1 => Some(&self.specific),
            _ => None,
        }
    }
    pub fn clear(&mut self) {
        *self = Self::default();
    }
    fn stop(&mut self, stop: OperationStop) {
        self.info.kind = match stop {
            OperationStop::Cancelled => 4,
            OperationStop::DeadlineElapsed => 5,
        };
    }
    fn negative(&mut self, value: NegativeResponse) {
        match value {
            NegativeResponse::Rejected(reason) => {
                self.info.kind = 3;
                self.info.category = u32::from(reason.pdu_type);
                self.info.code = reason.value;
            }
            NegativeResponse::Service {
                modifier_position,
                error_class,
                additional_code,
                additional_description,
                service_specific_information,
            } => {
                self.info.kind = 2;
                self.info.category = u32::from(error_class.class);
                self.info.code = error_class.value;
                if let Some(value) = additional_code {
                    self.info.flags |= 1;
                    self.info.additional_code = value;
                }
                if let Some(value) = modifier_position {
                    self.info.flags |= 2;
                    self.info.modifier_position = value;
                }
                self.description = additional_description.unwrap_or_default();
                self.specific = service_specific_information.unwrap_or_default();
            }
        }
    }
    fn client<E>(&mut self, error: MmsClientError<E>) {
        match error {
            MmsClientError::RequestTimeout(_) => self.info.kind = 5,
            MmsClientError::Stopped(stop)
            | MmsClientError::Connect(openiec61850_mms::connection::ClientConnectError::Stopped(
                stop,
            ))
            | MmsClientError::Close(openiec61850_mms::connection::ClientCloseError::Stopped(
                stop,
            )) => self.stop(stop),
            MmsClientError::Connection(error)
            | MmsClientError::Connect(
                openiec61850_mms::connection::ClientConnectError::Connection(error),
            )
            | MmsClientError::Close(openiec61850_mms::connection::ClientCloseError::Connection(
                error,
            )) => {
                if let Some(stop) = error.operation_stop() {
                    self.stop(stop);
                } else {
                    self.info.kind = 6;
                }
            }
            _ => self.info.kind = 6,
        }
    }
    pub(super) fn establishment_status(&self) -> i32 {
        match self.info.kind {
            4 => crate::OPENIEC61850_STATUS_CANCELLED,
            5 => crate::OPENIEC61850_STATUS_RESOURCE_LIMIT,
            1..=3 | 7 => OPENIEC61850_STATUS_REMOTE_ERROR,
            _ => OPENIEC61850_STATUS_OPERATION_FAILED,
        }
    }
    pub fn record<E>(&mut self, error: IedError<E>) -> i32 {
        use openiec61850_mms::{file_service::FileError, runner::MmsRunnerError};
        let allocation_failed = matches!(
            &error,
            IedError::Client(MmsClientError::Protocol(MmsRunnerError::File(
                FileError::AllocationFailed
            )))
        );
        self.clear();
        match error {
            IedError::Access(code) => {
                self.info.kind = 1;
                self.info.code = code;
            }
            IedError::Negative(value) => self.negative(value),
            IedError::Client(error) | IedError::Discovery(DiscoveryError::Client(error)) => {
                self.client(error);
            }
            IedError::Discovery(DiscoveryError::Negative { result, .. }) => self.negative(result),
            IedError::Discovery(DiscoveryError::Stopped(stop)) => self.stop(stop),
            IedError::CloseRefused => self.info.kind = 7,
            IedError::ConcludeRefused(error) => {
                self.negative(NegativeResponse::Service {
                    modifier_position: None,
                    error_class: error.error_class,
                    additional_code: error.additional_code,
                    additional_description: error.additional_description,
                    service_specific_information: error.service_specific_information,
                });
                self.info.kind = 7;
            }
            _ => self.info.kind = 6,
        }
        if allocation_failed {
            crate::OPENIEC61850_STATUS_RESOURCE_LIMIT
        } else if matches!(self.info.kind, 1..=3 | 7) {
            OPENIEC61850_STATUS_REMOTE_ERROR
        } else {
            OPENIEC61850_STATUS_OPERATION_FAILED
        }
    }
}

#[test]
fn conclude_refusal_preserves_details_and_plain_refusal_clears_them() {
    use openiec61850_mms::error_pdu::{ErrorClass, OwnedServiceError};
    type Error = IedError<core::convert::Infallible>;

    let mut failure = ClientFailure::default();
    let error = Error::ConcludeRefused(OwnedServiceError {
        error_class: ErrorClass { class: 9, value: 1 },
        additional_code: Some(42),
        additional_description: Some(b"refusal".to_vec()),
        service_specific_information: Some(vec![0x80, 0x01, 0x00]),
    });
    assert_eq!(failure.record(error), OPENIEC61850_STATUS_REMOTE_ERROR);
    let info = failure.info;
    assert_eq!((info.kind, info.category, info.code), (7, 9, 1));
    assert_eq!(
        (info.flags, info.additional_code, info.modifier_position),
        (1, 42, 0)
    );
    assert_eq!(failure.bytes(0), Some(b"refusal".as_slice()));
    assert_eq!(failure.bytes(1), Some([0x80, 0x01, 0x00].as_slice()));

    assert_eq!(
        failure.record(Error::CloseRefused),
        OPENIEC61850_STATUS_REMOTE_ERROR
    );
    let info = failure.info;
    assert_eq!(
        (info.kind, info.category, info.code, info.flags),
        (7, 0, 0, 0)
    );
    assert_eq!(failure.bytes(0), Some([].as_slice()));
    assert_eq!(failure.bytes(1), Some([].as_slice()));
}

#[test]
fn file_allocation_error_reports_resource_limit_with_local_detail() {
    use openiec61850_mms::{file_service::FileError, runner::MmsRunnerError};
    let mut failure = ClientFailure::default();
    let error = IedError::<core::convert::Infallible>::Client(MmsClientError::Protocol(
        MmsRunnerError::File(FileError::AllocationFailed),
    ));
    assert_eq!(
        failure.record(error),
        crate::OPENIEC61850_STATUS_RESOURCE_LIMIT
    );
    assert_eq!(failure.info.kind, 6);
}
/// Copy last recorded client network error. Local argument validation leaves it unchanged.
/// A later accepted network operation clears it, whether or not that operation returns data.
/// # Safety
/// Exclusive live client, aligned writable output disjoint from the handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_error(
    client: *mut OpenIec61850IedClient,
    out: *mut OpenIec61850ClientError,
) -> i32 {
    boundary(|| {
        if out.is_null()
            || !out.is_aligned()
            || ranges_overlap(
                client.cast(),
                mem::size_of::<OpenIec61850IedClient>(),
                out.cast(),
                mem::size_of::<OpenIec61850ClientError>(),
            )
        {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        let client = unsafe { handle(client)? };
        unsafe { out.write(client.failure.info) };
        Ok(())
    })
}
/// Copy raw remote description (field 0) or opaque service-specific information (field 1).
/// These are wire octets, not necessarily NUL-terminated or UTF-8. No request is replayed.
/// # Safety
/// Exclusive live client; valid mutually disjoint output/required extents.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_error_detail(
    client: *mut OpenIec61850IedClient,
    field: u32,
    buffer: *mut u8,
    capacity: usize,
    required: *mut usize,
) -> i32 {
    boundary(|| {
        let value = unsafe { handle(client)? };
        let data = match field {
            0 => &value.failure.description,
            1 => &value.failure.specific,
            _ => return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT),
        };
        unsafe { copy_result(client, data, buffer, capacity, required) }
    })
}
