//! Native polling DataSet Read/Write and detached immutable member results.
use super::{
    OPENIEC61850_STATUS_INVALID_ARGUMENT, OPENIEC61850_STATUS_INVALID_STATE, OpenIec61850Bytes,
    OpenIec61850IedClient, boundary, bytes, deadline, decode_data, encode_data, handle, mem,
    output, ranges_overlap, text,
};
use openiec61850_mms::{
    ied::{DataSetReference, blocking::IedError},
    runner::ReadResult,
    variable_access::WriteResult,
};
use std::io;
struct Entry {
    error: Option<i64>,
    value: Vec<u8>,
}
/// Detached immutable per-member DataSet result; destroy once after all views have expired.
pub struct OpenIec61850DataSetResult {
    kind: u32,
    entries: Vec<Entry>,
}
/// Snapshot metadata. Successful operation status does not imply every member succeeded.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850DataSetResultInfo {
    /// 1=Read, 2=Write.
    pub kind: u32,
    /// Number of results in peer membership order, including failed accesses.
    pub members: usize,
}
/// One immutable member result, borrowing its snapshot until destruction.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850DataSetResultEntry {
    /// 1=successful access, 0=failed access.
    pub success: u8,
    /// Peer DataAccessError on failure; zero on success.
    pub access_error: i64,
    /// Complete MMS Data BER for a successful Read; empty for Write or failed access.
    pub value: OpenIec61850Bytes,
}
impl OpenIec61850DataSetResult {
    pub(super) fn from_read(results: Vec<ReadResult>) -> Result<Self, IedError<io::Error>> {
        let entries = results
            .into_iter()
            .map(|result| -> Result<Entry, IedError<io::Error>> {
                match result {
                    ReadResult::Failure(code) => Ok(Entry {
                        error: Some(code),
                        value: Vec::new(),
                    }),
                    ReadResult::Success(data) => {
                        let mut value = Vec::new();
                        encode_data(&data.as_borrowed(), &mut value)
                            .map_err(|_| IedError::Invalid("DataSet result encoding failed"))?;
                        Ok(Entry { error: None, value })
                    }
                }
            })
            .collect::<Result<_, _>>()?;
        Ok(Self { kind: 1, entries })
    }
    pub(super) fn from_write(results: Vec<WriteResult>) -> Self {
        let entries = results
            .into_iter()
            .map(|result| Entry {
                error: match result {
                    WriteResult::Success => None,
                    WriteResult::Failure(code) => Some(code),
                },
                value: Vec::new(),
            })
            .collect();
        Self { kind: 2, entries }
    }
}
/// Queue named DataSet Read without I/O, sleep or retry. Name is LD/LN.dataset or @association_name.
/// poll_event completes operation=18 once; take_data_set_result detaches ordered per-member results.
/// Access failures are retained as members, not converted into an aggregate failure. Service Error/
/// Reject remains a failed completion. Accepted polling begins invalidate an untaken snapshot.
/// Hosted callback transport/heap profile; this API does not promise allocation-free full IED use.
/// # Safety
/// Exclusive live client and readable name span, copied before return; no output is retained.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_begin_read_data_set(
    client: *mut OpenIec61850IedClient,
    name: OpenIec61850Bytes,
    timeout_ms: u32,
) -> i32 {
    boundary(|| {
        let name = unsafe { text(name, 513)? };
        let name =
            DataSetReference::parse(&name).map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
        let client = unsafe { handle(client)? };
        super::polling::require_idle(client)?;
        let end = deadline(&client.clock, timeout_ms)?;
        super::polling::checkpoint(client, end)?;
        let id = client
            .client
            .read_data_set(&name, end)
            .map_err(|error| client.failure.record(IedError::Client(error)))?;
        super::polling::register(client, 18, id, end);
        Ok(())
    })
}
/// Queue named DataSet Write without I/O or replay. Values are 1..1024 complete MMS Data BER spans,
/// at most 65000 bytes in aggregate; all inputs are validated/copied before queue admission.
/// Peer membership/count checks and per-member success/error results remain explicit; no local
/// whole-set atomicity or remote rollback is promised. poll_event completes operation=19 once.
/// # Safety
/// Exclusive live client, readable name, aligned values array and readable immutable spans.
/// Every array/span remains live during the call, disjoint from the client and its owned storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_begin_write_data_set(
    client: *mut OpenIec61850IedClient,
    name: OpenIec61850Bytes,
    values: *const OpenIec61850Bytes,
    count: usize,
    timeout_ms: u32,
) -> i32 {
    boundary(|| {
        let name = unsafe { text(name, 513)? };
        let name =
            DataSetReference::parse(&name).map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
        if !(1..=1024).contains(&count)
            || values.is_null()
            || !values.is_aligned()
            || values
                .addr()
                .checked_add(count * mem::size_of::<OpenIec61850Bytes>())
                .is_none()
        {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        let spans = unsafe { core::slice::from_raw_parts(values, count) };
        let total = spans
            .iter()
            .try_fold(0usize, |sum, value| sum.checked_add(value.length));
        if total.is_none_or(|length| length > 65000) {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        let encoded = spans
            .iter()
            .map(|value| unsafe { bytes(*value, 65000) })
            .collect::<Result<Vec<_>, _>>()?;
        let values = encoded
            .iter()
            .map(|value| decode_data(value).map_err(|_| super::OPENIEC61850_STATUS_MALFORMED_INPUT))
            .collect::<Result<Vec<_>, _>>()?;
        let client = unsafe { handle(client)? };
        super::polling::require_idle(client)?;
        let end = deadline(&client.clock, timeout_ms)?;
        super::polling::checkpoint(client, end)?;
        let id = client
            .client
            .write_data_set(&name, values, end)
            .map_err(|error| client.failure.record(IedError::Client(error)))?;
        super::polling::register(client, 19, id, end);
        Ok(())
    })
}
pub(super) fn validate_out<T, H>(handle: *mut H, out: *mut T) -> Result<(), i32> {
    if out.is_null()
        || !out.is_aligned()
        || ranges_overlap(
            handle.cast(),
            mem::size_of::<H>(),
            out.cast(),
            mem::size_of::<T>(),
        )
    {
        return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
    }
    Ok(())
}
/// Detach the complete successful Read/Write snapshot without I/O. Can be taken once and survives
/// subsequent client operations/destruction. Failed/incomplete/invalid-output calls preserve out.
/// Ordinary client_result is empty for these operations; inspect every member in the snapshot.
/// # Safety
/// Exclusive live client, aligned writable out disjoint from the handle and all owned allocations.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_take_data_set_result(
    client: *mut OpenIec61850IedClient,
    out: *mut *mut OpenIec61850DataSetResult,
) -> i32 {
    boundary(|| {
        validate_out(client, out)?;
        let client = unsafe { handle(client)? };
        if client.pending.is_some() {
            return Err(OPENIEC61850_STATUS_INVALID_STATE);
        }
        let result = client
            .data_set_result
            .take()
            .ok_or(OPENIEC61850_STATUS_INVALID_STATE)?;
        unsafe { output(out, result) }
    })
}
/// Copy immutable snapshot kind/count without I/O; invalid calls preserve out.
/// # Safety
/// Exclusive live result and aligned writable out disjoint from the snapshot and its allocations.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_data_set_result_info(
    result: *mut OpenIec61850DataSetResult,
    out: *mut OpenIec61850DataSetResultInfo,
) -> i32 {
    boundary(|| {
        validate_out(result, out)?;
        let result = unsafe { handle(result)? };
        unsafe {
            out.write(OpenIec61850DataSetResultInfo {
                kind: result.kind,
                members: result.entries.len(),
            });
        }
        Ok(())
    })
}
/// Borrow one zero-based member in original result order. Failure preserves out; bytes remain
/// immutable and live until result destruction. No decode, I/O or hidden member filtering occurs.
/// # Safety
/// Exclusive live result and aligned writable out disjoint from the snapshot and its allocations.
/// Do not destroy/re-enter/mutate the result while a returned span is used.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_data_set_result_entry(
    result: *mut OpenIec61850DataSetResult,
    index: usize,
    out: *mut OpenIec61850DataSetResultEntry,
) -> i32 {
    boundary(|| {
        validate_out(result, out)?;
        let result = unsafe { handle(result)? };
        let entry = result
            .entries
            .get(index)
            .ok_or(OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
        unsafe {
            out.write(OpenIec61850DataSetResultEntry {
                success: u8::from(entry.error.is_none()),
                access_error: entry.error.unwrap_or(0),
                value: OpenIec61850Bytes {
                    data: if entry.value.is_empty() {
                        core::ptr::null()
                    } else {
                        entry.value.as_ptr()
                    },
                    length: entry.value.len(),
                },
            });
        }
        Ok(())
    })
}
/// Destroy a detached snapshot exactly once; null is accepted. All borrowed entry spans expire.
/// # Safety
/// Null or an exclusively owned live handle returned by take_data_set_result, with no live views.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_data_set_result_destroy(
    result: *mut OpenIec61850DataSetResult,
) {
    if !result.is_null() {
        unsafe {
            drop(Box::from_raw(result));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{OPENIEC61850_STATUS_INVALID_ARGUMENT, OPENIEC61850_STATUS_OK};
    use openiec61850_mms::runner::OwnedData;
    #[test]
    fn detached_member_views_preserve_success_errors_order_and_failed_outputs() {
        let snapshot = OpenIec61850DataSetResult::from_read(vec![
            ReadResult::Success(OwnedData::Boolean(true)),
            ReadResult::Failure(3),
            ReadResult::Success(OwnedData::Unsigned(17)),
        ])
        .unwrap();
        let raw = Box::into_raw(Box::new(snapshot));
        let mut info = OpenIec61850DataSetResultInfo::default();
        let mut entry = OpenIec61850DataSetResultEntry {
            success: 77,
            access_error: 55,
            value: OpenIec61850Bytes {
                data: core::ptr::null(),
                length: 99,
            },
        };
        unsafe {
            assert_eq!(
                openiec61850_data_set_result_info(raw, &raw mut info),
                OPENIEC61850_STATUS_OK
            );
            assert_eq!((info.kind, info.members), (1, 3));
            assert_eq!(
                openiec61850_data_set_result_entry(raw, 3, &raw mut entry),
                OPENIEC61850_STATUS_INVALID_ARGUMENT
            );
            assert_eq!(
                (entry.success, entry.access_error, entry.value.length),
                (77, 55, 99)
            );
            assert_eq!(
                openiec61850_data_set_result_entry(raw, 0, &raw mut entry),
                OPENIEC61850_STATUS_OK
            );
            assert_eq!((entry.success, entry.access_error), (1, 0));
            let value = core::slice::from_raw_parts(entry.value.data, entry.value.length);
            assert_eq!(
                decode_data(value).unwrap(),
                openiec61850_mms::data::Data::Boolean(true)
            );
            assert_eq!(
                openiec61850_data_set_result_entry(raw, 1, &raw mut entry),
                OPENIEC61850_STATUS_OK
            );
            assert_eq!((entry.success, entry.access_error), (0, 3));
            assert!(entry.value.data.is_null());
            assert_eq!(entry.value.length, 0);
            assert_eq!(
                openiec61850_data_set_result_info(raw, raw.cast()),
                OPENIEC61850_STATUS_INVALID_ARGUMENT
            );
            assert_eq!(
                openiec61850_data_set_result_entry(raw, 2, &raw mut entry),
                OPENIEC61850_STATUS_OK
            );
            let value = core::slice::from_raw_parts(entry.value.data, entry.value.length);
            assert_eq!(
                decode_data(value).unwrap(),
                openiec61850_mms::data::Data::Unsigned(17)
            );
            openiec61850_data_set_result_destroy(raw);
            openiec61850_data_set_result_destroy(core::ptr::null_mut());
        }
    }
    #[test]
    fn write_results_retain_each_error_without_values() {
        let mut snapshot = OpenIec61850DataSetResult::from_write(vec![
            WriteResult::Success,
            WriteResult::Failure(3),
        ]);
        let mut info = OpenIec61850DataSetResultInfo::default();
        let mut entry = OpenIec61850DataSetResultEntry {
            success: 0,
            access_error: 0,
            value: OpenIec61850Bytes {
                data: core::ptr::null(),
                length: 0,
            },
        };
        unsafe {
            assert_eq!(
                openiec61850_data_set_result_info(&raw mut snapshot, &raw mut info),
                OPENIEC61850_STATUS_OK
            );
            assert_eq!((info.kind, info.members), (2, 2));
            for index in 0..2 {
                assert_eq!(
                    openiec61850_data_set_result_entry(&raw mut snapshot, index, &raw mut entry),
                    OPENIEC61850_STATUS_OK
                );
                assert_eq!(entry.success, u8::from(index == 0));
                assert_eq!(entry.access_error, if index == 0 { 0 } else { 3 });
                assert!(entry.value.data.is_null());
                assert_eq!(entry.value.length, 0);
            }
        }
    }
    #[test]
    fn invalid_begin_and_snapshot_calls_preserve_outputs() {
        let name = OpenIec61850Bytes {
            data: b"LD/LN.events".as_ptr(),
            length: 12,
        };
        let bad = OpenIec61850Bytes {
            data: b"!".as_ptr(),
            length: 1,
        };
        let null = core::ptr::null_mut();
        let mut snapshot = core::ptr::dangling_mut();
        unsafe {
            assert_eq!(
                openiec61850_ied_client_begin_read_data_set(null, bad, 50),
                OPENIEC61850_STATUS_INVALID_ARGUMENT
            );
            assert_eq!(
                openiec61850_ied_client_begin_write_data_set(null, name, core::ptr::null(), 0, 50),
                OPENIEC61850_STATUS_INVALID_ARGUMENT
            );
            assert_eq!(
                openiec61850_ied_client_take_data_set_result(null, &raw mut snapshot),
                OPENIEC61850_STATUS_INVALID_ARGUMENT
            );
        }
        assert_eq!(snapshot, core::ptr::dangling_mut());
    }
}
