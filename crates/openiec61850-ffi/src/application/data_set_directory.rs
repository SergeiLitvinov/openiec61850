//! Explicit named-list pages and bounded full scans, with detached name results.
use super::data_sets::validate_out;
use super::{
    OPENIEC61850_STATUS_INVALID_ARGUMENT, OPENIEC61850_STATUS_INVALID_STATE, OpenIec61850Bytes,
    OpenIec61850IedClient, boundary, bytes, deadline, handle, output,
};
use openiec61850_mms::{
    ied::blocking::IedError,
    runner::NameListPage,
    services::{
        GetNameListRequest, NameListLimits, ObjectClass, ObjectScope, encode_get_name_list_request,
    },
};
/// One explicit page request. Response limits do not request a peer page size.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850DataSetDirectoryRequest {
    /// 1=VMD, 2=domain, 3=association-specific.
    pub scope: u32,
    /// Exact domain bytes for scope 2; empty for other scopes.
    pub domain: OpenIec61850Bytes,
    /// 0=first page (marker must be empty), 1=marker present, including an empty marker.
    pub has_continue_after: u8,
    /// Exact prior page marker; never reinterpret as an IEC reference or local path.
    pub continue_after: OpenIec61850Bytes,
    /// Maximum accepted identifiers per response, 1..1024.
    pub max_identifiers: usize,
    /// Maximum accepted identifier/marker bytes, 1..256.
    pub max_identifier_length: usize,
}
/// Detached immutable directory names: one page or a complete bounded scan.
/// A complete scan has no continuation marker; neither mode promises a remote atomic snapshot.
pub struct OpenIec61850DataSetDirectoryPage {
    pub(super) page: NameListPage,
}
/// Borrowed page continuation and count; marker presence is explicit even for empty bytes.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850DataSetDirectoryInfo {
    /// Number of identifiers in original peer order.
    pub identifiers: usize,
    /// Zero=complete directory, one=peer indicates another page.
    pub has_continue_after: u8,
    /// Exact continuation bytes, borrowing this page until destruction.
    pub continue_after: OpenIec61850Bytes,
}
fn span(value: &[u8]) -> OpenIec61850Bytes {
    OpenIec61850Bytes {
        data: if value.is_empty() {
            core::ptr::null()
        } else {
            value.as_ptr()
        },
        length: value.len(),
    }
}
/// Queue one GetNameList(named-variable-list) page without I/O, operation=23. Input spans copied
/// before return. Accepted begins discard untaken pages; failed admission preserves them.
/// Limits validate local responses, not peer page size. Applications own whole-scan page/byte
/// budgets, marker repetition/progress checks and deadlines across pages; no hidden next-page
/// request, retry, reconnect or atomic snapshot claim. Hosted heap-backed IED profile.
/// # Safety
/// Exclusive live client; readable immutable request spans disjoint from the client and its storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_begin_data_set_directory(
    client: *mut OpenIec61850IedClient,
    request: OpenIec61850DataSetDirectoryRequest,
    timeout_ms: u32,
) -> i32 {
    boundary(|| {
        if !(1..=1024).contains(&request.max_identifiers)
            || !(1..=256).contains(&request.max_identifier_length)
            || request.has_continue_after > 1
        {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        let domain = unsafe { bytes(request.domain, 256)? };
        let marker = unsafe { bytes(request.continue_after, request.max_identifier_length)? };
        if request.has_continue_after == 0 && !marker.is_empty() {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        let scope = match request.scope {
            1 if domain.is_empty() => ObjectScope::VmdSpecific,
            2 if !domain.is_empty() => ObjectScope::DomainSpecific(&domain),
            3 if domain.is_empty() => ObjectScope::AssociationSpecific,
            _ => return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT),
        };
        let marker = (request.has_continue_after == 1).then_some(marker.as_slice());
        let mut encoded = Vec::new();
        encode_get_name_list_request(
            1,
            GetNameListRequest {
                object_class: ObjectClass::NamedVariableList,
                object_scope: scope,
                continue_after: marker,
            },
            &mut encoded,
        )
        .map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
        let client = unsafe { handle(client)? };
        super::polling::require_idle(client)?;
        let end = deadline(&client.clock, timeout_ms)?;
        super::polling::checkpoint(client, end)?;
        let id = client
            .client
            .mms_mut()
            .data_set_names(
                scope,
                marker,
                NameListLimits {
                    max_identifiers: request.max_identifiers,
                    max_identifier_length: request.max_identifier_length,
                },
                end,
            )
            .map_err(|error| client.failure.record(IedError::Client(error)))?;
        super::polling::register(client, 23, id, end);
        Ok(())
    })
}
/// Aggregate limits for a full scoped name scan. Wire limits validate each page;
/// they do not request a server page size. This hosted API uses bounded heap storage.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850DataSetNameScanLimits {
    /// 1..65536 sequential page requests, including the first.
    pub maximum_pages: usize,
    /// 1..65536 retained identifiers.
    pub maximum_entries: usize,
    /// 1..16 MiB aggregate identifier bytes; duplicate tracking retains another copy.
    pub maximum_name_bytes: usize,
    /// 1..1024 identifiers accepted per wire response.
    pub max_identifiers: usize,
    /// 1..256 bytes per wire identifier/marker.
    pub max_identifier_length: usize,
}
/// Queue a full DataSet name scan without I/O (operation 24). Scope: 1=VMD,
/// 2=domain, 3=association. Domain must be nonempty only for scope 2 and is copied.
/// One original deadline and first invoke ID span all pages. Duplicate/cyclic names
/// and aggregate quota exhaustion discard all partial names. No reconnect/replay.
/// Success is detached with take_data_set_directory and has no continuation marker.
/// Accepted begins invalidate prior untaken directory results; failed admission preserves them.
/// The peer supplies no snapshot/version token: completion observes names over several
/// pages and does not prove remote-directory atomicity or detect every concurrent change.
/// # Safety
/// Exclusive live client; readable domain span for this call, no retained caller pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_begin_data_set_name_scan(
    client: *mut OpenIec61850IedClient,
    scope: u32,
    domain: OpenIec61850Bytes,
    limits: OpenIec61850DataSetNameScanLimits,
    timeout_ms: u32,
) -> i32 {
    boundary(|| {
        if !(1..=65536).contains(&limits.maximum_pages)
            || !(1..=65536).contains(&limits.maximum_entries)
            || !(1..=16 * 1024 * 1024).contains(&limits.maximum_name_bytes)
            || !(1..=1024).contains(&limits.max_identifiers)
            || !(1..=256).contains(&limits.max_identifier_length)
        {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        let domain = unsafe { bytes(domain, 256)? };
        let scope = match scope {
            1 if domain.is_empty() => ObjectScope::VmdSpecific,
            2 if !domain.is_empty() => ObjectScope::DomainSpecific(&domain),
            3 if domain.is_empty() => ObjectScope::AssociationSpecific,
            _ => return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT),
        };
        // Reject invalid VisibleString before accessing/mutating the client.
        let mut encoded = Vec::new();
        encode_get_name_list_request(
            1,
            GetNameListRequest {
                object_class: ObjectClass::NamedVariableList,
                object_scope: scope,
                continue_after: None,
            },
            &mut encoded,
        )
        .map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
        let client = unsafe { handle(client)? };
        super::polling::require_idle(client)?;
        let end = deadline(&client.clock, timeout_ms)?;
        super::polling::checkpoint(client, end)?;
        let scan = client
            .client
            .begin_data_set_name_scan(
                scope,
                openiec61850_mms::ied::data_set_directory::DataSetNameScanLimits {
                    max_pages: limits.maximum_pages,
                    max_entries: limits.maximum_entries,
                    max_name_bytes: limits.maximum_name_bytes,
                    wire: NameListLimits {
                        max_identifiers: limits.max_identifiers,
                        max_identifier_length: limits.max_identifier_length,
                    },
                },
                end,
            )
            .map_err(|error| client.failure.record(error))?;
        super::polling::register(client, 24, scan.initial_invoke_id(), end);
        client.data_set_name_scan = Some(scan);
        Ok(())
    })
}
/// Detach one successful page or complete name scan once, without I/O.
/// Survives subsequent operations/client destruction.
/// Incomplete/failed/invalid-output calls preserve out/cache. Ordinary client_result is empty.
/// # Safety
/// Exclusive live client and aligned writable output disjoint from its handle and owned allocations.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_take_data_set_directory(
    client: *mut OpenIec61850IedClient,
    out: *mut *mut OpenIec61850DataSetDirectoryPage,
) -> i32 {
    boundary(|| {
        validate_out(client, out)?;
        let client = unsafe { handle(client)? };
        if client.pending.is_some() {
            return Err(OPENIEC61850_STATUS_INVALID_STATE);
        }
        let page = client
            .data_set_directory
            .take()
            .ok_or(OPENIEC61850_STATUS_INVALID_STATE)?;
        unsafe { output(out, page) }
    })
}
/// Borrow immutable page count/continuation; invalid calls preserve out. No I/O.
/// # Safety
/// Exclusive live page and aligned writable output disjoint from its handle and all allocations.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_data_set_directory_info(
    page: *mut OpenIec61850DataSetDirectoryPage,
    out: *mut OpenIec61850DataSetDirectoryInfo,
) -> i32 {
    boundary(|| {
        validate_out(page, out)?;
        let page = unsafe { handle(page)? };
        unsafe {
            out.write(OpenIec61850DataSetDirectoryInfo {
                identifiers: page.page.identifiers.len(),
                has_continue_after: u8::from(page.page.continue_after.is_some()),
                continue_after: span(page.page.continue_after.as_deref().unwrap_or_default()),
            });
        }
        Ok(())
    })
}
/// Borrow exact zero-based identifier in peer order, without normalization/filtering or I/O.
/// Invalid index/output preserves out. Views expire when the page is destroyed.
/// # Safety
/// Exclusive live page and aligned writable output disjoint from its handle and all allocations.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_data_set_directory_identifier(
    page: *mut OpenIec61850DataSetDirectoryPage,
    index: usize,
    out: *mut OpenIec61850Bytes,
) -> i32 {
    boundary(|| {
        validate_out(page, out)?;
        let page = unsafe { handle(page)? };
        let identifier = page
            .page
            .identifiers
            .get(index)
            .ok_or(OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
        unsafe {
            out.write(span(identifier));
        }
        Ok(())
    })
}
/// Destroy a detached page once; null is accepted. All borrowed identifiers/markers expire.
/// # Safety
/// Null or uniquely owned live page from take_data_set_directory, with no outstanding view use.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_data_set_directory_destroy(
    page: *mut OpenIec61850DataSetDirectoryPage,
) {
    if !page.is_null() {
        unsafe {
            drop(Box::from_raw(page));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn detached_page_preserves_opaque_markers_and_failed_outputs() {
        let mut page = OpenIec61850DataSetDirectoryPage {
            page: NameListPage {
                identifiers: vec![b"LN$list-01".to_vec(), b"LN$list-02".to_vec()],
                continue_after: Some(b"LN$list-02".to_vec()),
            },
        };
        let mut info = OpenIec61850DataSetDirectoryInfo {
            identifiers: 99,
            has_continue_after: 99,
            continue_after: span(&[]),
        };
        let mut identifier = span(b"unchanged");
        unsafe {
            assert_eq!(
                openiec61850_data_set_directory_info(&raw mut page, &raw mut info),
                0
            );
            assert_eq!((info.identifiers, info.has_continue_after), (2, 1));
            assert_eq!(
                core::slice::from_raw_parts(info.continue_after.data, info.continue_after.length),
                b"LN$list-02"
            );
            assert_eq!(
                openiec61850_data_set_directory_identifier(&raw mut page, 0, &raw mut identifier),
                0
            );
            assert_eq!(
                core::slice::from_raw_parts(identifier.data, identifier.length),
                b"LN$list-01"
            );
            assert_eq!(
                openiec61850_data_set_directory_identifier(&raw mut page, 2, &raw mut identifier),
                OPENIEC61850_STATUS_INVALID_ARGUMENT
            );
            assert_eq!(
                core::slice::from_raw_parts(identifier.data, identifier.length),
                b"LN$list-01"
            );
            assert_eq!(
                openiec61850_data_set_directory_info(&raw mut page, core::ptr::null_mut()),
                OPENIEC61850_STATUS_INVALID_ARGUMENT
            );
            assert_eq!(
                openiec61850_data_set_directory_info(&raw mut page, (&raw mut page).cast()),
                OPENIEC61850_STATUS_INVALID_ARGUMENT
            );
        }
    }
    #[test]
    fn empty_marker_presence_is_distinct_from_last_page() {
        for marker in [None, Some(Vec::new())] {
            let present = u8::from(marker.is_some());
            let raw = Box::into_raw(Box::new(OpenIec61850DataSetDirectoryPage {
                page: NameListPage {
                    identifiers: Vec::new(),
                    continue_after: marker,
                },
            }));
            let mut info = OpenIec61850DataSetDirectoryInfo {
                identifiers: 9,
                has_continue_after: 9,
                continue_after: span(b"old"),
            };
            unsafe {
                assert_eq!(openiec61850_data_set_directory_info(raw, &raw mut info), 0);
                assert_eq!((info.identifiers, info.has_continue_after), (0, present));
                assert!(info.continue_after.data.is_null());
                assert_eq!(info.continue_after.length, 0);
                openiec61850_data_set_directory_destroy(raw);
                openiec61850_data_set_directory_destroy(core::ptr::null_mut());
            }
        }
    }
    #[test]
    fn invalid_request_and_take_preserve_outputs() {
        let request = OpenIec61850DataSetDirectoryRequest {
            scope: 0,
            domain: span(b""),
            has_continue_after: 0,
            continue_after: span(b""),
            max_identifiers: 1,
            max_identifier_length: 256,
        };
        let mut out = core::ptr::dangling_mut();
        unsafe {
            assert_eq!(
                openiec61850_ied_client_begin_data_set_directory(
                    core::ptr::null_mut(),
                    request,
                    5000
                ),
                OPENIEC61850_STATUS_INVALID_ARGUMENT
            );
            assert_eq!(
                openiec61850_ied_client_take_data_set_directory(
                    core::ptr::null_mut(),
                    &raw mut out
                ),
                OPENIEC61850_STATUS_INVALID_ARGUMENT
            );
        }
        assert_eq!(out, core::ptr::dangling_mut());
    }
}
