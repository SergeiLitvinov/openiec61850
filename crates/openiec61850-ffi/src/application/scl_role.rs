//! Hosted role snapshots for use from the server authorization callback.
use super::{
    OPENIEC61850_STATUS_INVALID_ARGUMENT, OpenIec61850Bytes, OpenIec61850IedServer, boundary,
    handle, output, slice, text, valid_byte_range,
};
use openiec61850_server::{authorization::AuthorizedService, fixed_model::SclRolePolicy};

/// Owned exact-object policy for one role and one server model snapshot.
pub struct OpenIec61850SclRolePolicy(SclRolePolicy);

/// Create an initially empty policy for this server's selected IED/access point.
/// Rebuild when replacing the model. The application supplies the authenticated role.
/// # Safety
/// Live exclusive server, readable role and disjoint writable output.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_role_create(
    server: *mut OpenIec61850IedServer,
    role: OpenIec61850Bytes,
    out: *mut *mut OpenIec61850SclRolePolicy,
) -> i32 {
    boundary(|| {
        let role = unsafe { text(role, 128)? };
        let policy = unsafe { handle(server)? }
            .model()
            .scl_role_policy(&role)
            .ok_or(OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
        unsafe { output(out, OpenIec61850SclRolePolicy(policy)) }
    })
}

unsafe fn refs(values: *const OpenIec61850Bytes, count: usize) -> Result<Vec<String>, i32> {
    if count == 0 {
        return Ok(Vec::new());
    }
    if count > 65536 || crate::abi_support::region(values, count).is_none() {
        return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
    }
    unsafe { slice::from_raw_parts(values, count) }
        .iter()
        .map(|value| unsafe { text(*value, 1024) })
        .collect()
}

/// Replace both exact permission lists at an increasing revision. Empty lists revoke.
/// # Safety
/// Live exclusive policy and valid disjoint input arrays/spans for the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_role_replace(
    policy: *mut OpenIec61850SclRolePolicy,
    revision: u64,
    read: *const OpenIec61850Bytes,
    read_count: usize,
    write: *const OpenIec61850Bytes,
    write_count: usize,
) -> i32 {
    boundary(|| {
        let r = unsafe { refs(read, read_count)? };
        let w = unsafe { refs(write, write_count)? };
        let r: Vec<_> = r.iter().map(String::as_str).collect();
        let w: Vec<_> = w.iter().map(String::as_str).collect();
        unsafe { handle(policy)? }
            .0
            .replace(revision, &r, &w)
            .then_some(())
            .ok_or(OPENIEC61850_STATUS_INVALID_ARGUMENT)
    })
}

/// Check an exact Read (1) or Write (2) callback reference. Returns 1 only for a grant.
/// # Safety
/// Live policy with no concurrent mutation and readable role and object spans.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_role_allows(
    policy: *const OpenIec61850SclRolePolicy,
    role: OpenIec61850Bytes,
    service: u32,
    object: OpenIec61850Bytes,
) -> u8 {
    fn view(b: &OpenIec61850Bytes, max: usize) -> Option<&str> {
        if b.length == 0 || b.length > max || !valid_byte_range(b.data, b.length) {
            return None;
        }
        core::str::from_utf8(unsafe { slice::from_raw_parts(b.data, b.length) }).ok()
    }
    if policy.is_null() || !policy.is_aligned() {
        return 0;
    }
    let Some(role) = view(&role, 128) else {
        return 0;
    };
    let Some(object) = view(&object, 1024) else {
        return 0;
    };
    let service = match service {
        1 => AuthorizedService::Read,
        2 => AuthorizedService::Write,
        _ => return 0,
    };
    u8::from(unsafe { &*policy }.0.allows(role, service, object))
}

/// Release a role snapshot. Null is accepted.
/// # Safety
/// Live, exclusively owned handle returned by create, with all callbacks quiescent.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_role_destroy(policy: *mut OpenIec61850SclRolePolicy) {
    if !policy.is_null() {
        drop(unsafe { Box::from_raw(policy) });
    }
}
