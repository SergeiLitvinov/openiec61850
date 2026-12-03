//! Two-pass whole-definition export into caller memory.
use super::{ARGUMENT, OpenIec61850SclDataSetPlan, STATE, overlaps, read, region, separate};
use crate::{
    OPENIEC61850_STATUS_BUFFER_TOO_SMALL as SMALL, OpenIec61850ArenaListName, OpenIec61850Bytes,
};
use core::{ptr, slice};
use openiec61850_mms::variable_access::{
    BorrowedVariableSpecification, ObjectName, VariableAccessLimits,
};

fn fields(name: ObjectName<'_>) -> (u32, &[u8], &[u8]) {
    match name {
        ObjectName::VmdSpecific(item) => (1, &[], item),
        ObjectName::DomainSpecific { domain_id, item_id } => (2, domain_id, item_id),
        ObjectName::AssociationSpecific(item) => (3, &[], item),
    }
}
fn size(
    member: BorrowedVariableSpecification<'_>,
    limits: VariableAccessLimits,
) -> Result<usize, i32> {
    let (_, domain, item) = fields(member.name);
    let selection = member
        .alternate_access
        .map(|a| a.encoded_field_size(limits))
        .transpose()
        .map_err(|_| STATE)?
        .unwrap_or(0);
    domain
        .len()
        .checked_add(item.len())
        .and_then(|n| n.checked_add(selection))
        .ok_or(STATE)
}
/// Copy all ordered DataSet members in two bounded definition traversals without allocation.
/// Names and AlternateAccess descriptors point only into caller `output` bytes; they remain
/// usable after plan destruction. Repeated/selected members retain their original positions.
/// A capacity query/short buffer writes only required_bytes/required_members; other failures
/// preserve every output. Success preserves unused byte and descriptor tails. Original plan
/// quotas apply. No XML, model access, source authority, callbacks or I/O are introduced.
/// # Safety
/// Original immutable plan; complete aligned writable arrays/buffer/counters are disjoint from
/// each other and every plan allocation. NULL arrays/buffer only for zero corresponding capacity.
/// Retain the caller byte buffer unchanged while using returned descriptors.
#[unsafe(no_mangle)]
#[allow(
    clippy::too_many_arguments,
    reason = "Explicit caller byte/descriptor extents and required outputs"
)]
pub unsafe extern "C" fn openiec61850_scl_data_set_plan_members_copy(
    plan: *const OpenIec61850SclDataSetPlan,
    output: *mut u8,
    capacity: usize,
    names: *mut OpenIec61850ArenaListName,
    alternate_access: *mut OpenIec61850Bytes,
    member_capacity: usize,
    required_bytes: *mut usize,
    required_members: *mut usize,
) -> i32 {
    crate::application::boundary(|| {
        let regions = [
            region(plan, 1).ok_or(ARGUMENT)?,
            region(output, capacity).ok_or(ARGUMENT)?,
            region(names, member_capacity).ok_or(ARGUMENT)?,
            region(alternate_access, member_capacity).ok_or(ARGUMENT)?,
            region(required_bytes, 1).ok_or(ARGUMENT)?,
            region(required_members, 1).ok_or(ARGUMENT)?,
        ];
        if !separate(&regions) {
            return Err(ARGUMENT);
        }
        let plan = unsafe { read(plan) }?;
        if regions[1..].iter().any(|&(p, n)| overlaps(plan, p, n)) {
            return Err(ARGUMENT);
        }
        let definition = plan.plan.definition().map_err(|_| STATE)?;
        let limits = plan.plan.definition_limits();
        let mut bytes = 0usize;
        let mut count = 0usize;
        for member in definition.variables.iter() {
            bytes = bytes.checked_add(size(member, limits)?).ok_or(STATE)?;
            count += 1;
        }
        if capacity < bytes || member_capacity < count {
            unsafe {
                required_bytes.write(bytes);
                required_members.write(count);
            }
            return Err(SMALL);
        }
        let buffer = if capacity == 0 {
            &mut []
        } else {
            unsafe { slice::from_raw_parts_mut(output, capacity) }
        };
        let mut offset = 0;
        for (index, member) in definition.variables.iter().enumerate() {
            let (scope, domain, item) = fields(member.name);
            let start = offset;
            let name_end = start + domain.len() + item.len();
            let length = size(member, limits)?;
            let end = start + length;
            if let Some(access) = member.alternate_access {
                access
                    .encode_field_into(limits, &mut buffer[name_end..end])
                    .map_err(|_| STATE)?;
            }
            buffer[start..start + domain.len()].copy_from_slice(domain);
            buffer[start + domain.len()..name_end].copy_from_slice(item);
            unsafe {
                names.add(index).write(OpenIec61850ArenaListName {
                    scope,
                    domain: if domain.is_empty() {
                        ptr::null()
                    } else {
                        output.add(start)
                    },
                    domain_length: domain.len(),
                    item: output.add(start + domain.len()),
                    item_length: item.len(),
                });
                alternate_access.add(index).write(OpenIec61850Bytes {
                    data: if end == name_end {
                        ptr::null()
                    } else {
                        output.add(name_end)
                    },
                    length: end - name_end,
                });
            }
            offset = end;
        }
        unsafe {
            required_bytes.write(bytes);
            required_members.write(count);
        }
        Ok(())
    })
}
