//! Copy immutable plan bytes with atomic capacity/alias checks and no allocation.
use super::{ARGUMENT, OpenIec61850SclDataSetPlan, STATE, overlaps, read, region, separate};
use crate::OPENIEC61850_STATUS_BUFFER_TOO_SMALL as SMALL;
use std::{ptr, slice};

/// Copy one ordered SCL DataSet member's scope/name and AlternateAccess into caller storage.
/// Name and selection outputs point only into `output`, never into plan allocations. Retain
/// that buffer while using the descriptors; the plan may be destroyed after copying.
/// Index includes every original member, including repeats. No model/source authority is
/// granted. No allocation, XML parsing, callbacks or I/O. Unused buffer tail is preserved.
/// Short/query output writes only required; other failures preserve all outputs.
/// # Safety
/// Original live immutable plan and valid aligned writable outputs, all complete regions
/// disjoint from each other and every plan allocation. Null buffer only for zero capacity.
#[unsafe(no_mangle)]
#[allow(
    clippy::too_many_arguments,
    reason = "Explicit independent foreign outputs and capacity"
)]
pub unsafe extern "C" fn openiec61850_scl_data_set_plan_member_copy(
    plan: *const OpenIec61850SclDataSetPlan,
    index: usize,
    output: *mut u8,
    capacity: usize,
    required: *mut usize,
    name: *mut crate::OpenIec61850ArenaListName,
    alternate_access: *mut crate::OpenIec61850Bytes,
) -> i32 {
    crate::application::boundary(|| {
        let regions = [
            region(plan, 1).ok_or(ARGUMENT)?,
            region(output, capacity).ok_or(ARGUMENT)?,
            region(required, 1).ok_or(ARGUMENT)?,
            region(name, 1).ok_or(ARGUMENT)?,
            region(alternate_access, 1).ok_or(ARGUMENT)?,
        ];
        if !separate(&regions) {
            return Err(ARGUMENT);
        }
        let plan = unsafe { read(plan) }?;
        if regions[1..].iter().any(|&(p, n)| overlaps(plan, p, n)) {
            return Err(ARGUMENT);
        }
        let definition = plan.plan.definition().map_err(|_| STATE)?;
        let member = definition.variables.iter().nth(index).ok_or(STATE)?;
        let (scope, domain, item) = match member.name {
            openiec61850_mms::variable_access::ObjectName::VmdSpecific(item) => (1, &[][..], item),
            openiec61850_mms::variable_access::ObjectName::DomainSpecific {
                domain_id,
                item_id,
            } => (2, domain_id, item_id),
            openiec61850_mms::variable_access::ObjectName::AssociationSpecific(item) => {
                (3, &[][..], item)
            }
        };
        let limits = plan.plan.definition_limits();
        let selection_bytes = member
            .alternate_access
            .map(|a| a.encoded_field_size(limits))
            .transpose()
            .map_err(|_| STATE)?
            .unwrap_or(0);
        let name_bytes = domain.len().checked_add(item.len()).ok_or(STATE)?;
        let bytes = name_bytes.checked_add(selection_bytes).ok_or(STATE)?;
        if capacity < bytes {
            unsafe {
                required.write(bytes);
            }
            return Err(SMALL);
        }
        let buffer = unsafe { slice::from_raw_parts_mut(output, capacity) };
        // The codec preflights atomically before any names/descriptors are written.
        if let Some(access) = member.alternate_access {
            access
                .encode_field_into(limits, &mut buffer[name_bytes..bytes])
                .map_err(|_| STATE)?;
        }
        buffer[..domain.len()].copy_from_slice(domain);
        buffer[domain.len()..name_bytes].copy_from_slice(item);
        unsafe {
            name.write(crate::OpenIec61850ArenaListName {
                scope,
                domain: if domain.is_empty() {
                    ptr::null()
                } else {
                    output
                },
                domain_length: domain.len(),
                item: output.add(domain.len()),
                item_length: item.len(),
            });
            alternate_access.write(crate::OpenIec61850Bytes {
                data: if selection_bytes == 0 {
                    ptr::null()
                } else {
                    output.add(name_bytes)
                },
                length: selection_bytes,
            });
            required.write(bytes);
        }
        Ok(())
    })
}

/// Copy one immutable artifact: field 0 mapped reference, 1 complete Define PDU, 2 base schema.
/// Index must be zero for fields 0/1; schema index follows original member order. Strings have no
/// trailing NUL. A short/query output writes only required; other failures preserve both outputs.
/// Success preserves unused output tail. No allocation, model access, callbacks or I/O.
/// # Safety
/// Original live immutable handle, serialized with destruction. Readable handle and aligned
/// writable required/output outside every complete plan allocation and disjoint from each other.
/// Null output only for capacity zero. No pointer into plan storage is ever returned.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_data_set_plan_copy(
    plan: *const OpenIec61850SclDataSetPlan,
    field: u32,
    index: usize,
    output: *mut u8,
    capacity: usize,
    required: *mut usize,
) -> i32 {
    let (Some(a), Some(b), Some(h)) = (
        region(output, capacity),
        region(required, 1),
        region(plan, 1),
    ) else {
        return ARGUMENT;
    };
    if !separate(&[a, b, h]) {
        return ARGUMENT;
    }
    let plan = match unsafe { read(plan) } {
        Ok(p) => p,
        Err(e) => return e,
    };
    if overlaps(plan, a.0, a.1) || overlaps(plan, b.0, b.1) {
        return ARGUMENT;
    }
    let data = match (field, index) {
        (0, 0) => plan.plan.reference().as_bytes(),
        (1, 0) => plan.plan.encoded_definition(),
        (2, index) => match plan.plan.schemas().get(index) {
            Some(bytes) => bytes,
            None => return STATE,
        },
        _ => return ARGUMENT,
    };
    if capacity < data.len() {
        unsafe {
            required.write(data.len());
        }
        return SMALL;
    }
    if !data.is_empty() {
        // Output has been checked against every complete owned allocation, including capacity.
        unsafe {
            slice::from_raw_parts_mut(output, capacity)[..data.len()].copy_from_slice(data);
        }
    }
    unsafe {
        ptr::write(required, data.len());
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    #[allow(
        clippy::too_many_lines,
        reason = "Keep original plan allocations and copied-output lifetime checks in one fixture"
    )]
    fn plan_capacity_and_nested_metadata_are_protected_before_native_writes_or_model_borrows() {
        use openiec61850_scl::{
            model::DocumentKind,
            version::{CompatibilityPolicy, SclEdition},
        };
        use openiec61850_server::fixed_model::CallerDataSetPlanLimits;
        use openiec61850_server::scl_model::*;
        let source =
            include_bytes!("../../../openiec61850-scl/tests/fixtures/server/caller_data_set.icd");
        let plan = caller_data_set_plan_from_document(
            source,
            SclCallerDataSetPlanRequest {
                kind: DocumentKind::Icd,
                policy: CompatibilityPolicy::Exact(SclEdition::Edition2_0),
                selection: SclServerSelection {
                    ied_name: "I",
                    access_point_name: "A",
                },
                reference: "GRID/LLN0$events",
                vendor: b"v",
                model: b"m",
                revision: b"r",
                build_limits: SclBuildLimits::default(),
                plan_limits: CallerDataSetPlanLimits::default(),
            },
        )
        .unwrap();
        let handle = Box::into_raw(Box::new(OpenIec61850SclDataSetPlan { origin: None, plan }));
        let plan = unsafe { &(*handle).plan };
        let mut required = 77;
        let mut identity = crate::OpenIec61850ArenaNamedListIdentity::default();
        let schema = &plan.schemas()[0];
        let definition = plan.encoded_definition();
        let original = definition.to_vec();
        for address in [
            definition.as_ptr().cast_mut(),
            schema.as_ptr().cast_mut(),
            schema
                .as_ptr()
                .wrapping_add(schema.capacity() - 1)
                .cast_mut(),
        ] {
            assert_eq!(
                unsafe {
                    openiec61850_scl_data_set_plan_copy(handle, 1, 0, address, 1, &raw mut required)
                },
                ARGUMENT
            );
            assert_eq!(required, 77);
            assert_eq!(
                unsafe {
                    crate::openiec61850_arena_model_install_scl_data_set_plan(
                        address.cast(),
                        1,
                        handle,
                        &raw mut identity,
                    )
                },
                ARGUMENT
            );
        }
        assert_eq!(
            unsafe {
                openiec61850_scl_data_set_plan_copy(
                    handle,
                    1,
                    0,
                    ptr::null_mut(),
                    0,
                    plan.schemas().as_ptr().cast_mut().cast(),
                )
            },
            ARGUMENT
        );
        for index in 0..plan.schemas().len() {
            let mut storage = [0xa5u8; 1024];
            let mut name = crate::OpenIec61850ArenaListName {
                scope: 99,
                domain: ptr::null(),
                domain_length: 0,
                item: ptr::null(),
                item_length: 0,
            };
            let mut access = crate::OpenIec61850Bytes {
                data: ptr::null(),
                length: 99,
            };
            required = 77;
            assert_eq!(
                unsafe {
                    openiec61850_scl_data_set_plan_member_copy(
                        handle,
                        index,
                        storage.as_mut_ptr(),
                        0,
                        &raw mut required,
                        &raw mut name,
                        &raw mut access,
                    )
                },
                SMALL
            );
            assert_eq!(name.scope, 99);
            assert_eq!(access.length, 99);
            assert_eq!(storage, [0xa5; 1024]);
            let expected_length = required;
            assert_eq!(
                unsafe {
                    openiec61850_scl_data_set_plan_member_copy(
                        handle,
                        index,
                        storage.as_mut_ptr(),
                        storage.len(),
                        &raw mut required,
                        &raw mut name,
                        &raw mut access,
                    )
                },
                0
            );
            assert_eq!(required, expected_length);
            assert_eq!(name.scope, 2);
            let member = plan
                .definition()
                .unwrap()
                .variables
                .iter()
                .nth(index)
                .unwrap();
            let openiec61850_mms::variable_access::ObjectName::DomainSpecific {
                domain_id,
                item_id,
            } = member.name
            else {
                panic!("domain member")
            };
            assert_eq!(
                unsafe { slice::from_raw_parts(name.domain, name.domain_length) },
                domain_id
            );
            assert_eq!(
                unsafe { slice::from_raw_parts(name.item, name.item_length) },
                item_id
            );
            assert!(storage[required..].iter().all(|&b| b == 0xa5));
            assert_eq!(access.length != 0, member.alternate_access.is_some());
            if let Some(selection) = member.alternate_access {
                let mut expected = [0; 1024];
                let used = selection
                    .encode_field_into(plan.definition_limits(), &mut expected)
                    .unwrap();
                assert_eq!(
                    unsafe { slice::from_raw_parts(access.data, access.length) },
                    &expected[..used]
                );
            }
        }
        assert_eq!(definition, original);
        assert!(plan.overlaps_storage(core::ptr::without_provenance(usize::MAX), 2));
        assert!(!plan.overlaps_storage(definition.as_ptr(), 0));
        unsafe {
            super::super::openiec61850_scl_data_set_plan_destroy(handle);
        }
    }
}
