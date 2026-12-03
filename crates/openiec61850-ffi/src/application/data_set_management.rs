//! Explicit named-list creation/deletion; no broad delete scope or automatic replay.
use super::data_set_attributes::OpenIec61850DataSetStep;
use super::data_sets::validate_out;
use super::{
    OPENIEC61850_STATUS_INVALID_ARGUMENT, OPENIEC61850_STATUS_INVALID_STATE, OpenIec61850Bytes,
    OpenIec61850IedClient, boundary, deadline, handle, text,
};
use openiec61850_mms::{
    ied::{DataSetReference, blocking::IedError},
    variable_access::{
        AlternateAccess, AlternateAccessBranch, AlternateAccessStep, NamedVariableListWithAccess,
        ObjectName, VariableSpecification, encode_define_named_variable_list_request_with_access,
    },
};
/// Caller definition for one named or unnamed selection path. Tables/spans are borrowed only during begin.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850DataSetDefinitionBranch {
    /// 0=unnamed, 1=named; all other values invalid.
    pub named: u8,
    /// Exact MMS result component name; empty for unnamed branches.
    pub component: OpenIec61850Bytes,
    /// Ordered step array; count 1..32. Reuses the metadata step shape.
    pub steps: *const OpenIec61850DataSetStep,
    /// Number of live initialized steps.
    pub step_count: usize,
}
/// Caller definition for one MMS variable, including complete AlternateAccess branches.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850DataSetDefinitionMember {
    /// 1=VMD, 2=domain, 3=association-specific.
    pub scope: u32,
    /// Exact domain name for scope 2; must be empty otherwise.
    pub domain: OpenIec61850Bytes,
    /// Exact member identifier; no IEC name conversion or inference.
    pub item: OpenIec61850Bytes,
    /// 0=no selection, 1=one unnamed path, 2=branch list.
    pub access_kind: u32,
    /// Branch table, borrowed during begin; ignored when branch_count is zero.
    pub branches: *const OpenIec61850DataSetDefinitionBranch,
    /// Zero for kind 0, exactly one unnamed branch for kind 1, 1..1024 for kind 2.
    pub branch_count: usize,
}
/// Peer counters for deleting exactly one explicit name; matched/deleted need not be equal.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850DataSetDeleteResult {
    /// Peer's numberMatched.
    pub matched: u32,
    /// Peer's numberDeleted, including zero/partial deletion.
    pub deleted: u32,
}
unsafe fn table<'a, T>(pointer: *const T, count: usize, maximum: usize) -> Result<&'a [T], i32> {
    if count > maximum {
        return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
    }
    if count == 0 {
        return Ok(&[]);
    }
    let size = count
        .checked_mul(core::mem::size_of::<T>())
        .ok_or(OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
    if pointer.is_null()
        || !pointer.is_aligned()
        || size > isize::MAX as usize
        || pointer.addr().checked_add(size).is_none()
    {
        return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
    }
    Ok(unsafe { core::slice::from_raw_parts(pointer, count) })
}
unsafe fn identifier<'a>(value: OpenIec61850Bytes, budget: &mut usize) -> Result<&'a [u8], i32> {
    if value.length > 256 || !crate::valid_byte_range(value.data, value.length) {
        return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
    }
    *budget = budget
        .checked_sub(value.length)
        .ok_or(OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
    if value.length == 0 {
        return Ok(&[]);
    }
    Ok(unsafe { core::slice::from_raw_parts(value.data, value.length) })
}
unsafe fn path<'a>(
    branch: OpenIec61850DataSetDefinitionBranch,
    budget: &mut usize,
    steps_left: &mut usize,
) -> Result<Vec<AlternateAccessStep<'a>>, i32> {
    if branch.step_count == 0 {
        return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
    }
    *steps_left = steps_left
        .checked_sub(branch.step_count)
        .ok_or(OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
    let steps = unsafe { table(branch.steps, branch.step_count, 32)? };
    steps
        .iter()
        .map(|step| {
            let name = unsafe { identifier(step.component, budget)? };
            match (step.kind, name.is_empty(), step.index, step.count) {
                (1, false, 0, 0) => Ok(AlternateAccessStep::Component(name)),
                (2, true, index, 0) => Ok(AlternateAccessStep::Index(index)),
                (3, true, low_index, number_of_elements) if number_of_elements > 0 => {
                    Ok(AlternateAccessStep::IndexRange {
                        low_index,
                        number_of_elements,
                    })
                }
                (4, true, 0, 0) => Ok(AlternateAccessStep::AllElements),
                _ => Err(OPENIEC61850_STATUS_INVALID_ARGUMENT),
            }
        })
        .collect()
}
unsafe fn definition<'a>(
    members: *const OpenIec61850DataSetDefinitionMember,
    count: usize,
) -> Result<Vec<VariableSpecification<'a>>, i32> {
    if count == 0 {
        return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
    }
    let members = unsafe { table(members, count, 1024)? };
    let mut budget = 65000usize;
    let mut branches_left = 4096usize;
    let mut steps_left = 4096usize;
    members
        .iter()
        .map(|member| {
            let domain = unsafe { identifier(member.domain, &mut budget)? };
            let item = unsafe { identifier(member.item, &mut budget)? };
            let name = match member.scope {
                1 if domain.is_empty() => ObjectName::VmdSpecific(item),
                2 if !domain.is_empty() => ObjectName::DomainSpecific {
                    domain_id: domain,
                    item_id: item,
                },
                3 if domain.is_empty() => ObjectName::AssociationSpecific(item),
                _ => return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT),
            };
            branches_left = branches_left
                .checked_sub(member.branch_count)
                .ok_or(OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
            let branches = unsafe { table(member.branches, member.branch_count, 1024)? };
            let access = match member.access_kind {
                0 if branches.is_empty() => None,
                1 if branches.len() == 1
                    && branches[0].named == 0
                    && branches[0].component.length == 0 =>
                {
                    Some(AlternateAccess::Path(unsafe {
                        path(branches[0], &mut budget, &mut steps_left)?
                    }))
                }
                2 if !branches.is_empty() => Some(AlternateAccess::Branches(
                    branches
                        .iter()
                        .map(|branch| {
                            let name = unsafe { identifier(branch.component, &mut budget)? };
                            let steps = unsafe { path(*branch, &mut budget, &mut steps_left)? };
                            match (branch.named, name.is_empty()) {
                                (0, true) => Ok(AlternateAccessBranch::Unnamed(steps)),
                                (1, false) => Ok(AlternateAccessBranch::Named {
                                    component_name: name,
                                    path: steps,
                                }),
                                _ => Err(OPENIEC61850_STATUS_INVALID_ARGUMENT),
                            }
                        })
                        .collect::<Result<_, _>>()?,
                )),
                _ => return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT),
            };
            Ok(VariableSpecification {
                name,
                alternate_access: access,
            })
        })
        .collect()
}
/// Queue explicit creation without I/O, operation=21. Inputs are validated and encoded/copied
/// before return; no caller pointer is retained. Limits: 1..1024 members, 4096 total branches,
/// 4096 total steps, 32 steps per path and 65000 identifier bytes; each identifier <=256 bytes.
/// Local limits are not IEC limits. Codec and negotiated PDU bounds also apply. Failure before
/// admission preserves snapshots, invoke ID and association. Never replay automatically.
/// # Safety
/// Exclusive live client; readable name, aligned initialized member/branch/step tables and
/// immutable readable byte spans, all live throughout this call and disjoint from client storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_begin_create_data_set(
    client: *mut OpenIec61850IedClient,
    name: OpenIec61850Bytes,
    members: *const OpenIec61850DataSetDefinitionMember,
    count: usize,
    timeout_ms: u32,
) -> i32 {
    boundary(|| {
        let name = unsafe { text(name, 513)? };
        let name =
            DataSetReference::parse(&name).map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
        let variables = unsafe { definition(members, count)? };
        let definition = NamedVariableListWithAccess {
            name: name.object_name(),
            variables,
        };
        // Validate every identifier/selection before any client admission or cache mutation.
        let mut encoded = Vec::new();
        encode_define_named_variable_list_request_with_access(1, &definition, &mut encoded)
            .map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
        if encoded.len() > 65000 {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        let client = unsafe { handle(client)? };
        super::polling::require_idle(client)?;
        let end = deadline(&client.clock, timeout_ms)?;
        super::polling::checkpoint(client, end)?;
        let id = client
            .client
            .mms_mut()
            .define_data_set(&definition, end)
            .map_err(|error| client.failure.record(IedError::Client(error)))?;
        super::polling::register(client, 21, id, end);
        Ok(())
    })
}
/// Queue deletion of exactly one explicit DataSet name, operation=22. No broad deletion scopes.
/// The immutable peer counters are available once through take_data_set_delete_result.
/// Success is not inferred from matched/deleted equality. Inputs copied; no automatic replay.
/// # Safety
/// Exclusive live client and readable name disjoint from client storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_begin_delete_data_set(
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
            .delete_data_set(&name, end)
            .map_err(|error| client.failure.record(IedError::Client(error)))?;
        super::polling::register(client, 22, id, end);
        Ok(())
    })
}
/// Copy and consume successful deletion counters once, without I/O. Failure preserves out/cache.
/// Accepted next begins discard untaken counters; failed/negative completion publishes none.
/// # Safety
/// Exclusive live client and aligned writable out disjoint from its handle and owned allocations.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_take_data_set_delete_result(
    client: *mut OpenIec61850IedClient,
    out: *mut OpenIec61850DataSetDeleteResult,
) -> i32 {
    boundary(|| {
        validate_out(client, out)?;
        let client = unsafe { handle(client)? };
        if client.pending.is_some() {
            return Err(OPENIEC61850_STATUS_INVALID_STATE);
        }
        let result = client
            .data_set_delete_result
            .take()
            .ok_or(OPENIEC61850_STATUS_INVALID_STATE)?;
        unsafe {
            out.write(result);
        }
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use openiec61850_mms::variable_access::decode_define_named_variable_list_request_with_access;
    fn span(value: &[u8]) -> OpenIec61850Bytes {
        OpenIec61850Bytes {
            data: value.as_ptr(),
            length: value.len(),
        }
    }
    fn member() -> OpenIec61850DataSetDefinitionMember {
        OpenIec61850DataSetDefinitionMember {
            scope: 2,
            domain: span(b"LD"),
            item: span(b"LN$MX$A"),
            access_kind: 0,
            branches: core::ptr::null(),
            branch_count: 0,
        }
    }
    #[test]
    fn complete_definition_preserves_scopes_named_branches_and_edge_indices() {
        let steps = [
            OpenIec61850DataSetStep {
                kind: 1,
                component: span(b"values"),
                index: 0,
                count: 0,
            },
            OpenIec61850DataSetStep {
                kind: 3,
                component: span(b""),
                index: u32::MAX,
                count: 1,
            },
        ];
        let all = [OpenIec61850DataSetStep {
            kind: 4,
            component: span(b""),
            index: 0,
            count: 0,
        }];
        let branches = [
            OpenIec61850DataSetDefinitionBranch {
                named: 1,
                component: span(b"selected"),
                steps: steps.as_ptr(),
                step_count: 2,
            },
            OpenIec61850DataSetDefinitionBranch {
                named: 0,
                component: span(b""),
                steps: all.as_ptr(),
                step_count: 1,
            },
        ];
        let mut domain = member();
        domain.access_kind = 2;
        domain.branches = branches.as_ptr();
        domain.branch_count = 2;
        let mut vmd = member();
        vmd.scope = 1;
        vmd.domain = span(b"");
        vmd.item = span(b"vmd");
        let mut aa = vmd;
        aa.scope = 3;
        aa.item = span(b"private");
        let members = [vmd, domain, aa];
        let variables = unsafe { definition(members.as_ptr(), members.len()) }.unwrap();
        let expected = NamedVariableListWithAccess {
            name: ObjectName::AssociationSpecific(b"new"),
            variables,
        };
        let mut wire = Vec::new();
        encode_define_named_variable_list_request_with_access(17, &expected, &mut wire).unwrap();
        let (id, decoded) = decode_define_named_variable_list_request_with_access(&wire).unwrap();
        assert_eq!(id, 17);
        assert_eq!(decoded, expected);
    }
    #[test]
    fn definition_rejects_invalid_shapes_depth_fields_and_pointer_extents() {
        let mut value = member();
        for scope in [0, 1, 3, 4] {
            value.scope = scope;
            assert!(unsafe { definition(&raw const value, 1) }.is_err());
        }
        value = member();
        value.access_kind = 1;
        assert!(unsafe { definition(&raw const value, 1) }.is_err());
        let base = OpenIec61850DataSetStep {
            kind: 2,
            component: span(b""),
            index: 5,
            count: 0,
        };
        let check = |step: OpenIec61850DataSetStep, depth: usize, named: u8| {
            let branch = OpenIec61850DataSetDefinitionBranch {
                named,
                component: span(b""),
                steps: &raw const step,
                step_count: depth,
            };
            let mut value = member();
            value.access_kind = 1;
            value.branches = &raw const branch;
            value.branch_count = 1;
            unsafe { definition(&raw const value, 1) }.is_ok()
        };
        assert!(check(base, 1, 0));
        for kind in [0, 1, 3, 4, 5] {
            assert!(!check(OpenIec61850DataSetStep { kind, ..base }, 1, 0));
        }
        assert!(!check(OpenIec61850DataSetStep { count: 1, ..base }, 1, 0));
        assert!(!check(base, 33, 0));
        assert!(!check(base, 1, 1));
        assert!(unsafe { definition(core::ptr::null(), 1) }.is_err());
        assert!(unsafe { definition(core::ptr::dangling(), 1025) }.is_err());
        assert!(
            unsafe { table::<u32>(core::ptr::without_provenance(usize::MAX - 3), 2, 2) }.is_err()
        );
    }
    #[test]
    fn invalid_exported_calls_preserve_delete_output() {
        let mut out = OpenIec61850DataSetDeleteResult {
            matched: 77,
            deleted: 88,
        };
        unsafe {
            assert_eq!(
                openiec61850_ied_client_begin_create_data_set(
                    core::ptr::null_mut(),
                    span(b"@new"),
                    core::ptr::null(),
                    1,
                    5000
                ),
                OPENIEC61850_STATUS_INVALID_ARGUMENT
            );
            assert_eq!(
                openiec61850_ied_client_begin_delete_data_set(
                    core::ptr::null_mut(),
                    span(b"!"),
                    5000
                ),
                OPENIEC61850_STATUS_INVALID_ARGUMENT
            );
            assert_eq!(
                openiec61850_ied_client_take_data_set_delete_result(
                    core::ptr::null_mut(),
                    &raw mut out
                ),
                OPENIEC61850_STATUS_INVALID_ARGUMENT
            );
        }
        assert_eq!((out.matched, out.deleted), (77, 88));
    }
}
