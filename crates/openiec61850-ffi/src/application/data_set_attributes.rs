//! Detached named-list metadata with exact names and complete AlternateAccess traversal.
use super::data_sets::validate_out;
use super::{
    OPENIEC61850_STATUS_INVALID_ARGUMENT, OPENIEC61850_STATUS_INVALID_STATE, OpenIec61850Bytes,
    OpenIec61850IedClient, boundary, deadline, handle, output, text,
};
use openiec61850_mms::{
    ied::{DataSetReference, blocking::IedError},
    variable_access::{
        AlternateAccess, AlternateAccessBranch, AlternateAccessStep,
        NamedVariableListAttributesWithAccess, ObjectName,
    },
};

struct Step {
    kind: u32,
    component: Vec<u8>,
    index: u32,
    count: u32,
}
struct Branch {
    name: Option<Vec<u8>>,
    steps: Vec<Step>,
}
struct Member {
    scope: u32,
    domain: Vec<u8>,
    item: Vec<u8>,
    access_kind: u32,
    branches: Vec<Branch>,
}
/// Immutable hosted metadata; owned independently of the client. Destroy once after all views expire.
pub struct OpenIec61850DataSetAttributes {
    deletable: bool,
    members: Vec<Member>,
}
/// Peer metadata; deletion permission is a peer flag, not local authorization.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850DataSetAttributesInfo {
    /// Number of members in original peer order.
    pub members: usize,
    /// Peer MMS deletable flag, zero or one.
    pub deletable: u8,
}
/// Exact MMS member name and selection metadata, borrowing the snapshot.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850DataSetMember {
    /// 1=VMD, 2=domain, 3=association-specific.
    pub scope: u32,
    /// Exact domain bytes; empty outside domain scope.
    pub domain: OpenIec61850Bytes,
    /// Exact item/identifier bytes, without IEC name normalization.
    pub item: OpenIec61850Bytes,
    /// 0=no AlternateAccess, 1=single selection/path, 2=branch list.
    pub access_kind: u32,
    /// Zero for no selection; one for a single path; original count for branches.
    pub branches: usize,
}
/// One ordered selection path, borrowing the snapshot.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850DataSetBranch {
    /// Zero=unnamed, one=named result component.
    pub named: u8,
    /// Exact result component name, empty for unnamed paths.
    pub component: OpenIec61850Bytes,
    /// Number of ordered steps.
    pub steps: usize,
}
/// One selection step; unrelated fields are zero/empty.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850DataSetStep {
    /// 1=component, 2=index, 3=index range, 4=all elements.
    pub kind: u32,
    /// Exact component name for kind 1.
    pub component: OpenIec61850Bytes,
    /// Zero-based index or range start for kinds 2/3.
    pub index: u32,
    /// Number of elements for kind 3; zero otherwise.
    pub count: u32,
}
fn span(bytes: &[u8]) -> OpenIec61850Bytes {
    OpenIec61850Bytes {
        data: if bytes.is_empty() {
            core::ptr::null()
        } else {
            bytes.as_ptr()
        },
        length: bytes.len(),
    }
}
fn step(value: AlternateAccessStep<'_>) -> Step {
    let mut result = Step {
        kind: 0,
        component: Vec::new(),
        index: 0,
        count: 0,
    };
    match value {
        AlternateAccessStep::Component(name) => {
            result.kind = 1;
            result.component = name.to_vec();
        }
        AlternateAccessStep::Index(index) => {
            result.kind = 2;
            result.index = index;
        }
        AlternateAccessStep::IndexRange {
            low_index,
            number_of_elements,
        } => {
            result.kind = 3;
            result.index = low_index;
            result.count = number_of_elements;
        }
        AlternateAccessStep::AllElements => result.kind = 4,
    }
    result
}
impl OpenIec61850DataSetAttributes {
    pub(super) fn snapshot(value: NamedVariableListAttributesWithAccess<'_>) -> Self {
        let members = value
            .variables
            .into_iter()
            .map(|value| {
                let (scope, domain, item) = match value.name {
                    ObjectName::VmdSpecific(item) => (1, Vec::new(), item.to_vec()),
                    ObjectName::DomainSpecific { domain_id, item_id } => {
                        (2, domain_id.to_vec(), item_id.to_vec())
                    }
                    ObjectName::AssociationSpecific(item) => (3, Vec::new(), item.to_vec()),
                };
                let (access_kind, branches) = match value.alternate_access {
                    None => (0, Vec::new()),
                    Some(AlternateAccess::Branches(branches)) => (
                        2,
                        branches
                            .into_iter()
                            .map(|branch| {
                                let (name, path) = match branch {
                                    AlternateAccessBranch::Unnamed(path) => (None, path),
                                    AlternateAccessBranch::Named {
                                        component_name,
                                        path,
                                    } => (Some(component_name.to_vec()), path),
                                };
                                Branch {
                                    name,
                                    steps: path.into_iter().map(step).collect(),
                                }
                            })
                            .collect(),
                    ),
                    Some(access) => {
                        let path = match access {
                            AlternateAccess::Component(name) => {
                                vec![AlternateAccessStep::Component(name)]
                            }
                            AlternateAccess::Index(index) => {
                                vec![AlternateAccessStep::Index(index)]
                            }
                            AlternateAccess::IndexRange {
                                low_index,
                                number_of_elements,
                            } => vec![AlternateAccessStep::IndexRange {
                                low_index,
                                number_of_elements,
                            }],
                            AlternateAccess::AllElements => vec![AlternateAccessStep::AllElements],
                            AlternateAccess::Path(path) => path,
                            AlternateAccess::Branches(_) => unreachable!("handled above"),
                        };
                        (
                            1,
                            vec![Branch {
                                name: None,
                                steps: path.into_iter().map(step).collect(),
                            }],
                        )
                    }
                };
                Member {
                    scope,
                    domain,
                    item,
                    access_kind,
                    branches,
                }
            })
            .collect();
        Self {
            deletable: value.deletable,
            members,
        }
    }
}
/// Queue GetNamedVariableListAttributes without I/O; operation=20. Uses the original deadline.
/// Accepted begins discard untaken metadata; failed admission preserves it. No automatic retry,
/// inference of CDC/FC/edition, or allocation-free runtime promise. Inputs copied before return.
/// # Safety
/// Exclusive live client and readable name span disjoint from its owned storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_begin_data_set_attributes(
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
            .data_set_directory(&name, end)
            .map_err(|error| client.failure.record(IedError::Client(error)))?;
        super::polling::register(client, 20, id, end);
        Ok(())
    })
}
/// Detach successful metadata once, without I/O. Survives subsequent client operations/destruction.
/// Failure/incomplete/invalid output preserves out. Ordinary client_result remains empty.
/// # Safety
/// Exclusive live client and aligned writable output disjoint from the handle and its allocations.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_take_data_set_attributes(
    client: *mut OpenIec61850IedClient,
    out: *mut *mut OpenIec61850DataSetAttributes,
) -> i32 {
    boundary(|| {
        validate_out(client, out)?;
        let client = unsafe { handle(client)? };
        if client.pending.is_some() {
            return Err(OPENIEC61850_STATUS_INVALID_STATE);
        }
        let result = client
            .data_set_attributes
            .take()
            .ok_or(OPENIEC61850_STATUS_INVALID_STATE)?;
        unsafe { output(out, result) }
    })
}
/// Copy immutable count/deletable metadata; invalid calls preserve output.
/// # Safety
/// Exclusive live snapshot and aligned writable out disjoint from its handle and all allocations.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_data_set_attributes_info(
    result: *mut OpenIec61850DataSetAttributes,
    out: *mut OpenIec61850DataSetAttributesInfo,
) -> i32 {
    boundary(|| {
        validate_out(result, out)?;
        let result = unsafe { handle(result)? };
        unsafe {
            out.write(OpenIec61850DataSetAttributesInfo {
                members: result.members.len(),
                deletable: u8::from(result.deletable),
            });
        }
        Ok(())
    })
}
/// Borrow an ordered member; invalid index/output preserves out. Views expire at snapshot destruction.
/// # Safety
/// Exclusive live snapshot and aligned writable out disjoint from its handle and all allocations.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_data_set_attributes_member(
    result: *mut OpenIec61850DataSetAttributes,
    index: usize,
    out: *mut OpenIec61850DataSetMember,
) -> i32 {
    boundary(|| {
        validate_out(result, out)?;
        let result = unsafe { handle(result)? };
        let member = result
            .members
            .get(index)
            .ok_or(OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
        unsafe {
            out.write(OpenIec61850DataSetMember {
                scope: member.scope,
                domain: span(&member.domain),
                item: span(&member.item),
                access_kind: member.access_kind,
                branches: member.branches.len(),
            });
        }
        Ok(())
    })
}
/// Borrow one zero-based member branch in original order; invalid calls preserve out.
/// # Safety
/// Exclusive live snapshot and aligned writable out disjoint from its handle and all allocations.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_data_set_attributes_branch(
    result: *mut OpenIec61850DataSetAttributes,
    member: usize,
    branch: usize,
    out: *mut OpenIec61850DataSetBranch,
) -> i32 {
    boundary(|| {
        validate_out(result, out)?;
        let result = unsafe { handle(result)? };
        let branch = result
            .members
            .get(member)
            .and_then(|m| m.branches.get(branch))
            .ok_or(OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
        unsafe {
            out.write(OpenIec61850DataSetBranch {
                named: u8::from(branch.name.is_some()),
                component: span(branch.name.as_deref().unwrap_or_default()),
                steps: branch.steps.len(),
            });
        }
        Ok(())
    })
}
/// Borrow one zero-based step in a member branch; invalid calls preserve out.
/// # Safety
/// Exclusive live snapshot and aligned writable out disjoint from its handle and all allocations.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_data_set_attributes_step(
    result: *mut OpenIec61850DataSetAttributes,
    member: usize,
    branch: usize,
    index: usize,
    out: *mut OpenIec61850DataSetStep,
) -> i32 {
    boundary(|| {
        validate_out(result, out)?;
        let result = unsafe { handle(result)? };
        let step = result
            .members
            .get(member)
            .and_then(|m| m.branches.get(branch))
            .and_then(|b| b.steps.get(index))
            .ok_or(OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
        unsafe {
            out.write(OpenIec61850DataSetStep {
                kind: step.kind,
                component: span(&step.component),
                index: step.index,
                count: step.count,
            });
        }
        Ok(())
    })
}
/// Destroy a detached snapshot once; null is accepted. Every borrowed view expires.
/// # Safety
/// Null or unique live handle from take_data_set_attributes, with no outstanding view use.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_data_set_attributes_destroy(
    result: *mut OpenIec61850DataSetAttributes,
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
    use openiec61850_mms::variable_access::{
        VariableSpecification, decode_get_named_variable_list_attributes_response_with_access,
        encode_get_named_variable_list_attributes_response_with_access,
    };
    fn fixture() -> *mut OpenIec61850DataSetAttributes {
        let mut wire = Vec::new();
        encode_get_named_variable_list_attributes_response_with_access(
            23,
            &NamedVariableListAttributesWithAccess {
                deletable: true,
                variables: vec![
                    VariableSpecification {
                        name: ObjectName::VmdSpecific(b"vmd"),
                        alternate_access: None,
                    },
                    VariableSpecification {
                        name: ObjectName::DomainSpecific {
                            domain_id: b"LD",
                            item_id: b"LN$MX$A",
                        },
                        alternate_access: Some(AlternateAccess::Path(vec![
                            AlternateAccessStep::Component(b"values"),
                            AlternateAccessStep::Index(7),
                        ])),
                    },
                    VariableSpecification {
                        name: ObjectName::AssociationSpecific(b"private"),
                        alternate_access: Some(AlternateAccess::Branches(vec![
                            AlternateAccessBranch::Named {
                                component_name: b"range",
                                path: vec![AlternateAccessStep::IndexRange {
                                    low_index: 2,
                                    number_of_elements: 4,
                                }],
                            },
                            AlternateAccessBranch::Unnamed(vec![AlternateAccessStep::AllElements]),
                        ])),
                    },
                ],
            },
            &mut wire,
        )
        .unwrap();
        let value = decode_get_named_variable_list_attributes_response_with_access(&wire)
            .unwrap()
            .1;
        let raw = Box::into_raw(Box::new(OpenIec61850DataSetAttributes::snapshot(value)));
        drop(wire);
        raw
    }
    #[test]
    fn wire_metadata_survives_source_and_preserves_scopes() {
        let raw = fixture();
        let mut info = OpenIec61850DataSetAttributesInfo::default();
        let empty = span(&[]);
        let mut member = OpenIec61850DataSetMember {
            scope: 99,
            domain: empty,
            item: empty,
            access_kind: 99,
            branches: 99,
        };
        unsafe {
            assert_eq!(openiec61850_data_set_attributes_info(raw, &raw mut info), 0);
            assert_eq!((info.members, info.deletable), (3, 1));
            for (index, scope, access, branches, item) in [
                (0, 1, 0, 0, b"vmd".as_slice()),
                (1, 2, 1, 1, b"LN$MX$A".as_slice()),
                (2, 3, 2, 2, b"private".as_slice()),
            ] {
                assert_eq!(
                    openiec61850_data_set_attributes_member(raw, index, &raw mut member),
                    0
                );
                assert_eq!(
                    (member.scope, member.access_kind, member.branches),
                    (scope, access, branches)
                );
                assert_eq!(
                    core::slice::from_raw_parts(member.item.data, member.item.length),
                    item
                );
                if scope == 2 {
                    assert_eq!(
                        core::slice::from_raw_parts(member.domain.data, member.domain.length),
                        b"LD"
                    );
                } else {
                    assert!(member.domain.data.is_null());
                    assert_eq!(member.domain.length, 0);
                }
            }
            assert_eq!(
                openiec61850_data_set_attributes_member(raw, 3, &raw mut member),
                OPENIEC61850_STATUS_INVALID_ARGUMENT
            );
            assert_eq!(member.scope, 3);
            assert_eq!(
                openiec61850_data_set_attributes_info(raw, core::ptr::null_mut()),
                OPENIEC61850_STATUS_INVALID_ARGUMENT
            );
            assert_eq!(
                openiec61850_data_set_attributes_info(raw, raw.cast()),
                OPENIEC61850_STATUS_INVALID_ARGUMENT
            );
            openiec61850_data_set_attributes_destroy(raw);
            openiec61850_data_set_attributes_destroy(core::ptr::null_mut());
        }
    }
    #[test]
    fn wire_metadata_preserves_named_and_unnamed_selection_paths() {
        let raw = fixture();
        let empty = span(&[]);
        let mut branch = OpenIec61850DataSetBranch {
            named: 99,
            component: empty,
            steps: 99,
        };
        let mut selection = OpenIec61850DataSetStep {
            kind: 99,
            component: empty,
            index: 99,
            count: 99,
        };
        unsafe {
            assert_eq!(
                openiec61850_data_set_attributes_branch(raw, 1, 0, &raw mut branch),
                0
            );
            assert_eq!((branch.named, branch.steps), (0, 2));
            assert_eq!(
                openiec61850_data_set_attributes_step(raw, 1, 0, 0, &raw mut selection),
                0
            );
            assert_eq!(selection.kind, 1);
            assert_eq!(
                core::slice::from_raw_parts(selection.component.data, selection.component.length),
                b"values"
            );
            assert_eq!(
                openiec61850_data_set_attributes_step(raw, 1, 0, 1, &raw mut selection),
                0
            );
            assert_eq!(
                (selection.kind, selection.index, selection.count),
                (2, 7, 0)
            );
            assert!(selection.component.data.is_null());
            assert_eq!(
                openiec61850_data_set_attributes_branch(raw, 2, 0, &raw mut branch),
                0
            );
            assert_eq!((branch.named, branch.steps), (1, 1));
            assert_eq!(
                core::slice::from_raw_parts(branch.component.data, branch.component.length),
                b"range"
            );
            assert_eq!(
                openiec61850_data_set_attributes_step(raw, 2, 0, 0, &raw mut selection),
                0
            );
            assert_eq!(
                (selection.kind, selection.index, selection.count),
                (3, 2, 4)
            );
            assert_eq!(
                openiec61850_data_set_attributes_step(raw, 2, 1, 0, &raw mut selection),
                0
            );
            assert_eq!(
                (selection.kind, selection.index, selection.count),
                (4, 0, 0)
            );
            assert_eq!(
                openiec61850_data_set_attributes_branch(raw, 1, 1, &raw mut branch),
                OPENIEC61850_STATUS_INVALID_ARGUMENT
            );
            assert_eq!(branch.named, 1);
            assert_eq!(
                openiec61850_data_set_attributes_step(raw, 1, 0, 2, &raw mut selection),
                OPENIEC61850_STATUS_INVALID_ARGUMENT
            );
            assert_eq!(selection.kind, 4);
            openiec61850_data_set_attributes_destroy(raw);
        }
    }
    #[test]
    fn invalid_admission_and_take_preserve_outputs() {
        let mut out = core::ptr::dangling_mut();
        unsafe {
            assert_eq!(
                openiec61850_ied_client_begin_data_set_attributes(
                    core::ptr::null_mut(),
                    span(b"!"),
                    5000
                ),
                OPENIEC61850_STATUS_INVALID_ARGUMENT
            );
            assert_eq!(
                openiec61850_ied_client_take_data_set_attributes(
                    core::ptr::null_mut(),
                    &raw mut out
                ),
                OPENIEC61850_STATUS_INVALID_ARGUMENT
            );
        }
        assert_eq!(out, core::ptr::dangling_mut());
    }
}
