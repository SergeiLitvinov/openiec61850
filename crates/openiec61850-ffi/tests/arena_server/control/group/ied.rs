//! Shared IED mixed/named-list routing, independent permissions and retained native connection.
use super::*;
#[path = "ied/connection.rs"]
mod connection_tests;
#[path = "ied/refusals.rs"]
mod refusal_tests;
fn ied_policy(actuator: &mut GroupActuator) -> OpenIec61850ArenaServerIedPolicy {
    OpenIec61850ArenaServerIedPolicy {
        data: OpenIec61850ArenaModelPolicy {
            association: 17,
            permissions: 127,
            ..Default::default()
        },
        controls: policy(actuator),
        composition: 31,
    }
}
fn workspace_config() -> OpenIec61850ArenaServerIedWorkspaceConfig {
    OpenIec61850ArenaServerIedWorkspaceConfig {
        maximum_members: 8,
        maximum_value_bytes: 1024,
        maximum_pdu: 4096,
    }
}
struct Scratch {
    memory: Vec<u128>,
    length: usize,
}
impl Scratch {
    fn new_with(config: OpenIec61850ArenaServerIedWorkspaceConfig) -> Self {
        let mut l = OpenIec61850ArenaServerIedWorkspaceLayout::default();
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_ied_workspace_layout(config, &raw mut l)
            }),
            0
        );
        assert!(l.alignment <= 16);
        let mut memory = vec![u128::from_ne_bytes([0xa5; 16]); l.bytes.div_ceil(16)];
        let mut prefix = memory[0].to_ne_bytes();
        prefix[..8].fill(0);
        memory[0] = u128::from_ne_bytes(prefix);
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_ied_workspace_init(
                    memory.as_mut_ptr().cast(),
                    l.bytes,
                    config,
                )
            }),
            0
        );
        Self {
            memory,
            length: l.bytes,
        }
    }
    fn new() -> Self {
        Self::new_with(workspace_config())
    }
    fn pointer(&mut self) -> *mut c_void {
        self.memory.as_mut_ptr().cast()
    }
    fn handle(
        &mut self,
        runtime: &mut Runtime,
        group: &mut GroupRuntime,
        p: OpenIec61850ArenaServerIedPolicy,
        now: u64,
        request: &[u8],
        capacity: usize,
    ) -> (i32, usize, [u8; 4096]) {
        let scratch = self.pointer();
        let mut used = 999;
        let mut output = [0xaa; 4096];
        let status = no_alloc(|| unsafe {
            openiec61850_arena_server_ied_handle(
                runtime.model.as_mut_ptr().cast(),
                runtime.model_length,
                group.pointer(),
                group.length,
                scratch,
                self.length,
                p,
                now,
                span(request),
                output.as_mut_ptr(),
                capacity,
                &raw mut used,
            )
        });
        (status, used, output)
    }
    fn clear(&mut self) {
        let a = self.pointer();
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_server_ied_workspace_deinit(a, self.length) }),
            0
        );
    }
}
const OPER: ObjectName<'static> = ObjectName::DomainSpecific {
    domain_id: b"GRID",
    item_id: b"PCSWI1$CO$Pos$Oper",
};
const STATUS: ObjectName<'static> = ObjectName::DomainSpecific {
    domain_id: b"GRID",
    item_id: b"PCSWI1$ST$Pos2$stVal",
};
const FIRST_STATUS: ObjectName<'static> = ObjectName::DomainSpecific {
    domain_id: b"GRID",
    item_id: b"PCSWI1$ST$Pos$stVal",
};
const SELECT: ObjectName<'static> = ObjectName::DomainSpecific {
    domain_id: b"GRID",
    item_id: b"PCSWI1$CO$Pos$SBO",
};
const LIST: ObjectName<'static> = ObjectName::AssociationSpecific(b"mixed");
fn write(names: &[ObjectName<'_>], values: &[BorrowedData<'_>]) -> Vec<u8> {
    let mut bytes = vec![0; 4096];
    let used = encode_write_request_into(
        61,
        BorrowedWriteRequest {
            variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(
                names,
            )),
            values: BorrowedDataValues::from_slice(values),
        },
        &mut bytes,
    )
    .unwrap();
    bytes.truncate(used);
    bytes
}
fn read(names: &[ObjectName<'_>]) -> Vec<u8> {
    let mut bytes = vec![0; 4096];
    let used = encode_read_request_into(
        62,
        BorrowedReadRequest {
            specification_with_result: false,
            variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(
                names,
            )),
        },
        &mut bytes,
    )
    .unwrap();
    bytes.truncate(used);
    bytes
}
fn named_read() -> Vec<u8> {
    let mut bytes = vec![0; 512];
    let used = encode_read_request_into(
        63,
        BorrowedReadRequest {
            specification_with_result: true,
            variables: BorrowedVariableAccess::VariableListName(LIST),
        },
        &mut bytes,
    )
    .unwrap();
    bytes.truncate(used);
    bytes
}
fn define(names: &[ObjectName<'_>]) -> Vec<u8> {
    let mut bytes = vec![0; 1024];
    let used = encode_define_named_variable_list_request_into(
        64,
        BorrowedNamedVariableList {
            name: LIST,
            variables: BorrowedVariables::from_names(names),
        },
        VariableAccessLimits::default(),
        &mut bytes,
    )
    .unwrap();
    bytes.truncate(used);
    bytes
}
fn command_value(bytes: &[u8]) -> BorrowedData<'_> {
    let decoded = openiec61850_mms::server::decode_server_request(
        bytes,
        &openiec61850_mms::server::ServerServiceLimits::default(),
    )
    .unwrap();
    let openiec61850_mms::runner::BorrowedMmsRequest::Write(w) = decoded.value else {
        panic!("command fixture")
    };
    w.values.iter().next().unwrap()
}
fn assert_boolean(reply: &(i32, usize, [u8; 4096]), expected: bool) {
    assert_eq!(reply.0, 0);
    assert_eq!(
        decode_read_response(&reply.2[..reply.1]).unwrap().1.results,
        vec![AccessResult::Success(
            openiec61850_mms::data::Data::Boolean(expected)
        )]
    );
}
#[test]
fn mixed_write_uses_original_command_and_process_owners_with_explicit_batch_gate() {
    let (mut runtime, mut group) = fixture(3);
    let mut scratch = Scratch::new();
    let mut actuator = GroupActuator::default();
    let p = ied_policy(&mut actuator);
    let cmd = request(3, b"Oper", 21, false);
    let mixed = write(
        &[OPER, STATUS],
        &[command_value(&cmd), BorrowedData::Boolean(true)],
    );
    let denied = scratch.handle(
        &mut runtime,
        &mut group,
        OpenIec61850ArenaServerIedPolicy {
            composition: 0,
            ..p
        },
        1,
        &mixed,
        4096,
    );
    assert_eq!((denied.0, denied.1), (6, 999));
    assert!(denied.2.iter().all(|b| *b == 0xaa));
    assert_eq!(actuator.calls, 0);
    assert_boolean(
        &scratch.handle(&mut runtime, &mut group, p, 1, &read(&[STATUS]), 4096),
        false,
    );
    let reply = scratch.handle(&mut runtime, &mut group, p, 2, &mixed, 4096);
    assert_eq!(reply.0, 0);
    assert_eq!(
        decode_write_response_borrowed(&reply.2[..reply.1])
            .unwrap()
            .1
            .iter()
            .collect::<Vec<_>>(),
        vec![WriteResult::Success; 2]
    );
    assert_eq!(actuator.calls, 1);
    assert_eq!(group.state(0, association()).kind, 3);
    assert_boolean(
        &scratch.handle(&mut runtime, &mut group, p, 2, &read(&[STATUS]), 4096),
        true,
    );
    // Retained Oper snapshots need a separate opt-in as well as ordinary Read permission.
    let hidden = scratch.handle(
        &mut runtime,
        &mut group,
        OpenIec61850ArenaServerIedPolicy {
            composition: p.composition & !16,
            ..p
        },
        2,
        &read(&[OPER]),
        4096,
    );
    assert_eq!(hidden.0, 6);
    assert_eq!(
        scratch
            .handle(&mut runtime, &mut group, p, 2, &read(&[OPER]), 4096)
            .0,
        0
    );
    assert_eq!(actuator.calls, 1);
    scratch.clear();
    group.clear();
    runtime.clear();
}
#[test]
fn named_selection_reads_admit_all_ordinary_members_before_first_selection_and_keep_scope() {
    let (mut runtime, mut group) = fixture(2);
    let mut scratch = Scratch::new();
    let mut actuator = GroupActuator::default();
    let p = ied_policy(&mut actuator);
    assert_eq!(
        scratch
            .handle(
                &mut runtime,
                &mut group,
                p,
                1,
                &define(&[SELECT, STATUS]),
                4096
            )
            .0,
        0
    );
    let denied = OpenIec61850ArenaServerIedPolicy {
        data: OpenIec61850ArenaModelPolicy {
            permissions: p.data.permissions & !1,
            ..p.data
        },
        ..p
    };
    assert_eq!(
        scratch
            .handle(&mut runtime, &mut group, denied, 1, &named_read(), 4096)
            .0,
        6
    );
    assert_eq!(group.state(0, association()).kind, 0);
    assert_eq!(
        scratch
            .handle(
                &mut runtime,
                &mut group,
                OpenIec61850ArenaServerIedPolicy {
                    composition: p.composition & !4,
                    ..p
                },
                1,
                &named_read(),
                4096
            )
            .0,
        6
    );
    assert_eq!(group.state(0, association()).kind, 0);
    let foreign = OpenIec61850ArenaServerIedPolicy {
        data: OpenIec61850ArenaModelPolicy {
            association: 18,
            ..p.data
        },
        controls: OpenIec61850ArenaServerControlGroupPolicy {
            association: OpenIec61850ArenaServerRcbAssociation {
                id: 18,
                generation: 1,
            },
            ..p.controls
        },
        ..p
    };
    assert_eq!(
        scratch
            .handle(&mut runtime, &mut group, foreign, 1, &named_read(), 4096)
            .0,
        6
    );
    assert_eq!(group.state(0, association()).kind, 0);
    let reply = scratch.handle(&mut runtime, &mut group, p, 2, &named_read(), 4096);
    assert_eq!(reply.0, 0);
    let decoded = decode_read_response_with_specification_borrowed(
        &reply.2[..reply.1],
        VariableAccessLimits::default(),
    )
    .unwrap()
    .1;
    assert_eq!(decoded.results.len(), 2);
    assert!(decoded.variables.is_some());
    assert_eq!(group.state(0, association()).kind, 1);
    assert_eq!(actuator.calls, 0);
    scratch.clear();
    group.clear();
    runtime.clear();
}
#[test]
fn ordinary_write_remains_atomic_and_short_read_workspace_cannot_select() {
    let (mut runtime, mut group) = fixture(2);
    let mut scratch = Scratch::new();
    let mut actuator = GroupActuator::default();
    let p = ied_policy(&mut actuator);
    let reply = scratch.handle(
        &mut runtime,
        &mut group,
        p,
        1,
        &write(
            &[FIRST_STATUS, STATUS],
            &[BorrowedData::Boolean(true), BorrowedData::Integer(7)],
        ),
        4096,
    );
    assert_eq!(reply.0, 6);
    assert_boolean(
        &scratch.handle(&mut runtime, &mut group, p, 1, &read(&[FIRST_STATUS]), 4096),
        false,
    );
    let mut small = Scratch::new_with(OpenIec61850ArenaServerIedWorkspaceConfig {
        maximum_value_bytes: 3,
        ..workspace_config()
    });
    let refused = small.handle(
        &mut runtime,
        &mut group,
        p,
        2,
        &read(&[SELECT, STATUS]),
        4096,
    );
    assert_eq!((refused.0, refused.1), (6, 999));
    assert_eq!(group.state(0, association()).kind, 0);
    assert_eq!(actuator.calls, 0);
    small.clear();
    scratch.clear();
    group.clear();
    runtime.clear();
}
