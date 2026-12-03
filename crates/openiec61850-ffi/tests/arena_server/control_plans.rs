//! Plain C CO declarations, original owner transactions and bank reuse without any SCL fixture.
use super::*;
use openiec61850_mms::variable_access::type_description::{self, *};
const BOOL: BorrowedTypeDescription<'static> = BorrowedTypeDescription::Boolean;
const INT: BorrowedTypeDescription<'static> = BorrowedTypeDescription::Integer(8);
const UINT: BorrowedTypeDescription<'static> = BorrowedTypeDescription::Unsigned(8);
const OCTETS: BorrowedTypeDescription<'static> = BorrowedTypeDescription::OctetString(-64);
const UTC: BorrowedTypeDescription<'static> = BorrowedTypeDescription::UtcTime;
const CHECK: BorrowedTypeDescription<'static> = BorrowedTypeDescription::BitString(2);
const fn field(
    name: &'static [u8],
    node: &'static BorrowedTypeDescription<'static>,
) -> BorrowedTypeComponent<'static> {
    BorrowedTypeComponent {
        name: Some(name),
        description: BorrowedType::from_node(node),
    }
}
const ORIGIN_FIELDS: [BorrowedTypeComponent<'static>; 2] =
    [field(b"orCat", &INT), field(b"orIdent", &OCTETS)];
const ORIGIN: BorrowedTypeDescription<'static> =
    BorrowedTypeDescription::Structure(BorrowedTypeComponents::from_slice(&ORIGIN_FIELDS));
const FIELDS: [BorrowedTypeComponent<'static>; 7] = [
    field(b"ctlVal", &BOOL),
    field(b"operTm", &UTC),
    field(b"origin", &ORIGIN),
    field(b"ctlNum", &UINT),
    field(b"T", &UTC),
    field(b"Test", &BOOL),
    field(b"Check", &CHECK),
];
const COMMAND: BorrowedTypeDescription<'static> =
    BorrowedTypeDescription::Structure(BorrowedTypeComponents::from_slice(&FIELDS));
fn encoded(value: BorrowedData<'_>) -> Vec<u8> {
    let mut bytes = [0; 512];
    let n = encode_data_into(value, &mut bytes).unwrap();
    bytes[..n].to_vec()
}
fn command_value() -> Vec<u8> {
    let origin = [
        BorrowedData::Integer(1),
        BorrowedData::OctetString(b"station"),
    ];
    let fields = [
        BorrowedData::Boolean(false),
        BorrowedData::UtcTime(&[0; 8]),
        BorrowedData::Structure(BorrowedDataValues::from_slice(&origin)),
        BorrowedData::Unsigned(0),
        BorrowedData::UtcTime(&[0; 8]),
        BorrowedData::Boolean(false),
        BorrowedData::BitString(openiec61850_mms::BitString {
            unused_bits: 6,
            bytes: &[0],
        }),
    ];
    encoded(BorrowedData::Structure(BorrowedDataValues::from_slice(
        &fields,
    )))
}
struct Row {
    role: u32,
    item: Vec<u8>,
    schema: Vec<u8>,
    value: Vec<u8>,
}
struct Declarations {
    rows: Vec<Vec<Row>>,
}
impl Declarations {
    fn new(mode: u32, logical_node: &str) -> Self {
        let mut result = Self { rows: Vec::new() };
        if mode == 0 {
            return result;
        }
        for object in ["Pos", "Pos2"] {
            let mut rows = Vec::new();
            for (role, fc, suffix) in [
                (1, "CO", "Oper"),
                (2, "CF", "ctlModel"),
                (3, "CO", "SBO"),
                (4, "CO", "SBOw"),
                (5, "CO", "Cancel"),
            ] {
                if (role == 3 && mode != 2) || (role == 4 && mode != 4) {
                    continue;
                }
                let text = BorrowedTypeDescription::VisibleString(-129);
                let schema = match role {
                    2 => &INT,
                    3 => &text,
                    _ => &COMMAND,
                };
                let mut bytes = [0; 512];
                let n = encode_type_into(
                    BorrowedType::from_node(schema),
                    TypeLimits::default(),
                    &mut bytes,
                )
                .unwrap();
                let value = match role {
                    2 => encoded(BorrowedData::Integer(i64::from(mode))),
                    3 => encoded(BorrowedData::VisibleString(b"")),
                    _ => command_value(),
                };
                rows.push(Row {
                    role,
                    item: format!("{logical_node}${fc}${object}${suffix}").into_bytes(),
                    schema: bytes[..n].to_vec(),
                    value,
                });
            }
            result.rows.push(rows);
        }
        result
    }
    fn model(&self) -> Vec<OpenIec61850ArenaModelVariable> {
        self.rows
            .iter()
            .flatten()
            .map(|r| OpenIec61850ArenaModelVariable {
                scope: 1,
                writable: 0,
                domain: span(b"LD"),
                item: span(&r.item),
                schema: span(&r.schema),
                value: span(&r.value),
            })
            .collect()
    }
    fn attributes(&self) -> Vec<Vec<OpenIec61850ArenaControlPlanAttribute>> {
        self.rows
            .iter()
            .map(|rows| {
                rows.iter()
                    .map(|r| OpenIec61850ArenaControlPlanAttribute {
                        role: r.role,
                        domain: span(b"LD"),
                        item: span(&r.item),
                        schema: span(&r.schema),
                    })
                    .collect()
            })
            .collect()
    }
}
fn group_config() -> OpenIec61850ArenaServerControlGroupConfig {
    OpenIec61850ArenaServerControlGroupConfig {
        maximum_controls: 2,
        maximum_batch: 4,
        endpoint: OpenIec61850ArenaServerControlConfig {
            maximum_command_bytes: 512,
            maximum_origin_bytes: 64,
            maximum_information_bytes: 1024,
            maximum_reference_bytes: 256,
            maximum_pdu: 1024,
            selection_timeout: 2,
            cancel_scheduled_on_disconnect: 1,
            application_error: 1,
        },
    }
}
fn settings() -> OpenIec61850ArenaIedSettings {
    OpenIec61850ArenaIedSettings {
        workspace: ptr::null_mut(),
        workspace_length: 0,
        endpoints: ptr::null(),
        count: 0,
        permissions: 0,
        activation_utc: [0; 8],
        failures: OpenIec61850ArenaSettingFailureProfile {
            denied: 0,
            invalid: 0,
            unavailable: 0,
            application: 0,
        },
    }
}
fn plans(
    mode: u32,
    attributes: &[Vec<OpenIec61850ArenaControlPlanAttribute>],
) -> Vec<OpenIec61850ArenaControlPlan> {
    attributes
        .iter()
        .map(|a| OpenIec61850ArenaControlPlan {
            mode,
            maximum_encoded_bytes: 65536,
            attributes: a.as_ptr(),
            count: a.len(),
        })
        .collect()
}
fn mapping(plans: &[OpenIec61850ArenaControlPlan]) -> OpenIec61850ArenaControlRebindings {
    OpenIec61850ArenaControlRebindings {
        plans: if plans.is_empty() {
            ptr::null()
        } else {
            plans.as_ptr()
        },
        count: plans.len(),
    }
}
unsafe extern "C" fn no_actuation(
    _: *mut c_void,
    _: *const OpenIec61850ArenaServerControlGroupOperation,
) -> u16 {
    panic!("engineering must not actuate")
}
fn select_request(mode: u32, logical_node: &str) -> Vec<u8> {
    let item = format!(
        "{logical_node}$CO$Pos${}",
        if mode == 2 { "SBO" } else { "SBOw" }
    );
    let names = [ObjectName::DomainSpecific {
        domain_id: b"LD",
        item_id: item.as_bytes(),
    }];
    let variables = BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(&names));
    let mut bytes = [0; 1024];
    let n = if mode == 2 {
        encode_read_request_into(
            1,
            BorrowedReadRequest {
                specification_with_result: false,
                variables,
            },
            &mut bytes,
        )
        .unwrap()
    } else {
        let command = command_value();
        let values = [decode_data_borrowed(&command).unwrap()];
        encode_write_request_into(
            1,
            BorrowedWriteRequest {
                variables,
                values: BorrowedDataValues::from_slice(&values),
            },
            &mut bytes,
        )
        .unwrap()
    };
    bytes[..n].to_vec()
}
fn policy() -> OpenIec61850ArenaServerControlGroupPolicy {
    OpenIec61850ArenaServerControlGroupPolicy {
        association: OpenIec61850ArenaServerRcbAssociation {
            id: 7,
            generation: 1,
        },
        permissions: 3,
        member_error: 9,
        context: ptr::null_mut(),
        operate: None,
        activation_time: None,
    }
}
fn workspace() -> (Vec<u128>, usize) {
    let c = OpenIec61850ArenaReconfigurationConfig {
        maximum_updates: 1,
        maximum_controls: 2,
        maximum_catalog_entries: 2,
        maximum_definition_bytes: 512,
        maximum_commands: 1,
    };
    let mut layout = OpenIec61850ArenaReportOutboxLayout::default();
    assert_eq!(
        no_allocator(|| unsafe { openiec61850_arena_reconfiguration_layout(c, &raw mut layout) }),
        0
    );
    let mut memory = vec![0u128; layout.bytes.div_ceil(16)];
    assert_eq!(
        no_allocator(|| unsafe {
            openiec61850_arena_reconfiguration_init(memory.as_mut_ptr().cast(), layout.bytes, c)
        }),
        0
    );
    (memory, layout.bytes)
}
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "Keep original model/group/transport and all source extents through late refusal, retry and two bank switches"
)]
fn plain_co_publication_all_modes_refuses_aliases_and_reuses_original_banks() {
    for mode in 0..=4 {
        let c = OpenIec61850ArenaModelConfig {
            maximum_variables: 16,
            maximum_lists: 1,
            maximum_identifier_bytes: 64,
            maximum_schema_bytes: 512,
            maximum_value_bytes: 512,
            maximum_definition_bytes: 512,
            maximum_batch: 4,
            maximum_pdu: 1024,
            maximum_depth: 16,
            maximum_nodes: 128,
            maximum_work: 4096,
        };
        let mut ml = OpenIec61850ArenaModelLayout::default();
        assert_eq!(
            no_allocator(|| unsafe { openiec61850_arena_model_publication_layout(c, &raw mut ml) }),
            0
        );
        let mut memory = vec![0u128; ml.bytes.div_ceil(16)];
        let model = memory.as_mut_ptr().cast();
        let initial = Declarations::new(mode, "CSWI1");
        let initial_rows = initial.model();
        assert_eq!(
            no_allocator(|| unsafe {
                openiec61850_arena_model_init(
                    model,
                    ml.bytes,
                    c,
                    initial_rows.as_ptr(),
                    initial_rows.len(),
                )
            }),
            0
        );
        let namespace = 8030 + u64::from(mode);
        let mut version = OpenIec61850ArenaModelVersion::default();
        assert_eq!(
            no_allocator(|| unsafe {
                openiec61850_arena_model_publication_init(
                    model,
                    ml.bytes,
                    namespace,
                    &raw mut version,
                )
            }),
            0
        );
        assert_eq!(
            no_allocator(|| unsafe {
                openiec61850_arena_model_named_list_namespace(model, ml.bytes, namespace + 100)
            }),
            0
        );
        let mut cl = OpenIec61850ArenaServerControlGroupLayout::default();
        assert_eq!(
            no_allocator(|| unsafe {
                openiec61850_arena_server_control_group_layout(group_config(), &raw mut cl)
            }),
            0
        );
        let mut controls = vec![0u128; cl.bytes.div_ceil(16)];
        let group = controls.as_mut_ptr().cast();
        let attributes = initial.attributes();
        let descriptors = plans(mode, &attributes);
        assert_eq!(
            no_allocator(|| unsafe {
                openiec61850_arena_server_control_group_init(
                    group,
                    cl.bytes,
                    group_config(),
                    model,
                    ml.bytes,
                    mapping(&descriptors).plans,
                    descriptors.len(),
                )
            }),
            0
        );
        drop(descriptors);
        drop(attributes);
        drop(initial_rows);
        drop(initial);
        let (mut connection, sl) = arena();
        let server = connection.as_mut_ptr().cast();
        let (mut lower, mut upper) = (Storage::new(), Upper::new());
        let mut peer = client(&mut lower, &mut upper, true);
        let mut driver = driver();
        connect_server(server, sl, &mut driver, &mut peer, true);
        let source = OpenIec61850ArenaEngineeringSource {
            arena: server,
            length: sl,
        };
        let (mut work, wl) = workspace();
        let workspace = work.as_mut_ptr().cast();
        let services = OpenIec61850ArenaModelServiceOwners {
            controls: group,
            controls_length: cl.bytes,
            settings: settings(),
        };
        for (round, logical_node) in [(1, "CSWI2"), (2, "CSWI3")] {
            if matches!(mode, 2 | 4) {
                let input = select_request(mode, if round == 1 { "CSWI1" } else { "CSWI2" });
                let mut bytes = [0; 1024];
                let mut used = 0;
                let mut handled = 0;
                assert_eq!(
                    no_allocator(|| unsafe {
                        openiec61850_arena_server_control_group_handle(
                            group,
                            cl.bytes,
                            model,
                            ml.bytes,
                            policy(),
                            round * 10 - 2,
                            span(&input),
                            bytes.as_mut_ptr(),
                            bytes.len(),
                            &raw mut used,
                            &raw mut handled,
                        )
                    }),
                    0
                );
                assert_eq!(handled, 1);
                let mut state = OpenIec61850ArenaServerControlState::default();
                assert_eq!(
                    no_allocator(|| unsafe {
                        openiec61850_arena_server_control_group_state(
                            group,
                            cl.bytes,
                            0,
                            policy().association,
                            &raw mut state,
                        )
                    }),
                    0
                );
                assert_eq!(state.kind, 1);
            }
            let declarations = Declarations::new(mode, logical_node);
            let rows = declarations.model();
            let mut staged = OpenIec61850ArenaModelVersion::default();
            assert_eq!(
                no_allocator(|| unsafe {
                    openiec61850_arena_model_publication_stage(
                        model,
                        ml.bytes,
                        rows.as_ptr(),
                        rows.len(),
                        &raw mut staged,
                    )
                }),
                0
            );
            let mut attributes = declarations.attributes();
            let mut descriptors = plans(mode, &attributes);
            let mut output = OpenIec61850ArenaModelVersion {
                namespace: 99,
                generation: 99,
                staged: 99,
                staged_variables: 99,
            };
            let request = OpenIec61850ArenaModelProducerReconfiguration {
                producers: OpenIec61850ArenaProducerReconfiguration {
                    definitions: OpenIec61850ArenaReconfiguration {
                        updates: ptr::null(),
                        update_count: 0,
                        controls: ptr::null(),
                        control_count: 0,
                        definition_identities: ptr::null_mut(),
                        control_identities: ptr::null_mut(),
                    },
                    reports: ptr::null(),
                    report_count: 0,
                    report_identities: ptr::null_mut(),
                },
                publication: OpenIec61850ArenaModelPublication {
                    expected_namespace: namespace,
                    expected_generation: round,
                    sources: &raw const source,
                    source_count: 1,
                    consumers: ptr::null(),
                    consumer_count: 0,
                    allow_branch_structure: 0,
                },
                version: &raw mut output,
            };
            let apply = |mapping, publish_settings| {
                no_allocator(|| unsafe {
                    openiec61850_arena_reconfiguration_publish_control_plans(
                        workspace,
                        wl,
                        model,
                        ml.bytes,
                        round * 10,
                        request,
                        services,
                        ptr::null(),
                        mapping,
                        publish_settings,
                    )
                })
            };
            assert_eq!(
                apply(mapping(&descriptors), 2),
                OPENIEC61850_STATUS_INVALID_ARGUMENT
            );
            assert_ne!(
                apply(
                    OpenIec61850ArenaControlRebindings {
                        plans: group.cast(),
                        count: 2
                    },
                    0
                ),
                0
            );
            assert_ne!(
                apply(
                    OpenIec61850ArenaControlRebindings {
                        plans: request.version.cast(),
                        count: 2
                    },
                    0
                ),
                0
            );
            assert_ne!(
                apply(
                    OpenIec61850ArenaControlRebindings {
                        plans: source.arena.cast(),
                        count: 2
                    },
                    0
                ),
                0
            );
            if mode != 0 {
                let first = descriptors[0];
                let second = descriptors[1];
                descriptors[1] = first;
                assert_ne!(apply(mapping(&descriptors), 0), 0);
                descriptors[1] = second;
                descriptors[1].maximum_encoded_bytes = 1;
                assert_ne!(apply(mapping(&descriptors), 0), 0);
                descriptors[1] = second;
                descriptors[1].mode = if mode == 1 { 3 } else { 1 };
                assert_ne!(apply(mapping(&descriptors), 0), 0);
                descriptors[1] = second;
                descriptors[1].attributes = workspace.cast();
                assert_ne!(apply(mapping(&descriptors), 0), 0);
                descriptors[1] = second;
                let original = attributes[1][0];
                for owner in [
                    (model.cast::<u8>(), ml.bytes),
                    (group.cast(), cl.bytes),
                    (source.arena.cast(), source.length),
                    (request.version.cast(), core::mem::size_of_val(&output)),
                ] {
                    attributes[1][0].schema = OpenIec61850Bytes {
                        data: owner.0,
                        length: owner.1.min(2),
                    };
                    assert_eq!(
                        apply(mapping(&descriptors), 0),
                        OPENIEC61850_STATUS_INVALID_ARGUMENT
                    );
                }
                attributes[1][0] = original;
                attributes[1][0].schema = span(&[0x83, 0]);
                assert_ne!(apply(mapping(&descriptors), 0), 0);
                attributes[1][0] = original;
                // Every late refusal preserves the original published generation and output.
                assert_eq!((output.namespace, output.generation), (99, 99));
            }
            if matches!(mode, 2 | 4) {
                assert_eq!(
                    apply(mapping(&descriptors), 0),
                    OPENIEC61850_STATUS_INVALID_STATE
                );
                assert_eq!((output.namespace, output.generation), (99, 99));
                let mut result = OpenIec61850ArenaServerControlGroupPoll::default();
                let poll_policy = OpenIec61850ArenaServerControlGroupPolicy {
                    permissions: 0,
                    operate: Some(no_actuation),
                    ..policy()
                };
                assert_eq!(
                    no_allocator(|| unsafe {
                        openiec61850_arena_server_control_group_poll(
                            group,
                            cl.bytes,
                            model,
                            ml.bytes,
                            poll_policy,
                            round * 10,
                            2,
                            &raw mut result,
                        )
                    }),
                    0
                );
                assert_eq!(result.status, 0);
            }
            assert_eq!(
                apply(mapping(&descriptors), u32::from(round == 2)),
                0,
                "mode={mode} round={round}"
            );
            assert_eq!(
                (output.namespace, output.generation, output.staged),
                (namespace, round + 1, 0)
            );
            drop(descriptors);
            drop(attributes);
            drop(rows);
            drop(declarations);
            if mode != 0 {
                for object in ["Pos", "Pos2"] {
                    let item = format!("{logical_node}$CO${object}");
                    let mut request = [0; 256];
                    let n = type_description::encode_request_into(
                        1,
                        ObjectName::DomainSpecific {
                            domain_id: b"LD",
                            item_id: item.as_bytes(),
                        },
                        TypeLimits::default(),
                        &mut request,
                    )
                    .unwrap();
                    let policy = OpenIec61850ArenaServerControlGroupPolicy {
                        association: OpenIec61850ArenaServerRcbAssociation {
                            id: 7,
                            generation: 1,
                        },
                        permissions: 16,
                        member_error: 9,
                        context: ptr::null_mut(),
                        operate: None,
                        activation_time: None,
                    };
                    let mut response = [0; 1024];
                    let mut used = 99;
                    let mut handled = 99;
                    assert_eq!(
                        no_allocator(|| unsafe {
                            openiec61850_arena_server_control_group_handle(
                                group,
                                cl.bytes,
                                model,
                                ml.bytes,
                                policy,
                                round * 10 + 1,
                                span(&request[..n]),
                                response.as_mut_ptr(),
                                response.len(),
                                &raw mut used,
                                &raw mut handled,
                            )
                        }),
                        0
                    );
                    assert_eq!(handled, 1);
                    let (id, attributes) = type_description::decode_response_borrowed(
                        &response[..used],
                        TypeLimits::default(),
                    )
                    .unwrap();
                    assert_eq!(id, 1);
                    let BorrowedTypeDescription::Structure(fields) = attributes.description.node()
                    else {
                        panic!("original CO container schema")
                    };
                    assert_eq!(fields.len(), if matches!(mode, 2 | 4) { 3 } else { 2 });
                }
            }
        }
        assert_eq!(
            no_allocator(|| unsafe { openiec61850_arena_reconfiguration_deinit(workspace, wl) }),
            0
        );
        assert_eq!(
            no_allocator(|| unsafe { openiec61850_arena_server_deinit(server, sl) }),
            0
        );
        assert_eq!(
            no_allocator(|| unsafe {
                openiec61850_arena_server_control_group_deinit(group, cl.bytes)
            }),
            0
        );
        assert_eq!(
            no_allocator(|| unsafe { openiec61850_arena_model_deinit(model, ml.bytes) }),
            0
        );
    }
}
