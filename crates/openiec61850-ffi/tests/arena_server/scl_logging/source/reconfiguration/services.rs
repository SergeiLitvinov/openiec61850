//! Original authored CO/two heterogeneous SGCB owners through the shared publication fixture.
use super::*;
#[path = "declarations.rs"]
mod declarations;
pub(super) trait PeerGraph {
    fn reports(&self) -> OpenIec61850ArenaIedReports;
    fn logs(&mut self) -> OpenIec61850ArenaIedLogs;
    fn client_argument(&self) -> &'static str {
        "--graph"
    }
    fn connected(&mut self, association: OpenIec61850ArenaServerRcbAssociation);
    fn control_policy(
        &mut self,
        association: OpenIec61850ArenaServerRcbAssociation,
    ) -> OpenIec61850ArenaServerControlGroupPolicy;
    fn idle(
        &mut self,
        server: *mut c_void,
        length: usize,
        association: OpenIec61850ArenaServerRcbAssociation,
        now: u64,
    );
    fn disconnected(&mut self, association: OpenIec61850ArenaServerRcbAssociation, now: u64);
    fn finish(&self, profile: &str);
}
pub(super) fn run_graph_peer(
    owners: &mut Services,
    runtime: &mut Runtime,
    fragmented: bool,
    graph: &mut dyn PeerGraph,
) {
    declarations::run_graph(owners, runtime, fragmented, graph);
}
unsafe extern "C" fn forbidden(
    _: *mut c_void,
    _: *const OpenIec61850ArenaServerControlGroupOperation,
) -> u16 {
    panic!("publication actuated")
}

pub(super) fn source(base: &str) -> String {
    let extra = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../openiec61850-scl/tests/fixtures/server/caller_ied_services.icd"
    ));
    let devices = extra
        .split_once("<Server>")
        .unwrap()
        .1
        .split_once("<LDevice inst=\"D\"")
        .unwrap()
        .0;
    let control = extra
        .split_once("</LN0><LN ")
        .unwrap()
        .1
        .split_once("</LN>")
        .unwrap()
        .0;
    let templates = extra
        .split_once("<DataTypeTemplates>")
        .unwrap()
        .1
        .split_once("</DataTypeTemplates>")
        .unwrap()
        .0;
    let mut added = format!("{devices}<EXTRA>{templates}<LN {control}</LN>");
    for name in [
        "L", "M", "S", "T", "U", "G", "Status", "C", "P", "R", "O", "X",
    ] {
        for attr in ["id", "type", "lnType"] {
            added = added.replace(
                &format!("{attr}=\"{name}\""),
                &format!("{attr}=\"extra_{name}\""),
            );
        }
    }
    let (devices, added) = added.split_once("<EXTRA>").unwrap();
    let (templates, control) = added.split_once("<LN ").unwrap();
    base.replace("</LDevice>", &format!("<LN {control}</LDevice>"))
        .replace("<Server>", &format!("<Server>{devices}"))
        .replace(
            "</DataTypeTemplates>",
            &format!("{templates}</DataTypeTemplates>"),
        )
}
pub(super) struct Services {
    controls: Vec<u128>,
    control_length: usize,
    workspace: Vec<u128>,
    workspace_length: usize,
    settings: [(Vec<u128>, usize); 2],
    endpoints: [OpenIec61850ArenaIedSettingEndpoint; 2],
}
impl Services {
    pub(super) fn new(p: *const OpenIec61850SclCallerPlan, runtime: &mut Runtime) -> Self {
        Self::new_with_edit_timeout(p, runtime, 100)
    }
    pub(super) fn new_with_edit_timeout(
        p: *const OpenIec61850SclCallerPlan,
        runtime: &mut Runtime,
        edit_timeout_ms: u64,
    ) -> Self {
        let config = OpenIec61850ArenaServerControlGroupConfig {
            maximum_controls: 2,
            maximum_batch: 32,
            endpoint: OpenIec61850ArenaServerControlConfig {
                maximum_command_bytes: 1024,
                maximum_origin_bytes: 64,
                maximum_information_bytes: 4096,
                maximum_reference_bytes: 256,
                maximum_pdu: 4096,
                selection_timeout: 5_000,
                cancel_scheduled_on_disconnect: 1,
                application_error: 1,
            },
        };
        let mut cl = OpenIec61850ArenaServerControlGroupLayout::default();
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_control_group_layout(config, &raw mut cl)
            }),
            0
        );
        let mut controls = poisoned(cl.bytes);
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_control_group_init_scl(
                    controls.as_mut_ptr().cast(),
                    cl.bytes,
                    config,
                    runtime.model.as_mut_ptr().cast(),
                    runtime.model_length,
                    p,
                )
            }),
            0
        );
        let sc = OpenIec61850ArenaSclSettingConfig {
            maximum_groups: 8,
            maximum_settings: 8,
            maximum_value_bytes: 16,
            maximum_total_bytes: 4096,
            edit_timeout_ms,
        };
        let mut settings = core::array::from_fn(|index| {
            let mut layout = OpenIec61850ArenaReportOutboxLayout::default();
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_scl_setting_layout_with_declarations(
                        p,
                        index,
                        sc,
                        2048,
                        &raw mut layout,
                    )
                }),
                0
            );
            let mut memory = poisoned(layout.bytes);
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_scl_setting_init_with_declarations(
                        p,
                        index,
                        sc,
                        2048,
                        runtime.model.as_mut_ptr().cast(),
                        runtime.model_length,
                        memory.as_mut_ptr().cast(),
                        layout.bytes,
                    )
                }),
                0
            );
            (memory, layout.bytes)
        });
        let endpoints =
            settings
                .each_mut()
                .map(|(memory, length)| OpenIec61850ArenaIedSettingEndpoint {
                    arena: memory.as_mut_ptr().cast(),
                    length: *length,
                    activate: None,
                    context: ptr::null_mut(),
                });
        let wc = OpenIec61850ArenaIedSettingsWorkspaceConfig {
            maximum_endpoints: 2,
            maximum_members: 32,
            maximum_value_bytes: 1024,
            maximum_pdu: 4096,
        };
        let mut wl = OpenIec61850ArenaReportOutboxLayout::default();
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_ied_settings_workspace_layout(wc, &raw mut wl)
            }),
            0
        );
        let mut workspace = poisoned(wl.bytes);
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_ied_settings_workspace_init(
                    workspace.as_mut_ptr().cast(),
                    wl.bytes,
                    wc,
                )
            }),
            0
        );
        Self {
            controls,
            control_length: cl.bytes,
            workspace,
            workspace_length: wl.bytes,
            settings,
            endpoints,
        }
    }
    pub(super) fn owners(&self) -> OpenIec61850ArenaModelServiceOwners {
        OpenIec61850ArenaModelServiceOwners {
            controls: self.controls.as_ptr().cast_mut().cast(),
            controls_length: self.control_length,
            settings: OpenIec61850ArenaIedSettings {
                workspace: self.workspace.as_ptr().cast_mut().cast(),
                workspace_length: self.workspace_length,
                endpoints: self.endpoints.as_ptr(),
                count: 2,
                permissions: 0,
                activation_utc: [0; 8],
                failures: OpenIec61850ArenaSettingFailureProfile {
                    denied: 0,
                    invalid: 0,
                    unavailable: 0,
                    application: 0,
                },
            },
        }
    }
    pub(super) fn stage_declarations(&mut self, plan: *const OpenIec61850SclCallerPlan) {
        for (index, e) in self.endpoints.iter().enumerate() {
            assert_ne!(
                no_alloc(|| unsafe {
                    openiec61850_arena_scl_setting_stage_declaration(
                        e.arena,
                        e.length,
                        plan,
                        usize::MAX,
                    )
                }),
                0
            );
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_scl_setting_stage_declaration(e.arena, e.length, plan, index)
                }),
                0
            );
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_scl_setting_stage_declaration(
                        e.arena,
                        e.length,
                        plan,
                        1 - index,
                    )
                }),
                OPENIEC61850_STATUS_INVALID_STATE
            );
        }
    }
    pub(super) fn activate_renamed(&mut self) {
        unsafe extern "C" fn accept(
            _: *mut c_void,
            group: u32,
            values: *const OpenIec61850Bytes,
            count: usize,
        ) -> u16 {
            assert_eq!(group, 2);
            assert!(count == 1 || count == 2);
            let data = unsafe { core::slice::from_raw_parts(values, count) };
            let expected: &[i64] = if count == 1 { &[22] } else { &[120, 220] };
            for (v, expected) in data.iter().zip(expected) {
                let bytes = unsafe { core::slice::from_raw_parts(v.data, v.length) };
                assert_eq!(
                    openiec61850_mms::data::decode_data_borrowed(bytes).unwrap(),
                    openiec61850_mms::data::BorrowedData::Integer(*expected)
                );
            }
            0
        }
        for e in &self.endpoints {
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_scl_setting_activate(
                        e.arena,
                        e.length,
                        2,
                        20,
                        span(&[0, 0, 0, 20, 0, 0, 0, 0x60]),
                        Some(accept),
                        ptr::null_mut(),
                    )
                }),
                0
            );
        }
    }
    pub(super) fn check_graph(
        &self,
        runtime: &Runtime,
        graph: *const OpenIec61850SclEngineering,
        expected: i32,
    ) {
        for e in &self.endpoints {
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_scl_setting_check(
                        e.arena,
                        e.length,
                        runtime.model.as_ptr().cast_mut().cast(),
                        runtime.model_length,
                        graph,
                    )
                }),
                expected
            );
        }
    }
    pub(super) fn edit(&mut self, index: usize, now: u64, group: u32) {
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_scl_setting_command(
                    self.endpoints[index].arena,
                    self.endpoints[index].length,
                    OpenIec61850ArenaServerRcbAssociation {
                        id: 17,
                        generation: 3,
                    },
                    now,
                    if group == 0 { 3 } else { 1 },
                    group,
                )
            }),
            0
        );
    }
    pub(super) fn check_edit(&mut self, index: usize, now: u64, group: u32) {
        let mut state = OpenIec61850ArenaSclSettingState::default();
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_scl_setting_state(
                    self.endpoints[index].arena,
                    self.endpoints[index].length,
                    now,
                    &raw mut state,
                )
            }),
            0
        );
        assert_eq!(state.edit_group, group);
    }
    pub(super) fn check(&mut self, runtime: &mut Runtime, _generation: u64) {
        for index in 0..2 {
            self.check_edit(index, 3, 0);
        }
        let mut state = OpenIec61850ArenaServerControlState::default();
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_control_group_state(
                    self.controls.as_mut_ptr().cast(),
                    self.control_length,
                    0,
                    OpenIec61850ArenaServerRcbAssociation {
                        id: 17,
                        generation: 3,
                    },
                    &raw mut state,
                )
            }),
            0
        );
        assert_eq!(state.kind, 0);
        let mut event = OpenIec61850ArenaServerControlGroupPoll::default();
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_control_group_poll(
                    self.controls.as_mut_ptr().cast(),
                    self.control_length,
                    runtime.model.as_mut_ptr().cast(),
                    runtime.model_length,
                    OpenIec61850ArenaServerControlGroupPolicy {
                        association: OpenIec61850ArenaServerRcbAssociation {
                            id: 17,
                            generation: 3,
                        },
                        permissions: 0,
                        member_error: 3,
                        context: ptr::null_mut(),
                        operate: Some(forbidden),
                        activation_time: None,
                    },
                    3,
                    1,
                    &raw mut event,
                )
            }),
            0
        );
        assert_eq!(event.index, usize::MAX);
    }
    pub(super) fn metadata(&mut self, runtime: &mut Runtime, renamed: bool) {
        use openiec61850_mms::variable_access::type_description::{self, TypeLimits};
        for (item, expected) in [
            (b"PCSWI1$CO$Pos".as_slice(), u32::from(!renamed)),
            (b"PCSWI2$CO$Pos".as_slice(), u32::from(renamed)),
        ] {
            let mut request = Vec::new();
            type_description::encode_request(
                40,
                ObjectName::DomainSpecific {
                    domain_id: b"GRID",
                    item_id: item,
                },
                TypeLimits::default(),
                &mut request,
            )
            .unwrap();
            let (mut used, mut handled) = (99, 99);
            let mut out = [0; 4096];
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_server_control_group_handle(
                        self.controls.as_mut_ptr().cast(),
                        self.control_length,
                        runtime.model.as_mut_ptr().cast(),
                        runtime.model_length,
                        OpenIec61850ArenaServerControlGroupPolicy {
                            association: OpenIec61850ArenaServerRcbAssociation {
                                id: 17,
                                generation: 3,
                            },
                            permissions: 16,
                            member_error: 3,
                            context: ptr::null_mut(),
                            operate: None,
                            activation_time: None,
                        },
                        3,
                        span(&request),
                        out.as_mut_ptr(),
                        out.len(),
                        &raw mut used,
                        &raw mut handled,
                    )
                }),
                0
            );
            assert_eq!(handled, expected);
            if expected == 1 {
                let (_, schema) =
                    type_description::decode_response(&out[..used], TypeLimits::default()).unwrap();
                assert!(matches!(
                    schema.description,
                    type_description::TypeDescription::Structure(_)
                ));
            }
        }
    }
    pub(super) fn clear(&mut self) {
        for (memory, length) in &mut self.settings {
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_scl_setting_deinit(memory.as_mut_ptr().cast(), *length)
                }),
                0
            );
        }
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_ied_settings_workspace_deinit(
                    self.workspace.as_mut_ptr().cast(),
                    self.workspace_length,
                )
            }),
            0
        );
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_control_group_deinit(
                    self.controls.as_mut_ptr().cast(),
                    self.control_length,
                )
            }),
            0
        );
    }
}
