//! Real loopback TCP into the original native retained-DATA/common-IED C ABI.
use super::*;
use crate::server_arena::native_tcp::{Io, Peer, associate, receive, transmit};
use std::{
    net::TcpListener,
    process::{Command, Stdio},
    time::{Duration, Instant},
};
struct Incoming<'a> {
    listener: &'a TcpListener,
    fragmented: bool,
    driver: Option<Io>,
}
unsafe extern "C" fn accept(context: *mut c_void) -> i32 {
    let incoming = unsafe { &mut *context.cast::<Incoming<'_>>() };
    match incoming.listener.accept() {
        Ok((socket, _)) => {
            if socket.set_nonblocking(true).is_err() || socket.set_nodelay(true).is_err() {
                return -1;
            }
            incoming.driver = Some(Io {
                socket,
                fragmented: incoming.fragmented,
                sends: 0,
                written: 0,
                eof: false,
            });
            1
        }
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => 0,
        Err(_) => -1,
    }
}
unsafe extern "C" fn read_stream(context: *mut c_void, out: *mut u8, size: usize) -> isize {
    let incoming = unsafe { &mut *context.cast::<Incoming<'_>>() };
    unsafe {
        receive(
            ptr::from_mut(incoming.driver.as_mut().unwrap()).cast(),
            out,
            size,
        )
    }
}
unsafe extern "C" fn write_stream(context: *mut c_void, input: *const u8, size: usize) -> isize {
    let incoming = unsafe { &mut *context.cast::<Incoming<'_>>() };
    unsafe {
        transmit(
            ptr::from_mut(incoming.driver.as_mut().unwrap()).cast(),
            input,
            size,
        )
    }
}
// A connection-local file handle and public device identity for the external peer.
unsafe extern "C" fn device_services(
    context: *mut c_void,
    request: *const u8,
    length: usize,
    output: *mut u8,
    capacity: usize,
    used: *mut usize,
) -> i32 {
    use openiec61850_mms::{
        confirmed::*,
        file_service::*,
        runner::BorrowedMmsRequest,
        server::decode_server_request,
        services::{LogicalStatus, PhysicalStatus, StatusResponse, encode_status_response_into},
    };
    let request = unsafe { core::slice::from_raw_parts(request, length) };
    let output = unsafe { core::slice::from_raw_parts_mut(output, capacity) };
    let open = unsafe { &mut *context.cast::<bool>() };
    let Ok(pdu) = decode_server_request(request, &Default::default()) else {
        return 1;
    };
    let id = pdu.invoke_id;
    let n = match pdu.value {
        BorrowedMmsRequest::Identify => encode_identify_response_into(
            id,
            IdentifyResponse {
                vendor_name: b"openiec61850",
                model_name: b"caller",
                revision: b"1",
            },
            output,
        )
        .ok(),
        BorrowedMmsRequest::Status(_) => encode_status_response_into(
            id,
            StatusResponse {
                logical: LogicalStatus::StateChangesAllowed,
                physical: PhysicalStatus::Operational,
                local_detail: None,
            },
            output,
        )
        .ok(),
        BorrowedMmsRequest::File { request, limits } => {
            let response = match request {
                BorrowedFileRequest::Open { name, position: 0 }
                    if !*open && name == BorrowedFileName::from_component(b"graph.bin") =>
                {
                    BorrowedFileResponse::Open(FileOpenResponse {
                        frsm_id: 7,
                        attributes: FileAttributes {
                            size: 3,
                            last_modified: None,
                        },
                    })
                }
                BorrowedFileRequest::Read(7) if *open => {
                    BorrowedFileResponse::Read(FileReadResponse {
                        data: b"IED",
                        more_follows: false,
                    })
                }
                BorrowedFileRequest::Close(7) if *open => BorrowedFileResponse::Closed,
                _ => {
                    use openiec61850_mms::error_pdu::*;
                    let result = encode_confirmed_error_into(
                        ConfirmedErrorPdu {
                            invoke_id: id,
                            modifier_position: None,
                            service_error: ServiceError {
                                error_class: ErrorClass {
                                    class: 11,
                                    value: 7,
                                },
                                additional_code: None,
                                additional_description: None,
                                service_specific_information: None,
                            },
                        },
                        Default::default(),
                        output,
                    );
                    if let Ok(n) = result {
                        unsafe { used.write(n) };
                        return 0;
                    }
                    return 1;
                }
            };
            let n = encode_file_response_into(id, response, limits, output).ok();
            if n.is_some() {
                *open = !matches!(response, BorrowedFileResponse::Closed);
            }
            n
        }
        _ => None,
    };
    if let Some(n) = n {
        unsafe { used.write(n) };
        0
    } else {
        1
    }
}
struct Actuator {
    index: usize,
    calls: usize,
}
unsafe extern "C" fn activate(
    context: *mut c_void,
    group: u32,
    values: *const OpenIec61850Bytes,
    count: usize,
) -> u16 {
    let target = unsafe { &mut *context.cast::<Actuator>() };
    assert_eq!(count, target.index + 1);
    assert!(group == 1 || group == 2);
    let expected: &[i64] = match (target.index, group) {
        (0, 1) => &[11],
        (0, 2) => &[33],
        (1, 1) => &[110, 210],
        (1, 2) => &[44, 55],
        _ => unreachable!(),
    };
    for (value, expected) in unsafe { core::slice::from_raw_parts(values, count) }
        .iter()
        .zip(expected)
    {
        assert_eq!(
            openiec61850_mms::data::decode_data_borrowed(unsafe {
                core::slice::from_raw_parts(value.data, value.length)
            })
            .unwrap(),
            openiec61850_mms::data::BorrowedData::Integer(*expected)
        );
    }
    target.calls += 1;
    0
}
pub(super) fn run(owners: &mut Services, runtime: &mut Runtime, fragmented: bool) {
    run_profile(owners, runtime, fragmented, None);
}
pub(super) fn run_profile(
    owners: &mut Services,
    runtime: &mut Runtime,
    fragmented: bool,
    mut graph: Option<&mut dyn PeerGraph>,
) {
    let profile = if fragmented { "fragmented" } else { "normal" };
    let executable =
        std::env::var_os("OPENIEC61850_SETTING_DECLARATIONS_CLIENT").expect("upstream client path");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let mut command = Command::new(executable);
    command
        .args([
            listener.local_addr().unwrap().port().to_string(),
            profile.into(),
        ])
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    if let Some(graph) = graph.as_deref() {
        command.arg(graph.client_argument());
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x0800_0000);
    }
    let mut child = Peer(command.spawn().unwrap());
    let start = Instant::now();
    let config = OpenIec61850ArenaServerIedWorkspaceConfig {
        maximum_members: 32,
        maximum_value_bytes: 1024,
        maximum_pdu: 4096,
    };
    let mut layout = OpenIec61850ArenaServerIedWorkspaceLayout::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_ied_workspace_layout(config, &raw mut layout)
        }),
        0
    );
    let mut workspace = vec![0u128; layout.bytes.div_ceil(16)];
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_ied_workspace_init(
                workspace.as_mut_ptr().cast(),
                layout.bytes,
                config,
            )
        }),
        0
    );
    let mut actuators = [
        Actuator { index: 0, calls: 0 },
        Actuator { index: 1, calls: 0 },
    ];
    let mut descriptors = owners.endpoints;
    for (endpoint, actuator) in descriptors.iter_mut().zip(&mut actuators) {
        endpoint.activate = Some(activate);
        endpoint.context = ptr::from_mut(actuator).cast();
    }
    let original = owners.owners();
    let settings = OpenIec61850ArenaIedSettings {
        endpoints: descriptors.as_ptr(),
        permissions: 127,
        activation_utc: [0, 0, 0, 20, 0, 0, 0, 0x60],
        failures: OpenIec61850ArenaSettingFailureProfile {
            denied: 3,
            invalid: 7,
            unavailable: 10,
            application: 9,
        },
        ..original.settings
    };
    let mut requests = 0;
    let config = OpenIec61850ArenaServerGroupConfig {
        abi_version: 1,
        capacity: 1,
        maximum_connections: 1,
        maximum_handshakes: 1,
        maximum_buffered_octets: usize::MAX,
        deadline_ms: 60_000,
    };
    let mut group_layout = OpenIec61850ArenaServerLayout::default();
    assert_eq!(
        unsafe { openiec61850_arena_server_group_layout(config, &raw mut group_layout) },
        0
    );
    let mut slots = vec![0u128; group_layout.bytes.div_ceil(16)];
    let group = slots.as_mut_ptr().cast();
    assert_eq!(
        unsafe { openiec61850_arena_server_group_init(group, group_layout.bytes, config) },
        0
    );
    for generation in 1..=3 {
        let mut incoming = Incoming {
            listener: &listener,
            fragmented,
            driver: None,
        };
        let mut config = crate::server_arena::config();
        config.deadline_ms = 60_000;
        config.policy.services_supported_unused_bits = 3;
        let advertised = if graph.is_some() {
            // Status, Identify, Read, Write, attributes, DefineNamedVariableList,
            // ReadJournal, FileOpen/Read/Close and InformationReport.
            [0xae, 0x10, 0, 0, 0, 0, 0, 0, 0x40, 0xe1, 0]
        } else {
            [0x0e, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
        };
        let mut required = OpenIec61850ArenaServerLayout::default();
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_server_layout(config, &raw mut required) }),
            0
        );
        let mut memory = vec![0u128; required.bytes.div_ceil(16)];
        let server = memory.as_mut_ptr().cast();
        let length = required.bytes;
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_init(
                    server,
                    length,
                    config,
                    span(&[0xff]),
                    span(&advertised),
                )
            }),
            0
        );
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_extended_peer_size_offers(server, length, 1)
            }),
            0
        );
        let member = OpenIec61850ArenaServerGroupMember {
            arena: server,
            length,
            io: OpenIec61850ArenaServerIo {
                context: ptr::from_mut(&mut incoming).cast(),
                receive: Some(read_stream),
                transmit: Some(write_stream),
            },
            context_bytes: size_of::<Incoming<'_>>(),
            buffered_octets: length + size_of::<Incoming<'_>>(),
        };
        let mut token = OpenIec61850ArenaServerGroupToken::default();
        loop {
            let now = 100 + u64::try_from(start.elapsed().as_millis()).unwrap();
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_server_group_accept(
                        group,
                        group_layout.bytes,
                        member,
                        now,
                        Some(accept),
                        &raw mut token,
                    )
                }),
                0
            );
            if token.generation != 0 {
                break;
            }
            assert!(
                start.elapsed() < Duration::from_secs(25) && child.0.try_wait().unwrap().is_none()
            );
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(token.generation, generation);
        let association = OpenIec61850ArenaServerRcbAssociation {
            id: 17,
            generation: generation + if graph.is_some() { 4 } else { 0 },
        };
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_group_bind_association(
                    group,
                    group_layout.bytes,
                    token,
                    association,
                )
            }),
            0
        );
        let mut file_open = false;
        if let Some(graph) = graph.as_deref_mut() {
            let context = ptr::from_mut(&mut file_open).cast();
            let foreign = OpenIec61850ArenaServerRcbAssociation {
                generation: association.generation - 1,
                ..association
            };
            assert_eq!(
                unsafe {
                    openiec61850_arena_server_set_ied_services(
                        server,
                        length,
                        foreign,
                        7,
                        Some(device_services),
                        context,
                    )
                },
                OPENIEC61850_STATUS_INVALID_STATE
            );
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_server_set_ied_services(
                        server,
                        length,
                        association,
                        7,
                        Some(device_services),
                        context,
                    )
                }),
                0
            );
            graph.connected(association);
        }
        let mut policy = OpenIec61850ArenaServerIedPolicy {
            data: OpenIec61850ArenaModelPolicy {
                association: 17,
                permissions: 127,
                has_error: 1,
                error_class: 7,
                error_value: 3,
                ..Default::default()
            },
            controls: OpenIec61850ArenaServerControlGroupPolicy {
                association,
                permissions: 0,
                member_error: 3,
                context: ptr::null_mut(),
                operate: None,
                activation_time: None,
            },
            composition: 0,
        };
        if let Some(graph) = graph.as_deref_mut() {
            policy.controls = graph.control_policy(association);
            policy.composition = 31;
        }
        loop {
            assert!(
                start.elapsed() < Duration::from_secs(25),
                "exchange {profile}"
            );
            let now = 100 + u64::try_from(start.elapsed().as_millis()).unwrap();
            let mut turn = OpenIec61850ArenaServerGroupEvent::default();
            assert_eq!(
                unsafe {
                    openiec61850_arena_server_group_poll(
                        group,
                        group_layout.bytes,
                        now,
                        0,
                        &raw mut turn,
                    )
                },
                0
            );
            assert_eq!(turn.has_connection, 1);
            assert_eq!(turn.token.generation, token.generation);
            let status = turn.member_status;
            let event = turn.event;
            if incoming.driver.as_ref().unwrap().eof || event.eof != 0 {
                break;
            }
            assert_eq!(
                status, 0,
                "poll {profile} requests={requests} phase={} failure={} handler={}",
                event.phase, event.failure_kind, event.handler_status
            );
            assert_eq!(event.terminal, 0, "terminal {profile}");
            match event.kind {
                1 => associate(server, length, now),
                2 => {
                    let mut dispatch = |policy| {
                        if let Some(graph) = graph.as_deref_mut() {
                            no_alloc(|| unsafe {
                                openiec61850_arena_server_dispatch_ied_logs(
                                    server,
                                    length,
                                    runtime.model.as_mut_ptr().cast(),
                                    runtime.model_length,
                                    original.controls,
                                    original.controls_length,
                                    workspace.as_mut_ptr().cast(),
                                    layout.bytes,
                                    graph.reports(),
                                    settings,
                                    graph.logs(),
                                    policy,
                                    now,
                                )
                            })
                        } else {
                            no_alloc(|| unsafe {
                                openiec61850_arena_server_dispatch_ied_settings(
                                    server,
                                    length,
                                    runtime.model.as_mut_ptr().cast(),
                                    runtime.model_length,
                                    original.controls,
                                    original.controls_length,
                                    workspace.as_mut_ptr().cast(),
                                    layout.bytes,
                                    OpenIec61850ArenaIedReports {
                                        workspace: ptr::null_mut(),
                                        workspace_length: 0,
                                        endpoints: ptr::null(),
                                        count: 0,
                                    },
                                    settings,
                                    policy,
                                    now,
                                )
                            })
                        }
                    };
                    let mut stale = policy;
                    stale.controls.association.generation -= 1;
                    assert_eq!(dispatch(stale), OPENIEC61850_STATUS_INVALID_STATE);
                    let mut foreign = policy;
                    foreign.data.association += 1;
                    foreign.controls.association.id += 1;
                    assert_eq!(dispatch(foreign), OPENIEC61850_STATUS_INVALID_STATE);
                    assert_eq!(dispatch(policy), 0, "dispatch {profile}");
                    requests += 1;
                }
                0 => {}
                other => panic!("unexpected native event {other}"),
            }
            if event.kind == 0 && event.transmit_idle != 0 {
                if event.phase == 3
                    && let Some(graph) = graph.as_deref_mut()
                {
                    graph.idle(server, length, association, now);
                }
                std::thread::sleep(Duration::from_millis(1));
            }
        }
        for e in &descriptors {
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_scl_setting_command(
                        e.arena,
                        e.length,
                        association,
                        100 + u64::try_from(start.elapsed().as_millis()).unwrap(),
                        3,
                        0,
                    )
                }),
                0
            );
        }
        if let Some(graph) = graph.as_deref_mut() {
            graph.disconnected(
                association,
                100 + u64::try_from(start.elapsed().as_millis()).unwrap(),
            );
        }
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_model_clear_association(
                    runtime.model.as_mut_ptr().cast(),
                    runtime.model_length,
                    association.id,
                )
            }),
            0
        );
        let mut returned = member;
        assert_eq!(
            unsafe {
                openiec61850_arena_server_group_detach(
                    group,
                    group_layout.bytes,
                    token,
                    &raw mut returned,
                )
            },
            0
        );
        assert_eq!(returned.io.context, member.io.context);
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_server_deinit(server, length) }),
            0
        );
    }
    assert_eq!(
        unsafe { openiec61850_arena_server_group_deinit(group, group_layout.bytes) },
        0
    );
    loop {
        if let Some(status) = child.0.try_wait().unwrap() {
            assert!(status.success());
            break;
        }
        assert!(start.elapsed() < Duration::from_secs(25));
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!([actuators[0].calls, actuators[1].calls], [3, 3]);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_ied_workspace_deinit(
                workspace.as_mut_ptr().cast(),
                layout.bytes,
            )
        }),
        0
    );
    let publications = if graph.is_some() { 2 } else { 3 };
    if let Some(graph) = graph {
        graph.finish(profile);
    }
    println!(
        "NATIVE SGCB DECLARATIONS PASS profile={profile} connections=3 publications={publications} requests={requests} activations=6"
    );
}
