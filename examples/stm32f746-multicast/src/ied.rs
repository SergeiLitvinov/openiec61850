//! Bounded lab TCP/MMS composition of the original no-heap library.
#[cfg(feature = "ied-services")]
#[path = "brcb.rs"]
mod brcb;
#[cfg(feature = "ied-control")]
#[path = "control.rs"]
mod control;
#[cfg(all(
    feature = "grant-lab",
    any(
        not(feature = "native-pull"),
        feature = "cold-grant",
        feature = "missed-revoke"
    )
))]
#[cfg_attr(
    all(feature = "missed-revoke", not(feature = "cold-grant")),
    path = "missed_revoke.rs"
)]
#[cfg_attr(
    any(not(feature = "missed-revoke"), feature = "cold-grant"),
    path = "grant_lab.rs"
)]
pub(crate) mod grant;
#[cfg(all(
    feature = "native-pull",
    not(any(feature = "cold-grant", feature = "missed-revoke"))
))]
#[path = "native_pull.rs"]
pub(crate) mod grant;
#[cfg(feature = "ied-services")]
#[path = "services.rs"]
mod services;
#[cfg(feature = "ied-services")]
pub fn boot_entropy(rng: stm32_eth::stm32::RNG) -> [u8; 16] {
    brcb::boot_entropy(rng)
}
use openiec61850_acse::{
    AssociateDiagnostic, AssociateResult, BorrowedAssociateResponse, BorrowedContextNames,
    BorrowedExternals, BorrowedReleaseResponse, ReleaseResponseReason,
};
use openiec61850_ber::ObjectIdentifierRef;
#[cfg(feature = "ied-control")]
use openiec61850_mms::server::{control::*, control_service::*};
use openiec61850_mms::{
    BitString, confirmed::ConfirmedSlot, data::BorrowedData, runner::*, server::*,
};
#[cfg(not(feature = "ied-services"))]
use openiec61850_mms::{confirmed::IdentifyResponse, services::*, variable_access::*};
use openiec61850_osi::{
    SessionRunnerConfig, TpktReceiveStatus, TpktStreamLimits, TpktTransmitStatus,
};
use openiec61850_platform::embedded_ip::{
    CallerIpDevice, CallerIpError, CallerIpPoller, CallerTcpStream, smoltcp,
};
use openiec61850_platform::{
    ByteStream, ConnectionWatchdog, EthernetPort, MonotonicClock, NeverCancel, OperationContext,
    ShutdownStatus,
};
use openiec61850_presentation::{BorrowedContextResult, BorrowedContextResults, ContextResultKind};
use smoltcp::{
    iface::{Config, Interface, SocketSet, SocketStorage},
    socket::tcp,
    time::Instant,
    wire::{EthernetAddress, HardwareAddress, IpCidr, Ipv4Address},
};

#[allow(
    dead_code,
    reason = "SCL generator also provides optional service installers"
)]
mod model {
    include!(concat!(env!("OUT_DIR"), "/ied_model.rs"));
}
mod configuration {
    include!(concat!(env!("OUT_DIR"), "/ied_network.rs"));
}

const LAYOUT: CallerMmsBufferLayout = CallerMmsBufferLayout {
    // Admit the complete negotiated MMS reply plus all lower-framing overhead.
    // A 512-byte frame queue could never accept a larger fragmented directory reply.
    frame_bytes: 1536,
    pdu_bytes: 1536,
    metadata_bytes: 128,
};
const MEMORY: usize = match LAYOUT.required_bytes() {
    Ok(n) => n,
    Err(_) => panic!("layout"),
};
#[path = "policy.rs"]
mod policy;
use policy::LabPolicy;
#[cfg(feature = "sntp-lab")]
#[path = "sntp_lab.rs"]
mod sntp_lab;
struct Clock;
impl MonotonicClock for Clock {
    fn now_ms(&self) -> u64 {
        super::milliseconds()
    }
}
struct Network<'a> {
    #[cfg(feature = "grant-lab")]
    grant: (grant::Lab, smoltcp::iface::SocketHandle),
    device: CallerIpDevice<'a>,
    interface: Interface,
    sockets: SocketSet<'a>,
    poller: CallerIpPoller,
    #[cfg(feature = "routed-lab")]
    routed: super::routed::Routed<'a>,
    #[cfg(feature = "sntp-lab")]
    sntp: sntp_lab::Probe,
}
impl Network<'_> {
    fn turn<P: EthernetPort, F: FnMut(&mut P, Result<Option<&[u8]>, ()>, u64) -> bool>(
        &mut self,
        port: &mut P,
        callback: &mut F,
    ) -> bool {
        let cycles = super::metrics::now();
        let now = super::milliseconds();
        let mut frame = [0; 1522];
        let mut multicast = Ok(None);
        if !self.device.receive_pending() {
            match port.receive(&mut frame) {
                Ok(Some(input)) => match input.bytes.get(12..14) {
                    Some([8, 0] | [8, 6]) => {
                        #[cfg(feature = "grant-lab")]
                        if let Some(packet) = super::gmac64_bench::multicast_payload(input.bytes) {
                            #[cfg(feature = "cold-native")]
                            self.grant.0.sample(
                                grant::clock_ns() / 1_000_000,
                                packet,
                                input.timestamp,
                            );
                            #[cfg(not(feature = "cold-native"))]
                            self.grant.0.sample(now, packet);
                        }
                        if self.device.offer_frame(input.bytes).is_err() {
                            multicast = Err(());
                        }
                    }
                    _ => multicast = Ok(Some(input.bytes)),
                },
                Err(_) => multicast = Err(()),
                Ok(None) => (),
            }
        }
        self.poller
            .poll(
                now,
                &mut self.interface,
                &mut self.sockets,
                &mut self.device,
            )
            .unwrap_or_else(|_| panic!("IED configuration"));
        // IP's original retained frame gets first driver admission this turn;
        // multicast packets retain their own bytes on the same driver's pressure.
        let _ = self.device.flush(port);
        #[cfg(feature = "grant-lab")]
        {
            #[cfg(feature = "cold-native")]
            let now = grant::clock_ns() / 1_000_000;
            self.grant.0.turn(now, self.sockets.get_mut(self.grant.1));
        }
        #[cfg(feature = "routed-lab")]
        self.routed.turn(&mut self.sockets, now);
        #[cfg(feature = "sntp-lab")]
        self.sntp.turn(&mut self.sockets, now);
        super::metrics::poll(cycles);
        callback(port, multicast, now)
    }
}
fn responder<'a>(
    memory: &'a mut [u8],
    capabilities: &'a mut [u8],
    incoming: &'a mut [ConfirmedSlot],
    outgoing: &'a mut [ConfirmedSlot],
) -> BorrowedMmsRunner<'static, 'a> {
    let mut runner = BorrowedMmsRunner::responder::<CallerIpError>(
        2,
        TpktStreamLimits {
            maximum_packet_len: 512,
            maximum_pending_transmit: LAYOUT.frame_bytes,
        },
        1536,
        SessionRunnerConfig {
            give_tokens_prefix: true,
            maximum_ssdu_len: 1536,
            // Give-tokens DT uses COTP fragmentation; it does not split an SSDU
            // at this limit. Include the presentation envelope around the MMS PDU.
            maximum_segment_payload: 1536,
            ..Default::default()
        },
        Default::default(),
        1,
        3,
        Default::default(),
        Default::default(),
        ServerPolicy {
            max_confirmed_pdu_size: 1024,
            local_detail_called: Some(1024),
            max_outstanding_calling: 2,
            max_outstanding_called: 1,
            max_nesting_level: Some(8),
            version: 1,
            parameter_cbb: BitString {
                unused_bits: 0,
                bytes: &[0xff],
            },
            services_supported: BitString {
                unused_bits: if cfg!(feature = "ied-services") { 6 } else { 1 },
                bytes: if cfg!(feature = "ied-services") {
                    &[0xee, 0x08, 0, 0, 0, 0, 0, 0, 0x40]
                } else {
                    &[0xee]
                },
            },
        },
        LAYOUT
            .partition(memory)
            .unwrap_or_else(|_| panic!("IED configuration")),
        BorrowedServerBuffers {
            parameter_cbb: capabilities,
            incoming,
            outgoing,
        },
    )
    .unwrap_or_else(|_| panic!("IED configuration"));
    // Explicit upstream offer profile: accept exponent 13, still negotiate down
    // to the original framing capacity instead of allocating an 8192-byte frame.
    runner
        .acse_mut()
        .presentation_mut()
        .session_mut()
        .cotp_mut()
        .set_extended_peer_size_offers::<CallerIpError>(true)
        .unwrap_or_else(|_| panic!("IED configuration"));
    runner
}

pub fn run<P: EthernetPort, F: FnMut(&mut P, Result<Option<&[u8]>, ()>, u64) -> bool>(
    port: &mut P,
    callback: &mut F,
    brcb_epoch: u64,
    #[cfg(feature = "grant-lab")] grant: grant::Lab,
) -> ! {
    #[cfg(not(feature = "ied-services"))]
    let _ = brcb_epoch;
    let (mut rx, mut tx) = ([0; 1514], [0; 1514]);
    let mut device =
        CallerIpDevice::new(&mut rx, &mut tx).unwrap_or_else(|_| panic!("IED configuration"));
    let mut config = Config::new(HardwareAddress::Ethernet(EthernetAddress([
        2, 0, 0, 0xf7, 0x46, 1,
    ])));
    config.random_seed = 0x00f7_4601; // Explicit isolated-lab fixture; not a production entropy source.
    let mut interface = Interface::new(config, &mut device, Instant::from_millis(0));
    interface.update_ip_addrs(|ips| {
        ips.push(IpCidr::new(
            Ipv4Address::from(configuration::ADDRESS).into(),
            configuration::PREFIX,
        ))
        .unwrap_or_else(|_| panic!("IED configuration"));
    });
    const SOCKET_COUNT: usize = 1
        + 2 * cfg!(feature = "routed-lab") as usize
        + cfg!(feature = "sntp-lab") as usize
        + cfg!(feature = "grant-lab") as usize;
    let mut slots = [SocketStorage::EMPTY; SOCKET_COUNT];
    let mut sockets = SocketSet::new(&mut slots[..]);
    let (mut tcp_rx, mut tcp_tx) = ([0; 1024], [0; 1024]);
    let mut socket = tcp::Socket::new(
        tcp::SocketBuffer::new(&mut tcp_rx[..]),
        tcp::SocketBuffer::new(&mut tcp_tx[..]),
    );
    socket.set_ack_delay(None);
    socket.set_timeout(Some(smoltcp::time::Duration::from_secs(10)));
    socket.set_keep_alive(Some(smoltcp::time::Duration::from_secs(2)));
    socket
        .listen(102)
        .unwrap_or_else(|_| panic!("IED configuration"));
    let handle = sockets.add(socket);
    #[cfg(feature = "grant-lab")]
    let (mut grx, mut gtx, mut rmeta, mut tmeta) = (
        [0u8; if cfg!(any(feature = "signed-push", feature = "native-pull")) {
            1472
        } else {
            128
        }],
        [0u8; if cfg!(feature = "native-pull") {
            1472
        } else {
            128
        }],
        [smoltcp::socket::udp::PacketMetadata::EMPTY; 2],
        [smoltcp::socket::udp::PacketMetadata::EMPTY; 2],
    );
    #[cfg(feature = "grant-lab")]
    let grant = {
        use smoltcp::socket::udp::{PacketBuffer, Socket};
        let mut socket = Socket::new(
            PacketBuffer::new(&mut rmeta[..], &mut grx[..]),
            PacketBuffer::new(&mut tmeta[..], &mut gtx[..]),
        );
        socket.bind(12011).unwrap();
        (grant, sockets.add(socket))
    };
    #[cfg(feature = "routed-lab")]
    let mut routed_storage = super::routed::Storage::new();
    #[cfg(feature = "routed-lab")]
    let routed = routed_storage.install(&mut interface, &mut sockets, configuration::ADDRESS);
    #[cfg(feature = "sntp-lab")]
    let mut sntp_storage = sntp_lab::Storage::new();
    #[cfg(feature = "sntp-lab")]
    let sntp = sntp_storage.install(&mut sockets);
    let mut network = Network {
        #[cfg(feature = "grant-lab")]
        grant,
        device,
        interface,
        sockets,
        poller: CallerIpPoller::default(),
        #[cfg(feature = "routed-lab")]
        routed,
        #[cfg(feature = "sntp-lab")]
        sntp,
    };
    if cfg!(any(
        all(feature = "native-pull", not(feature = "cold-grant")),
        all(feature = "missed-revoke", not(feature = "cold-grant"))
    )) {
        loop {
            network.turn(port, callback);
        }
    }
    let mut process = [[0; 256]; model::PROCESS_COUNT];
    let mut rows = model::initialize_process(
        process.each_mut().map(<[u8; 256]>::as_mut_slice),
        Default::default(),
    )
    .unwrap_or_else(|_| panic!("IED configuration"));
    let mut model = CallerMmsModel::attach(&mut rows, Default::default())
        .unwrap_or_else(|_| panic!("IED configuration"));
    #[cfg(feature = "ied-services")]
    model
        .enable_versioning(1)
        .unwrap_or_else(|_| panic!("IED source version"));
    #[cfg(feature = "ied-control")]
    let mut references = [[0; 256]; model::CONTROL_COUNT];
    #[cfg(feature = "ied-control")]
    let mut retained = [[[0; 256]; 5]; model::CONTROL_COUNT];
    #[cfg(feature = "ied-control")]
    let plans =
        model::control_plans(Default::default()).unwrap_or_else(|_| panic!("IED configuration"));
    #[cfg(feature = "ied-control")]
    let mut index = 0;
    #[cfg(feature = "ied-control")]
    let resources = retained
        .each_mut()
        .map(|[value, origin, selection, accepted, information]| {
            let mode = plans[index].mode();
            index += 1;
            ControlPlanInstallation {
                policy: ControlPolicy {
                    model: mode,
                    selection_timeout: 10_000,
                    max_value_size: 256,
                    max_origin_size: 64,
                    cancel_scheduled_on_disconnect: true,
                },
                scheduled_value: value,
                scheduled_origin: origin,
                buffers: ControlServiceBuffers {
                    selection,
                    accepted,
                    information,
                },
                failure: ControlFailureProfile { error: 1 },
            }
        });
    #[cfg(feature = "ied-control")]
    let mut endpoints = model::install_controls(
        &model,
        references.each_mut().map(<[u8; 256]>::as_mut_slice),
        resources,
        Default::default(),
    )
    .unwrap_or_else(|_| panic!("IED configuration"));
    #[cfg(feature = "ied-control")]
    let mut controls = CallerMmsControlGroup::new(&model, &mut endpoints, Default::default())
        .unwrap_or_else(|_| panic!("IED configuration"));
    #[cfg(feature = "ied-control")]
    let mut output = control::LabOutput::default();
    #[cfg(all(feature = "ied-control", not(feature = "ied-services")))]
    let mut control_policy = control::LabControlPolicy;
    #[cfg(not(feature = "ied-services"))]
    let button_name = ObjectName::DomainSpecific {
        domain_id: b"F746LD",
        item_id: b"GGIO1$ST$Ind$stVal",
    };
    const DEFINITIONS: usize = if cfg!(feature = "ied-services") {
        model::DATA_SET_COUNT
    } else {
        0
    };
    let mut definition_bytes = [[0; 512]; DEFINITIONS];
    let mut definitions = definition_bytes
        .each_mut()
        .map(|b| CallerNamedListSlot::new(b));
    let mut lists = CallerNamedListRegistry::attach(&mut definitions, Default::default())
        .unwrap_or_else(|_| panic!("IED configuration"));
    #[cfg(feature = "ied-services")]
    lists
        .enable_bindings(1)
        .unwrap_or_else(|_| panic!("IED services"));
    #[cfg(feature = "ied-services")]
    let mut definition_scratch = [[0; 512]; model::DATA_SET_COUNT];
    #[cfg(feature = "ied-services")]
    let mut definition_staging = definition_scratch
        .each_mut()
        .map(|b| CallerNamedListUpdateSlot::new(b));
    #[cfg(feature = "ied-services")]
    let mut identities = [None; model::DATA_SET_COUNT];
    #[cfg(feature = "ied-services")]
    let _ = model::install_data_sets(
        &model,
        &mut lists,
        Default::default(),
        Default::default(),
        Default::default(),
        model::DATA_SET_COUNT,
        &mut definition_staging,
        &mut identities,
    )
    .unwrap_or_else(|_| panic!("IED services"));
    #[cfg(feature = "ied-services")]
    let mut report_bytes = [[0; 256]; model::REPORT_COUNT];
    #[cfg(feature = "ied-services")]
    let mut report_slots = report_bytes.each_mut().map(|bytes| {
        [CallerMmsReportChangeSlot::new(
            Some(model::REPORT_SEEDS[0].references[0]),
            bytes,
        )]
    });
    #[cfg(feature = "ied-services")]
    let buffers = report_slots.each_mut().map(|slots| {
        CallerMmsReportChangeBuffer::attach(
            slots,
            u64::from(model::REPORT_SEEDS[0].buffer_time),
            openiec61850_mms::data::DataLimits::default(),
            1,
        )
        .unwrap_or_else(|_| panic!("IED services"))
    });
    #[cfg(feature = "ied-services")]
    let mut reports = model::install_reports(&model, &lists, buffers, Default::default())
        .unwrap_or_else(|_| panic!("IED services"));
    #[cfg(feature = "ied-services")]
    let mut brcb_bytes = [[0; 1024]; 8];
    #[cfg(feature = "ied-services")]
    let mut brcb_slots = brcb_bytes.each_mut().map(|b| CallerBrcbHistorySlot::new(b));
    #[cfg(feature = "ied-services")]
    let mut brcb_history = CallerBrcbReportRuntime::new(
        CallerBrcbHistory::new(&mut brcb_slots, brcb_epoch, Default::default()).unwrap(),
    );
    #[cfg(feature = "ied-services")]
    reports[1]
        .runtime
        .set_buffering(true, super::milliseconds())
        .unwrap_or_else(|_| panic!("IED local BR sampling"));
    #[cfg(feature = "ied-services")]
    let mut history_bytes = [[0; 256]; services::HISTORY];
    #[cfg(feature = "ied-services")]
    let mut history_slots = history_bytes
        .each_mut()
        .map(|bytes| openiec61850_mms::journal::CallerJournalRecordSlot::new(bytes));
    #[cfg(feature = "ied-services")]
    let mut journal = model::install_journal_0(&mut history_slots, services::journal_limits())
        .unwrap_or_else(|_| panic!("IED services"));
    #[cfg(feature = "ied-services")]
    let mut log = model::install_log_0(&model, &lists, &journal, Default::default())
        .unwrap_or_else(|_| panic!("IED services"));
    #[cfg(feature = "ied-services")]
    let mut setting_bytes = [[0; 32]; model::setting_0::STORAGE_COUNT];
    #[cfg(feature = "ied-services")]
    let mut setting_values = model::setting_0::initialize_storage(
        setting_bytes.each_mut().map(<[u8; 32]>::as_mut_slice),
        Default::default(),
    )
    .unwrap_or_else(|_| panic!("IED services"));
    #[cfg(feature = "ied-services")]
    let mut setting = model::setting_0::install(
        &model,
        &mut setting_values,
        Default::default(),
        model::setting_0::configured_limits(Default::default()),
    )
    .unwrap_or_else(|_| panic!("IED services"));
    #[cfg(feature = "ied-services")]
    let mut setting_handler =
        |_: u16,
         _: openiec61850_mms::server::setting_group::CallerSettingValues<'_, '_, '_>|
         -> Result<(), u16> { Ok(()) };
    #[cfg(feature = "ied-services")]
    let mut setting_activation =
        openiec61850_mms::server::setting_group::CallerSettingModelActivation;
    #[cfg(feature = "ied-services")]
    let mut setting_endpoint =
        model::setting_0::endpoint(&mut setting, &mut setting_handler, &mut setting_activation);
    #[cfg(feature = "ied-services")]
    let mut setting_endpoints: [&mut dyn openiec61850_mms::server::setting_group::CallerMmsSettingEndpoint; 1] = [&mut setting_endpoint];
    #[cfg(feature = "ied-services")]
    let mut settings = openiec61850_mms::server::setting_group::CallerMmsSettingServiceGroup::new(
        &model,
        &mut setting_endpoints,
        Default::default(),
        Default::default(),
    )
    .unwrap_or_else(|_| panic!("IED services"));
    let mut memory = [0; MEMORY];
    let mut owner = 0u64;
    let mut observed_button = false;
    rtt_target::rprintln!(
        "IED TCP {}.{}.{}.{}:102; SCL; no heap; lab admission; keepalive/recovery",
        configuration::ADDRESS[0],
        configuration::ADDRESS[1],
        configuration::ADDRESS[2],
        configuration::ADDRESS[3]
    );
    loop {
        while !network.sockets.get::<tcp::Socket>(handle).may_recv() {
            let state = network.turn(port, callback);
            #[cfg(feature = "ied-services")]
            {
                services::update_button_reports(
                    &mut model,
                    &mut reports,
                    &lists,
                    identities[0].expect("fixed SCL dataset identity"),
                    &mut log,
                    &mut journal,
                    state,
                    &mut observed_button,
                    super::milliseconds(),
                );
                brcb::tick(
                    &model,
                    &lists,
                    identities[0].expect("fixed SCL dataset identity"),
                    &mut reports[1],
                    &mut brcb_history,
                    None,
                    super::milliseconds(),
                );
                services::tick_log(&model, &mut log, &mut journal, super::milliseconds());
                let _ = settings.expire(super::milliseconds());
            }
            #[cfg(not(feature = "ied-services"))]
            let _ = state;
            if network.sockets.get::<tcp::Socket>(handle).state() == tcp::State::Closed {
                network
                    .sockets
                    .get_mut::<tcp::Socket>(handle)
                    .listen(102)
                    .unwrap_or_else(|_| panic!("IED configuration"));
            }
        }
        owner = owner
            .checked_add(1)
            .expect("association identity exhausted");
        #[cfg(feature = "ied-control")]
        let association = CallerMmsReportAssociation {
            id: owner,
            generation: 1,
        };
        #[cfg(feature = "ied-services")]
        let principal = {
            let endpoint = network
                .sockets
                .get::<tcp::Socket>(handle)
                .remote_endpoint()
                .expect("connected lab peer");
            let smoltcp::wire::IpAddress::Ipv4(address) = endpoint.addr;
            CallerBrcbPrincipal::new(&address.octets()).unwrap()
        };
        let (mut capabilities, mut incoming, mut outgoing) = (
            [0; 16],
            [ConfirmedSlot::EMPTY; 2],
            [ConfirmedSlot::EMPTY; 1],
        );
        let mut runner = responder(&mut memory, &mut capabilities, &mut incoming, &mut outgoing);
        #[cfg(feature = "ied-services")]
        let mut queue_bytes = [[0; 1024]; 2];
        #[cfg(feature = "ied-services")]
        let mut queue_slots = queue_bytes
            .each_mut()
            .map(|v| openiec61850_mms::caller_ied::report::CallerReportOutboxSlot::new(v));
        #[cfg(feature = "ied-services")]
        let mut outbox = openiec61850_mms::caller_ied::report::CallerReportOutbox::new(
            &mut queue_slots,
            openiec61850_mms::caller_ied::report::CallerReportOutboxLimits {
                maximum_reports: 2,
                maximum_report_bytes: 1024,
                maximum_total_bytes: 2048,
                encoding: Default::default(),
            },
            owner,
            1,
        )
        .unwrap_or_else(|_| panic!("IED services"));
        let mut reply = [0; 1024];
        #[cfg(not(feature = "ied-services"))]
        let mut policy = LabPolicy {
            specialized: cfg!(feature = "ied-control"),
        };
        let mut watchdog = ConnectionWatchdog::new(super::milliseconds(), 10_000, 5_000)
            .expect("IED clock budget");
        let mut orderly = false;
        rtt_target::rprintln!("MMS connected owner={}", owner);
        loop {
            let state = network.turn(port, callback);
            // Timers retain the original owner; UTC scheduling is denied by lab policy.
            #[cfg(feature = "ied-control")]
            let _ = controls.poll_next(
                &model,
                super::milliseconds(),
                model::CONTROL_COUNT,
                &mut output,
            );
            #[cfg(feature = "ied-services")]
            {
                if !services::tick_report(
                    &model,
                    &mut reports[0],
                    association,
                    &mut outbox,
                    &mut runner,
                    super::milliseconds(),
                ) {
                    break;
                }
                services::update_button_reports(
                    &mut model,
                    &mut reports,
                    &lists,
                    identities[0].expect("fixed SCL dataset identity"),
                    &mut log,
                    &mut journal,
                    state,
                    &mut observed_button,
                    super::milliseconds(),
                );
                brcb::tick(
                    &model,
                    &lists,
                    identities[0].expect("fixed SCL dataset identity"),
                    &mut reports[1],
                    &mut brcb_history,
                    Some((&mut runner, association)),
                    super::milliseconds(),
                );
                services::tick_log(&model, &mut log, &mut journal, super::milliseconds());
                let _ = settings.expire(super::milliseconds());
            }
            #[cfg(not(feature = "ied-services"))]
            if state != observed_button {
                model
                    .update_process_atomic(&[CallerMmsWrite {
                        name: button_name,
                        value: BorrowedData::Boolean(state),
                    }])
                    .unwrap_or_else(|_| panic!("IED configuration"));
                observed_button = state;
            }
            let deadline = super::milliseconds()
                .checked_add(1000)
                .expect("IED clock overflow");
            let context = OperationContext::new(deadline, &Clock, &NeverCancel);
            let turn = match runner.poll_next(
                &mut CallerTcpStream::new(network.sockets.get_mut(handle)),
                context,
            ) {
                Ok(turn) => turn,
                Err(_) => break,
            };
            if turn.io.receive == Some(TpktReceiveStatus::EndOfStream) {
                break;
            }
            let progress = turn.io.receive == Some(TpktReceiveStatus::Progress)
                || turn.io.transmit == TpktTransmitStatus::Progress;
            let accepted = match turn.event {
                Some(BorrowedMmsEvent::AssociationRequested { .. }) => {
                    let results = [BorrowedContextResult {
                        result: ContextResultKind::Acceptance,
                        transfer_syntax: Some(
                            ObjectIdentifierRef::from_arcs(&[2, 1, 1])
                                .unwrap_or_else(|_| panic!("IED configuration")),
                        ),
                        provider_reason: None,
                    }; 2];
                    runner
                        .respond::<CallerIpError>(
                            Some(&[0, 1]),
                            Some(&[0, 0, 0, 1]),
                            BorrowedContextResults::from_slice(&results),
                            &BorrowedAssociateResponse {
                                application_context: ObjectIdentifierRef::from_arcs(&[
                                    1, 0, 9506, 2, 3,
                                ])
                                .unwrap_or_else(|_| panic!("IED configuration")),
                                result: AssociateResult::Accepted,
                                diagnostic: AssociateDiagnostic::User(0),
                                responding: None,
                                authentication: None,
                                application_context_names: BorrowedContextNames::default(),
                                implementation_information: None,
                                user_information: BorrowedExternals::from_slice(&[]),
                            },
                        )
                        .is_ok()
                }
                Some(BorrowedMmsEvent::Data(bytes)) => {
                    #[cfg(feature = "ied-services")]
                    {
                        let operation =
                            openiec61850_mms::confirmed::decode_confirmed_request(bytes)
                                .map_or(u32::MAX, |p| p.service.tag_number);
                        let cycles = super::metrics::now();
                        let accepted = services::dispatch(
                            &mut runner,
                            &mut model,
                            &mut lists,
                            &mut reports,
                            &mut log,
                            &journal,
                            &mut settings,
                            &mut controls,
                            &mut output,
                            association,
                            super::milliseconds(),
                            &mut reply,
                            Some((&mut brcb_history, principal)),
                        );
                        super::metrics::mms(cycles, operation);
                        accepted
                    }
                    #[cfg(not(feature = "ied-services"))]
                    {
                        let _ = bytes;
                        let mut values = [[0; 256]; 3];
                        let mut staging = values.each_mut().map(|v| CallerMmsWriteBuffer::new(v));
                        let mut results = [WriteResult::Success; 3];
                        let mut limits = CallerMmsDataServiceLimits::default();
                        limits.read.max_response_bytes =
                            runner.transmit_pdu_limit().min(reply.len());
                        limits.variables.max_items = 3;
                        let mut local = CallerMmsLocalDataServices::new(
                            &mut model,
                            &mut lists,
                            owner,
                            &mut policy,
                            CallerMmsDataServiceBuffers {
                                write_scratch: &mut staging,
                                write_results: &mut results,
                            },
                            limits,
                        )
                        .unwrap_or_else(|_| panic!("IED configuration"));
                        let typed_limits = local.service_limits();
                        let mut directory = [0; model::PROCESS_COUNT];
                        #[cfg(feature = "ied-control")]
                        let mut control_values = [[0; 256]; 3];
                        #[cfg(feature = "ied-control")]
                        let mut control_staging = control_values
                            .each_mut()
                            .map(|v| CallerMmsWriteBuffer::new(v));
                        #[cfg(feature = "ied-control")]
                        let mut control_results = [WriteResult::Success; 3];
                        #[cfg(feature = "ied-control")]
                        let mut control_errors = [const { None }; 3];
                        #[cfg(feature = "ied-control")]
                        let mut single_reply = [0; 1024];
                        #[cfg(feature = "ied-control")]
                        let mut workspace = CallerMmsControlDataWorkspace {
                            outcomes: &mut control_results,
                            values: &mut control_staging,
                            errors: &mut control_errors,
                            reply: &mut single_reply,
                        };
                        #[cfg(feature = "ied-control")]
                        let mut command = [0; 256];
                        #[cfg(feature = "ied-control")]
                        let mut candidate_bytes = [0; 256];
                        #[cfg(feature = "ied-control")]
                        let mut candidates = [CallerMmsWriteBuffer::new(&mut candidate_bytes)];
                        #[cfg(feature = "ied-control")]
                        let mut dispatch = ControlDispatch {
                            association,
                            now: super::milliseconds(),
                            max_response_bytes: runner.transmit_pdu_limit().min(reply.len()),
                            policy: &mut control_policy,
                            handler: &mut output,
                            value: &mut command,
                            candidates: &mut candidates,
                        };
                        // Isolated lab profile: all original CO refusals map to access denied.
                        #[cfg(feature = "ied-control")]
                        let mut control_failure = |_: ControlGroupFailure<'_>| 3;
                        #[cfg(feature = "ied-control")]
                        let service = local.with_control_discovery(
                            &mut directory,
                            Default::default(),
                            &mut controls,
                            &mut dispatch,
                            &mut workspace,
                            &mut control_failure,
                        );
                        #[cfg(not(feature = "ied-control"))]
                        let service = local.with_discovery(&mut directory, Default::default());
                        let mut service = service.with_information(
                            IdentifyResponse {
                                vendor_name: b"openiec61850",
                                model_name: b"STM32F746 lab",
                                revision: b"1",
                            },
                            StatusResponse {
                                logical: LogicalStatus::LimitedServicesPermitted,
                                physical: PhysicalStatus::NeedsCommissioning,
                                local_detail: None,
                            },
                        );
                        let mut typed = |request: BorrowedServerRequest<'_>, out: &mut [u8]| {
                            let response = service.handle_service(request, out);
                            #[cfg(not(feature = "ied-control"))]
                            let response = response.map_err(|error| match error {
                                CallerMmsInformationError::Identify(e) => {
                                    CallerMmsInformationError::Identify(e)
                                }
                                CallerMmsInformationError::Status(e) => {
                                    CallerMmsInformationError::Status(e)
                                }
                                CallerMmsInformationError::Service(e) => {
                                    CallerMmsInformationError::Service(
                                        CallerMmsControlDirectoryError::Directory(e),
                                    )
                                }
                            });
                            match response {
                                Err(
                                    error @ CallerMmsInformationError::Service(
                                        CallerMmsControlDirectoryError::Directory(
                                            CallerMmsDirectoryDataServiceError::Data(
                                                CallerMmsDataServiceError::Model(
                                                    CallerMmsModelError::ReadOnly(_)
                                                    | CallerMmsModelError::AccessDenied { .. },
                                                ),
                                            ),
                                        ),
                                    ),
                                ) => {
                                    // Explicit local atomic-batch denial profile, verified by the
                                    // public C peer. Other error categories retain their own failure.
                                    if let BorrowedMmsRequest::Write(write) = request.value {
                                        let failures = [WriteResult::Failure(3); 3];
                                        if write.values.len() <= failures.len() {
                                            return encode_write_response_into(
                                                request.invoke_id,
                                                &failures[..write.values.len()],
                                                out,
                                            )
                                            .map_err(|_| error);
                                        }
                                    }
                                    Err(error)
                                }
                                result => result,
                            }
                        };
                        let mut adapter = CallerMmsServiceAdapter::new(&mut typed, typed_limits);
                        let result = runner
                            .dispatch_received_pdu::<CallerIpError, _>(&mut reply, &mut adapter);
                        result.is_ok() || runner.prepared_response().is_some()
                    }
                }
                Some(BorrowedMmsEvent::ConcludeRequested) => {
                    runner.respond_conclude::<CallerIpError>().is_ok()
                }
                Some(BorrowedMmsEvent::ReleaseRequested(_)) => {
                    orderly = runner
                        .respond_release::<CallerIpError>(BorrowedReleaseResponse {
                            reason: Some(ReleaseResponseReason::Normal),
                            user_information: BorrowedExternals::from_slice(&[]),
                        })
                        .is_ok();
                    false
                }
                Some(BorrowedMmsEvent::Aborted(_)) => false,
                _ => true,
            };
            // The actuator applied this virtual output. Only device feedback updates ST;
            // a raw MMS Write to this read-only row cannot impersonate an operation.
            #[cfg(feature = "ied-control")]
            if model.get(control::FEEDBACK).and_then(|v| v.value().ok())
                != Some(BorrowedData::Boolean(output.state))
            {
                model
                    .update_process_atomic(&[CallerMmsWrite {
                        name: control::FEEDBACK,
                        value: BorrowedData::Boolean(output.state),
                    }])
                    .unwrap_or_else(|_| panic!("IED configuration"));
            }
            if !accepted {
                break;
            }
            let drained = runner.drain_state();
            if let Some(reason) = watchdog
                .observe(
                    super::milliseconds(),
                    runner.phase() == MmsPhase::Associated,
                    !drained.lower_drained || drained.prepared_reply || drained.pending_input,
                    progress,
                )
                .expect("IED monotonic clock")
            {
                rtt_target::rprintln!("MMS expired owner={} reason={:?}", owner, reason);
                break;
            }
            // Retry the saved response explicitly; never invoke the handler again.
            if runner.prepared_response().is_some() {
                let _ = runner.retry_prepared_response::<CallerIpError>();
            }
            #[cfg(feature = "ied-control")]
            let _ = controls.queue_information_next::<CallerIpError>(
                association,
                model::CONTROL_COUNT,
                &mut runner,
            );
        }
        let mut tcp_closed_orderly = false;
        if orderly {
            let end = super::milliseconds()
                .checked_add(2000)
                .expect("IED clock overflow");
            while super::milliseconds() < end {
                let state = network.turn(port, callback);
                // Conclude drains only transport delivery; device producers keep
                // sampling their original model/history until the next owner.
                #[cfg(feature = "ied-services")]
                {
                    services::update_button_reports(
                        &mut model,
                        &mut reports,
                        &lists,
                        identities[0].expect("fixed SCL dataset identity"),
                        &mut log,
                        &mut journal,
                        state,
                        &mut observed_button,
                        super::milliseconds(),
                    );
                    brcb::tick(
                        &model,
                        &lists,
                        identities[0].expect("fixed SCL dataset identity"),
                        &mut reports[1],
                        &mut brcb_history,
                        None,
                        super::milliseconds(),
                    );
                    services::tick_log(&model, &mut log, &mut journal, super::milliseconds());
                    let _ = settings.expire(super::milliseconds());
                }
                #[cfg(not(feature = "ied-services"))]
                let _ = state;
                let socket = network.sockets.get_mut::<tcp::Socket>(handle);
                match runner.drain_transmit(
                    &mut CallerTcpStream::new(socket),
                    OperationContext::new(end, &Clock, &NeverCancel),
                ) {
                    Ok(TpktTransmitStatus::Idle) => {
                        // FinWait2 acknowledges our FIN only. Keep polling for the peer FIN.
                        match CallerTcpStream::new(socket).poll_shutdown_write() {
                            Ok(ShutdownStatus::Complete)
                                if matches!(
                                    socket.state(),
                                    tcp::State::Closed | tcp::State::TimeWait
                                ) && network.device.pending_transmit().is_none() =>
                            {
                                tcp_closed_orderly = true;
                                break;
                            }
                            Err(error) => {
                                rtt_target::rprintln!(
                                    "MMS shutdown failed owner={} queued={} error={:?}",
                                    owner,
                                    socket.send_queue(),
                                    error
                                );
                                break;
                            }
                            Ok(_) => (),
                        }
                    }
                    Ok(_) => (),
                    Err(_) => break,
                }
            }
        }
        #[cfg(feature = "ied-control")]
        controls.disconnect(association);
        #[cfg(feature = "ied-services")]
        {
            let _ = brcb_history.disconnect(association, super::milliseconds());
            for report in &mut reports {
                let _ = report
                    .runtime
                    .disconnect(association, super::milliseconds());
            }
            let _ = settings.disconnect(association);
        }
        lists.clear_association(owner);
        if !tcp_closed_orderly {
            network.sockets.get_mut::<tcp::Socket>(handle).abort();
        }
        // On failure give the original socket's RST its IP/driver admission
        // before relistening. The clean path reuses the single TimeWait slot.
        let end = super::milliseconds()
            .checked_add(2000)
            .expect("IED clock overflow");
        while !tcp_closed_orderly && super::milliseconds() < end {
            let state = network.turn(port, callback);
            #[cfg(feature = "ied-services")]
            {
                services::update_button_reports(
                    &mut model,
                    &mut reports,
                    &lists,
                    identities[0].expect("fixed SCL dataset identity"),
                    &mut log,
                    &mut journal,
                    state,
                    &mut observed_button,
                    super::milliseconds(),
                );
                brcb::tick(
                    &model,
                    &lists,
                    identities[0].expect("fixed SCL dataset identity"),
                    &mut reports[1],
                    &mut brcb_history,
                    None,
                    super::milliseconds(),
                );
                services::tick_log(&model, &mut log, &mut journal, super::milliseconds());
                let _ = settings.expire(super::milliseconds());
            }
            #[cfg(not(feature = "ied-services"))]
            let _ = state;
            if network
                .sockets
                .get::<tcp::Socket>(handle)
                .remote_endpoint()
                .is_none()
                && network.device.pending_transmit().is_none()
            {
                break;
            }
        }
        network
            .sockets
            .get_mut::<tcp::Socket>(handle)
            .listen(102)
            .unwrap_or_else(|_| panic!("IED configuration"));
        rtt_target::rprintln!("MMS retired owner={}", owner);
    }
}

#[cfg(all(feature = "ied-services", not(feature = "grant-lab")))]
pub fn emit_report_status() {
    brcb::emit_status();
}
