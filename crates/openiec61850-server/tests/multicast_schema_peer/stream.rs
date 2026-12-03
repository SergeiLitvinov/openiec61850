//! Injected Ethernet frames after independent native MMS source admission.
use super::*;
use openiec61850_ethernet::{
    apdu::*,
    sample_layout::{SampleLayout, SampleType},
    sampled_values::{SampleSynchronization, SampledValuesSubscriberConfig},
    *,
};
use openiec61850_mms::{data::BorrowedData, runner::OwnedData};
use openiec61850_platform::{CapturedFrame, EthernetCapabilities, EthernetPort};
use openiec61850_server::multicast::{
    SampleColumnMapping, SclGooseStreamOptions, SclMulticastDelivery as Delivery,
    SclMulticastStream as Stream, SclMulticastStreamState as State, SclPhysicalDelivery,
    SclPhysicalIngress, SclPhysicalLimits, SclPhysicalMapping, SclPhysicalSpec, SclPhysicalState,
    SclSampleStreamOptions,
};
fn physical_mapping(profile: Profile, owner: &Source) -> SclPhysicalMapping {
    use openiec61850_mms::iec_values::measurement::{IntegerPolicy, Mapping, Policy, Unit};
    let index = if profile == Profile::Goose { 1 } else { 3 };
    let mut cancel = || false;
    let mut work = openiec61850_scl::engineering::EngineeringWork::new(128_000_000, &mut cancel);
    let value = owner
        .physical_role(owner.document().inputs[index].node, &mut work)
        .unwrap();
    owner
        .prepare_physical_mapping(
            &[SclPhysicalSpec {
                value,
                quality: None,
                utc: None,
                mapping: Mapping {
                    unit: Unit::Ampere,
                    exponent: 0,
                    scale: 2.0,
                    offset: 1.0,
                    base: None,
                    negate: false,
                    integers: IntegerPolicy::Exact,
                },
                policy: Policy {
                    require_quality: false,
                    allowed_validities: 1,
                    rejected_quality_flags: 0x1ffc,
                    require_utc: false,
                    reject_clock_failure: true,
                    reject_unsynchronized_utc: true,
                    require_leap_known: true,
                    maximum_accuracy: 24,
                    require_sample_sync: false,
                    allowed_sample_sync: 6,
                },
            }],
            SclPhysicalLimits::default(),
            &mut work,
        )
        .unwrap()
}
fn physical_values(event: SclPhysicalDelivery<'_>) -> bool {
    let SclPhysicalDelivery::Measurements {
        metadata,
        assessments,
        receipt,
    } = event
    else {
        panic!("expected physical measurement")
    };
    assert_eq!(assessments.len(), 1);
    let row = &assessments[0];
    assert_eq!(
        row.numeric,
        Some(openiec61850_mms::iec_values::measurement::Numeric::Signed(
            42
        ))
    );
    assert_eq!(row.physical.unwrap().to_bits(), 85_f64.to_bits());
    assert_eq!(
        row.state,
        openiec61850_mms::iec_values::measurement::State::ExplicitOnly
    );
    assert!(row.utc.is_none());
    assert!(row.quality.is_none());
    assert_eq!(
        metadata.configuration_revision,
        receipt.configuration_revision()
    );
    assert_eq!(receipt.definitions()[0].value.array_index, Some(1));
    assert_eq!(
        metadata.sample_sync,
        if metadata.kind == 2 { Some(2) } else { None }
    );
    true
}
use std::{
    collections::VecDeque,
    convert::Infallible,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};
pub(super) struct Port {
    pub(super) frames: VecDeque<Vec<u8>>,
    pub(super) reads: Arc<AtomicUsize>,
}
impl EthernetPort for Port {
    type Error = Infallible;
    fn capabilities(&self) -> EthernetCapabilities {
        EthernetCapabilities::default()
    }
    fn receive<'a>(
        &mut self,
        buffer: &'a mut [u8],
    ) -> Result<Option<CapturedFrame<'a>>, Infallible> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        Ok(self.frames.pop_front().map(|frame| {
            buffer[..frame.len()].copy_from_slice(&frame);
            CapturedFrame {
                bytes: &buffer[..frame.len()],
                timestamp: None,
                interface_index: Some(7),
            }
        }))
    }
    fn transmit(&mut self, _: &[u8]) -> Result<(), Infallible> {
        panic!("receive-only stream")
    }
}
pub(super) fn frame(profile: Profile, valid: bool) -> Vec<u8> {
    frame_with_counter(profile, valid, u16::from(profile != Profile::Goose))
}
pub(super) fn frame_with_counter(profile: Profile, valid: bool, counter: u16) -> Vec<u8> {
    let goose = profile == Profile::Goose;
    let mut apdu = [0; 1492];
    let n = if goose {
        encode_goose_apdu(
            GoosePdu {
                control_block_reference: "PeerLD0/LLN0$GO$gcb",
                data_set: "PeerLD0/LLN0$inputs",
                goose_id: Some("native-goose"),
                time_allowed_to_live_ms: 1000,
                timestamp: &[0; 8],
                state_number: 1,
                sequence_number: u32::from(counter),
                simulation: false,
                configuration_revision: 7,
                needs_commissioning: false,
                data_entry_count: 2,
                all_data: if valid {
                    &[0x83, 1, 1, 0x85, 1, 42]
                } else {
                    &[0x85, 1, 1, 0x85, 1, 42]
                },
                security: None,
            },
            &mut apdu,
            ApduLimits::default(),
        )
        .unwrap()
    } else {
        encode_sampled_values_asdus_with_encoding(
            &[SampledValuesAsdu {
                stream_id: "native-sv",
                data_set: None,
                sample_count: counter,
                configuration_revision: 11,
                reference_time: None,
                synchronization: SampleSynchronization::Global,
                sample_rate: None,
                sample: if valid {
                    &[1, 0, 0, 0, 42]
                } else {
                    &[2, 0, 0, 0, 42]
                },
                sample_mode: None,
            }],
            &mut apdu,
            ApduLimits::default(),
            SvNumericEncoding::FixedWidth,
        )
        .unwrap()
    };
    let mut payload = [0; 1500];
    let n = encode_application_pdu(
        ApplicationPdu {
            app_id: if goose { 0x1000 } else { 0x4000 },
            reserved_1: 0,
            reserved_2: 0,
            apdu: &apdu[..n],
        },
        &mut payload,
        1492,
    )
    .unwrap();
    let mut output = vec![0; 1522];
    let n = encode_ethernet_frame(
        EthernetFrame {
            destination: MacAddress::new([1, 12, 205, if goose { 1 } else { 4 }, 0, 1]),
            source: MacAddress::new([2, 0, 0, 0, 0, 1]),
            vlan: Some(VlanTag {
                priority: VlanPriority::new(4).unwrap(),
                drop_eligible: false,
                vlan_id: VlanId::new(0).unwrap(),
            }),
            ether_type: if goose {
                GOOSE_ETHERTYPE
            } else {
                SAMPLED_VALUES_ETHERTYPE
            },
            payload: &payload[..n],
        },
        &mut output,
        EthernetLimits::default(),
    )
    .unwrap();
    output.truncate(n);
    output
}
fn stream(
    profile: Profile,
    owner: &Source,
    client: &mut Client,
    ctx: OperationContext<'_>,
) -> (Stream<Port>, Arc<AtomicUsize>) {
    let admitted = observe(owner, client, ctx);
    let reads = Arc::new(AtomicUsize::new(0));
    let mut frames = VecDeque::new();
    if profile == Profile::Goose {
        let mut wrong = frame(profile, true);
        let start = wrong
            .windows(12)
            .position(|bytes| bytes == b"native-goose")
            .unwrap();
        wrong[start..start + 12].copy_from_slice(b"native-wrong");
        frames.push_back(wrong);
    }
    let port = Port {
        frames: {
            frames.extend([
                frame(profile, false),
                frame(profile, true),
                frame(profile, true),
                frame(profile, true),
            ]);
            frames
        },
        reads: reads.clone(),
    };
    let result = if profile == Profile::Goose {
        admitted.into_goose_stream(
            client,
            port,
            SclGooseStreamOptions {
                interface: Some(7),
                ..Default::default()
            },
            ctx.now_ms(),
        )
    } else {
        admitted.into_sample_stream(
            client,
            port,
            SclSampleStreamOptions {
                maximum_frame: 1522,
                interface: Some(7),
                source: None,
                data_set_present: false,
                layout: SampleLayout::new(&[SampleType::U8, SampleType::I32], 5).unwrap(),
                mappings: vec![SampleColumnMapping::Field(0), SampleColumnMapping::Field(1)],
                policy: SampledValuesSubscriberConfig {
                    max_sample_octets: 5,
                    ..Default::default()
                },
                encoding: SvNumericEncoding::FixedWidth,
            },
            ctx.now_ms(),
        )
    };
    (result.unwrap(), reads)
}
pub(super) fn values(delivery: Delivery<'_>) -> bool {
    match delivery {
        Delivery::Goose { values, .. } => assert!(matches!(
            values.as_slice(),
            [BorrowedData::Boolean(true), BorrowedData::Integer(42)]
        )),
        Delivery::Sample { values, .. } => assert!(matches!(
            values.as_slice(),
            [OwnedData::Boolean(true), OwnedData::Integer(42)]
        )),
        _ => panic!("unexpected event"),
    }
    true
}
#[allow(
    clippy::too_many_lines,
    reason = "one native association exercises physical guards alongside original stream counters"
)]
pub(super) fn exercise(
    profile: Profile,
    address: SocketAddr,
    client: &mut Client,
    foreign: &mut Client,
    ctx: OperationContext<'_>,
) {
    let owner = source(profile, Mode::Normal);
    let (mut applied, reads) = stream(profile, &owner, client, ctx);
    let physical = physical_mapping(profile, &owner);
    assert!(
        physical
            .bind(&applied, client, SclPhysicalIngress::Historical, ctx)
            .is_err()
    );
    assert!(
        physical
            .bind(&applied, client, SclPhysicalIngress::Unspecified, ctx)
            .is_err()
    );
    let binding = physical
        .bind(
            &applied,
            client,
            SclPhysicalIngress::CallerDeclaredCurrent,
            ctx,
        )
        .unwrap();
    assert_eq!(
        binding.state(&applied, foreign),
        SclPhysicalState::ForeignClient
    );
    assert!(
        binding
            .poll(&mut applied, foreign, ctx, |_| panic!(
                "foreign physical delivery"
            ))
            .is_err()
    );
    assert_eq!(binding.state(&applied, client), SclPhysicalState::Active);
    let other_owner = source(profile, Mode::Normal);
    let other_mapping = physical_mapping(profile, &other_owner);
    assert!(
        other_mapping
            .bind(
                &applied,
                client,
                SclPhysicalIngress::CallerDeclaredCurrent,
                ctx
            )
            .is_err()
    );
    let dropped_mapping = physical_mapping(profile, &owner);
    let dropped = dropped_mapping
        .bind(
            &applied,
            client,
            SclPhysicalIngress::CallerDeclaredCurrent,
            ctx,
        )
        .unwrap();
    drop(dropped_mapping);
    assert_eq!(
        dropped.state(&applied, client),
        SclPhysicalState::MappingRetired
    );
    assert!(
        dropped
            .poll(&mut applied, client, ctx, |_| panic!(
                "dropped mapping delivery"
            ))
            .is_err()
    );
    let revoked = physical
        .bind(
            &applied,
            client,
            SclPhysicalIngress::CallerDeclaredCurrent,
            ctx,
        )
        .unwrap();
    let clone = revoked.clone();
    revoked.revoke();
    assert_eq!(clone.state(&applied, client), SclPhysicalState::Revoked);
    assert_eq!(reads.load(Ordering::SeqCst), 0);
    let cancelled = openiec61850_platform::CancellationToken::default();
    cancelled.cancel();
    let clock = SystemMonotonicClock::new();
    assert!(
        binding
            .poll(
                &mut applied,
                client,
                OperationContext::new(60_000, &clock, &cancelled),
                |_| panic!("cancelled delivery")
            )
            .is_err()
    );
    assert_eq!(reads.load(Ordering::SeqCst), 0);
    assert_eq!(applied.state(client), State::Active);
    assert_eq!(applied.state(foreign), State::ForeignClient);
    assert!(
        applied
            .poll(foreign, ctx, |_| panic!("foreign delivery"))
            .is_err()
    );
    assert_eq!(reads.load(Ordering::SeqCst), 0);
    if profile == Profile::Goose {
        assert!(applied.poll(client, ctx, |_| panic!("wrong GoID")).unwrap());
        assert_eq!(applied.schema_rejected(), 1);
    }
    let rejected = if profile == Profile::Goose { 2 } else { 1 };
    assert!(
        applied
            .poll(client, ctx, |_| panic!("invalid typed payload"))
            .unwrap()
    );
    assert_eq!(applied.schema_rejected(), rejected);
    assert!(applied.projection_error().is_some());
    let mut calls = 0;
    assert!(
        binding
            .poll(&mut applied, client, ctx, |event| {
                calls += 1;
                physical_values(event);
                false
            })
            .unwrap()
    );
    assert_eq!(calls, 1);
    assert!(
        binding
            .poll(&mut applied, client, ctx, |event| {
                calls += 1;
                physical_values(event)
            })
            .unwrap()
    );
    assert_eq!(calls, 2);
    assert!(
        applied
            .poll(client, ctx, |_| panic!("duplicate delivery"))
            .unwrap()
    );
    assert_eq!(applied.schema_rejected(), rejected);
    let before = reads.load(Ordering::SeqCst);
    owner.retire();
    assert_eq!(
        binding.state(&applied, client),
        SclPhysicalState::SourceRetired
    );
    assert!(
        binding
            .poll(&mut applied, client, ctx, |_| panic!(
                "retired physical delivery"
            ))
            .is_err()
    );
    assert!(
        applied
            .poll(client, ctx, |_| panic!("retired delivery"))
            .is_err()
    );
    assert_eq!(reads.load(Ordering::SeqCst), before);
    assert_eq!(applied.state(client), State::Invalidated);
    replacement(profile, address, client, ctx);
    eof(profile, ctx);
}
fn replacement(
    profile: Profile,
    address: SocketAddr,
    client: &mut Client,
    ctx: OperationContext<'_>,
) {
    let owner = source(profile, Mode::Normal);
    let (mut applied, reads) = stream(profile, &owner, client, ctx);
    let mapping = physical_mapping(profile, &owner);
    let binding = mapping
        .bind(
            &applied,
            client,
            SclPhysicalIngress::CallerDeclaredCurrent,
            ctx,
        )
        .unwrap();
    client.blocking().close(ctx).unwrap();
    let replacement =
        IedClient::connect_unsecured_blocking(address, IedClientConfig::default(), ctx).unwrap();
    *client.mms_mut() = replacement.into_mms();
    assert_eq!(applied.state(client), State::Invalidated);
    assert_eq!(
        binding.state(&applied, client),
        SclPhysicalState::StreamChanged
    );
    assert!(
        binding
            .poll(&mut applied, client, ctx, |_| panic!(
                "replaced association physical delivery"
            ))
            .is_err()
    );
    assert!(
        applied
            .poll(client, ctx, |_| panic!("replacement delivery"))
            .is_err()
    );
    assert_eq!(reads.load(Ordering::SeqCst), 0);
    assert_eq!(
        client.state(),
        openiec61850_mms::client::MmsClientState::Ready
    );
    let (fresh, _) = stream(profile, &owner, client, ctx);
    assert_eq!(
        binding.state(&fresh, client),
        SclPhysicalState::ForeignStream
    );
    assert_eq!(fresh.state(client), State::Active);
}

pub(super) struct OwnedPeer(pub(super) std::process::Child);
impl Drop for OwnedPeer {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
fn eof(profile: Profile, ctx: OperationContext<'_>) {
    let (mut peer, address) = spawn_peer();
    let mut client =
        IedClient::connect_unsecured_blocking(address, IedClientConfig::default(), ctx).unwrap();
    let owner = source(profile, Mode::Normal);
    let (mut applied, reads) = stream(profile, &owner, &mut client, ctx);
    let mapping = physical_mapping(profile, &owner);
    let binding = mapping
        .bind(
            &applied,
            &client,
            SclPhysicalIngress::CallerDeclaredCurrent,
            ctx,
        )
        .unwrap();
    peer.0.kill().unwrap();
    assert!(
        !peer.0.wait().unwrap().success(),
        "fault-injected peer must not count as positive acceptance"
    );
    // wait() proves the owning native process has closed every socket before polling L2.
    assert!(
        binding
            .poll(&mut applied, &mut client, ctx, |_| panic!(
                "delivery after actual MMS loss"
            ))
            .is_err()
    );
    assert_eq!(reads.load(Ordering::SeqCst), 0);
    assert_eq!(applied.state(&client), State::Invalidated);
    assert!(
        owner.is_current(),
        "transport loss does not assert configuration mismatch"
    );
}

pub(super) fn spawn_peer() -> (OwnedPeer, SocketAddr) {
    use std::io::{BufRead, BufReader};
    use std::process::{Command, Stdio};
    let executable = std::env::var_os("OPENIEC61850_MULTICAST_SCHEMA_SERVER_EXE")
        .expect("explicit fault-test peer");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    drop(listener);
    let mut peer = OwnedPeer(
        Command::new(executable)
            .arg(address.port().to_string())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let output = peer.0.stdout.take().unwrap();
    let (send, receive) = std::sync::mpsc::channel();
    let startup = std::thread::spawn(move || {
        let mut line = String::new();
        BufReader::new(output).read_line(&mut line).unwrap();
        let _ = send.send(line);
    });
    assert_eq!(
        receive
            .recv_timeout(Duration::from_secs(10))
            .unwrap()
            .trim(),
        format!("LISTENING {}", address.port())
    );
    startup.join().unwrap();

    (peer, address)
}
