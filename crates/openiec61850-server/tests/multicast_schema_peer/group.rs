//! Mixed native-observed publishers share one port; per-source retirement and failure stay isolated.
use super::stream::{frame, frame_with_counter, spawn_peer, values};
use super::{Mode, OperationContext, Profile, SocketAddr, Source, observe, source};
use openiec61850_ethernet::{
    apdu::SvNumericEncoding,
    sample_layout::{SampleLayout, SampleType},
    sampled_values::SampledValuesSubscriberConfig,
};
use openiec61850_platform::{
    CancellationToken, CapturedFrame, EthernetCapabilities, EthernetPort, MonotonicClock,
};
use openiec61850_server::multicast::{
    SampleColumnMapping, SclGooseStreamOptions, SclMulticastConnectionId as Connection,
    SclMulticastGroup as Group, SclMulticastGroupLimits, SclMulticastStreamId as Id,
    SclMulticastStreamState as State, SclSampleStreamOptions,
};
use std::{
    collections::VecDeque,
    convert::Infallible,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};
#[path = "group/wire.rs"]
mod wire;
use wire::Tap;
#[derive(Default)]
struct Frames {
    queue: Mutex<VecDeque<Vec<u8>>>,
    reads: AtomicUsize,
}
struct Port(Arc<Frames>);
impl EthernetPort for Port {
    type Error = Infallible;
    fn capabilities(&self) -> EthernetCapabilities {
        EthernetCapabilities::default()
    }
    fn receive<'a>(
        &mut self,
        buffer: &'a mut [u8],
    ) -> Result<Option<CapturedFrame<'a>>, Infallible> {
        self.0.reads.fetch_add(1, Ordering::SeqCst);
        Ok(self.0.queue.lock().unwrap().pop_front().map(|packet| {
            buffer[..packet.len()].copy_from_slice(&packet);
            CapturedFrame {
                bytes: &buffer[..packet.len()],
                timestamp: None,
                interface_index: Some(7),
            }
        }))
    }
    fn transmit(&mut self, _: &[u8]) -> Result<(), Infallible> {
        panic!("receive only")
    }
}
type Receiver = Group<Tap, Port>;
fn goose() -> SclGooseStreamOptions {
    SclGooseStreamOptions {
        interface: Some(7),
        ..Default::default()
    }
}
fn sample() -> SclSampleStreamOptions {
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
    }
}
fn report_hold(
    group: &mut Receiver,
    frames: &Arc<Frames>,
    control: &wire::Control,
    go: &Id,
    sv: &Id,
    connection: &Connection,
    ctx: OperationContext<'_>,
) {
    let (packet, expected) = wire::report();
    control.incoming.lock().unwrap().extend(packet);
    for _ in 0..100 {
        group
            .poll(
                ctx,
                |_, _| panic!("no Ethernet data queued"),
                |key, report| {
                    assert_eq!(key, connection);
                    assert_eq!(report.encoded(), expected);
                    false
                },
            )
            .unwrap();
        if group.connection_paused(connection).unwrap() {
            break;
        }
    }
    assert!(
        group.connection_paused(connection).unwrap(),
        "failure={:?} state={:?} injected_remaining={}",
        group.connection_failure(connection).unwrap(),
        group.client(connection).unwrap().state(),
        control.incoming.lock().unwrap().len()
    );
    let reads = control.reads.load(Ordering::SeqCst);
    frames.queue.lock().unwrap().extend([
        frame(Profile::Goose, true),
        frame(Profile::MulticastSampledValuesSignedRevision, true),
    ]);
    let mut calls = 0;
    for _ in 0..2 {
        group
            .poll(
                ctx,
                |key, batch| {
                    assert_eq!(key, sv);
                    calls += 1;
                    values(batch)
                },
                |_, report| {
                    assert_eq!(report.encoded(), expected);
                    false
                },
            )
            .unwrap();
    }
    assert_eq!(calls, 1);
    assert_eq!(control.reads.load(Ordering::SeqCst), reads);
    assert_eq!(group.stream_statistics(go).unwrap().delivered, 0);
    assert_eq!(group.stream_statistics(sv).unwrap().delivered, 1);
    frames
        .queue
        .lock()
        .unwrap()
        .push_back(frame(Profile::Goose, true));
    group
        .poll(
            ctx,
            |key, batch| {
                assert_eq!(key, go);
                values(batch)
            },
            |_, report| {
                assert_eq!(report.encoded(), expected);
                true
            },
        )
        .unwrap();
    assert!(!group.connection_paused(connection).unwrap());
    assert_eq!(group.stream_statistics(go).unwrap().delivered, 1);
}
fn retire_reuse(
    group: &mut Receiver,
    frames: &Frames,
    owner: &Source,
    admissions: (
        openiec61850_server::multicast::SclMulticastSchemaAdmission,
        openiec61850_server::multicast::SclMulticastSchemaAdmission,
    ),
    keys: (&Id, &Id, &Connection, &Connection),
    ctx: OperationContext<'_>,
) -> Id {
    let (replacement, spare) = admissions;
    let (go, sv, connection, sv_connection) = keys;
    owner.retire();
    frames.queue.lock().unwrap().extend([
        frame(Profile::Goose, true),
        frame_with_counter(Profile::MulticastSampledValuesSignedRevision, true, 2),
    ]);
    let first = group
        .poll(
            ctx,
            |_, _| panic!("retired GOOSE"),
            |_, _| panic!("unexpected report"),
        )
        .unwrap();
    assert_eq!(first.newly_invalidated, 1);
    group
        .poll(
            ctx,
            |key, batch| {
                assert_eq!(key, sv);
                values(batch)
            },
            |_, _| panic!("unexpected report"),
        )
        .unwrap();
    assert_eq!(group.state(go).unwrap(), State::Invalidated);
    assert_eq!(group.admission(go).unwrap().projection().members(), 2);
    let installed = group.add_goose(connection, replacement, goose()).unwrap();
    assert_ne!(&installed, go);
    let full = group.usage();
    assert_eq!(full.inputs, 6);
    let quota = group
        .add_sample(sv_connection, spare, sample())
        .unwrap_err();
    assert!(matches!(
        quota.error,
        openiec61850_server::multicast::MulticastError::Configuration(
            "multicast aggregate retained quota"
        )
    ));
    assert_eq!(group.usage(), full);
    let old = group.remove_stream(go).unwrap();
    assert!(!old.source_is_current());
    assert_eq!(old.projection().members(), 2);
    assert_eq!(group.usage().inputs, 4);
    let duplicate = group
        .add_sample(sv_connection, quota.admission, sample())
        .unwrap_err();
    assert!(!matches!(
        duplicate.error,
        openiec61850_server::multicast::MulticastError::Configuration(
            "multicast aggregate retained quota"
        )
    ));
    assert_eq!(group.usage().inputs, 4);
    frames
        .queue
        .lock()
        .unwrap()
        .push_back(frame(Profile::Goose, true));
    group
        .poll(
            ctx,
            |key, batch| {
                assert_eq!(key, &installed);
                values(batch)
            },
            |_, _| panic!("unexpected report"),
        )
        .unwrap();
    assert_eq!(group.stream_statistics(&installed).unwrap().delivered, 1);
    let removed = group.remove_stream(&installed).unwrap();
    let renewed = group.add_goose(connection, removed, goose()).unwrap();
    assert_ne!(renewed, installed);
    assert!(group.remove_stream(&installed).is_err());
    assert!(group.admission(&installed).is_err());
    assert_eq!(group.state(&renewed).unwrap(), State::Active);
    assert_eq!(group.stream_statistics(sv).unwrap().delivered, 2);
    renewed
}
fn mixed(address: SocketAddr, ctx: OperationContext<'_>) -> (Id, Connection) {
    let go_source = source(Profile::Goose, Mode::Normal);
    let next_source = source(Profile::Goose, Mode::Normal);
    let sv_source = source(Profile::MulticastSampledValuesSignedRevision, Mode::Normal);
    let (mut go_client, control) = wire::client(address, ctx);
    let (mut sv_client, sv_control) = wire::client(address, ctx);
    let go_admission = observe(&go_source, &mut go_client, ctx);
    let replacement = observe(&next_source, &mut go_client, ctx);
    let duplicate = observe(&go_source, &mut go_client, ctx);
    let sv_admission = observe(&sv_source, &mut sv_client, ctx);
    let spare = observe(&sv_source, &mut sv_client, ctx);
    let frames = Arc::new(Frames::default());
    let mut group = Receiver::with_limits(
        Port(frames.clone()),
        SclMulticastGroupLimits {
            maximum_connections: 2,
            maximum_streams: 4,
            maximum_inputs: 6,
            ..SclMulticastGroupLimits::default()
        },
        ctx.now_ms(),
    )
    .unwrap();
    let go_connection = group.register_client(go_client).unwrap();
    let sv_connection = group.register_client(sv_client).unwrap();
    connection_quota(&mut group, address, ctx);
    let go = group
        .add_goose(&go_connection, go_admission, goose())
        .unwrap();
    let sv = group
        .add_sample(&sv_connection, sv_admission, sample())
        .unwrap();
    let refusal = group
        .add_goose(&go_connection, duplicate, goose())
        .unwrap_err();
    assert!(
        refusal
            .admission
            .matches_client(group.client(&go_connection).unwrap())
    );
    let token = CancellationToken::default();
    token.cancel();
    let clock = Fixed(ctx.now_ms());
    let stopped = OperationContext::new(ctx.deadline_ms(), &clock, &token);
    let go_reads = control.reads.load(Ordering::SeqCst);
    let sv_reads = sv_control.reads.load(Ordering::SeqCst);
    assert!(
        group
            .poll(
                stopped,
                |_, _| panic!("cancelled data"),
                |_, _| panic!("cancelled report")
            )
            .is_err()
    );
    assert_eq!(frames.reads.load(Ordering::SeqCst), 0);
    assert_eq!(control.reads.load(Ordering::SeqCst), go_reads);
    assert_eq!(sv_control.reads.load(Ordering::SeqCst), sv_reads);
    report_hold(&mut group, &frames, &control, &go, &sv, &go_connection, ctx);
    let renewed = retire_reuse(
        &mut group,
        &frames,
        &go_source,
        (replacement, spare),
        (&go, &sv, &go_connection, &sv_connection),
        ctx,
    );
    let released = group.release_client(&go_connection).unwrap();
    assert!(released.failure.is_none());
    assert!(released.pending_report.is_none());
    assert_eq!(group.state(&renewed).unwrap(), State::Invalidated);
    let re_registered = group.register_client(released.client).unwrap();
    assert_ne!(re_registered, go_connection);
    assert!(group.release_client(&go_connection).is_err());
    let mut released = group.release_client(&re_registered).unwrap();
    released.client.blocking().close(ctx).unwrap();
    release_report(&mut group, &sv_connection, &sv_control, &frames, ctx);
    group.remove_stream(&renewed).unwrap();
    assert!(group.remove_stream(&renewed).is_err());
    (go, go_connection)
}
struct Fixed(u64);
impl MonotonicClock for Fixed {
    fn now_ms(&self) -> u64 {
        self.0
    }
}
fn loss(
    address: SocketAddr,
    foreign_stream: &Id,
    foreign_connection: &Connection,
    ctx: OperationContext<'_>,
) {
    let (mut peer, isolated) = spawn_peer();
    let go_source = source(Profile::Goose, Mode::Normal);
    let sv_source = source(Profile::MulticastSampledValuesSignedRevision, Mode::Normal);
    let (mut go_client, _) = wire::client(isolated, ctx);
    let (mut sv_client, _) = wire::client(address, ctx);
    let go_admission = observe(&go_source, &mut go_client, ctx);
    let sv_admission = observe(&sv_source, &mut sv_client, ctx);
    let frames = Arc::new(Frames::default());
    let mut group = Receiver::new(Port(frames.clone()), 2, 2, 1522, ctx.now_ms()).unwrap();
    let go_connection = group.register_client(go_client).unwrap();
    let sv_connection = group.register_client(sv_client).unwrap();
    let go = group
        .add_goose(&go_connection, go_admission, goose())
        .unwrap();
    let sv = group
        .add_sample(&sv_connection, sv_admission, sample())
        .unwrap();
    assert!(group.state(foreign_stream).is_err());
    assert!(group.client(foreign_connection).is_err());
    peer.0.kill().unwrap();
    assert!(!peer.0.wait().unwrap().success());
    frames.queue.lock().unwrap().extend([
        frame(Profile::Goose, true),
        frame(Profile::MulticastSampledValuesSignedRevision, true),
    ]);
    let first = group
        .poll(
            ctx,
            |_, _| panic!("failed GOOSE source"),
            |_, _| panic!("unexpected report"),
        )
        .unwrap();
    assert_eq!(first.newly_invalidated, 1);
    assert_eq!(first.active_streams, 1);
    group
        .poll(
            ctx,
            |key, batch| {
                assert_eq!(key, &sv);
                values(batch)
            },
            |_, _| panic!("unexpected report"),
        )
        .unwrap();
    assert_eq!(group.stream_statistics(&sv).unwrap().delivered, 1);
    assert!(group.connection_failure(&go_connection).unwrap().is_some());
    assert!(group.connection_failure(&sv_connection).unwrap().is_none());
    assert!(go_source.is_current());
    assert_eq!(group.state(&go).unwrap(), State::Invalidated);
    let failed = group.release_client(&go_connection).unwrap();
    assert!(failed.failure.is_some());
    let mut healthy = group.release_client(&sv_connection).unwrap();
    healthy.client.blocking().close(ctx).unwrap();
    let before = frames.reads.load(Ordering::SeqCst);
    let empty = group
        .poll(
            ctx,
            |_, _| panic!("released stream"),
            |_, _| panic!("released report"),
        )
        .unwrap();
    assert!(!empty.received);
    assert_eq!(frames.reads.load(Ordering::SeqCst), before);
}
pub(super) fn exercise(address: SocketAddr, ctx: OperationContext<'_>) {
    let (stream, connection) = mixed(address, ctx);
    loss(address, &stream, &connection, ctx);
    expiry_gate(address, ctx);
    paused_context_cancellation(address, ctx);
    println!(
        "MULTICAST GROUP PASS mixed=1 retirement=1 eof=1 stale_stream=2 stale_connection=1 report_injected=2 aggregate_quota=1 expiry_gate=2 all_paused_io=1 no_active_io=1"
    );
}

fn connection_quota(group: &mut Receiver, address: SocketAddr, ctx: OperationContext<'_>) {
    let (client, _) = wire::client(address, ctx);
    let mut refused = group.register_client(client).unwrap_err();
    assert_eq!(refused.diagnostic.reason, super::R::Quota);
    assert_eq!(
        refused.client.state(),
        openiec61850_mms::client::MmsClientState::Ready
    );
    refused.client.blocking().close(ctx).unwrap();
}

fn release_report(
    group: &mut Receiver,
    connection: &Connection,
    control: &wire::Control,
    frames: &Frames,
    ctx: OperationContext<'_>,
) {
    let (packet, expected) = wire::report();
    control.incoming.lock().unwrap().extend(packet);
    for _ in 0..100 {
        group
            .poll(
                ctx,
                |_, _| panic!("no Ethernet frames queued"),
                |key, report| {
                    assert_eq!(key, connection);
                    assert_eq!(report.encoded(), expected);
                    false
                },
            )
            .unwrap();
        if group.connection_paused(connection).unwrap() {
            break;
        }
    }
    assert!(
        group.connection_paused(connection).unwrap(),
        "failure={:?} state={:?} injected_remaining={}",
        group.connection_failure(connection).unwrap(),
        group.client(connection).unwrap().state(),
        control.incoming.lock().unwrap().len()
    );
    let reads = frames.reads.load(Ordering::SeqCst);
    group
        .poll(ctx, |_, _| panic!("paused data"), |_, _| false)
        .unwrap();
    assert_eq!(frames.reads.load(Ordering::SeqCst), reads);
    let mut released = group.release_client(connection).unwrap();
    assert!(released.failure.is_none());
    assert_eq!(
        released.pending_report.as_ref().unwrap().encoded(),
        expected
    );
    released.client.blocking().close(ctx).unwrap();
}

struct Ahead<'a>(OperationContext<'a>);
impl MonotonicClock for Ahead<'_> {
    fn now_ms(&self) -> u64 {
        self.0.now_ms() + 2000
    }
}
fn expiry_gate(address: SocketAddr, ctx: OperationContext<'_>) {
    let owner = source(Profile::Goose, Mode::Normal);
    let (mut client, _) = wire::client(address, ctx);
    let admission = observe(&owner, &mut client, ctx);
    let frames = Arc::new(Frames::default());
    let mut group = Receiver::new(Port(frames.clone()), 1, 1, 1522, ctx.now_ms()).unwrap();
    let connection = group.register_client(client).unwrap();
    let key = group.add_goose(&connection, admission, goose()).unwrap();
    frames
        .queue
        .lock()
        .unwrap()
        .push_back(frame(Profile::Goose, true));
    group
        .poll(
            ctx,
            |_, batch| values(batch),
            |_, _| panic!("unexpected report"),
        )
        .unwrap();
    frames
        .queue
        .lock()
        .unwrap()
        .push_back(frame_with_counter(Profile::Goose, true, 1));
    let reads = frames.reads.load(Ordering::SeqCst);
    let clock = Ahead(ctx);
    let later = OperationContext::new(
        ctx.deadline_ms(),
        &clock,
        &openiec61850_platform::NeverCancel,
    );
    let result = group
        .poll(
            later,
            |_, batch| {
                assert!(matches!(
                    batch,
                    openiec61850_server::multicast::SclMulticastDelivery::Expired
                ));
                owner.retire();
                true
            },
            |_, _| panic!("unexpected report"),
        )
        .unwrap();
    assert!(!result.received);
    assert_eq!(result.active_streams, 0);
    assert_eq!(frames.reads.load(Ordering::SeqCst), reads);
    assert_eq!(frames.queue.lock().unwrap().len(), 1);
    assert_eq!(group.stream_statistics(&key).unwrap().expired, 1);
    let mut released = group.release_client(&connection).unwrap();
    released.client.blocking().close(later).unwrap();
    single_expiry_gate(address, ctx);
}
fn single_expiry_gate(address: SocketAddr, ctx: OperationContext<'_>) {
    let owner = source(Profile::Goose, Mode::Normal);
    let (mut client, _) = wire::client(address, ctx);
    let admission = observe(&owner, &mut client, ctx);
    let frames = Arc::new(Frames::default());
    let mut stream = admission
        .into_goose_stream(&client, Port(frames.clone()), goose(), ctx.now_ms())
        .unwrap();
    frames
        .queue
        .lock()
        .unwrap()
        .push_back(frame(Profile::Goose, true));
    stream.poll(&mut client, ctx, values).unwrap();
    frames
        .queue
        .lock()
        .unwrap()
        .push_back(frame_with_counter(Profile::Goose, true, 1));
    let reads = frames.reads.load(Ordering::SeqCst);
    let clock = Ahead(ctx);
    let later = OperationContext::new(
        ctx.deadline_ms(),
        &clock,
        &openiec61850_platform::NeverCancel,
    );
    assert!(
        stream
            .poll(&mut client, later, |batch| {
                assert!(matches!(
                    batch,
                    openiec61850_server::multicast::SclMulticastDelivery::Expired
                ));
                owner.retire();
                true
            })
            .is_err()
    );
    assert_eq!(frames.reads.load(Ordering::SeqCst), reads);
    assert_eq!(frames.queue.lock().unwrap().len(), 1);
    assert_eq!(stream.statistics().expired, 1);
    client.blocking().close(later).unwrap();
}

// An original client token must still be checked while a refused report suppresses its I/O.
fn paused_context_cancellation(address: SocketAddr, ctx: OperationContext<'_>) {
    let gs = source(Profile::Goose, Mode::Normal);
    let ss = source(Profile::MulticastSampledValuesSignedRevision, Mode::Normal);
    let (mut gc, control) = wire::client(address, ctx);
    let (mut sc, _) = wire::client(address, ctx);
    let ga = observe(&gs, &mut gc, ctx);
    let sa = observe(&ss, &mut sc, ctx);
    let frames = Arc::new(Frames::default());
    let mut group = Receiver::new(Port(frames.clone()), 2, 2, 1522, ctx.now_ms()).unwrap();
    let gk = group.register_client(gc).unwrap();
    let sk = group.register_client(sc).unwrap();
    let gi = group.add_goose(&gk, ga, goose()).unwrap();
    let si = group.add_sample(&sk, sa, sample()).unwrap();
    let (packet, expected) = wire::report();
    control.incoming.lock().unwrap().extend(packet);
    for _ in 0..100 {
        group
            .poll(
                ctx,
                |_, _| panic!("no data queued"),
                |key, report| {
                    assert_eq!(key, &gk);
                    assert_eq!(report.encoded(), expected);
                    false
                },
            )
            .unwrap();
        if group.connection_paused(&gk).unwrap() {
            break;
        }
    }
    assert!(group.connection_paused(&gk).unwrap());
    let reads = control.reads.load(Ordering::SeqCst);
    let token = CancellationToken::default();
    token.cancel();
    // Separate context domain/token selected per connection, not the shared frame context.
    let clock = Ahead(ctx);
    let stopped = OperationContext::new(u64::MAX, &clock, &token);
    frames
        .queue
        .lock()
        .unwrap()
        .push_back(frame(Profile::MulticastSampledValuesSignedRevision, true));
    let result = group
        .poll_with_contexts(
            ctx,
            |key| Ok(if key == &gk { stopped } else { ctx }),
            |key, batch| {
                assert_eq!(key, &si);
                values(batch)
            },
            |_, _| panic!("cancelled report must not retry"),
        )
        .unwrap();
    assert_eq!(result.active_streams, 1);
    assert_eq!(group.state(&gi).unwrap(), State::Invalidated);
    assert_eq!(control.reads.load(Ordering::SeqCst), reads);
    let failure = group.take_connection_failure(&gk).unwrap().unwrap();
    assert!(matches!(
        failure,
        openiec61850_mms::client::MmsClientError::Stopped(
            openiec61850_platform::OperationStop::Cancelled
        )
    ));
    assert!(group.take_connection_failure(&gk).unwrap().is_none());
    let released = group.release_client(&gk).unwrap();
    assert!(released.failure.is_none());
    assert_eq!(released.pending_report.unwrap().encoded(), expected);
    let mut released = group.release_client(&sk).unwrap();
    released.client.blocking().close(ctx).unwrap();
    println!("MULTICAST GROUP CONTEXT PASS paused_cancel=1 isolated=1 report_preserved=1");
}
