//! Opt-in public-wire tests; run through tests/interop/run-settings-peer-test.py.
#![cfg(feature = "std")]
use openiec61850_mms::{
    caller_ied::settings::{
        CallerSettingEngineeringBinding, CallerSettingEngineeringEvidence,
        CallerSettingEngineeringGuard, CallerSettingGroupPhase,
    },
    data::Data,
    data_reference::DataReference,
    ied::{
        DataSelection, IedClient, IedClientConfig, IedError,
        asynchronous::{IedWake, SettingGroupEditConfig, SettingMetadataSnapshotLimits},
        settings::{SettingGroupCommand, SettingGroupReference},
    },
    runner::OwnedData,
};
use openiec61850_platform::{
    ByteStream, MonotonicClock, NeverCancel, OperationContext, PeerMetadata, ReceiveStatus,
    ShutdownStatus, StdTcpStream, SystemMonotonicClock, TransmitStatus,
};
use std::{
    cell::Cell,
    future::Future,
    net::SocketAddr,
    rc::Rc,
    task::{Context, Poll, Waker},
    time::Duration,
};

/// Fixture model is immutable; version sampling is not a production engineering lock.
struct FixtureLease;
impl CallerSettingEngineeringGuard for FixtureLease {
    fn evidence(&self) -> Option<CallerSettingEngineeringEvidence> {
        Some(CallerSettingEngineeringEvidence {
            association_epoch: 1,
            model_version: 1,
        })
    }
}
#[derive(Default)]
struct TickWake {
    arms: usize,
    disarms: usize,
}
impl<S: ByteStream> IedWake<S> for TickWake {
    fn arm(&mut self, _: Option<&S>, _: &Waker, _: u64) {
        self.arms += 1;
    }
    fn disarm(&mut self) {
        self.disarms += 1;
    }
}
/// This test driver owns the timer: bounded 1 ms ticks even without socket readiness.
fn finish<T>(future: impl Future<Output = T>) -> T {
    let mut future = Box::pin(future);
    loop {
        if let Poll::Ready(result) = future
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
        {
            return result;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}
struct ReplyLoss {
    stream: StdTcpStream,
    armed: Rc<Cell<bool>>,
    drained: Rc<Cell<bool>>,
    packet: [u8; 8192],
    received: usize,
    required: usize,
}
impl ByteStream for ReplyLoss {
    type Error = <StdTcpStream as ByteStream>::Error;
    fn peer_metadata(&self) -> PeerMetadata {
        self.stream.peer_metadata()
    }
    fn receive(&mut self, output: &mut [u8]) -> Result<ReceiveStatus, Self::Error> {
        if !self.armed.get() {
            return self.stream.receive(output);
        }
        match self
            .stream
            .receive(&mut self.packet[self.received..self.required])?
        {
            ReceiveStatus::Data(count) => {
                self.received += count;
                if self.received == 4 && self.required == 4 {
                    assert_eq!(&self.packet[..2], &[3, 0]);
                    self.required =
                        usize::from(u16::from_be_bytes([self.packet[2], self.packet[3]]));
                    assert!((8..=self.packet.len()).contains(&self.required));
                }
                if self.received == self.required {
                    self.drained.set(true);
                    Ok(ReceiveStatus::EndOfStream)
                } else {
                    Ok(ReceiveStatus::WouldBlock)
                }
            }
            ReceiveStatus::WouldBlock => Ok(ReceiveStatus::WouldBlock),
            ReceiveStatus::EndOfStream => panic!("peer closed before its reply was withheld"),
        }
    }
    fn transmit(&mut self, input: &[u8]) -> Result<TransmitStatus, Self::Error> {
        self.stream.transmit(input)
    }
    fn shutdown_write(&mut self) -> Result<(), Self::Error> {
        self.stream.shutdown_write()
    }
    fn poll_shutdown_write(&mut self) -> Result<ShutdownStatus, Self::Error> {
        self.stream.poll_shutdown_write()
    }
}
fn reference(name: &str, fc: &str) -> DataReference {
    DataReference::parse(name, fc.parse().unwrap(), 129).unwrap()
}
fn connect(address: SocketAddr, context: OperationContext<'_>) -> IedClient<StdTcpStream> {
    IedClient::connect_unsecured_blocking(address, IedClientConfig::default(), context).unwrap()
}
fn takeover(
    address: SocketAddr,
    context: OperationContext<'_>,
    sgcb: &SettingGroupReference,
) -> IedClient<StdTcpStream> {
    std::thread::sleep(Duration::from_millis(1300));
    let mut owner = connect(address, context);
    let mut wake = TickWake::default();
    finish(owner.asynchronous(&mut wake).command_setting_group(
        sgcb,
        SettingGroupCommand::SelectEdit(1),
        context,
    ))
    .unwrap();
    owner
}
#[path = "owned_settings_peer/aggregate.rs"]
mod aggregate;

#[test]
#[ignore = "Requires the pinned disposable loopback SGCB peer"]
#[allow(
    clippy::too_many_lines,
    reason = "Independent async edit/expiry/lost-ACK and post-reconnect outcome matrix"
)]
fn pinned_upstream_owned_settings() {
    let address: SocketAddr = std::env::var("OPENIEC61850_SETTINGS_PEER")
        .unwrap()
        .parse()
        .unwrap();
    assert!(address.ip().is_loopback());
    let mode = std::env::var("OPENIEC61850_OWNED_SETTINGS_MODE").unwrap();
    assert!(matches!(
        mode.as_str(),
        "confirm"
            | "release"
            | "deny-select"
            | "expire-stage"
            | "expire-confirm"
            | "drop-stage"
            | "lost-confirm-ack"
            | "lost-release-ack"
            | "aggregate-confirm"
            | "aggregate-release"
            | "aggregate-all-denied"
            | "takeover-stage"
            | "takeover-confirm"
            | "takeover-release"
    ));
    let clock = SystemMonotonicClock::default();
    let cancel = NeverCancel;
    let context =
        OperationContext::new(clock.now_ms().checked_add(10_000).unwrap(), &clock, &cancel);
    if mode.starts_with("aggregate-") {
        aggregate::exercise(address, context, &mode);
        return;
    }
    let armed = Rc::new(Cell::new(false));
    let drained = Rc::new(Cell::new(false));
    let stream = ReplyLoss {
        stream: StdTcpStream::connect(address, context).unwrap(),
        armed: armed.clone(),
        drained: drained.clone(),
        packet: [0; 8192],
        received: 0,
        required: 4,
    };
    let mut client = IedClient::from_stream(stream, IedClientConfig::default(), context).unwrap();
    let mut wake = TickWake::default();
    let lease = FixtureLease;
    let binding = CallerSettingEngineeringBinding::new(&lease, lease.evidence().unwrap());
    let sgcb = SettingGroupReference::parse("PeerLD0/LLN0.SGCB").unwrap();
    let committed = reference("PeerLD0/LLN0.Setting.setVal", "SG");
    let editing = reference("PeerLD0/LLN0.Setting.setVal", "SE");
    let mut receipt = None;
    let mut new_owner = None;
    let outcome = {
        let mut adapter = client.asynchronous(&mut wake);
        finish(async {
            adapter.associate(context).await?;
            let initial = adapter.read_setting_group(&sgcb, true, context).await?;
            assert_eq!((initial.active_group, initial.edit_group), (2, 0));
            let mut config = SettingGroupEditConfig::new(sgcb.clone(), 1, 1);
            config.reservation_status = true;
            let mut edit = adapter
                .setting_group_edit(config, binding, &mut receipt, context)
                .await?;
            {
                let mut snapshot = edit
                    .metadata_snapshot(
                        &[committed.clone(), editing.clone()],
                        SettingMetadataSnapshotLimits {
                            max_entries: 2,
                            max_retained_bytes: 256,
                        },
                        1,
                    )
                    .await?;
                assert_eq!(
                    snapshot
                        .read(&DataSelection::new(committed.clone()))
                        .await?,
                    OwnedData::Integer(22)
                );
                assert_eq!(
                    snapshot.read(&DataSelection::new(editing.clone())).await?,
                    OwnedData::Integer(11)
                );
                if mode == "expire-stage" {
                    std::thread::sleep(Duration::from_millis(1300));
                }
                if mode == "takeover-stage" {
                    new_owner = Some(takeover(address, context, &sgcb));
                }
                snapshot
                    .stage(&DataSelection::new(editing.clone()), Data::Integer(33))
                    .await?;
            }
            if mode == "drop-stage" {
                return Ok(());
            }
            if mode == "expire-confirm" {
                std::thread::sleep(Duration::from_millis(1300));
            }
            if matches!(mode.as_str(), "takeover-confirm" | "takeover-release") {
                new_owner = Some(takeover(address, context, &sgcb));
            }
            if mode.starts_with("lost-") {
                armed.set(true);
            }
            if matches!(
                mode.as_str(),
                "confirm" | "expire-confirm" | "lost-confirm-ack" | "takeover-confirm"
            ) {
                edit.confirm().await?;
            }
            if edit.recovery().phase != CallerSettingGroupPhase::Complete {
                edit.release(context).await?;
            }
            Ok::<_, IedError<<ReplyLoss as ByteStream>::Error>>(())
        })
    };
    let state = receipt.unwrap();
    let confirmed = mode == "confirm";
    if matches!(mode.as_str(), "confirm" | "release") {
        outcome.unwrap();
        assert_eq!(state.phase, CallerSettingGroupPhase::Complete);
        assert_eq!(state.confirmed, confirmed);
    } else {
        if mode != "drop-stage" {
            assert!(outcome.is_err(), "{mode}: expected refusal or lost reply");
        }
        assert_eq!(state.phase, CallerSettingGroupPhase::Failed);
        assert!(state.selection_possible);
        assert!(!state.confirmed);
        assert_eq!(state.pending, None);
        assert_eq!(state.writes_admitted, usize::from(mode != "deny-select"));
        if mode.starts_with("lost-") {
            assert!(drained.get());
        }
    }
    assert!(wake.arms > 0 && wake.disarms > 0);
    client.disconnect();
    if let Some(mut owner) = new_owner {
        let mut wake = TickWake::default();
        let mut adapter = owner.asynchronous(&mut wake);
        let status = finish(adapter.read_setting_group(&sgcb, true, context)).unwrap();
        assert_eq!(
            (status.active_group, status.edit_group),
            (2, 1),
            "Matching EditSG is not ownership; old owner Drop must not release the new selection"
        );
        finish(adapter.command_setting_group(&sgcb, SettingGroupCommand::CancelEdit, context))
            .unwrap();
        finish(adapter.close(context)).unwrap();
    }
    // New association reconciles outcomes, without replaying the original mutation.
    let mut observer = connect(address, context);
    let mut wake = TickWake::default();
    let mut adapter = observer.asynchronous(&mut wake);
    finish(async {
        let status = adapter.read_setting_group(&sgcb, true, context).await?;
        assert_eq!(
            status.active_group, 2,
            "Confirm or Release must not activate"
        );
        assert_eq!(status.edit_group, 0);
        assert_eq!(
            adapter.read_value(&committed, context).await?,
            OwnedData::Integer(22)
        );
        adapter
            .command_setting_group(&sgcb, SettingGroupCommand::Activate(1), context)
            .await?;
        assert_eq!(
            adapter.read_value(&committed, context).await?,
            OwnedData::Integer(if confirmed || mode == "lost-confirm-ack" {
                33
            } else {
                11
            })
        );
        adapter.close(context).await
    })
    .unwrap();
    println!(
        "OWNED SGCB {mode}: phase={:?}, writes={}, confirmed={}, peer reconciliation passed",
        state.phase, state.writes_admitted, state.confirmed
    );
}
