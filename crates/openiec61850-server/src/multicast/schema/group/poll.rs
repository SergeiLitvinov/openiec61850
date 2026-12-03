//! Bounded connection progress and isolated report/source backpressure.
use super::super::application::{SclMulticastDelivery, project_delivery};
use super::{
    ByteStream, D, EthernetPort, SclMulticastConnectionId, SclMulticastGroup, SclMulticastStreamId,
    same_connection, unknown,
};
use openiec61850_ethernet::runtime::{Delivery, EthernetRuntimeHandler, RuntimeError};
use openiec61850_mms::{
    client::{MmsClientError, MmsClientEvent},
    variable_access::information_report::OwnedInformationReport,
};
use openiec61850_platform::{OperationContext, OperationStop};
/// Group-level failures. Individual idle MMS errors remain associated with their original
/// connection and do not stop unrelated healthy streams.
#[derive(Debug)]
pub enum SclMulticastGroupError<P> {
    /// Caller cancellation/deadline before the next unit of work.
    Stopped(OperationStop),
    /// Global runtime clock/control failure.
    Runtime(RuntimeError),
    /// Shared Ethernet port failure; no automatic retry is performed.
    Port(P),
}
/// Snapshot of one group turn, not a remote freshness or delivery-continuity proof.
#[derive(Clone, Copy, Debug, Default)]
pub struct SclMulticastGroupPoll {
    /// One complete frame was consumed by the existing runtime.
    pub received: bool,
    /// Applicable installed streams after this turn's pruning.
    pub active_streams: usize,
    /// Installations newly marked invalid in this turn; history remains retained.
    pub newly_invalidated: usize,
    /// Registered connections whose report callback refused a retained report.
    pub paused_connections: usize,
}
impl<S: ByteStream, P: EthernetPort> SclMulticastGroup<S, P> {
    /// Whether a bounded report is retained because its callback refused delivery.
    /// # Errors
    /// Foreign, released or unknown connection identity.
    pub fn connection_paused(&self, key: &SclMulticastConnectionId) -> Result<bool, D> {
        Ok(self.connection(key).ok_or_else(unknown)?.paused)
    }
    fn advance_connections<'a>(
        &mut self,
        context: OperationContext<'_>,
        contexts: &mut impl FnMut(
            &SclMulticastConnectionId,
        ) -> Result<OperationContext<'a>, MmsClientError<S::Error>>,
        reports: &mut impl FnMut(&SclMulticastConnectionId, &OwnedInformationReport) -> bool,
    ) -> Result<(), OperationStop> {
        for index in 0..self.connections.len() {
            context.checkpoint()?;
            let Some(connection) = self.connections[index].as_ref() else {
                continue;
            };
            if !self.entries.iter().flatten().any(|entry| {
                same_connection(&entry.connection, &connection.key) && self.entry_active(entry)
            }) {
                continue;
            }
            let connection = self.connections[index]
                .as_mut()
                .expect("checked registered connection");
            let selected = contexts(&connection.key).and_then(|selected| {
                selected
                    .checkpoint()
                    .map(|()| selected)
                    .map_err(MmsClientError::Stopped)
            });
            let selected = match selected {
                Ok(selected) => selected,
                Err(error) => {
                    connection.usable = false;
                    connection.failure = Some(error);
                    connection.client.disconnect();
                    continue;
                }
            };
            connection.paused = false;
            if let Some(report) = &connection.pending_report {
                if !reports(&connection.key, report) {
                    connection.paused = true;
                    continue;
                }
                connection.pending_report = None;
            }
            context.checkpoint()?;
            // A report callback may have retired the final source on this association.
            if !self.entries.iter().flatten().any(|entry| {
                entry.active
                    && entry.admission.source_is_current()
                    && same_connection(&entry.connection, &connection.key)
            }) {
                continue;
            }
            match connection.client.poll(selected, selected.now_ms()) {
                Ok(MmsClientEvent::WouldBlock | MmsClientEvent::Progress) => {}
                Ok(MmsClientEvent::InformationReport(report)) => {
                    if !reports(&connection.key, &report) {
                        connection.pending_report = Some(report);
                        connection.paused = true;
                    }
                }
                Err(error) => {
                    connection.usable = false;
                    connection.failure = Some(error);
                }
                Ok(_) => {
                    connection.usable = false;
                    connection.failure = Some(MmsClientError::NotReady(connection.client.state()));
                }
            }
        }
        Ok(())
    }
    /// Poll each applicable owned idle MMS association at most once, then receive at most one
    /// Ethernet frame. An MMS failure invalidates only that connection's streams. Reports have
    /// independent bounded backpressure: a refused report pauses its connection's data, while
    /// other connections keep progressing. Frames for paused streams are not queued/replayed.
    /// Retired/dropped sources and unavailable clients are pruned before Ethernet reads and
    /// checked again at callback admission. One callback admitted before concurrent retirement
    /// may finish. No port reads occur when no active stream remains. Slot IDs are opaque and
    /// must not be replaced with runtime numeric indices. Global and per-stream counters differ.
    /// Pre-work stop/backwards time performs no I/O; later stop preserves already accepted work.
    /// # Errors
    /// Shared port, global clock or caller stop. Use connection_failure for isolated MMS errors.
    pub fn poll(
        &mut self,
        context: OperationContext<'_>,
        mut deliver: impl FnMut(&SclMulticastStreamId, SclMulticastDelivery<'_>) -> bool,
        mut reports: impl FnMut(&SclMulticastConnectionId, &OwnedInformationReport) -> bool,
    ) -> Result<SclMulticastGroupPoll, SclMulticastGroupError<P::Error>> {
        self.poll_with_contexts(context, |_| Ok(context), &mut deliver, &mut reports)
    }
    /// Poll with one global frame/turn context and independent original-client contexts. The
    /// selector is called before report retry or MMS I/O on each applicable connection. It must
    /// preserve that client's monotonic clock domain and cancellation/deadline policy. Selector
    /// refusal/stop invalidates only that connection, closes its transport and retains any
    /// undelivered report for release. Global stop still performs no subsequent work. No clock
    /// conversion, replay or implicit context fallback occurs.
    /// # Errors
    /// Shared port/global clock/turn stop; isolated context/MMS failures are retained per client.
    pub fn poll_with_contexts<'a>(
        &mut self,
        context: OperationContext<'_>,
        mut contexts: impl FnMut(
            &SclMulticastConnectionId,
        ) -> Result<OperationContext<'a>, MmsClientError<S::Error>>,
        mut deliver: impl FnMut(&SclMulticastStreamId, SclMulticastDelivery<'_>) -> bool,
        mut reports: impl FnMut(&SclMulticastConnectionId, &OwnedInformationReport) -> bool,
    ) -> Result<SclMulticastGroupPoll, SclMulticastGroupError<P::Error>> {
        context
            .checkpoint()
            .map_err(SclMulticastGroupError::Stopped)?;
        let now = context.now_ms();
        if now < self.last_now {
            return Err(SclMulticastGroupError::Runtime(RuntimeError::Clock));
        }
        self.last_now = now;
        let before = self
            .entries
            .iter()
            .flatten()
            .filter(|entry| entry.active)
            .count();
        for entry in self.entries.iter_mut().flatten() {
            entry.projection_error = None;
        }
        self.prune();
        self.advance_connections(context, &mut contexts, &mut reports)
            .map_err(SclMulticastGroupError::Stopped)?;
        self.prune();
        context
            .checkpoint()
            .map_err(SclMulticastGroupError::Stopped)?;
        let mut received = false;
        if self.entries.iter().flatten().any(|entry| entry.active) {
            let entries = &mut self.entries;
            let connections = &self.connections;
            let routes = &self.routes;
            let mut handler = GroupDispatch {
                entries,
                connections,
                routes,
                deliver: &mut deliver,
            };
            received = self
                .runtime
                .poll_with_handler(context, now, &mut handler)
                .map_err(SclMulticastGroupError::Port)?
                .map_err(SclMulticastGroupError::Runtime)?;
        }
        self.prune();
        let active_streams = self
            .entries
            .iter()
            .flatten()
            .filter(|entry| entry.active)
            .count();
        Ok(SclMulticastGroupPoll {
            received,
            active_streams,
            newly_invalidated: before.saturating_sub(active_streams),
            paused_connections: self
                .connections
                .iter()
                .flatten()
                .filter(|c| c.paused)
                .count(),
        })
    }
}

fn dispatch<S: ByteStream>(
    entries: &mut [Option<super::Entry>],
    connections: &[Option<super::Connection<S>>],
    routes: &[Option<SclMulticastStreamId>],
    slot: usize,
    delivery: Delivery<'_>,
    deliver: &mut impl FnMut(&SclMulticastStreamId, SclMulticastDelivery<'_>) -> bool,
) -> bool {
    let Some(key) = routes.get(slot).and_then(Option::as_ref) else {
        return false;
    };
    let Some(entry) = entries.get_mut(key.index).and_then(Option::as_mut) else {
        return false;
    };
    if &entry.key != key {
        return false;
    }
    let Some(connection) = connections
        .get(entry.connection.index)
        .and_then(Option::as_ref)
        .filter(|connection| same_connection(&connection.key, &entry.connection))
    else {
        entry.active = false;
        return false;
    };
    if !entry.active
        || !entry.admission.source_is_current()
        || !connection.usable
        || connection.client.has_suspended_control()
        || !entry.admission.matches_client(&connection.client)
    {
        entry.active = false;
        return false;
    }
    if connection.paused {
        entry.counters.backpressure = entry.counters.backpressure.saturating_add(1);
        return false;
    }
    let expiry = matches!(delivery, Delivery::Expired);
    match project_delivery(
        &entry.admission,
        entry.sample.as_ref(),
        delivery,
        &mut |batch| deliver(&entry.key, batch),
    ) {
        Ok(true) => {
            if expiry {
                entry.counters.expired = entry.counters.expired.saturating_add(1);
            } else {
                entry.counters.delivered = entry.counters.delivered.saturating_add(1);
            }
            true
        }
        Ok(false) => {
            entry.counters.backpressure = entry.counters.backpressure.saturating_add(1);
            false
        }
        Err(error) => {
            entry.counters.schema_rejected = entry.counters.schema_rejected.saturating_add(1);
            entry.counters.backpressure = entry.counters.backpressure.saturating_add(1);
            entry.projection_error = Some(error);
            false
        }
    }
}

struct GroupDispatch<'a, S: ByteStream, F> {
    entries: &'a mut [Option<super::Entry>],
    connections: &'a [Option<super::Connection<S>>],
    routes: &'a [Option<SclMulticastStreamId>],
    deliver: &'a mut F,
}
impl<S: ByteStream, F: FnMut(&SclMulticastStreamId, SclMulticastDelivery<'_>) -> bool>
    EthernetRuntimeHandler for GroupDispatch<'_, S, F>
{
    fn deliver(&mut self, index: usize, delivery: Delivery<'_>) -> bool {
        dispatch(
            self.entries,
            self.connections,
            self.routes,
            index,
            delivery,
            &mut *self.deliver,
        )
    }
    fn permit_receive(&mut self) -> bool {
        self.entries.iter().flatten().any(|entry| {
            entry.active
                && entry.admission.source_is_current()
                && self
                    .connections
                    .get(entry.connection.index)
                    .and_then(Option::as_ref)
                    .is_some_and(|connection| {
                        same_connection(&connection.key, &entry.connection)
                            && connection.usable
                            && !connection.paused
                            && !connection.client.has_suspended_control()
                            && entry.admission.matches_client(&connection.client)
                    })
        })
    }
}
