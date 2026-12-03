//! Owned multi-source receive over the same Ethernet runtime and typed validator.
use super::application::{SclGooseStreamOptions, SclMulticastStreamState, SclSampleStreamOptions};
use super::{D, R, SclMulticastSchemaAdmission, Shared, Stage};
use crate::multicast::{ControlBlockKind, MulticastError, SampleValueProjection};
use alloc::{boxed::Box, vec, vec::Vec};
use openiec61850_ethernet::runtime::{EthernetRuntime, Statistics};
use openiec61850_mms::{
    client::{MmsClientError, MmsClientState},
    ied::IedClient,
    variable_access::information_report::OwnedInformationReport,
};
use openiec61850_platform::{ByteStream, EthernetPort};
mod limits;
pub use limits::{SclMulticastGroupLimits, SclMulticastGroupUsage};
mod poll;
pub use poll::{SclMulticastGroupError, SclMulticastGroupPoll};
/// Opaque connection identity, valid only in its owning group. Cloning never grants new authority.
#[derive(Clone, Debug)]
pub struct SclMulticastConnectionId {
    index: usize,
    identity: Shared<()>,
}
/// Opaque installed-stream identity. Removed/reused registry slots never revive an old handle.
#[derive(Clone, Debug)]
pub struct SclMulticastStreamId {
    index: usize,
    identity: Shared<()>,
}
impl PartialEq for SclMulticastConnectionId {
    fn eq(&self, other: &Self) -> bool {
        same_connection(self, other)
    }
}
impl Eq for SclMulticastConnectionId {}
impl PartialEq for SclMulticastStreamId {
    fn eq(&self, other: &Self) -> bool {
        self.index == other.index && Shared::ptr_eq(&self.identity, &other.identity)
    }
}
impl Eq for SclMulticastStreamId {}
/// Failed client transfer returns the untouched owned client; no hidden disconnect or I/O.
pub struct SclMulticastConnectionRefusal<S: ByteStream> {
    /// Original client, available for explicit recovery/cleanup.
    pub client: IedClient<S>,
    /// Exact local admission refusal.
    pub diagnostic: D,
}
impl<S: ByteStream> core::fmt::Debug for SclMulticastConnectionRefusal<S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SclMulticastConnectionRefusal")
            .field("diagnostic", &self.diagnostic)
            .finish_non_exhaustive()
    }
}
/// Failed stream installation returns its unconsumed historical admission. Existing sources,
/// connections, subscriber counters and handles are unchanged; no I/O is performed.
pub struct SclMulticastStreamRefusal {
    /// Original admission, never recreated from caller metadata.
    pub admission: SclMulticastSchemaAdmission,
    /// Local configuration/capacity/source/association refusal.
    pub error: MulticastError,
    /// Stable typed refusal, boxed to keep the error/result stack bounded.
    pub diagnostic: Box<D>,
}
impl core::fmt::Debug for SclMulticastStreamRefusal {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SclMulticastStreamRefusal")
            .field("error", &self.error)
            .finish_non_exhaustive()
    }
}
/// Explicit release restores original client ownership and retains undelivered report/failure.
pub struct SclMulticastReleasedConnection<S: ByteStream> {
    /// Original client; no close, reconnect or replay was attempted.
    pub client: IedClient<S>,
    /// A refused unsolicited report, if one was retained at release.
    pub pending_report: Option<OwnedInformationReport>,
    /// Original idle MMS failure, if detected.
    pub failure: Option<MmsClientError<S::Error>>,
}
/// Per-stream admitted callback counters; raw partition/decode counts remain runtime-wide.
#[derive(Clone, Copy, Debug, Default)]
pub struct SclMulticastStreamStatistics {
    /// Accepted GOOSE/SV typed batches.
    pub delivered: u64,
    /// Accepted GOOSE expiry callbacks.
    pub expired: u64,
    /// Refused user/typed batches without subscriber state advancement.
    pub backpressure: u64,
    /// Exact-GoID/typed-schema/raw-conversion failures before user callbacks.
    pub schema_rejected: u64,
}
struct Connection<S: ByteStream> {
    key: SclMulticastConnectionId,
    client: IedClient<S>,
    usable: bool,
    paused: bool,
    pending_report: Option<OwnedInformationReport>,
    failure: Option<MmsClientError<S::Error>>,
}
struct Entry {
    key: SclMulticastStreamId,
    connection: SclMulticastConnectionId,
    admission: SclMulticastSchemaAdmission,
    sample: Option<SampleValueProjection>,
    runtime_slot: Option<usize>,
    active: bool,
    counters: SclMulticastStreamStatistics,
    projection_error: Option<&'static str>,
    cost: SclMulticastGroupUsage,
}
/// One owned Ethernet port with bounded independent source/association/stream lifecycles.
/// Transfer idle clients only after completing all desired observations. Mutable client access
/// is unavailable while registered; explicit release invalidates its streams and returns the
/// original client/report/failure for observation, recovery or orderly close. No automatic
/// reconnect, writes, control enable or packet transmission. This profile allocates.
/// All clients and polling use one caller-supplied monotonic clock domain.
pub struct SclMulticastGroup<S: ByteStream, P: EthernetPort> {
    runtime: EthernetRuntime<P>,
    connections: Vec<Option<Connection<S>>>,
    entries: Vec<Option<Entry>>,
    routes: Vec<Option<SclMulticastStreamId>>,
    limits: SclMulticastGroupLimits,
    usage: SclMulticastGroupUsage,
    last_now: u64,
}
fn unknown() -> D {
    D::new(
        Stage::Admission,
        R::InvalidArgument,
        "foreign, removed or unknown multicast handle",
    )
}
fn same_connection(a: &SclMulticastConnectionId, b: &SclMulticastConnectionId) -> bool {
    a.index == b.index && Shared::ptr_eq(&a.identity, &b.identity)
}
impl<S: ByteStream, P: EthernetPort> SclMulticastGroup<S, P> {
    /// Adopt a port and reserve fixed registry/frame bounds. Connection/stream counts are
    /// 1..1024 and frame bytes 64..65535. Invalid construction consumes/drops the port.
    /// # Errors
    /// Invalid capacity or runtime configuration.
    pub fn new(
        port: P,
        maximum_connections: usize,
        maximum_streams: usize,
        maximum_frame: usize,
        now_ms: u64,
    ) -> Result<Self, MulticastError> {
        Self::with_limits(
            port,
            SclMulticastGroupLimits {
                maximum_connections,
                maximum_streams,
                maximum_frame,
                ..SclMulticastGroupLimits::default()
            },
            now_ms,
        )
    }
    /// Adopt a port with explicit complete registry/retained protocol quotas. No I/O.
    /// Invalid construction consumes/drops the port; budgets are not allocator reservations.
    /// # Errors
    /// Invalid count, frame or nonpositive byte/row bounds.
    pub fn with_limits(
        port: P,
        limits: SclMulticastGroupLimits,
        now_ms: u64,
    ) -> Result<Self, MulticastError> {
        if !(1..=1024).contains(&limits.maximum_connections)
            || [
                limits.maximum_source_octets,
                limits.maximum_schema_octets,
                limits.maximum_directory_octets,
                limits.maximum_inputs,
            ]
            .contains(&0)
        {
            return Err(MulticastError::Configuration(
                "multicast group quota bounds",
            ));
        }
        let runtime =
            EthernetRuntime::new(port, limits.maximum_streams, limits.maximum_frame, now_ms)
                .map_err(crate::multicast::runtime)?;
        Ok(Self {
            runtime,
            connections: Vec::with_capacity(limits.maximum_connections),
            entries: Vec::with_capacity(limits.maximum_streams),
            routes: vec![None; limits.maximum_streams],
            limits,
            usage: SclMulticastGroupUsage::default(),
            last_now: now_ms,
        })
    }
    /// Current aggregate retained protocol bytes/rows; invalidation/release preserves history
    /// and does not reclaim its budget. Explicit remove_stream reclaims that installation.
    pub const fn usage(&self) -> SclMulticastGroupUsage {
        self.usage
    }

    /// Transfer an idle Ready client. Failure returns the original client unchanged. Source
    /// observations must be completed beforehand; ownership prevents unrelated concurrent I/O.
    /// # Errors
    /// Connection quota or non-ready/suspended original client, without polling it.
    pub fn register_client(
        &mut self,
        client: IedClient<S>,
    ) -> Result<SclMulticastConnectionId, Box<SclMulticastConnectionRefusal<S>>> {
        let index = self
            .connections
            .iter()
            .position(Option::is_none)
            .unwrap_or(self.connections.len());
        let reason = if index >= self.limits.maximum_connections {
            Some((R::Quota, "multicast connection quota"))
        } else if client.state() != MmsClientState::Ready || client.has_suspended_control() {
            Some((R::InvalidState, "idle Ready multicast client required"))
        } else {
            None
        };
        if let Some((reason, message)) = reason {
            return Err(Box::new(SclMulticastConnectionRefusal {
                client,
                diagnostic: D::new(Stage::Admission, reason, message),
            }));
        }
        let key = SclMulticastConnectionId {
            index,
            identity: Shared::new(()),
        };
        let connection = Some(Connection {
            key: key.clone(),
            client,
            usable: true,
            paused: false,
            pending_report: None,
            failure: None,
        });
        if index == self.connections.len() {
            self.connections.push(connection);
        } else {
            self.connections[index] = connection;
        }
        Ok(key)
    }
    fn connection(&self, key: &SclMulticastConnectionId) -> Option<&Connection<S>> {
        self.connections
            .get(key.index)?
            .as_ref()
            .filter(|c| same_connection(&c.key, key))
    }
    fn entry(&self, key: &SclMulticastStreamId) -> Result<&Entry, D> {
        self.entries
            .get(key.index)
            .and_then(Option::as_ref)
            .filter(|e| Shared::ptr_eq(&e.key.identity, &key.identity))
            .ok_or_else(unknown)
    }
    fn prepare(
        &self,
        connection: &SclMulticastConnectionId,
        admission: &SclMulticastSchemaAdmission,
        frame: usize,
        kind: ControlBlockKind,
    ) -> Result<usize, (MulticastError, Box<D>)> {
        let connection = self
            .connection(connection)
            .ok_or_else(|| tagged(R::InvalidArgument, "unknown multicast connection"))?;
        if !connection.usable || connection.client.has_suspended_control() {
            return Err(tagged(R::InvalidState, "unavailable multicast connection"));
        }
        admission
            .check_application(&connection.client)
            .map_err(|diagnostic| {
                (
                    MulticastError::Configuration(diagnostic.message),
                    Box::new(diagnostic),
                )
            })?;
        if frame != self.limits.maximum_frame || admission.source.plan.kind() != kind {
            return Err(tagged(
                R::InvalidArgument,
                "multicast family/frame policy mismatch",
            ));
        }
        let index = self
            .entries
            .iter()
            .position(Option::is_none)
            .unwrap_or(self.entries.len());
        if index >= self.limits.maximum_streams {
            return Err(tagged(R::Quota, "multicast stream/history quota"));
        }
        if !SclMulticastGroupUsage::cost(admission)
            .and_then(|cost| self.usage.add(cost))
            .is_some_and(|usage| usage.fits(self.limits))
        {
            return Err(tagged(R::Quota, "multicast aggregate retained quota"));
        }
        Ok(index)
    }
    fn publish(
        &mut self,
        index: usize,
        slot: usize,
        connection: &SclMulticastConnectionId,
        admission: SclMulticastSchemaAdmission,
        sample: Option<SampleValueProjection>,
    ) -> SclMulticastStreamId {
        let key = SclMulticastStreamId {
            index,
            identity: Shared::new(()),
        };
        self.routes[slot] = Some(key.clone());
        let cost = SclMulticastGroupUsage::cost(&admission).expect("validated retained lengths");
        self.usage = self.usage.add(cost).expect("validated aggregate quota");
        let entry = Some(Entry {
            cost,
            key: key.clone(),
            connection: connection.clone(),
            admission,
            sample,
            runtime_slot: Some(slot),
            active: true,
            counters: SclMulticastStreamStatistics::default(),
            projection_error: None,
        });
        if index == self.entries.len() {
            self.entries.push(entry);
        } else {
            self.entries[index] = entry;
        }
        key
    }
    /// Install one admitted GOOSE publisher. maximum_frame must equal the group bound.
    /// Failures return the original admission and leave all existing streams unchanged.
    /// # Errors
    /// Source/original client/family/policy, duplicate partition or registry/history quota.
    pub fn add_goose(
        &mut self,
        connection: &SclMulticastConnectionId,
        admission: SclMulticastSchemaAdmission,
        options: SclGooseStreamOptions,
    ) -> Result<SclMulticastStreamId, SclMulticastStreamRefusal> {
        let result = (|| {
            let index = self.prepare(
                connection,
                &admission,
                options.maximum_frame,
                ControlBlockKind::Goose,
            )?;
            let slot = admission
                .source
                .plan
                .attach_goose(
                    &mut self.runtime,
                    options.interface,
                    options.source,
                    options.policy,
                )
                .map_err(|error| with_diagnostic(error, R::InvalidArgument, Stage::Admission))?;
            Ok((index, slot))
        })();
        match result {
            Ok((index, slot)) => Ok(self.publish(index, slot, connection, admission, None)),
            Err((error, diagnostic)) => Err(SclMulticastStreamRefusal {
                admission,
                error,
                diagnostic,
            }),
        }
    }
    /// Install one admitted SV publisher with complete explicit raw layout/mappings/encoding.
    /// maximum_frame must equal the group bound. Failure preserves admission and existing streams.
    /// # Errors
    /// Source/original client/family, raw schema/policy, duplicate partition or registry quota.
    pub fn add_sample(
        &mut self,
        connection: &SclMulticastConnectionId,
        admission: SclMulticastSchemaAdmission,
        options: SclSampleStreamOptions,
    ) -> Result<SclMulticastStreamId, SclMulticastStreamRefusal> {
        let result = (|| {
            let index = self.prepare(
                connection,
                &admission,
                options.maximum_frame,
                ControlBlockKind::SampledValue,
            )?;
            let sample = admission
                .source
                .plan
                .sample_projection(
                    admission.observation().data_set_schemas().schemas(),
                    &options.mappings,
                    &options.layout,
                    admission.projection().limits(),
                )
                .map_err(|error| with_diagnostic(error, R::SchemaMismatch, Stage::Compile))?;
            let slot = admission
                .source
                .plan
                .attach_sample_with_encoding(
                    &mut self.runtime,
                    options.interface,
                    options.source,
                    options.data_set_present,
                    options.layout,
                    options.policy,
                    options.encoding,
                )
                .map_err(|error| with_diagnostic(error, R::InvalidArgument, Stage::Admission))?;
            Ok((index, slot, sample))
        })();
        match result {
            Ok((index, slot, sample)) => {
                Ok(self.publish(index, slot, connection, admission, Some(sample)))
            }
            Err((error, diagnostic)) => Err(SclMulticastStreamRefusal {
                admission,
                error,
                diagnostic,
            }),
        }
    }
    /// Read immutable historical admission even after source/connection invalidation.
    /// # Errors
    /// Foreign, removed or unknown stream handle.
    pub fn admission(&self, key: &SclMulticastStreamId) -> Result<&SclMulticastSchemaAdmission, D> {
        Ok(&self.entry(key)?.admission)
    }
    /// Read the original client without permitting operations or transport replacement.
    /// # Errors
    /// Foreign, released or unknown connection handle.
    pub fn client(&self, key: &SclMulticastConnectionId) -> Result<&IedClient<S>, D> {
        Ok(&self.connection(key).ok_or_else(unknown)?.client)
    }
    /// Current source/connection applicability; invalidation is irreversible for an installation.
    /// # Errors
    /// Foreign, removed or unknown stream handle.
    pub fn state(&self, key: &SclMulticastStreamId) -> Result<SclMulticastStreamState, D> {
        let entry = self.entry(key)?;
        Ok(if self.entry_active(entry) {
            SclMulticastStreamState::Active
        } else {
            SclMulticastStreamState::Invalidated
        })
    }
    fn entry_active(&self, entry: &Entry) -> bool {
        entry.active
            && entry.admission.source_is_current()
            && self.connection(&entry.connection).is_some_and(|c| {
                c.usable
                    && !c.client.has_suspended_control()
                    && entry.admission.matches_client(&c.client)
            })
    }
    /// Per-stream callback counters, including invalidated historical entries.
    /// # Errors
    /// Foreign, removed or unknown stream handle.
    pub fn stream_statistics(
        &self,
        key: &SclMulticastStreamId,
    ) -> Result<SclMulticastStreamStatistics, D> {
        Ok(self.entry(key)?.counters)
    }
    /// Last typed-payload refusal in the latest group turn; not a source-retirement diagnostic.
    /// # Errors
    /// Foreign, removed or unknown stream handle.
    pub fn projection_error(&self, key: &SclMulticastStreamId) -> Result<Option<&'static str>, D> {
        Ok(self.entry(key)?.projection_error)
    }
    /// Original per-connection idle MMS failure. Other healthy clients continue polling.
    /// # Errors
    /// Foreign, released or unknown connection handle.
    pub fn connection_failure(
        &self,
        key: &SclMulticastConnectionId,
    ) -> Result<Option<&MmsClientError<S::Error>>, D> {
        Ok(self.connection(key).ok_or_else(unknown)?.failure.as_ref())
    }
    /// Transfer one isolated MMS/context failure without reactivating the connection.
    /// # Errors
    /// Foreign, released or unknown connection identity.
    pub fn take_connection_failure(
        &mut self,
        key: &SclMulticastConnectionId,
    ) -> Result<Option<MmsClientError<S::Error>>, D> {
        self.connection(key).ok_or_else(unknown)?;
        Ok(self.connections[key.index]
            .as_mut()
            .ok_or_else(unknown)?
            .failure
            .take())
    }
    /// Exact owning connection identity for an installed or invalidated historical stream.
    /// # Errors
    /// Foreign, removed or unknown stream identity.
    pub fn stream_connection(
        &self,
        key: &SclMulticastStreamId,
    ) -> Result<&SclMulticastConnectionId, D> {
        Ok(&self.entry(key)?.connection)
    }
    /// Explicitly uninstall one stream and return its historical admission. Slot reuse creates
    /// a new opaque identity; resetting counters by reattachment is an explicit caller action.
    /// # Errors
    /// Foreign, removed or unknown stream handle; all other streams remain unchanged.
    pub fn remove_stream(
        &mut self,
        key: &SclMulticastStreamId,
    ) -> Result<SclMulticastSchemaAdmission, D> {
        self.entry(key)?;
        let entry = self.entries[key.index].take().ok_or_else(unknown)?;
        self.usage.source_octets -= entry.cost.source_octets;
        self.usage.schema_octets -= entry.cost.schema_octets;
        self.usage.directory_octets -= entry.cost.directory_octets;
        self.usage.inputs -= entry.cost.inputs;
        if let Some(slot) = entry.runtime_slot {
            self.runtime.remove(slot);
            self.routes[slot] = None;
        }
        Ok(entry.admission)
    }
    /// Release client ownership and invalidate its streams before returning it. Pending report
    /// and original failure are transferred without loss. Other clients remain installed.
    /// # Errors
    /// Foreign, released or unknown connection handle, without state changes.
    pub fn release_client(
        &mut self,
        key: &SclMulticastConnectionId,
    ) -> Result<SclMulticastReleasedConnection<S>, D> {
        self.connection(key).ok_or_else(unknown)?;
        let connection = self.connections[key.index].take().ok_or_else(unknown)?;
        self.prune();
        Ok(SclMulticastReleasedConnection {
            client: connection.client,
            pending_report: connection.pending_report,
            failure: connection.failure,
        })
    }
    /// Global existing runtime counters; malformed/unmatched frames cannot always be assigned
    /// to an individual stream.
    pub fn statistics(&self) -> Statistics {
        self.runtime.statistics()
    }
    /// Stop all streams and return the port. Remaining clients are dropped/disconnected;
    /// release them explicitly first when orderly close or recovery is required.
    pub fn into_port(self) -> P {
        self.runtime.into_port()
    }
    fn prune(&mut self) {
        for index in 0..self.entries.len() {
            let active = self.entries[index]
                .as_ref()
                .is_some_and(|entry| self.entry_active(entry));
            if let Some(entry) = &mut self.entries[index]
                && !active
            {
                entry.active = false;
                if let Some(slot) = entry.runtime_slot.take() {
                    self.runtime.remove(slot);
                    self.routes[slot] = None;
                }
            }
        }
    }
}

fn tagged(reason: R, message: &'static str) -> (MulticastError, Box<D>) {
    (
        MulticastError::Configuration(message),
        Box::new(D::new(Stage::Admission, reason, message)),
    )
}
fn with_diagnostic(error: MulticastError, reason: R, stage: Stage) -> (MulticastError, Box<D>) {
    let message = match &error {
        MulticastError::Configuration(message) | MulticastError::Resource(message) => *message,
        _ => "multicast receive policy/schema refusal",
    };
    (error, Box::new(D::new(stage, reason, message)))
}
