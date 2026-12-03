//! Source/association-guarded typed receive over the existing Ethernet runtime.
use super::{D, R, SclMulticastSchemaAdmission, Stage};
use crate::multicast::{
    ControlBlockKind, MulticastError, SampleColumnMapping, SampleValueProjection,
};
use alloc::vec::Vec;
use openiec61850_ethernet::{
    MacAddress,
    apdu::{GoosePdu, SampledValuesAsdu, SvNumericEncoding},
    goose::{GooseObservation, GooseSubscriberConfig},
    runtime::{Delivery, EthernetRuntime, EthernetRuntimeHandler, RuntimeError, Statistics},
    sample_layout::SampleLayout,
    sampled_values::{SampledValuesObservation, SampledValuesSubscriberConfig},
};
use openiec61850_mms::{
    client::{MmsClientError, MmsClientEvent},
    data::BorrowedData,
    ied::IedClient,
    runner::OwnedData,
    variable_access::information_report::OwnedInformationReport,
};
use openiec61850_platform::{ByteStream, EthernetPort, OperationContext, OperationStop};

/// Caller-owned receive/routing policy; source identity/revision/count remain admitted SCL data.
#[derive(Clone, Copy, Debug)]
pub struct SclGooseStreamOptions {
    /// Bounded receive buffer, 64..65535 bytes.
    pub maximum_frame: usize,
    /// Optional exact receiving interface.
    pub interface: Option<u32>,
    /// Optional exact source MAC.
    pub source: Option<MacAddress>,
    /// TTL, simulation and commissioning policy.
    pub policy: GooseSubscriberConfig,
}
impl Default for SclGooseStreamOptions {
    fn default() -> Self {
        Self {
            maximum_frame: 1522,
            interface: None,
            source: None,
            policy: GooseSubscriberConfig::default(),
        }
    }
}
/// Explicit raw-SV layout and conversion policy; no inference from SCL field counts or types.
pub struct SclSampleStreamOptions {
    /// Bounded receive buffer.
    pub maximum_frame: usize,
    /// Optional receiving interface.
    pub interface: Option<u32>,
    /// Optional exact source MAC.
    pub source: Option<MacAddress>,
    /// Whether the packet must carry the exact admitted DataSet reference.
    pub data_set_present: bool,
    /// Caller-defined raw payload layout.
    pub layout: SampleLayout,
    /// Full column mappings, including unselected columns.
    pub mappings: Vec<SampleColumnMapping>,
    /// Counter/synchronization and payload policy.
    pub policy: SampledValuesSubscriberConfig,
    /// Immutable APDU numeric encoding.
    pub encoding: SvNumericEncoding,
}
/// Applicability for one supplied client. Foreign-client checks do not consume the stream.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SclMulticastStreamState {
    /// Source and original idle/ready association are applicable.
    Active,
    /// The supplied IED owner is not the original one.
    ForeignClient,
    /// Retired source, changed/non-ready association or previously detected MMS closure/failure.
    Invalidated,
}
/// A complete typed batch, borrowed only during the callback. Callback refusal keeps subscriber
/// state unchanged. SV values own the explicit raw conversion; no partial row batch escapes.
pub enum SclMulticastDelivery<'a> {
    /// Validated GOOSE metadata and selected values in original requested input order.
    Goose {
        /// Validated original APDU metadata.
        pdu: GoosePdu<'a>,
        /// Subscriber counter/freshness classification.
        observation: GooseObservation,
        /// Selected values in requested input order.
        values: Vec<BorrowedData<'a>>,
    },
    /// Validated SV metadata and selected converted values.
    Sample {
        /// Validated original SV metadata.
        asdu: SampledValuesAsdu<'a>,
        /// Subscriber counter classification.
        observation: SampledValuesObservation,
        /// Selected values from explicit raw conversion.
        values: Vec<OwnedData>,
    },
    /// Admitted GOOSE subscription expired.
    Expired,
    /// Unsolicited bounded MMS report. Refusal retains this report before further I/O/delivery.
    InformationReport(&'a OwnedInformationReport),
}
/// Source/control/transport failures retain their own categories; no reconnect/replay is performed.
#[derive(Debug)]
pub enum SclMulticastStreamError<M, P> {
    /// Source or association applicability failure.
    Admission(D),
    /// An idle original MMS transport failed; the stream is invalidated.
    Mms(MmsClientError<M>),
    /// Unexpected original-association event, without an unrelated operation being consumed.
    MmsState,
    /// Caller deadline/cancellation before work.
    Stopped(OperationStop),
    /// Existing Ethernet runtime policy/clock/stop failure.
    Runtime(RuntimeError),
    /// Port I/O failure, without automatic retry.
    Port(P),
    /// Previously invalidated stream requires new admission/application.
    Invalidated,
}
/// One admitted publisher, one adopted port and one dedicated idle MMS association. Internal raw
/// runtime access is not exposed. Source is checked at turn/callback admission boundaries;
/// an already admitted callback may finish during concurrent retirement. No allocation-free claim.
pub struct SclMulticastStream<P: EthernetPort> {
    pub(super) identity: super::Shared<()>,
    admission: SclMulticastSchemaAdmission,
    runtime: EthernetRuntime<P>,
    sample: Option<SampleValueProjection>,
    invalidated: bool,
    pending_report: Option<OwnedInformationReport>,
    last_now: u64,
    schema_rejected: u64,
    projection_error: Option<&'static str>,
}
impl SclMulticastSchemaAdmission {
    /// Adopt an explicitly opened port and install one guarded GOOSE subscription. This consumes
    /// admission/port on refusal. No interface opens, no MMS writes, no packets are transmitted.
    /// # Errors
    /// Source/client/family mismatch or existing runtime configuration failure.
    pub fn into_goose_stream<S: ByteStream, P: EthernetPort>(
        self,
        client: &IedClient<S>,
        port: P,
        options: SclGooseStreamOptions,
        now_ms: u64,
    ) -> Result<SclMulticastStream<P>, MulticastError> {
        self.check_application(client)
            .map_err(|diagnostic| MulticastError::Configuration(diagnostic.message))?;
        if client.has_suspended_control() || self.source.plan.kind() != ControlBlockKind::Goose {
            return Err(MulticastError::Configuration(
                "idle original client and GOOSE admission required",
            ));
        }
        let mut runtime = EthernetRuntime::new(port, 1, options.maximum_frame, now_ms)
            .map_err(crate::multicast::runtime)?;
        self.source.plan.attach_goose(
            &mut runtime,
            options.interface,
            options.source,
            options.policy,
        )?;
        Ok(SclMulticastStream::new(self, runtime, None, now_ms))
    }
    /// Install one guarded SV subscription with explicit full raw layout/mapping/encoding.
    /// The source's original ConfRev/stream identity is retained. Consumes admission/port on error.
    /// # Errors
    /// Source/client/family, complete raw mapping/type, resource or runtime policy failure.
    pub fn into_sample_stream<S: ByteStream, P: EthernetPort>(
        self,
        client: &IedClient<S>,
        port: P,
        options: SclSampleStreamOptions,
        now_ms: u64,
    ) -> Result<SclMulticastStream<P>, MulticastError> {
        self.check_application(client)
            .map_err(|diagnostic| MulticastError::Configuration(diagnostic.message))?;
        if client.has_suspended_control() {
            return Err(MulticastError::Configuration(
                "idle original client required",
            ));
        }
        let sample = self.source.plan.sample_projection(
            self.observation().data_set_schemas().schemas(),
            &options.mappings,
            &options.layout,
            self.projection().limits(),
        )?;
        let mut runtime = EthernetRuntime::new(port, 1, options.maximum_frame, now_ms)
            .map_err(crate::multicast::runtime)?;
        self.source.plan.attach_sample_with_encoding(
            &mut runtime,
            options.interface,
            options.source,
            options.data_set_present,
            options.layout,
            options.policy,
            options.encoding,
        )?;
        Ok(SclMulticastStream::new(self, runtime, Some(sample), now_ms))
    }
}
impl<P: EthernetPort> SclMulticastStream<P> {
    fn new(
        admission: SclMulticastSchemaAdmission,
        runtime: EthernetRuntime<P>,
        sample: Option<SampleValueProjection>,
        now: u64,
    ) -> Self {
        Self {
            identity: super::Shared::new(()),
            admission,
            runtime,
            sample,
            invalidated: false,
            pending_report: None,
            last_now: now,
            schema_rejected: 0,
            projection_error: None,
        }
    }
    /// Applicability for this exact owner/association, including irreversible stream invalidation.
    pub fn state<S: ByteStream>(&self, client: &IedClient<S>) -> SclMulticastStreamState {
        if self.invalidated || self.admission.source.retired.get() {
            return SclMulticastStreamState::Invalidated;
        }
        if !self
            .admission
            .observation()
            .data_set_schemas()
            .belongs_to_client(client)
        {
            return SclMulticastStreamState::ForeignClient;
        }
        if !self.admission.matches_client(client) || client.has_suspended_control() {
            return SclMulticastStreamState::Invalidated;
        }
        SclMulticastStreamState::Active
    }
    /// Historical source-qualified observation; reading it grants no current delivery authority.
    pub fn admission(&self) -> &SclMulticastSchemaAdmission {
        &self.admission
    }
    /// Existing runtime counters, including callback backpressure and stale packets.
    pub fn statistics(&self) -> Statistics {
        self.runtime.statistics()
    }
    /// Whole batches rejected by admitted identity/schema or raw conversion before user callbacks.
    pub fn schema_rejected(&self) -> u64 {
        self.schema_rejected
    }
    /// Last per-turn typed-payload refusal. A malformed packet does not retire the source.
    pub fn projection_error(&self) -> Option<&'static str> {
        self.projection_error
    }
    /// Stop application and return the adopted port. The internal subscription is destroyed.
    pub fn into_port(self) -> P {
        self.runtime.into_port()
    }
    fn guard<S: ByteStream>(
        &mut self,
        client: &IedClient<S>,
    ) -> Result<(), SclMulticastStreamError<S::Error, P::Error>> {
        match self.state(client) {
            SclMulticastStreamState::Active => Ok(()),
            SclMulticastStreamState::ForeignClient => {
                Err(SclMulticastStreamError::Admission(D::new(
                    Stage::Admission,
                    R::ForeignClient,
                    "different multicast stream client",
                )))
            }
            SclMulticastStreamState::Invalidated => {
                self.invalidated = true;
                self.pending_report = None;
                match self.admission.check_application(client) {
                    Err(diagnostic) => Err(SclMulticastStreamError::Admission(diagnostic)),
                    Ok(()) => Err(SclMulticastStreamError::Invalidated),
                }
            }
        }
    }
    /// Check source/original idle association, advance idle MMS once, then receive at most one
    /// Ethernet frame through the existing runtime. No arbitrary pending MMS operation is consumed.
    /// Drive the dedicated client exclusively while this stream is applied. InformationReport
    /// backpressure retains one report and pauses further I/O/delivery until accepted.
    /// # Errors
    /// Stale applicability, original MMS closure/protocol failure, caller stop/clock or port error.
    pub fn poll<S: ByteStream>(
        &mut self,
        client: &mut IedClient<S>,
        context: OperationContext<'_>,
        mut deliver: impl FnMut(SclMulticastDelivery<'_>) -> bool,
    ) -> Result<bool, SclMulticastStreamError<S::Error, P::Error>> {
        self.guard(client)?;
        context
            .checkpoint()
            .map_err(SclMulticastStreamError::Stopped)?;
        let now = context.now_ms();
        if now < self.last_now {
            return Err(SclMulticastStreamError::Runtime(RuntimeError::Clock));
        }
        self.last_now = now;
        self.projection_error = None;
        if let Some(report) = &self.pending_report {
            if !deliver(SclMulticastDelivery::InformationReport(report)) {
                return Ok(false);
            }
            self.pending_report = None;
            self.guard(client)?;
        }
        match client.poll(context, now) {
            Ok(MmsClientEvent::Progress | MmsClientEvent::WouldBlock) => {}
            Ok(MmsClientEvent::InformationReport(report)) => self.pending_report = Some(report),
            Err(error) => {
                self.invalidated = true;
                return Err(SclMulticastStreamError::Mms(error));
            }
            _ => {
                self.invalidated = true;
                return Err(SclMulticastStreamError::MmsState);
            }
        }
        self.guard(client)?;
        if let Some(report) = &self.pending_report {
            if !deliver(SclMulticastDelivery::InformationReport(report)) {
                return Ok(false);
            }
            self.pending_report = None;
        }
        self.guard(client)?;
        let admission = &self.admission;
        let sample = self.sample.as_ref();
        let mut retired = false;
        let rejected = &mut self.schema_rejected;
        let projection_error = &mut self.projection_error;
        let mut handler = StreamDispatch {
            admission,
            sample,
            rejected,
            projection_error,
            retired: &mut retired,
            deliver: &mut deliver,
        };
        let result = self
            .runtime
            .poll_with_handler(context, now, &mut handler)
            .map_err(SclMulticastStreamError::Port)?;
        if retired || self.admission.source.retired.get() {
            self.invalidated = true;
            return Err(SclMulticastStreamError::Admission(D::new(
                Stage::Admission,
                R::SourceRetired,
                "retired multicast stream source",
            )));
        }
        result.map_err(SclMulticastStreamError::Runtime)
    }
}

/// Shared typed batch and exact-GoID validation; callers retain source/association/runtime guards.
pub(super) fn project_delivery(
    admission: &SclMulticastSchemaAdmission,
    sample: Option<&SampleValueProjection>,
    delivery: Delivery<'_>,
    deliver: &mut impl FnMut(SclMulticastDelivery<'_>) -> bool,
) -> Result<bool, &'static str> {
    let batch = match delivery {
        Delivery::Expired => SclMulticastDelivery::Expired,
        Delivery::Goose(pdu, observation) => {
            if pdu.goose_id != Some(admission.observation().binding().identifier()) {
                return Err("GOOSE identifier differs from admitted source");
            }
            let values = admission
                .projection()
                .project_goose(pdu.all_data, pdu.data_entry_count)?;
            SclMulticastDelivery::Goose {
                pdu,
                observation,
                values,
            }
        }
        Delivery::Sample(asdu, observation) => {
            let values = sample
                .ok_or("missing SV conversion")?
                .project(asdu.sample)?;
            SclMulticastDelivery::Sample {
                asdu,
                observation,
                values,
            }
        }
    };
    Ok(admission.source_is_current() && deliver(batch))
}

struct StreamDispatch<'a, F> {
    admission: &'a SclMulticastSchemaAdmission,
    sample: Option<&'a SampleValueProjection>,
    rejected: &'a mut u64,
    projection_error: &'a mut Option<&'static str>,
    retired: &'a mut bool,
    deliver: &'a mut F,
}
impl<F: FnMut(SclMulticastDelivery<'_>) -> bool> EthernetRuntimeHandler for StreamDispatch<'_, F> {
    fn permit_receive(&mut self) -> bool {
        let current = self.admission.source_is_current();
        if !current {
            *self.retired = true;
        }
        current
    }
    fn deliver(&mut self, _: usize, delivery: Delivery<'_>) -> bool {
        if !self.permit_receive() {
            return false;
        }
        match project_delivery(self.admission, self.sample, delivery, &mut *self.deliver) {
            Ok(accepted) => accepted,
            Err(error) => {
                *self.rejected = self.rejected.saturating_add(1);
                *self.projection_error = Some(error);
                false
            }
        }
    }
}
