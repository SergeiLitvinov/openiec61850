//! Bounded caller-polled L2 runtime. IEC 61850-8-1/-9-2 Ed.2.1; PROVISIONAL.
//! Unsigned profile only: security extensions are rejected, never silently ignored.
#[cfg(feature = "alloc")]
use crate::sample_layout::SampleLayout;
use crate::{
    ApplicationPdu, EthernetFrame, EthernetLimits, GOOSE_ETHERTYPE, MacAddress,
    SAMPLED_VALUES_ETHERTYPE, VlanId,
    apdu::{
        ApduLimits, GoosePdu, SampledValuesAsdu, SvClockAsdu, SvNumericEncoding, decode_goose_apdu,
        decode_sampled_values_apdu_with_encoding,
    },
    captured_application, decode_ethernet_frame,
    goose::{GooseObservation, GooseReceiveOutcome, GooseSubscriber, GooseSubscriberConfig},
    sample_layout::BorrowedSampleLayout,
    sampled_values::{
        SampledValuesObservation, SampledValuesReceiveOutcome, SampledValuesSubscriber,
        SampledValuesSubscriberConfig,
    },
};
#[cfg(feature = "alloc")]
use alloc::{string::String, vec, vec::Vec};
use core::fmt;
use openiec61850_platform::{EthernetPort, OperationContext};
/// Exact admission partition. VLAN None means untagged, never a wildcard.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Admission {
    /// Required receiving interface; unavailable metadata fails this constraint.
    pub interface: Option<u32>,
    /// Destination MAC.
    pub destination: MacAddress,
    /// Optional pinned source MAC.
    pub source: Option<MacAddress>,
    /// Exact VLAN identifier; priority is not part of identity.
    pub vlan: Option<VlanId>,
    /// Application identifier.
    pub app_id: u16,
}
impl Admission {
    fn accepts(
        &self,
        frame: EthernetFrame<'_>,
        app: ApplicationPdu<'_>,
        interface: Option<u32>,
    ) -> bool {
        self.interface.is_none_or(|v| Some(v) == interface)
            && self.destination == frame.destination
            && self.source.is_none_or(|v| v == frame.source)
            && self.vlan == frame.vlan.map(|v| v.vlan_id)
            && self.app_id == app.app_id
    }
}
/// Bounded counters, containing no process data.
#[derive(Clone, Copy, Debug, Default)]
pub struct Statistics {
    /// Received frames.
    pub received: u64,
    /// Delivered application values.
    pub delivered: u64,
    /// Malformed or unsupported frames.
    pub malformed: u64,
    /// Unmatched partitions or rejected profile values.
    pub rejected: u64,
    /// Duplicate/out-of-order values, not delivered.
    pub stale: u64,
    /// Callback refused admission; subscriber state did not advance.
    pub backpressure: u64,
    /// Expired GOOSE subscriptions.
    pub expired: u64,
    /// Successfully injected frames.
    pub transmitted: u64,
}
/// Borrowed callback value, valid only during the current poll/replay call.
#[derive(Clone, Copy, Debug)]
pub enum Delivery<'a> {
    /// Fresh GOOSE values or a valid retransmission.
    Goose(GoosePdu<'a>, GooseObservation),
    /// Fresh SV ASDU with a checked sample layout.
    Sample(SampledValuesAsdu<'a>, SampledValuesObservation),
    /// Previously valid GOOSE data exceeded TTL.
    Expired,
}
/// One sequential expiry/delivery/receive-admission policy. Receive admission is checked
/// after expiry callbacks and a renewed caller checkpoint, immediately before port.receive.
/// False skips the read without changing packet state; already accepted expiry remains committed.
/// Implementations must not reenter the runtime or retain borrowed deliveries.
pub trait EthernetRuntimeHandler {
    /// Accept one validated candidate/expiry. False preserves subscriber state.
    fn deliver(&mut self, index: usize, delivery: Delivery<'_>) -> bool;
    /// Accept one validated SV sample, including its optional borrowed grandmaster identity.
    /// Returning false requests the usual per-stream backpressure. Existing handlers
    /// receive the ordinary sample via `deliver` by default.
    fn deliver_sample(
        &mut self,
        index: usize,
        row: SvClockAsdu<'_>,
        observation: SampledValuesObservation,
    ) -> bool {
        self.deliver(index, Delivery::Sample(row.asdu, observation))
    }
    /// Whether a receive is still permitted after expiry processing. Default allows it.
    fn permit_receive(&mut self) -> bool {
        true
    }
}
impl<F: FnMut(usize, Delivery<'_>) -> bool> EthernetRuntimeHandler for F {
    fn deliver(&mut self, index: usize, delivery: Delivery<'_>) -> bool {
        self(index, delivery)
    }
}
/// Runtime configuration or caller clock/cancellation failure. I/O errors remain typed separately.
#[derive(Clone, Copy, Debug)]
pub enum RuntimeError {
    /// Invalid, duplicate or excessive subscription.
    Configuration,
    /// Monotonic time moved backwards or a subscriber deadline overflowed.
    Clock,
    /// Caller deadline or cancellation requested stop.
    Stopped,
    /// Malformed packet or unsupported protected profile.
    Frame,
}
impl fmt::Display for RuntimeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Ethernet runtime {self:?}")
    }
}
impl core::error::Error for RuntimeError {}
enum Subscription<T, L> {
    Goose {
        admission: Admission,
        reference: T,
        data_set: T,
        entries: u32,
        state: GooseSubscriber,
    },
    Sample {
        admission: Admission,
        stream: T,
        data_set: Option<T>,
        layout: L,
        encoding: SvNumericEncoding,
        state: SampledValuesSubscriber,
        refused_in_frame: bool,
    },
}
/// One owned interface and bounded subscriber registry. No workers or unbounded delivery queues.
/// Configure subscriptions before polling. Callbacks return false to refuse admission and must
/// never retain borrowed values; accepted protocol state commits only after callback success.
/// After SV refusal, later ASDUs in that frame are deferred for the same subscription.
#[cfg(feature = "alloc")]
pub struct EthernetRuntime<P: EthernetPort> {
    port: P,
    subscriptions: Vec<Option<Subscription<String, SampleLayout>>>,
    buffer: Vec<u8>,
    limits: ApduLimits,
    maximum_subscriptions: usize,
    last_now_ms: u64,
    stats: Statistics,
}
#[cfg(feature = "alloc")]
impl<P: EthernetPort> EthernetRuntime<P> {
    /// Adopt an explicitly opened port. The runtime owns it until drop or into_port.
    /// # Errors
    /// Invalid bounded capacity (1..=1024 subscriptions, 64..=65535 frame bytes).
    pub fn new(
        port: P,
        maximum_subscriptions: usize,
        maximum_frame: usize,
        now_ms: u64,
    ) -> Result<Self, RuntimeError> {
        if !(1..=1024).contains(&maximum_subscriptions) || !(64..=65535).contains(&maximum_frame) {
            return Err(RuntimeError::Configuration);
        }
        Ok(Self {
            port,
            subscriptions: Vec::with_capacity(maximum_subscriptions),
            buffer: vec![0; maximum_frame],
            limits: ApduLimits::default(),
            maximum_subscriptions,
            last_now_ms: now_ms,
            stats: Statistics::default(),
        })
    }
    /// Add an exact GOOSE control/data-set binding; returned index is stable until removal.
    /// # Errors
    /// Invalid references, duplicate partition/reference, entry bound or registry quota.
    pub fn add_goose(
        &mut self,
        admission: Admission,
        reference: String,
        data_set: String,
        entries: u32,
        config: GooseSubscriberConfig,
    ) -> Result<usize, RuntimeError> {
        if !self.has_capacity() || reference.is_empty() || reference.len() > 129
            || data_set.is_empty() || data_set.len() > 129 || entries == 0 || entries as usize > self.limits.max_entries
            || self.subscriptions.iter().any(|s| matches!(s, Some(Subscription::Goose { admission: a, reference: r, .. }) if a == &admission && r == &reference)) {
            return Err(RuntimeError::Configuration);
        }
        let state = GooseSubscriber::new(config, self.last_now_ms)
            .map_err(|_| RuntimeError::Configuration)?;
        Ok(self.insert(Subscription::Goose {
            admission,
            reference,
            data_set,
            entries,
            state,
        }))
    }
    /// Add an exact SV stream partition and fixed-width sample schema.
    /// # Errors
    /// Duplicate partition/stream, invalid identity, payload bound or subscription quota.
    pub fn add_sample(
        &mut self,
        admission: Admission,
        stream: String,
        data_set: Option<String>,
        layout: SampleLayout,
        config: SampledValuesSubscriberConfig,
    ) -> Result<usize, RuntimeError> {
        self.add_sample_with_encoding(
            admission,
            stream,
            data_set,
            layout,
            config,
            SvNumericEncoding::BerInteger,
        )
    }
    /// Add a subscription with an immutable explicit SV numeric profile; no format inference.
    /// Duplicate identity admission is unchanged, including when numeric profiles differ.
    /// # Errors
    /// Invalid identity/schema/policy, duplicate partition or registry capacity.
    pub fn add_sample_with_encoding(
        &mut self,
        admission: Admission,
        stream: String,
        data_set: Option<String>,
        layout: SampleLayout,
        config: SampledValuesSubscriberConfig,
        encoding: SvNumericEncoding,
    ) -> Result<usize, RuntimeError> {
        if !self.has_capacity() || stream.is_empty() || stream.len() > 129
            || data_set.as_ref().is_some_and(|v| v.is_empty() || v.len() > 129)
            || layout.byte_len() > config.max_sample_octets
            || self.subscriptions.iter().any(|s| matches!(s, Some(Subscription::Sample { admission: a, stream: r, .. }) if a == &admission && r == &stream)) { return Err(RuntimeError::Configuration); }
        let state =
            SampledValuesSubscriber::new(config).map_err(|_| RuntimeError::Configuration)?;
        Ok(self.insert(Subscription::Sample {
            admission,
            stream,
            data_set,
            layout,
            encoding,
            state,
            refused_in_frame: false,
        }))
    }
    fn has_capacity(&self) -> bool {
        self.subscriptions.len() < self.maximum_subscriptions
            || self.subscriptions.iter().any(Option::is_none)
    }
    fn insert(&mut self, subscription: Subscription<String, SampleLayout>) -> usize {
        let index = self
            .subscriptions
            .iter()
            .position(Option::is_none)
            .unwrap_or(self.subscriptions.len());
        if index == self.subscriptions.len() {
            self.subscriptions.push(Some(subscription));
        } else {
            self.subscriptions[index] = Some(subscription);
        }
        index
    }
    /// Remove one installed subscription without shifting any other index. Returns false for
    /// absent/removed indices. Frees its identity/layout/counter state; a later add may reuse the
    /// empty index, so callers must discard stale indices after removal. No I/O.
    pub fn remove(&mut self, index: usize) -> bool {
        self.subscriptions
            .get_mut(index)
            .and_then(Option::take)
            .is_some()
    }
    /// Receive at most one frame and inspect bounded expiry state. No readiness waiting.
    /// The outer Result represents port I/O; the inner Result represents protocol/control status.
    /// # Errors
    /// Port failure, caller stop or backwards clock. Malformed traffic is counted and skipped.
    pub fn poll(
        &mut self,
        context: OperationContext<'_>,
        now_ms: u64,
        mut deliver: impl FnMut(usize, Delivery<'_>) -> bool,
    ) -> Result<Result<bool, RuntimeError>, P::Error> {
        self.poll_with_handler(context, now_ms, &mut deliver)
    }
    /// Poll the same bounded engine with a receive gate after expiry callbacks. No runtime
    /// allocation is added; false admission preserves the backend's unread frames. Already
    /// accepted expiry/delivery state is not rolled back on a later stop or I/O refusal.
    /// # Errors
    /// Port failure, caller stop or backwards clock. Malformed traffic is counted and skipped.
    pub fn poll_with_handler(
        &mut self,
        context: OperationContext<'_>,
        now_ms: u64,
        handler: &mut impl EthernetRuntimeHandler,
    ) -> Result<Result<bool, RuntimeError>, P::Error> {
        if context.checkpoint().is_err() {
            return Ok(Err(RuntimeError::Stopped));
        }
        if now_ms < self.last_now_ms {
            return Ok(Err(RuntimeError::Clock));
        }
        self.last_now_ms = now_ms;
        expire(
            &mut self.subscriptions,
            &mut self.stats,
            now_ms,
            &mut |index, delivery| handler.deliver(index, delivery),
        );
        if context.checkpoint().is_err() {
            return Ok(Err(RuntimeError::Stopped));
        }
        if !handler.permit_receive() {
            return Ok(Ok(false));
        }
        let Some(frame) = self.port.receive(&mut self.buffer)? else {
            return Ok(Ok(false));
        };
        self.stats.received = self.stats.received.saturating_add(1);
        let result = receive(
            &mut self.subscriptions,
            &mut self.stats,
            frame.bytes,
            frame.interface_index,
            now_ms,
            self.limits,
            handler,
        );
        match result {
            Err(RuntimeError::Frame) => {
                self.stats.malformed = self.stats.malformed.saturating_add(1);
            }
            Err(error) => return Ok(Err(error)),
            Ok(()) => {}
        }
        Ok(Ok(true))
    }
    /// Replay a supplied capture through the same policy, validation and subscriber state.
    /// Replay timestamps use the caller monotonic domain; they never set system clocks.
    /// # Errors
    /// Backwards replay time, subscriber deadline overflow or malformed/protected packet.
    pub fn replay(
        &mut self,
        bytes: &[u8],
        interface: Option<u32>,
        now_ms: u64,
        mut deliver: impl FnMut(usize, Delivery<'_>) -> bool,
    ) -> Result<(), RuntimeError> {
        self.replay_with_handler(bytes, interface, now_ms, &mut deliver)
    }
    /// Replay a capture with access to each admitted SV sample's grandmaster identity.
    /// # Errors
    /// Same validation, time and capacity errors as [`Self::replay`].
    pub fn replay_with_handler(
        &mut self,
        bytes: &[u8],
        interface: Option<u32>,
        now_ms: u64,
        handler: &mut impl EthernetRuntimeHandler,
    ) -> Result<(), RuntimeError> {
        if now_ms < self.last_now_ms {
            return Err(RuntimeError::Clock);
        }
        if bytes.len() > self.buffer.len() {
            return Err(RuntimeError::Frame);
        }
        self.last_now_ms = now_ms;
        self.stats.received = self.stats.received.saturating_add(1);
        let result = receive(
            &mut self.subscriptions,
            &mut self.stats,
            bytes,
            interface,
            now_ms,
            self.limits,
            handler,
        );
        if matches!(result, Err(RuntimeError::Frame)) {
            self.stats.malformed = self.stats.malformed.saturating_add(1);
        }
        result
    }
    /// Send one caller-prepared frame; retain and retry it externally on port backpressure.
    /// # Errors
    /// Port injection failure; successful injection increments the counter exactly once.
    pub fn transmit(&mut self, bytes: &[u8]) -> Result<(), P::Error> {
        self.port.transmit(bytes)?;
        self.stats.transmitted = self.stats.transmitted.saturating_add(1);
        Ok(())
    }
    /// Committed GOOSE state for this subscription between deliveries.
    #[must_use]
    pub fn goose_subscriber(&self, index: usize) -> Option<&GooseSubscriber> {
        match self.subscriptions.get(index)?.as_ref()? {
            Subscription::Goose { state, .. } => Some(state),
            Subscription::Sample { .. } => None,
        }
    }
    /// Committed protocol state for the selected SV subscription, between deliveries.
    #[must_use]
    pub fn sample_subscriber(&self, index: usize) -> Option<&SampledValuesSubscriber> {
        match self.subscriptions.get(index)?.as_ref()? {
            Subscription::Sample { state, .. } => Some(state),
            Subscription::Goose { .. } => None,
        }
    }
    /// Current bounded counters.
    pub const fn statistics(&self) -> Statistics {
        self.stats
    }
    /// Stop polling and return the owned adapter; dropping it closes the backend.
    pub fn into_port(self) -> P {
        self.port
    }
}
trait SampleWidth {
    fn byte_len(&self) -> usize;
}
impl SampleWidth for BorrowedSampleLayout<'_> {
    fn byte_len(&self) -> usize {
        self.byte_len()
    }
}
#[cfg(feature = "alloc")]
impl SampleWidth for SampleLayout {
    fn byte_len(&self) -> usize {
        self.byte_len()
    }
}
trait SubscriptionStorage<T, L> {
    fn subscription(&mut self) -> Option<&mut Subscription<T, L>>;
}
impl<T, L> SubscriptionStorage<T, L> for Option<Subscription<T, L>> {
    fn subscription(&mut self) -> Option<&mut Subscription<T, L>> {
        self.as_mut()
    }
}
/// Caller-owned subscription slot. Initialize each slot with `empty()`.
/// Protocol state and borrowed identities remain private to the runtime.
pub struct BorrowedSubscription<'a> {
    inner: Option<Subscription<&'a str, BorrowedSampleLayout<'a>>>,
}
impl BorrowedSubscription<'_> {
    /// Create unused storage without allocation.
    pub const fn empty() -> Self {
        Self { inner: None }
    }
}
impl Default for BorrowedSubscription<'_> {
    fn default() -> Self {
        Self::empty()
    }
}
impl<'a> SubscriptionStorage<&'a str, BorrowedSampleLayout<'a>> for BorrowedSubscription<'a> {
    fn subscription(&mut self) -> Option<&mut Subscription<&'a str, BorrowedSampleLayout<'a>>> {
        self.inner.as_mut()
    }
}
/// Allocation-free caller-polled subscriber registry and receive buffer.
/// Identities, sample schemas, slots and packet storage are borrowed for its lifetime.
/// Reusing storage in a new runtime clears old subscription state after validation.
/// Adapter and delivery callback allocations are outside this runtime's guarantee.
///
/// ```
/// use openiec61850_ethernet::runtime::{BorrowedEthernetRuntime, BorrowedSubscription};
/// use openiec61850_platform::EthernetPort;
/// fn use_port<P: EthernetPort>(port: P) {
///     let mut slots = [const { BorrowedSubscription::empty() }; 4];
///     let mut packet = [0; 1522];
///     let runtime = BorrowedEthernetRuntime::new(port, &mut slots, &mut packet, 0).unwrap();
///     // Add borrowed GOOSE/SV bindings, then poll with the caller's clock and callback.
///     let port = runtime.into_port();
///     // Working storage is available for another session.
///     let _next = BorrowedEthernetRuntime::new(port, &mut slots, &mut packet, 1).unwrap();
/// }
/// ```
pub struct BorrowedEthernetRuntime<'storage, 'config, P: EthernetPort> {
    port: P,
    subscriptions: &'storage mut [BorrowedSubscription<'config>],
    buffer: &'storage mut [u8],
    limits: ApduLimits,
    length: usize,
    last_now_ms: u64,
    stats: Statistics,
}
impl<'storage, 'config, P: EthernetPort> BorrowedEthernetRuntime<'storage, 'config, P> {
    /// Adopt an explicitly opened port. The runtime owns it until drop or into_port.
    /// # Errors
    /// Invalid bounded capacity (1..=1024 subscriptions, 64..=65535 frame bytes).
    pub fn new(
        port: P,
        subscriptions: &'storage mut [BorrowedSubscription<'config>],
        buffer: &'storage mut [u8],
        now_ms: u64,
    ) -> Result<Self, RuntimeError> {
        if !(1..=1024).contains(&subscriptions.len()) || !(64..=65535).contains(&buffer.len()) {
            return Err(RuntimeError::Configuration);
        }
        for slot in subscriptions.iter_mut() {
            slot.inner = None;
        }
        Ok(Self {
            port,
            subscriptions,
            buffer,
            limits: ApduLimits::default(),
            length: 0,
            last_now_ms: now_ms,
            stats: Statistics::default(),
        })
    }
    /// Add an exact GOOSE control/data-set binding; returned index is stable until removal.
    /// # Errors
    /// Invalid references, duplicate partition/reference, entry bound or registry quota.
    pub fn add_goose(
        &mut self,
        admission: Admission,
        reference: &'config str,
        data_set: &'config str,
        entries: u32,
        config: GooseSubscriberConfig,
    ) -> Result<usize, RuntimeError> {
        if self.length >= self.subscriptions.len() || reference.is_empty() || reference.len() > 129
            || data_set.is_empty() || data_set.len() > 129 || entries == 0 || entries as usize > self.limits.max_entries
            || self.subscriptions.iter().any(|s| matches!(&s.inner, Some(Subscription::Goose { admission: a, reference: r, .. }) if a == &admission && r == &reference)) {
            return Err(RuntimeError::Configuration);
        }
        let state = GooseSubscriber::new(config, self.last_now_ms)
            .map_err(|_| RuntimeError::Configuration)?;
        let index = self.length;
        self.subscriptions[index].inner = Some(Subscription::Goose {
            admission,
            reference,
            data_set,
            entries,
            state,
        });
        self.length += 1;
        Ok(index)
    }
    /// Add an exact SV stream partition and fixed-width sample schema.
    /// # Errors
    /// Duplicate partition/stream, invalid identity, payload bound or subscription quota.
    pub fn add_sample(
        &mut self,
        admission: Admission,
        stream: &'config str,
        data_set: Option<&'config str>,
        layout: BorrowedSampleLayout<'config>,
        config: SampledValuesSubscriberConfig,
    ) -> Result<usize, RuntimeError> {
        self.add_sample_with_encoding(
            admission,
            stream,
            data_set,
            layout,
            config,
            SvNumericEncoding::BerInteger,
        )
    }
    /// Add a subscription with an immutable explicit SV numeric profile; no format inference.
    /// Duplicate identity admission is unchanged, including when numeric profiles differ.
    /// # Errors
    /// Invalid identity/schema/policy, duplicate partition or registry capacity.
    pub fn add_sample_with_encoding(
        &mut self,
        admission: Admission,
        stream: &'config str,
        data_set: Option<&'config str>,
        layout: BorrowedSampleLayout<'config>,
        config: SampledValuesSubscriberConfig,
        encoding: SvNumericEncoding,
    ) -> Result<usize, RuntimeError> {
        if self.length >= self.subscriptions.len() || stream.is_empty() || stream.len() > 129
            || data_set.as_ref().is_some_and(|v| v.is_empty() || v.len() > 129)
            || layout.byte_len() > config.max_sample_octets
            || self.subscriptions.iter().any(|s| matches!(&s.inner, Some(Subscription::Sample { admission: a, stream: r, .. }) if a == &admission && r == &stream)) { return Err(RuntimeError::Configuration); }
        let state =
            SampledValuesSubscriber::new(config).map_err(|_| RuntimeError::Configuration)?;
        let index = self.length;
        self.subscriptions[index].inner = Some(Subscription::Sample {
            admission,
            stream,
            data_set,
            layout,
            encoding,
            state,
            refused_in_frame: false,
        });
        self.length += 1;
        Ok(index)
    }
    /// Receive at most one frame and inspect bounded expiry state. No readiness waiting.
    /// The outer Result represents port I/O; the inner Result represents protocol/control status.
    /// # Errors
    /// Port failure, caller stop or backwards clock. Malformed traffic is counted and skipped.
    pub fn poll(
        &mut self,
        context: OperationContext<'_>,
        now_ms: u64,
        mut deliver: impl FnMut(usize, Delivery<'_>) -> bool,
    ) -> Result<Result<bool, RuntimeError>, P::Error> {
        self.poll_with_handler(context, now_ms, &mut deliver)
    }
    /// Poll the same bounded engine with a receive gate after expiry callbacks. No runtime
    /// allocation is added; false admission preserves the backend's unread frames. Already
    /// accepted expiry/delivery state is not rolled back on a later stop or I/O refusal.
    /// # Errors
    /// Port failure, caller stop or backwards clock. Malformed traffic is counted and skipped.
    pub fn poll_with_handler(
        &mut self,
        context: OperationContext<'_>,
        now_ms: u64,
        handler: &mut impl EthernetRuntimeHandler,
    ) -> Result<Result<bool, RuntimeError>, P::Error> {
        if context.checkpoint().is_err() {
            return Ok(Err(RuntimeError::Stopped));
        }
        if now_ms < self.last_now_ms {
            return Ok(Err(RuntimeError::Clock));
        }
        self.last_now_ms = now_ms;
        expire(
            &mut self.subscriptions[..self.length],
            &mut self.stats,
            now_ms,
            &mut |index, delivery| handler.deliver(index, delivery),
        );
        if context.checkpoint().is_err() {
            return Ok(Err(RuntimeError::Stopped));
        }
        if !handler.permit_receive() {
            return Ok(Ok(false));
        }
        let Some(frame) = self.port.receive(self.buffer)? else {
            return Ok(Ok(false));
        };
        self.stats.received = self.stats.received.saturating_add(1);
        let result = receive(
            &mut self.subscriptions[..self.length],
            &mut self.stats,
            frame.bytes,
            frame.interface_index,
            now_ms,
            self.limits,
            handler,
        );
        match result {
            Err(RuntimeError::Frame) => {
                self.stats.malformed = self.stats.malformed.saturating_add(1);
            }
            Err(error) => return Ok(Err(error)),
            Ok(()) => {}
        }
        Ok(Ok(true))
    }
    /// Replay a supplied capture through the same policy, validation and subscriber state.
    /// Replay timestamps use the caller monotonic domain; they never set system clocks.
    /// # Errors
    /// Backwards replay time, subscriber deadline overflow or malformed/protected packet.
    pub fn replay(
        &mut self,
        bytes: &[u8],
        interface: Option<u32>,
        now_ms: u64,
        mut deliver: impl FnMut(usize, Delivery<'_>) -> bool,
    ) -> Result<(), RuntimeError> {
        self.replay_with_handler(bytes, interface, now_ms, &mut deliver)
    }
    /// Replay a capture with access to each admitted SV sample's grandmaster identity.
    /// # Errors
    /// Same validation, time and capacity errors as [`Self::replay`].
    pub fn replay_with_handler(
        &mut self,
        bytes: &[u8],
        interface: Option<u32>,
        now_ms: u64,
        handler: &mut impl EthernetRuntimeHandler,
    ) -> Result<(), RuntimeError> {
        if now_ms < self.last_now_ms {
            return Err(RuntimeError::Clock);
        }
        if bytes.len() > self.buffer.len() {
            return Err(RuntimeError::Frame);
        }
        self.last_now_ms = now_ms;
        self.stats.received = self.stats.received.saturating_add(1);
        let result = receive(
            &mut self.subscriptions[..self.length],
            &mut self.stats,
            bytes,
            interface,
            now_ms,
            self.limits,
            handler,
        );
        if matches!(result, Err(RuntimeError::Frame)) {
            self.stats.malformed = self.stats.malformed.saturating_add(1);
        }
        result
    }
    /// Send one caller-prepared frame; retain and retry it externally on port backpressure.
    /// # Errors
    /// Port injection failure; successful injection increments the counter exactly once.
    pub fn transmit(&mut self, bytes: &[u8]) -> Result<(), P::Error> {
        self.port.transmit(bytes)?;
        self.stats.transmitted = self.stats.transmitted.saturating_add(1);
        Ok(())
    }
    /// Committed GOOSE state for this subscription between deliveries.
    #[must_use]
    pub fn goose_subscriber(&self, index: usize) -> Option<&GooseSubscriber> {
        match self
            .subscriptions
            .get(..self.length)?
            .get(index)?
            .inner
            .as_ref()?
        {
            Subscription::Goose { state, .. } => Some(state),
            Subscription::Sample { .. } => None,
        }
    }
    /// Committed protocol state for the selected SV subscription, between deliveries.
    #[must_use]
    pub fn sample_subscriber(&self, index: usize) -> Option<&SampledValuesSubscriber> {
        match self
            .subscriptions
            .get(..self.length)?
            .get(index)?
            .inner
            .as_ref()?
        {
            Subscription::Sample { state, .. } => Some(state),
            Subscription::Goose { .. } => None,
        }
    }
    /// Current bounded counters.
    pub const fn statistics(&self) -> Statistics {
        self.stats
    }
    /// Stop polling and return the owned adapter; dropping it closes the backend.
    pub fn into_port(self) -> P {
        self.port
    }
}
fn expire<T, L>(
    subscriptions: &mut [impl SubscriptionStorage<T, L>],
    stats: &mut Statistics,
    now: u64,
    deliver: &mut impl FnMut(usize, Delivery<'_>) -> bool,
) {
    for (id, slot) in subscriptions.iter_mut().enumerate() {
        let Some(Subscription::Goose { state, .. }) = slot.subscription() else {
            continue;
        };
        let mut candidate = state.clone();
        if candidate.poll_expired(now).unwrap_or(false) {
            if deliver(id, Delivery::Expired) {
                *state = candidate;
                stats.expired = stats.expired.saturating_add(1);
            } else {
                stats.backpressure = stats.backpressure.saturating_add(1);
            }
        }
    }
}
#[allow(
    clippy::too_many_lines,
    reason = "one bounded frame dispatch keeps admission and commit ordering visible"
)]
fn receive<T: AsRef<str>, L: SampleWidth>(
    subscriptions: &mut [impl SubscriptionStorage<T, L>],
    stats: &mut Statistics,
    bytes: &[u8],
    interface: Option<u32>,
    now: u64,
    limits: ApduLimits,
    handler: &mut impl EthernetRuntimeHandler,
) -> Result<(), RuntimeError> {
    let frame =
        decode_ethernet_frame(bytes, EthernetLimits::default()).map_err(|_| RuntimeError::Frame)?;
    if !matches!(frame.ether_type, GOOSE_ETHERTYPE | SAMPLED_VALUES_ETHERTYPE) {
        stats.rejected = stats.rejected.saturating_add(1);
        return Ok(());
    }
    // L2 captures can include zero padding after the declared application PDU.
    let app = captured_application(frame.payload, limits.max_apdu_octets)
        .map_err(|_| RuntimeError::Frame)?;
    if app.reserved_1 != 0 || app.reserved_2 != 0 {
        return Err(RuntimeError::Frame);
    }
    let mut matched = false;
    if frame.ether_type == GOOSE_ETHERTYPE {
        let pdu = decode_goose_apdu(app.apdu, limits).map_err(|_| RuntimeError::Frame)?;
        if pdu.security.is_some() {
            return Err(RuntimeError::Frame);
        }
        for (id, slot) in subscriptions.iter_mut().enumerate() {
            let Some(sub) = slot.subscription() else {
                continue;
            };
            let Subscription::Goose {
                admission,
                reference,
                data_set,
                entries,
                state,
            } = sub
            else {
                continue;
            };
            if !admission.accepts(frame, app, interface)
                || reference.as_ref() != pdu.control_block_reference
            {
                continue;
            }
            matched = true;
            if data_set.as_ref() != pdu.data_set || *entries != pdu.data_entry_count {
                stats.rejected = stats.rejected.saturating_add(1);
                continue;
            }
            let mut candidate = state.clone();
            match candidate
                .receive(pdu.message(), now)
                .map_err(|_| RuntimeError::Clock)?
            {
                GooseReceiveOutcome::Accepted(
                    GooseObservation::Duplicate | GooseObservation::OutOfOrder,
                ) => stats.stale = stats.stale.saturating_add(1),
                GooseReceiveOutcome::Accepted(observation) => {
                    if handler.deliver(id, Delivery::Goose(pdu, observation)) {
                        *state = candidate;
                        stats.delivered = stats.delivered.saturating_add(1);
                    } else {
                        stats.backpressure = stats.backpressure.saturating_add(1);
                    }
                }
                GooseReceiveOutcome::Rejected(_) => {
                    stats.rejected = stats.rejected.saturating_add(1);
                }
            }
        }
    } else {
        matched = receive_samples(subscriptions, stats, frame, app, interface, limits, handler)?;
    }
    if !matched {
        stats.rejected = stats.rejected.saturating_add(1);
    }
    Ok(())
}

// Each subscriber decodes only its configured profile. Independent BER/fixed subscriptions may
// share a runtime; failure in one profile never retries that subscriber with another encoding.
fn receive_samples<T: AsRef<str>, L: SampleWidth>(
    subscriptions: &mut [impl SubscriptionStorage<T, L>],
    stats: &mut Statistics,
    frame: EthernetFrame<'_>,
    app: ApplicationPdu<'_>,
    interface: Option<u32>,
    limits: ApduLimits,
    handler: &mut impl EthernetRuntimeHandler,
) -> Result<bool, RuntimeError> {
    let mut matched = false;
    let mut decoded = false;
    let mut malformed = false;
    for slot in subscriptions.iter_mut() {
        if let Some(Subscription::Sample {
            refused_in_frame, ..
        }) = slot.subscription()
        {
            *refused_in_frame = false;
        }
    }
    for encoding in [
        SvNumericEncoding::BerInteger,
        SvNumericEncoding::FixedWidth,
        SvNumericEncoding::FixedWidthMode8,
    ] {
        let active=subscriptions.iter_mut().any(|slot|matches!(slot.subscription(),Some(Subscription::Sample {admission,encoding:selected,..}) if *selected==encoding && admission.accepts(frame,app,interface)));
        if !active {
            continue;
        }
        let Ok(pdu) = decode_sampled_values_apdu_with_encoding(app.apdu, limits, encoding) else {
            malformed = true;
            stats.rejected = stats.rejected.saturating_add(1);
            continue;
        };
        decoded = true;
        for row in pdu.asdus_with_gm_identity() {
            let row = row.map_err(|_| RuntimeError::Frame)?;
            let asdu = row.asdu;
            for (id, slot) in subscriptions.iter_mut().enumerate() {
                let Some(sub) = slot.subscription() else {
                    continue;
                };
                let Subscription::Sample {
                    admission,
                    stream,
                    data_set,
                    layout,
                    encoding: selected,
                    state,
                    refused_in_frame,
                } = sub
                else {
                    continue;
                };
                if *selected != encoding
                    || !admission.accepts(frame, app, interface)
                    || stream.as_ref() != asdu.stream_id
                {
                    continue;
                }
                matched = true;
                if *refused_in_frame {
                    continue;
                }
                if data_set.as_ref().map(AsRef::as_ref) != asdu.data_set
                    || layout.byte_len() != asdu.sample.len()
                {
                    stats.rejected = stats.rejected.saturating_add(1);
                    continue;
                }
                let mut candidate = state.clone();
                match candidate.receive(asdu.message()) {
                    SampledValuesReceiveOutcome::Accepted(
                        SampledValuesObservation::Duplicate | SampledValuesObservation::OutOfOrder,
                    ) => stats.stale = stats.stale.saturating_add(1),
                    SampledValuesReceiveOutcome::Accepted(observation) => {
                        if handler.deliver_sample(id, row, observation) {
                            *state = candidate;
                            stats.delivered = stats.delivered.saturating_add(1);
                        } else {
                            *refused_in_frame = true;
                            stats.backpressure = stats.backpressure.saturating_add(1);
                        }
                    }
                    SampledValuesReceiveOutcome::Rejected(_) => {
                        stats.rejected = stats.rejected.saturating_add(1);
                    }
                }
            }
        }
    }
    if malformed && !decoded {
        return Err(RuntimeError::Frame);
    }
    Ok(matched)
}
