//! Typed buffered report control and explicit reservation/resume lifecycle.
//! IEC 61850-8-1 Ed.2.1; PROVISIONAL. Resume is explicit and never automatic after reconnect.
use super::blocking::IedError;
#[cfg(feature = "std")]
use super::reports::UrcbSubscriptionConfig;
#[cfg(feature = "std")]
use crate::ied::blocking::BlockingIedClient;
use crate::{
    client::rcb::{self, RcbError, UrcbReference, UrcbValue},
    data::Data,
    runner::OwnedData,
    variable_access::{ObjectName, ReadRequest, VariableAccess, WriteRequest},
};
#[cfg(feature = "std")]
use crate::{
    client::{MmsClientError, MmsClientEvent},
    runner::ReadResult,
    variable_access::VariableAccessLimits,
};
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use openiec61850_platform::ByteStream;
#[cfg(feature = "std")]
use openiec61850_platform::OperationContext;

mod lifecycle;
pub use lifecycle::{
    BrcbLifecycleContinuation, BrcbLifecycleEvent, BrcbLifecycleResult, BrcbSession,
};

/// Validated buffered RCB address using the explicit BR mapping.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BrcbReference {
    domain: String,
    item: String,
}
impl BrcbReference {
    /// Exact MMS domain of this validated address.
    pub fn domain(&self) -> &str {
        &self.domain
    }
    /// Exact MMS RCB item (without an attribute suffix), including any indexed instance.
    pub fn item_name(&self) -> &str {
        &self.item
    }
    /// Construct a bounded domain/LN/RCB reference, rejecting ambiguous identifiers.
    /// # Errors
    /// Invalid or oversized reference component.
    pub fn new(domain: &str, logical_node: &str, name: &str) -> Result<Self, RcbError> {
        UrcbReference::new(domain, logical_node, name)?;
        Ok(Self {
            domain: domain.into(),
            item: format!("{logical_node}$BR${name}"),
        })
    }
}
pub use crate::caller_ied::rcb::BrcbAttribute;
/// Owned BRCB attribute value; variant determines the write destination.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum BrcbValue {
    /// Shared report attribute with its existing validation.
    Common(UrcbValue),
    /// Read-only buffered sequence number.
    SequenceNumber(u16),
    /// Buffered resume identity.
    EntryId([u8; 8]),
    /// Read-only entry time.
    TimeOfEntry([u8; 6]),
    /// Explicit buffer purge command.
    PurgeBuffer(bool),
    /// Reservation time in seconds, -1 or nonnegative.
    ReservationTime(i16),
    /// Read-only owner identity, at most 64 octets.
    Owner(Vec<u8>),
}
impl BrcbValue {
    /// Decode one field with the buffered type and width constraints.
    /// # Errors
    /// Unsupported field or invalid peer value.
    pub fn from_data(attribute: BrcbAttribute, value: OwnedData) -> Result<Self, &'static str> {
        attribute.name()?;
        let malformed = "invalid BRCB value type or width";
        Ok(match (attribute, value) {
            (BrcbAttribute::Common(a), v) => {
                Self::Common(rcb::decode(a, v).map_err(|_| malformed)?)
            }
            (BrcbAttribute::SequenceNumber, OwnedData::Unsigned(v)) => {
                Self::SequenceNumber(v.try_into().map_err(|_| malformed)?)
            }
            (BrcbAttribute::EntryId, OwnedData::OctetString(v)) => {
                Self::EntryId(v.try_into().map_err(|_| malformed)?)
            }
            (BrcbAttribute::TimeOfEntry, OwnedData::BinaryTime(v)) => {
                Self::TimeOfEntry(v.try_into().map_err(|_| malformed)?)
            }
            (BrcbAttribute::PurgeBuffer, OwnedData::Boolean(v)) => Self::PurgeBuffer(v),
            (BrcbAttribute::ReservationTime, OwnedData::Integer(v))
                if (-1..=32767).contains(&v) =>
            {
                Self::ReservationTime(v.try_into().map_err(|_| malformed)?)
            }
            (BrcbAttribute::Owner, OwnedData::OctetString(v)) if v.len() <= 64 => Self::Owner(v),
            _ => return Err(malformed),
        })
    }
    /// Owned MMS representation; this conversion does not authorize a Write.
    pub fn to_data(&self) -> OwnedData {
        match self {
            Self::Common(v) => v.to_data(),
            Self::SequenceNumber(v) => OwnedData::Unsigned(u64::from(*v)),
            Self::EntryId(v) => OwnedData::OctetString(v.to_vec()),
            Self::TimeOfEntry(v) => OwnedData::BinaryTime(v.to_vec()),
            Self::PurgeBuffer(v) => OwnedData::Boolean(*v),
            Self::ReservationTime(v) => OwnedData::Integer(i64::from(*v)),
            Self::Owner(v) => OwnedData::OctetString(v.clone()),
        }
    }
    /// Validate writability before a request is queued.
    /// # Errors
    /// Read-only, invalid or unsupported field.
    pub fn as_write(&self) -> Result<Data<'_>, &'static str> {
        self.attribute().name()?;
        match self {
            Self::Common(v) => v.as_write().map_err(|_| "invalid common BRCB Write"),
            Self::EntryId(v) => Ok(Data::OctetString(v)),
            Self::PurgeBuffer(v) => Ok(Data::Boolean(*v)),
            Self::ReservationTime(v) if *v >= -1 => Ok(Data::Integer(i64::from(*v))),
            _ => Err("read-only or invalid BRCB attribute"),
        }
    }
    /// Attribute represented by this value.
    pub fn attribute(&self) -> BrcbAttribute {
        match self {
            Self::Common(v) => BrcbAttribute::Common(v.attribute()),
            Self::SequenceNumber(_) => BrcbAttribute::SequenceNumber,
            Self::EntryId(_) => BrcbAttribute::EntryId,
            Self::TimeOfEntry(_) => BrcbAttribute::TimeOfEntry,
            Self::PurgeBuffer(_) => BrcbAttribute::PurgeBuffer,
            Self::ReservationTime(_) => BrcbAttribute::ReservationTime,
            Self::Owner(_) => BrcbAttribute::Owner,
        }
    }
}
impl<S: ByteStream> super::IedClient<S> {
    /// Queue a single BRCB Read without I/O. Poll for a correlated ordinary Read
    /// event, then decode its successful value with `BrcbValue::from_data`.
    /// # Errors
    /// Invalid field, client state, request limits or encoding failure.
    pub fn begin_brcb_read(
        &mut self,
        reference: &BrcbReference,
        attribute: BrcbAttribute,
        deadline_ms: u64,
    ) -> Result<u32, IedError<S::Error>> {
        let item = format!(
            "{}${}",
            reference.item,
            attribute.name().map_err(IedError::Invalid)?
        );
        Ok(self.client.read(
            &ReadRequest {
                specification_with_result: false,
                variables: VariableAccess::ListOfVariables(vec![ObjectName::DomainSpecific {
                    domain_id: reference.domain.as_bytes(),
                    item_id: item.as_bytes(),
                }]),
            },
            self.limits,
            deadline_ms,
        )?)
    }
    /// Queue a validated single BRCB Write without I/O or implicit reservation,
    /// purge, enable or replay. Poll for the correlated ordinary Write event.
    /// # Errors
    /// Invalid/read-only field, client state, request limits or encoding failure.
    pub fn begin_brcb_write(
        &mut self,
        reference: &BrcbReference,
        value: &BrcbValue,
        deadline_ms: u64,
    ) -> Result<u32, IedError<S::Error>> {
        let data = value.as_write().map_err(IedError::Invalid)?;
        let item = format!(
            "{}${}",
            reference.item,
            value.attribute().name().map_err(IedError::Invalid)?
        );
        Ok(self.client.write(
            &WriteRequest {
                variables: VariableAccess::ListOfVariables(vec![ObjectName::DomainSpecific {
                    domain_id: reference.domain.as_bytes(),
                    item_id: item.as_bytes(),
                }]),
                values: vec![data],
            },
            self.limits,
            deadline_ms,
        )?)
    }
}
#[cfg(feature = "std")]
impl<'a, S: ByteStream> BlockingIedClient<'a, S> {
    /// Read one BRCB field, retaining peer access failures and exact buffered widths.
    /// # Errors
    /// Invalid attribute, access denial, malformed value, request or transport failure.
    pub fn read_brcb(
        &mut self,
        reference: &BrcbReference,
        attribute: BrcbAttribute,
        context: OperationContext<'_>,
    ) -> Result<BrcbValue, IedError<S::Error>> {
        let item = format!(
            "{}${}",
            reference.item,
            attribute.name().map_err(IedError::Invalid)?
        );
        let id = self.client.mms_mut().read(
            &ReadRequest {
                specification_with_result: false,
                variables: VariableAccess::ListOfVariables(vec![ObjectName::DomainSpecific {
                    domain_id: reference.domain.as_bytes(),
                    item_id: item.as_bytes(),
                }]),
            },
            VariableAccessLimits::default(),
            context.deadline_ms(),
        )?;
        let data = match self.response(id, context)? {
            MmsClientEvent::Read { mut results, .. } if results.len() == 1 => {
                match results.remove(0) {
                    ReadResult::Success(v) => v,
                    ReadResult::Failure(code) => return Err(IedError::Access(code)),
                }
            }
            _ => return Err(IedError::Invalid("unexpected BRCB Read result")),
        };
        let malformed = || IedError::Invalid("invalid BRCB value type or width");
        Ok(match (attribute, data) {
            (BrcbAttribute::Common(a), value) => {
                BrcbValue::Common(rcb::decode(a, value).map_err(MmsClientError::ReportControl)?)
            }
            (BrcbAttribute::SequenceNumber, OwnedData::Unsigned(v)) => {
                BrcbValue::SequenceNumber(v.try_into().map_err(|_| malformed())?)
            }
            (BrcbAttribute::EntryId, OwnedData::OctetString(v)) => {
                BrcbValue::EntryId(v.try_into().map_err(|_| malformed())?)
            }
            (BrcbAttribute::TimeOfEntry, OwnedData::BinaryTime(v)) => {
                BrcbValue::TimeOfEntry(v.try_into().map_err(|_| malformed())?)
            }
            (BrcbAttribute::PurgeBuffer, OwnedData::Boolean(v)) => BrcbValue::PurgeBuffer(v),
            (BrcbAttribute::ReservationTime, OwnedData::Integer(v))
                if (-1..=32767).contains(&v) =>
            {
                BrcbValue::ReservationTime(v.try_into().map_err(|_| malformed())?)
            }
            (BrcbAttribute::Owner, OwnedData::OctetString(v)) if v.len() <= 64 => {
                BrcbValue::Owner(v)
            }
            _ => return Err(malformed()),
        })
    }
    /// Write one typed BRCB field. Purging/resuming is explicit, with no mutation replay.
    /// # Errors
    /// Read-only/invalid attribute, request, service or transport failure.
    pub fn write_brcb(
        &mut self,
        reference: &BrcbReference,
        value: &BrcbValue,
        context: OperationContext<'_>,
    ) -> Result<(), IedError<S::Error>> {
        let item = format!(
            "{}${}",
            reference.item,
            value.attribute().name().map_err(IedError::Invalid)?
        );
        let data = match value {
            BrcbValue::Common(v) => v.as_write().map_err(MmsClientError::ReportControl)?,
            BrcbValue::EntryId(v) => Data::OctetString(v),
            BrcbValue::PurgeBuffer(v) => Data::Boolean(*v),
            BrcbValue::ReservationTime(v) if *v >= -1 => Data::Integer(i64::from(*v)),
            _ => return Err(IedError::Invalid("read-only or invalid BRCB attribute")),
        };
        let id = self.client.mms_mut().write(
            &WriteRequest {
                variables: VariableAccess::ListOfVariables(vec![ObjectName::DomainSpecific {
                    domain_id: reference.domain.as_bytes(),
                    item_id: item.as_bytes(),
                }]),
                values: vec![data],
            },
            VariableAccessLimits::default(),
            context.deadline_ms(),
        )?;
        self.write_ack(id, context)
    }
    /// Configure/enable buffered reporting with explicit ownership and resume policy.
    /// No automatic purge, replay or assumption of continuity occurs after reconnect.
    /// # Errors
    /// Invalid configuration, active BRCB, peer rejection or partial configuration failure.
    /// Failures after the first ownership mutation disconnect; a buffered reservation may
    /// remain until its server-side ResvTms expires, so applications must reconcile ownership.
    pub fn subscribe_brcb<'s>(
        &'s mut self,
        reference: &BrcbReference,
        config: UrcbSubscriptionConfig,
        reservation_seconds: Option<i16>,
        resume: Option<[u8; 8]>,
        context: OperationContext<'_>,
    ) -> Result<BrcbSubscription<'s, 'a, S>, IedError<S::Error>> {
        if self.reports.is_none() {
            return Err(IedError::Invalid(
                "install report handler before subscribing",
            ));
        }
        let continuation = self.client.begin_brcb_subscription(
            reference,
            config,
            reservation_seconds,
            resume,
            context.deadline_ms(),
        )?;
        let BrcbLifecycleResult::Activated(session) =
            lifecycle::blocking(self, continuation, context)?
        else {
            return Err(IedError::Invalid("unexpected BRCB activation outcome"));
        };
        Ok(BrcbSubscription {
            client: self,
            reference: session.reference,
            reserved: session.reserved,
            report_id: session.report_id,
            data_set: session.data_set,
            active: true,
        })
    }
}
/// Exclusive buffered subscription; drop disconnects without issuing hidden wire mutations.
#[cfg(feature = "std")]
pub struct BrcbSubscription<'s, 'a, S: ByteStream> {
    client: &'s mut BlockingIedClient<'a, S>,
    reference: BrcbReference,
    reserved: bool,
    report_id: String,
    data_set: String,
    active: bool,
}
#[cfg(feature = "std")]
impl<'a, S: ByteStream> BrcbSubscription<'_, 'a, S> {
    /// Deliver a complete report, automatically establishing/recovering a GI snapshot.
    /// Requires a monitor installed before subscription and a configuration prepared with managed().
    /// # Errors
    /// Wrong monitor, bounded recovery exhaustion, report failure, cancellation or timeout.
    pub fn next_report(
        &mut self,
        monitor: &super::report_monitor::ReportMonitor,
        context: OperationContext<'_>,
    ) -> Result<super::report_monitor::ReportUpdate, IedError<S::Error>> {
        if !monitor.matches(&self.report_id, super::report_data::ReportClass::Buffered) {
            return Err(IedError::Invalid("monitor does not match subscription"));
        }
        let reference = self.reference.clone();
        self.client
            .next_monitored_report(monitor, context, |client, context| {
                client.write_brcb(
                    &reference,
                    &BrcbValue::Common(UrcbValue::GeneralInterrogation(true)),
                    context,
                )
            })
    }
    /// Other application operations share the same report callback and association.
    pub fn client_mut(&mut self) -> &mut BlockingIedClient<'a, S> {
        self.client
    }
    /// Request GI; report delivery/completeness is observed separately.
    /// # Errors
    /// Access, cancellation, request or transport failure.
    pub fn general_interrogation(
        &mut self,
        context: OperationContext<'_>,
    ) -> Result<(), IedError<S::Error>> {
        self.client.write_brcb(
            &self.reference,
            &BrcbValue::Common(UrcbValue::GeneralInterrogation(true)),
            context,
        )
    }
    /// Disable reports and release a reservation acquired by this subscription.
    /// # Errors
    /// Failure disconnects, with potentially retained server-side buffered reservation.
    pub fn unsubscribe(mut self, context: OperationContext<'_>) -> Result<(), IedError<S::Error>> {
        let mut session = lifecycle::owned_session(
            self.client.client,
            self.reference.clone(),
            self.reserved,
            self.report_id.clone(),
            self.data_set.clone(),
        );
        let continuation = session.begin_release(self.client.client, context.deadline_ms())?;
        self.active = false;
        match lifecycle::blocking(self.client, continuation, context)? {
            BrcbLifecycleResult::Released => Ok(()),
            BrcbLifecycleResult::Activated(_) => {
                Err(IedError::Invalid("unexpected BRCB release outcome"))
            }
        }
    }
}
#[cfg(feature = "std")]
impl<S: ByteStream> Drop for BrcbSubscription<'_, '_, S> {
    fn drop(&mut self) {
        if self.active {
            self.client.client.disconnect();
        }
    }
}

mod snapshot;
pub use snapshot::{BrcbSnapshotContinuation, BrcbSnapshotEvent};

/// Buffered next-report polling, sharing the explicit snapshot/recovery driver.
pub type BrcbReportContinuation<E> = BrcbSnapshotContinuation<E>;
/// Buffered delivery events, including continuous updates and recovered GI baselines.
pub use BrcbSnapshotEvent as BrcbReportEvent;
