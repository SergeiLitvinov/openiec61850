//! Explicit synchronous adapter with a fixed caller deadline and no request replay.
//! Report callbacks execute inline; applications must bound their work and retention.
pub use super::error::IedError;
use super::{DataSelection, DataSetReference, IedClient};
use crate::client::discovery::{DiscoveryEvent, DiscoveryLimits, OnlineModel};
use crate::client::rcb::{UrcbAttribute, UrcbReference, UrcbValue};
use crate::client::{MmsClientError, MmsClientEvent, MmsClientState, ServiceResult};
use crate::data::Data;
use crate::data_reference::DataReference;
use crate::runner::{IdentifyResult, OwnedData, ReadResult};
use crate::variable_access::{
    WriteResult,
    information_report::{InformationReportLimits, OwnedInformationReport},
};
use openiec61850_platform::{ByteStream, OperationContext};
use std::time::Duration;

/// Borrows one owned client exclusively, so another caller cannot steal responses.
/// No worker thread, async runtime, automatic retries or internal report queue is created.
pub struct BlockingIedClient<'a, S: ByteStream> {
    pub(super) client: &'a mut IedClient<S>,
    pub(super) reports: Option<Box<dyn FnMut(OwnedInformationReport) + 'a>>,
    pub(super) monitor_active: bool,
}
impl<'a, S: ByteStream> BlockingIedClient<'a, S> {
    pub(super) fn new(client: &'a mut IedClient<S>) -> Self {
        Self {
            client,
            reports: None,
            monitor_active: false,
        }
    }
    /// Enable reports and install an inline bounded-work handler before subscriptions.
    /// # Errors
    /// The connection must be Ready.
    pub fn on_report(
        &mut self,
        limits: InformationReportLimits,
        handler: impl FnMut(OwnedInformationReport) + 'a,
    ) -> Result<(), IedError<S::Error>> {
        self.client.client.enable_information_reports(limits)?;
        self.reports = Some(Box::new(handler));
        self.monitor_active = false;
        Ok(())
    }
    fn next(
        &mut self,
        context: OperationContext<'_>,
    ) -> Result<MmsClientEvent, IedError<S::Error>> {
        loop {
            match self.client.poll(context, context.now_ms())? {
                MmsClientEvent::Progress => {}
                MmsClientEvent::WouldBlock => std::thread::sleep(Duration::from_millis(1)),
                MmsClientEvent::InformationReport(report) => {
                    let Some(handler) = &mut self.reports else {
                        self.client.disconnect();
                        return Err(IedError::Invalid("report handler required"));
                    };
                    handler(report);
                }
                event => return Ok(event),
            }
        }
    }
    pub(super) fn response(
        &mut self,
        id: u32,
        context: OperationContext<'_>,
    ) -> Result<MmsClientEvent, IedError<S::Error>> {
        let event = self.next(context)?;
        let actual = match &event {
            MmsClientEvent::Identified { invoke_id, .. }
            | MmsClientEvent::Read { invoke_id, .. }
            | MmsClientEvent::Write { invoke_id, .. }
            | MmsClientEvent::Service { invoke_id, .. }
            | MmsClientEvent::UrcbRead { invoke_id, .. }
            | MmsClientEvent::Negative { invoke_id, .. } => Some(*invoke_id),
            _ => None,
        };
        if actual != Some(id) {
            self.client.disconnect();
            return Err(IedError::Invalid("unexpected IED response"));
        }
        match event {
            MmsClientEvent::Negative { result, .. } => Err(IedError::Negative(result)),
            event => Ok(event),
        }
    }
    pub(super) fn service(
        &mut self,
        id: u32,
        context: OperationContext<'_>,
    ) -> Result<ServiceResult, IedError<S::Error>> {
        match self.response(id, context)? {
            MmsClientEvent::Service { result, .. } => Ok(result),
            _ => Err(IedError::Invalid("unexpected service result")),
        }
    }
    /// Finish pending association establishment under the caller's fixed deadline.
    /// # Errors
    /// Invalid state, rejection, cancellation or transport failure.
    pub fn associate(&mut self, context: OperationContext<'_>) -> Result<(), IedError<S::Error>> {
        if self.client.state() == MmsClientState::Ready {
            return Ok(());
        }
        if self.client.state() != MmsClientState::Connecting {
            return Err(MmsClientError::NotReady(self.client.state()).into());
        }
        match self.next(context)? {
            MmsClientEvent::Associated => Ok(()),
            _ => Err(IedError::Invalid("unexpected association result")),
        }
    }
    /// Read the server identity.
    /// # Errors
    /// Local/remote request error, cancellation or timeout.
    pub fn identify(
        &mut self,
        context: OperationContext<'_>,
    ) -> Result<IdentifyResult, IedError<S::Error>> {
        let id = self.client.identify(context.deadline_ms())?;
        match self.response(id, context)? {
            MmsClientEvent::Identified { result, .. } => Ok(result),
            _ => Err(IedError::Invalid("unexpected Identify result")),
        }
    }
    /// Read one IEC reference and return an owned application value.
    /// # Errors
    /// Access denial/missing object, request failure or cancellation.
    pub fn read_value(
        &mut self,
        reference: &DataReference,
        context: OperationContext<'_>,
    ) -> Result<OwnedData, IedError<S::Error>> {
        let id = self.client.read_value(reference, context.deadline_ms())?;
        match self.response(id, context)? {
            MmsClientEvent::Read { mut results, .. } if results.len() == 1 => {
                match results.remove(0) {
                    ReadResult::Success(value) => Ok(value),
                    ReadResult::Failure(code) => Err(IedError::Access(code)),
                }
            }
            _ => Err(IedError::Invalid("unexpected Read result")),
        }
    }
    /// Write one IEC reference; a lost acknowledgement never causes a retry.
    /// # Errors
    /// Access/type error, cancellation or uncertain transport outcome.
    pub fn write_value(
        &mut self,
        reference: &DataReference,
        value: Data<'_>,
        context: OperationContext<'_>,
    ) -> Result<(), IedError<S::Error>> {
        let id = self
            .client
            .write_value(reference, value, context.deadline_ms())?;
        self.write_ack(id, context)
    }
    pub(super) fn write_ack(
        &mut self,
        id: u32,
        context: OperationContext<'_>,
    ) -> Result<(), IedError<S::Error>> {
        match self.response(id, context)? {
            MmsClientEvent::Write { results, .. } if results.len() == 1 => match results[0] {
                WriteResult::Success => Ok(()),
                WriteResult::Failure(code) => Err(IedError::Access(code)),
            },
            _ => Err(IedError::Invalid("unexpected Write result")),
        }
    }
    /// Read mixed scalar/array/component references, retaining individual access failures.
    /// # Errors
    /// Request, transport, cancellation or deadline error.
    pub fn read_values(
        &mut self,
        selections: &[DataSelection],
        context: OperationContext<'_>,
    ) -> Result<Vec<ReadResult>, IedError<S::Error>> {
        let id = self.client.read_values(selections, context.deadline_ms())?;
        match self.response(id, context)? {
            MmsClientEvent::Read { results, .. } => Ok(results),
            _ => Err(IedError::Invalid("unexpected Read result")),
        }
    }
    /// Write selected members with explicit ordered per-item results.
    /// # Errors
    /// Count mismatch, request, transport, cancellation or deadline error.
    pub fn write_values(
        &mut self,
        selections: &[DataSelection],
        values: Vec<Data<'_>>,
        context: OperationContext<'_>,
    ) -> Result<Vec<WriteResult>, IedError<S::Error>> {
        let id = self
            .client
            .write_values(selections, values, context.deadline_ms())?;
        match self.response(id, context)? {
            MmsClientEvent::Write { results, .. } => Ok(results),
            _ => Err(IedError::Invalid("unexpected Write result")),
        }
    }
    /// Discover a bounded complete online snapshot, forwarding interleaved reports.
    /// # Errors
    /// Discovery limits, invalid metadata, cancellation, service or transport failure.
    pub fn discover(
        &mut self,
        limits: DiscoveryLimits,
        context: OperationContext<'_>,
    ) -> Result<OnlineModel, IedError<S::Error>> {
        let mut scan = self
            .client
            .begin_discovery(limits, context.deadline_ms())
            .map_err(IedError::Discovery)?;
        loop {
            match scan
                .poll(self.client, context, context.now_ms())
                .map_err(IedError::Discovery)?
            {
                DiscoveryEvent::Complete(model) => return Ok(model),
                DiscoveryEvent::Progress => {}
                DiscoveryEvent::WouldBlock => std::thread::sleep(Duration::from_millis(1)),
                DiscoveryEvent::InformationReport(report) => {
                    let Some(handler) = &mut self.reports else {
                        scan.abandon(self.client).map_err(IedError::Invalid)?;
                        return Err(IedError::Invalid("report handler required"));
                    };
                    handler(report);
                }
            }
        }
    }
    /// Define an ordered data set using IEC references, including selected array members.
    /// # Errors
    /// Invalid definition, service failure or uncertain transport outcome.
    pub fn create_data_set(
        &mut self,
        name: &DataSetReference,
        members: &[DataSelection],
        context: OperationContext<'_>,
    ) -> Result<(), IedError<S::Error>> {
        let id = self
            .client
            .create_data_set(name, members, context.deadline_ms())?;
        match self.service(id, context)? {
            ServiceResult::DataSetDefined => Ok(()),
            _ => Err(IedError::Invalid("unexpected Define result")),
        }
    }
    /// Obtain owned membership, retaining alternate access.
    /// # Errors
    /// Request, service, transport or cancellation failure.
    pub fn data_set_directory(
        &mut self,
        name: &DataSetReference,
        context: OperationContext<'_>,
    ) -> Result<crate::client::DataSetAttributes, IedError<S::Error>> {
        let id = self
            .client
            .data_set_directory(name, context.deadline_ms())?;
        match self.service(id, context)? {
            ServiceResult::DataSetAttributes(v) => Ok(v),
            _ => Err(IedError::Invalid("unexpected directory result")),
        }
    }
    /// Read a named data set with ordered per-member outcomes.
    /// # Errors
    /// Request, service, transport or cancellation failure.
    pub fn read_data_set(
        &mut self,
        name: &DataSetReference,
        context: OperationContext<'_>,
    ) -> Result<Vec<ReadResult>, IedError<S::Error>> {
        let id = self.client.read_data_set(name, context.deadline_ms())?;
        match self.response(id, context)? {
            MmsClientEvent::Read { results, .. } => Ok(results),
            _ => Err(IedError::Invalid("unexpected data-set Read")),
        }
    }
    /// Write a named data set without hiding partial access failures.
    /// # Errors
    /// Request, service, transport or cancellation failure.
    pub fn write_data_set(
        &mut self,
        name: &DataSetReference,
        values: Vec<Data<'_>>,
        context: OperationContext<'_>,
    ) -> Result<Vec<WriteResult>, IedError<S::Error>> {
        let id = self
            .client
            .write_data_set(name, values, context.deadline_ms())?;
        match self.response(id, context)? {
            MmsClientEvent::Write { results, .. } => Ok(results),
            _ => Err(IedError::Invalid("unexpected data-set Write")),
        }
    }
    /// Delete exactly one named data set and return peer matched/deleted counters.
    /// # Errors
    /// Request, service, transport or cancellation failure.
    pub fn delete_data_set(
        &mut self,
        name: &DataSetReference,
        context: OperationContext<'_>,
    ) -> Result<crate::variable_access::DeleteNamedVariableListResponse, IedError<S::Error>> {
        let id = self.client.delete_data_set(name, context.deadline_ms())?;
        match self.service(id, context)? {
            ServiceResult::DataSetsDeleted(v) => Ok(v),
            _ => Err(IedError::Invalid("unexpected Delete result")),
        }
    }
    /// Read a typed report-control attribute.
    /// # Errors
    /// Local/remote request or response-type failure.
    pub fn read_urcb(
        &mut self,
        reference: &UrcbReference,
        attribute: UrcbAttribute,
        context: OperationContext<'_>,
    ) -> Result<UrcbValue, IedError<S::Error>> {
        let id = self
            .client
            .client
            .read_urcb(reference, attribute, context.deadline_ms())?;
        match self.response(id, context)? {
            MmsClientEvent::UrcbRead { result, .. } => result.map_err(IedError::Access),
            _ => Err(IedError::Invalid("unexpected RCB result")),
        }
    }
    /// Write a typed report-control attribute and await acknowledgement.
    /// # Errors
    /// Access, request, transport or cancellation failure; never replayed.
    pub fn write_urcb(
        &mut self,
        reference: &UrcbReference,
        value: &UrcbValue,
        context: OperationContext<'_>,
    ) -> Result<(), IedError<S::Error>> {
        let id = self
            .client
            .client
            .write_urcb(reference, value, context.deadline_ms())?;
        self.write_ack(id, context)
    }
    /// Conclude/release/EOF under one deadline, forwarding reports until Conclude completes.
    /// # Errors
    /// Peer refusal, request failure or uncertain shutdown outcome.
    pub fn close(&mut self, context: OperationContext<'_>) -> Result<(), IedError<S::Error>> {
        context.checkpoint().map_err(MmsClientError::Stopped)?;
        self.client.close(context.deadline_ms())?;
        match self.next(context)? {
            MmsClientEvent::Closed => Ok(()),
            MmsClientEvent::CloseRefused => Err(IedError::CloseRefused),
            MmsClientEvent::ConcludeRefused(error) => Err(IedError::ConcludeRefused(error)),
            _ => Err(IedError::Invalid("unexpected close result")),
        }
    }
    /// Abort and drain without replay or assuming rollback of earlier mutations.
    /// # Errors
    /// Busy, lifecycle, transport or cancellation failure.
    pub fn abort(&mut self, context: OperationContext<'_>) -> Result<(), IedError<S::Error>> {
        context.checkpoint().map_err(MmsClientError::Stopped)?;
        self.client.abort(context.deadline_ms())?;
        match self.next(context)? {
            MmsClientEvent::Aborted => Ok(()),
            _ => Err(IedError::Invalid("unexpected Abort result")),
        }
    }
}
