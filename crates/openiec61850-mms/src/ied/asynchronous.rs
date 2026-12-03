//! Runtime-independent Future adapter. No executor, thread, blocking wait or replay is created.
use super::{IedClient, blocking::IedError};
use crate::{
    client::{MmsClientError, MmsClientEvent, MmsClientState},
    data::Data,
    data_reference::DataReference,
    runner::{IdentifyResult, OwnedData, ReadResult},
    variable_access::{
        WriteResult,
        information_report::{InformationReportLimits, OwnedInformationReport},
    },
};
use alloc::boxed::Box;
use alloc::vec::Vec;
use core::{
    future::Future,
    pin::Pin,
    task::{Context, Poll, Waker},
};
use openiec61850_platform::{ByteStream, OperationContext};
mod compound;
mod control;
mod edit;
#[cfg(feature = "scl")]
mod scl_inputs;
mod settings;
#[cfg(feature = "scl")]
pub use scl_inputs::SclReportSession;
mod upload;
pub use control::{AsyncControlOutcome, AsyncControlRecovery};
pub use edit::{
    AsyncSettingGroupEdit, AsyncSettingMetadataSnapshot, SettingGroupEditConfig,
    SettingMetadataSnapshotLimits,
};

/// Runtime-owned readiness/timer registration for one exclusive client operation.
/// Implementations must arm a timer in the OperationContext clock domain, replace old
/// registrations, and arrange a wake no later than wake_at_ms even without socket activity.
/// They may additionally register readable/writable readiness on the supplied transport.
/// Registration happens BEFORE transport polling, avoiding an edge-triggered lost wake.
/// Methods must not block or retain a borrowed transport. A timer also bounds cancellation latency.
pub trait IedWake<S: ByteStream> {
    /// Register this task's waker and absolute timer deadline. Never wake immediately merely
    /// because registration occurred; a permanently-ready socket must not cause busy polling.
    fn arm(&mut self, stream: Option<&S>, waker: &Waker, wake_at_ms: u64);
    /// Remove registrations when the operation finishes or its future is dropped.
    fn disarm(&mut self);
}

/// Exclusive asynchronous application adapter with inline, bounded report delivery.
pub struct AsyncIedClient<'a, S: ByteStream, W: IedWake<S>> {
    client: &'a mut IedClient<S>,
    wake: &'a mut W,
    reports: Option<Box<dyn FnMut(OwnedInformationReport) + 'a>>,
}
impl<S: ByteStream> IedClient<S> {
    /// Borrow the client and caller-supplied runtime registration for async operations.
    pub fn asynchronous<'a, W: IedWake<S>>(
        &'a mut self,
        wake: &'a mut W,
    ) -> AsyncIedClient<'a, S, W> {
        AsyncIedClient {
            client: self,
            wake,
            reports: None,
        }
    }
}
#[derive(Clone, Copy)]
enum Expected {
    Association,
    Response(u32),
    Close,
    Abort,
}
struct Completion<'b, 'a, 'c, S: ByteStream, W: IedWake<S>> {
    adapter: &'b mut AsyncIedClient<'a, S, W>,
    context: OperationContext<'c>,
    expected: Expected,
    complete: bool,
}
impl<S: ByteStream, W: IedWake<S>> Future for Completion<'_, '_, '_, S, W> {
    type Output = Result<MmsClientEvent, IedError<S::Error>>;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        assert!(!this.complete, "completed IED future polled again");
        let wake_at = this
            .context
            .now_ms()
            .saturating_add(10)
            .min(this.context.deadline_ms());
        this.adapter.wake.arm(
            this.adapter.client.client.readiness_transport(),
            cx.waker(),
            wake_at,
        );
        // Bound work even if the peer continuously sends reports or partial transport frames.
        for _ in 0..16 {
            let event = match this
                .adapter
                .client
                .poll(this.context, this.context.now_ms())
            {
                Ok(event) => event,
                Err(error) => return this.finish(Err(error.into())),
            };
            match event {
                MmsClientEvent::WouldBlock => return Poll::Pending,
                MmsClientEvent::Progress => {}
                MmsClientEvent::InformationReport(report) => {
                    if let Some(handler) = &mut this.adapter.reports {
                        handler(report);
                        continue;
                    }
                    this.adapter.client.disconnect();
                    return this.finish(Err(IedError::Invalid("report handler required")));
                }
                event => {
                    let matches = match (&this.expected, &event) {
                        (Expected::Association, MmsClientEvent::Associated)
                        | (Expected::Abort, MmsClientEvent::Aborted)
                        | (
                            Expected::Close,
                            MmsClientEvent::Closed
                            | MmsClientEvent::CloseRefused
                            | MmsClientEvent::ConcludeRefused(_),
                        ) => true,
                        (
                            Expected::Response(expected),
                            MmsClientEvent::Identified { invoke_id, .. }
                            | MmsClientEvent::Read { invoke_id, .. }
                            | MmsClientEvent::Write { invoke_id, .. }
                            | MmsClientEvent::Service { invoke_id, .. }
                            | MmsClientEvent::UrcbRead { invoke_id, .. }
                            | MmsClientEvent::Negative { invoke_id, .. },
                        ) => expected == invoke_id,
                        _ => false,
                    };
                    if !matches {
                        this.adapter.client.disconnect();
                        return this.finish(Err(IedError::Invalid(
                            "unexpected asynchronous IED response",
                        )));
                    }
                    return this.finish(match event {
                        MmsClientEvent::Negative { result, .. } => Err(IedError::Negative(result)),
                        event => Ok(event),
                    });
                }
            }
        }
        // Actual progress exhausted our fair turn; yield once to the executor.
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}
impl<S: ByteStream, W: IedWake<S>> Completion<'_, '_, '_, S, W> {
    fn finish(
        &mut self,
        result: Result<MmsClientEvent, IedError<S::Error>>,
    ) -> Poll<Result<MmsClientEvent, IedError<S::Error>>> {
        self.complete = true;
        self.adapter.wake.disarm();
        Poll::Ready(result)
    }
}
impl<S: ByteStream, W: IedWake<S>> Drop for Completion<'_, '_, '_, S, W> {
    fn drop(&mut self) {
        if !self.complete {
            self.adapter.wake.disarm();
            self.adapter.client.disconnect();
        }
    }
}
impl<'a, S: ByteStream, W: IedWake<S>> AsyncIedClient<'a, S, W> {
    /// Install an inline handler; it must neither block nor retain unbounded reports.
    /// # Errors
    /// Report configuration requires a ready association.
    pub fn on_report(
        &mut self,
        limits: InformationReportLimits,
        handler: impl FnMut(OwnedInformationReport) + 'a,
    ) -> Result<(), IedError<S::Error>> {
        self.client.client.enable_information_reports(limits)?;
        self.reports = Some(Box::new(handler));
        Ok(())
    }
    async fn completion(
        &mut self,
        expected: Expected,
        context: OperationContext<'_>,
    ) -> Result<MmsClientEvent, IedError<S::Error>> {
        Completion {
            adapter: self,
            context,
            expected,
            complete: false,
        }
        .await
    }
    /// Complete transport association without blocking the executor.
    /// # Errors
    /// Wrong lifecycle, association failure, cancellation or deadline.
    pub async fn associate(
        &mut self,
        context: OperationContext<'_>,
    ) -> Result<(), IedError<S::Error>> {
        match self.client.state() {
            MmsClientState::Ready => return Ok(()),
            MmsClientState::Connecting => {}
            state => return Err(MmsClientError::NotReady(state).into()),
        }
        self.completion(Expected::Association, context).await?;
        Ok(())
    }
    /// Queue one application operation and await its correlated result with report delivery.
    /// The closure must queue exactly one request and return its invocation ID. This supports
    /// typed data-set, file, journal and metadata services without a runtime-specific fork.
    /// Dropping the future after submission disconnects; remote mutation outcome can be unknown.
    /// # Errors
    /// Submission, correlation, remote rejection, cancellation or transport failure.
    pub async fn request(
        &mut self,
        context: OperationContext<'_>,
        submit: impl FnOnce(&mut IedClient<S>, u64) -> Result<u32, MmsClientError<S::Error>>,
    ) -> Result<MmsClientEvent, IedError<S::Error>> {
        context.checkpoint().map_err(MmsClientError::Stopped)?;
        let id = submit(self.client, context.deadline_ms())?;
        self.completion(Expected::Response(id), context).await
    }
    /// Read peer identity.
    /// # Errors
    /// Request, service, transport, cancellation or deadline failure.
    pub async fn identify(
        &mut self,
        context: OperationContext<'_>,
    ) -> Result<IdentifyResult, IedError<S::Error>> {
        match self.request(context, super::IedClient::identify).await? {
            MmsClientEvent::Identified { result, .. } => Ok(result),
            _ => Err(IedError::Invalid("unexpected Identify result")),
        }
    }
    /// Read an owned value by IEC reference.
    /// # Errors
    /// Access denial, request, transport, cancellation or deadline failure.
    pub async fn read_value(
        &mut self,
        reference: &DataReference,
        context: OperationContext<'_>,
    ) -> Result<OwnedData, IedError<S::Error>> {
        match self
            .request(context, |client, deadline| {
                client.read_value(reference, deadline)
            })
            .await?
        {
            MmsClientEvent::Read { mut results, .. } if results.len() == 1 => {
                match results.remove(0) {
                    ReadResult::Success(value) => Ok(value),
                    ReadResult::Failure(code) => Err(IedError::Access(code)),
                }
            }
            _ => Err(IedError::Invalid("unexpected Read result")),
        }
    }
    /// Write a typed IEC value; acceptance is never automatically replayed.
    /// # Errors
    /// Access denial, request, transport, cancellation or uncertain remote outcome.
    pub async fn write_value(
        &mut self,
        reference: &DataReference,
        value: Data<'_>,
        context: OperationContext<'_>,
    ) -> Result<(), IedError<S::Error>> {
        match self
            .request(context, |client, deadline| {
                client.write_value(reference, value, deadline)
            })
            .await?
        {
            MmsClientEvent::Write { results, .. } if results.len() == 1 => match results[0] {
                WriteResult::Success => Ok(()),
                WriteResult::Failure(code) => Err(IedError::Access(code)),
            },
            _ => Err(IedError::Invalid("unexpected Write result")),
        }
    }
    /// Complete MMS Conclude and normal transport release.
    /// # Errors
    /// Peer refusal, lifecycle, transport, cancellation or deadline failure.
    pub async fn close(&mut self, context: OperationContext<'_>) -> Result<(), IedError<S::Error>> {
        context.checkpoint().map_err(MmsClientError::Stopped)?;
        self.client.close(context.deadline_ms())?;
        match self.completion(Expected::Close, context).await? {
            MmsClientEvent::Closed => Ok(()),
            MmsClientEvent::ConcludeRefused(error) => Err(IedError::ConcludeRefused(error)),
            _ => Err(IedError::CloseRefused),
        }
    }
    /// Send ACSE Abort and drain the transport under the original deadline.
    /// Dropping the future after submission disconnects the transport.
    /// # Errors
    /// Busy, lifecycle, transport, cancellation or deadline failure.
    pub async fn abort(&mut self, context: OperationContext<'_>) -> Result<(), IedError<S::Error>> {
        context.checkpoint().map_err(MmsClientError::Stopped)?;
        self.client.abort(context.deadline_ms())?;
        self.completion(Expected::Abort, context).await?;
        Ok(())
    }
}

impl<S: ByteStream, W: IedWake<S>> AsyncIedClient<'_, S, W> {
    /// Read ordered mixed IEC selections with per-item outcomes.
    /// # Errors
    /// Invalid request, service, transport, cancellation or deadline failure.
    pub async fn read_values(
        &mut self,
        selections: &[super::DataSelection],
        context: OperationContext<'_>,
    ) -> Result<Vec<ReadResult>, IedError<S::Error>> {
        match self
            .request(context, |client, deadline| {
                client.read_values(selections, deadline)
            })
            .await?
        {
            MmsClientEvent::Read { results, .. } => Ok(results),
            _ => Err(IedError::Invalid("unexpected Read result")),
        }
    }
    /// Write ordered mixed selections, preserving per-item failure details.
    /// # Errors
    /// Invalid request, service, transport, cancellation or uncertain remote outcome.
    pub async fn write_values(
        &mut self,
        selections: &[super::DataSelection],
        values: Vec<Data<'_>>,
        context: OperationContext<'_>,
    ) -> Result<Vec<WriteResult>, IedError<S::Error>> {
        match self
            .request(context, |client, deadline| {
                client.write_values(selections, values, deadline)
            })
            .await?
        {
            MmsClientEvent::Write { results, .. } => Ok(results),
            _ => Err(IedError::Invalid("unexpected Write result")),
        }
    }
    /// Define a data set without constructing an MMS request.
    /// # Errors
    /// Invalid definition, service, transport, cancellation or uncertain remote outcome.
    pub async fn create_data_set(
        &mut self,
        name: &super::DataSetReference,
        members: &[super::DataSelection],
        context: OperationContext<'_>,
    ) -> Result<(), IedError<S::Error>> {
        match self
            .request(context, |client, deadline| {
                client.create_data_set(name, members, deadline)
            })
            .await?
        {
            MmsClientEvent::Service {
                result: crate::client::ServiceResult::DataSetDefined,
                ..
            } => Ok(()),
            _ => Err(IedError::Invalid("unexpected Define result")),
        }
    }
    /// Read the owned data-set membership with selected paths retained.
    /// # Errors
    /// Request, service, transport, cancellation or deadline failure.
    pub async fn data_set_directory(
        &mut self,
        name: &super::DataSetReference,
        context: OperationContext<'_>,
    ) -> Result<crate::client::DataSetAttributes, IedError<S::Error>> {
        match self
            .request(context, |client, deadline| {
                client.data_set_directory(name, deadline)
            })
            .await?
        {
            MmsClientEvent::Service {
                result: crate::client::ServiceResult::DataSetAttributes(value),
                ..
            } => Ok(value),
            _ => Err(IedError::Invalid("unexpected data-set directory result")),
        }
    }
    /// Read ordered data-set values, retaining per-member access errors.
    /// # Errors
    /// Request, service, transport, cancellation or deadline failure.
    pub async fn read_data_set(
        &mut self,
        name: &super::DataSetReference,
        context: OperationContext<'_>,
    ) -> Result<Vec<ReadResult>, IedError<S::Error>> {
        match self
            .request(context, |client, deadline| {
                client.read_data_set(name, deadline)
            })
            .await?
        {
            MmsClientEvent::Read { results, .. } => Ok(results),
            _ => Err(IedError::Invalid("unexpected data-set Read result")),
        }
    }
    /// Write ordered data-set values without automatic retries.
    /// # Errors
    /// Request, service, transport, cancellation or uncertain remote outcome.
    pub async fn write_data_set(
        &mut self,
        name: &super::DataSetReference,
        values: Vec<Data<'_>>,
        context: OperationContext<'_>,
    ) -> Result<Vec<WriteResult>, IedError<S::Error>> {
        match self
            .request(context, |client, deadline| {
                client.write_data_set(name, values, deadline)
            })
            .await?
        {
            MmsClientEvent::Write { results, .. } => Ok(results),
            _ => Err(IedError::Invalid("unexpected data-set Write result")),
        }
    }
    /// Delete one data set, preserving matched/deleted counters.
    /// # Errors
    /// Request, service, transport, cancellation or uncertain remote outcome.
    pub async fn delete_data_set(
        &mut self,
        name: &super::DataSetReference,
        context: OperationContext<'_>,
    ) -> Result<crate::variable_access::DeleteNamedVariableListResponse, IedError<S::Error>> {
        match self
            .request(context, |client, deadline| {
                client.delete_data_set(name, deadline)
            })
            .await?
        {
            MmsClientEvent::Service {
                result: crate::client::ServiceResult::DataSetsDeleted(value),
                ..
            } => Ok(value),
            _ => Err(IedError::Invalid("unexpected data-set Delete result")),
        }
    }
}

struct Registration<'a, S: ByteStream, W: IedWake<S>> {
    wake: &'a mut W,
    stream: core::marker::PhantomData<fn() -> S>,
}
impl<S: ByteStream, W: IedWake<S>> Drop for Registration<'_, S, W> {
    fn drop(&mut self) {
        self.wake.disarm();
    }
}
impl<S: ByteStream, W: IedWake<S>> AsyncIedClient<'_, S, W> {
    /// Discover an owned model without publishing a partial snapshot.
    /// # Errors
    /// Directory/type/aggregate bounds, request failure, cancellation or deadline.
    pub async fn discover(
        &mut self,
        limits: crate::client::discovery::DiscoveryLimits,
        context: OperationContext<'_>,
    ) -> Result<crate::client::discovery::OnlineModel, IedError<S::Error>> {
        use crate::client::discovery::DiscoveryEvent;
        let mut discovery = self
            .client
            .discover(limits, context.deadline_ms())
            .map_err(IedError::Discovery)?;
        let registration = Registration::<S, W> {
            wake: &mut *self.wake,
            stream: core::marker::PhantomData,
        };
        let reports = &mut self.reports;
        core::future::poll_fn(|cx| {
            registration.wake.arm(
                None,
                cx.waker(),
                context
                    .now_ms()
                    .saturating_add(10)
                    .min(context.deadline_ms()),
            );
            for _ in 0..16 {
                match discovery.poll(context, context.now_ms()) {
                    Ok(DiscoveryEvent::Complete(model)) => return Poll::Ready(Ok(model)),
                    Ok(DiscoveryEvent::WouldBlock) => return Poll::Pending,
                    Ok(DiscoveryEvent::Progress) => {}
                    Ok(DiscoveryEvent::InformationReport(report)) => {
                        let Some(handler) = reports.as_mut() else {
                            return Poll::Ready(Err(IedError::Invalid("report handler required")));
                        };
                        handler(report);
                    }
                    Err(error) => return Poll::Ready(Err(IedError::Discovery(error))),
                }
            }
            cx.waker().wake_by_ref();
            Poll::Pending
        })
        .await
    }
}
