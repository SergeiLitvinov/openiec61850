//! Futures over original association-owned continuations; no second protocol engine.
use super::{AsyncIedClient, IedError, IedWake, MmsClientError, Registration};
use crate::{
    client::FileEntry,
    ied::{
        IedClient,
        brcb::{
            BrcbLifecycleContinuation, BrcbLifecycleEvent, BrcbLifecycleResult, BrcbReference,
            BrcbSession, BrcbSnapshotContinuation, BrcbSnapshotEvent,
        },
        files::{
            DirectoryContinuation, DirectoryEvent, DirectoryLimits, DownloadContinuation,
            DownloadEvent, FileTransferLimits, RemoteFilePath,
        },
        logs::{LogQueryContinuation, LogQueryEvent, LogQueryLimits},
        report_monitor::{ReportMonitorConfig, ReportUpdate},
        reports::{
            UrcbLifecycleContinuation, UrcbLifecycleEvent, UrcbLifecycleResult, UrcbSession,
            UrcbSnapshotContinuation, UrcbSnapshotEvent, UrcbSubscriptionConfig,
        },
    },
    journal::{JournalEntry, JournalQuery},
    variable_access::information_report::OwnedInformationReport,
};
use alloc::vec::Vec;
use core::task::Poll;
use openiec61850_platform::{ByteStream, OperationContext};

pub(super) enum Step<T> {
    Pending,
    Progress,
    Report(OwnedInformationReport),
    Complete(T),
}
pub(super) trait Continuation<S: ByteStream> {
    type Output;
    fn advance(
        &mut self,
        client: &mut IedClient<S>,
        context: OperationContext<'_>,
    ) -> Result<Step<Self::Output>, IedError<S::Error>>;
    fn abandon(&mut self, client: &mut IedClient<S>) -> Result<(), &'static str>;
}
macro_rules! continuation {
    ($state:ident, $event:ident, $output:ty) => {
        impl<S: ByteStream> Continuation<S> for $state<S::Error> {
            type Output = $output;
            fn advance(
                &mut self,
                client: &mut IedClient<S>,
                context: OperationContext<'_>,
            ) -> Result<Step<Self::Output>, IedError<S::Error>> {
                Ok(match self.poll(client, context, context.now_ms())? {
                    $event::WouldBlock => Step::Pending,
                    $event::Progress => Step::Progress,
                    $event::InformationReport(report) => Step::Report(report),
                    $event::Complete(result) => Step::Complete(result),
                })
            }
            fn abandon(&mut self, client: &mut IedClient<S>) -> Result<(), &'static str> {
                self.abandon(client)
            }
        }
    };
}
continuation!(DownloadContinuation, DownloadEvent, Vec<u8>);
continuation!(DirectoryContinuation, DirectoryEvent, Vec<FileEntry>);
continuation!(LogQueryContinuation, LogQueryEvent, Vec<JournalEntry>);
continuation!(
    UrcbLifecycleContinuation,
    UrcbLifecycleEvent,
    UrcbLifecycleResult
);
continuation!(
    BrcbLifecycleContinuation,
    BrcbLifecycleEvent,
    BrcbLifecycleResult
);

impl<S: ByteStream> Continuation<S> for BrcbSnapshotContinuation<S::Error> {
    type Output = (BrcbSession, ReportUpdate);
    fn advance(
        &mut self,
        client: &mut IedClient<S>,
        context: OperationContext<'_>,
    ) -> Result<Step<Self::Output>, IedError<S::Error>> {
        Ok(match self.poll(client, context, context.now_ms())? {
            BrcbSnapshotEvent::WouldBlock => Step::Pending,
            BrcbSnapshotEvent::Progress => Step::Progress,
            BrcbSnapshotEvent::InformationReport(report) => Step::Report(report),
            BrcbSnapshotEvent::Complete { session, update } => Step::Complete((session, update)),
        })
    }
    fn abandon(&mut self, client: &mut IedClient<S>) -> Result<(), &'static str> {
        self.abandon(client)
    }
}
impl<S: ByteStream> Continuation<S> for UrcbSnapshotContinuation<S::Error> {
    type Output = (UrcbSession, ReportUpdate);
    fn advance(
        &mut self,
        client: &mut IedClient<S>,
        context: OperationContext<'_>,
    ) -> Result<Step<Self::Output>, IedError<S::Error>> {
        Ok(match self.poll(client, context, context.now_ms())? {
            UrcbSnapshotEvent::WouldBlock => Step::Pending,
            UrcbSnapshotEvent::Progress => Step::Progress,
            UrcbSnapshotEvent::InformationReport(report) => Step::Report(report),
            UrcbSnapshotEvent::Complete { session, update } => Step::Complete((session, update)),
        })
    }
    fn abandon(&mut self, client: &mut IedClient<S>) -> Result<(), &'static str> {
        self.abandon(client)
    }
}
struct Owner<'a, S: ByteStream, C: Continuation<S>> {
    client: &'a mut IedClient<S>,
    continuation: C,
    terminal: bool,
}
impl<S: ByteStream, C: Continuation<S>> Drop for Owner<'_, S, C> {
    fn drop(&mut self) {
        if !self.terminal && self.continuation.abandon(self.client).is_err() {
            // Original owner is retained exclusively; never panic during unwinding.
            self.client.disconnect();
        }
    }
}
impl<S: ByteStream, W: IedWake<S>> AsyncIedClient<'_, S, W> {
    /// Await explicit URCB GI plus a whole eight-bit-class report on the original session.
    /// Shared RP/BR engine retains early reports until GI acknowledgement; no partial publication.
    /// Refusal preserves token; admission transfers ownership until Complete or abandonment.
    /// # Errors
    /// Source/class/layout, GI refusal, report/recovery budgets, transport or stop.
    pub async fn urcb_snapshot(
        &mut self,
        session: &mut UrcbSession,
        config: ReportMonitorConfig,
        context: OperationContext<'_>,
    ) -> Result<(UrcbSession, ReportUpdate), IedError<S::Error>> {
        context.checkpoint().map_err(MmsClientError::Stopped)?;
        let operation = session.begin_snapshot(self.client, config, context.deadline_ms())?;
        self.compound(operation, context).await
    }
    /// Await the next original monitored URCB report; bounded GI only when recovery is required.
    /// Drop/cancel abandons transport with uncertain peer ownership, without reconnect/replay.
    /// # Errors
    /// Missing baseline, wrong/inactive source, report/recovery limits, transport or stop.
    pub async fn next_urcb_report(
        &mut self,
        session: &mut UrcbSession,
        context: OperationContext<'_>,
    ) -> Result<(UrcbSession, ReportUpdate), IedError<S::Error>> {
        context.checkpoint().map_err(MmsClientError::Stopped)?;
        let operation = session.begin_next_report(self.client, context.deadline_ms())?;
        self.compound(operation, context).await
    }
    /// Reserve/configure/enable URCB through shared original-client acknowledged polling phases.
    /// Install on_report first; no implicit GI or report delivery is inferred.
    /// # Errors
    /// Handler/configuration, existing owner, peer/resource/transport or operation stop.
    pub async fn urcb_subscription(
        &mut self,
        reference: &crate::client::rcb::UrcbReference,
        config: UrcbSubscriptionConfig,
        context: OperationContext<'_>,
    ) -> Result<UrcbSession, IedError<S::Error>> {
        context.checkpoint().map_err(MmsClientError::Stopped)?;
        if self.reports.is_none() {
            return Err(IedError::Invalid("report handler required"));
        }
        let operation =
            self.client
                .begin_urcb_subscription(reference, config, context.deadline_ms())?;
        match self.compound(operation, context).await? {
            UrcbLifecycleResult::Active(session) => Ok(session),
            UrcbLifecycleResult::Released => Err(IedError::Invalid("unexpected URCB release")),
        }
    }
    /// Acknowledge disable/reservation release on the original URCB client and token.
    /// Refusal preserves token; admitted Drop abandons transport with uncertain ownership.
    /// # Errors
    /// Wrong/busy/inactive source, peer/resource/transport or operation stop.
    pub async fn release_urcb(
        &mut self,
        session: &mut UrcbSession,
        context: OperationContext<'_>,
    ) -> Result<(), IedError<S::Error>> {
        context.checkpoint().map_err(MmsClientError::Stopped)?;
        let operation = session.begin_release(self.client, context.deadline_ms())?;
        match self.compound(operation, context).await? {
            UrcbLifecycleResult::Released => Ok(()),
            UrcbLifecycleResult::Active(_) => Err(IedError::Invalid("unexpected URCB activation")),
        }
    }
    /// Acknowledge explicit URCB GI and return renewed original ownership, not a report snapshot.
    /// # Errors
    /// Wrong/busy/inactive source, peer/resource/transport or operation stop.
    pub async fn urcb_general_interrogation(
        &mut self,
        session: &mut UrcbSession,
        context: OperationContext<'_>,
    ) -> Result<UrcbSession, IedError<S::Error>> {
        context.checkpoint().map_err(MmsClientError::Stopped)?;
        let operation = session.begin_gi(self.client, context.deadline_ms())?;
        match self.compound(operation, context).await? {
            UrcbLifecycleResult::Active(session) => Ok(session),
            UrcbLifecycleResult::Released => Err(IedError::Invalid("unexpected URCB release")),
        }
    }
    /// Await an explicit original-session GI snapshot and its Write acknowledgement.
    /// Full monitored layout/identity/segmentation and bounded recovery use polling rules.
    /// Accepted begin consumes the active token; success returns its renewed ownership.
    /// Drop/cancel abandons transport, never purging/reconnecting or claiming remote rollback.
    /// # Errors
    /// Wrong/inactive source, invalid monitor, GI refusal, report/recovery budgets or stop.
    pub async fn brcb_snapshot(
        &mut self,
        session: &mut BrcbSession,
        config: ReportMonitorConfig,
        context: OperationContext<'_>,
    ) -> Result<(BrcbSession, ReportUpdate), IedError<S::Error>> {
        context.checkpoint().map_err(MmsClientError::Stopped)?;
        let operation = session.begin_snapshot(self.client, config, context.deadline_ms())?;
        self.compound(operation, context).await
    }
    /// Await the next monitored whole report on the original session and fixed deadline.
    /// Requires an established baseline; retained complete output may finish without I/O.
    /// Existing gap/overflow rules can issue only bounded GI recovery, never automatic reconnect.
    /// Admission refusal preserves the token; accepted begin transfers it until completion.
    /// # Errors
    /// Missing baseline, wrong/inactive source, report/pressure/recovery failure or stop.
    pub async fn next_brcb_report(
        &mut self,
        session: &mut BrcbSession,
        context: OperationContext<'_>,
    ) -> Result<(BrcbSession, ReportUpdate), IedError<S::Error>> {
        context.checkpoint().map_err(MmsClientError::Stopped)?;
        let operation = session.begin_next_report(self.client, context.deadline_ms())?;
        self.compound(operation, context).await
    }
    /// Acknowledge BRCB setup/resume through the original bounded polling lifecycle.
    /// Install on_report first; no implicit GI/purge or proof of report delivery.
    /// Drop after admission abandons original transport; peer reservation may remain.
    /// # Errors
    /// Missing handler, invalid configuration/source, readback mismatch, peer/transport or stop.
    pub async fn brcb_subscription(
        &mut self,
        reference: &BrcbReference,
        config: UrcbSubscriptionConfig,
        reservation_seconds: Option<i16>,
        resume: Option<[u8; 8]>,
        context: OperationContext<'_>,
    ) -> Result<BrcbSession, IedError<S::Error>> {
        context.checkpoint().map_err(MmsClientError::Stopped)?;
        if self.reports.is_none() {
            return Err(IedError::Invalid("report handler required"));
        }
        let operation = self.client.begin_brcb_subscription(
            reference,
            config,
            reservation_seconds,
            resume,
            context.deadline_ms(),
        )?;
        match self.compound(operation, context).await? {
            BrcbLifecycleResult::Activated(session) => Ok(session),
            BrcbLifecycleResult::Released => Err(IedError::Invalid("unexpected BRCB release")),
        }
    }
    /// Acknowledge disable and any acquired reservation release on the same original client.
    /// Wrong/busy/admission refusals preserve the session; accepted begin consumes its active lease.
    /// Drop/cancel after admission disconnects with uncertain peer ownership; never replays cleanup.
    /// # Errors
    /// Wrong source/inactive session, peer refusal, transport failure or operation stop.
    pub async fn release_brcb(
        &mut self,
        session: &mut BrcbSession,
        context: OperationContext<'_>,
    ) -> Result<(), IedError<S::Error>> {
        context.checkpoint().map_err(MmsClientError::Stopped)?;
        let operation = session.begin_release(self.client, context.deadline_ms())?;
        match self.compound(operation, context).await? {
            BrcbLifecycleResult::Released => Ok(()),
            BrcbLifecycleResult::Activated(_) => {
                Err(IedError::Invalid("unexpected BRCB activation"))
            }
        }
    }
    pub(super) async fn compound<C: Continuation<S>>(
        &mut self,
        continuation: C,
        context: OperationContext<'_>,
    ) -> Result<C::Output, IedError<S::Error>> {
        let mut owner = Owner {
            client: &mut *self.client,
            continuation,
            terminal: false,
        };
        let registration = Registration::<S, W> {
            wake: &mut *self.wake,
            stream: core::marker::PhantomData,
        };
        let reports = &mut self.reports;
        core::future::poll_fn(|cx| {
            registration.wake.arm(
                owner.client.client.transport(),
                cx.waker(),
                context
                    .now_ms()
                    .saturating_add(10)
                    .min(context.deadline_ms()),
            );
            for _ in 0..16 {
                match owner.continuation.advance(owner.client, context) {
                    Ok(Step::Pending) => return Poll::Pending,
                    Ok(Step::Progress) => {}
                    Ok(Step::Complete(value)) => {
                        owner.terminal = true;
                        return Poll::Ready(Ok(value));
                    }
                    Ok(Step::Report(report)) => {
                        let Some(handler) = reports.as_mut() else {
                            return Poll::Ready(Err(IedError::Invalid("report handler required")));
                        };
                        handler(report);
                    }
                    Err(error) => {
                        // Each original continuation owns its definitive/uncertain cleanup policy.
                        owner.terminal = true;
                        return Poll::Ready(Err(error));
                    }
                }
            }
            cx.waker().wake_by_ref();
            Poll::Pending
        })
        .await
    }
    /// Download owned bytes through original FileOpen/Read/Close, publishing after Close only.
    /// One deadline/byte/chunk budget, inline reports and bounded fair polls; no filesystem/executor.
    /// Dropping after admission abandons the original transport, without wire cleanup or replay.
    /// # Errors
    /// Admission, remote failure, size/chunk quotas, missing report handler, transport or stop.
    pub async fn download(
        &mut self,
        path: &RemoteFilePath,
        limits: FileTransferLimits,
        context: OperationContext<'_>,
    ) -> Result<Vec<u8>, IedError<S::Error>> {
        context.checkpoint().map_err(MmsClientError::Stopped)?;
        let operation = self
            .client
            .begin_download(path, limits, context.deadline_ms())?;
        self.compound(operation, context).await
    }
    /// Collect the complete bounded remote directory with original marker/cycle/quota checks.
    /// No partial publication, filesystem lookup, second association or automatic request replay.
    /// Dropping after admission abandons the original transport; unpolled futures do nothing.
    /// # Errors
    /// Admission, paging/name/count quotas, report handler, peer, transport or operation stop.
    pub async fn file_directory(
        &mut self,
        path: Option<&RemoteFilePath>,
        limits: DirectoryLimits,
        context: OperationContext<'_>,
    ) -> Result<Vec<FileEntry>, IedError<S::Error>> {
        context.checkpoint().map_err(MmsClientError::Stopped)?;
        let operation = self
            .client
            .begin_file_directory(path, limits, context.deadline_ms())?;
        self.compound(operation, context).await
    }
    /// Collect an entire bounded ReadJournal query on its original association and deadline.
    /// Shared direction/cursor/cycle/quota validation; no atomic changing-log snapshot is inferred.
    /// Drop after admission abandons transport, without replay or partial result publication.
    /// # Errors
    /// Admission, journal/query quotas, report handler, negative, transport or operation stop.
    pub async fn query_log(
        &mut self,
        query: JournalQuery<'_>,
        limits: LogQueryLimits,
        context: OperationContext<'_>,
    ) -> Result<Vec<JournalEntry>, IedError<S::Error>> {
        context.checkpoint().map_err(MmsClientError::Stopped)?;
        let operation = self
            .client
            .begin_query_log(query, limits, context.deadline_ms())?;
        self.compound(operation, context).await
    }
}
