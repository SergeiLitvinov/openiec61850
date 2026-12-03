//! Bounded, association-bound named-data-set directory traversal.
//! ISO 9506-1/-2:2003 Ed.2; IEC 61850-8-1 Ed.2.1; PROVISIONAL.
use crate::ied::ClientIdentity as Arc;
use crate::runner::NameListPage;
use crate::services::{NameListLimits, ObjectScope};
use crate::{
    client::{MmsClientEvent, ServiceResult},
    ied::{IedClient, blocking::IedError},
    variable_access::information_report::OwnedInformationReport,
};
use alloc::collections::BTreeSet;
use alloc::vec::Vec;
use core::marker::PhantomData;
use openiec61850_platform::{ByteStream, OperationContext};

/// One bounded traversal turn.
pub enum DataSetNameScanEvent {
    /// Transport cannot currently progress.
    WouldBlock,
    /// Transport or one page advanced; partial entries remain private.
    Progress,
    /// Forward to the application's bounded report handler.
    InformationReport(OwnedInformationReport),
    /// Final page accepted; complete owned entries, emitted once.
    Complete(Vec<Vec<u8>>),
}
/// One original association, deadline and bounded whole-directory accumulator.
/// Drive only this continuation until terminal. Before dropping unfinished state,
/// abandon it on the original client or destroy that client. Drop alone cannot
/// cancel a pending request. Returned names are opaque wire identifiers, never local paths.
pub struct DataSetNameScan<E> {
    identity: Arc<()>,
    initial_id: u32,
    invoke_id: u32,
    deadline: u64,
    limits: DataSetNameScanLimits,
    scope: Scope,
    pages: usize,
    name_bytes: usize,
    entries: Vec<Vec<u8>>,
    seen: BTreeSet<Vec<u8>>,
    terminal: bool,
    error: PhantomData<E>,
}
impl<S: ByteStream> IedClient<S> {
    /// Queue a complete scoped named-list scan without I/O, using one original deadline.
    /// Scope is copied; all wire and aggregate limits must be nonzero. Drive this
    /// continuation exclusively until terminal; do not consume its responses elsewhere.
    /// The peer supplies no snapshot/version token: completion is a bounded observation
    /// across pages, not proof of an atomic or stable remote directory. No retry/reconnect.
    /// # Errors
    /// Invalid limits, suspended control, lifecycle, encoding or queue failure.
    pub fn begin_data_set_name_scan(
        &mut self,
        scope: ObjectScope<'_>,
        limits: DataSetNameScanLimits,
        deadline_ms: u64,
    ) -> Result<DataSetNameScan<S::Error>, IedError<S::Error>> {
        if limits.max_pages == 0
            || limits.max_entries == 0
            || limits.max_name_bytes == 0
            || limits.wire.max_identifiers == 0
            || limits.wire.max_identifier_length == 0
            || self.has_suspended_control()
        {
            return Err(IedError::Invalid(
                "invalid data-set directory limits or suspended control",
            ));
        }
        let invoke_id = self
            .mms_mut()
            .data_set_names(scope, None, limits.wire, deadline_ms)?;
        let scope = match scope {
            ObjectScope::VmdSpecific => Scope::Vmd,
            ObjectScope::DomainSpecific(domain) => Scope::Domain(domain.to_vec()),
            ObjectScope::AssociationSpecific => Scope::Association,
        };
        Ok(DataSetNameScan {
            identity: self.control_identity.clone(),
            initial_id: invoke_id,
            invoke_id,
            deadline: deadline_ms,
            limits,
            scope,
            pages: 1,
            name_bytes: 0,
            entries: Vec::new(),
            seen: BTreeSet::new(),
            terminal: false,
            error: PhantomData,
        })
    }
}

impl<E> DataSetNameScan<E> {
    /// First request ID, stable across internal page requests.
    pub fn initial_invoke_id(&self) -> u32 {
        self.initial_id
    }
    /// Pages requested, entries retained and total name bytes; no content is published.
    pub fn progress(&self) -> (usize, usize, usize) {
        (self.pages, self.entries.len(), self.name_bytes)
    }
    fn discard(&mut self) {
        self.terminal = true;
        self.entries.clear();
        self.seen.clear();
        self.name_bytes = 0;
    }
    /// Abandon unfinished traversal, discarding partial entries and transport.
    /// # Errors
    /// Wrong client, leaving both clients unchanged. Terminal abandonment is a no-op.
    pub fn abandon<S: ByteStream<Error = E>>(
        &mut self,
        client: &mut IedClient<S>,
    ) -> Result<(), &'static str> {
        if !Arc::ptr_eq(&self.identity, &client.control_identity) {
            return Err("different directory client");
        }
        if !self.terminal {
            client.disconnect();
            self.discard();
        }
        Ok(())
    }
    /// One client poll and at most one next-page request, without waiting.
    /// Original deadline cannot be extended. Duplicate exact names, stalled
    /// pages and quota exhaustion reject the entire result before another request.
    /// Ordinary negative/page-limit failures preserve the association after a response;
    /// malformed wire, cancellation or transport failure releases the transport.
    /// # Errors
    /// Identity/lifecycle, limits/progress, negative, cancellation or transport failure.
    pub fn poll<S: ByteStream<Error = E>>(
        &mut self,
        client: &mut IedClient<S>,
        context: OperationContext<'_>,
        now_ms: u64,
    ) -> Result<DataSetNameScanEvent, IedError<E>> {
        if !Arc::ptr_eq(&self.identity, &client.control_identity) || self.terminal {
            return Err(IedError::Invalid(
                "wrong or completed directory continuation",
            ));
        }
        let context = context.with_deadline(self.deadline);
        let event = match client.poll(context, now_ms) {
            Ok(event) => event,
            Err(error) => {
                self.abandon(client).map_err(IedError::Invalid)?;
                return Err(error.into());
            }
        };
        let result = (|| {
            context
                .checkpoint()
                .map_err(crate::client::MmsClientError::Stopped)?;
            match event {
                MmsClientEvent::WouldBlock => Ok(DataSetNameScanEvent::WouldBlock),
                MmsClientEvent::Progress => Ok(DataSetNameScanEvent::Progress),
                MmsClientEvent::InformationReport(report) => {
                    Ok(DataSetNameScanEvent::InformationReport(report))
                }
                MmsClientEvent::Negative { invoke_id, result } if invoke_id == self.invoke_id => {
                    Err(IedError::Negative(result))
                }
                MmsClientEvent::Service {
                    invoke_id,
                    result: ServiceResult::DataSetNames(page),
                } if invoke_id == self.invoke_id => self.page(client, page),
                _ => {
                    client.disconnect();
                    Err(IedError::Invalid("unexpected directory response"))
                }
            }
        })();
        if result.is_err() {
            // Admission errors occur after a complete response with no peer handles.
            // A still-pending request (including a cancelled checkpoint) requires disposal.
            if matches!(result, Err(IedError::Client(_)))
                || client.state() != crate::client::MmsClientState::Ready
            {
                client.disconnect();
            }
            self.discard();
        }
        result
    }
    fn page<S: ByteStream<Error = E>>(
        &mut self,
        client: &mut IedClient<S>,
        page: NameListPage,
    ) -> Result<DataSetNameScanEvent, IedError<E>> {
        let more = page.continue_after.is_some();
        if more
            && (page.identifiers.is_empty()
                || page.continue_after.as_deref() != page.identifiers.last().map(Vec::as_slice))
        {
            return Err(IedError::Invalid(
                "invalid continued data-set directory marker",
            ));
        }
        for entry in page.identifiers {
            if self.entries.len() == self.limits.max_entries {
                return Err(IedError::Invalid("data-set directory entry limit exceeded"));
            }
            self.name_bytes = self
                .name_bytes
                .checked_add(entry.len())
                .filter(|count| *count <= self.limits.max_name_bytes)
                .ok_or(IedError::Invalid("data-set directory name budget exceeded"))?;
            if entry.is_empty() || !self.seen.insert(entry.clone()) {
                return Err(IedError::Invalid("duplicate/cycling data-set directory"));
            }
            self.entries.push(entry);
        }
        if !more {
            self.terminal = true;
            self.seen.clear();
            return Ok(DataSetNameScanEvent::Complete(core::mem::take(
                &mut self.entries,
            )));
        }
        if self.pages == self.limits.max_pages {
            return Err(IedError::Invalid("data-set directory page limit exceeded"));
        }
        self.invoke_id = client.mms_mut().data_set_names(
            self.scope.borrowed(),
            page.continue_after.as_deref(),
            self.limits.wire,
            self.deadline,
        )?;
        self.pages += 1;
        Ok(DataSetNameScanEvent::Progress)
    }
}

// Original scope retained independently of caller storage.
enum Scope {
    Vmd,
    Domain(Vec<u8>),
    Association,
}
impl Scope {
    fn borrowed(&self) -> ObjectScope<'_> {
        match self {
            Self::Vmd => ObjectScope::VmdSpecific,
            Self::Domain(domain) => ObjectScope::DomainSpecific(domain),
            Self::Association => ObjectScope::AssociationSpecific,
        }
    }
}
/// Whole-scan budgets independent of individual PDU bounds. Duplicate tracking
/// retains an additional bounded copy of identifier bytes; this hosted API allocates.
#[derive(Clone, Copy, Debug)]
pub struct DataSetNameScanLimits {
    /// Maximum sequential page requests, including the first.
    pub max_pages: usize,
    /// Maximum retained identifiers, including the final page.
    pub max_entries: usize,
    /// Maximum aggregate identifier bytes.
    pub max_name_bytes: usize,
    /// Per-response bounds, not a requested peer page size.
    pub wire: NameListLimits,
}
impl Default for DataSetNameScanLimits {
    fn default() -> Self {
        Self {
            max_pages: 256,
            max_entries: 4096,
            max_name_bytes: 1024 * 1024,
            wire: NameListLimits::default(),
        }
    }
}

#[cfg(feature = "std")]
impl<S: ByteStream> crate::ied::blocking::BlockingIedClient<'_, S> {
    /// Traverse one scoped directory through the same bounded polling state machine.
    /// This yields a complete observation; the peer does not promise a remote snapshot.
    /// # Errors
    /// Limits, repeated names/progress, missing report handler, deadline or service failure.
    pub fn data_set_names(
        &mut self,
        scope: ObjectScope<'_>,
        limits: DataSetNameScanLimits,
        context: OperationContext<'_>,
    ) -> Result<Vec<Vec<u8>>, IedError<S::Error>> {
        let mut directory =
            self.client
                .begin_data_set_name_scan(scope, limits, context.deadline_ms())?;
        loop {
            match directory.poll(self.client, context, context.now_ms())? {
                DataSetNameScanEvent::Complete(names) => return Ok(names),
                DataSetNameScanEvent::Progress => {}
                DataSetNameScanEvent::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
                DataSetNameScanEvent::InformationReport(report) => {
                    let Some(handler) = &mut self.reports else {
                        directory.abandon(self.client).map_err(IedError::Invalid)?;
                        return Err(IedError::Invalid("report handler required"));
                    };
                    handler(report);
                }
            }
        }
    }
}
