//! Association-bound directory traversal; no partial directory is published.
use super::{DirectoryLimits, RemoteFilePath, allocation_error};
use crate::ied::ClientIdentity as Arc;
use crate::{
    client::{FileEntry, MmsClientError, MmsClientEvent, MmsClientState, ServiceResult},
    file_service::{FileError, FileName},
    ied::{IedClient, blocking::IedError},
    variable_access::information_report::OwnedInformationReport,
};
use alloc::vec::Vec;
use core::marker::PhantomData;
use openiec61850_platform::{ByteStream, OperationContext};

/// One bounded traversal turn.
pub enum DirectoryEvent {
    /// Transport cannot currently progress.
    WouldBlock,
    /// Transport or one page advanced; partial entries remain private.
    Progress,
    /// Forward to the application's bounded report handler.
    InformationReport(OwnedInformationReport),
    /// Final page accepted; complete owned entries, emitted once.
    Complete(Vec<FileEntry>),
}
/// One original association, deadline and bounded whole-directory accumulator.
/// Drive only this continuation until terminal. Before dropping unfinished state,
/// abandon it on the original client or destroy that client. Drop alone cannot
/// cancel a pending request. Returned names are opaque wire data, never local paths.
pub struct DirectoryContinuation<E> {
    identity: Arc<()>,
    initial_id: u32,
    invoke_id: u32,
    deadline: u64,
    limits: DirectoryLimits,
    path: Option<RemoteFilePath>,
    pages: usize,
    name_bytes: usize,
    entries: Vec<FileEntry>,
    // Sorted indexes preserve concatenated wire-name identity without copying names.
    seen: Vec<usize>,
    terminal: bool,
    error: PhantomData<E>,
}
impl<S: ByteStream> IedClient<S> {
    /// Queue the first directory page without I/O. None selects the peer root;
    /// a validated path is sent verbatim, without adding wildcards or separators.
    /// All whole-query and wire name/page limits must be nonzero.
    /// # Errors
    /// Invalid limits, suspended control, lifecycle, encoding or queue failure.
    pub fn begin_file_directory(
        &mut self,
        path: Option<&RemoteFilePath>,
        limits: DirectoryLimits,
        deadline_ms: u64,
    ) -> Result<DirectoryContinuation<S::Error>, IedError<S::Error>> {
        if limits.max_pages == 0
            || limits.max_entries == 0
            || limits.max_name_bytes == 0
            || limits.wire.max_directory_entries == 0
            || limits.wire.max_name_components == 0
            || limits.wire.max_component_length == 0
            || self.has_suspended_control()
        {
            return Err(IedError::Invalid(
                "invalid directory limits or suspended control",
            ));
        }
        let owned_path = path
            .map(RemoteFilePath::try_copy)
            .transpose()
            .map_err(allocation_error)?;
        let specification = path
            .map(RemoteFilePath::try_file_name)
            .transpose()
            .map_err(allocation_error)?;
        let invoke_id = self.mms_mut().file_directory(
            specification.as_ref(),
            None,
            limits.wire,
            deadline_ms,
        )?;
        Ok(DirectoryContinuation {
            identity: self.control_identity.clone(),
            initial_id: invoke_id,
            invoke_id,
            deadline: deadline_ms,
            limits,
            path: owned_path,
            pages: 1,
            name_bytes: 0,
            entries: Vec::new(),
            seen: Vec::new(),
            terminal: false,
            error: PhantomData,
        })
    }
}
impl<E> DirectoryContinuation<E> {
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
    /// A shorter caller deadline applies to all subsequent pages. Duplicate concatenated names, stalled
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
    ) -> Result<DirectoryEvent, IedError<E>> {
        if !Arc::ptr_eq(&self.identity, &client.control_identity) || self.terminal {
            return Err(IedError::Invalid(
                "wrong or completed directory continuation",
            ));
        }
        let context = context.with_deadline(self.deadline);
        self.deadline = context.deadline_ms();
        let event = match client.poll(context, now_ms) {
            Ok(event) => event,
            Err(error) => {
                self.abandon(client).map_err(IedError::Invalid)?;
                return Err(error.into());
            }
        };
        self.accept_event(client, context, event)
    }

    pub(crate) fn accept_event<S: ByteStream<Error = E>>(
        &mut self,
        client: &mut IedClient<S>,
        context: OperationContext<'_>,
        event: MmsClientEvent,
    ) -> Result<DirectoryEvent, IedError<E>> {
        let result = (|| {
            context
                .checkpoint()
                .map_err(crate::client::MmsClientError::Stopped)?;
            match event {
                MmsClientEvent::WouldBlock => Ok(DirectoryEvent::WouldBlock),
                MmsClientEvent::Progress => Ok(DirectoryEvent::Progress),
                MmsClientEvent::InformationReport(report) => {
                    Ok(DirectoryEvent::InformationReport(report))
                }
                MmsClientEvent::Negative { invoke_id, result } if invoke_id == self.invoke_id => {
                    Err(IedError::Negative(result))
                }
                MmsClientEvent::Service {
                    invoke_id,
                    result:
                        ServiceResult::FileDirectory {
                            entries,
                            more_follows,
                        },
                } if invoke_id == self.invoke_id => self.page(client, entries, more_follows),
                _ => {
                    client.disconnect();
                    Err(IedError::Invalid("unexpected directory response"))
                }
            }
        })();
        if result.is_err() {
            // Admission errors occur after a complete response with no peer handles.
            // A still-pending request (including a cancelled checkpoint) requires disposal.
            let local_allocation_refusal = matches!(
                &result,
                Err(IedError::Client(MmsClientError::Protocol(
                    crate::runner::MmsRunnerError::File(FileError::AllocationFailed)
                )))
            );
            if client.state() != MmsClientState::Ready
                || (matches!(result, Err(IedError::Client(_))) && !local_allocation_refusal)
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
        page: Vec<FileEntry>,
        more: bool,
    ) -> Result<DirectoryEvent, IedError<E>> {
        if more && page.is_empty() {
            return Err(IedError::Invalid("empty continued file directory"));
        }
        if page.len() > self.limits.max_entries.saturating_sub(self.entries.len()) {
            return Err(IedError::Invalid("directory entry limit exceeded"));
        }
        self.entries
            .try_reserve_exact(page.len())
            .map_err(allocation_error)?;
        self.seen
            .try_reserve_exact(page.len())
            .map_err(allocation_error)?;
        for entry in page {
            let mut entry_bytes = 0usize;
            for part in &entry.components {
                self.name_bytes = self
                    .name_bytes
                    .checked_add(part.len())
                    .filter(|n| *n <= self.limits.max_name_bytes)
                    .ok_or(IedError::Invalid("directory name budget exceeded"))?;
                entry_bytes += part.len();
            }
            if entry_bytes == 0 {
                return Err(IedError::Invalid("duplicate/cycling file directory"));
            }
            let position = self
                .seen
                .binary_search_by(|index| {
                    self.entries[*index]
                        .components
                        .iter()
                        .flatten()
                        .cmp(entry.components.iter().flatten())
                })
                .map_or_else(Ok, |_| {
                    Err(IedError::Invalid("duplicate/cycling file directory"))
                })?;
            self.seen.insert(position, self.entries.len());
            self.entries.push(entry);
        }
        if !more {
            self.terminal = true;
            self.seen.clear();
            return Ok(DirectoryEvent::Complete(core::mem::take(&mut self.entries)));
        }
        if self.pages == self.limits.max_pages {
            return Err(IedError::Invalid("directory page limit exceeded"));
        }
        let specification = self
            .path
            .as_ref()
            .map(RemoteFilePath::try_file_name)
            .transpose()
            .map_err(allocation_error)?;
        let marker = self
            .entries
            .last()
            .ok_or(IedError::Invalid("missing directory marker"))?;
        let mut components = Vec::new();
        components
            .try_reserve_exact(marker.components.len())
            .map_err(allocation_error)?;
        components.extend(marker.components.iter().map(Vec::as_slice));
        let continuation = FileName { components };
        self.invoke_id = client.mms_mut().file_directory(
            specification.as_ref(),
            Some(&continuation),
            self.limits.wire,
            self.deadline,
        )?;
        self.pages += 1;
        Ok(DirectoryEvent::Progress)
    }
}
