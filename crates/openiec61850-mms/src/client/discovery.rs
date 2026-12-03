//! Bounded online named-variable discovery; ISO 9506-2:2003 Ed.2, PROVISIONAL.
//! This composes existing services; it does not promise an atomic peer model snapshot.
use super::{MmsClient, MmsClientError, MmsClientEvent, MmsClientState, ServiceResult};
use crate::data_reference::DataReference;
use crate::runner::{NameListPage, NegativeResponse};
use crate::services::NameListLimits;
use crate::variable_access::{
    ObjectName,
    information_report::OwnedInformationReport,
    type_description::{TypeDescription, TypeLimits, VariableAttributes},
};
use alloc::collections::BTreeSet;
use alloc::vec::Vec;
use core::{error::Error, fmt};
use openiec61850_platform::{ByteStream, OperationContext, OperationStop};

/// Whole-scan bounds, in addition to the connection's negotiated PDU bound.
#[derive(Clone, Copy, Debug)]
pub struct DiscoveryLimits {
    /// Combined domain and variable directory requests.
    pub max_pages: usize,
    /// Total domains.
    pub max_domains: usize,
    /// Total named variables across all domains.
    pub max_variables: usize,
    /// Total retained type nodes; array element schemas count once.
    pub max_type_nodes: usize,
    /// Total retained domain, variable and type-component name octets.
    pub max_identifier_bytes: usize,
    /// Bounds for one directory response, including temporary decoding.
    pub page: NameListLimits,
    /// Bounds for one type response, including temporary decoding.
    pub types: TypeLimits,
}
impl Default for DiscoveryLimits {
    fn default() -> Self {
        Self {
            max_pages: 256,
            max_domains: 256,
            max_variables: 4096,
            max_type_nodes: 65_536,
            max_identifier_bytes: 1_048_576,
            page: NameListLimits {
                max_identifiers: 256,
                max_identifier_length: 256,
            },
            types: TypeLimits::default(),
        }
    }
}
/// One discovered variable and its resolved schema.
#[derive(Clone, Eq, PartialEq)]
pub struct DiscoveredVariable {
    name: Vec<u8>,
    attributes: VariableAttributes,
}

impl fmt::Debug for DiscoveredVariable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DiscoveredVariable")
            .field("attributes", &self.attributes)
            .finish_non_exhaustive()
    }
}
impl DiscoveredVariable {
    /// Exact MMS item identifier, without normalization.
    pub fn name(&self) -> &[u8] {
        &self.name
    }
    /// Metadata owned independently of the connection.
    pub fn attributes(&self) -> &VariableAttributes {
        &self.attributes
    }
}
/// One domain, including empty domains, in peer directory order.
#[derive(Clone, Eq, PartialEq)]
pub struct DiscoveredDomain {
    name: Vec<u8>,
    variables: Vec<DiscoveredVariable>,
}

impl fmt::Debug for DiscoveredDomain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DiscoveredDomain")
            .field("variable_count", &self.variables.len())
            .finish_non_exhaustive()
    }
}
impl DiscoveredDomain {
    /// Exact MMS domain identifier.
    pub fn name(&self) -> &[u8] {
        &self.name
    }
    /// Variables in peer directory order.
    pub fn variables(&self) -> &[DiscoveredVariable] {
        &self.variables
    }
}
/// Completed domain-specific named-variable scan.
///
/// Excludes VMD/association variables, data sets and control/report semantics.
/// The peer may change between requests; this is not a transactional snapshot.
#[derive(Clone, Default, Eq, PartialEq)]
pub struct OnlineModel {
    domains: Vec<DiscoveredDomain>,
}

impl fmt::Debug for OnlineModel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OnlineModel")
            .field("domain_count", &self.domains.len())
            .finish_non_exhaustive()
    }
}
impl OnlineModel {
    /// All successfully scanned domains.
    pub fn domains(&self) -> &[DiscoveredDomain] {
        &self.domains
    }
    /// Resolve the supported scalar/structured reference against this snapshot.
    ///
    /// Uses the most specific advertised variable and then named structure components.
    /// The explicit FC must exist in that path. Arrays and semantic CDC/FC legality
    /// are not inferred. None means absent from this snapshot or an unsupported path.
    pub fn resolve_reference(&self, reference: &DataReference) -> Option<&TypeDescription> {
        let domain = self
            .domains
            .iter()
            .find(|d| d.name == reference.domain().as_bytes())?;
        let item = reference.item().as_bytes();
        let variable = domain
            .variables
            .iter()
            .filter(|v| {
                item == v.name
                    || (item.starts_with(&v.name) && item.get(v.name.len()) == Some(&b'$'))
            })
            .max_by_key(|v| v.name.len())?;
        let mut description = &variable.attributes.description;
        if item.len() == variable.name.len() {
            return Some(description);
        }
        for name in item[variable.name.len() + 1..].split(|b| *b == b'$') {
            let TypeDescription::Structure(components) = description else {
                return None;
            };
            description = &components
                .iter()
                .find(|c| c.name.as_deref() == Some(name))?
                .description;
        }
        Some(description)
    }
}
/// One nonblocking discovery step.
#[derive(Debug)]
pub enum DiscoveryEvent {
    /// Internal progress; poll again.
    Progress,
    /// Transport would block.
    WouldBlock,
    /// Opted-in report, passed through immediately without a discovery queue.
    InformationReport(OwnedInformationReport),
    /// Complete owned model; emitted once and only after all queries succeed.
    Complete(OnlineModel),
}
/// Discovery failure. No partial model is published.
#[derive(Debug)]
pub enum DiscoveryError<E> {
    /// Invalid configuration before I/O.
    InvalidLimits,
    /// A whole-scan budget would be exceeded.
    Limit(&'static str),
    /// A directory repeated a name, including a cycling continuation marker.
    DuplicateName,
    /// Cancellation or an absolute deadline.
    Stopped(OperationStop),
    /// Existing client validation or transport failure.
    Client(MmsClientError<E>),
    /// Correlated negative result; the client remains available for normal release.
    Negative {
        /// Assigned request identifier.
        invoke_id: u32,
        /// Peer service failure or rejection.
        result: NegativeResponse,
    },
    /// Unexpected lifecycle/service event.
    Unexpected,
    /// Completion or failure has already been delivered.
    Finished,
}
impl<E: fmt::Display> fmt::Display for DiscoveryError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLimits => f.write_str("invalid discovery limits"),
            Self::Limit(name) => write!(f, "discovery limit exceeded: {name}"),
            Self::DuplicateName => f.write_str("duplicate directory name or continuation cycle"),
            Self::Stopped(e) => e.fmt(f),
            Self::Client(e) => e.fmt(f),
            Self::Negative { invoke_id, result } => {
                write!(f, "discovery request {invoke_id}: {result:?}")
            }
            Self::Unexpected => f.write_str("unexpected discovery event"),
            Self::Finished => f.write_str("discovery already finished"),
        }
    }
}
impl<E: Error + 'static> Error for DiscoveryError<E> {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Client(e) => Some(e),
            Self::Stopped(e) => Some(e),
            _ => None,
        }
    }
}
#[derive(Clone, Copy)]
enum Stage {
    Domains,
    Names(usize),
    Types(usize),
    Complete,
}

/// Exclusively borrows a Ready client for a bounded sequential scan.
/// All requests share one absolute deadline, without retries or reconnects.
/// Dropping with a pending request disconnects; between requests the client remains Ready.
pub struct ModelDiscovery<'a, S: ByteStream> {
    client: &'a mut MmsClient<S>,
    state: DiscoveryState<S::Error>,
}
impl<'a, S: ByteStream> ModelDiscovery<'a, S> {
    /// Create a scan without I/O. Zero whole-scan quotas are allowed.
    /// # Errors
    /// Invalid per-response limits or a client that is not Ready.
    pub fn new(
        client: &'a mut MmsClient<S>,
        limits: DiscoveryLimits,
        deadline: u64,
    ) -> Result<Self, DiscoveryError<S::Error>> {
        let state = DiscoveryState::new(client, limits, deadline)?;
        Ok(Self { client, state })
    }
    /// One client step or one queued request under the original deadline.
    /// # Errors
    /// Terminal scan failure. Completed negatives/quotas preserve Ready; dropping
    /// or stopping with a pending request disconnects and never publishes partial data.
    pub fn poll(
        &mut self,
        context: OperationContext<'_>,
        now: u64,
    ) -> Result<DiscoveryEvent, DiscoveryError<S::Error>> {
        self.state.poll(self.client, context, now)
    }
}
impl<S: ByteStream> Drop for ModelDiscovery<'_, S> {
    fn drop(&mut self) {
        if self.state.pending {
            self.client.disconnect();
        }
    }
}

pub(crate) struct DiscoveryState<E> {
    error: core::marker::PhantomData<E>,
    invoke_id: Option<u32>,
    limits: DiscoveryLimits,
    deadline: u64,
    stage: Stage,
    pending: bool,
    finished: bool,
    model: OnlineModel,
    marker: Option<Vec<u8>>,
    seen: BTreeSet<Vec<u8>>,
    names: Vec<Vec<u8>>,
    pages: usize,
    variables: usize,
    nodes: usize,
    name_bytes: usize,
}
impl<E> DiscoveryState<E> {
    /// Creates a scan without performing I/O. Zero whole-scan quotas are allowed.
    ///
    /// # Errors
    /// Invalid per-response limits or a client that is not Ready.
    pub(crate) fn new<S: ByteStream<Error = E>>(
        client: &mut MmsClient<S>,
        limits: DiscoveryLimits,
        deadline: u64,
    ) -> Result<Self, DiscoveryError<E>> {
        if client.state() != MmsClientState::Ready {
            return Err(DiscoveryError::Client(MmsClientError::NotReady(
                client.state(),
            )));
        }
        if limits.page.max_identifiers == 0
            || limits.page.max_identifier_length == 0
            || limits.types.max_depth == 0
            || limits.types.max_depth > 64
            || limits.types.max_nodes == 0
            || limits.types.max_identifier_length == 0
            || limits.types.max_pdu_size == 0
        {
            return Err(DiscoveryError::InvalidLimits);
        }
        Ok(Self {
            error: core::marker::PhantomData,
            invoke_id: None,
            limits,
            deadline,
            stage: Stage::Domains,
            pending: false,
            finished: false,
            model: OnlineModel::default(),
            marker: None,
            seen: BTreeSet::new(),
            names: Vec::new(),
            pages: 0,
            variables: 0,
            nodes: 0,
            name_bytes: 0,
        })
    }
    pub(crate) fn start<S: ByteStream<Error = E>>(
        &mut self,
        client: &mut MmsClient<S>,
    ) -> Result<u32, DiscoveryError<E>> {
        self.queue(client)?;
        self.pending = true;
        self.invoke_id.ok_or(DiscoveryError::Unexpected)
    }
    pub(crate) fn abandon<S: ByteStream<Error = E>>(&mut self, client: &mut MmsClient<S>) {
        if !self.finished {
            client.disconnect();
        }
        self.finished = true;
        self.pending = false;
        self.model = OnlineModel::default();
        self.names.clear();
        self.seen.clear();
        self.marker = None;
    }
    /// Polls at most one client step or queues one request.
    ///
    /// # Errors
    /// Any error ends the scan. Correlated negatives and aggregate-limit failures
    /// preserve Ready; cancellation, timeout or dropping while pending disconnects.
    pub(crate) fn poll<S: ByteStream<Error = E>>(
        &mut self,
        client: &mut MmsClient<S>,
        context: OperationContext<'_>,
        now: u64,
    ) -> Result<DiscoveryEvent, DiscoveryError<E>> {
        if self.finished {
            return Err(DiscoveryError::Finished);
        }
        let outcome = self.poll_inner(client, context.with_deadline(self.deadline), now);
        if outcome.is_err() {
            self.finished = true;
            self.model = OnlineModel::default();
            self.names.clear();
            self.seen.clear();
            self.marker = None;
            if self.pending {
                if client.state() == MmsClientState::Busy {
                    client.disconnect();
                }
                self.pending = false;
            }
        }
        outcome
    }
    fn poll_inner<S: ByteStream<Error = E>>(
        &mut self,
        client: &mut MmsClient<S>,
        context: OperationContext<'_>,
        now: u64,
    ) -> Result<DiscoveryEvent, DiscoveryError<E>> {
        context.checkpoint().map_err(DiscoveryError::Stopped)?;
        if now >= self.deadline {
            return Err(DiscoveryError::Stopped(OperationStop::DeadlineElapsed));
        }
        if matches!(self.stage, Stage::Complete) {
            self.finished = true;
            return Ok(DiscoveryEvent::Complete(core::mem::take(&mut self.model)));
        }
        if !self.pending {
            self.queue(client)?;
            self.pending = true;
            return Ok(DiscoveryEvent::Progress);
        }
        match client.poll(context, now).map_err(DiscoveryError::Client)? {
            MmsClientEvent::Progress => Ok(DiscoveryEvent::Progress),
            MmsClientEvent::WouldBlock => Ok(DiscoveryEvent::WouldBlock),
            MmsClientEvent::InformationReport(report) => {
                Ok(DiscoveryEvent::InformationReport(report))
            }
            MmsClientEvent::Negative { invoke_id, result } if Some(invoke_id) == self.invoke_id => {
                self.pending = false;
                Err(DiscoveryError::Negative { invoke_id, result })
            }
            MmsClientEvent::Service { invoke_id, result } if Some(invoke_id) == self.invoke_id => {
                self.pending = false;
                self.accept(result)?;
                Ok(DiscoveryEvent::Progress)
            }
            _ => Err(DiscoveryError::Unexpected),
        }
    }
    fn queue<S: ByteStream<Error = E>>(
        &mut self,
        client: &mut MmsClient<S>,
    ) -> Result<(), DiscoveryError<E>> {
        if matches!(self.stage, Stage::Domains | Stage::Names(_)) {
            charge(&mut self.pages, 1, self.limits.max_pages, "pages")?;
        }
        let id = match self.stage {
            Stage::Domains => {
                client.logical_devices(self.marker.as_deref(), self.limits.page, self.deadline)
            }
            Stage::Names(d) => client.variable_names(
                &self.model.domains[d].name,
                self.marker.as_deref(),
                self.limits.page,
                self.deadline,
            ),
            Stage::Types(d) => client.variable_attributes(
                ObjectName::DomainSpecific {
                    domain_id: &self.model.domains[d].name,
                    item_id: &self.names[self.model.domains[d].variables.len()],
                },
                self.limits.types,
                self.deadline,
            ),
            Stage::Complete => unreachable!("completion is handled before queueing"),
        }
        .map_err(DiscoveryError::Client)?;
        self.invoke_id = Some(id);
        Ok(())
    }
    fn accept(&mut self, result: ServiceResult) -> Result<(), DiscoveryError<E>> {
        match (self.stage, result) {
            (Stage::Domains, ServiceResult::LogicalDevices(page)) => self.page(page, None),
            (Stage::Names(d), ServiceResult::VariableNames(page)) => self.page(page, Some(d)),
            (Stage::Types(d), ServiceResult::VariableAttributes(attributes)) => {
                self.count_type(&attributes.description)?;
                let index = self.model.domains[d].variables.len();
                self.model.domains[d].variables.push(DiscoveredVariable {
                    name: core::mem::take(&mut self.names[index]),
                    attributes,
                });
                if index + 1 == self.names.len() {
                    self.next_domain(d);
                }
                Ok(())
            }
            _ => Err(DiscoveryError::Unexpected),
        }
    }
    fn page(&mut self, page: NameListPage, domain: Option<usize>) -> Result<(), DiscoveryError<E>> {
        for name in page.identifiers {
            if !self.seen.insert(name.clone()) {
                return Err(DiscoveryError::DuplicateName);
            }
            charge(
                &mut self.name_bytes,
                name.len(),
                self.limits.max_identifier_bytes,
                "identifier bytes",
            )?;
            if domain.is_some() {
                charge(
                    &mut self.variables,
                    1,
                    self.limits.max_variables,
                    "variables",
                )?;
                self.names.push(name);
            } else {
                if self.model.domains.len() >= self.limits.max_domains {
                    return Err(DiscoveryError::Limit("domains"));
                }
                self.model.domains.push(DiscoveredDomain {
                    name,
                    variables: Vec::new(),
                });
            }
        }
        self.marker = page.continue_after;
        if self.marker.is_none() {
            self.seen.clear();
            if let Some(d) = domain {
                if self.names.is_empty() {
                    self.next_domain(d);
                } else {
                    self.stage = Stage::Types(d);
                }
            } else {
                self.stage = if self.model.domains.is_empty() {
                    Stage::Complete
                } else {
                    Stage::Names(0)
                };
            }
        }
        Ok(())
    }
    fn next_domain(&mut self, d: usize) {
        self.names.clear();
        self.stage = if d + 1 == self.model.domains.len() {
            Stage::Complete
        } else {
            Stage::Names(d + 1)
        };
    }
    fn count_type(&mut self, description: &TypeDescription) -> Result<(), DiscoveryError<E>> {
        charge(&mut self.nodes, 1, self.limits.max_type_nodes, "type nodes")?;
        match description {
            TypeDescription::Array { element, .. } => self.count_type(element)?,
            TypeDescription::Structure(components) => {
                for component in components {
                    if let Some(name) = &component.name {
                        charge(
                            &mut self.name_bytes,
                            name.len(),
                            self.limits.max_identifier_bytes,
                            "identifier bytes",
                        )?;
                    }
                    self.count_type(&component.description)?;
                }
            }
            _ => {}
        }
        Ok(())
    }
}
fn charge<E>(
    used: &mut usize,
    amount: usize,
    maximum: usize,
    name: &'static str,
) -> Result<(), DiscoveryError<E>> {
    let next = used
        .checked_add(amount)
        .filter(|next| *next <= maximum)
        .ok_or(DiscoveryError::Limit(name))?;
    *used = next;
    Ok(())
}
