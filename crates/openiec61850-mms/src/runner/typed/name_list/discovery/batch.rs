//! Serial multi-scope observation on one exclusively borrowed original association.
#[cfg(test)]
#[path = "refresh_tests.rs"]
mod refresh_tests;
use super::{
    BorrowedAbort, BorrowedAcseRunner, BorrowedMmsClient, BorrowedMmsEvent, BorrowedMmsRequest,
    BorrowedMmsResponse, BorrowedMmsRunnerError, CallerMmsDiscoveredVariable,
    CallerMmsDiscoveryPlan, CallerMmsDiscoverySession, CallerMmsDiscoveryState,
    CallerMmsDiscoveryUsage, CallerMmsNameListSession, MmsOperation, MmsPhase, MmsResponseLimits,
    ObjectScope, ServiceError, TypedMmsClientError, VariableAccessLimits, invalid, local,
    local_error,
};
use crate::runner::{BorrowedMmsNegative, borrowed::decode_negative};
use crate::services::{
    CallerNameListScan, CallerNameListScanState, ObjectClass,
    decode_get_name_list_response_borrowed_with_limits,
};
use crate::{
    variable_access::{ObjectName, type_description},
    writer,
};

/// Whole-batch accepted resource policy, in addition to each scope's original limits.
#[derive(Clone, Copy, Debug)]
pub struct CallerMmsDiscoveryBatchLimits {
    /// Maximum configured or automatically discovered distinct scopes.
    pub max_scopes: usize,
    /// Total accepted directory pages.
    pub max_pages: usize,
    /// Total accepted identifiers, including an automatic domain catalog.
    pub max_identifiers: usize,
    /// Total copied identifier bytes, including independent automatic domain identity copies.
    pub max_name_bytes: usize,
    /// Total comparisons on accepted directory pages; not a CPU-time bound.
    pub max_name_comparisons: usize,
    /// Total copied complete attributes PDU bytes.
    pub max_attribute_bytes: usize,
}
impl Default for CallerMmsDiscoveryBatchLimits {
    fn default() -> Self {
        Self {
            max_scopes: 16,
            max_pages: 4096,
            max_identifiers: 65_536,
            max_name_bytes: 16 * 1024 * 1024,
            max_name_comparisons: 256 * 1024 * 1024,
            max_attribute_bytes: 256 * 1024 * 1024,
        }
    }
}
/// Accepted aggregate observation; cancelled batches expose no logical results.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CallerMmsDiscoveryBatchUsage {
    /// Fully observed scopes, in configured or domain-catalog observation order.
    pub completed_scopes: usize,
    /// Accepted name/metadata totals across all scopes.
    pub discovery: CallerMmsDiscoveryUsage,
}
/// A step's scope and resulting local phase; negatives retain the peer's exact borrowed details.
#[derive(Clone, Copy, Debug)]
pub struct CallerMmsDiscoveryBatchResponse<'a> {
    /// Scope whose operation was accepted; none for the initial automatic domain catalog.
    pub scope_index: Option<usize>,
    /// Whole-batch phase after accepting the step.
    pub state: CallerMmsDiscoveryState,
    /// Correlated negative response, if the batch was cancelled by the peer.
    pub negative: Option<BorrowedMmsNegative<'a>>,
}
/// Caller-owned configured scope plans sharing one absolute deadline and aggregate budget.
/// Use `new` for supplied VMD/domain/association scopes, or `discover_domains` for an automatic
/// VMD Domain catalog followed by variable/schema traversal of each observed domain.
/// Results are published only after every scope completes. Remote changes cannot be made atomic
/// without a peer snapshot/version mechanism. Cancellation discards all logical schema results,
/// including scopes completed earlier; raw application memory is not zeroized.
pub struct CallerMmsDiscoveryBatch<'plans, 'q, 'names, 'slots, 'schema> {
    plans: &'plans mut [CallerMmsDiscoveryPlan<'q, 'names, 'slots, 'schema>],
    limits: CallerMmsDiscoveryBatchLimits,
    deadline: u64,
    state: CallerMmsDiscoveryState,
    usage: CallerMmsDiscoveryBatchUsage,
    domains: Option<CallerNameListScan<'q, 'names>>,
    catalog_complete: bool,
    plans_per_domain: usize,
    active_scopes: usize,
    generation: u64,
}
impl<'plans, 'q, 'names, 'slots, 'schema>
    CallerMmsDiscoveryBatch<'plans, 'q, 'names, 'slots, 'schema>
{
    /// Validate distinct fresh plans with the same deadline without writing their storage.
    /// # Errors
    /// Empty/oversized batch, zero limits, duplicate scopes, used plans or differing deadlines.
    pub fn new(
        plans: &'plans mut [CallerMmsDiscoveryPlan<'q, 'names, 'slots, 'schema>],
        deadline: u64,
        limits: CallerMmsDiscoveryBatchLimits,
    ) -> Result<Self, ServiceError> {
        if plans.is_empty()
            || plans.len() > limits.max_scopes
            || limits.max_pages == 0
            || limits.max_identifiers == 0
            || limits.max_name_bytes == 0
            || limits.max_name_comparisons == 0
            || limits.max_attribute_bytes == 0
        {
            return Err(invalid("nonempty bounded discovery batch"));
        }
        for (index, plan) in plans.iter().enumerate() {
            if plan.state() != CallerMmsDiscoveryState::Names
                || plan.domain.is_some()
                || plan.scan.usage().pages != 0
                || plan.scan.deadline_ms() != deadline
                || plans[..index].iter().any(|other| {
                    other.scan.object_scope() == plan.scan.object_scope()
                        && other.scan.object_class() == plan.scan.object_class()
                })
            {
                return Err(invalid("distinct fresh discovery scopes with one deadline"));
            }
        }
        let active_scopes = plans.len();
        Ok(Self {
            plans,
            limits,
            deadline,
            state: CallerMmsDiscoveryState::Names,
            usage: CallerMmsDiscoveryBatchUsage::default(),
            domains: None,
            catalog_complete: true,
            plans_per_domain: 1,
            active_scopes,
            generation: 1,
        })
    }
    /// Automatically enumerate VMD domains, then observe each domain's variables and schemas.
    /// Supply one fresh `new_domain` plan per declared maximum domain, independent identity bytes,
    /// a fresh VMD Domain scan and one common deadline. Aggregate name usage includes domain IDs
    /// and their independent copies, in addition to variable identifiers. No limits are clamped.
    /// # Errors
    /// Wrong/used catalog, invalid budgets, insufficient plans/domain identity buffers, used or
    /// mismatched child plans/deadlines. Failure does not write storage.
    pub fn discover_domains(
        domains: CallerNameListScan<'q, 'names>,
        plans: &'plans mut [CallerMmsDiscoveryPlan<'q, 'names, 'slots, 'schema>],
        limits: CallerMmsDiscoveryBatchLimits,
    ) -> Result<Self, ServiceError> {
        Self::domain_plans(domains, plans, limits, 1)
    }
    /// Automatically traverse each domain's variables and named lists, in that order.
    /// Supply a variable plan and a list plan for each possible domain.
    /// # Errors
    /// Invalid plan classes, insufficient storage or ordinary domain-discovery limits.
    pub fn discover_domains_with_lists(
        domains: CallerNameListScan<'q, 'names>,
        plans: &'plans mut [CallerMmsDiscoveryPlan<'q, 'names, 'slots, 'schema>],
        limits: CallerMmsDiscoveryBatchLimits,
    ) -> Result<Self, ServiceError> {
        Self::domain_plans(domains, plans, limits, 2)
    }
    fn domain_plans(
        domains: CallerNameListScan<'q, 'names>,
        plans: &'plans mut [CallerMmsDiscoveryPlan<'q, 'names, 'slots, 'schema>],
        limits: CallerMmsDiscoveryBatchLimits,
        plans_per_domain: usize,
    ) -> Result<Self, ServiceError> {
        let required = domains
            .limits()
            .max_identifiers
            .checked_mul(plans_per_domain)
            .ok_or_else(|| invalid("domain plan capacity"))?;
        if domains.object_class() != ObjectClass::Domain
            || domains.object_scope() != ObjectScope::VmdSpecific
            || domains.state() != CallerNameListScanState::Active
            || domains.usage().pages != 0
            || required > plans.len()
            || required > limits.max_scopes
            || limits.max_pages == 0
            || limits.max_identifiers == 0
            || limits.max_name_bytes == 0
            || limits.max_name_comparisons == 0
            || limits.max_attribute_bytes == 0
        {
            return Err(invalid("fresh bounded VMD domain discovery catalog"));
        }
        let deadline = domains.deadline_ms();
        for (index, plan) in plans[..required].iter().enumerate() {
            let class = if index % plans_per_domain == 0 {
                ObjectClass::NamedVariable
            } else {
                ObjectClass::NamedVariableList
            };
            if plan.scan.object_class() != class
                || plan.state() != CallerMmsDiscoveryState::Names
                || plan.scan.usage().pages != 0
                || plan.scan.deadline_ms() != deadline
                || !plan.domain.as_ref().is_some_and(|(bytes, length)| {
                    *length == 0 && bytes.len() >= domains.page_limits().max_identifier_length
                })
            {
                return Err(invalid("fresh complete automatic domain plan storage"));
            }
        }
        Ok(Self {
            plans: &mut plans[..required],
            limits,
            deadline,
            state: CallerMmsDiscoveryState::Names,
            usage: CallerMmsDiscoveryBatchUsage::default(),
            domains: Some(domains),
            catalog_complete: false,
            plans_per_domain,
            active_scopes: 0,
            generation: 1,
        })
    }
    /// Whether the initial automatic domain catalog is still being observed.
    pub const fn discovering_domains(&self) -> bool {
        !self.catalog_complete && !matches!(self.state, CallerMmsDiscoveryState::Cancelled)
    }
    /// Current aggregate state.
    pub const fn state(&self) -> CallerMmsDiscoveryState {
        self.state
    }
    /// Aggregate accepted usage.
    pub const fn usage(&self) -> CallerMmsDiscoveryBatchUsage {
        self.usage
    }
    /// Active scope count; zero until an automatic domain catalog completes.
    pub fn scope_count(&self) -> usize {
        self.active_scopes
    }
    /// Original absolute deadline.
    pub const fn deadline_ms(&self) -> u64 {
        self.deadline
    }
    /// Local whole-batch observation generation, starting at one. It is not globally unique
    /// and asserts neither a peer version nor an atomic remote snapshot.
    pub const fn generation(&self) -> u64 {
        self.generation
    }
    /// Refresh all configured scopes, or rediscover the whole automatic domain catalog.
    /// Reuses the original caller storage/quotas, with a single new absolute deadline.
    /// Every previous result and copied automatic domain identity is logically discarded;
    /// no result is published until the entire new batch completes, including empty catalogs.
    /// Raw bytes are not zeroized. Retire IDs retained by a dropped session before rebinding;
    /// this operation does not cancel requests or reset the client's invoke fences.
    /// # Errors
    /// Nonterminal batch, elapsed new deadline or exhausted batch/child generation. Preflight
    /// covers every child before changing any scope, result, deadline or caller bytes.
    pub fn restart(&mut self, now: u64, deadline: u64) -> Result<(), ServiceError> {
        if !matches!(
            self.state,
            CallerMmsDiscoveryState::Complete | CallerMmsDiscoveryState::Cancelled
        ) || deadline <= now
            || self.generation == u64::MAX
            || self.plans.iter().any(|plan| plan.generation == u64::MAX)
        {
            return Err(invalid(
                "terminal discovery batch and fresh generations/deadline",
            ));
        }
        for plan in self.plans.iter_mut() {
            plan.reset_observation(deadline);
        }
        if let Some(domains) = &mut self.domains {
            domains.reset_observation(deadline);
        }
        self.catalog_complete = self.domains.is_none();
        self.active_scopes = if self.catalog_complete {
            self.plans.len()
        } else {
            0
        };
        self.usage = CallerMmsDiscoveryBatchUsage::default();
        self.state = CallerMmsDiscoveryState::Names;
        self.deadline = deadline;
        self.generation += 1;
        Ok(())
    }
    /// Exact configured/discovered scope identity; automatic scopes appear after the catalog completes.
    pub fn scope(&self, index: usize) -> Option<ObjectScope<'_>> {
        if !self.catalog_complete
            || index >= self.active_scopes
            || self.state == CallerMmsDiscoveryState::Cancelled
        {
            return None;
        }
        self.plans.get(index).map(CallerMmsDiscoveryPlan::scope)
    }
    /// Complete observed variable from a scope, independent of the client/receive storage.
    /// # Errors
    /// Whole batch incomplete/cancelled, invalid scope/index or retained codec failure.
    pub fn variable(
        &self,
        scope: usize,
        index: usize,
    ) -> Result<CallerMmsDiscoveredVariable<'_>, ServiceError> {
        if self.state != CallerMmsDiscoveryState::Complete || scope >= self.active_scopes {
            return Err(invalid("complete discovery batch"));
        }
        self.plans
            .get(scope)
            .ok_or_else(|| invalid("discovery scope index"))?
            .variable(index)
    }
    /// Number of variables in a scope only after the whole batch completes.
    pub fn variable_count(&self, scope: usize) -> Option<usize> {
        if self.state != CallerMmsDiscoveryState::Complete || scope >= self.active_scopes {
            return None;
        }
        self.plans.get(scope).map(|plan| plan.metadata.count)
    }
    /// Return a completed list's scoped name and validated GetNamedVariableListAttributes PDU.
    /// The PDU retains the ordered members and their AlternateAccess.
    pub fn named_list(&self, scope: usize, index: usize) -> Option<(ObjectName<'_>, &[u8])> {
        let plan = self.plans.get(scope)?;
        if self.state != CallerMmsDiscoveryState::Complete
            || scope >= self.active_scopes
            || plan.scan.object_class() != ObjectClass::NamedVariableList
            || index >= plan.metadata.count
        {
            return None;
        }
        let name = super::variable_name_in_scope(&plan.scan, plan.scope(), index).ok()?;
        let slot = &plan.metadata.slots[index];
        Some((name, &slot.bytes[..slot.length]))
    }
    /// Invalidate completed or partial results after the owner retires its pending request.
    pub fn invalidate(&mut self) {
        self.state = CallerMmsDiscoveryState::Cancelled;
        self.discard();
    }
    fn discard(&mut self) {
        if self.state != CallerMmsDiscoveryState::Complete {
            if let Some(domains) = &mut self.domains {
                domains.cancel();
            }
            for plan in self.plans.iter_mut() {
                plan.scan.cancel();
                plan.metadata.discard();
                if let Some((_, length)) = &mut plan.domain {
                    *length = 0;
                }
            }
            self.state = CallerMmsDiscoveryState::Cancelled;
            self.usage = CallerMmsDiscoveryBatchUsage::default();
            self.active_scopes = 0;
        }
    }
}
/// Exclusive multi-scope driver on one original idle association, without allocation or I/O.
/// Dropping an unfinished driver discards every partial scope but leaves its outstanding ID for
/// explicit client cleanup, as for scoped discovery. Call cancel first to retire that local ID.
/// ```compile_fail
/// use core::convert::Infallible;
/// use openiec61850_mms::runner::{BorrowedMmsClient, CallerMmsDiscoveryBatch};
/// fn cannot_bypass(client: &mut BorrowedMmsClient<'_, '_, '_>,
///                 batch: &mut CallerMmsDiscoveryBatch<'_, '_, '_, '_, '_>) {
///     let mut session = client.bind_discovery_batch(batch, 0).unwrap();
///     client.queue_conclude::<Infallible>().unwrap();
///     session.queue_next::<Infallible>(1, 0).unwrap();
/// }
/// ```
pub struct CallerMmsDiscoveryBatchSession<
    'client,
    'p,
    'm,
    'o,
    'batch,
    'plans,
    'q,
    'names,
    'slots,
    'schema,
> {
    client: &'client mut BorrowedMmsClient<'p, 'm, 'o>,
    batch: &'batch mut CallerMmsDiscoveryBatch<'plans, 'q, 'names, 'slots, 'schema>,
    pending: Option<u32>,
    cancel_on_drop: bool,
}
impl<'p, 'm, 'o> BorrowedMmsClient<'p, 'm, 'o> {
    /// Bind configured scopes or automatic domain discovery to this original idle associated client.
    /// # Errors
    /// Used/expired batch, outstanding operations or inactive association. Failure changes nothing.
    pub fn bind_discovery_batch<'c, 'b, 'plans, 'q, 'names, 'slots, 'schema>(
        &'c mut self,
        batch: &'b mut CallerMmsDiscoveryBatch<'plans, 'q, 'names, 'slots, 'schema>,
        now: u64,
    ) -> Result<
        CallerMmsDiscoveryBatchSession<'c, 'p, 'm, 'o, 'b, 'plans, 'q, 'names, 'slots, 'schema>,
        ServiceError,
    > {
        if self.phase() != MmsPhase::Associated
            || self.pending_count() != 0
            || batch.state != CallerMmsDiscoveryState::Names
            || batch.usage != CallerMmsDiscoveryBatchUsage::default()
            || now >= batch.deadline
        {
            return Err(invalid("fresh unexpired batch on idle associated client"));
        }
        Ok(CallerMmsDiscoveryBatchSession {
            client: self,
            batch,
            pending: None,
            cancel_on_drop: true,
        })
    }
}
impl<'m> CallerMmsDiscoveryBatchSession<'_, '_, 'm, '_, '_, '_, '_, '_, '_, '_> {
    /// Current whole-batch phase.
    pub const fn state(&self) -> CallerMmsDiscoveryState {
        self.batch.state
    }
    /// Aggregate accepted usage.
    pub const fn usage(&self) -> CallerMmsDiscoveryBatchUsage {
        self.batch.usage
    }
    /// Current scope index, or none after completion/cancellation.
    pub fn scope_index(&self) -> Option<usize> {
        (self.batch.catalog_complete
            && matches!(
                self.state(),
                CallerMmsDiscoveryState::Names | CallerMmsDiscoveryState::Attributes
            ))
        .then_some(self.batch.usage.completed_scopes)
    }
    /// Whether the initial automatic VMD Domain catalog is being observed.
    pub const fn discovering_domains(&self) -> bool {
        self.batch.discovering_domains()
    }
    /// Current bound operation ID.
    pub const fn pending_id(&self) -> Option<u32> {
        self.pending
    }
    fn active<E>(&self, now: u64) -> Result<(), TypedMmsClientError<E>> {
        if !matches!(
            self.state(),
            CallerMmsDiscoveryState::Names | CallerMmsDiscoveryState::Attributes
        ) || now >= self.batch.deadline
        {
            return Err(local("active unexpired discovery batch"));
        }
        Ok(())
    }
    // A temporary view reuses the scoped driver. Only the outer exclusive guard owns lifecycle.
    // No returned value can borrow the temporary view, and the original client never escapes.
    fn current<R>(
        &mut self,
        f: impl FnOnce(&mut CallerMmsDiscoverySession<'_, '_, 'm, '_, '_, '_, '_, '_, '_>) -> R,
    ) -> R {
        let plan = &mut self.batch.plans[self.batch.usage.completed_scopes];
        let is_names = plan.state() == CallerMmsDiscoveryState::Names;
        let mut session = CallerMmsDiscoverySession {
            names: CallerMmsNameListSession {
                client: self.client,
                traversal: &mut plan.scan,
                pending: if is_names { self.pending } else { None },
                cancel_on_drop: false,
                scope_override: plan
                    .domain
                    .as_ref()
                    .map(|(bytes, length)| ObjectScope::DomainSpecific(&bytes[..*length])),
            },
            metadata: &mut plan.metadata,
            pending: if is_names { None } else { self.pending },
            cancel_on_drop: false,
        };
        let result = f(&mut session);
        self.pending = session.pending_id();
        result
    }
    fn catalog<R>(
        &mut self,
        f: impl FnOnce(&mut CallerMmsNameListSession<'_, '_, 'm, '_, '_, '_, '_>) -> R,
    ) -> R {
        let mut session = CallerMmsNameListSession {
            client: self.client,
            traversal: self
                .batch
                .domains
                .as_mut()
                .expect("automatic catalog invariant"),
            pending: self.pending,
            cancel_on_drop: false,
            scope_override: None,
        };
        let result = f(&mut session);
        self.pending = session.pending_id();
        result
    }
    /// Queue the next scoped directory/attributes operation under the common original deadline.
    /// # Errors
    /// Inactive/expired batch, already pending request or shared scoped admission failure.
    pub fn queue_next<E>(&mut self, id: u32, now: u64) -> Result<(), TypedMmsClientError<E>> {
        self.active(now)?;
        let usage = self.batch.usage.discovery;
        if self.state() == CallerMmsDiscoveryState::Names {
            add::<E>(
                usage.names.pages,
                1,
                self.batch.limits.max_pages,
                "batch name pages",
            )?;
        } else {
            add::<E>(
                usage.attribute_bytes,
                1,
                self.batch.limits.max_attribute_bytes,
                "batch attributes bytes",
            )?;
        }
        if self.batch.catalog_complete {
            self.current(|session| session.queue_next(id, now))
        } else {
            self.catalog(|session| session.queue_next(id, now))
        }
    }
    /// Shared fresh invoke policy; failed admission consumes no ID.
    /// # Errors
    /// Invoke policy or queue_next failure.
    pub fn queue_next_fresh<E>(&mut self, now: u64) -> Result<u32, TypedMmsClientError<E>> {
        let id = self.client.next_invoke_id()?;
        self.queue_next(id, now)?;
        Ok(id)
    }
    /// Admit one response after full per-scope and aggregate preflight. Failures preserve all
    /// storage and the pending ID. A correlated negative retires that ID and discards every scope.
    /// # Errors
    /// State/deadline/correlation, codec, scope or aggregate resource failure.
    pub fn accept_response<E>(
        &mut self,
        now: u64,
    ) -> Result<CallerMmsDiscoveryBatchResponse<'_>, TypedMmsClientError<E>> {
        self.active(now)?;
        let id = self
            .pending
            .ok_or_else(|| local("pending discovery batch step"))?;
        if self.client.response_invoke_id::<E>()? != id {
            return Err(local(
                "response belongs to another discovery batch operation",
            ));
        }
        let index = self.batch.usage.completed_scopes;
        let catalog = !self.batch.catalog_complete;
        let bytes = self.client.runner.response_payload()?;
        let negative = matches!(bytes.first(), Some(0xa2 | 0xa4));
        let next = self.preflight::<E>(now, bytes, catalog, negative)?;
        if catalog {
            self.catalog(|session| session.accept_response::<E>(now).map(|_| ()))?;
        } else {
            self.current(|session| session.accept_response::<E>(now).map(|_| ()))?;
        }
        if negative {
            self.batch.discard();
        } else {
            self.batch.usage.discovery = next;
            self.advance::<E>(catalog)?;
        }
        Ok(CallerMmsDiscoveryBatchResponse {
            scope_index: if catalog { None } else { Some(index) },
            state: self.state(),
            negative: if negative {
                Some(decode_negative::<E>(self.client.runner.response_payload()?)?.1)
            } else {
                None
            },
        })
    }
    fn preflight<E>(
        &self,
        now: u64,
        bytes: &[u8],
        catalog: bool,
        negative: bool,
    ) -> Result<CallerMmsDiscoveryUsage, TypedMmsClientError<E>> {
        let index = self.batch.usage.completed_scopes;
        let mut next = self.batch.usage.discovery;
        if !negative {
            if self.state() == CallerMmsDiscoveryState::Names {
                let scan = if catalog {
                    self.batch
                        .domains
                        .as_ref()
                        .expect("automatic catalog invariant")
                } else {
                    &self.batch.plans[index].scan
                };
                let (_, page) =
                    decode_get_name_list_response_borrowed_with_limits(bytes, scan.page_limits())
                        .map_err(local_error)?;
                let old = scan.usage();
                // A successful duplicate scan compares each incoming name with
                // all retained names and all earlier names in the same page.
                let count = page.identifiers.len();
                let comparisons = count
                    .checked_mul(count.saturating_sub(1))
                    .map(|pairs| pairs / 2)
                    .and_then(|within| count.checked_mul(old.identifiers)?.checked_add(within))
                    .ok_or_else(|| {
                        local_error(ServiceError::ResourceLimitExceeded {
                            resource: "batch name comparisons",
                            limit: self.batch.limits.max_name_comparisons,
                        })
                    })?;
                next.names.name_comparisons = add(
                    next.names.name_comparisons,
                    comparisons,
                    self.batch.limits.max_name_comparisons,
                    "batch name comparisons",
                )?;
                let scope = scan.validate_page(now, page).map_err(local_error)?;
                if catalog {
                    for (offset, domain) in page.identifiers.iter().enumerate() {
                        let plan = &self.batch.plans
                            [(old.identifiers + offset) * self.batch.plans_per_domain];
                        writer::measured(|w| {
                            type_description::encode_name_request(
                                0,
                                ObjectName::DomainSpecific {
                                    domain_id: domain,
                                    item_id: b"x",
                                },
                                plan.metadata.limits.types,
                                w,
                            )
                        })
                        .map_err(|_| local("discovered domain metadata identity"))?;
                    }
                }
                next.names.pages = add(
                    next.names.pages,
                    1,
                    self.batch.limits.max_pages,
                    "batch name pages",
                )?;
                next.names.identifiers = add(
                    next.names.identifiers,
                    scope.identifiers - old.identifiers,
                    self.batch.limits.max_identifiers,
                    "batch variable identifiers",
                )?;
                next.names.name_bytes = add(
                    next.names.name_bytes,
                    scope.name_bytes - old.name_bytes,
                    self.batch.limits.max_name_bytes,
                    "batch name bytes",
                )?;
                if catalog && !page.more_follows {
                    next.names.name_bytes = add(
                        next.names.name_bytes,
                        scope
                            .name_bytes
                            .checked_mul(self.batch.plans_per_domain)
                            .ok_or_else(|| local("domain copy byte overflow"))?,
                        self.batch.limits.max_name_bytes,
                        "batch copied domain identity bytes",
                    )?;
                }
            } else {
                next.attribute_bytes = add(
                    next.attribute_bytes,
                    bytes.len(),
                    self.batch.limits.max_attribute_bytes,
                    "batch attributes bytes",
                )?;
                next.attributes = next
                    .attributes
                    .checked_add(1)
                    .ok_or_else(|| local("batch attribute count overflow"))?;
            }
        }
        Ok(next)
    }
    fn advance<E>(&mut self, catalog: bool) -> Result<(), TypedMmsClientError<E>> {
        let index = self.batch.usage.completed_scopes;
        if catalog {
            let domains = self
                .batch
                .domains
                .as_ref()
                .expect("automatic catalog invariant");
            if domains.state() == CallerNameListScanState::Complete {
                self.batch.active_scopes =
                    domains.usage().identifiers * self.batch.plans_per_domain;
                for (index, plan) in self.batch.plans[..self.batch.active_scopes]
                    .iter_mut()
                    .enumerate()
                {
                    let domain = domains
                        .identifier(index / self.batch.plans_per_domain)
                        .map_err(local_error)?;
                    let (bytes, length) = plan
                        .domain
                        .as_mut()
                        .expect("reserved domain identity invariant");
                    bytes[..domain.len()].copy_from_slice(domain);
                    *length = domain.len();
                }
                self.batch.catalog_complete = true;
            }
        } else if self.batch.plans[index].state() == CallerMmsDiscoveryState::Complete {
            self.batch.usage.completed_scopes += 1;
        }
        self.batch.state = if !self.batch.catalog_complete {
            CallerMmsDiscoveryState::Names
        } else if self.batch.usage.completed_scopes == self.batch.active_scopes {
            CallerMmsDiscoveryState::Complete
        } else {
            self.batch.plans[self.batch.usage.completed_scopes].state()
        };
        Ok(())
    }
    /// Independent services keep their own deadlines. Typed/raw discovery requests use queue_next.
    /// # Errors
    /// Forbidden discovery operation or ordinary shared typed admission failure.
    pub fn queue_other<E>(
        &mut self,
        id: u32,
        deadline: u64,
        request: BorrowedMmsRequest<'_>,
        limits: VariableAccessLimits,
    ) -> Result<(), TypedMmsClientError<E>> {
        if matches!(
            request.operation(),
            MmsOperation::GetNameList
                | MmsOperation::GetVariableAccessAttributes
                | MmsOperation::Raw { service: 1 | 6 }
        ) {
            return Err(local("directory and attributes use bound discovery batch"));
        }
        self.client.queue(id, deadline, request, limits)
    }
    /// Independent fresh-ID admission.
    /// # Errors
    /// Invoke policy or queue_other failure.
    pub fn queue_other_fresh<E>(
        &mut self,
        deadline: u64,
        request: BorrowedMmsRequest<'_>,
        limits: VariableAccessLimits,
    ) -> Result<u32, TypedMmsClientError<E>> {
        let id = self.client.next_invoke_id()?;
        self.queue_other(id, deadline, request, limits)?;
        Ok(id)
    }
    /// Admit another service without retiring the bound discovery ID.
    /// # Errors
    /// Bound ID or shared typed response failure.
    pub fn accept_other_response<E>(
        &mut self,
        now: u64,
        limits: MmsResponseLimits,
    ) -> Result<BorrowedMmsResponse<'_>, TypedMmsClientError<E>> {
        if self.pending == Some(self.client.response_invoke_id::<E>()?) {
            return Err(local("discovery response requires batch admission"));
        }
        self.client.accept_response(now, limits)
    }
    /// Cancel another service only.
    /// # Errors
    /// Bound ID or underlying cancellation failure.
    pub fn cancel_other<E>(&mut self, id: u32) -> Result<(), TypedMmsClientError<E>> {
        if self.pending == Some(id) {
            return Err(local("batch cancellation uses cancel"));
        }
        self.client.cancel(id)
    }
    /// Atomic expiry into caller output; successful common deadline expiry discards partial scopes.
    /// # Errors
    /// Shared registry/phase or insufficient expired-ID output; no batch mutation on failure.
    pub fn expire_into<E>(
        &mut self,
        now: u64,
        output: &mut [u32],
    ) -> Result<usize, TypedMmsClientError<E>> {
        let count = self.client.expire_into(now, output)?;
        if self.pending.is_some_and(|id| output[..count].contains(&id))
            || now >= self.batch.deadline && self.state() != CallerMmsDiscoveryState::Complete
        {
            self.pending = None;
            self.batch.discard();
        }
        Ok(count)
    }
    /// Validate unsolicited InformationReport while a discovery request is pending or between pages.
    /// Report validation/quotas do not retire the page or advance discovery history. IEC report
    /// interpretation, association authorization and bounded application delivery remain external.
    /// # Errors
    /// Inactive/missing DATA or complete report validation/quota failure.
    pub fn accept_information_report<E>(
        &self,
        limits: crate::variable_access::information_report::InformationReportLimits,
    ) -> Result<
        crate::variable_access::information_report::BorrowedInformationReport<'_>,
        TypedMmsClientError<E>,
    > {
        self.client.accept_information_report(limits)
    }
    /// Validate an incoming peer file request without changing the outgoing discovery ID/history.
    /// Incoming/outgoing ID namespaces are independent, even when numeric IDs match. The
    /// application must correlate/authorize incoming requests and own all file handles/storage.
    /// # Errors
    /// Missing/inactive DATA or complete file request/quota failure.
    pub fn accept_file_request<E>(
        &self,
        limits: crate::file_service::FileLimits,
    ) -> Result<(u32, crate::file_service::BorrowedFileRequest<'_>), TypedMmsClientError<E>> {
        self.client.accept_file_request(limits)
    }
    /// Reply to an application-approved incoming file request without retiring a discovery request.
    /// Queue admission failure preserves outgoing operation/history. No authorization or filesystem
    /// adapter is installed; the application owns source names, handles and upload lifecycle.
    /// # Errors
    /// Existing client state, file/output quotas or lower queue admission failure.
    pub fn queue_file_response<E>(
        &mut self,
        id: u32,
        response: crate::file_service::BorrowedFileResponse<'_>,
        limits: crate::file_service::FileLimits,
    ) -> Result<(), TypedMmsClientError<E>> {
        self.client.queue_file_response(id, response, limits)
    }
    /// Retire the local bound ID before discarding partial results; independent services remain.
    /// # Errors
    /// Underlying cancellation failure; results are preserved until admission succeeds.
    pub fn cancel<E>(&mut self) -> Result<(), TypedMmsClientError<E>> {
        if let Some(id) = self.pending {
            self.client.cancel(id)?;
            self.pending = None;
        }
        self.batch.discard();
        Ok(())
    }
    /// Shared association phase.
    pub fn phase(&self) -> MmsPhase {
        self.client.phase()
    }
    /// All outstanding services, including independent operations.
    pub const fn pending_count(&self) -> usize {
        self.client.pending_count()
    }
    /// Original shared pending operation metadata.
    pub fn pending_operation(&self, id: u32) -> Option<MmsOperation> {
        self.client.pending_operation(id)
    }
    /// Validated response routing ID.
    /// # Errors
    /// Missing or malformed response envelope.
    pub fn response_invoke_id<E>(&self) -> Result<u32, TypedMmsClientError<E>> {
        self.client.response_invoke_id()
    }
    /// Discard invalid retained input without changing any outgoing operation.
    pub fn discard_pending_pdu(&mut self) -> bool {
        self.client.discard_pending_pdu()
    }
    /// Injected lower transport pumping; preserve upper phase invariants.
    pub fn acse_mut(&mut self) -> &mut BorrowedAcseRunner<'m> {
        self.client.acse_mut()
    }
    /// Pump one bounded injected transport turn, then use this view's existing event/lifecycle path.
    /// The I/O context shares one clock for lower checkpoints and upper timestamps. It does not
    /// change queued operation deadlines or accept DATA results automatically. Stop/EOF handling,
    /// operation expiry/cancellation and backend shutdown remain explicit application decisions.
    /// # Errors
    /// Existing transport/checkpoint or upper protocol/lifecycle failure.
    pub fn poll_next<S: openiec61850_platform::ByteStream>(
        &mut self,
        stream: &mut S,
        context: openiec61850_platform::OperationContext<'_>,
    ) -> Result<crate::runner::CallerMmsPollTurn<'_>, crate::runner::CallerMmsPollError<S::Error>>
    {
        let context = if matches!(
            self.state(),
            CallerMmsDiscoveryState::Names | CallerMmsDiscoveryState::Attributes
        ) {
            context.with_deadline(self.batch.deadline)
        } else {
            context
        };
        context.checkpoint().map_err(|stop| {
            crate::runner::CallerMmsPollError::Stream(openiec61850_osi::TpktStreamError::Stopped(
                stop,
            ))
        })?;
        let io = self.client.pump_io(stream, context)?;
        let event = self
            .process_next(context.now_ms())
            .map_err(crate::runner::CallerMmsPollError::Protocol)?;
        Ok(crate::runner::CallerMmsPollTurn { io, event })
    }
    /// Process shared upper events; terminal events discard unfinished scopes.
    /// # Errors
    /// Existing stack/negotiation/phase failure.
    pub fn process_next<E>(
        &mut self,
        now: u64,
    ) -> Result<Option<BorrowedMmsEvent<'_>>, TypedMmsClientError<E>> {
        let event = self.client.process_next(now)?;
        if matches!(
            event,
            Some(
                BorrowedMmsEvent::AssociationRejected(_)
                    | BorrowedMmsEvent::Concluded
                    | BorrowedMmsEvent::Released(_)
                    | BorrowedMmsEvent::Aborted(_)
            )
        ) {
            self.pending = None;
            self.batch.discard();
        }
        Ok(event)
    }
    /// Graceful Conclude with the shared all-operation guard.
    /// # Errors
    /// Outstanding operations, phase or lower admission failure.
    pub fn queue_conclude<E>(&mut self) -> Result<(), TypedMmsClientError<E>> {
        self.client.queue_conclude()
    }
    /// Graceful ACSE release after every outgoing operation retires; refusals preserve results.
    /// # Errors
    /// Outstanding operations, phase or lower admission failure.
    pub fn begin_release<E>(
        &mut self,
        request: openiec61850_acse::BorrowedReleaseRequest<'_>,
    ) -> Result<(), TypedMmsClientError<E>> {
        if self.client.pending_count() != 0 {
            return Err(BorrowedMmsRunnerError::Client(
                crate::association::AssociationError::OutstandingRequests(
                    self.client.pending_count(),
                ),
            )
            .into());
        }
        self.client.begin_release(request)
    }
    /// Explicit abort discards unfinished scopes only after successful admission.
    /// # Errors
    /// Existing phase/encoding/lower failure.
    pub fn abort<E>(&mut self, request: BorrowedAbort<'_>) -> Result<(), TypedMmsClientError<E>> {
        self.client.abort(request)?;
        self.pending = None;
        self.batch.discard();
        Ok(())
    }
}
impl Drop for CallerMmsDiscoveryBatchSession<'_, '_, '_, '_, '_, '_, '_, '_, '_, '_> {
    fn drop(&mut self) {
        if self.cancel_on_drop {
            self.batch.discard();
        }
    }
}
impl CallerMmsDiscoveryBatch<'_, '_, '_, '_, '_> {
    // Temporary views reuse the bound implementation; an external owner retains pending
    // metadata and the original client across calls. No temporary borrowed result escapes.
    fn step<R>(
        &mut self,
        client: &mut BorrowedMmsClient<'_, '_, '_>,
        pending: &mut Option<u32>,
        action: impl FnOnce(
            &mut CallerMmsDiscoveryBatchSession<'_, '_, '_, '_, '_, '_, '_, '_, '_, '_>,
        ) -> R,
    ) -> R {
        let mut view = CallerMmsDiscoveryBatchSession {
            client,
            batch: self,
            pending: *pending,
            cancel_on_drop: false,
        };
        let result = action(&mut view);
        *pending = view.pending;
        result
    }
    /// Queue an unbound owner-coordinated step through the same bound driver.
    /// Retain this batch, pending slot and the original client in one exclusive owner;
    /// do not replace/reconnect the client or retire this ID through another API.
    /// Prefer bind_discovery_batch for compile-time exclusive association ownership.
    /// # Errors
    /// Same state/deadline/correlation/admission errors as the bound queue_next.
    pub fn queue_step<E>(
        &mut self,
        client: &mut BorrowedMmsClient<'_, '_, '_>,
        pending: &mut Option<u32>,
        id: u32,
        now: u64,
    ) -> Result<(), TypedMmsClientError<E>> {
        self.step(client, pending, |s| s.queue_next(id, now))
    }
    /// Accept an owner-coordinated step using shared whole-batch preflight and retention.
    /// No borrowed negative/response escapes this view; return the resulting batch phase.
    /// The same original-client/pending ownership obligations as queue_step apply.
    /// # Errors
    /// Same state/deadline/correlation/codec/aggregate errors as bound accept_response.
    pub fn accept_step<E>(
        &mut self,
        client: &mut BorrowedMmsClient<'_, '_, '_>,
        pending: &mut Option<u32>,
        now: u64,
    ) -> Result<CallerMmsDiscoveryState, TypedMmsClientError<E>> {
        self.step(client, pending, |s| s.accept_response(now).map(|r| r.state))
    }
    /// Cancel the owner-coordinated discovery step through the original bound driver.
    /// Retires only this batch's pending ID before discarding unfinished results. Independent
    /// requests, retained receive DATA and completed results retain their original ownership.
    /// # Errors
    /// Same original-client cancellation failure as the bound session; results are preserved.
    #[allow(
        clippy::redundant_closure_for_method_calls,
        reason = "method item does not satisfy step's higher-ranked session lifetimes"
    )]
    pub fn cancel_step<E>(
        &mut self,
        client: &mut BorrowedMmsClient<'_, '_, '_>,
        pending: &mut Option<u32>,
    ) -> Result<(), TypedMmsClientError<E>> {
        self.step(client, pending, |session| session.cancel())
    }
    /// Discard an unfinished batch, including its previously completed scopes. A fully
    /// complete batch remains readable, matching the bound session's drop semantics.
    /// Does not cancel a pending client ID; retire it through the original client first.
    pub fn discard_results(&mut self) {
        self.discard();
    }
}
fn add<E>(
    current: usize,
    delta: usize,
    limit: usize,
    resource: &'static str,
) -> Result<usize, TypedMmsClientError<E>> {
    current
        .checked_add(delta)
        .filter(|value| *value <= limit)
        .ok_or_else(|| local_error(ServiceError::ResourceLimitExceeded { resource, limit }))
}
