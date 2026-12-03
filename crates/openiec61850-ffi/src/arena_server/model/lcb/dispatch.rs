//! Protected LG/process/discovery router, scoped to original caller-region owners.
use super::super::{
    ModelState, OpenIec61850ArenaModelPolicy, buffered, journal, model_state, policy,
};
use super::{
    ARGUMENT, OpenIec61850ArenaLcbEndpoint, STATE, StateData, binding, c_void, ptr, slice,
    snapshots, state,
};
use crate::{
    OPENIEC61850_STATUS_RESOURCE_LIMIT as RESOURCE, OpenIec61850ArenaJournalBinding,
    OpenIec61850ArenaServerRcbPolicy,
    arena_server::{log_control, rcb},
};
use openiec61850_mms::{
    data::BorrowedData,
    error_pdu::ErrorClass,
    runner::BorrowedMmsRequest,
    server::{
        BorrowedServerRequest, CallerConfirmedPduHandler, CallerMmsErrorResponder,
        CallerMmsLcbAccessPolicy, CallerMmsLcbAttribute, CallerMmsLcbBinding,
        CallerMmsLcbReadTarget, CallerMmsLcbSelectionAccess, CallerMmsLcbService,
        CallerMmsLcbServiceContext, CallerMmsLcbServiceError, CallerMmsLcbServiceWorkspace,
        CallerMmsLogControl, CallerMmsReportEventStaging, decode_server_request,
    },
    variable_access::{BorrowedVariableAccess, ObjectName},
};
mod discovery;
pub(in crate::arena_server) struct Permissions(
    pub(in crate::arena_server::model) OpenIec61850ArenaServerRcbPolicy,
    pub(in crate::arena_server::model) u32,
    pub(in crate::arena_server::model) u32,
);
impl CallerMmsLcbAccessPolicy for Permissions {
    fn authorize_named_list(
        &mut self,
        _: CallerMmsLcbServiceContext,
        write: bool,
        _: openiec61850_mms::server::CallerNamedList<'_>,
    ) -> bool {
        self.2 & (if write { 2 } else { 1 }) != 0
    }
    fn authorize_selection(&mut self, access: CallerMmsLcbSelectionAccess<'_>) -> bool {
        self.0.permissions & (if access.write { 2 } else { 1 }) != 0
    }
    fn authorize_read_structure(
        &mut self,
        _: CallerMmsLcbServiceContext,
        _: usize,
        _: CallerMmsLcbReadTarget,
    ) -> bool {
        self.0.permissions & 1 != 0
    }
    fn authorize_metadata(&mut self, _: CallerMmsLcbServiceContext, _: ObjectName<'_>) -> bool {
        self.1 & 2 != 0
    }
    fn authorize_batch(&mut self, _: CallerMmsLcbServiceContext, write: bool, _: usize) -> bool {
        self.0.permissions & (if write { 2 } else { 1 }) != 0
    }
    fn authorize_attribute(
        &mut self,
        _: CallerMmsLcbServiceContext,
        _: usize,
        _: CallerMmsLcbAttribute,
        value: Option<BorrowedData<'_>>,
    ) -> bool {
        self.0.permissions & (if value.is_some() { 2 } else { 1 }) != 0
    }
    fn authorize_configuration(&mut self, _: CallerMmsLcbServiceContext) -> bool {
        self.0.permissions & 4 != 0
    }
}
/// Scoped LG routing over the same original group transaction used for process Writes.
pub(in crate::arena_server::model) struct Lg<'a> {
    pub workspace: &'a mut StateData,
    pub binding: CallerMmsLcbBinding<'a>,
    pub policy: OpenIec61850ArenaServerRcbPolicy,
}
impl Lg<'_> {
    pub(in crate::arena_server::model) fn dispatch(
        &mut self,
        context: &mut buffered::Context<'_, '_, '_, '_>,
        request: &[u8],
        output: &mut [u8],
    ) -> Result<usize, ()> {
        self.dispatch_catalog(context, request, output, None)
    }
    pub(super) fn dispatch_catalog(
        &mut self,
        context: &mut buffered::Context<'_, '_, '_, '_>,
        request: &[u8],
        output: &mut [u8],
        catalog: Option<&mut super::catalog::Runtime<'_>>,
    ) -> Result<usize, ()> {
        let journal = context.journal.as_ref().ok_or(())?;
        let mut limits = context
            .model
            .wire_limits(context.model.config.maximum_pdu, journal.limits);
        limits.services.variables.max_items = limits
            .services
            .variables
            .max_items
            .max(self.workspace.maximum);
        let decoded = decode_server_request(request, &limits).map_err(|_| ())?;
        if self.workspace.metadata.is_some()
            && let BorrowedMmsRequest::GetNameList(query) = decoded.value
            && matches!(
                query.object_class,
                openiec61850_mms::services::ObjectClass::NamedVariable
                    | openiec61850_mms::services::ObjectClass::Domain
            )
        {
            return self.directory(context, request, output, limits);
        }
        let lg = match decoded.value {
            BorrowedMmsRequest::Read(r) => {
                claims_retained(r.variables, context.model, self.policy.association.id)?
            }
            BorrowedMmsRequest::Write(w) => {
                claims_retained(w.variables, context.model, self.policy.association.id)?
            }
            BorrowedMmsRequest::DefineNamedVariableList(d) => {
                claims(BorrowedVariableAccess::ListOfVariables(d.variables))
            }
            BorrowedMmsRequest::GetVariableAccessAttributes { name, .. } => claims_name(name),
            _ => false,
        };
        if !lg {
            return context.dispatch(request, output);
        }
        let (control, _) = context.log.as_mut().ok_or(())?;
        let mut permissions = Permissions(
            self.policy,
            self.workspace.metadata_permissions,
            context.policy.permissions,
        );
        let metadata = self.workspace.metadata;
        let mut prepared = catalog
            .map(|c| unsafe { c.prepare(journal.store) })
            .transpose()?;
        limits.max_pdu_size = limits.max_pdu_size.min(output.len());
        limits.services.variables.max_items = self.workspace.maximum;
        let mut endpoint = CallerMmsLcbService::new(
            control,
            journal.store,
            self.binding,
            CallerMmsLcbServiceContext {
                association: self.policy.association.into(),
                now: context.now,
            },
            CallerMmsLcbServiceWorkspace {
                attributes: self.workspace.attributes,
                commands: self.workspace.commands,
                results: self.workspace.results,
            },
            &mut permissions,
            limits,
        )
        .map_err(|_| ())?
        .with_read_targets(self.workspace.read_targets)
        .with_component_access();
        if let Some(metadata) = metadata {
            endpoint = endpoint.with_metadata(metadata).map_err(|_| ())?;
        }
        if let Some(prepared) = prepared.as_mut() {
            endpoint = endpoint
                .with_destinations(prepared.destinations.as_mut(), prepared.selected)
                .map_err(|_| ())?;
        }
        let mut listed = Listed {
            endpoint: &mut endpoint,
            lists: &mut context.model.lists,
            association: self.policy.association.id,
            permissions: context.policy.permissions,
            limits,
        };
        let result = respond(&mut listed, self.policy, &limits, request, output);
        if let Some(prepared) = prepared.as_ref() {
            (self.workspace.metadata, self.workspace.metadata_permissions) = prepared.metadata();
        }
        result
    }
}
fn respond(
    endpoint: &mut impl openiec61850_mms::server::CallerMmsServiceHandler<
        Error = CallerMmsLcbServiceError,
    >,
    policy: OpenIec61850ArenaServerRcbPolicy,
    limits: &openiec61850_mms::server::ServerServiceLimits,
    request: &[u8],
    output: &mut [u8],
) -> Result<usize, ()> {
    if policy.has_error == 0 {
        return openiec61850_mms::server::CallerMmsServiceAdapter::new(endpoint, *limits)
            .handle_pdu(request, output)
            .map_err(|_| ());
    }
    let classes = [ErrorClass {
        class: u8::try_from(policy.error_class).map_err(|_| ())?,
        value: policy.error_value,
    }];
    let mut map = |_: BorrowedServerRequest<'_>, _: &CallerMmsLcbServiceError| Some(0);
    CallerMmsErrorResponder::new(endpoint, &mut map, &classes, *limits)
        .map_err(|_| ())?
        .adapter()
        .handle_pdu(request, output)
        .map_err(|_| ())
}
struct Listed<'a, 'l, 'm, S> {
    endpoint: &'a mut S,
    lists: &'a mut openiec61850_mms::server::CallerNamedListRegistry<'l, 'm>,
    association: u64,
    permissions: u32,
    limits: openiec61850_mms::server::ServerServiceLimits,
}
impl<P: CallerMmsLcbAccessPolicy> openiec61850_mms::server::CallerMmsServiceHandler
    for Listed<'_, '_, '_, CallerMmsLcbService<'_, '_, '_, '_, '_, '_, P>>
{
    type Error = CallerMmsLcbServiceError;
    fn handle_service(
        &mut self,
        request: BorrowedServerRequest<'_>,
        output: &mut [u8],
    ) -> Result<usize, Self::Error> {
        if let BorrowedMmsRequest::DefineNamedVariableList(definition) = request.value {
            self.endpoint.validate_list_members(definition.variables)?;
            return define_retained(
                self.lists,
                definition,
                request.invoke_id,
                self.association,
                self.permissions,
                self.limits.max_pdu_size,
                output,
            );
        }
        self.endpoint
            .handle_service_with_lists(request, self.lists, output)
    }
}
pub(in crate::arena_server::model) fn claims_retained(
    access: BorrowedVariableAccess<'_>,
    model: &ModelState,
    association: u64,
) -> Result<bool, ()> {
    if let BorrowedVariableAccess::VariableListName(name) = access {
        return model
            .lists
            .get(name, association)
            .map(|list| {
                list.is_some_and(|list| {
                    claims(BorrowedVariableAccess::ListOfVariables(
                        list.definition.variables,
                    ))
                })
            })
            .map_err(|_| ());
    }
    Ok(claims(access))
}
struct Context<'a, 'work, 'journal> {
    model: &'a mut ModelState,
    control: &'a mut CallerMmsLogControl,
    workspace: &'a mut StateData,
    staging: CallerMmsReportEventStaging<'work, 'static, 'static>,
    journal: Option<journal::Dispatch<'journal>>,
    binding: CallerMmsLcbBinding<'a>,
    policy: OpenIec61850ArenaModelPolicy,
    lcb: OpenIec61850ArenaServerRcbPolicy,
    now: u64,
    catalog: Option<super::catalog::Runtime<'a>>,
}
pub(in crate::arena_server::model) fn claims(access: BorrowedVariableAccess<'_>) -> bool {
    let BorrowedVariableAccess::ListOfVariables(vars) = access else {
        return false;
    };
    vars.iter().any(|v| claims_name(v.name))
}
pub(in crate::arena_server::model) fn claims_name(name: ObjectName<'_>) -> bool {
    match name {
        ObjectName::DomainSpecific { item_id, .. } => {
            item_id.split(|b| *b == b'$').nth(1) == Some(b"LG".as_slice())
        }
        _ => false,
    }
}
impl Context<'_, '_, '_> {
    fn dispatch(&mut self, request: &[u8], output: &mut [u8]) -> Result<usize, ()> {
        if let Some(result) = self.inactive_journal(request, output) {
            return result;
        }
        let mut context = buffered::Context {
            named: None,
            model: self.model,
            targets: &mut [],
            log: Some((
                self.control,
                CallerMmsReportEventStaging {
                    bindings: self.staging.bindings,
                    members: &mut *self.staging.members,
                    previous: &mut *self.staging.previous,
                    candidate: &mut *self.staging.candidate,
                    values: &mut *self.staging.values,
                    projection: self.staging.projection,
                },
            )),
            policy: self.policy,
            now: self.now,
            journal: self.journal.take(),
        };
        Lg {
            workspace: self.workspace,
            binding: self.binding,
            policy: self.lcb,
        }
        .dispatch_catalog(&mut context, request, output, self.catalog.as_mut())
    }
    fn inactive_journal(&mut self, request: &[u8], output: &mut [u8]) -> Option<Result<usize, ()>> {
        let catalog = self.catalog.as_ref()?;
        let selected = self.journal.as_ref()?;
        let limits = self
            .model
            .wire_limits(self.model.config.maximum_pdu, selected.limits);
        let decoded = decode_server_request(request, &limits).ok()?;
        let BorrowedMmsRequest::ReadJournal { query, .. } = decoded.value else {
            return None;
        };
        let binding = catalog.journal(query.name)?;
        if selected.store.name() == query.name {
            return None;
        }
        // Catalog validation proves that a different logical name is a disjoint physical store.
        let Some(state) = (unsafe { journal::state(binding.arena, binding.length) }) else {
            return Some(Err(()));
        };
        Some(self.model.dispatch(
            self.policy,
            request,
            output,
            Some(journal::Dispatch {
                store: &mut state.store,
                record: None,
                read: binding.read,
                limits: state.config.limits(),
            }),
            None,
        ))
    }
}
unsafe extern "C" fn dispatch(
    context: *mut c_void,
    request: *const u8,
    length: usize,
    response: *mut u8,
    capacity: usize,
    used: *mut usize,
) -> i32 {
    let c = unsafe { &mut *context.cast::<Context<'_, '_, '_>>() };
    match c.dispatch(unsafe { slice::from_raw_parts(request, length) }, unsafe {
        slice::from_raw_parts_mut(response, capacity)
    }) {
        Ok(n) => {
            unsafe {
                used.write(n);
            }
            0
        }
        Err(()) => RESOURCE,
    }
}
/// Dispatch explicit/retained named LG Read/Write, LG-only Define, opt-in schemas/merged discovery, protected process events,
/// model/list access and ReadJournal over the original owners.
/// Any explicit or retained LG member claims the entire Read/Write; mixed/foreign names refuse as one request,
/// never falling back to writable model rows. LG configuration uses separate default-deny bits.
/// Process Writes use this original LCB's conditional event/history transaction. Other requests
/// use the existing protected model/discovery runtime without observing RCB/LCB process clocks.
/// No allocation or driver I/O. Recover saved replies by polling, never redispatch committed work.
/// # Safety
/// All six complete regions are exclusive/live/stable/pairwise disjoint. Every immutable metadata,
/// record/event span and callback context is external to all complete regions. No concurrency,
/// callback reentry or retained application views. Authenticated model and LG association IDs agree.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_dispatch_lcb_model(
    server: *mut c_void,
    server_length: usize,
    now: u64,
    model: *mut c_void,
    model_length: usize,
    policy: OpenIec61850ArenaModelPolicy,
    endpoint: OpenIec61850ArenaLcbEndpoint,
    journal: OpenIec61850ArenaJournalBinding,
) -> i32 {
    unsafe {
        run(
            (server, server_length),
            (model, model_length),
            now,
            policy,
            endpoint,
            journal,
            None,
        )
    }
}
pub(super) unsafe fn run(
    server: (*mut c_void, usize),
    model: (*mut c_void, usize),
    now: u64,
    policy: OpenIec61850ArenaModelPolicy,
    endpoint: OpenIec61850ArenaLcbEndpoint,
    journal: OpenIec61850ArenaJournalBinding,
    catalog: Option<super::catalog::Runtime<'_>>,
) -> i32 {
    let (server, server_length) = server;
    let (model, model_length) = model;
    let e = endpoint.log.events;
    let base = [
        (server, server_length),
        (model, model_length),
        (endpoint.arena, endpoint.length),
        (endpoint.log.arena, endpoint.log.length),
        (e.arena, e.length),
        (journal.arena, journal.length),
    ];
    let regions = catalog.as_ref().map_or(base.as_slice(), |c| c.regions);
    if !snapshots::regions_valid(regions)
        || !policy::valid_policy(policy)
        || !rcb::valid_policy(endpoint.policy)
        || endpoint.policy.association.id != policy.association
        || !unsafe { rcb::events::validate(regions, e) }
        || !journal::valid_dispatch_regions(regions, policy, journal.read)
    {
        return ARGUMENT;
    }
    let Some(binding) = (match catalog.as_ref() {
        Some(catalog) => catalog.binding(regions, endpoint),
        None => binding(regions, endpoint),
    }) else {
        return ARGUMENT;
    };
    let Some(workspace) = (unsafe { state(endpoint.arena, endpoint.length) }) else {
        return STATE;
    };
    let Some(model) = (unsafe { model_state(model, model_length) }) else {
        return STATE;
    };
    let control = match unsafe { log_control::control(endpoint.log.arena, endpoint.log.length) } {
        Ok(c) => c,
        Err(e) => return e,
    };
    if let Some(catalog) = catalog.as_ref()
        && !catalog.accepts(
            control.members(),
            workspace.metadata,
            workspace.metadata_permissions,
        )
    {
        return STATE;
    }
    let Some(store) = (unsafe { journal::state(journal.arena, journal.length) }) else {
        return STATE;
    };
    if store.owner.is_some_and(|owner| owner != policy.association) {
        return STATE;
    }
    let Some((domain, item)) = binding.log_reference.split_once('/') else {
        return ARGUMENT;
    };
    if store.store.name()
        != (ObjectName::DomainSpecific {
            domain_id: domain.as_bytes(),
            item_id: item.as_bytes(),
        })
        || control
            .integrity_period()
            .is_some_and(|p| p > u64::from(u32::MAX))
    {
        return ARGUMENT;
    }
    if !journal::valid_record(regions, store.config, journal.record) {
        return ARGUMENT;
    }
    let Some(journal) = (unsafe { store.prepare(journal.record, journal.read) }) else {
        return ARGUMENT;
    };
    let result = (|| {
        let staging = unsafe { rcb::events::prepare(regions, e, None) }?;
        let mut context = Context {
            model,
            control,
            workspace,
            staging,
            journal: Some(journal),
            binding,
            policy,
            lcb: endpoint.policy,
            now,
            catalog,
        };
        Ok(unsafe {
            crate::arena_server::openiec61850_arena_server_dispatch(
                server,
                server_length,
                now,
                Some(dispatch),
                ptr::from_mut(&mut context).cast(),
            )
        })
    })();
    unsafe {
        rcb::events::clear(e.arena, e.length);
    }
    result.unwrap_or_else(|e| e)
}

pub(in crate::arena_server::model) fn define_retained(
    lists: &mut openiec61850_mms::server::CallerNamedListRegistry<'_, '_>,
    definition: openiec61850_mms::variable_access::BorrowedNamedVariableList<'_>,
    id: u32,
    association: u64,
    permissions: u32,
    maximum: usize,
    output: &mut [u8],
) -> Result<usize, CallerMmsLcbServiceError> {
    let mut reply = [0; 32]; // Complete confirmed NULL response, including any u32 invoke ID.
    let required =
        openiec61850_mms::variable_access::encode_define_named_variable_list_response_into(
            id, &mut reply,
        )?;
    if required > output.len().min(maximum) {
        return Err(CallerMmsLcbServiceError::Workspace);
    }
    let owner =
        matches!(definition.name, ObjectName::AssociationSpecific(_)).then_some(association);
    lists
        .define_authorized(
            definition,
            association,
            owner,
            true,
            &mut policy::Permissions(permissions),
        )
        .map_err(CallerMmsLcbServiceError::NamedList)?;
    output[..required].copy_from_slice(&reply[..required]);
    Ok(required)
}
