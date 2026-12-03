//! Shared protected Rust LG/model/list/discovery/process dispatch over scoped original owners.
use super::super::{ModelState, OpenIec61850ArenaModelPolicy, journal, policy};
use super::{
    frame::{self, Frame},
    lcb, slice,
};
mod directory;
use openiec61850_mms::{
    error_pdu::ErrorClass,
    journal::JournalLimits,
    runner::BorrowedMmsRequest,
    server::{
        BorrowedServerRequest, CallerConfirmedPduHandler, CallerMmsDataServiceBuffers,
        CallerMmsDataServiceError, CallerMmsErrorResponder, CallerMmsLcbGroupService,
        CallerMmsLcbGroupWorkspace, CallerMmsLcbService, CallerMmsLcbServiceContext,
        CallerMmsLcbServiceError, CallerMmsLcbServiceWorkspace, CallerMmsLocalDataServices,
        CallerMmsServiceAdapter, CallerMmsServiceHandler, ServerServiceLimits,
        decode_server_request,
    },
    services::ObjectClass,
    variable_access::BorrowedVariableAccess,
};

pub(super) struct Context<'a, 'frame> {
    pub frame: &'a mut Frame<'frame>,
    pub model: &'a mut ModelState,
    pub policy: OpenIec61850ArenaModelPolicy,
    pub now: u64,
}

fn serve<H: CallerMmsServiceHandler>(
    handler: &mut H,
    policy: OpenIec61850ArenaModelPolicy,
    limits: &ServerServiceLimits,
    request: &[u8],
    output: &mut [u8],
) -> Result<usize, ()> {
    if policy.has_error == 0 {
        return CallerMmsServiceAdapter::new(handler, *limits)
            .handle_pdu(request, output)
            .map_err(|_| ());
    }
    let classes = [ErrorClass {
        class: u8::try_from(policy.error_class).map_err(|_| ())?,
        value: policy.error_value,
    }];
    let mut map = |_: BorrowedServerRequest<'_>, _: &H::Error| Some(0);
    CallerMmsErrorResponder::new(handler, &mut map, &classes, *limits)
        .map_err(|_| ())?
        .adapter()
        .handle_pdu(request, output)
        .map_err(|_| ())
}
impl Context<'_, '_> {
    pub(super) fn dispatch(&mut self, request: &[u8], output: &mut [u8]) -> Result<usize, ()> {
        let maximum = self.model.config.maximum_pdu.min(output.len());
        let mut limits = self.model.wire_limits(maximum, JournalLimits::default());
        limits.negative.max_pdu_size = maximum;
        limits.services.variables.max_items = limits
            .services
            .variables
            .max_items
            .max(self.frame.state.config.maximum_batch);
        let decoded = decode_server_request(request, &limits).map_err(|_| ())?;
        let lg = match decoded.value {
            BorrowedMmsRequest::Read(r) => {
                lcb::dispatch::claims_retained(r.variables, self.model, self.policy.association)?
            }
            BorrowedMmsRequest::Write(w) => {
                lcb::dispatch::claims_retained(w.variables, self.model, self.policy.association)?
            }
            BorrowedMmsRequest::DefineNamedVariableList(d) => {
                lcb::dispatch::claims(BorrowedVariableAccess::ListOfVariables(d.variables))
            }
            BorrowedMmsRequest::GetVariableAccessAttributes { name, .. } => {
                lcb::dispatch::claims_name(name)
            }
            BorrowedMmsRequest::GetNameList(q) => matches!(
                q.object_class,
                ObjectClass::NamedVariable | ObjectClass::Domain
            ),
            _ => false,
        };
        if lg {
            limits.services.variables.max_items = self.frame.state.config.maximum_batch;
            // A model row's value/schema byte capacity is not an aggregate LG result quota.
            let bytes = self.frame.state.config.maximum_value_bytes;
            limits.services.variables.data.max_encoded_size = bytes;
            limits.services.variables.data.max_value_octets = bytes;
            limits.services.types.max_pdu_size = bytes.min(limits.max_pdu_size);

            let policy = self.policy;
            let mut handler =
                |r: BorrowedServerRequest<'_>, out: &mut [u8]| self.lg(r, out, &limits);
            return serve(&mut handler, policy, &limits, request, output);
        }
        if matches!(decoded.value, BorrowedMmsRequest::Write(_)) {
            let policy = self.policy;
            let mut handler = |r: BorrowedServerRequest<'_>, out: &mut [u8]| self.process(r, out);
            return serve(&mut handler, policy, &limits, request, output);
        }
        if let BorrowedMmsRequest::ReadJournal { query, .. } = decoded.value {
            return self.read_journal(query.name, request, output);
        }
        self.model
            .dispatch(self.policy, request, output, None, None)
    }
    pub(in crate::arena_server::model) fn read_journal(
        &mut self,
        name: openiec61850_mms::variable_access::ObjectName<'_>,
        request: &[u8],
        output: &mut [u8],
    ) -> Result<usize, ()> {
        let pools: &mut [frame::JournalPool] = unsafe {
            slice::from_raw_parts_mut(
                self.frame.state.pools.as_mut_ptr().cast(),
                self.frame.journals,
            )
        };
        if let Some(original) = pools.iter_mut().find(|pool| pool.store.name() == name) {
            return self.model.dispatch(
                self.policy,
                request,
                output,
                Some(journal::Dispatch {
                    store: &mut *original.store,
                    record: None,
                    read: original.read,
                    limits: original.config.limits(),
                }),
                None,
            );
        }
        // All choices were validated before pool construction. A name absent from the unique
        // active pools is physically disjoint from them, even when multiple catalogs expose it.
        let binding = self.frame.state.catalogs[..self.frame.catalogs]
            .iter()
            .find_map(|runtime| unsafe { runtime.assume_init_ref() }.journal(name));
        let dispatch = if let Some(binding) = binding {
            let state = unsafe { journal::state(binding.arena, binding.length) }.ok_or(())?;
            Some(journal::Dispatch {
                store: &mut state.store,
                record: None,
                read: binding.read,
                limits: state.config.limits(),
            })
        } else {
            // Preserve the original journal service's unknown-name rejection and error mapping.
            let original = pools.first_mut().ok_or(())?;
            Some(journal::Dispatch {
                store: &mut *original.store,
                record: None,
                read: original.read,
                limits: original.config.limits(),
            })
        };
        self.model
            .dispatch(self.policy, request, output, dispatch, None)
    }
    fn process(
        &mut self,
        request: BorrowedServerRequest<'_>,
        output: &mut [u8],
    ) -> Result<usize, CallerMmsDataServiceError> {
        frame::with_publication(self.frame, |reports, publication, _| {
            let maximum = self.model.config.maximum_pdu.min(output.len());
            let limits =
                self.model
                    .data_service_limits(self.policy, maximum, JournalLimits::default());
            let mut permissions = policy::Permissions(self.policy.permissions);
            let mut service = CallerMmsLocalDataServices::new(
                &mut self.model.model,
                &mut self.model.lists,
                self.policy.association,
                &mut permissions,
                CallerMmsDataServiceBuffers {
                    write_scratch: self.model.scratch,
                    write_results: self.model.results,
                },
                limits,
            )?;
            service
                .handle_service_buffered_routed_logs(
                    request,
                    output,
                    reports,
                    self.now,
                    publication,
                )
                .map(|r| r.0)
        })
    }
    fn lg(
        &mut self,
        request: BorrowedServerRequest<'_>,
        output: &mut [u8],
        limits: &ServerServiceLimits,
    ) -> Result<usize, CallerMmsLcbServiceError> {
        with_services(self.frame, self.now, limits, |group, rows| {
            if matches!(request.value, BorrowedMmsRequest::GetNameList(_)) {
                return directory::serve(
                    self.model,
                    group,
                    request,
                    rows,
                    self.policy,
                    limits,
                    output,
                );
            }
            if let BorrowedMmsRequest::DefineNamedVariableList(definition) = request.value {
                group.validate_list_members(definition.variables)?;
                return lcb::dispatch::define_retained(
                    &mut self.model.lists,
                    definition,
                    request.invoke_id,
                    self.policy.association,
                    self.policy.permissions,
                    limits.max_pdu_size,
                    output,
                );
            }
            group.handle_service_with_lists(request, &self.model.lists, output)
        })
    }
}

/// Lend the original LCB/catalog services without reconstructing control or journal owners.
#[allow(
    clippy::too_many_lines,
    reason = "One scoped catalog/service frame ends before original metadata refresh"
)]
pub(in crate::arena_server::model) fn with_services<T>(
    frame: &mut Frame<'_>,
    now: u64,
    limits: &ServerServiceLimits,
    call: impl FnOnce(
        &mut openiec61850_mms::server::CallerMmsLcbGroupService<'_, '_, '_, super::Endpoint<'_>>,
        &mut directory::Workspace<'_>,
    ) -> Result<T, CallerMmsLcbServiceError>,
) -> Result<T, CallerMmsLcbServiceError> {
    let state = &mut *frame.state;
    let owners = unsafe { frame::owners(&mut state.owners[..frame.owners]) };
    let pools = unsafe { frame::pools(&state.pools[..frame.journals]) };
    let result = (|| {
        let mut prepared = frame::prepared_slots(state.prepared);
        let mut services = frame::endpoint_slots(state.services);
        let (prepared_slots, initialized) = unsafe { prepared.initializing() };
        let mut prepared_slots = prepared_slots.iter_mut();
        let mut runtimes = state.catalogs[..frame.catalogs].iter_mut();
        for owner in owners.iter_mut() {
            let pending = if frame.catalogs == 0 {
                None
            } else {
                let runtime = unsafe {
                    runtimes
                        .next()
                        .ok_or(CallerMmsLcbServiceError::Workspace)?
                        .assume_init_mut()
                };
                let pending = unsafe { frame::prepare_catalog(runtime, owner.journal, pools) }
                    .map_err(|()| CallerMmsLcbServiceError::Binding)?;
                let pending = prepared_slots
                    .next()
                    .ok_or(CallerMmsLcbServiceError::Workspace)?
                    .write(pending);
                *initialized += 1;
                Some(pending)
            };
            let mut endpoint = CallerMmsLcbService::new(
                &mut *owner.control,
                &*pools[owner.journal].store,
                owner.binding,
                CallerMmsLcbServiceContext {
                    association: owner.permissions.0.association.into(),
                    now,
                },
                CallerMmsLcbServiceWorkspace {
                    attributes: &mut *owner.workspace.attributes,
                    commands: &mut *owner.workspace.commands,
                    results: &mut *owner.workspace.results,
                },
                &mut owner.permissions,
                *limits,
            )?
            .with_read_targets(&mut *owner.workspace.read_targets)
            .with_component_access();
            if let Some(profile) = owner.workspace.metadata {
                endpoint = endpoint.with_metadata(profile)?;
            }
            if let Some(pending) = pending {
                endpoint =
                    endpoint.with_destinations(pending.destinations.as_mut(), pending.selected)?;
            }
            services.push(endpoint);
        }
        let mut group = CallerMmsLcbGroupService {
            endpoints: services.as_mut(),
            workspace: CallerMmsLcbGroupWorkspace {
                targets: state.targets,
                values: state.values,
                candidates: state.candidates,
                results: state.results,
            },
        };
        let mut rows = directory::Workspace {
            names: state.names,
            references: state.name_refs,
            directory: state.directory,
            visibility: &state.visibility[..frame.owners],
            controls: frame.owners,
        };
        call(&mut group, &mut rows)
    })();
    unsafe {
        frame::refresh_metadata(owners, &state.catalogs[..frame.catalogs]);
    }
    result
}
