//! Scoped native owners; the original Rust coordinator performs the only fallible commit.
use super::{
    ARGUMENT, CallerMmsReadLimits, CallerNamedListUpdate, Native,
    OpenIec61850ArenaNamedListIdentity as Identity, RESOURCE, STATE, Slots, StateData, Target,
    c_void, data_limits, engineering, journal, lcb, log_control, mem, model_state, regions, slice,
    storage, variable_limits,
};
use crate::source_identity;
use openiec61850_mms::server::{
    CallerMmsLcbReconfigurationError, CallerNamedListBatchError, CallerNamedListBindingError,
    CallerNamedListError,
};
use openiec61850_mms::variable_access::decode_define_named_variable_list_request_borrowed;

fn batch_failure(error: &CallerNamedListBatchError) -> i32 {
    match error {
        CallerNamedListBatchError::Workspace { .. }
        | CallerNamedListBatchError::Binding(CallerNamedListBindingError::Registry(
            CallerNamedListError::Storage { .. }
            | CallerNamedListError::Limit { .. }
            | CallerNamedListError::Model(_),
        )) => RESOURCE,
        _ => STATE,
    }
}
fn control_failure(error: &CallerMmsLcbReconfigurationError) -> i32 {
    match error {
        CallerMmsLcbReconfigurationError::Definitions(error) => batch_failure(error),
        CallerMmsLcbReconfigurationError::Workspace { .. } => RESOURCE,
        _ => STATE,
    }
}
fn publication_failure(error: openiec61850_mms::server::CallerMmsModelProducerError) -> i32 {
    use openiec61850_mms::server::{
        CallerMmsModelProducerError as Error, CallerMmsProducerReconfigurationError as Producer,
    };
    match error {
        Error::Definitions(error) => batch_failure(&error),
        Error::Producers(Producer::Workspace) => RESOURCE,
        Error::Producers(Producer::Logs(error)) => control_failure(&error),
        _ => STATE,
    }
}

fn identity(id: openiec61850_mms::server::CallerNamedListIdentity) -> Identity {
    Identity {
        namespace: id.namespace,
        slot: id.slot,
        generation: id.generation,
    }
}

#[derive(Clone, Copy)]
pub(super) struct Additional<'a> {
    pub reports: &'a [super::reports::OpenIec61850ArenaRcbReconfiguration],
    pub output: *mut Identity,
    pub counts: &'a [usize],
}
#[allow(
    clippy::too_many_lines,
    reason = "Scoped disjoint staging and original owner borrows must survive the same atomic coordinator call"
)]
pub(super) unsafe fn run(
    s: &mut StateData,
    model: *mut c_void,
    length: usize,
    now: u64,
    request: super::OpenIec61850ArenaReconfiguration,
    additional: Additional<'_>,
) -> Result<(), i32> {
    unsafe { run_mode(s, model, length, now, request, additional, None) }.map(|_| ())
}
pub(super) unsafe fn run_publication(
    s: &mut StateData,
    model: *mut c_void,
    length: usize,
    now: u64,
    request: super::OpenIec61850ArenaReconfiguration,
    additional: Additional<'_>,
    publication: super::publication::Context<'_>,
) -> Result<openiec61850_mms::server::CallerMmsModelVersion, i32> {
    unsafe {
        run_mode(
            s,
            model,
            length,
            now,
            request,
            additional,
            Some(publication),
        )
    }
    .map(|version| version.expect("prepared model publication"))
}
#[allow(
    clippy::too_many_lines,
    reason = "one native frame shares original owner loans and atomic core coordinator"
)]
unsafe fn run_mode(
    s: &mut StateData,
    model: *mut c_void,
    length: usize,
    now: u64,
    request: super::OpenIec61850ArenaReconfiguration,
    additional: Additional<'_>,
    publication: Option<super::publication::Context<'_>>,
) -> Result<Option<openiec61850_mms::server::CallerMmsModelVersion>, i32> {
    let Additional {
        reports,
        output: report_output,
        counts,
    } = additional;
    let model = unsafe { model_state(model, length) }.ok_or(STATE)?;
    let validation_model = if let Some(publication) = publication {
        model.proposed_model(publication.request)?
    } else {
        &model.model
    };
    // The arena stores only uninitialized slots while idle. These guards clear every transient
    // borrowed view on success and on all early returns before the workspace can be reused.
    let mut updates = Slots::new(unsafe {
        slice::from_raw_parts_mut(s.updates.as_mut_ptr().cast(), s.updates.len())
    });
    for update in unsafe { regions::list(request.updates, request.update_count) } {
        let value = if update.kind == 3 {
            CallerNamedListUpdate::Remove {
                expected: update.expected.into(),
                association: update.association,
            }
        } else {
            let definition = if update.plan.is_null() {
                decode_define_named_variable_list_request_borrowed(
                    unsafe { regions::list(update.definition.data, update.definition.length) },
                    variable_limits(model.config),
                )
                .map_err(|_| ARGUMENT)?
                .1
            } else {
                unsafe { source_identity::data_set_definition(update.plan, validation_model)? }
            };
            let owner = (update.has_owner == 1).then_some(update.owner);
            if update.kind == 1 {
                CallerNamedListUpdate::Define {
                    definition,
                    owner,
                    deletable: update.deletable != 0,
                }
            } else {
                CallerNamedListUpdate::Replace {
                    expected: update.expected.into(),
                    association: update.association,
                    definition,
                    owner,
                    deletable: update.deletable != 0,
                }
            }
        };
        updates.push(value);
    }
    let limits = CallerMmsReadLimits {
        data: data_limits(model.config),
        max_response_bytes: model.config.maximum_pdu,
        max_projection_work: model.config.maximum_work,
        allow_branch_structure: publication.is_some_and(|p| p.request.allow_branch_structure != 0),
    };
    let mut native = Slots::new(unsafe {
        slice::from_raw_parts_mut(
            s.native.as_mut_ptr().cast::<mem::MaybeUninit<Native<'_>>>(),
            s.native.len(),
        )
    });
    let mut targets = Slots::new(unsafe {
        slice::from_raw_parts_mut(
            s.targets
                .as_mut_ptr()
                .cast::<mem::MaybeUninit<Target<'_>>>(),
            s.targets.len(),
        )
    });
    let controls = unsafe { regions::list(request.controls, request.control_count) };
    let mut start = 0;
    for (((item, old), proposed), id) in controls
        .iter()
        .zip(s.old.iter_mut())
        .zip(s.proposed.iter())
        .zip(s.identities.iter_mut())
    {
        let catalog =
            unsafe { lcb::catalog::storage::state(item.catalog.arena, item.catalog.length) }
                .ok_or(STATE)?;
        let lg = unsafe { lcb::state(item.endpoint.arena, item.endpoint.length) }.ok_or(STATE)?;
        let control =
            unsafe { log_control::control(item.endpoint.log.arena, item.endpoint.log.length) }?;
        let previous =
            unsafe { regions::list(item.catalog.inputs, catalog.count) }[catalog.selected];
        let count = regions::final_count(counts, native.as_mut().len(), item);
        let next = unsafe { regions::list(item.inputs, count) }[item.selected];
        let original_journal =
            unsafe { journal::read_state(previous.journal.arena, previous.journal.length) }
                .ok_or(STATE)?;
        let journal =
            unsafe { journal::read_state(next.journal.arena, next.journal.length) }.ok_or(STATE)?;
        let index = native.as_mut().len();
        targets.push(Target {
            control,
            destination: old.as_mut().ok_or(STATE)?,
            identity: id,
            original_journal: &original_journal.store,
            proposed: proposed.as_ref().ok_or(STATE)?,
            journal: &journal.store,
            association: item.endpoint.policy.association.id,
            definition_update: (item.definition_update != usize::MAX)
                .then_some(item.definition_update),
            commands: &s.commands[index * s.config.maximum_commands
                ..index * s.config.maximum_commands + item.command_count],
        });
        native.push(Native {
            catalog,
            lg,
            start,
            selected: item.selected,
            count,
        });
        start += count;
    }
    let mut report_frame = unsafe {
        super::reports::build(
            &mut s.reports,
            reports,
            s.config.maximum_commands,
            report_output,
        )
    }?;
    let version = if let Some(publication) = publication {
        let parts = model.publication_parts(publication.request)?;
        let workspace = openiec61850_mms::server::CallerMmsProducerReconfigurationWorkspace {
            logs: &mut s.candidates[..request.control_count],
            reports: report_frame.candidates,
            identities: &mut s.definitions[..request.update_count],
        };
        let engineering = openiec61850_mms::server::CallerMmsModelProducerEngineering {
            now,
            maximum_owners: 64,
            projection: limits,
            types: openiec61850_mms::variable_access::type_description::TypeLimits::default(),
        };
        let published = if let Some(services) = publication.services {
            let mut history_slots = [const { mem::MaybeUninit::uninit() }; 64];
            let mut histories = Slots::new(&mut history_slots);
            for target in publication.histories {
                let owner = unsafe { crate::arena_server::brcb_history::state(target.history) }
                    .ok_or(STATE)?;
                histories.push(
                    openiec61850_mms::server::CallerMmsBrcbHistoryReconfiguration::new(
                        target.report_index,
                        &mut owner.runtime,
                    ),
                );
            }
            let bindings = publication
                .controls
                .map(|request| unsafe {
                    crate::arena_server::control_group::prepare_bindings(
                        services.controls,
                        services.controls_length,
                        parts.candidate,
                        request,
                    )
                })
                .transpose()?;
            let publish = |bindings: Option<
                &[openiec61850_mms::server::control_service::ControlBinding<'static>],
            >| unsafe {
                services.with_services(parts.live, now, publication.setting_declarations, |live, controls, settings| {
                    if publication.setting_declarations {
                        return openiec61850_mms::server::publish_caller_model_declarations_drained(
                            live, parts.candidate, controls, bindings, settings, parts.lists,
                            updates.as_mut(), &mut s.staging[..request.update_count],
                            targets.as_mut(), report_frame.targets.as_mut(), histories.as_mut(),
                            workspace, publication.transports, publication.consumers, engineering,
                        ).map_err(publication_failure);
                    }
                    if let Some(bindings) = bindings {
                        return openiec61850_mms::server::publish_caller_model_producers_control_bindings_drained(
                            live, parts.candidate, controls, bindings, settings, parts.lists,
                            updates.as_mut(), &mut s.staging[..request.update_count],
                            targets.as_mut(), report_frame.targets.as_mut(), histories.as_mut(),
                            workspace, publication.transports, publication.consumers, engineering,
                        ).map_err(publication_failure);
                    }
                    openiec61850_mms::server::publish_caller_model_producers_history_drained(
                        live,
                        parts.candidate,
                        controls,
                        settings,
                        parts.lists,
                        updates.as_mut(),
                        &mut s.staging[..request.update_count],
                        targets.as_mut(),
                        report_frame.targets.as_mut(),
                        histories.as_mut(),
                        workspace,
                        publication.transports,
                        publication.consumers,
                        engineering,
                    )
                    .map_err(publication_failure)
                })
            };
            if let Some(bindings) = bindings {
                bindings.run(|bindings| publish(Some(bindings)))?
            } else {
                publish(None)?
            }
        } else {
            openiec61850_mms::server::publish_caller_model_data_producers_drained(
                parts.live,
                parts.candidate,
                parts.lists,
                updates.as_mut(),
                &mut s.staging[..request.update_count],
                targets.as_mut(),
                report_frame.targets.as_mut(),
                workspace,
                publication.transports,
                publication.consumers,
                engineering,
            )
            .map_err(publication_failure)?
        };
        model.finish_publication();
        Some(published.version)
    } else {
        let batch = model
            .lists
            .prepare_update_batch(
                &model.model,
                updates.as_mut(),
                limits,
                s.config.maximum_updates,
                &mut s.staging[..request.update_count],
            )
            .map_err(|error| batch_failure(&error))?;
        batch
            .commit_with_producers(
                now,
                targets.as_mut(),
                report_frame.targets.as_mut(),
                s.config.maximum_controls.max(s.config.maximum_commands),
                openiec61850_mms::server::CallerMmsProducerReconfigurationWorkspace {
                    logs: &mut s.candidates[..request.control_count],
                    reports: report_frame.candidates,
                    identities: &mut s.definitions[..request.update_count],
                },
            )
            .map_err(|error| match error {
                openiec61850_mms::server::CallerMmsProducerReconfigurationError::Logs(error) => {
                    control_failure(&error)
                }
                openiec61850_mms::server::CallerMmsProducerReconfigurationError::Workspace => {
                    RESOURCE
                }
                _ => STATE,
            })?;
        None
    };
    report_frame.finish();
    drop(targets);
    // Complete preflight above guarantees these owned candidates. No lookup, callback, encoding
    // or fallible operation is permitted after the original coordinator changes live owners.
    for owner in native.as_mut() {
        for (position, entry) in owner.catalog.entries.iter_mut().enumerate() {
            *entry = if position < owner.count {
                s.entries[owner.start + position].take()
            } else {
                None
            };
        }
        owner.catalog.count = owner.count;
        owner.catalog.selected = owner.selected;
        let selected = owner.catalog.entries[owner.selected]
            .as_ref()
            .expect("prepared selected catalog entry");
        owner.lg.metadata = selected.config.profile();
        owner.lg.metadata_permissions = selected.permissions;
    }
    for (i, value) in s.definitions[..request.update_count].iter().enumerate() {
        unsafe {
            request
                .definition_identities
                .add(i)
                .write(identity(value.unwrap_or(storage::EMPTY_ID)));
        }
    }
    for (i, value) in s.identities[..request.control_count].iter().enumerate() {
        unsafe {
            request.control_identities.add(i).write(identity(*value));
        }
    }
    Ok(version)
}

/// Atomically admit definition operations and complete fixed-count catalogs for disabled LCBs.
/// Original controls, counters and histories survive; outputs change only after full admission.
/// No allocation or driver I/O. Caller must quiesce all other consumers and in-flight work.
/// Scratch bytes may change on refusal; no transient owner/input view survives return.
/// # Safety
/// Live initialized exact exclusive workspace/model/control/catalog/LG extents, serialized with
/// all dispatch, polling and destruction. Valid immutable plans/journals and used input spans;
/// writable aligned output arrays external to every owner, plan allocation and used input.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_reconfiguration_commit(
    workspace: *mut c_void,
    workspace_length: usize,
    model: *mut c_void,
    model_length: usize,
    now: u64,
    request: super::OpenIec61850ArenaReconfiguration,
) -> i32 {
    let Some(read) = (unsafe { storage::read(workspace, workspace_length) }) else {
        return STATE;
    };
    let base = [(workspace, workspace_length), (model, model_length)];
    let (updates, controls, counts) =
        match unsafe { regions::initial(&base, read.config, request, core::ptr::null()) } {
            Ok(v) => v,
            Err(e) => return e,
        };
    let Some(s) = (unsafe { storage::state(workspace, workspace_length) }) else {
        return STATE;
    };
    let result = (|| {
        let count = unsafe { regions::collect(s, &base, request, updates, controls, counts) }?;
        unsafe { engineering::prepare(s, count, controls, counts) }?;
        unsafe {
            run(
                s,
                model,
                model_length,
                now,
                request,
                Additional {
                    reports: &[],
                    output: core::ptr::null_mut(),
                    counts,
                },
            )
        }
    })();
    s.clear();
    result.map_or_else(|e| e, |()| 0)
}
