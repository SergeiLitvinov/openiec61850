//! Original native server Write -> protected candidate events -> original RCB BufTm buffer.
use super::{ModelState, OpenIec61850ArenaModelPolicy, journal, model_state, policy};
use crate::{
    OPENIEC61850_STATUS_INVALID_ARGUMENT as ARGUMENT, OPENIEC61850_STATUS_INVALID_STATE as STATE,
    OPENIEC61850_STATUS_RESOURCE_LIMIT as RESOURCE, OpenIec61850ArenaEventStaging,
    OpenIec61850ArenaJournalBinding,
    arena_server::{rcb, reports::outbox::snapshots},
};
use core::{ffi::c_void, ptr, slice};
use openiec61850_mms::{
    error_pdu::ErrorClass,
    server::{
        BorrowedServerRequest, CallerConfirmedPduHandler, CallerMmsDataServiceBuffers,
        CallerMmsDataServiceError, CallerMmsErrorResponder, CallerMmsLocalDataServices,
        CallerMmsLogControl, CallerMmsLogEventTarget, CallerMmsReportEventStaging,
        CallerMmsReportEventTarget, CallerMmsServiceAdapter,
    },
};
pub(super) type Target<'runtime, 'work> =
    CallerMmsReportEventTarget<'runtime, 'static, 'static, 'static, 'work, 'static, 'static>;
pub(super) type NamedSource = (
    openiec61850_mms::server::CallerNamedListIdentity,
    openiec61850_mms::server::CallerMmsRcbBinding<'static>,
);
pub(super) enum NamedSources<'a> {
    Single(NamedSource),
    Group(&'a [NamedSource]),
}
pub(super) struct Context<'a, 'runtime, 'work, 'journal> {
    pub(super) named: Option<NamedSources<'a>>,
    pub(super) model: &'a mut ModelState,
    pub(super) targets: &'a mut [Target<'runtime, 'work>],
    pub(super) log: Option<(
        &'a mut CallerMmsLogControl,
        CallerMmsReportEventStaging<'work, 'static, 'static>,
    )>,
    pub(super) policy: OpenIec61850ArenaModelPolicy,
    pub(super) now: u64,
    pub(super) journal: Option<journal::Dispatch<'journal>>,
}
impl Context<'_, '_, '_, '_> {
    fn journal_limits(&self) -> openiec61850_mms::journal::JournalLimits {
        self.journal
            .as_ref()
            .map_or_else(openiec61850_mms::journal::JournalLimits::default, |j| {
                j.limits
            })
    }
    #[allow(
        clippy::too_many_lines,
        reason = "Keep original protected model/list/window borrows and finite negative dispatch in one scoped callback"
    )]
    pub(super) fn dispatch(&mut self, request: &[u8], output: &mut [u8]) -> Result<usize, ()> {
        let limits = self
            .model
            .wire_limits(self.model.config.maximum_pdu, self.journal_limits());
        let decoded =
            openiec61850_mms::server::decode_server_request(request, &limits).map_err(|_| ())?;
        if !matches!(
            decoded.value,
            openiec61850_mms::runner::BorrowedMmsRequest::Write(_)
        ) {
            return self
                .model
                .dispatch(self.policy, request, output, self.journal.take(), None);
        }
        let c = self.model.config;
        let maximum = output.len().min(c.maximum_pdu);
        let service_limits =
            self.model
                .data_service_limits(self.policy, maximum, self.journal_limits());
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
            service_limits,
        )
        .map_err(|_| ())?;
        let mut limits = service.service_limits();
        limits.negative.max_pdu_size = maximum;
        let now = self.now;
        let mut handler = |request: BorrowedServerRequest<'_>, output: &mut [u8]| {
            let record = if let Some(journal) = self.journal.as_mut() {
                if let Some((control, staging)) = self.log.as_mut() {
                    let log = CallerMmsLogEventTarget {
                        control,
                        staging: CallerMmsReportEventStaging {
                            bindings: staging.bindings,
                            members: &mut *staging.members,
                            previous: &mut *staging.previous,
                            candidate: &mut *staging.candidate,
                            values: &mut *staging.values,
                            projection: staging.projection,
                        },
                        journal: journal.store,
                        record: journal.record,
                    };
                    return if let Some(named) = self.named.as_ref() {
                        let sources = match named {
                            NamedSources::Single(source) => core::slice::from_ref(source),
                            NamedSources::Group(sources) => sources,
                        };
                        service.handle_service_buffered_named_group_lcb(
                            request,
                            output,
                            self.targets,
                            now,
                            sources,
                            log,
                        )
                    } else {
                        service.handle_service_buffered_group_lcb(
                            request,
                            output,
                            self.targets,
                            now,
                            log,
                        )
                    }
                    .map(|r| r.0);
                }
                Some((
                    &mut *journal.store,
                    journal
                        .record
                        .ok_or(CallerMmsDataServiceError::MissingJournalRecord)?,
                ))
            } else {
                None
            };
            if let Some(named) = self.named.as_ref() {
                let sources = match named {
                    NamedSources::Single(source) => core::slice::from_ref(source),
                    NamedSources::Group(sources) => sources,
                };
                return service
                    .handle_service_buffered_named_group(
                        request,
                        output,
                        self.targets,
                        now,
                        sources,
                        record,
                    )
                    .map(|result| result.0);
            }
            service
                .handle_service_buffered_group(request, output, self.targets, now, record)
                .map(|result| result.0)
        };
        if self.policy.has_error == 0 {
            return CallerMmsServiceAdapter::new(&mut handler, limits)
                .handle_pdu(request, output)
                .map_err(|_| ());
        }
        let classes = [ErrorClass {
            class: u8::try_from(self.policy.error_class).map_err(|_| ())?,
            value: self.policy.error_value,
        }];
        let mut mapping = |_: BorrowedServerRequest<'_>, _: &CallerMmsDataServiceError| Some(0);
        let mut responder =
            CallerMmsErrorResponder::new(&mut handler, &mut mapping, &classes, limits)
                .map_err(|_| ())?;
        responder
            .adapter()
            .handle_pdu(request, output)
            .map_err(|_| ())
    }
}
pub(super) unsafe extern "C" fn dispatch(
    context: *mut c_void,
    request: *const u8,
    length: usize,
    response: *mut u8,
    capacity: usize,
    used: *mut usize,
) -> i32 {
    let context = unsafe { &mut *context.cast::<Context<'_, '_, '_, '_>>() };
    match context.dispatch(unsafe { slice::from_raw_parts(request, length) }, unsafe {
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
/// Dispatch protected model/list services, buffering detected Write events in one original RCB.
/// Ordinary/named Write uses the common atomic model policy, detector and BufTm runtime.
/// Read/Define/GetAttributes/Delete retain normal model/list behavior without observing RCB time.
/// The explicit policy/error profile is identical to normal model dispatch; directory, ReadJournal
/// and combined RCB-attribute routing remain separate. No journal or outbox is modified here.
/// Positive/declared negative reply preflight precedes policy and mutation. A saved ACK may
/// follow an already committed Write: drain/poll it without redispatching. Disabled RCBs still
/// commit authorized model updates without accumulating. This call performs no driver I/O.
/// # Safety
/// Original exclusive serialized stable server/model/RCB/event regions, all pairwise disjoint.
/// Immutable readable aligned input arrays/spans outside all complete regions; do not retain
/// concurrent views or mutate engineering/inputs during the call. Application binds authenticated
/// association context and explicit declarations/update footprints to the original model/data set.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_dispatch_buffered_model(
    server: *mut c_void,
    server_length: usize,
    now: u64,
    model: *mut c_void,
    model_length: usize,
    policy: OpenIec61850ArenaModelPolicy,
    rcb: *mut c_void,
    rcb_length: usize,
    events: OpenIec61850ArenaEventStaging,
) -> i32 {
    unsafe {
        run(
            Inputs {
                server,
                server_length,
                now,
                model,
                model_length,
                policy,
                rcb,
                rcb_length,
                events,
            },
            None,
            None,
        )
    }
}
/// Dispatch protected buffered process Write and ReadJournal in one original native context.
/// Every Write requires explicit record metadata, even while reporting is disabled. History,
/// model and RCB window admit atomically; ReadJournal uses the original permission/time mapper
/// without touching report clocks. No eviction, LCB policy or normatively inferred mapping.
/// Saved ACKs recover without repeating a committed model/history/event transaction.
/// # Safety
/// Same original exclusive serialized regions and immutable external event descriptors as
/// buffered model dispatch, plus a distinct live journal. Every record span/tag and callback
/// context is outside all five complete regions. No callback reentry or retained pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_dispatch_logged_buffered_model(
    server: *mut c_void,
    server_length: usize,
    now: u64,
    model: *mut c_void,
    model_length: usize,
    policy: OpenIec61850ArenaModelPolicy,
    rcb: *mut c_void,
    rcb_length: usize,
    events: OpenIec61850ArenaEventStaging,
    journal: OpenIec61850ArenaJournalBinding,
) -> i32 {
    unsafe {
        run(
            Inputs {
                server,
                server_length,
                now,
                model,
                model_length,
                policy,
                rcb,
                rcb_length,
                events,
            },
            Some(journal),
            None,
        )
    }
}
#[derive(Clone, Copy)]
struct Inputs {
    server: *mut c_void,
    server_length: usize,
    now: u64,
    model: *mut c_void,
    model_length: usize,
    policy: OpenIec61850ArenaModelPolicy,
    rcb: *mut c_void,
    rcb_length: usize,
    events: OpenIec61850ArenaEventStaging,
}
unsafe fn run(
    input: Inputs,
    binding: Option<OpenIec61850ArenaJournalBinding>,
    identity: Option<crate::OpenIec61850ArenaNamedListIdentity>,
) -> i32 {
    let Inputs {
        server,
        server_length,
        now,
        model,
        model_length,
        policy,
        rcb,
        rcb_length,
        events,
    } = input;
    let mut regions = [
        (server, server_length),
        (model, model_length),
        (rcb, rcb_length),
        (events.arena, events.length),
        (core::ptr::null_mut(), 0),
    ];
    if let Some(binding) = binding {
        regions[4] = (binding.arena, binding.length);
    }
    let regions = &regions[..if binding.is_some() { 5 } else { 4 }];
    if !snapshots::regions_valid(regions)
        || !policy::valid_policy(policy)
        || !unsafe { rcb::events::validate(regions, events) }
    {
        return ARGUMENT;
    }
    let journal = if let Some(binding) = binding {
        if !journal::valid_dispatch_regions(regions, policy, binding.read) {
            return ARGUMENT;
        }
        let Some(s) = (unsafe { journal::state(binding.arena, binding.length) }) else {
            return STATE;
        };
        if s.owner.is_some_and(|owner| owner != policy.association) {
            return STATE;
        }
        if !journal::valid_record(regions, s.config, binding.record) {
            return ARGUMENT;
        }
        let Some(prepared) = (unsafe { s.prepare(binding.record, binding.read) }) else {
            return ARGUMENT;
        };
        Some(prepared)
    } else {
        None
    };
    let Some(model) = (unsafe { model_state(model, model_length) }) else {
        return STATE;
    };
    let result = unsafe {
        rcb::with_bound_runtime(rcb, rcb_length, |runtime, rcb_binding| {
            rcb::events::with_staging(regions, events, runtime, |runtime, staging| {
                let mut targets = [CallerMmsReportEventTarget::new(runtime, staging)];
                let mut context = Context {
                    named: identity.map(|id| NamedSources::Single((id.into(), rcb_binding))),
                    model,
                    targets: &mut targets,
                    log: None,
                    policy,
                    now,
                    journal,
                };
                crate::arena_server::openiec61850_arena_server_dispatch(
                    server,
                    server_length,
                    now,
                    Some(dispatch),
                    ptr::from_mut(&mut context).cast(),
                )
            })
        })
    };
    match result {
        Ok(Ok(status)) => status,
        Err(e) | Ok(Err(e)) => e,
    }
}
/// Protected process Write with exact retained dataset membership and source-window provenance.
/// Requires a versioned model and current expected definition identity. Original RCB metadata
/// supplies DatSet/count/revision; actual Write parents/selections are checked before commit.
/// Legacy/differently qualified windows cannot merge. Read/list services retain ordinary policy;
/// deleting/replacing a definition invalidates later named capture rather than relabelling data.
/// Saved replies may follow committed writes: drain the original reply without redispatching.
/// # Safety
/// Original live exclusive disjoint server/model/RCB/event regions; immutable external spans and
/// declaration arrays. Trusted association/policy, explicit source/update footprints, no reentry.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_dispatch_named_buffered_model(
    server: *mut c_void,
    server_length: usize,
    now: u64,
    model: *mut c_void,
    model_length: usize,
    policy: OpenIec61850ArenaModelPolicy,
    rcb: *mut c_void,
    rcb_length: usize,
    events: OpenIec61850ArenaEventStaging,
    identity: crate::OpenIec61850ArenaNamedListIdentity,
) -> i32 {
    unsafe {
        run(
            Inputs {
                server,
                server_length,
                now,
                model,
                model_length,
                policy,
                rcb,
                rcb_length,
                events,
            },
            None,
            Some(identity),
        )
    }
}
