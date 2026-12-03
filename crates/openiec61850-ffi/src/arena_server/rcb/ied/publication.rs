//! Scoped publication through the RCB services already installed in the common IED router.
use super::{ARGUMENT as ARG, STATE, boundary, c_void, mem, ptr, region, separate, slice};
use crate::{
    OpenIec61850ArenaEventStream, OpenIec61850ArenaIedReports, OpenIec61850ArenaIedSettings,
    OpenIec61850ArenaServerIedWorkspaceLayout, OpenIec61850ArenaServerRcbAssociation,
    arena_server::{
        model,
        rcb::events,
        reports::outbox::{Regions, snapshots},
    },
};
use core::mem::MaybeUninit;
use openiec61850_mms::server::{
    CallerMmsIedSettingCoordinator, CallerMmsLcbAccessPolicy, CallerMmsLcbGroupService,
    CallerMmsLcbService, CallerMmsModel, CallerMmsRcbAccessPolicy, CallerMmsRcbGroupService,
    CallerMmsRcbService, CallerMmsRcbServiceContext, CallerMmsReportEventStaging,
    CallerMmsReportEventTarget, CallerMmsSettingWrite, CallerMmsWriteBuffer,
    setting_group::{
        CallerMmsSettingGroup, CallerSettingActivationRequest, CallerSettingGroupHandler,
        CallerSettingServiceError, CallerSettingServiceLimits, CallerSettingValues,
    },
};
const MAGIC: u64 = 0x6185_0a00_1ed4_0002;
type Staging = CallerMmsReportEventStaging<'static, 'static, 'static>;
type Target =
    CallerMmsReportEventTarget<'static, 'static, 'static, 'static, 'static, 'static, 'static>;
type Range = (*const u8, usize);
/// Explicit report-only publication for installed native SGCB/RCB services.
/// Streams are SGCB-major, then match the installed report table exactly, in order. Source indices refer to
/// each SGCB activation's complete assignments (settings, ActSG, LActTm), not MMS member indices.
/// Caller declarations must describe the actual engineered DataSet; no mapping is inferred.
/// This profile stages original report windows; BRCB history capture/delivery remains separate.
/// LCB/journal publication is not installed by this report-only descriptor.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaIedSettingReports {
    /// Original queried exclusive publication scratch; no endpoint is retained.
    pub workspace: *mut c_void,
    /// Exact initialized extent for this binary.
    pub workspace_length: usize,
    /// Temporary original RCB/event descriptors outside every participating owner.
    pub streams: *const OpenIec61850ArenaEventStream,
    /// Exactly settings.count * reports.count, bounded by queried capacity, 1..=64.
    pub count: usize,
}
#[repr(C)]
struct Workspace {
    magic: u64,
    length: usize,
    maximum: usize,
    staging: &'static mut [MaybeUninit<Staging>],
    targets: &'static mut [MaybeUninit<Target>],
    keys: &'static mut [Option<openiec61850_mms::variable_access::ObjectName<'static>>],
}
fn layout(maximum: usize) -> Option<(OpenIec61850ArenaServerIedWorkspaceLayout, [usize; 3])> {
    if !(1..=64).contains(&maximum) {
        return None;
    }
    let mut r = Regions::new::<Workspace>();
    let offsets = [
        r.reserve::<MaybeUninit<Staging>>(maximum)?,
        r.reserve::<MaybeUninit<Target>>(maximum)?,
        r.reserve::<Option<openiec61850_mms::variable_access::ObjectName<'static>>>(maximum)?,
    ];
    let l = r.layout();
    Some((
        OpenIec61850ArenaServerIedWorkspaceLayout {
            bytes: l.bytes,
            alignment: l.alignment,
        },
        offsets,
    ))
}
unsafe fn read<'a>(arena: *mut c_void, length: usize) -> Result<&'a mut Workspace, i32> {
    if length < mem::size_of::<Workspace>()
        || !arena.addr().is_multiple_of(mem::align_of::<Workspace>())
        || region(arena.cast::<u8>(), length).is_none()
    {
        return Err(ARG);
    }
    if unsafe { arena.cast::<u64>().read() } != MAGIC {
        return Err(STATE);
    }
    let s = unsafe { &mut *arena.cast::<Workspace>() };
    if s.length != length {
        return Err(STATE);
    }
    Ok(s)
}
/// Query explicit SGCB/report publication scratch; no original owners are included.
/// # Safety
/// Aligned writable output; failure preserves it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_ied_setting_reports_layout(
    maximum_streams: usize,
    out: *mut OpenIec61850ArenaServerIedWorkspaceLayout,
) -> i32 {
    boundary(|| {
        region(out, 1).ok_or(ARG)?;
        let (l, _) = layout(maximum_streams).ok_or(ARG)?;
        unsafe {
            out.write(l);
        }
        Ok(())
    })
}
/// Initialize queried scratch; only the first eight bytes must be zero.
/// # Safety
/// Original stable exclusive queried/aligned writable region, serialized until deinit.
#[unsafe(no_mangle)]
#[allow(
    clippy::cast_ptr_alignment,
    reason = "Queried typed reserve offsets establish alignment"
)]
pub unsafe extern "C" fn openiec61850_arena_ied_setting_reports_init(
    arena: *mut c_void,
    length: usize,
    maximum_streams: usize,
) -> i32 {
    boundary(|| {
        let (l, offsets) = layout(maximum_streams).ok_or(ARG)?;
        if length < l.bytes
            || !arena.addr().is_multiple_of(l.alignment)
            || region(arena.cast::<u8>(), length).is_none()
        {
            return Err(ARG);
        }
        if unsafe { arena.cast::<u64>().read() } != 0 {
            return Err(STATE);
        }
        let stages = unsafe { arena.byte_add(offsets[0]).cast::<MaybeUninit<Staging>>() };
        let targets = unsafe { arena.byte_add(offsets[1]).cast::<MaybeUninit<Target>>() };
        let keys = unsafe {
            arena
                .byte_add(offsets[2])
                .cast::<Option<openiec61850_mms::variable_access::ObjectName<'static>>>()
        };
        for i in 0..maximum_streams {
            unsafe {
                stages.add(i).write(MaybeUninit::uninit());
                targets.add(i).write(MaybeUninit::uninit());
                keys.add(i).write(None);
            }
        }
        unsafe {
            arena.cast::<Workspace>().write(Workspace {
                magic: MAGIC,
                length,
                maximum: maximum_streams,
                staging: slice::from_raw_parts_mut(stages, maximum_streams),
                targets: slice::from_raw_parts_mut(targets, maximum_streams),
                keys: slice::from_raw_parts_mut(keys, maximum_streams),
            });
        }
        Ok(())
    })
}
/// Retire scratch, without touching model, reports or event workspaces.
/// # Safety
/// Original exclusive live queried region; no dispatch in progress.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_ied_setting_reports_deinit(
    arena: *mut c_void,
    length: usize,
) -> i32 {
    boundary(|| {
        let s = unsafe { read(arena, length) }?;
        s.magic = 0;
        unsafe {
            ptr::drop_in_place(s);
        }
        Ok(())
    })
}
/// Enumerate existing owners without reconstructing any mutable runtime references.
unsafe fn ranges(
    input: OpenIec61850ArenaIedSettingReports,
    reports: Option<OpenIec61850ArenaIedReports>,
    settings: OpenIec61850ArenaIedSettings,
    outer: &[Range],
    context: Range,
    mut call: impl FnMut(Range) -> Result<(), i32>,
) -> Result<(), i32> {
    for &r in outer {
        call(r)?;
    }
    call(context)?;
    for r in [
        region(input.workspace.cast::<u8>(), input.workspace_length),
        region(input.streams, input.count),
    ] {
        call(r.ok_or(ARG)?)?;
    }
    unsafe { super::visit_ied_regions(reports, &mut call) }?;
    unsafe { model::settings_ied::ranges(settings, &mut call) }?;
    if input.count != 0 {
        for e in unsafe { slice::from_raw_parts(input.streams, input.count) } {
            call(region(e.events.arena.cast::<u8>(), e.events.length).ok_or(ARG)?)?;
        }
    }
    Ok(())
}
pub(in crate::arena_server) unsafe fn validate(
    input: Option<OpenIec61850ArenaIedSettingReports>,
    reports: Option<OpenIec61850ArenaIedReports>,
    settings: Option<OpenIec61850ArenaIedSettings>,
    outer: &[Range],
    context: Range,
) -> Result<(), i32> {
    unsafe { validate_profile(input, reports, settings, outer, context, false) }
}
/// The combined log profile permits no reports, but still requires queried source-key scratch.
pub(in crate::arena_server) unsafe fn validate_logs(
    input: crate::OpenIec61850ArenaIedSettingReports,
    reports: Option<OpenIec61850ArenaIedReports>,
    settings: Option<OpenIec61850ArenaIedSettings>,
    outer: &[Range],
    context: Range,
) -> Result<(), i32> {
    unsafe { validate_profile(Some(input), reports, settings, outer, context, true) }
}
#[allow(
    clippy::too_many_lines,
    reason = "Complete publication metadata admission before any owner loan"
)]
unsafe fn validate_profile(
    input: Option<OpenIec61850ArenaIedSettingReports>,
    reports: Option<OpenIec61850ArenaIedReports>,
    settings: Option<OpenIec61850ArenaIedSettings>,
    outer: &[Range],
    context: Range,
    allow_empty: bool,
) -> Result<(), i32> {
    let Some(input) = input else {
        return Ok(());
    };
    let settings = settings.ok_or(ARG)?;
    let report_count = reports.map_or(0, |r| r.count);
    if (input.count == 0 && (!allow_empty || !input.streams.is_null()))
        || input.count > 64
        || Some(input.count) != report_count.checked_mul(settings.count)
    {
        return Err(ARG);
    }
    region(input.streams, input.count).ok_or(ARG)?;
    let streams = if input.count == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(input.streams, input.count) }
    };
    let endpoints = reports.map_or(&[][..], |r| unsafe {
        slice::from_raw_parts(r.endpoints, r.count)
    });
    if streams
        .iter()
        .zip(endpoints.iter().cycle())
        .any(|(s, e)| s.arena != e.rcb || s.length != e.rcb_length)
    {
        return Err(ARG);
    }
    // Pairwise complete extents and all nested spans before any temporary view is built.
    // Repeated enumeration uses no runtime-sized stack or hidden allocation.
    let mut index = 0;
    unsafe {
        ranges(input, reports, settings, outer, context, |r| {
            let mut previous = 0;
            ranges(input, reports, settings, outer, context, |other| {
                if previous < index && !separate(&[r, other]) {
                    return Err(ARG);
                }
                previous += 1;
                Ok(())
            })?;
            let owner = [(r.0.cast_mut().cast::<c_void>(), r.1)];
            // Check every descriptor extent against all owners before reading its fields.
            if streams.iter().any(|s| {
                s.events.count > 1024
                    || !snapshots::array(&owner, s.events.bindings, s.events.count)
            }) {
                return Err(ARG);
            }
            index += 1;
            Ok(())
        })
    }?;
    unsafe {
        ranges(input, reports, settings, outer, context, |r| {
            let owner = [(r.0.cast_mut().cast::<c_void>(), r.1)];
            for stream in streams {
                let bindings = if stream.events.count == 0 {
                    &[][..]
                } else {
                    slice::from_raw_parts(stream.events.bindings, stream.events.count)
                };
                for binding in bindings {
                    let m = binding.member;
                    if !snapshots::array(&owner, m.alternate_access.data, m.alternate_access.length)
                        || !snapshots::array(&owner, m.reference.data, m.reference.length)
                    {
                        return Err(ARG);
                    }
                }
            }
            Ok(())
        })
    }?;
    // Nested bytes are read only after every descriptor and byte span is outside all owners.
    if streams
        .iter()
        .any(|s| !unsafe { events::validate(&[], s.events) })
    {
        return Err(ARG);
    }
    let s = unsafe { read(input.workspace, input.workspace_length) }?;
    if input.count.max(settings.count) > s.maximum {
        return Err(crate::OPENIEC61850_STATUS_RESOURCE_LIMIT);
    }
    Ok(())
}
pub(in crate::arena_server) struct Frame<'a> {
    state: &'a mut Workspace,
    streams: &'a [OpenIec61850ArenaEventStream],
    initialized: usize,
    touched: usize,
    context: CallerMmsRcbServiceContext,
    report_count: usize,
    setting_count: usize,
}
impl Drop for Frame<'_> {
    fn drop(&mut self) {
        for slot in self.state.staging.iter_mut().take(self.initialized) {
            unsafe {
                slot.assume_init_drop();
            }
            *slot = MaybeUninit::uninit();
        }
        self.state.keys.fill(None);
        for e in self.streams.iter().take(self.touched) {
            unsafe {
                events::clear(e.events.arena, e.events.length);
            }
        }
    }
}
/// Only descriptors admitted by validate may enter; no RCB is accessed through a raw pointer.
pub(in crate::arena_server) unsafe fn with_frame<T>(
    input: Option<OpenIec61850ArenaIedSettingReports>,
    settings: Option<OpenIec61850ArenaIedSettings>,
    association: OpenIec61850ArenaServerRcbAssociation,
    now: u64,
    call: impl FnOnce(Option<&mut Frame<'_>>) -> Result<T, i32>,
) -> Result<T, i32> {
    let Some(input) = input else {
        return call(None);
    };
    let s = unsafe { read(input.workspace, input.workspace_length) }?;
    let settings = settings.ok_or(ARG)?;
    let streams = if input.count == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(input.streams, input.count) }
    };
    let mut frame = Frame {
        state: s,
        streams,
        initialized: 0,
        touched: 0,
        report_count: input.count / settings.count,
        setting_count: settings.count,
        context: CallerMmsRcbServiceContext {
            association: association.into(),
            now,
        },
    };
    for (i, e) in unsafe { slice::from_raw_parts(settings.endpoints, settings.count) }
        .iter()
        .enumerate()
    {
        frame.state.keys[i] =
            Some(unsafe { model::settings_ied::publication_key(e.arena, e.length) }?);
    }
    for stream in streams {
        // Include partially prepared event scratch in cleanup if parsing refuses.
        frame.touched += 1;
        frame.state.staging[frame.initialized]
            .write(unsafe { events::prepare(&[], stream.events, None) }?);
        frame.initialized += 1;
    }
    call(Some(&mut frame))
}
struct Targets<'a, T> {
    slots: &'a mut [MaybeUninit<T>],
    initialized: usize,
}
impl<T> Drop for Targets<'_, T> {
    fn drop(&mut self) {
        for s in &mut self.slots[..self.initialized] {
            unsafe {
                s.assume_init_drop();
            }
            *s = MaybeUninit::uninit();
        }
    }
}
impl<R: CallerMmsRcbAccessPolicy + ?Sized, L: CallerMmsLcbAccessPolicy>
    CallerMmsIedSettingCoordinator<R, L> for Frame<'_>
{
    fn write(
        &mut self,
        reports: &mut CallerMmsRcbGroupService<
            '_,
            '_,
            CallerMmsRcbService<'_, '_, '_, '_, '_, '_, R>,
        >,
        logs: Option<
            &mut CallerMmsLcbGroupService<
                '_,
                '_,
                '_,
                CallerMmsLcbService<'_, '_, '_, '_, '_, '_, L>,
            >,
        >,
        member: CallerMmsSettingWrite<'_, '_, '_, '_, '_, '_>,
    ) -> Result<(), CallerSettingServiceError> {
        if logs.is_some_and(|l| !l.endpoints.is_empty()) {
            return Err(CallerSettingServiceError::Profile);
        }
        let mut publication =
            |runtime: &mut CallerMmsSettingGroup<'_, '_, '_, '_>,
             model: &mut CallerMmsModel<'_, '_, '_, '_>,
             request: CallerSettingActivationRequest,
             limits: &CallerSettingServiceLimits,
             candidates: &mut [CallerMmsWriteBuffer<'_>],
             encoded: &mut [u8],
             handler: &mut dyn CallerSettingGroupHandler<Error = u16>| {
                let index = self.source_index(runtime.parent_name())?;
                self.with_targets(index, reports, |targets| {
                    let mut admit = |group, values: CallerSettingValues<'_, '_, '_>| {
                        handler.activate(group, values)
                    };
                    runtime
                        .activate_events_with_candidates(
                            model,
                            request.group,
                            request.context.now,
                            request.context.activation_utc,
                            limits.types,
                            limits.write,
                            candidates,
                            encoded,
                            &mut admit,
                            targets,
                            None,
                        )
                        .map(|_| ())
                })?
            };
        member.dispatch(&mut publication)
    }
}

impl Frame<'_> {
    pub(in crate::arena_server) fn source_index(
        &self,
        key: Option<openiec61850_mms::variable_access::ObjectName<'_>>,
    ) -> Result<usize, openiec61850_mms::server::setting_group::CallerSettingActivationError<u16>>
    {
        self.state.keys[..self.setting_count].iter().position(|&k| k == key).ok_or(
            openiec61850_mms::server::setting_group::CallerSettingActivationError::Binding(
                openiec61850_mms::server::setting_group::CallerSettingBindingError::Configuration))
    }
    pub(in crate::arena_server) fn with_targets<R: CallerMmsRcbAccessPolicy + ?Sized, T>(
        &mut self,
        index: usize,
        reports: &mut CallerMmsRcbGroupService<
            '_,
            '_,
            CallerMmsRcbService<'_, '_, '_, '_, '_, '_, R>,
        >,
        call: impl FnOnce(&mut [CallerMmsReportEventTarget<'_, '_, '_, '_, '_, '_, '_>]) -> T,
    ) -> Result<T, openiec61850_mms::server::setting_group::CallerSettingActivationError<u16>> {
        if index >= self.setting_count {
            return Err(openiec61850_mms::server::setting_group::CallerSettingActivationError::Binding(
            openiec61850_mms::server::setting_group::CallerSettingBindingError::Configuration));
        }
        let offset = index * self.report_count;
        let stages = unsafe {
            slice::from_raw_parts_mut(
                self.state
                    .staging
                    .as_mut_ptr()
                    .add(offset)
                    .cast::<Staging>(),
                self.report_count,
            )
        };
        let loan = reports.event_targets(self.context, stages).map_err(|_| {
            openiec61850_mms::server::setting_group::CallerSettingActivationError::Publication(
                openiec61850_mms::server::CallerMmsReportRuntimeError::Owner,
            )
        })?;
        // Narrow erased slot lifetimes to this activation. Drop all targets before the next member.
        let slots = unsafe {
            slice::from_raw_parts_mut(
                self.state
                    .targets
                    .as_mut_ptr()
                    .cast::<MaybeUninit<CallerMmsReportEventTarget<'_, '_, '_, '_, '_, '_, '_>>>(),
                self.report_count,
            )
        };
        let mut frame = Targets {
            slots,
            initialized: 0,
        };
        for target in loan {
            frame.slots[frame.initialized].write(target);
            frame.initialized += 1;
        }
        let targets = unsafe {
            slice::from_raw_parts_mut(frame.slots.as_mut_ptr().cast(), frame.initialized)
        };
        Ok(call(targets))
    }
}
