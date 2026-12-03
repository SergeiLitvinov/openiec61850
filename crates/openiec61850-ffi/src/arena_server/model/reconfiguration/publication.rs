//! Original source/other-consumer admission for the joint data-producer model transaction.
use super::{ARGUMENT, RESOURCE, Region, STATE, Slots, mem};
use crate::{
    OpenIec61850ArenaModelPublication, OpenIec61850ArenaModelVersion,
    OpenIec61850ArenaProducerReconfiguration,
    arena_server::{
        brcb_history, engineering, log_control, rcb,
        reports::outbox::{read_queue, snapshots},
    },
};
use core::{mem::MaybeUninit, slice};
use openiec61850_mms::{
    runner::CallerMmsEngineeringLease,
    server::{CallerMmsModelConsumer, CallerMmsModelVersion},
};

/// One staged model and complete final DataSet/LCB/RCB engineering request.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaModelProducerReconfiguration {
    /// Original producer transaction, including every affected mutable RCB/LCB and outputs.
    pub producers: OpenIec61850ArenaProducerReconfiguration,
    /// Exact expected model generation and all original drained connection sources.
    /// consumers contains OTHER consumers only; represented mutable producers/outboxes must
    /// not appear twice. CO/SGCB bindings remain external and stale after publication.
    pub publication: OpenIec61850ArenaModelPublication,
    /// Writable version output, external to every owner, input and identity output.
    pub version: *mut OpenIec61850ArenaModelVersion,
}
/// Original disabled retained history mapped to a report transaction position.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaBrcbHistoryReconfiguration {
    /// Index in producers.reports, never an SCL plan index.
    pub report_index: usize,
    /// Original stable initialized history region; must not also appear in consumers.
    pub history: crate::OpenIec61850ArenaBrcbHistoryRef,
}
/// Bounded immutable descriptor table for explicitly admitted BRCB capture epochs.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaBrcbHistoryReconfigurations {
    /// External array, disjoint from all owners, other inputs and outputs.
    pub targets: *const OpenIec61850ArenaBrcbHistoryReconfiguration,
    /// Number of descriptors, 1..=64.
    pub count: usize,
}
pub(in crate::arena_server::model) struct Admission {
    pub request: OpenIec61850ArenaModelPublication,
    pub output: *mut OpenIec61850ArenaModelVersion,
    pub services: Option<super::OpenIec61850ArenaModelServiceOwners>,
    pub histories: Option<OpenIec61850ArenaBrcbHistoryReconfigurations>,
    pub controls: Option<crate::arena_server::control_group::BindingSource>,
    pub setting_declarations: bool,
    regions: [Region; 264],
    used: usize,
}
impl Admission {
    pub fn new(
        request: OpenIec61850ArenaModelPublication,
        output: *mut OpenIec61850ArenaModelVersion,
    ) -> Self {
        Self {
            request,
            output,
            services: None,
            histories: None,
            controls: None,
            setting_declarations: false,
            regions: [(core::ptr::null_mut(), 0); 264],
            used: 0,
        }
    }
    pub fn regions(&self) -> &[Region] {
        &self.regions[..self.used]
    }
    pub unsafe fn prepare(
        &mut self,
        owners: &[Region],
        model: Region,
        mut validate: impl FnMut(Region) -> Result<(), i32>,
    ) -> Result<(), i32> {
        let r = self.request;
        if r.source_count == 0 || r.source_count > 64 || r.consumer_count > 64 {
            return Err(RESOURCE);
        }
        if r.allow_branch_structure > 1
            || !snapshots::array(owners, self.output, 1)
            || !snapshots::array(owners, r.sources, r.source_count)
            || !snapshots::array(owners, r.consumers, r.consumer_count)
        {
            return Err(ARGUMENT);
        }
        self.regions[..3].copy_from_slice(&[
            (
                self.output.cast(),
                mem::size_of::<OpenIec61850ArenaModelVersion>(),
            ),
            (
                r.sources.cast_mut().cast(),
                r.source_count * mem::size_of::<crate::OpenIec61850ArenaEngineeringSource>(),
            ),
            (
                r.consumers.cast_mut().cast(),
                r.consumer_count * mem::size_of::<crate::OpenIec61850ArenaModelConsumer>(),
            ),
        ]);
        self.used = 3;
        if let Some(services) = self.services {
            let settings = services.settings;
            if settings.count > 64 || !snapshots::array(owners, settings.endpoints, settings.count)
            {
                return Err(ARGUMENT);
            }
            self.regions[3..6].copy_from_slice(&[
                (services.controls, services.controls_length),
                (settings.workspace, settings.workspace_length),
                (
                    settings.endpoints.cast_mut().cast(),
                    settings.count * mem::size_of::<crate::OpenIec61850ArenaIedSettingEndpoint>(),
                ),
            ]);
            self.used = 6;
        }
        if let Some(histories) = self.histories {
            if self.services.is_none()
                || histories.count == 0
                || histories.count > 64
                || !snapshots::array(owners, histories.targets, histories.count)
            {
                return Err(ARGUMENT);
            }
            self.regions[self.used] = (
                histories.targets.cast_mut().cast(),
                histories.count * mem::size_of::<OpenIec61850ArenaBrcbHistoryReconfiguration>(),
            );
            self.used += 1;
        }
        self.admit_control_indices(owners)?;
        if !snapshots::regions_valid(self.regions()) {
            return Err(ARGUMENT);
        }
        for &region in self.regions() {
            validate(region)?;
        }
        unsafe { self.collect_histories(&mut validate) }?;
        if let Some(services) = self.services.filter(|s| s.settings.count != 0) {
            for endpoint in unsafe {
                slice::from_raw_parts(services.settings.endpoints, services.settings.count)
            } {
                let region = (endpoint.arena, endpoint.length);
                validate(region)?;
                self.regions[self.used] = region;
                self.used += 1;
            }
            // Reject endpoint/descriptor/source-output overlaps before loaning any runtime.
            if !snapshots::regions_valid(self.regions()) {
                return Err(ARGUMENT);
            }
        }
        let sources = unsafe { slice::from_raw_parts(r.sources, r.source_count) };
        let consumers = if r.consumer_count == 0 {
            &[]
        } else {
            unsafe { slice::from_raw_parts(r.consumers, r.consumer_count) }
        };
        for region in sources
            .iter()
            .map(|s| (s.arena, s.length))
            .chain(consumers.iter().map(|c| (c.arena, c.length)))
        {
            validate(region)?;
            self.regions[self.used] = region;
            self.used += 1;
        }
        if !snapshots::regions_valid(self.regions()) {
            return Err(ARGUMENT);
        }
        if let Some(services) = self.services {
            unsafe { services.validate(model) }?;
        }
        unsafe { self.validate_control_source(owners) }?;
        Ok(())
    }
    fn admit_control_indices(&mut self, owners: &[Region]) -> Result<(), i32> {
        if let Some(controls) = self.controls {
            if self.services.is_none() {
                return Err(ARGUMENT);
            }
            let descriptor = controls.descriptor()?;
            if !snapshots::array(owners, descriptor.0, descriptor.1) {
                return Err(ARGUMENT);
            }
            // SCL indices are independent metadata. Native plan descriptors are admitted with
            // their nested immutable spans, like the original SCL artifact header/storage.
            if controls.indexed() {
                self.regions[self.used] = (descriptor.0.cast_mut().cast(), descriptor.1);
                self.used += 1;
            }
        }
        Ok(())
    }
    unsafe fn validate_control_source(&self, owners: &[Region]) -> Result<(), i32> {
        if let Some(controls) = self.controls {
            unsafe {
                controls.validate_regions(
                    owners
                        .iter()
                        .chain(self.regions())
                        .map(|&(p, n)| (p.cast_const().cast(), n)),
                )?;
            };
        }
        Ok(())
    }
    pub unsafe fn control_region(&self, extra: Region) -> Result<(), i32> {
        if let Some(controls) = self.controls {
            unsafe {
                controls
                    .validate_regions(core::iter::once((extra.0.cast_const().cast(), extra.1)))?;
            };
        }
        Ok(())
    }
    // Root descriptors have already passed complete owner/input/output overlap admission.
    unsafe fn collect_histories(
        &mut self,
        validate: &mut impl FnMut(Region) -> Result<(), i32>,
    ) -> Result<(), i32> {
        if let Some(histories) = self.histories {
            for target in unsafe { slice::from_raw_parts(histories.targets, histories.count) } {
                let region = (target.history.arena, target.history.length);
                validate(region)?;
                self.regions[self.used] = region;
                self.used += 1;
            }
            if !snapshots::regions_valid(self.regions()) {
                return Err(ARGUMENT);
            }
        }
        Ok(())
    }
    pub unsafe fn with_owners<T>(
        &self,
        now: u64,
        f: impl FnOnce(Context<'_>) -> Result<T, i32>,
    ) -> Result<T, i32> {
        let r = self.request;
        let mut lease_slots: [MaybeUninit<CallerMmsEngineeringLease<'_, 'static, 'static>>; 64] =
            [const { MaybeUninit::uninit() }; 64];
        let mut leases = Slots::new(&mut lease_slots);
        for source in unsafe { slice::from_raw_parts(r.sources, r.source_count) } {
            leases.push(unsafe { engineering::lease(source.arena, source.length, now) }?);
        }
        let mut consumer_slots: [MaybeUninit<CallerMmsModelConsumer<'_, 'static, 'static, 'static>>;
            64] = [const { MaybeUninit::uninit() }; 64];
        let mut consumers = Slots::new(&mut consumer_slots);
        let descriptors = if r.consumer_count == 0 {
            &[]
        } else {
            unsafe { slice::from_raw_parts(r.consumers, r.consumer_count) }
        };
        for c in descriptors {
            consumers.push(match c.kind {
                1 => {
                    CallerMmsModelConsumer::Report(unsafe { rcb::read_runtime(c.arena, c.length) }?)
                }
                2 => CallerMmsModelConsumer::Log(unsafe {
                    log_control::read_control(c.arena, c.length)
                }?),
                3 => CallerMmsModelConsumer::Outbox(
                    unsafe { read_queue(c.arena, c.length) }.ok_or(STATE)?,
                ),
                4 | 5 => {
                    let history = unsafe {
                        brcb_history::read_runtime(crate::OpenIec61850ArenaBrcbHistoryRef {
                            arena: c.arena,
                            length: c.length,
                        })
                    }
                    .ok_or(STATE)?;
                    if c.kind == 4 {
                        CallerMmsModelConsumer::Buffered(history)
                    } else {
                        CallerMmsModelConsumer::RetainedBuffered(history)
                    }
                }
                _ => return Err(ARGUMENT),
            });
        }
        f(Context {
            request: r,
            transports: leases.as_mut(),
            consumers: consumers.as_mut(),
            services: self.services,
            controls: self.controls,
            setting_declarations: self.setting_declarations,
            histories: self.histories.map_or(&[], |h| unsafe {
                slice::from_raw_parts(h.targets, h.count)
            }),
        })
    }
    pub unsafe fn committed(&self, version: CallerMmsModelVersion) {
        unsafe {
            self.output.write(OpenIec61850ArenaModelVersion {
                namespace: version.namespace,
                generation: version.generation,
                staged: 0,
                staged_variables: 0,
            });
        }
    }
}
#[derive(Clone, Copy)]
pub(in crate::arena_server::model) struct Context<'a> {
    pub request: OpenIec61850ArenaModelPublication,
    pub transports: &'a [CallerMmsEngineeringLease<'a, 'static, 'static>],
    pub consumers: &'a [CallerMmsModelConsumer<'a, 'static, 'static, 'static>],
    pub services: Option<super::OpenIec61850ArenaModelServiceOwners>,
    pub controls: Option<crate::arena_server::control_group::BindingSource>,
    pub setting_declarations: bool,
    pub histories: &'a [OpenIec61850ArenaBrcbHistoryReconfiguration],
}
