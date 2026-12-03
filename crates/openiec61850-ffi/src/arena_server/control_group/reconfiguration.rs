//! Complete SCL or plain C bindings prepared in the original group's inactive name bank.
#[cfg(feature = "hosted")]
use super::read_caller_plan;
use super::{ARG, Group, STATE, c_void, failure, mem, read, slice, take};
use crate::OpenIec61850SclCallerPlan;
use openiec61850_mms::server::{CallerMmsModel, control_service::ControlBinding};
/// Explicit SCL control mapping for the original installed group. No new endpoint is created.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaSclControlRebindings {
    /// Original immutable proposed caller plan; can be freed after successful publication.
    pub plan: *const OpenIec61850SclCallerPlan,
    /// Plan control indices in original endpoint order; unique, readable and external to owners.
    pub indices: *const usize,
    /// Must equal the actual original group count, 0..=64. Zero requires NULL indices.
    pub count: usize,
}
pub(in crate::arena_server) struct PreparedBindings {
    table: [mem::MaybeUninit<ControlBinding<'static>>; 64],
    count: usize,
    group: *mut Group,
    next: usize,
}
impl PreparedBindings {
    pub(in crate::arena_server) fn run<T>(
        self,
        action: impl FnOnce(&[ControlBinding<'static>]) -> Result<T, i32>,
    ) -> Result<T, i32> {
        let bindings = unsafe {
            slice::from_raw_parts(
                self.table.as_ptr().cast::<ControlBinding<'static>>(),
                self.count,
            )
        };
        let result = action(bindings)?;
        // Actual group remains exclusive and admitted through the single original commit.
        unsafe {
            (*self.group).active_bindings = self.next;
        }
        Ok(result)
    }
}

/// Complete borrowed CO declarations in original endpoint order. No lifecycle or source proof is imported.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaControlRebindings {
    /// Immutable complete plans; names/types are copied to the inactive original binding bank.
    pub plans: *const crate::OpenIec61850ArenaControlPlan,
    /// Must equal the installed group count, 0..=64. Zero requires NULL plans.
    pub count: usize,
}
#[derive(Clone, Copy)]
pub(in crate::arena_server) enum BindingSource {
    Scl(OpenIec61850ArenaSclControlRebindings),
    Native(OpenIec61850ArenaControlRebindings),
}
impl From<OpenIec61850ArenaSclControlRebindings> for BindingSource {
    fn from(value: OpenIec61850ArenaSclControlRebindings) -> Self {
        Self::Scl(value)
    }
}
impl BindingSource {
    pub(in crate::arena_server) fn count(self) -> usize {
        match self {
            Self::Scl(p) => p.count,
            Self::Native(p) => p.count,
        }
    }
    // No descriptor is dereferenced here; admission happens before source/owner loans.
    pub(in crate::arena_server) fn descriptor(self) -> Result<(*const u8, usize), i32> {
        if self.count() > 64 {
            return Err(ARG);
        }
        match self {
            Self::Scl(p) => {
                if p.count == 0 && !p.indices.is_null() {
                    return Err(ARG);
                }
                crate::abi_support::region(p.indices, p.count).ok_or(ARG)
            }
            Self::Native(p) => {
                if p.count == 0 && !p.plans.is_null() {
                    return Err(ARG);
                }
                crate::abi_support::region(p.plans, p.count).ok_or(ARG)
            }
        }
    }
    pub(in crate::arena_server) fn indexed(self) -> bool {
        matches!(self, Self::Scl(_))
    }
    // SAFETY: caller-owned immutable source stays readable and serialized through publication.
    // Validate outer arrays before reading rows, and each nested span before reading its bytes.
    pub(in crate::arena_server) unsafe fn validate_regions(
        self,
        protected: impl Iterator<Item = (*const u8, usize)> + Clone,
    ) -> Result<(), i32> {
        match self {
            Self::Scl(p) => {
                let header = crate::abi_support::region(p.plan, 1).ok_or(ARG)?;
                for region in protected {
                    if crate::ranges_overlap(header.0, header.1, region.0, region.1)
                        || unsafe {
                            crate::source_identity::control_overlaps(p.plan, region.0, region.1)?
                        }
                    {
                        return Err(ARG);
                    }
                }
            }
            Self::Native(p) => {
                let descriptors = self.descriptor()?;
                if protected
                    .clone()
                    .any(|r| crate::ranges_overlap(descriptors.0, descriptors.1, r.0, r.1))
                {
                    return Err(ARG);
                }
                for i in 0..p.count {
                    let plan = unsafe { &*p.plans.add(i) };
                    unsafe {
                        super::super::control::plans::Plan::Borrowed(plan)
                            .validate_regions(&protected)?;
                    };
                }
            }
        }
        Ok(())
    }
    // SAFETY: complete source ranges/owners passed admission; index is within actual count.
    unsafe fn plan<'a>(self, index: usize) -> Result<super::super::control::plans::Plan<'a>, i32> {
        match self {
            Self::Native(p) => Ok(super::super::control::plans::Plan::Borrowed(unsafe {
                &*p.plans.add(index)
            })),
            Self::Scl(p) => {
                #[cfg(not(feature = "hosted"))]
                {
                    let _ = (p, index);
                    Err(STATE)
                }
                #[cfg(feature = "hosted")]
                {
                    let plan = unsafe { read_caller_plan(p.plan)? };
                    let indices = unsafe { slice::from_raw_parts(p.indices, p.count) };
                    let selected = indices[index];
                    if indices[..index].contains(&selected) {
                        return Err(ARG);
                    }
                    Ok(super::super::control::plans::Plan::Hosted(
                        plan.controls().get(selected).ok_or(ARG)?,
                    ))
                }
            }
        }
    }
}
pub(in crate::arena_server) unsafe fn prepare_bindings(
    arena: *mut c_void,
    length: usize,
    candidate: &CallerMmsModel<'_, 'static, '_, '_>,
    request: BindingSource,
) -> Result<PreparedBindings, i32> {
    let group = unsafe { read(arena, length) }?;
    if request.count() != group.count {
        return Err(STATE);
    }
    let c = group.config.endpoint;
    let names = super::super::control::binding_name_bytes(c).ok_or(ARG)?;
    let next = 1 - group.active_bindings;
    let bank_bytes = (c.maximum_reference_bytes + names) * group.config.maximum_controls;
    let mut tail = unsafe {
        slice::from_raw_parts_mut(
            arena.cast::<u8>().add(group.binding_banks[next]),
            bank_bytes,
        )
    };
    let mut slots = [const { mem::MaybeUninit::uninit() }; 64];
    for (position, slot) in slots.iter_mut().enumerate().take(request.count()) {
        let references = take(&mut tail, c.maximum_reference_bytes);
        let names = take(&mut tail, names);
        let binding = unsafe { request.plan(position)?.bind(candidate, references)? }
            .copy_names_into(names)
            .map_err(|error| failure(&error))?;
        slot.write(binding);
    }
    Ok(PreparedBindings {
        table: slots,
        count: request.count(),
        // Publication temporarily reborrows the group through the arena pointer.
        // Keep that original provenance for the bank switch after it returns.
        group: arena.cast::<Group>(),
        next,
    })
}
