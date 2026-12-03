//! Explicit preparation in inactive original-owner banks; publication only switches bindings.
#[cfg(feature = "hosted")]
use super::boundary;
use super::{
    ARG, CallerSettingAttributeSeed, CallerSettingBinding, LIMIT, ObjectName, Origin, STATE,
    c_void, copy, current, region, slice,
};
#[cfg(feature = "hosted")]
use crate::OpenIec61850SclCallerPlan;
#[cfg(feature = "hosted")]
use crate::scl_engineering::read_caller_plan;
use openiec61850_mms::server::setting_group::CallerSettingGroupDeclaration;
struct Bank {
    bindings: *mut CallerSettingBinding<'static>,
    attributes: *mut CallerSettingAttributeSeed<'static>,
    bytes: *mut u8,
    attribute_count: usize,
    origin: Option<Origin>,
}
pub(super) struct Storage {
    banks: [Bank; 2],
    capacity: usize,
    bindings: usize,
    groups: usize,
    active: Option<usize>,
    pending: Option<usize>,
}
impl Storage {
    pub(super) fn new(
        base: *mut u8,
        offsets: &[[usize; 3]; 2],
        capacity: usize,
        bindings: usize,
        groups: usize,
    ) -> Self {
        Self {
            banks: offsets.map(|o| Bank {
                bindings: base.wrapping_add(o[0]).cast(),
                attributes: base.wrapping_add(o[1]).cast(),
                bytes: base.wrapping_add(o[2]),
                attribute_count: 0,
                origin: None,
            }),
            capacity,
            bindings,
            groups,
            active: None,
            pending: None,
        }
    }
    pub(super) fn origin<'a>(&'a self, initial: Option<&'a Origin>) -> Option<&'a Origin> {
        self.active
            .map_or(initial, |i| self.banks[i].origin.as_ref())
    }
    /// All pointers address disjoint typed reservations inside the original queried owner.
    pub(super) unsafe fn pending(&self) -> Option<CallerSettingGroupDeclaration<'static>> {
        self.pending.map(|i| {
            let bank = &self.banks[i];
            CallerSettingGroupDeclaration {
                bindings: unsafe { slice::from_raw_parts(bank.bindings, self.bindings) },
                attributes: unsafe { slice::from_raw_parts(bank.attributes, bank.attribute_count) },
            }
        })
    }
    pub(super) fn committed(&mut self) {
        if let Some(i) = self.pending.take() {
            self.active = Some(i);
        }
    }
}
/// Prepare complete SCL-derived SG/SE/SGCB names and types in an inactive original settings bank.
/// Requires an owner initialized with a nonzero declaration budget. Cardinalities stay fixed;
/// source startup values/active group are not installed. Live routing, settings and source proof
/// remain unchanged. Candidate schemas/current image and final ownership are checked by the
/// explicit declaration publication transaction. Failure preserves an earlier proposal.
/// Plan storage is copied and its source proof retained; the plan may be freed after success.
/// This explicit engineering operation may release an older inactive source proof. Publication
/// itself performs neither allocation nor proof destruction. Repeated preparation replaces only
/// inactive scratch. No callback, activation, edit expiry, model mutation or I/O occurs.
/// # Safety
/// Live immutable plan, original exclusive queried owner and its live model, pairwise disjoint
/// including all plan capacities. Serialize with every settings/model/publication operation.
#[unsafe(no_mangle)]
#[cfg(feature = "hosted")]
pub unsafe extern "C" fn openiec61850_arena_scl_setting_stage_declaration(
    arena: *mut c_void,
    length: usize,
    plan: *const OpenIec61850SclCallerPlan,
    index: usize,
) -> i32 {
    boundary(|| {
        let p = unsafe { read_caller_plan(plan)? };
        unsafe { stage(super::source::Source::Hosted(p, index), arena, length) }
    })
}
pub(super) unsafe fn stage(
    source: super::source::Source<'_>,
    arena: *mut c_void,
    length: usize,
) -> Result<(), i32> {
    let r = region(arena.cast::<u8>(), length).ok_or(ARG)?;
    unsafe { source.validate(&[r], 65536, 65535)? };
    let s = unsafe { current(arena, length)? };
    unsafe {
        source.validate(
            &[region(core::ptr::without_provenance::<u8>(s.model), s.model_length).ok_or(ARG)?],
            s.declarations.bindings,
            s.declarations.groups,
        )?;
    };
    let storage = &mut s.declarations;
    if storage.capacity == 0 {
        return Err(LIMIT);
    }
    if source.bindings()? != storage.bindings
        || source.groups()? != storage.groups
        || !(5..=6).contains(&source.attributes()?)
    {
        return Err(STATE);
    }
    let mut required = 0usize;
    for i in 0..source.bindings()? {
        for bytes in unsafe { source.binding(i)? } {
            required = required.checked_add(bytes.len()).ok_or(LIMIT)?;
        }
    }
    for i in 0..source.attributes()? {
        for bytes in unsafe { source.attribute(i)? }.1 {
            required = required.checked_add(bytes.len()).ok_or(LIMIT)?;
        }
    }
    if required > storage.capacity {
        return Err(LIMIT);
    }
    let next = storage.active.map_or(0, |i| 1 - i);
    let bank = &mut storage.banks[next];
    let mut tail = unsafe { slice::from_raw_parts_mut(bank.bytes, storage.capacity) };
    for i in 0..source.bindings()? {
        let [sgd, sgi, sed, sei, kind] = unsafe { source.binding(i)? }.map(|v| copy(&mut tail, v));
        unsafe {
            bank.bindings.add(i).write(CallerSettingBinding {
                committed: ObjectName::DomainSpecific {
                    domain_id: sgd,
                    item_id: sgi,
                },
                editable: ObjectName::DomainSpecific {
                    domain_id: sed,
                    item_id: sei,
                },
                encoded_type: kind,
            });
        }
    }
    for i in 0..source.attributes()? {
        let (role, text) = unsafe { source.attribute(i)? };
        let [domain_id, item_id, encoded_type] = text.map(|v| copy(&mut tail, v));
        unsafe {
            bank.attributes.add(i).write(CallerSettingAttributeSeed {
                role,
                name: ObjectName::DomainSpecific { domain_id, item_id },
                encoded_type,
            });
        }
    }
    bank.attribute_count = source.attributes()?;
    bank.origin = source.origin();
    storage.pending = Some(next);
    Ok(())
}
