//! Resolve shared original histories only inside the LG handler; no mutable journal aliases.
use super::{Destination, OpenIec61850ArenaLcbDestinationInput, Region, Stored};
use crate::arena_server::model::{journal, lcb_group::Slots};
use crate::{OpenIec61850ArenaLcbEndpoint, arena_server::reports::outbox::candidates};
use core::{mem::MaybeUninit, slice};
use openiec61850_mms::{
    journal::CallerJournalStore,
    server::{CallerMmsLcbBinding, CallerMmsLcbMetadata},
};

pub(in crate::arena_server::model) struct Runtime<'a> {
    pub(in crate::arena_server::model::lcb) entries: &'a [Option<Stored>],
    pub selected: &'a mut usize,
    pub slots: &'a mut [MaybeUninit<Destination<'static>>],
    pub regions: &'a [Region],
    pub inputs: &'a [OpenIec61850ArenaLcbDestinationInput],
}
pub(in crate::arena_server::model) struct Prepared<'a> {
    pub destinations: Slots<'a, Destination<'a>>,
    pub selected: &'a mut usize,
    entries: &'a [Option<Stored>],
}
impl Prepared<'_> {
    pub fn metadata(&self) -> (Option<CallerMmsLcbMetadata>, u32) {
        let entry = self.entries[*self.selected]
            .as_ref()
            .expect("initialized catalog");
        (entry.config.profile(), entry.permissions)
    }
}
impl<'a> Runtime<'a> {
    /// Resolve by owned engineering text without borrowing an active store through a raw arena.
    pub fn journal(
        &self,
        name: openiec61850_mms::variable_access::ObjectName<'_>,
    ) -> Option<crate::OpenIec61850ArenaJournalBinding> {
        self.entries
            .iter()
            .zip(self.inputs)
            .find_map(|(entry, input)| {
                let (_, reference) = entry.as_ref()?.config.references().ok()?;
                let (domain, item) = reference.split_once('/')?;
                (name
                    == openiec61850_mms::variable_access::ObjectName::DomainSpecific {
                        domain_id: domain.as_bytes(),
                        item_id: item.as_bytes(),
                    })
                .then_some(input.journal)
            })
    }

    pub fn metadata(&self) -> (Option<CallerMmsLcbMetadata>, u32) {
        let entry = self.entries[*self.selected]
            .as_ref()
            .expect("initialized catalog");
        (entry.config.profile(), entry.permissions)
    }
    pub fn binding(
        &self,
        regions: &[Region],
        endpoint: OpenIec61850ArenaLcbEndpoint,
    ) -> Option<CallerMmsLcbBinding<'a>> {
        let entries = self.entries;
        let (data_set, log_reference) =
            entries[*self.selected].as_ref()?.config.references().ok()?;
        Some(CallerMmsLcbBinding {
            domain: candidates::text(regions, endpoint.domain)?,
            logical_node: candidates::text(regions, endpoint.logical_node)?,
            name: candidates::text(regions, endpoint.name)?,
            data_set,
            log_reference,
        })
    }
    pub fn accepts(
        &self,
        members: usize,
        metadata: Option<CallerMmsLcbMetadata>,
        permissions: u32,
    ) -> bool {
        self.entries[*self.selected].as_ref().is_some_and(|entry| {
            members == entry.config.members()
                && metadata == entry.config.profile()
                && permissions == entry.permissions
        })
    }
    /// All complete journal regions were validated disjoint before borrowing the selected store.
    /// Repeated inputs for that selected region use its existing shared reborrow, never raw state.
    pub unsafe fn prepare<'r>(
        &'r mut self,
        selected_store: &'r CallerJournalStore<'static, 'static, 'static>,
    ) -> Result<Prepared<'r>, ()> {
        unsafe { self.prepare_using(selected_store, |_| None) }
    }
    /// Active stores must be resolved through their existing shared reborrow, never raw state.
    pub unsafe fn prepare_using<'r>(
        &'r mut self,
        selected_store: &'r CallerJournalStore<'static, 'static, 'static>,
        lookup: impl Fn(Region) -> Option<&'r CallerJournalStore<'static, 'static, 'static>>,
    ) -> Result<Prepared<'r>, ()> {
        let selected_input = self.inputs[*self.selected].journal;
        let slots = unsafe {
            slice::from_raw_parts_mut(
                self.slots
                    .as_mut_ptr()
                    .cast::<MaybeUninit<Destination<'r>>>(),
                self.slots.len(),
            )
        };
        let mut destinations = Slots::new(slots);
        for (entry, input) in self.entries.iter().zip(self.inputs) {
            let store = if input.journal.arena == selected_input.arena {
                selected_store
            } else if let Some(store) = lookup((input.journal.arena, input.journal.length)) {
                store
            } else {
                &unsafe { journal::read_state(input.journal.arena, input.journal.length) }
                    .ok_or(())?
                    .store
            };
            destinations.push(
                entry
                    .as_ref()
                    .ok_or(())?
                    .config
                    .resolve(store)
                    .map_err(|_| ())?,
            );
        }
        Ok(Prepared {
            destinations,
            selected: self.selected,
            entries: self.entries,
        })
    }
}
