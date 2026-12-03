//! Authorization-filtered discovery; pagination operates only on visible names.
use super::{
    AssociationId, AuthorizedService, FixedMmsModel, FixedModelError, ObjectClass, ObjectName,
    ObjectScope, decode_get_name_list_request, encode_get_name_list_response,
    object_name_from_reference,
};
use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec::Vec;
use openiec61850_mms::services::{GetNameListRequest, measure_get_name_list_response};
pub(super) const NAME_LIST_SCAN_ENTRIES: &str = "name-list scan entries";

impl FixedMmsModel {
    pub(super) fn names(
        &self,
        request: &[u8],
        association: AssociationId,
        maximum_response_bytes: usize,
    ) -> Result<Vec<u8>, FixedModelError> {
        self.names_permitted(request, association, maximum_response_bytes, |_, _| true)
    }
    #[allow(
        clippy::too_many_lines,
        reason = "Keep ordered validation and publication in the same transaction"
    )]
    pub(super) fn names_permitted(
        &self,
        request: &[u8],
        association: AssociationId,
        maximum_response_bytes: usize,
        permit: impl Fn(AuthorizedService, ObjectName<'_>) -> bool,
    ) -> Result<Vec<u8>, FixedModelError> {
        let (invoke_id, request) =
            decode_get_name_list_request(request).map_err(FixedModelError::Service)?;
        match (request.object_class, request.object_scope) {
            (ObjectClass::Domain, ObjectScope::VmdSpecific)
            | (ObjectClass::NamedVariable, ObjectScope::DomainSpecific(_))
            | (ObjectClass::Journal | ObjectClass::NamedVariableList, _) => {}
            _ => return Err(FixedModelError::UnsupportedService(1)),
        }
        let minimum = measure_get_name_list_response(invoke_id, &[], false)
            .map_err(FixedModelError::Service)?;
        if minimum > maximum_response_bytes {
            return Err(FixedModelError::ResourceLimit("name-list response bytes"));
        }
        let mut names = BTreeSet::new();
        // One extra distinct visible identifier is enough to prove moreFollows.
        let capacity = self.name_list_page_size + 1;
        let ordered_lists = request.object_class == ObjectClass::NamedVariableList;
        let mut minimum_ordered_bytes = if ordered_lists {
            measure_get_name_list_response(invoke_id, &[], true)
                .map_err(FixedModelError::Service)?
        } else {
            0
        };
        let mut remaining = self.name_list_scan_entries;
        let mut scan = || {
            remaining = remaining
                .checked_sub(1)
                .ok_or(FixedModelError::ResourceLimit(NAME_LIST_SCAN_ENTRIES))?;
            Ok::<_, FixedModelError>(())
        };
        let mut collect = |service, name| {
            let previous = names.len();
            collect_name(&mut names, service, name, &request, &permit, capacity);
            if ordered_lists
                && names.len() > previous
                && let Some(identifier) = names.last()
            {
                // Each identifier needs at least one tag and one length octet.
                // Growing BER headers only make the actual response larger.
                minimum_ordered_bytes = minimum_ordered_bytes.saturating_add(2 + identifier.len());
            }
            names.len() == capacity || minimum_ordered_bytes > maximum_response_bytes
        };
        if matches!(
            request.object_class,
            ObjectClass::Domain | ObjectClass::NamedVariable
        ) {
            for variable in &self.variables {
                scan()?;
                collect(
                    AuthorizedService::Read,
                    ObjectName::DomainSpecific {
                        domain_id: &variable.domain,
                        item_id: &variable.item,
                    },
                );
            }
            for report in &self.reports {
                let items = core::iter::once(report.aggregate_item())
                    .chain(report.names.iter().map(Vec::as_slice));
                for item in items {
                    scan()?;
                    collect(
                        AuthorizedService::Read,
                        ObjectName::DomainSpecific {
                            domain_id: &report.domain,
                            item_id: item,
                        },
                    );
                }
            }
        }
        if matches!(
            request.object_class,
            ObjectClass::Domain | ObjectClass::Journal
        ) {
            for journal in &self.journals {
                scan()?;
                collect(
                    AuthorizedService::LogRead,
                    object_name_from_reference(&journal.reference)?,
                );
            }
        }
        if matches!(
            request.object_class,
            ObjectClass::Domain | ObjectClass::NamedVariableList
        ) {
            let prefix = match request.object_class {
                ObjectClass::Domain => String::new(),
                _ => match request.object_scope {
                    ObjectScope::VmdSpecific => String::from("$VMD/"),
                    ObjectScope::AssociationSpecific => String::from("$AA/"),
                    ObjectScope::DomainSpecific(domain) => {
                        let mut prefix = String::from(
                            core::str::from_utf8(domain)
                                .map_err(|_| FixedModelError::InvalidIdentifier)?,
                        );
                        prefix.push('/');
                        prefix
                    }
                },
            };
            let after = if request.object_class == ObjectClass::NamedVariableList {
                request
                    .continue_after
                    .and_then(|marker| core::str::from_utf8(marker).ok())
            } else {
                None
            };
            // Seek to the scope, owner and continuation before charging entries.
            for data_set in self
                .data_sets
                .visible_with_prefix(association, &prefix, after)
            {
                scan()?;
                // A shadowing definition has the same discovery and policy key.
                if data_set.scope != crate::data_set::DataSetScope::Static
                    && self
                        .data_sets
                        .static_definition(&data_set.reference)
                        .is_some()
                {
                    continue;
                }
                let full = collect(
                    AuthorizedService::Read,
                    object_name_from_reference(&data_set.reference)?,
                );
                if full && ordered_lists {
                    break;
                }
            }
        }
        let names: Vec<_> = names.into_iter().collect();
        // Test the complete encoded PDU: BER length prefixes and invoke IDs vary in size.
        let available = names.len();
        let maximum = available.min(self.name_list_page_size);
        let encode = |count: usize| {
            let mut response = Vec::new();
            encode_get_name_list_response(
                invoke_id,
                &names[..count],
                count < available,
                &mut response,
            )
            .map_err(FixedModelError::Service)?;
            Ok::<_, FixedModelError>(response)
        };
        let size = |count| {
            measure_get_name_list_response(invoke_id, &names[..count], count < available)
                .map_err(FixedModelError::Service)
        };
        if size(maximum)? <= maximum_response_bytes {
            return encode(maximum);
        }
        let mut lower = 0;
        let mut upper = maximum;
        while lower < upper {
            let middle = lower + (upper - lower).div_ceil(2);
            if size(middle)? <= maximum_response_bytes {
                lower = middle;
            } else {
                upper = middle - 1;
            }
        }
        if lower == 0 {
            return Err(FixedModelError::ResourceLimit("name-list response bytes"));
        }
        encode(lower)
    }
}

fn collect_name<'a>(
    names: &mut BTreeSet<&'a [u8]>,
    service: AuthorizedService,
    name: ObjectName<'a>,
    request: &GetNameListRequest<'_>,
    permit: &impl Fn(AuthorizedService, ObjectName<'_>) -> bool,
    capacity: usize,
) {
    let identifier = if request.object_class == ObjectClass::Domain {
        match name {
            ObjectName::DomainSpecific { domain_id, .. } => domain_id,
            _ => return,
        }
    } else {
        match (request.object_scope, name) {
            (ObjectScope::VmdSpecific, ObjectName::VmdSpecific(item))
            | (ObjectScope::AssociationSpecific, ObjectName::AssociationSpecific(item)) => item,
            (
                ObjectScope::DomainSpecific(domain),
                ObjectName::DomainSpecific { domain_id, item_id },
            ) if domain == domain_id => item_id,
            _ => return,
        }
    };
    // Once the lookahead is full, its largest key can only move earlier.
    if request
        .continue_after
        .is_some_and(|marker| identifier <= marker)
        || (names.len() == capacity && names.last().is_some_and(|last| identifier >= *last))
        || names.contains(identifier)
    {
        return;
    }
    if permit(service, name) {
        names.insert(identifier);
        if names.len() > capacity {
            names.pop_last();
        }
    }
}
