//! Shared caller-indexed directory sorting and complete-PDU fitting.
use super::CallerNamedListDirectoryLimits;
use crate::{
    services::{self, GetNameListRequest, ServiceError},
    writer,
};
/// Shared caller-owned directory quotas, retaining the existing named-list limits API.
pub type CallerMmsDirectoryLimits = CallerNamedListDirectoryLimits;
pub(super) fn preflight(
    id: u32,
    query: GetNameListRequest<'_>,
    limits: CallerNamedListDirectoryLimits,
    capacity: usize,
) -> Result<usize, ServiceError> {
    writer::measured(|w| services::encode_name_request(id, query, w))?;
    if limits.page.max_identifiers == 0
        || limits.page.max_identifier_length == 0
        || limits.max_name_comparisons == 0
        || limits.max_response_bytes == 0
    {
        return Err(resource("nonzero caller directory limits", 0));
    }
    let budget = limits.max_response_bytes.min(capacity);
    if writer::measured(|w| services::encode_name_response(id, &[], false, w))? > budget {
        return Err(resource("caller directory response bytes", budget));
    }
    Ok(budget)
}
pub(super) struct DirectoryPage<'a> {
    indices: &'a mut [usize],
    count: usize,
    comparisons: usize,
    limits: CallerNamedListDirectoryLimits,
}
impl<'a> DirectoryPage<'a> {
    pub(super) fn new(indices: &'a mut [usize], limits: CallerNamedListDirectoryLimits) -> Self {
        Self {
            indices,
            count: 0,
            comparisons: 0,
            limits,
        }
    }
    pub(super) fn insert<'n>(
        &mut self,
        index: usize,
        name: &[u8],
        name_at: impl Fn(usize) -> Result<&'n [u8], ServiceError>,
    ) -> Result<(), ServiceError> {
        let (mut low, mut high) = (0, self.count);
        while low < high {
            self.comparisons = self
                .comparisons
                .checked_add(1)
                .filter(|n| *n <= self.limits.max_name_comparisons)
                .ok_or_else(|| {
                    resource(
                        "caller directory comparisons",
                        self.limits.max_name_comparisons,
                    )
                })?;
            let middle = low + (high - low) / 2;
            match name_at(self.indices[middle])?.cmp(name) {
                core::cmp::Ordering::Less => low = middle + 1,
                core::cmp::Ordering::Greater => high = middle,
                core::cmp::Ordering::Equal => return Ok(()),
            }
        }
        if self.count == self.indices.len() {
            return Err(resource("caller directory indices", self.indices.len()));
        }
        self.indices.copy_within(low..self.count, low + 1);
        self.indices[low] = index;
        self.count += 1;
        Ok(())
    }
    pub(super) fn encode<'n>(
        &self,
        id: u32,
        budget: usize,
        name_at: impl Fn(usize) -> Result<&'n [u8], ServiceError>,
        output: &mut [u8],
    ) -> Result<usize, ServiceError> {
        let encode = |length, w: &mut writer::Writer<'_>| {
            services::encode_name_response_iter(
                id,
                &self.indices[..length].iter().map(|index| name_at(*index)),
                length < self.count,
                w,
            )
        };
        let size = |length| writer::measured(|w| encode(length, w));
        let selected = if self.count == 0 {
            0
        } else {
            if size(1)? > budget {
                return Err(resource("caller directory response bytes", budget));
            }
            let (mut low, mut high) = (1, self.count.min(self.limits.page.max_identifiers));
            while low < high {
                let middle = low + (high - low).div_ceil(2);
                if size(middle)? <= budget {
                    low = middle;
                } else {
                    high = middle - 1;
                }
            }
            low
        };
        writer::encode_into(output, |w| encode(selected, w))
    }
}
pub(super) fn scoped_name<'a>(
    name: crate::variable_access::ObjectName<'a>,
    scope: services::ObjectScope<'_>,
) -> Option<&'a [u8]> {
    use crate::{services::ObjectScope, variable_access::ObjectName};
    match (name, scope) {
        (ObjectName::VmdSpecific(name), ObjectScope::VmdSpecific)
        | (ObjectName::AssociationSpecific(name), ObjectScope::AssociationSpecific) => Some(name),
        (
            ObjectName::DomainSpecific { domain_id, item_id },
            ObjectScope::DomainSpecific(domain),
        ) if domain_id == domain => Some(item_id),
        _ => None,
    }
}
pub(super) fn resource(resource: &'static str, limit: usize) -> ServiceError {
    ServiceError::ResourceLimitExceeded { resource, limit }
}
