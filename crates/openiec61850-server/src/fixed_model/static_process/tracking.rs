//! Empty service completion tracking; no record or association replay.
use super::{
    FixedMmsModel, FixedModelError, GeneratorLimits, Language, Source, StaticProcessError,
};
use crate::service_tracking::ServiceTrackingLimits;
use alloc::string::String;
/// Optional initial tracking configuration. At most one row.
#[derive(Clone, Copy, Debug)]
pub struct StaticServiceTracking {
    /// Nonzero bounds: at most 4096 records, 1024 reference bytes and 1024 query records.
    pub limits: ServiceTrackingLimits,
}
fn validate(limits: ServiceTrackingLimits) -> Result<(), FixedModelError> {
    if limits.max_records == 0
        || limits.max_object_reference_octets == 0
        || limits.max_query_records == 0
    {
        return Err(FixedModelError::InvalidComponentSchema);
    }
    if limits.max_records > 4096
        || limits.max_object_reference_octets > 1024
        || limits.max_query_records > 1024
    {
        return Err(FixedModelError::ResourceLimit(
            "static service tracking limits",
        ));
    }
    Ok(())
}
impl FixedMmsModel {
    /// Install one fresh empty tracker before serving; an empty batch preserves configuration.
    /// Duplicate/rejected installation preserves prior history, sequences and failure counters.
    /// No callbacks, I/O or service records; storage is heap-backed.
    /// # Errors
    /// More than one row, existing tracker, invalid profile or descriptor budget outside 1..8 MiB.
    pub fn apply_static_service_tracking(
        &mut self,
        rows: &[StaticServiceTracking],
        budget: usize,
    ) -> Result<(), FixedModelError> {
        if !(1..=8 * 1024 * 1024).contains(&budget)
            || rows.len() > 1
            || core::mem::size_of_val(rows) > budget
        {
            return Err(FixedModelError::ResourceLimit("static service tracking"));
        }
        if let Some(row) = rows.first() {
            validate(row.limits)?;
            if self.tracking.is_some() {
                return Err(FixedModelError::DuplicateVariable);
            }
            self.enable_service_tracking(row.limits)
                .map_err(|_| FixedModelError::InvalidComponentSchema)?;
        }
        Ok(())
    }
    /// Export optional tracking limits only. Records, timestamps, sequences, dropped records,
    /// associations and failure counters are excluded; loading starts a fresh empty tracker.
    /// # Errors
    /// Limits outside the static profile or source output quota.
    pub fn generate_static_service_tracking_source(
        &self,
        language: Language,
        limits: GeneratorLimits,
    ) -> Result<String, StaticProcessError> {
        let mut source = Source {
            text: String::new(),
            limit: limits.max_output_size,
        };
        source.push(match language {Language::Rust=>"// Generated empty service tracking; no history/counters.\nuse openiec61850_server::{fixed_model::StaticServiceTracking, service_tracking::ServiceTrackingLimits};\npub static STATIC_SERVICE_TRACKING: &[StaticServiceTracking] = &[\n",Language::C=>"/* Generated empty service tracking; no history/counters. */\n#include \"openiec61850.h\"\nstatic const OpenIec61850StaticServiceTracking openiec61850_static_service_tracking[] = {\n"})?;
        if let Some(tracker) = &self.tracking {
            let l = tracker.limits();
            validate(l)?;
            match language {
                Language::Rust=>source.line(format_args!("StaticServiceTracking {{ limits: ServiceTrackingLimits {{ max_records: {}, max_object_reference_octets: {}, max_query_records: {} }} }},",l.max_records,l.max_object_reference_octets,l.max_query_records))?,
                Language::C=>source.line(format_args!("{{ {}, {}, {} }},",l.max_records,l.max_object_reference_octets,l.max_query_records))?,
            }
        } else if language == Language::C {
            source.push("{ 0, 0, 0 },\n")?;
        }
        source.push(match language {
            Language::Rust => "];\n",
            Language::C => "};\n",
        })?;
        if language == Language::C {
            source.line(format_args!(
                "static const size_t openiec61850_static_service_tracking_count = {};",
                usize::from(self.tracking.is_some())
            ))?;
        }
        Ok(source.text)
    }
}
#[cfg(test)]
mod tests;
