//! Explicit file-service limits; storage remains supplied by the application.
use super::{
    FixedMmsModel, FixedModelError, GeneratorLimits, Language, Source, StaticProcessError,
};
use crate::files::{FileService, FileServiceLimits, FileStore};
use alloc::boxed::Box;
use alloc::string::String;

/// Initial file-service quotas, independent of storage implementation and file contents.
#[derive(Clone, Copy, Debug)]
pub struct StaticFileService {
    /// Explicit bounded service quotas. See `validate_static_file_service`.
    pub limits: FileServiceLimits,
}

/// Additive static profile retaining both service quotas and protected Directory scanning.
/// The original StaticFileService remains compatible and uses the default scan quota.
#[derive(Clone, Copy, Debug)]
pub struct StaticFileServiceProfile {
    /// Existing service quotas.
    pub service: StaticFileService,
    /// Candidate scan quota, greater than page size and at most 1_048_576.
    pub directory_scan_entries: usize,
}

impl FixedMmsModel {
    /// Validate all profile fields before storage ownership transfers.
    /// # Errors
    /// Invalid descriptor budget/quotas or an already attached service.
    pub fn validate_static_file_service_profile(
        &self,
        row: StaticFileServiceProfile,
        budget: usize,
    ) -> Result<(), FixedModelError> {
        if core::mem::size_of::<StaticFileServiceProfile>() > budget {
            return Err(FixedModelError::ResourceLimit("static file profile budget"));
        }
        self.validate_static_file_service(row.service, budget)?;
        if row.directory_scan_entries <= row.service.limits.directory_entries
            || row.directory_scan_entries > 1_048_576
        {
            return Err(FixedModelError::ResourceLimit(
                "static directory scan quota",
            ));
        }
        Ok(())
    }

    /// Install a complete quota profile with caller-supplied storage before serving.
    /// Ownership transfers on call even on failure; preflight to retain the store.
    /// No storage methods or callbacks run; failed admission preserves model state.
    /// # Errors
    /// Invalid profile or already attached service.
    pub fn apply_static_file_service_profile(
        &mut self,
        row: StaticFileServiceProfile,
        store: Box<dyn FileStore>,
        budget: usize,
    ) -> Result<(), FixedModelError> {
        self.validate_static_file_service_profile(row, budget)?;
        let mut service = FileService::new(store, row.service.limits)
            .map_err(|_| FixedModelError::InvalidComponentSchema)?;
        service
            .set_directory_scan_entries(row.directory_scan_entries)
            .map_err(|_| FixedModelError::InvalidComponentSchema)?;
        self.files = Some(service);
        Ok(())
    }

    /// Export a complete static quota profile, including nondefault scan admission.
    /// File contents, callbacks, handles and pending uploads are never exported.
    /// # Errors
    /// Quotas outside the static profile or output size limit.
    pub fn generate_static_file_service_profile_source(
        &self,
        language: Language,
        limits: GeneratorLimits,
    ) -> Result<String, StaticProcessError> {
        let mut source = Source {
            text: String::new(),
            limit: limits.max_output_size,
        };
        source.push(match language {
            Language::Rust => "// Generated file-service profile; supply storage explicitly.\nuse openiec61850_server::{fixed_model::{StaticFileService, StaticFileServiceProfile}, files::FileServiceLimits};\npub static STATIC_FILE_SERVICE_PROFILE: &[StaticFileServiceProfile] = &[\n",
            Language::C => "/* Generated file-service profile; no storage/content/handles. */\n#include \"openiec61850.h\"\nstatic const OpenIec61850StaticFileServiceProfile openiec61850_static_file_service_profile[] = {\n",
        })?;
        if let Some(service) = &self.files {
            let l = service.limits();
            validate_limits(l)?;
            let scan = service.directory_scan_entries();
            match language {
                Language::Rust => source.line(format_args!("StaticFileServiceProfile {{ service: StaticFileService {{ limits: FileServiceLimits {{ handles: {}, handles_per_association: {}, snapshot_bytes: {}, file_bytes: {}, chunk_bytes: {}, directory_entries: {} }} }}, directory_scan_entries: {} }},", l.handles, l.handles_per_association, l.snapshot_bytes, l.file_bytes, l.chunk_bytes, l.directory_entries, scan))?,
                Language::C => source.line(format_args!("{{ {{ {}, {}, {}, {}, {}, {} }}, {} }},", l.handles, l.handles_per_association, l.snapshot_bytes, l.file_bytes, l.chunk_bytes, l.directory_entries, scan))?,
            }
        } else if language == Language::C {
            source.push("{ { 0, 0, 0, 0, 0, 0 }, 0 },\n")?;
        }
        source.push(match language {
            Language::Rust => "];\n",
            Language::C => "};\n",
        })?;
        let timeout = self
            .file_upload_timeout_ms()
            .unwrap_or(crate::files::DEFAULT_UPLOAD_TIMEOUT_MS);
        match language {
            Language::Rust => source.line(format_args!(
                "pub const STATIC_FILE_UPLOAD_TIMEOUT_MS: u64 = {timeout};"
            ))?,
            Language::C => source.line(format_args!(
                "static const uint64_t openiec61850_static_file_upload_timeout_ms = UINT64_C({timeout});"
            ))?,
        }
        if language == Language::C {
            source.line(format_args!(
                "static const size_t openiec61850_static_file_service_profile_count = {};",
                usize::from(self.files.is_some())
            ))?;
        }
        Ok(source.text)
    }

    /// Preflight before transferring application storage. Existing services are never replaced.
    /// No storage methods, callbacks, I/O or service records are invoked.
    /// # Errors
    /// Budget outside 1..8 MiB/too small, an existing service or invalid quota profile.
    pub fn validate_static_file_service(
        &self,
        row: StaticFileService,
        budget: usize,
    ) -> Result<(), FixedModelError> {
        if !(1..=8 * 1024 * 1024).contains(&budget)
            || core::mem::size_of::<StaticFileService>() > budget
        {
            return Err(FixedModelError::ResourceLimit("static file service budget"));
        }
        validate_limits(row.limits)?;
        if self.files.is_some() {
            return Err(FixedModelError::DuplicateVariable);
        }
        Ok(())
    }

    /// Export optional file-service quotas with an explicit external storage binding.
    /// File contents, storage implementation, handles, read cursors and pending uploads
    /// are excluded. Generation never calls storage methods or performs I/O.
    /// # Errors
    /// Limits outside the bounded static profile or source output quota.
    pub fn generate_static_file_service_source(
        &self,
        language: Language,
        limits: GeneratorLimits,
    ) -> Result<String, StaticProcessError> {
        let mut source = Source {
            text: String::new(),
            limit: limits.max_output_size,
        };
        source.push(match language {
            Language::Rust => "// Generated file-service limits; supply application storage explicitly.\nuse openiec61850_server::{fixed_model::StaticFileService, files::FileServiceLimits};\npub static STATIC_FILE_SERVICE: &[StaticFileService] = &[\n",
            Language::C => "/* Generated file-service limits; no storage/content/handles. */\n#include \"openiec61850.h\"\nstatic const OpenIec61850StaticFileService openiec61850_static_file_service[] = {\n",
        })?;
        if let Some(service) = &self.files {
            // Current static rows contain page limits, but no independent scan quota.
            // Never silently reset a nondefault admission policy on artifact replay.
            if service.directory_scan_entries() != crate::files::DEFAULT_DIRECTORY_SCAN_ENTRIES
                || service.upload_timeout_ms() != crate::files::DEFAULT_UPLOAD_TIMEOUT_MS
            {
                return Err(FixedModelError::InvalidComponentSchema.into());
            }
            let l = service.limits();
            validate_limits(l)?;
            match language {
                Language::Rust => source.line(format_args!("StaticFileService {{ limits: FileServiceLimits {{ handles: {}, handles_per_association: {}, snapshot_bytes: {}, file_bytes: {}, chunk_bytes: {}, directory_entries: {} }} }},", l.handles,l.handles_per_association,l.snapshot_bytes,l.file_bytes,l.chunk_bytes,l.directory_entries))?,
                Language::C => source.line(format_args!("{{ {}, {}, {}, {}, {}, {} }},",l.handles,l.handles_per_association,l.snapshot_bytes,l.file_bytes,l.chunk_bytes,l.directory_entries))?,
            }
        } else if language == Language::C {
            source.push("{ 0, 0, 0, 0, 0, 0 },\n")?;
        }
        source.push(match language {
            Language::Rust => "];\n",
            Language::C => "};\n",
        })?;
        if language == Language::C {
            source.line(format_args!(
                "static const size_t openiec61850_static_file_service_count = {};",
                usize::from(self.files.is_some())
            ))?;
        }
        Ok(source.text)
    }

    /// Install a fresh service before serving, with an explicit owned application store.
    /// Store ownership transfers on call (including failure); preflight first to retain it.
    /// Failed installation preserves the old service, open handles and pending uploads.
    /// Initialization does not invoke the store; heap-backed handles start empty.
    /// # Errors
    /// Rejected configuration, descriptor budget or existing service.
    pub fn apply_static_file_service(
        &mut self,
        row: StaticFileService,
        store: Box<dyn FileStore>,
        budget: usize,
    ) -> Result<(), FixedModelError> {
        self.validate_static_file_service(row, budget)?;
        let service = FileService::new(store, row.limits)
            .map_err(|_| FixedModelError::InvalidComponentSchema)?;
        self.files = Some(service);
        Ok(())
    }
}

fn validate_limits(l: FileServiceLimits) -> Result<(), FixedModelError> {
    if l.handles == 0
        || l.handles_per_association == 0
        || l.file_bytes == 0
        || l.snapshot_bytes < l.file_bytes
        || l.chunk_bytes == 0
        || l.directory_entries == 0
        || l.handles_per_association > l.handles
    {
        return Err(FixedModelError::InvalidComponentSchema);
    }
    if l.handles > 1024
        || l.file_bytes > 16 * 1024 * 1024
        || l.snapshot_bytes > 64 * 1024 * 1024
        || l.chunk_bytes > 65500
        || l.directory_entries > 4096
    {
        return Err(FixedModelError::ResourceLimit("static file service limits"));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
