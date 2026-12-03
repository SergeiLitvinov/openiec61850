//! Offline SCL engineering into a selected pre-materialized construction profile.
use super::{SclBuildError, SclBuildLimits, SclServerSelection, fixed_model_from_document};
use crate::fixed_model::StaticProcessError;
use alloc::string::String;
use openiec61850_scl::{
    generator::{GeneratorLimits, Language},
    model::DocumentKind,
    version::CompatibilityPolicy,
};

/// Explicit selection, identity and resource policy for one generated server model.
#[derive(Clone, Copy, Debug)]
pub struct StaticModelGeneration<'a> {
    /// Declared source document kind.
    pub kind: DocumentKind,
    /// Explicit edition compatibility policy.
    pub policy: CompatibilityPolicy,
    /// Selected IED/access point.
    pub selection: SclServerSelection<'a>,
    /// Vendor identity bytes.
    pub vendor: &'a [u8],
    /// Model identity bytes.
    pub model: &'a [u8],
    /// Revision identity bytes.
    pub revision: &'a [u8],
    /// Parsing/materialization bounds applied before generation.
    pub build_limits: SclBuildLimits,
    /// Rust or C ABI construction source.
    pub language: Language,
    /// One quota for the entire output artifact.
    pub output_limits: GeneratorLimits,
}
/// No partially materialized model/source is published on failure.
#[derive(Debug)]
pub enum StaticModelGenerationError {
    /// Checked SCL construction diagnostic, preserving its source span where available.
    Build(SclBuildError),
    /// Static construction profile or output quota rejection.
    Source(StaticProcessError),
}
impl core::fmt::Display for StaticModelGenerationError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Build(e) => e.fmt(f),
            Self::Source(e) => e.fmt(f),
        }
    }
}
impl core::error::Error for StaticModelGenerationError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        Some(match self {
            Self::Build(e) => e,
            Self::Source(e) => e,
        })
    }
}
/// Generate an offline server construction artifact from one selected SCL document.
/// Uses the same materialization and configuration path as the live SCL constructor;
/// resulting Rust/C construction never reparses XML. No file/network I/O or actuation.
/// Control behavior is not inferred from SCL declarations by this path. For explicit
/// application controls, configure fixed_model_from_document then generate_static_model_source.
/// Source-preserving SCL engineering declarations remain available through the SCL generator.
/// # Errors
/// Selected model construction, unsupported materialization/profile or aggregate output quota.
pub fn generate_static_model_from_document(
    input: &[u8],
    request: StaticModelGeneration<'_>,
) -> Result<String, StaticModelGenerationError> {
    let model = fixed_model_from_document(
        input,
        request.kind,
        request.policy,
        request.selection,
        request.vendor,
        request.model,
        request.revision,
        request.build_limits,
    )
    .map_err(StaticModelGenerationError::Build)?;
    model
        .generate_static_model_source(request.language, request.output_limits)
        .map_err(StaticModelGenerationError::Source)
}

#[cfg(test)]
mod tests {
    use super::*;
    use openiec61850_scl::version::SclEdition;
    fn request(language: Language) -> StaticModelGeneration<'static> {
        StaticModelGeneration {
            kind: DocumentKind::Icd,
            policy: CompatibilityPolicy::Exact(SclEdition::Edition2_0),
            selection: SclServerSelection {
                ied_name: "TestIED",
                access_point_name: "AP1",
            },
            vendor: b"v",
            model: b"m",
            revision: b"r",
            build_limits: SclBuildLimits::default(),
            language,
            output_limits: GeneratorLimits::default(),
        }
    }
    #[test]
    fn offline_bridge_matches_configured_model_export_and_preserves_failures() {
        let input = include_bytes!("../../../openiec61850-scl/tests/fixtures/v1/ed2_0.icd");
        for language in [Language::Rust, Language::C] {
            let config = request(language);
            let model = fixed_model_from_document(
                input,
                config.kind,
                config.policy,
                config.selection,
                config.vendor,
                config.model,
                config.revision,
                config.build_limits,
            )
            .unwrap();
            let expected = model
                .generate_static_model_source(language, config.output_limits)
                .unwrap();
            assert_eq!(
                expected,
                generate_static_model_from_document(input, config).unwrap()
            );
            assert!(matches!(
                generate_static_model_from_document(
                    input,
                    StaticModelGeneration {
                        output_limits: GeneratorLimits {
                            max_output_size: expected.len() - 1
                        },
                        ..config
                    }
                ),
                Err(StaticModelGenerationError::Source(
                    StaticProcessError::OutputLimit(_)
                ))
            ));
            assert!(matches!(
                generate_static_model_from_document(
                    input,
                    StaticModelGeneration {
                        selection: SclServerSelection {
                            ied_name: "missing",
                            access_point_name: "AP1"
                        },
                        ..config
                    }
                ),
                Err(StaticModelGenerationError::Build(_))
            ));
            assert!(matches!(
                generate_static_model_from_document(b"<SCL", config),
                Err(StaticModelGenerationError::Build(_))
            ));
        }
    }
}
