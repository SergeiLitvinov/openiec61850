//! Preserve original typed source diagnostics without translating peer implementations.
use super::{MALFORMED, OpenIec61850FrameSpan, OpenIec61850SclDataSetPlanResult, RESOURCE};
use openiec61850_scl::{SourceSpan, instance_model::InstanceErrorKind, model::ModelError};
use openiec61850_server::{
    fixed_model::{CallerDataSetPlanError, FixedModelError},
    scl_model::{SclBuildError, SclCallerDataSetPlanError, SclModelError},
};
fn result(code: u32, span: SourceSpan) -> OpenIec61850SclDataSetPlanResult {
    OpenIec61850SclDataSetPlanResult {
        diagnostic: code,
        source: OpenIec61850FrameSpan {
            offset: span.start,
            length: span.end.saturating_sub(span.start),
        },
        ..Default::default()
    }
}
pub(super) fn failure(
    error: &SclCallerDataSetPlanError,
) -> (i32, OpenIec61850SclDataSetPlanResult) {
    let zero = SourceSpan { start: 0, end: 0 };
    match error {
        SclCallerDataSetPlanError::Plan(CallerDataSetPlanError::Limits)
        | SclCallerDataSetPlanError::Build(SclBuildError::Model(SclModelError::Fixed(
            FixedModelError::ResourceLimit(_),
        ))) => (RESOURCE, result(14, zero)),
        SclCallerDataSetPlanError::Plan(_) => (MALFORMED, result(301, zero)),
        SclCallerDataSetPlanError::Build(SclBuildError::Reference { span, .. }) => {
            (MALFORMED, result(300, *span))
        }
        SclCallerDataSetPlanError::Build(SclBuildError::Model(_)) => (MALFORMED, result(300, zero)),
        SclCallerDataSetPlanError::Build(SclBuildError::Engineering(e)) => {
            if e.code == "SCL_LIMIT" {
                (RESOURCE, result(14, e.span))
            } else {
                (MALFORMED, result(300, e.span))
            }
        }
        SclCallerDataSetPlanError::Build(SclBuildError::Instance(e)) => match &e.kind {
            InstanceErrorKind::Runtime(e) => {
                let (status, original) = crate::scl_runtime::failure(e);
                (
                    status,
                    OpenIec61850SclDataSetPlanResult {
                        diagnostic: original.diagnostic,
                        source: original.source,
                        ..Default::default()
                    },
                )
            }
            InstanceErrorKind::Types(e) => {
                let (status, original) = crate::scl_types::failure(e);
                (
                    status,
                    OpenIec61850SclDataSetPlanResult {
                        diagnostic: original.diagnostic,
                        source: original.source,
                        ..Default::default()
                    },
                )
            }
            InstanceErrorKind::Model(model_error) => match model_error.as_ref() {
                ModelError::Validation(e) => {
                    let original = crate::scl::error_result(e);
                    (
                        crate::scl::validation_status(e),
                        result(
                            original.diagnostic,
                            SourceSpan {
                                start: original.diagnostic_start,
                                end: original.diagnostic_end,
                            },
                        ),
                    )
                }
                ModelError::Namespace(cause) => namespace(cause, e.span),
                ModelError::InconsistentDocument => (MALFORMED, result(300, e.span)),
            },
            InstanceErrorKind::Namespace(cause) => namespace(cause, e.span),
            InstanceErrorKind::ResourceLimit(..) => (RESOURCE, result(14, e.span)),
            InstanceErrorKind::UnsupportedValue(_) => (MALFORMED, result(211, e.span)),
            _ => (MALFORMED, result(300, e.span)),
        },
    }
}
fn namespace(
    error: &openiec61850_scl::namespace::NamespaceError,
    span: SourceSpan,
) -> (i32, OpenIec61850SclDataSetPlanResult) {
    if crate::scl::namespace_is_resource_limit(error) {
        (RESOURCE, result(14, span))
    } else {
        (MALFORMED, result(2, span))
    }
}
