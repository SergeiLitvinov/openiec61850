//! Server-model construction from one immutable native engineering graph.
use super::{ARGUMENT, MALFORMED, OpenIec61850SclEngineering, boundary, region, separate, view};
use crate::{OPENIEC61850_STATUS_INVALID_STATE, OpenIec61850Bytes, OpenIec61850Model};
use openiec61850_server::{
    fixed_model::FixedMmsModel,
    scl_model::{PreparedSclModel, SclBuildLimits, SclServerSelection},
};
use std::sync::Arc;

/// Internal historical source identity, including the selected model within a multi-IED graph.
pub(crate) struct EngineeringModelOrigin {
    pub graph: Arc<()>,
    pub ied: String,
    pub access_point: String,
}

/// Explicit server selection within the supplied graph. No alternative IED/AP is guessed.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850SclEngineeringModelSelection {
    /// UTF-8 IED name, 1..129 bytes, copied during construction.
    pub ied: OpenIec61850Bytes,
    /// UTF-8 access-point name, 1..129 bytes, copied during construction.
    pub access_point: OpenIec61850Bytes,
}
pub(crate) unsafe fn prepare_model<T>(
    graph: *const OpenIec61850SclEngineering,
    selection: OpenIec61850SclEngineeringModelSelection,
    out: *const T,
) -> Result<(FixedMmsModel, EngineeringModelOrigin), i32> {
    let regions = [
        region(graph, 1).ok_or(ARGUMENT)?,
        region(selection.ied.data, selection.ied.length).ok_or(ARGUMENT)?,
        region(selection.access_point.data, selection.access_point.length).ok_or(ARGUMENT)?,
        region(out, 1).ok_or(ARGUMENT)?,
    ];
    if !separate(&regions) || selection.ied.length == 0 || selection.access_point.length == 0 {
        return Err(ARGUMENT);
    }
    let graph = unsafe { view(graph)? };
    let ied = unsafe { crate::application::text(selection.ied, 129)? };
    let ap = unsafe { crate::application::text(selection.access_point, 129)? };
    let prepared = graph.prepared_model.get_or_init(|| {
        PreparedSclModel::prepare(&graph.document, SclBuildLimits::default()).map_err(|_| MALFORMED)
    });
    let prepared = prepared.as_ref().map_err(|status| *status)?;
    let model = prepared
        .build_indexed(
            &graph.document,
            &graph.access_points,
            SclServerSelection {
                ied_name: &ied,
                access_point_name: &ap,
            },
            b"openiec61850",
            b"C application",
            env!("CARGO_PKG_VERSION").as_bytes(),
        )
        .map_err(|_| MALFORMED)?;
    Ok((
        model,
        EngineeringModelOrigin {
            graph: graph.origin.clone(),
            ied,
            access_point: ap,
        },
    ))
}
/// Explicitly prepare/cache the original strict hierarchy/types/instances for this immutable
/// graph and the default native model profile. Model/server/caller-plan constructors also do
/// this lazily. Deterministic preparation failure is retained for this unchanged graph/profile.
/// No model, process/service state, listener, callback or target authority is created. Allocates
/// offline; graph destruction releases the cache. Input binding/hierarchy inspection profiles
/// keep their independent limits/validation and do not use this full-instance cache.
/// # Safety
/// Original live immutable graph, serialized against destruction. Concurrent immutable users
/// may share preparation; no callbacks/reentry are performed during cache initialization.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_engineering_prepare_model(
    graph: *const OpenIec61850SclEngineering,
) -> i32 {
    boundary(|| {
        let graph = unsafe { view(graph)? };
        graph
            .prepared_model
            .get_or_init(|| {
                PreparedSclModel::prepare(&graph.document, SclBuildLimits::default())
                    .map_err(|_| MALFORMED)
            })
            .as_ref()
            .map(|_| ())
            .map_err(|status| *status)
    })
}
/// Construct a live MMS model from the exact immutable graph's declarations and original
/// type/instance source, using default model-generation quotas. No listener or subscription.
/// The graph and selection spans may be released after success; only copied model state and
/// a small graph-origin token are retained. Strict type/instance preparation is shared by
/// repeated constructions from this graph; each construction has independent live state.
/// Failure preserves out. This allocates; it is not the caller-memory/no-heap constructor.
/// # Safety
/// Live graph, readable selection spans and aligned writable out, all mutually disjoint.
/// No concurrent destruction; do not overwrite a live model handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_engineering_model_create(
    graph: *const OpenIec61850SclEngineering,
    selection: OpenIec61850SclEngineeringModelSelection,
    out: *mut *mut OpenIec61850Model,
) -> i32 {
    boundary(|| {
        let (model, origin) = unsafe { prepare_model(graph, selection, out)? };
        unsafe {
            out.write(Box::into_raw(Box::new(OpenIec61850Model {
                origin: Some(origin),
                model,
                result: Vec::new(),
            })));
        };
        Ok(())
    })
}
/// Check historical graph-instance provenance. Identical XML parsed again is foreign;
/// legacy XML/static model constructors have no graph token. No live configuration claim.
/// # Safety
/// Live immutable model and graph handles, disjoint, with no concurrent mutation/destruction.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_model_check_engineering(
    model: *const OpenIec61850Model,
    graph: *const OpenIec61850SclEngineering,
) -> i32 {
    boundary(|| {
        let regions = [
            region(model, 1).ok_or(ARGUMENT)?,
            region(graph, 1).ok_or(ARGUMENT)?,
        ];
        if !separate(&regions) {
            return Err(ARGUMENT);
        }
        let graph = unsafe { view(graph)? };
        let model = unsafe { &*model };
        if model
            .origin
            .as_ref()
            .is_some_and(|origin| Arc::ptr_eq(&origin.graph, &graph.origin))
        {
            Ok(())
        } else {
            Err(OPENIEC61850_STATUS_INVALID_STATE)
        }
    })
}
