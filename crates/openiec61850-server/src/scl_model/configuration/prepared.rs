//! Immutable content-bound hierarchy/template/instance preparation, with fresh live models.
use super::{
    AccessPointIndex, EngineeringDocument, FixedMmsModel, SclBuildError, SclBuildLimits,
    SclServerSelection, SourceSpan, build_with_instances, instance_model,
};
use alloc::{borrow::ToOwned, vec::Vec};
use openiec61850_scl::{model::DocumentKind, version::CompatibilityPolicy};

/// Reusable strict preparation for model construction. Retains original source identity,
/// checked hierarchy/templates/instance overrides and the exact construction limits.
/// Live model values, services, permissions and session state are never cached/shared.
/// Preparation allocates offline; this is not the caller-memory target initializer.
pub struct PreparedSclModel {
    source: Vec<u8>,
    kind: DocumentKind,
    policy: CompatibilityPolicy,
    instances: instance_model::InstanceModel,
    limits: SclBuildLimits,
}
impl PreparedSclModel {
    /// Run the shared strict hierarchy/type/instance generator once. Graph engineering
    /// admission has already occurred; runtime/type/instance quotas are applied here.
    /// No selected model, listener, callback or application authority is created.
    /// # Errors
    /// The original generator's typed source/limit error; no partial preparation escapes.
    pub fn prepare(
        graph: &EngineeringDocument,
        limits: SclBuildLimits,
    ) -> Result<Self, SclBuildError> {
        let instances = instance_model::generate(
            graph.original(),
            graph.kind,
            graph.compatibility_policy(),
            limits.runtime,
            limits.types,
            limits.instances,
        )
        .map_err(SclBuildError::Instance)?;
        Ok(Self {
            source: graph.original().to_vec(),
            kind: graph.kind,
            policy: graph.compatibility_policy(),
            instances,
            limits,
        })
    }
    /// Build a fresh independent selected model without re-parsing templates or instances.
    /// The graph must retain identical original bytes/kind/policy. Its coherent engineering
    /// declarations are still resolved for each build, with the captured model limits.
    /// Public graph edits require the same source/instance coherence as the one-shot builder.
    /// No source authenticity, normative acceptance or target/live admission is implied.
    /// # Errors
    /// Source/profile mismatch or ordinary selected-model/configuration/reference refusal.
    pub fn build(
        &self,
        graph: &EngineeringDocument,
        selection: SclServerSelection<'_>,
        vendor: &[u8],
        model: &[u8],
        revision: &[u8],
    ) -> Result<FixedMmsModel, SclBuildError> {
        self.build_inner(graph, selection, vendor, model, revision, None)
    }

    /// Build using an existing index from this unchanged engineering graph.
    /// Live values and service state are constructed independently for each call.
    ///
    /// # Errors
    /// Source/profile mismatch or selected-model/configuration/reference refusal.
    pub fn build_indexed(
        &self,
        graph: &EngineeringDocument,
        index: &AccessPointIndex,
        selection: SclServerSelection<'_>,
        vendor: &[u8],
        model: &[u8],
        revision: &[u8],
    ) -> Result<FixedMmsModel, SclBuildError> {
        self.build_inner(graph, selection, vendor, model, revision, Some(index))
    }

    fn build_inner(
        &self,
        graph: &EngineeringDocument,
        selection: SclServerSelection<'_>,
        vendor: &[u8],
        model: &[u8],
        revision: &[u8],
        index: Option<&AccessPointIndex>,
    ) -> Result<FixedMmsModel, SclBuildError> {
        if self.source != graph.original()
            || self.kind != graph.kind
            || self.policy != graph.compatibility_policy()
        {
            return Err(SclBuildError::Reference {
                span: SourceSpan { start: 0, end: 0 },
                detail: "prepared SCL source/profile mismatch".to_owned(),
            });
        }
        build_with_instances(
            graph,
            &self.instances,
            selection,
            vendor,
            model,
            revision,
            &self.limits,
            index,
            None,
        )
    }
}
