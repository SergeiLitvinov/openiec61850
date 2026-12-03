//! Shared native original graph/type/path resolution; no application XML resolver or CDC guesses.
use super::{
    EngineeringWork, Map, Retired, SclMulticastSchemaSource, SclPhysicalDefinition,
    SclPhysicalError, SclPhysicalLimits, SclPhysicalMapping, SclPhysicalRoleProvenance,
    SclPhysicalSpec, Shared, SourceSpan, Vec,
};
use alloc::{collections::BTreeMap, format};
use core::fmt::Write;
use openiec61850_scl::{
    engineering::inspection::{
        InspectionDocument, InspectionGraphLimits, InspectionTypeLimits, InspectionTypeView,
        ObjRefProfile, ObjRefRequest, ObjRefState,
    },
    engineering::{Fcda, InputArrayLocation as Location, PublisherBinding},
    type_model::{TypeInspectionLimits, TypeInspectionProfile, TypeProfile},
};

// Fixed native ObjRef grammar: <=64 components / 4096 lexical bytes, no array expansion.
const QUERY_BYTES: usize = 16 * 1024;
const QUERY_RECORDS: usize = 256;
#[allow(
    clippy::too_many_lines,
    reason = "one shared-work original graph/type/role transaction publishes no partial owner"
)]
pub(super) fn prepare(
    source: &SclMulticastSchemaSource,
    specs: &[SclPhysicalSpec],
    limits: SclPhysicalLimits,
    work: &mut EngineeringWork<'_>,
) -> Result<SclPhysicalMapping, SclPhysicalError> {
    prepare_parameters(source, specs, &[], limits, work)
}
#[allow(
    clippy::too_many_lines,
    reason = "one atomic original-source mapping and numeric parameter transaction"
)]
pub(super) fn prepare_parameters(
    source: &SclMulticastSchemaSource,
    specs: &[SclPhysicalSpec],
    parameters: &[super::SclPhysicalParameter<'_>],
    limits: SclPhysicalLimits,
    work: &mut EngineeringWork<'_>,
) -> Result<SclPhysicalMapping, SclPhysicalError> {
    prepare_sources(source, specs, parameters, &[], limits, work)
}
#[allow(
    clippy::too_many_lines,
    reason = "one original-source mapping transaction shares all parameter paths, budgets and owner publication"
)]
pub(super) fn prepare_sources(
    source: &SclMulticastSchemaSource,
    specs: &[SclPhysicalSpec],
    parameters: &[super::SclPhysicalParameter<'_>],
    paths: &[super::SclPhysicalPathParameter<'_>],
    limits: SclPhysicalLimits,
    work: &mut EngineeringWork<'_>,
) -> Result<SclPhysicalMapping, SclPhysicalError> {
    if !source.is_current() {
        return Err(SclPhysicalError::Retired);
    }
    if limits.max_measurements == 0
        || limits.max_bytes == 0
        || limits.max_work_units == 0
        || specs.is_empty()
    {
        return Err(SclPhysicalError::Argument("physical mapping bounds/rows"));
    }
    if specs.len() > limits.max_measurements
        || specs
            .len()
            .saturating_mul(core::mem::size_of::<SclPhysicalDefinition>())
            > limits.max_bytes
    {
        return Err(SclPhysicalError::Limit);
    }
    let document = source.document();
    if parameters.len().saturating_add(paths.len()) > specs.len().saturating_mul(3) {
        return Err(SclPhysicalError::Limit);
    }
    let mut parameter_bytes = parameters
        .len()
        .saturating_add(paths.len())
        .saturating_mul(core::mem::size_of::<super::SclPhysicalParameterProvenance>());
    for path in paths {
        work.checkpoint(SourceSpan { start: 0, end: 0 }, 1)?;
        if path.reference.len() > 4096 {
            return Err(SclPhysicalError::Limit);
        }
        parameter_bytes = parameter_bytes
            .saturating_add(core::mem::size_of::<super::SclPhysicalPathProvenance>())
            .saturating_add(path.reference.len());
    }
    let types = TypeInspectionLimits {
        types: openiec61850_scl::type_model::TypeModelLimits::default(),
        max_diagnostics: 4096,
        max_work: 128 * 1024 * 1024,
    };
    let original = InspectionDocument::parse_with_work(
        document.original(),
        Some(document.compatibility_policy()),
        TypeInspectionProfile::SclNamespace,
        InspectionGraphLimits {
            types,
            max_nodes: document.nodes.len(),
            max_retained_bytes: limits.max_bytes,
        },
        work,
    )?;
    if original.node_count() != document.nodes.len() {
        return Err(SclPhysicalError::Argument(
            "original graph topology differs",
        ));
    }
    for (index, node) in document.nodes.iter().enumerate() {
        work.checkpoint(node.opening, 1)?;
        let original_node = original.node(
            original
                .node_id(index)
                .ok_or(SclPhysicalError::Argument("original graph node"))?,
        )?;
        work.checkpoint(
            node.opening,
            node.children.len().saturating_add(node.namespace.len()),
        )?;
        if original_node.opening != node.opening
            || original_node.name != node.name
            || original_node.opaque != node.opaque
            || original_node.namespace != node.namespace
            || original_node.span != node.span
            || original_node.parent != node.parent
            || original_node.children != node.children
            || original_node.attributes.len() != node.attributes.len()
        {
            return Err(SclPhysicalError::Argument(
                "original graph coordinates differ",
            ));
        }
        for (actual, expected) in node.attributes.iter().zip(&original_node.attributes) {
            work.checkpoint(
                node.opening,
                actual
                    .name
                    .len()
                    .saturating_add(actual.namespace.len())
                    .saturating_add(actual.value.len())
                    .saturating_add(expected.value.len()),
            )?;
            if actual.name != expected.name
                || actual.namespace != expected.namespace
                || actual.value != expected.value
            {
                return Err(SclPhysicalError::Argument(
                    "original source attributes differ",
                ));
            }
        }
    }
    // One bounded scalar reference has <=64 components/4096 bytes. Reserve common native
    // query scratch plus all definition/cache rows before admitting prepared declaration storage.
    let rows_bytes = specs
        .len()
        .saturating_mul(core::mem::size_of::<SclPhysicalDefinition>());
    let cache_bytes = specs.len().saturating_mul(3).saturating_mul(
        core::mem::size_of::<SclPhysicalRoleProvenance>() + core::mem::size_of::<usize>(),
    );
    let reserved = original
        .retained_bytes()
        .saturating_add(parameter_bytes)
        .saturating_add(rows_bytes)
        .saturating_add(cache_bytes)
        .saturating_add(QUERY_BYTES);
    let type_bytes = limits
        .max_bytes
        .checked_sub(reserved)
        .filter(|bytes| *bytes != 0)
        .ok_or(SclPhysicalError::Limit)?;
    let prepared = original.prepare_types_with_work(
        InspectionTypeLimits {
            types,
            declarations: TypeProfile::Supported,
            max_retained_bytes: type_bytes,
            max_query_records: QUERY_RECORDS,
            max_query_bytes: QUERY_BYTES,
        },
        work,
    )?;
    let mut cached = BTreeMap::new();
    let mut definitions = Vec::new();
    for (index, spec) in specs.iter().enumerate() {
        work.checkpoint(
            SourceSpan { start: 0, end: 0 },
            core::mem::size_of::<SclPhysicalDefinition>(),
        )?;
        spec.mapping
            .validate()
            .map_err(|_| SclPhysicalError::Argument("physical mapping metadata"))?;
        spec.policy
            .validate()
            .map_err(|_| SclPhysicalError::Argument("physical applicability policy"))?;
        let roles = [Some(&spec.value), spec.quality.as_ref(), spec.utc.as_ref()];
        for (position, role) in roles.iter().enumerate() {
            let Some(role) = role else {
                continue;
            };
            if !Shared::ptr_eq(&source.prepared, &role.source) {
                return Err(SclPhysicalError::ForeignRole);
            }
            if roles[..position]
                .iter()
                .flatten()
                .any(|prior| prior.row == role.row)
            {
                return Err(SclPhysicalError::Conflict(index));
            }
            let input = &source.prepared.plan.inputs()[role.row].input;
            let kind = input.basic_type.as_deref().unwrap_or("");
            let supported = match position {
                0 => matches!(
                    kind,
                    "INT8"
                        | "INT16"
                        | "INT24"
                        | "INT32"
                        | "INT64"
                        | "INT8U"
                        | "INT16U"
                        | "INT24U"
                        | "INT32U"
                        | "INT64U"
                        | "FLOAT32"
                        | "FLOAT64"
                ),
                1 => kind == "Quality",
                _ => kind == "Timestamp",
            };
            if !supported {
                return Err(SclPhysicalError::Unsupported(
                    document.inputs[input.input].node,
                ));
            }
            if !cached.contains_key(&role.row) {
                let bytes = specs
                    .len()
                    .saturating_mul(core::mem::size_of::<SclPhysicalDefinition>())
                    .saturating_add(parameter_bytes)
                    .saturating_add(cached.len().saturating_add(1).saturating_mul(
                        core::mem::size_of::<SclPhysicalRoleProvenance>()
                            + core::mem::size_of::<usize>(),
                    ));
                if bytes > limits.max_bytes {
                    return Err(SclPhysicalError::Limit);
                }
                let proof = resolve(source, role.row, prepared.view(), &original, work)?;
                cached.insert(role.row, proof);
            }
        }
        let value = *cached
            .get(&spec.value.row)
            .ok_or(SclPhysicalError::Argument("missing numeric provenance"))?;
        let quality = spec
            .quality
            .as_ref()
            .and_then(|role| cached.get(&role.row))
            .copied();
        let utc = spec
            .utc
            .as_ref()
            .and_then(|role| cached.get(&role.row))
            .copied();
        definitions.push(SclPhysicalDefinition {
            value,
            quality,
            utc,
            mapping: spec.mapping,
            policy: spec.policy,
        });
    }
    let mut parameters = super::parameters::apply(
        parameters,
        &mut definitions,
        &original,
        prepared.view(),
        work,
    )?;
    let parameter_paths = super::paths::apply(
        paths,
        &mut definitions,
        &mut parameters,
        &original,
        prepared.view(),
        work,
    )?;
    work.checkpoint(SourceSpan { start: 0, end: 0 }, 1)?;
    if !source.is_current() {
        return Err(SclPhysicalError::Retired);
    }
    Ok(SclPhysicalMapping {
        data: Shared::new(Map {
            source: source.prepared.clone(),
            definitions,
            parameters,
            parameter_paths,
            retired: Retired::new(),
            limits,
        }),
    })
}
#[allow(
    clippy::too_many_lines,
    reason = "one ordered source/path proof preserves original identities and qualified failure"
)]
fn resolve(
    source: &SclMulticastSchemaSource,
    row: usize,
    view: InspectionTypeView<'_>,
    original: &InspectionDocument,
    work: &mut EngineeringWork<'_>,
) -> Result<SclPhysicalRoleProvenance, SclPhysicalError> {
    let source = &source.prepared;
    let document = &source.document;
    let binding = &source.plan.inputs()[row];
    let input = &binding.input;
    let external = &document.inputs[input.input];
    let ext_ref = external.node;
    let graph_ext_ref = &document.nodes[ext_ref];
    let original_ext_ref = original
        .node_id(ext_ref)
        .ok_or(SclPhysicalError::Conflict(ext_ref))?;
    let original_ext_ref = original.node(original_ext_ref)?;
    work.checkpoint(
        graph_ext_ref.opening,
        graph_ext_ref
            .opening
            .end
            .saturating_sub(graph_ext_ref.opening.start),
    )?;
    let text = |key| {
        original_ext_ref
            .attribute(key)
            .filter(|value| !value.is_empty())
    };
    let logical_node = original_ext_ref.attribute("lnClass").map(|class| {
        format!(
            "{}{}{}",
            original_ext_ref.attribute("prefix").unwrap_or(""),
            class,
            original_ext_ref.attribute("lnInst").unwrap_or("")
        )
    });
    if external.ied.as_deref() != text("iedName")
        || external.logical_device.as_deref() != text("ldInst")
        || external.logical_node != logical_node
        || external.data_object.as_deref() != text("doName")
        || external.data_attribute.as_deref() != text("daName")
        || external.service_type.as_deref() != text("serviceType")
        || external.internal_address.as_deref() != text("intAddr")
    {
        return Err(SclPhysicalError::Conflict(ext_ref));
    }
    if input.array_count != 0 && binding.array_index.is_none() {
        return Err(SclPhysicalError::Unsupported(ext_ref));
    }
    let set = &document.data_sets[binding.data_set];
    let member = &set.members[binding.member];
    let mut fcda = None;
    for (index, node) in document.nodes.iter().enumerate() {
        work.checkpoint(node.opening, 1)?;
        if !node.opaque
            && node.name == "FCDA"
            && (node.span == member.span || node.opening == member.span)
            && fcda.replace(index).is_some()
        {
            return Err(SclPhysicalError::Conflict(ext_ref));
        }
    }
    let fcda = fcda.ok_or(SclPhysicalError::Argument("original FCDA source"))?;
    let declaration = &document.nodes[fcda];
    if declaration.attribute("doName") != Some(member.data_object.as_str())
        || declaration.attribute("daName") != member.data_attribute.as_deref()
        || declaration.attribute("fc") != Some(member.functional_constraint.as_str())
        || declaration
            .attribute("ix")
            .map(openiec61850_scl::lexical::unsigned_int_attribute)
            .transpose()
            .ok()
            != Some(member.index)
    {
        return Err(SclPhysicalError::Conflict(ext_ref));
    }
    let parent = declaration
        .parent
        .ok_or(SclPhysicalError::Argument("original DataSet parent"))?;
    let dataset_node = document
        .nodes
        .get(parent)
        .ok_or(SclPhysicalError::Argument("original DataSet parent"))?;
    let original_fcda = original
        .node_id(fcda)
        .ok_or(SclPhysicalError::Conflict(ext_ref))?;
    let original_fcda = original.node(original_fcda)?;
    if original_fcda.opening != declaration.opening
        || original_fcda.parent != Some(parent)
        || original_fcda.name != "FCDA"
        || [
            "ldInst", "prefix", "lnClass", "lnInst", "doName", "daName", "fc", "ix",
        ]
        .iter()
        .any(|key| original_fcda.attribute(key) != declaration.attribute(key))
        || declaration
            .attribute("ldInst")
            .unwrap_or(&set.owner.logical_device)
            != member.logical_device
        || format!(
            "{}{}{}",
            declaration.attribute("prefix").unwrap_or(""),
            declaration.attribute("lnClass").unwrap_or(""),
            declaration.attribute("lnInst").unwrap_or("")
        ) != member.logical_node
        || dataset_node.opaque
        || dataset_node.name != "DataSet"
        || dataset_node.attribute("name") != Some(set.name.as_str())
        || document.owner(parent).as_ref() != Some(&set.owner)
    {
        return Err(SclPhysicalError::Conflict(ext_ref));
    }
    work.checkpoint(declaration.opening, dataset_node.children.len())?;
    let mut position = 0;
    let mut ordinal = None;
    for &index in &dataset_node.children {
        let child = document
            .nodes
            .get(index)
            .ok_or(SclPhysicalError::Conflict(ext_ref))?;
        if child.parent != Some(parent) {
            return Err(SclPhysicalError::Conflict(ext_ref));
        }
        if !child.opaque && child.name == "FCDA" {
            if index == fcda && ordinal.replace(position).is_some() {
                return Err(SclPhysicalError::Conflict(ext_ref));
            }
            position += 1;
        }
    }
    if ordinal != Some(binding.member) {
        return Err(SclPhysicalError::Conflict(ext_ref));
    }
    let ln = document
        .source_logical_node_with_work(fcda, work)?
        .logical_node
        .ok_or(SclPhysicalError::Unsupported(ext_ref))?;
    let mut ap = Some(ln);
    for _ in 0..6 {
        let index = ap.ok_or(SclPhysicalError::Argument("source AccessPoint"))?;
        let node = document
            .nodes
            .get(index)
            .ok_or(SclPhysicalError::Argument("source AccessPoint"))?;
        work.checkpoint(node.opening, 1)?;
        if node.name == "AccessPoint" {
            break;
        }
        ap = node.parent;
    }
    let ap = ap
        .filter(|index| {
            document
                .nodes
                .get(*index)
                .is_some_and(|node| node.name == "AccessPoint")
        })
        .and_then(|index| original.node_id(index))
        .ok_or(SclPhysicalError::Argument("source AP identity"))?;
    let lexical = query(binding, member, document.nodes[ext_ref].opening, work)?;
    let result = view.resolve_objref_with_work(
        ObjRefProfile::DeclaredDataV1,
        ObjRefRequest {
            lexical: &lexical,
            access_point: Some(ap),
        },
        work,
    )?;
    if result.state != ObjRefState::Resolved {
        return Err(SclPhysicalError::Unsupported(ext_ref));
    }
    let target = result
        .targets
        .first()
        .ok_or(SclPhysicalError::Argument("original terminal declaration"))?;
    if target
        .logical_node
        .map(openiec61850_scl::engineering::inspection::InspectionNodeId::index)
        != Some(ln)
    {
        return Err(SclPhysicalError::Conflict(ext_ref));
    }
    if target.count != input.array_count || target.index != binding.array_index {
        return Err(SclPhysicalError::Conflict(ext_ref));
    }
    let declaration = target.node.index();
    let fc_source = target
        .fc_source
        .map(openiec61850_scl::engineering::inspection::InspectionNodeId::index)
        .ok_or(SclPhysicalError::Unsupported(ext_ref))?;
    if document.nodes[declaration].attribute("bType") != input.basic_type.as_deref()
        || document.nodes[fc_source].attribute("fc") != input.functional_constraint.as_deref()
    {
        return Err(SclPhysicalError::Conflict(ext_ref));
    }
    Ok(SclPhysicalRoleProvenance {
        ext_ref,
        ext_ref_span: document.nodes[ext_ref].span,
        fcda,
        fcda_span: document.nodes[fcda].span,
        logical_node: ln,
        declaration,
        declaration_span: document.nodes[declaration].span,
        fc_source,
        referenced_type: target
            .referenced_type
            .map(openiec61850_scl::engineering::inspection::InspectionNodeId::index),
        data_set: binding.data_set,
        member: binding.member,
        array_count: input.array_count,
        array_index: binding.array_index,
        row,
    })
}

/// Reconstruct the complete declared source path from the already admitted payload projection.
/// An indexed FCDA root is included once in the source reference, even though payload decoding
/// correctly omits that root index. Prefix components cannot hide unselected array ancestors.
#[allow(
    clippy::too_many_lines,
    reason = "one bounded source-path transaction accounts for every admitted array index"
)]
fn query(
    binding: &PublisherBinding,
    member: &Fcda,
    span: SourceSpan,
    work: &mut EngineeringWork<'_>,
) -> Result<alloc::string::String, SclPhysicalError> {
    let input = &binding.input;
    let attribute = input
        .data_attribute
        .as_deref()
        .ok_or(SclPhysicalError::Unsupported(input.input))?;
    let bytes = input
        .source
        .ied
        .len()
        .saturating_add(input.source.logical_device.len())
        .saturating_add(
            input
                .source
                .logical_device_name
                .as_ref()
                .map_or(0, alloc::string::String::len),
        )
        .saturating_add(input.source.logical_node.len())
        .saturating_add(input.data_object.len())
        .saturating_add(attribute.len())
        .saturating_add(input.array_ancestors.len().saturating_mul(12))
        .saturating_add(32);
    work.checkpoint(span, bytes)?;
    if bytes > 4096 {
        return Err(SclPhysicalError::Limit);
    }
    let root = member
        .data_object
        .split('.')
        .count()
        .saturating_add(
            member
                .data_attribute
                .as_ref()
                .map_or(0, |s| s.split('.').count()),
        )
        .checked_sub(1)
        .ok_or(SclPhysicalError::Conflict(input.input))?;
    let depth = input.data_object.split('.').count();
    let terminal = depth
        .saturating_add(attribute.split('.').count())
        .saturating_sub(1);
    let mut lexical = format!("{}/{}", input.source.domain(), input.source.logical_node);
    let components = input
        .data_object
        .split('.')
        .enumerate()
        .map(|(n, name)| (Location::DataObject(n), name))
        .chain(
            attribute
                .split('.')
                .enumerate()
                .map(|(n, name)| (Location::DataAttribute(n), name)),
        );
    let mut used = 0;
    let mut indexed_root = false;
    for (position, (location, name)) in components.enumerate() {
        work.checkpoint(
            span,
            input
                .array_ancestors
                .len()
                .saturating_add(binding.projection_arrays.len())
                .saturating_add(name.len())
                .max(1),
        )?;
        lexical.push('.');
        lexical.push_str(name);
        let count = if position == terminal {
            input.array_count
        } else {
            input
                .array_ancestors
                .iter()
                .find(|d| d.location == location)
                .map_or(0, |d| d.count)
        };
        if count == 0 {
            continue;
        }
        let index = if position == terminal {
            binding.array_index
        } else if position == root && member.index.is_some() {
            if binding.indexed_array_count != Some(count) {
                return Err(SclPhysicalError::Conflict(input.input));
            }
            indexed_root = true;
            member.index
        } else {
            let relative = position
                .checked_sub(root)
                .ok_or(SclPhysicalError::Conflict(input.input))?;
            let mut choices = binding
                .projection_arrays
                .iter()
                .filter(|a| a.before_component == relative && a.count == count);
            let chosen = choices.next().map(|a| a.index);
            if choices.next().is_some() {
                return Err(SclPhysicalError::Conflict(input.input));
            }
            used += usize::from(chosen.is_some());
            chosen
        }
        .ok_or(SclPhysicalError::Unsupported(input.input))?;
        if index >= count {
            return Err(SclPhysicalError::Conflict(input.input));
        }
        write!(lexical, "({index})").map_err(|_| SclPhysicalError::Limit)?;
    }
    if used != binding.projection_arrays.len()
        || (member.index.is_some() && root != terminal && !indexed_root)
    {
        return Err(SclPhysicalError::Conflict(input.input));
    }
    Ok(lexical)
}
