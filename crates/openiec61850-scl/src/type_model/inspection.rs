//! Explicit declaration inspection; never promoted implicitly to a strict/verified model.
use super::{
    Builder, DataObjectMember, Locations, TypeModel, TypeModelError, TypeModelErrorKind,
    TypeModelLimits, checkpoint, fail, read_builder, validate_attribute, validate_named_members,
    validate_reference,
};
use crate::{SourceSpan, model::ModelError, version::CompatibilityPolicy};
use alloc::{
    collections::{BTreeMap, BTreeSet},
    string::String,
    vec::Vec,
};
mod identifiers;
mod profile;
mod reachable;
pub(super) use identifiers::DeclarationIds;
pub use profile::{TypeInspectionProfile, TypeInspectionSource};
/// Separate bounds for collecting diagnostics and deterministic inspection work.
#[derive(Clone, Copy, Debug)]
pub struct TypeInspectionLimits {
    /// Existing XML, type, member, array and value bounds.
    pub types: TypeModelLimits,
    /// Maximum retained semantic diagnostics; exceeding it is a resource refusal.
    pub max_diagnostics: usize,
    /// Maximum core-validation checkpoints, XML events and template/member validation visits.
    pub max_work: usize,
}
/// Unverified declarations and source evidence; unavailable/malformed declarations are omitted.
/// Reference presence/ambiguity/cycle and selected-path validity must be checked by the consumer
/// resolver. This value is not evidence of full document or template-graph validity.
#[derive(Clone, Debug)]
pub struct TypeInspection {
    /// Original root/syntax/edition evidence; no implicit promotion to strict/native source identity.
    pub source: TypeInspectionSource,
    /// Parsed declarations; syntactically representable but potentially unresolved/ambiguous.
    pub declarations: TypeModel,
    /// Semantic diagnostics with original declaration/value source context.
    pub diagnostics: Vec<TypeModelError>,
    /// Sources in LN/DO/DA/Enum template order, template then members and each member's Val rows.
    pub sources: Vec<SourceSpan>,
    /// Template opening spans containing omitted malformed members. Whole-template resolution
    /// must refuse; independent proven member paths can still be inspected.
    pub incomplete_templates: Vec<SourceSpan>,
}
pub(super) fn record(
    diagnostics: &mut Vec<TypeModelError>,
    error: TypeModelError,
    limits: TypeInspectionLimits,
) -> Result<(), TypeModelError> {
    if matches!(
        error.kind,
        TypeModelErrorKind::ResourceLimit(..) | TypeModelErrorKind::Namespace(_)
    ) {
        return Err(error);
    }
    if diagnostics.len() >= limits.max_diagnostics {
        return Err(fail(
            error.span,
            TypeModelErrorKind::ResourceLimit("inspection diagnostics", limits.max_diagnostics),
        ));
    }
    diagnostics.push(error);
    Ok(())
}
/// Inspect available type declarations using the original parser and local scalar validators.
/// Invalid unused references/types/FC/values are diagnostics. Missing required declaration
/// attributes omit that element/subtree rather than fabricate metadata. Strict generation is
/// unchanged. Malformed XML, edition refusal, resource limits and cancellation publish nothing.
/// # Errors
/// Fatal XML/version/resource/cancellation failure or zero diagnostic/work budgets.
pub fn inspect_cancellable(
    input: &[u8],
    policy: CompatibilityPolicy,
    limits: TypeInspectionLimits,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<TypeInspection, TypeModelError> {
    inspect_with_profile_cancellable(
        input,
        Some(policy),
        TypeInspectionProfile::SclNamespace,
        limits,
        cancelled,
    )
}
/// Inspect explicit source syntax without rewriting input or weakening strict generation.
/// SclNamespace requires Some(edition policy); LegacyNoNamespace requires None and retains
/// unknown edition/root evidence. No selected edition is fabricated for an unverified source.
/// Private and foreign-namespace subtrees remain opaque, including nested namespace rebinding.
/// # Errors
/// Wrong root/namespace, malformed XML, budgets/cancellation or fatal inspection failure.
pub fn inspect_with_profile_cancellable(
    input: &[u8],
    policy: Option<CompatibilityPolicy>,
    profile: TypeInspectionProfile,
    limits: TypeInspectionLimits,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<TypeInspection, TypeModelError> {
    inspect_with_profiles_cancellable(
        input,
        policy,
        profile,
        super::TypeProfile::Supported,
        limits,
        cancelled,
    )
}
/// Inspect explicit syntax and declaration profiles independently. LegacyInt128 admits only
/// engineering declarations/lexical values; it creates no 128-bit MMS storage or runtime authority.
/// # Errors
/// Same source admission, resource/cancellation and fatal XML errors as ordinary inspection.
#[allow(clippy::too_many_lines, reason = "Keep the ordered steps together")]
pub fn inspect_with_profiles_cancellable(
    input: &[u8],
    policy: Option<CompatibilityPolicy>,
    profile: TypeInspectionProfile,
    declarations: super::TypeProfile,
    limits: TypeInspectionLimits,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<TypeInspection, TypeModelError> {
    if limits.max_diagnostics == 0 || limits.max_work == 0 {
        return Err(fail(
            SourceSpan { start: 0, end: 0 },
            TypeModelErrorKind::ResourceLimit("inspection budget", 0),
        ));
    }
    let mut diagnostics = Vec::new();
    let mut initial_work = match (profile, policy) {
        (TypeInspectionProfile::SclNamespace, Some(policy)) => {
            validate_core(input, policy, limits, cancelled, &mut diagnostics)?
        }
        (TypeInspectionProfile::LegacyNoNamespace, None) => 0,
        _ => {
            return Err(fail(
                SourceSpan { start: 0, end: 0 },
                TypeModelErrorKind::InvalidAttribute("inspection edition policy"),
            ));
        }
    };
    let source = profile::source(input, profile, limits, cancelled, &mut initial_work)?;
    if profile == TypeInspectionProfile::LegacyNoNamespace {
        record(
            &mut diagnostics,
            fail(
                source.span,
                TypeModelErrorKind::UnverifiedInspectionNamespace,
            ),
            limits,
        )?;
    }
    // A complete event pass still validates XML/budgets after any early semantic diagnostic.
    let (mut builder, errors, mut work, incomplete_templates) = read_builder(
        input,
        limits.types,
        cancelled,
        Some(limits),
        initial_work,
        super::ReadProfile {
            count_mode: super::CountMode::Shared,
            partial_counts: false,
            declarations,
            syntax: profile,
        },
    )?;
    for error in errors {
        record(&mut diagnostics, error, limits)?;
    }
    check_enumerations(&mut builder, limits, cancelled, &mut diagnostics, &mut work)?;
    let refs = reference_index(&builder, limits, cancelled, &mut work)?;
    check_members(
        &mut builder,
        &refs,
        limits,
        cancelled,
        &mut diagnostics,
        &mut work,
    )?;
    check_attributes(
        &mut builder,
        &refs,
        limits,
        cancelled,
        &mut diagnostics,
        &mut work,
    )?;
    let sources = source_map(&builder.locations, limits, cancelled, &mut work)?;
    for diagnostic in &mut diagnostics {
        // Declaration diagnostics are keyed to the original tag by the inspection graph.
        if !matches!(
            diagnostic.kind,
            TypeModelErrorKind::InvalidAttribute("sGroup")
        ) {
            continue;
        }
        let opening = diagnostic.span;
        checkpoint(opening, cancelled)?;
        work = work.saturating_add(opening.end.saturating_sub(opening.start).max(1));
        if work > limits.max_work {
            return Err(fail(
                opening,
                TypeModelErrorKind::ResourceLimit("inspection work", limits.max_work),
            ));
        }
        if let Some(span) =
            crate::source::attribute_span(input, opening, "sGroup", limits.types.validation.xml)
        {
            diagnostic.span = span;
        }
    }
    checkpoint(
        SourceSpan {
            start: input.len(),
            end: input.len(),
        },
        cancelled,
    )?;
    Ok(TypeInspection {
        source,
        declarations: builder.model,
        diagnostics,
        sources,
        incomplete_templates,
    })
}

/// Cache effective strict declaration sizes by original opening byte. When the
/// shared shape cannot be proven, the inspection parser retains its normal
/// per-member omission and incomplete-template diagnostics.
pub(super) fn resolved_counts(
    input: &[u8],
    profile: super::TypeProfile,
    limits: TypeInspectionLimits,
    work: &mut usize,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<BTreeMap<usize, u32>, TypeModelError> {
    let mut counts = BTreeMap::new();
    let result = super::read_builder(
        input,
        limits.types,
        &mut || {
            *work = work.saturating_add(1);
            *work > limits.max_work || cancelled()
        },
        Some(limits),
        0,
        super::ReadProfile {
            declarations: profile,
            syntax: TypeInspectionProfile::SclNamespace,
            count_mode: super::CountMode::Shared,
            partial_counts: true,
        },
    );
    if *work > limits.max_work {
        return Err(fail(
            SourceSpan { start: 0, end: 0 },
            TypeModelErrorKind::ResourceLimit("inspection work", limits.max_work),
        ));
    }
    let (mut builder, mut issues, _, omitted) = match result {
        Ok(graph) => graph,
        Err(e)
            if matches!(
                e.kind,
                TypeModelErrorKind::Namespace(_) | TypeModelErrorKind::ResourceLimit(..)
            ) =>
        {
            return Err(e);
        }
        Err(_) => return Ok(counts),
    };
    let damaged_declarations = !issues.is_empty();
    check_enumerations(&mut builder, limits, cancelled, &mut issues, work)?;
    let refs = reference_index(&builder, limits, cancelled, work)?;
    check_members(&mut builder, &refs, limits, cancelled, &mut issues, work)?;
    check_attributes(&mut builder, &refs, limits, cancelled, &mut issues, work)?;
    let duplicates: BTreeSet<_> = issues
        .iter()
        .filter_map(|e| match &e.kind {
            TypeModelErrorKind::DuplicateIdentifier(kind, id) => Some((*kind, id.as_str())),
            _ => None,
        })
        .collect();
    let candidates = if damaged_declarations || !duplicates.is_empty() {
        reachable::candidate_bounds(input, limits, work, cancelled)?
    } else {
        BTreeSet::new()
    };
    let invalid: BTreeSet<_> = issues.iter().map(|e| e.span.start).collect();
    let omitted: BTreeSet<_> = omitted.iter().map(|s| s.start).collect();
    let (model, locations) = (builder.model, builder.locations);
    let faulty = |loc: &super::TemplateLocation| {
        invalid.contains(&loc.span.start)
            || loc.members.iter().any(|m| {
                invalid.contains(&m.span.start)
                    || m.values.iter().any(|v| invalid.contains(&v.start))
            })
    };
    for (ty, loc) in model.data_object_types.iter().zip(&locations.object) {
        if faulty(loc)
            || omitted.contains(&loc.span.start)
            || duplicates.contains(&("DOType", ty.id.as_str()))
        {
            continue;
        }
        for (member, source) in ty.members.iter().zip(&loc.members) {
            visit(work, limits, cancelled, source.span)?;
            let count = match member {
                DataObjectMember::Structured(_, n) => *n,
                DataObjectMember::Attribute(a) => a.count,
            };
            if !omitted.contains(&source.span.start) && !candidates.contains(&source.span.start) {
                counts.insert(source.span.start, count);
            }
        }
    }
    for (ty, loc) in model.data_attribute_types.iter().zip(&locations.attribute) {
        if faulty(loc)
            || omitted.contains(&loc.span.start)
            || duplicates.contains(&("DAType", ty.id.as_str()))
        {
            continue;
        }
        for (member, source) in ty.attributes.iter().zip(&loc.members) {
            visit(work, limits, cancelled, source.span)?;
            if !omitted.contains(&source.span.start) && !candidates.contains(&source.span.start) {
                counts.insert(source.span.start, member.count);
            }
        }
    }
    Ok(counts)
}

fn visit(
    work: &mut usize,
    limits: TypeInspectionLimits,
    cancelled: &mut dyn FnMut() -> bool,
    span: SourceSpan,
) -> Result<(), TypeModelError> {
    checkpoint(span, cancelled)?;
    *work += 1;
    if *work > limits.max_work {
        return Err(fail(
            span,
            TypeModelErrorKind::ResourceLimit("inspection work", limits.max_work),
        ));
    }
    Ok(())
}
pub(super) fn owner(builder: &Builder<'_>) -> Option<SourceSpan> {
    for parent in builder.path.iter().rev().flatten() {
        let locations = match *parent {
            "LNodeType" => &builder.locations.ln,
            "DOType" => &builder.locations.object,
            "DAType" => &builder.locations.attribute,
            "EnumType" => &builder.locations.enumeration,
            _ => continue,
        };
        return locations.last().map(|v| v.span);
    }
    None
}

fn validate_core(
    input: &[u8],
    policy: CompatibilityPolicy,
    limits: TypeInspectionLimits,
    cancelled: &mut dyn FnMut() -> bool,
    diagnostics: &mut Vec<TypeModelError>,
) -> Result<usize, TypeModelError> {
    let mut initial_work = 0usize;
    let validated = crate::validation::validate_cancellable(
        input,
        policy,
        limits.types.validation,
        &mut || {
            if cancelled() {
                return true;
            }
            initial_work = initial_work.saturating_add(1);
            initial_work > limits.max_work
        },
    );
    if initial_work > limits.max_work {
        return Err(fail(
            SourceSpan { start: 0, end: 0 },
            TypeModelErrorKind::ResourceLimit("inspection work", limits.max_work),
        ));
    }
    if let Err(error) = validated {
        use crate::validation::ValidationErrorKind as V;
        if matches!(
            error.kind,
            V::Version(_)
                | V::Namespace(_)
                | V::IncompatibleEdition(_)
                | V::InvalidRoot
                | V::ResourceLimitExceeded { .. }
        ) {
            return Err(fail(
                error.span,
                TypeModelErrorKind::Model(ModelError::Validation(error)),
            ));
        }
        record(
            diagnostics,
            fail(
                error.span,
                TypeModelErrorKind::Model(ModelError::Validation(error)),
            ),
            limits,
        )?;
    }
    Ok(initial_work)
}

fn check_enumerations(
    builder: &mut Builder<'_>,
    limits: TypeInspectionLimits,
    cancelled: &mut dyn FnMut() -> bool,
    diagnostics: &mut Vec<TypeModelError>,
    work: &mut usize,
) -> Result<(), TypeModelError> {
    let model = &mut builder.model;
    let loc = &builder.locations;
    for (i, template) in model.enum_types.iter_mut().enumerate() {
        visit(work, limits, cancelled, loc.enumeration[i].span)?;
        if template.values.is_empty() {
            record(
                diagnostics,
                fail(
                    loc.enumeration[i].span,
                    TypeModelErrorKind::InvalidEnumValue,
                ),
                limits,
            )?;
        }
        let mut ordinals = BTreeSet::new();
        let mut labels = BTreeSet::new();
        for (j, value) in template.values.iter_mut().enumerate() {
            let span = loc.enumeration[i].members[j].span;
            visit(work, limits, cancelled, span)?;
            if !value.register_label(&mut ordinals, &mut labels) {
                record(
                    diagnostics,
                    fail(span, TypeModelErrorKind::InvalidEnumValue),
                    limits,
                )?;
            }
        }
    }
    Ok(())
}

struct ReferenceIndex {
    objects: BTreeSet<String>,
    attributes: BTreeSet<String>,
    enums: BTreeMap<String, BTreeSet<String>>,
}
fn reference_index(
    builder: &Builder<'_>,
    limits: TypeInspectionLimits,
    cancelled: &mut dyn FnMut() -> bool,
    work: &mut usize,
) -> Result<ReferenceIndex, TypeModelError> {
    let mut refs = ReferenceIndex {
        objects: BTreeSet::new(),
        attributes: BTreeSet::new(),
        enums: BTreeMap::new(),
    };
    for (i, v) in builder.model.data_object_types.iter().enumerate() {
        visit(work, limits, cancelled, builder.locations.object[i].span)?;
        refs.objects.insert(v.id.clone());
    }
    for (i, v) in builder.model.data_attribute_types.iter().enumerate() {
        visit(work, limits, cancelled, builder.locations.attribute[i].span)?;
        refs.attributes.insert(v.id.clone());
    }
    for (i, v) in builder.model.enum_types.iter().enumerate() {
        visit(
            work,
            limits,
            cancelled,
            builder.locations.enumeration[i].span,
        )?;
        let mut values = BTreeSet::new();
        for (j, value) in v.values.iter().enumerate() {
            visit(
                work,
                limits,
                cancelled,
                builder.locations.enumeration[i].members[j].span,
            )?;
            values.insert(value.value.clone());
        }
        refs.enums.insert(v.id.clone(), values);
    }
    Ok(refs)
}

fn check_members(
    builder: &mut Builder<'_>,
    refs: &ReferenceIndex,
    limits: TypeInspectionLimits,
    cancelled: &mut dyn FnMut() -> bool,
    diagnostics: &mut Vec<TypeModelError>,
    work: &mut usize,
) -> Result<(), TypeModelError> {
    let model = &mut builder.model;
    let loc = &builder.locations;
    for (i, template) in model.logical_node_types.iter().enumerate() {
        visit(work, limits, cancelled, loc.ln[i].span)?;
        if let Err(error) = validate_named_members(
            &template.data_objects,
            &refs.objects,
            "DOType",
            &loc.ln[i].members,
            cancelled,
        ) {
            record(diagnostics, error, limits)?;
        }
    }
    for (i, template) in model.data_object_types.iter_mut().enumerate() {
        visit(work, limits, cancelled, loc.object[i].span)?;
        let mut names = BTreeSet::new();
        for (j, member) in template.members.iter_mut().enumerate() {
            let location = &loc.object[i].members[j];
            visit(work, limits, cancelled, location.span)?;
            let (name, result) = match member {
                DataObjectMember::Structured(v, _) => (
                    &v.name,
                    validate_reference(&refs.objects, &v.type_id, "DOType", location.span),
                ),
                DataObjectMember::Attribute(v) => {
                    let result = validate_attribute(
                        v,
                        &refs.attributes,
                        &refs.enums,
                        location,
                        model.profile,
                        loc.edition,
                        cancelled,
                    );
                    (&v.name, result)
                }
            };
            if let Err(error) = result {
                record(diagnostics, error, limits)?;
            }
            if !names.insert(name.clone()) {
                record(
                    diagnostics,
                    fail(
                        location.span,
                        TypeModelErrorKind::DuplicateIdentifier("DOType member", name.clone()),
                    ),
                    limits,
                )?;
            }
        }
    }
    Ok(())
}

fn check_attributes(
    builder: &mut Builder<'_>,
    refs: &ReferenceIndex,
    limits: TypeInspectionLimits,
    cancelled: &mut dyn FnMut() -> bool,
    diagnostics: &mut Vec<TypeModelError>,
    work: &mut usize,
) -> Result<(), TypeModelError> {
    let model = &mut builder.model;
    let loc = &builder.locations;
    for (i, template) in model.data_attribute_types.iter_mut().enumerate() {
        visit(work, limits, cancelled, loc.attribute[i].span)?;
        let mut names = BTreeSet::new();
        for (j, attribute) in template.attributes.iter_mut().enumerate() {
            let location = &loc.attribute[i].members[j];
            visit(work, limits, cancelled, location.span)?;
            if let Err(error) = validate_attribute(
                attribute,
                &refs.attributes,
                &refs.enums,
                location,
                model.profile,
                loc.edition,
                cancelled,
            ) {
                record(diagnostics, error, limits)?;
            }
            if !names.insert(attribute.name.clone()) {
                record(
                    diagnostics,
                    fail(
                        location.span,
                        TypeModelErrorKind::DuplicateIdentifier(
                            "DAType member",
                            attribute.name.clone(),
                        ),
                    ),
                    limits,
                )?;
            }
        }
    }
    Ok(())
}

fn source_map(
    loc: &Locations,
    limits: TypeInspectionLimits,
    cancelled: &mut dyn FnMut() -> bool,
    work: &mut usize,
) -> Result<Vec<SourceSpan>, TypeModelError> {
    let mut sources = Vec::new();
    for locations in [&loc.ln, &loc.object, &loc.attribute, &loc.enumeration] {
        for template in locations {
            visit(work, limits, cancelled, template.span)?;
            sources.push(template.span);
            for member in &template.members {
                visit(work, limits, cancelled, member.span)?;
                sources.push(member.span);
                for value in &member.values {
                    visit(work, limits, cancelled, *value)?;
                    sources.push(*value);
                }
            }
        }
    }
    Ok(sources)
}

pub(super) fn event_budget(
    event: &crate::Spanned<crate::namespace::NamespaceEvent<'_>>,
    profile: TypeInspectionLimits,
    collections: &mut [usize; 3],
    work: &mut usize,
    semantic: bool,
) -> Result<(), TypeModelError> {
    use crate::namespace::NamespaceEvent;

    *work += 1;
    if *work > profile.max_work {
        return Err(fail(
            event.span,
            TypeModelErrorKind::ResourceLimit("inspection work", profile.max_work),
        ));
    }
    let name = match &event.value {
        NamespaceEvent::StartElement { name, .. } | NamespaceEvent::EmptyElement { name, .. }
            if semantic =>
        {
            Some(name.local_name)
        }
        _ => None,
    };
    if let Some((index, maximum)) = match name {
        Some("IED") => Some((0, profile.types.validation.max_ieds)),
        Some("Substation") => Some((1, profile.types.validation.max_substations)),
        Some("ConnectedAP") => Some((2, profile.types.validation.max_connected_ap_references)),
        _ => None,
    } {
        collections[index] += 1;
        if collections[index] > maximum {
            return Err(fail(
                event.span,
                TypeModelErrorKind::ResourceLimit("inspection collection", maximum),
            ));
        }
    }
    Ok(())
}
