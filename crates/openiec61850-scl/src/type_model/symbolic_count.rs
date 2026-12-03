//! Resolve constant template bounds after all sibling declarations have been read.
use super::{
    BTreeMap, BTreeSet, Builder, CountMode, DataAttribute, DataObjectMember, ExpandedAttribute,
    NamespaceEvent, NamespaceReader, SourceSpan, String, ToOwned, TypeModelError,
    TypeModelErrorKind, Vec, attribute, checkpoint, fail,
};

#[derive(Default)]
pub(super) struct PendingCounts {
    entries: Vec<(bool, usize, usize, String, SourceSpan)>,
}

impl PendingCounts {
    pub(super) fn declare<'a>(
        &mut self,
        builder: &mut Builder<'a>,
        tag: &'a str,
        attributes: &[ExpandedAttribute<'_>],
        span: SourceSpan,
        source: &str,
    ) -> Result<(), TypeModelError> {
        // The provisional scalar stays internal until every bound has been resolved.
        let mut fields = attributes.to_vec();
        fields.retain(|a| a.name.namespace_uri.is_some() || a.name.local_name != "count");
        builder.element(tag, &fields, span)?;
        let bda = tag == "BDA";
        let (owner, slot) = if bda {
            let types = &builder.model.data_attribute_types;
            (types.len() - 1, types.last().unwrap().attributes.len() - 1)
        } else {
            let types = &builder.model.data_object_types;
            (types.len() - 1, types.last().unwrap().members.len() - 1)
        };
        self.entries
            .push((bda, owner, slot, source.to_owned(), span));
        Ok(())
    }

    #[allow(clippy::too_many_lines, reason = "Keep the ordered steps together")]
    pub(super) fn resolve(
        self,
        builder: &mut Builder<'_>,
        input: &[u8],
        mut omitted: Option<&mut Vec<SourceSpan>>,
        mode: CountMode,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<(), TypeModelError> {
        if self.entries.is_empty() {
            return Ok(());
        }
        let mut sources = BTreeMap::new();
        let mut symbolic_slots = BTreeSet::new();
        for (bda, owner, slot, name, span) in &self.entries {
            sources.insert(name.as_str(), *span);
            symbolic_slots.insert((*bda, *owner, *slot));
        }
        let mut providers = BTreeMap::new();
        let owners: BTreeSet<_> = self
            .entries
            .iter()
            .map(|(b, o, _, _, _)| (*b, *o))
            .collect();
        for (bda, owner) in owners {
            let mut index = |i: usize, a: &DataAttribute| {
                if sources.contains_key(a.name.as_str()) {
                    providers.insert((bda, owner, a.name.clone()), i);
                }
            };
            if bda {
                for (i, a) in builder.model.data_attribute_types[owner]
                    .attributes
                    .iter()
                    .enumerate()
                {
                    checkpoint(builder.locations.attribute[owner].span, cancelled)?;
                    index(i, a);
                }
            } else {
                for (i, m) in builder.model.data_object_types[owner]
                    .members
                    .iter()
                    .enumerate()
                {
                    checkpoint(builder.locations.object[owner].span, cancelled)?;
                    if let DataObjectMember::Attribute(a) = m {
                        index(i, a);
                    }
                }
            }
        }
        let mut bounds = BTreeMap::new();
        for (bda, owner, slot, source, span) in self.entries {
            checkpoint(span, cancelled)?;
            let invalid = || fail(span, TypeModelErrorKind::InvalidAttribute("count"));
            let key = (bda, owner, source);
            let resolve = || -> Result<(u32, u32), TypeModelError> {
                let i = *providers.get(&key).ok_or_else(invalid)?;
                let provider = if bda {
                    &builder.model.data_attribute_types[owner].attributes[i]
                } else {
                    let DataObjectMember::Attribute(a) =
                        &builder.model.data_object_types[owner].members[i]
                    else {
                        return Err(invalid());
                    };
                    a
                };
                if provider.count != 0 || symbolic_slots.contains(&(bda, owner, i)) {
                    return Err(invalid());
                }
                let [value] = provider.initial_values.as_slice() else {
                    return Err(invalid());
                };
                let max = crate::lexical::count_provider_limit(&provider.basic_type)
                    .ok_or_else(invalid)?;
                let count = crate::lexical::count_provider_value(&value.lexical, max)
                    .filter(|_| value.setting_group.is_none())
                    .ok_or_else(invalid)?;
                Ok((count, max))
            };
            let (count, provider_limit) = match resolve() {
                Ok(count) => count,
                Err(_) if omitted.is_some() => {
                    if let Some(spans) = &mut omitted {
                        spans.push(span);
                    }
                    continue;
                }
                Err(error) => return Err(error),
            };
            if count > builder.limits.max_array_count {
                return Err(fail(
                    span,
                    TypeModelErrorKind::ResourceLimit(
                        "array count",
                        builder.limits.max_array_count as usize,
                    ),
                ));
            }
            let kind = if bda {
                Owner::Attribute(owner)
            } else {
                Owner::Object(owner)
            };
            let binding = bounds
                .entry(kind)
                .or_insert_with(BTreeMap::new)
                .entry(key.2)
                .or_insert_with(|| Bound {
                    expected: count,
                    provider_limit,
                    declarations: Vec::new(),
                    members: Vec::new(),
                });
            binding.declarations.push(span);
            if mode == CountMode::Instance && bda {
                binding.members.push(
                    builder.model.data_attribute_types[owner].attributes[slot]
                        .name
                        .clone(),
                );
            } else if mode == CountMode::Instance {
                binding.members.push(
                    match &builder.model.data_object_types[owner].members[slot] {
                        DataObjectMember::Structured(m, _) => m.name.clone(),
                        DataObjectMember::Attribute(a) => a.name.clone(),
                    },
                );
            }
            if bda {
                builder.model.data_attribute_types[owner].attributes[slot].count = count;
            } else {
                match &mut builder.model.data_object_types[owner].members[slot] {
                    DataObjectMember::Attribute(a) => a.count = count,
                    DataObjectMember::Structured(_, n) => *n = count,
                }
            }
        }
        if mode != CountMode::Template {
            builder.locations.doi_counts =
                check_instance_counts(builder, input, &bounds, mode, omitted, cancelled)?;
        }
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Owner {
    Logical(usize),
    Object(usize),
    Attribute(usize),
}

struct Bound {
    provider_limit: u32,
    expected: u32,
    members: Vec<String>,
    declarations: Vec<SourceSpan>,
}
enum Scope<'a> {
    Other,
    Opaque,
    Typed(
        Owner,
        Option<usize>,
        Option<crate::instance_model::PathComponent>,
    ),
    Provider(&'a Bound, bool, Option<usize>),
    Value(&'a Bound, String, Option<usize>),
}

#[allow(clippy::too_many_lines, reason = "Keep the ordered steps together")]
fn check_instance_counts(
    builder: &Builder<'_>,
    input: &[u8],
    bounds: &BTreeMap<Owner, BTreeMap<String, Bound>>,
    mode: CountMode,
    omitted: Option<&mut Vec<SourceSpan>>,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<BTreeMap<usize, crate::instance_model::ScopedCounts>, TypeModelError> {
    let mut counts = BTreeMap::<usize, crate::instance_model::ScopedCounts>::new();
    let mut overrides = 0usize;
    let model = &builder.model;
    let zero = SourceSpan { start: 0, end: 0 };
    let logical: BTreeMap<_, _> = model
        .logical_node_types
        .iter()
        .enumerate()
        .map(|(i, t)| (t.id.as_str(), Owner::Logical(i)))
        .collect();
    let objects: BTreeMap<_, _> = model
        .data_object_types
        .iter()
        .enumerate()
        .map(|(i, t)| (t.id.as_str(), Owner::Object(i)))
        .collect();
    let structures: BTreeMap<_, _> = model
        .data_attribute_types
        .iter()
        .enumerate()
        .map(|(i, t)| (t.id.as_str(), Owner::Attribute(i)))
        .collect();
    let mut edges: BTreeMap<Owner, BTreeMap<&str, Owner>> = BTreeMap::new();
    for (i, t) in model.logical_node_types.iter().enumerate() {
        for m in &t.data_objects {
            checkpoint(zero, cancelled)?;
            if let Some(target) = objects.get(m.type_id.as_str()) {
                edges
                    .entry(Owner::Logical(i))
                    .or_default()
                    .insert(&m.name, *target);
            }
        }
    }
    for (i, t) in model.data_object_types.iter().enumerate() {
        for m in &t.members {
            checkpoint(zero, cancelled)?;
            let edge = match m {
                DataObjectMember::Structured(m, _) => {
                    objects.get(m.type_id.as_str()).map(|v| (&m.name, v))
                }
                DataObjectMember::Attribute(a) => a
                    .type_id
                    .as_deref()
                    .filter(|_| a.basic_type == "Struct")
                    .and_then(|id| structures.get(id))
                    .map(|v| (&a.name, v)),
            };
            if let Some((name, target)) = edge {
                edges
                    .entry(Owner::Object(i))
                    .or_default()
                    .insert(name, *target);
            }
        }
    }
    for (i, t) in model.data_attribute_types.iter().enumerate() {
        for a in &t.attributes {
            checkpoint(zero, cancelled)?;
            if let Some(target) = a
                .type_id
                .as_deref()
                .filter(|_| a.basic_type == "Struct")
                .and_then(|id| structures.get(id))
            {
                edges
                    .entry(Owner::Attribute(i))
                    .or_default()
                    .insert(&a.name, *target);
            }
        }
    }
    let mut rejected = BTreeSet::new();
    let mut reject = |bound: &Bound| {
        let span = bound.declarations[0];
        if omitted.is_none() {
            return Err(fail(span, TypeModelErrorKind::InvalidAttribute("count")));
        }
        rejected.insert(span.start);
        Ok(())
    };
    let mut reader = NamespaceReader::with_limits(input, builder.limits.validation.xml)
        .map_err(|e| fail(zero, TypeModelErrorKind::Namespace(e)))?;
    let mut stack = Vec::new();
    while let Some(event) = reader
        .next_spanned_event_cancellable(cancelled)
        .map_err(|e| fail(reader.diagnostic_span(), TypeModelErrorKind::Namespace(e)))?
    {
        let empty = matches!(&event.value, NamespaceEvent::EmptyElement { .. });
        let cdata = matches!(&event.value, NamespaceEvent::Cdata(_));
        match event.value {
            NamespaceEvent::StartElement { name, attributes }
            | NamespaceEvent::EmptyElement { name, attributes } => {
                let field = |key| {
                    attribute(&attributes, key)
                        .map(crate::lexical::decode_xml_attribute)
                        .transpose()
                        .map_err(|_| fail(event.span, TypeModelErrorKind::InvalidAttribute(key)))
                };
                let parent = stack.last_mut();
                let scope = if let Some(Scope::Value(bound, _, _)) = parent {
                    reject(bound)?;
                    Scope::Opaque
                } else if matches!(parent, Some(Scope::Opaque))
                    || name.namespace_uri != Some(crate::version::SCL_NAMESPACE)
                    || name.local_name == "Private"
                {
                    Scope::Opaque
                } else {
                    match (name.local_name, parent) {
                        ("LN" | "LN0", _) => field("lnType")?
                            .and_then(|id| logical.get(id.as_ref()).copied())
                            .map_or(Scope::Other, |o| Scope::Typed(o, None, None)),
                        ("DOI", Some(Scope::Typed(owner @ Owner::Logical(_), _, _))) => {
                            field("name")?
                                .and_then(|n| edges.get(owner)?.get(n.as_ref()).copied())
                                .map_or(Scope::Other, |o| {
                                    Scope::Typed(
                                        o,
                                        (mode == CountMode::Instance).then_some(event.span.start),
                                        None,
                                    )
                                })
                        }
                        (
                            "SDI",
                            Some(Scope::Typed(
                                owner @ (Owner::Object(_) | Owner::Attribute(_)),
                                doi,
                                _,
                            )),
                        ) => {
                            if let Some((name, target)) = field("name")?.and_then(|name| {
                                Some((
                                    name.as_ref().to_owned(),
                                    *edges.get(owner)?.get(name.as_ref())?,
                                ))
                            }) {
                                let part = if doi.is_some() {
                                    Some(crate::instance_model::PathComponent {
                                        name,
                                        index: field("ix")?
                                            .map(|n| crate::lexical::unsigned_int_attribute(&n))
                                            .transpose()
                                            .map_err(|_| {
                                                fail(
                                                    event.span,
                                                    TypeModelErrorKind::InvalidAttribute("ix"),
                                                )
                                            })?,
                                    })
                                } else {
                                    None
                                };
                                Scope::Typed(target, *doi, part)
                            } else {
                                Scope::Other
                            }
                        }
                        ("DAI", Some(Scope::Typed(owner, doi, _))) => {
                            match field("name")?.and_then(|n| bounds.get(owner)?.get(n.as_ref())) {
                                Some(bound) if attribute(&attributes, "ix").is_some() => {
                                    reject(bound)?;
                                    Scope::Opaque
                                }
                                Some(bound) => Scope::Provider(bound, false, *doi),
                                None => Scope::Other,
                            }
                        }
                        ("Val", Some(Scope::Provider(bound, seen, doi))) => {
                            if *seen || empty || attribute(&attributes, "sGroup").is_some() {
                                reject(bound)?;
                                Scope::Opaque
                            } else {
                                *seen = true;
                                Scope::Value(bound, String::new(), *doi)
                            }
                        }
                        _ => Scope::Other,
                    }
                };
                if !empty {
                    stack.push(scope);
                }
            }
            NamespaceEvent::EndElement { .. } => {
                if let Some(Scope::Value(bound, text, doi)) = stack.pop() {
                    match crate::lexical::count_provider_value(&text, bound.provider_limit) {
                        Some(n) if n == bound.expected => {}
                        Some(n) if doi.is_some() && n <= builder.limits.max_array_count => {
                            let path = stack
                                .iter()
                                .filter_map(|s| match s {
                                    Scope::Typed(_, _, Some(part)) => Some(part.clone()),
                                    _ => None,
                                })
                                .collect::<Vec<_>>();
                            let row = counts
                                .entry(doi.unwrap())
                                .or_default()
                                .entry(path)
                                .or_default();
                            for member in &bound.members {
                                checkpoint(event.span, cancelled)?;
                                overrides += 1;
                                if overrides > builder.limits.max_members {
                                    return Err(fail(
                                        event.span,
                                        TypeModelErrorKind::ResourceLimit(
                                            "instance array bounds",
                                            builder.limits.max_members,
                                        ),
                                    ));
                                }
                                row.insert(member.clone(), n);
                            }
                        }
                        Some(n) if doi.is_some() && n > builder.limits.max_array_count => {
                            return Err(fail(
                                event.span,
                                TypeModelErrorKind::ResourceLimit(
                                    "array count",
                                    builder.limits.max_array_count as usize,
                                ),
                            ));
                        }
                        _ => reject(bound)?,
                    }
                }
            }
            NamespaceEvent::Text(part) | NamespaceEvent::Cdata(part) => {
                if let Some(Scope::Value(bound, text, _)) = stack.last_mut() {
                    match crate::lexical::decode_xml_text(part, cdata) {
                        Ok(decoded) => text.push_str(&decoded),
                        Err(_) => reject(bound)?,
                    }
                }
            }
        }
    }
    if let Some(omitted) = omitted {
        for bound in bounds.values().flat_map(|by_name| by_name.values()) {
            checkpoint(bound.declarations[0], cancelled)?;
            if rejected.contains(&bound.declarations[0].start) {
                omitted.extend_from_slice(&bound.declarations);
            }
        }
    }
    Ok(counts)
}
