//! Shared original XML graph reader; semantic admission belongs to its caller.
use super::{
    EngineeringAttribute, EngineeringError, EngineeringLimits, EngineeringNode, EngineeringWork,
    SourceSpan, decode_attribute, error, xml_error,
};
use crate::namespace::{NamespaceEvent, NamespaceReader};
use alloc::{borrow::ToOwned, vec::Vec};
pub(crate) fn nodes(
    input: &[u8],
    limits: EngineeringLimits,
    namespace: Option<&str>,
    max_payload: usize,
    work: &mut EngineeringWork<'_>,
) -> Result<(Vec<EngineeringNode>, usize), EngineeringError> {
    let zero = SourceSpan { start: 0, end: 0 };
    let mut payload = 0usize;
    let mut reader =
        NamespaceReader::with_limits(input, limits.xml).map_err(|e| xml_error(zero, &e))?;
    let mut nodes: Vec<EngineeringNode> = Vec::new();
    let mut stack = Vec::new();
    while let Some(event) = reader
        .next_spanned_event_cancellable(&mut || work.poll())
        .map_err(|e| {
            work.failure(reader.diagnostic_span())
                .unwrap_or_else(|| xml_error(reader.diagnostic_span(), &e))
        })?
    {
        work.checkpoint(event.span, 1)?;
        let empty = matches!(&event.value, NamespaceEvent::EmptyElement { .. });
        match event.value {
            NamespaceEvent::StartElement { name, attributes }
            | NamespaceEvent::EmptyElement { name, attributes } => {
                if nodes.len() >= limits.nodes {
                    return Err(error(event.span, "SCL_LIMIT", "element count"));
                }
                let node_bytes = core::mem::size_of::<EngineeringNode>()
                    .saturating_add(name.local_name.len())
                    .saturating_add(name.namespace_uri.map_or(0, str::len));
                charge(&mut payload, max_payload, event.span, node_bytes)?;
                work.checkpoint(event.span, node_bytes)?;
                let parent: Option<usize> = stack.last().copied();
                let opaque = name.namespace_uri != namespace
                    || name.local_name == "Private"
                    || parent.is_some_and(|index| nodes[index].opaque);
                let attributes = attributes
                    .into_iter()
                    .map(|a| {
                        charge(
                            &mut payload,
                            max_payload,
                            event.span,
                            a.value
                                .len()
                                .saturating_add(a.name.local_name.len())
                                .saturating_add(a.name.namespace_uri.map_or(0, str::len))
                                .saturating_add(core::mem::size_of::<EngineeringAttribute>()),
                        )?;
                        work.checkpoint(
                            event.span,
                            a.value
                                .len()
                                .saturating_add(a.name.local_name.len())
                                .saturating_add(a.name.namespace_uri.map_or(0, str::len))
                                .saturating_add(core::mem::size_of::<EngineeringAttribute>()),
                        )?;
                        Ok(EngineeringAttribute {
                            namespace: a.name.namespace_uri.unwrap_or("").to_owned(),
                            name: a.name.local_name.to_owned(),
                            value: decode_attribute(a.value, event.span)?,
                        })
                    })
                    .collect::<Result<Vec<_>, EngineeringError>>()?;
                let index = nodes.len();
                nodes.push(EngineeringNode {
                    namespace: name.namespace_uri.unwrap_or("").to_owned(),
                    name: name.local_name.to_owned(),
                    attributes,
                    span: event.span,
                    opening: event.span,
                    parent,
                    children: Vec::new(),
                    opaque,
                });
                if let Some(parent) = parent {
                    charge(
                        &mut payload,
                        max_payload,
                        event.span,
                        core::mem::size_of::<usize>(),
                    )?;
                    nodes[parent].children.push(index);
                }
                if !empty {
                    stack.push(index);
                }
            }
            NamespaceEvent::EndElement { .. } => {
                let index = stack
                    .pop()
                    .ok_or_else(|| error(event.span, "SCL_XML", "unmatched end"))?;
                nodes[index].span.end = event.span.end;
            }
            _ => {}
        }
    }
    Ok((nodes, payload))
}
pub(super) fn charge(
    used: &mut usize,
    limit: usize,
    span: SourceSpan,
    bytes: usize,
) -> Result<(), EngineeringError> {
    *used = used
        .checked_add(bytes)
        .filter(|sum| *sum <= limit)
        .ok_or_else(|| error(span, "SCL_LIMIT", "retained graph payload"))?;
    Ok(())
}
