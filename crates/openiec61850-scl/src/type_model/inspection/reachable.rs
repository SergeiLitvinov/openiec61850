//! Possible DAI owners in an incomplete graph, using original declarations (including duplicates).
use super::{
    BTreeMap, BTreeSet, TypeInspectionLimits, TypeModelError, TypeModelErrorKind, Vec, fail,
};
use crate::engineering::{EngineeringLimits, EngineeringNode, EngineeringWork};
use crate::version::SCL_NAMESPACE;

enum Path {
    Outside,
    Unknown,
    Templates(BTreeSet<usize>),
}

fn target_kind(owner: &str, member: &EngineeringNode) -> Option<&'static str> {
    match (owner, member.name.as_str()) {
        ("LNodeType", "DO") | ("DOType", "SDO") => Some("DOType"),
        ("DOType", "DA") | ("DAType", "BDA") if member.attribute("bType") == Some("Struct") => {
            Some("DAType")
        }
        _ => None,
    }
}

#[allow(clippy::too_many_lines, reason = "Keep the ordered steps together")]
fn candidates(
    input: &[u8],
    limits: TypeInspectionLimits,
    quota: usize,
    work: &mut EngineeringWork<'_>,
) -> Result<BTreeSet<usize>, crate::engineering::EngineeringError> {
    let (nodes, _) = crate::engineering::raw::nodes(
        input,
        EngineeringLimits {
            xml: limits.types.validation.xml,
            nodes: quota,
        },
        Some(SCL_NAMESPACE),
        quota,
        work,
    )?;
    let mut templates = BTreeMap::<(&str, &str), Vec<usize>>::new();
    for (i, n) in nodes.iter().enumerate() {
        work.checkpoint(n.opening, 1)?;
        if !n.opaque
            && matches!(n.name.as_str(), "LNodeType" | "DOType" | "DAType")
            && n.parent
                .is_some_and(|p| nodes[p].name == "DataTypeTemplates" && nodes[p].parent == Some(0))
            && let Some(id) = n.attribute("id")
        {
            templates.entry((&n.name, id)).or_default().push(i);
        }
    }

    let mut unknown = BTreeSet::new();
    let mut named = BTreeSet::new();
    let mut stack: Vec<(usize, Path)> = Vec::new();
    for (i, n) in nodes.iter().enumerate() {
        work.checkpoint(n.opening, 1)?;
        while stack.last().is_some_and(|(p, _)| Some(*p) != n.parent) {
            stack.pop();
        }
        let parent = stack.last().map(|(_, s)| s);
        let scope = match n.name.as_str() {
            _ if n.opaque => Path::Outside,
            "LN" | "LN0" => match n
                .attribute("lnType")
                .and_then(|id| templates.get(&("LNodeType", id)))
            {
                Some(rows) => {
                    work.checkpoint(n.opening, rows.len())?;
                    Path::Templates(rows.iter().copied().collect())
                }
                None => Path::Unknown,
            },
            "DOI" | "SDI" => match parent {
                Some(Path::Templates(owners)) => {
                    let mut next = BTreeSet::new();
                    let mut unresolved = false;
                    for &owner in owners {
                        let ty = &nodes[owner];
                        work.checkpoint(n.opening, ty.children.len().max(1))?;
                        for &child in &ty.children {
                            let m = &nodes[child];
                            if m.opaque || m.attribute("name") != n.attribute("name") {
                                continue;
                            }
                            if let Some(kind) = target_kind(&ty.name, m) {
                                if let Some(rows) = m
                                    .attribute("type")
                                    .and_then(|id| templates.get(&(kind, id)))
                                {
                                    work.checkpoint(n.opening, rows.len())?;
                                    next.extend(rows.iter().copied());
                                } else {
                                    unresolved = true;
                                }
                            }
                        }
                    }
                    if unresolved || next.is_empty() {
                        Path::Unknown
                    } else {
                        Path::Templates(next)
                    }
                }
                _ => Path::Unknown,
            },
            "DAI" => {
                if let Some(name) = n.attribute("name") {
                    match parent {
                        Some(Path::Templates(owners)) => {
                            work.checkpoint(n.opening, owners.len())?;
                            named.extend(owners.iter().map(|&o| (o, name)));
                        }
                        _ => {
                            unknown.insert(name);
                        }
                    }
                }
                Path::Outside
            }
            _ => Path::Outside,
        };
        stack.push((i, scope));
    }

    let mut result = BTreeSet::new();
    for n in &nodes {
        work.checkpoint(n.opening, 1)?;
        if !n.opaque
            && matches!(n.name.as_str(), "DA" | "BDA" | "SDO")
            && let (Some(p), Some(token)) = (n.parent, n.attribute("count"))
        {
            let name = token.trim_matches(crate::lexical::XML_WHITESPACE);
            if unknown.contains(name) || named.contains(&(p, name)) {
                result.insert(n.opening.start);
            }
        }
    }
    Ok(result)
}

pub(super) fn candidate_bounds(
    input: &[u8],
    limits: TypeInspectionLimits,
    used: &mut usize,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<BTreeSet<usize>, TypeModelError> {
    let remaining = limits.max_work.saturating_sub(*used);
    let mut work = EngineeringWork::new(remaining, cancelled);
    let result = candidates(input, limits, remaining, &mut work);
    *used += work.used();
    result.map_err(|e| match e.code {
        "SCL_CANCELLED" => fail(
            e.span,
            TypeModelErrorKind::Namespace(crate::namespace::NamespaceError::Cancelled),
        ),
        "SCL_LIMIT" => fail(
            e.span,
            TypeModelErrorKind::ResourceLimit("inspection work", limits.max_work),
        ),
        _ => fail(
            e.span,
            TypeModelErrorKind::InvalidAttribute("inspection source"),
        ),
    })
}
