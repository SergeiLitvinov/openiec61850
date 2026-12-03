//! Structural FC/DO access shares one value store; projections authorize selected leaves.
//! Verification: PROVISIONAL, project authorization policy (not inferred IEC rules).
use super::{
    AccessResult, AssociationId, Data, FixedMmsModel, OBJECT_NON_EXISTENT, ObjectName,
    VariableSpecification, select_data, type_attributes,
};
use alloc::vec::Vec;
use openiec61850_mms::variable_access::AlternateAccessBranch;
use openiec61850_mms::variable_access::type_description::{TypeComponent, TypeDescription};
pub(super) mod write;
struct Node {
    name: Vec<u8>,
    leaf: Option<usize>,
    children: Vec<Self>,
}
impl FixedMmsModel {
    fn aggregate_tree(&self, name: ObjectName<'_>) -> Option<Vec<Node>> {
        let ObjectName::DomainSpecific { domain_id, item_id } = name else {
            return None;
        };
        // Only FC-constrained names may be composed; never invent a mixed-FC LN structure.
        if !item_id.contains(&b'$') || self.position(name).is_some() {
            return None;
        }
        let mut prefix = item_id.to_vec();
        prefix.push(b'$');
        let mut roots = Vec::new();
        let mut remaining = 1024usize;
        for (index, variable) in self.variables.iter().enumerate() {
            if variable.domain != domain_id {
                continue;
            }
            let Some(suffix) = variable.item.strip_prefix(prefix.as_slice()) else {
                continue;
            };
            let path: Vec<_> = suffix.split(|b| *b == b'$').collect();
            if path.len() > 32 || path.iter().any(|part| part.is_empty()) {
                return None;
            }
            insert(&mut roots, &path, index, &mut remaining)?;
        }
        (!roots.is_empty()).then_some(roots)
    }
    pub(super) fn aggregate_event_tree(
        &self,
        name: ObjectName<'_>,
        leaf: &impl Fn(usize) -> Result<Data<'static>, super::FixedModelError>,
    ) -> Option<Result<Data<'static>, super::FixedModelError>> {
        fn build(
            nodes: &[Node],
            leaf: &impl Fn(usize) -> Result<Data<'static>, super::FixedModelError>,
        ) -> Result<Data<'static>, super::FixedModelError> {
            nodes
                .iter()
                .map(|node| match node.leaf {
                    Some(index) => leaf(index),
                    None => build(&node.children, leaf),
                })
                .collect::<Result<Vec<_>, _>>()
                .map(Data::Structure)
        }
        Some(build(&self.aggregate_tree(name)?, leaf))
    }
    pub(super) fn aggregate_type(&self, name: ObjectName<'_>) -> Option<TypeDescription> {
        let tree = self.aggregate_tree(name)?;
        self.aggregate_schema(&tree)
    }
    pub(super) fn aggregate_sources_permitted(
        &self,
        spec: &VariableSpecification<'_>,
        permit: &impl Fn(usize) -> bool,
    ) -> Option<bool> {
        Some(selected_permitted(
            &self.aggregate_tree(spec.name)?,
            spec.alternate_access.as_ref(),
            permit,
        ))
    }
    fn aggregate_schema(&self, tree: &[Node]) -> Option<TypeDescription> {
        let fields = tree
            .iter()
            .map(|node| {
                Some(TypeComponent {
                    name: Some(node.name.clone()),
                    description: match node.leaf {
                        Some(index) => self.variable_types[index].clone()?,
                        None => self.aggregate_schema(&node.children)?,
                    },
                })
            })
            .collect::<Option<Vec<_>>>()?;
        Some(TypeDescription::Structure(fields))
    }
    fn aggregate_values<'a>(&'a self, tree: &[Node], owner: AssociationId) -> Option<Data<'a>> {
        let fields = tree
            .iter()
            .map(|node| match node.leaf {
                Some(index) => {
                    let variable = &self.variables[index];
                    match self.read_specification_for(
                        &VariableSpecification {
                            name: ObjectName::DomainSpecific {
                                domain_id: &variable.domain,
                                item_id: &variable.item,
                            },
                            alternate_access: None,
                        },
                        owner,
                    ) {
                        AccessResult::Success(value) => Some(value),
                        AccessResult::Failure(_) => None,
                    }
                }
                None => self.aggregate_values(&node.children, owner),
            })
            .collect::<Option<Vec<_>>>()?;
        Some(Data::Structure(fields))
    }
    pub(super) fn read_aggregate<'a>(
        &'a self,
        spec: &VariableSpecification<'_>,
        owner: AssociationId,
    ) -> Option<AccessResult<'a>> {
        self.read_aggregate_guarded(spec, owner, &|_| true)
    }
    pub(super) fn read_aggregate_guarded<'a>(
        &'a self,
        spec: &VariableSpecification<'_>,
        owner: AssociationId,
        permit: &impl Fn(usize) -> bool,
    ) -> Option<AccessResult<'a>> {
        let tree = self.aggregate_tree(spec.name)?;
        if !selected_permitted(&tree, spec.alternate_access.as_ref(), permit) {
            return Some(AccessResult::Failure(super::OBJECT_ACCESS_DENIED));
        }
        let value = self.aggregate_values(&tree, owner).and_then(|value| {
            let kind = self.aggregate_schema(&tree)?;
            select_data(
                value,
                spec.alternate_access.as_ref(),
                &type_attributes::schema(&kind),
            )
        });
        Some(value.map_or(
            AccessResult::Failure(OBJECT_NON_EXISTENT),
            AccessResult::Success,
        ))
    }
}
fn insert(nodes: &mut Vec<Node>, path: &[&[u8]], leaf: usize, remaining: &mut usize) -> Option<()> {
    let (&name, rest) = path.split_first()?;
    let index = if let Some(index) = nodes.iter().position(|node| node.name == name) {
        index
    } else {
        *remaining = remaining.checked_sub(1)?;
        nodes.push(Node {
            name: name.to_vec(),
            leaf: None,
            children: Vec::new(),
        });
        nodes.len() - 1
    };
    let node = &mut nodes[index];
    if rest.is_empty() {
        if node.leaf.is_some() || !node.children.is_empty() {
            return None;
        }
        node.leaf = Some(leaf);
        Some(())
    } else {
        if node.leaf.is_some() {
            return None;
        }
        insert(&mut node.children, rest, leaf, remaining)
    }
}

// Virtual nodes are Structures; only Component selects descend through them. Once
// a stored leaf is reached its original declaration must be authorized, even when
// subsequent steps select an element/component of that declaration. Shape/path
// validity is still checked by the existing value-selection engine after admission.
fn permitted(nodes: &[Node], permit: &impl Fn(usize) -> bool) -> bool {
    nodes.iter().all(|node| {
        node.leaf
            .map_or_else(|| permitted(&node.children, permit), permit)
    })
}
fn permitted_path(
    nodes: &[Node],
    path: &[super::AlternateAccessStep<'_>],
    permit: &impl Fn(usize) -> bool,
) -> bool {
    let Some((step, rest)) = path.split_first() else {
        return permitted(nodes, permit);
    };
    let super::AlternateAccessStep::Component(name) = step else {
        // An array selector cannot project the virtual Structure; ordinary selection rejects it.
        return true;
    };
    let Some(node) = nodes.iter().find(|node| node.name == *name) else {
        return true;
    };
    node.leaf
        .map_or_else(|| permitted_path(&node.children, rest, permit), permit)
}
fn selected_permitted(
    nodes: &[Node],
    access: Option<&super::AlternateAccess<'_>>,
    permit: &impl Fn(usize) -> bool,
) -> bool {
    match access {
        None => permitted(nodes, permit),
        Some(super::AlternateAccess::Component(name)) => permitted_path(
            nodes,
            &[super::AlternateAccessStep::Component(name)],
            permit,
        ),
        Some(super::AlternateAccess::Path(path)) => permitted_path(nodes, path, permit),
        Some(super::AlternateAccess::Branches(branches)) => branches.iter().all(|branch| {
            let (AlternateAccessBranch::Unnamed(path) | AlternateAccessBranch::Named { path, .. }) =
                branch;
            permitted_path(nodes, path, permit)
        }),
        Some(
            super::AlternateAccess::Index(_)
            | super::AlternateAccess::IndexRange { .. }
            | super::AlternateAccess::AllElements,
        ) => true,
    }
}
