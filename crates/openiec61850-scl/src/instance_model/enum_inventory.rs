use super::{InstanceErrorKind as E, InstanceModel, unique_declaration};
use crate::type_model::{CheckedEnum, DataAttribute, DataObjectMember};
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

/// Template containing a DA or BDA. IDs are scoped by template kind.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum EnumDeclarationOwner<'a> {
    DataObjectType(&'a str),
    DataAttributeType(&'a str),
}

/// Model-defined enumerations reachable from one logical node's declarations.
pub struct NodeEnumInventory<'a> {
    /// Each reachable EnumType indexed once, including unassigned catalogs.
    pub catalogs: BTreeMap<&'a str, CheckedEnum<'a>>,
    /// Catalog ID for each (containing template, member name) pair.
    pub members: BTreeMap<(EnumDeclarationOwner<'a>, &'a str), &'a str>,
}

// Keep ambiguity local to the selected graph, including for edited models.
fn declarations<T>(items: &[T], id: impl Fn(&T) -> &str) -> BTreeMap<&str, Option<&T>> {
    let mut index = BTreeMap::new();
    for item in items {
        index
            .entry(id(item))
            .and_modify(|entry| *entry = None)
            .or_insert(Some(item));
    }
    index
}

fn resolve<'a, T>(index: &BTreeMap<&str, Option<&'a T>>, id: &str) -> Result<&'a T, E> {
    match index.get(id) {
        Some(Some(value)) => Ok(value),
        Some(None) => Err(E::DuplicatePath(id.into())),
        None => Err(E::UnknownType(id.into())),
    }
}

impl<'a> NodeEnumInventory<'a> {
    fn inspect(
        &mut self,
        owner: EnumDeclarationOwner<'a>,
        attribute: &'a DataAttribute,
        enums: &BTreeMap<&str, Option<&'a crate::type_model::EnumType>>,
        pending: &mut Vec<EnumDeclarationOwner<'a>>,
    ) -> Result<(), E> {
        match attribute.basic_type.as_str() {
            "Struct" => {
                let id = attribute
                    .type_id
                    .as_deref()
                    .ok_or(E::InvalidAttribute("type"))?;
                pending.push(EnumDeclarationOwner::DataAttributeType(id));
            }
            "Enum" => {
                let id = attribute
                    .type_id
                    .as_deref()
                    .ok_or(E::InvalidAttribute("type"))?;
                if let alloc::collections::btree_map::Entry::Vacant(entry) = self.catalogs.entry(id)
                {
                    let catalog = crate::type_model::index_enum_declaration(resolve(enums, id)?)
                        .ok_or(E::InvalidAttribute("EnumType"))?;
                    entry.insert(catalog);
                }
                self.members.insert((owner, &attribute.name), id);
            }
            _ => (),
        }
        Ok(())
    }
}

impl InstanceModel {
    /// Discover Enum DA and BDA catalogs without requiring object or class names.
    /// Follows SDO and Struct declarations. Arrays and shared templates are
    /// represented once; use effective_initial_enums for an indexed instance path.
    ///
    /// # Errors
    /// Missing node, missing or ambiguous reachable declarations, duplicate members,
    /// or an invalid reachable EnumType.
    pub fn node_enum_inventory(&self, node_index: usize) -> Result<NodeEnumInventory<'_>, E> {
        use EnumDeclarationOwner::{DataAttributeType as Structure, DataObjectType as Object};
        let node = self
            .logical_nodes
            .get(node_index)
            .ok_or_else(|| E::InvalidIndex("logical node".into()))?;
        let ln = unique_declaration(
            self.types
                .logical_node_types
                .iter()
                .filter(|n| n.id == node.type_id),
            &node.type_id,
            E::UnknownType,
        )?;
        let objects = declarations(&self.types.data_object_types, |ty| &ty.id);
        let structures = declarations(&self.types.data_attribute_types, |ty| &ty.id);
        let enums = declarations(&self.types.enum_types, |ty| &ty.id);
        let mut inventory = NodeEnumInventory {
            catalogs: BTreeMap::new(),
            members: BTreeMap::new(),
        };
        let mut names = BTreeSet::new();
        let mut pending = Vec::new();
        for object in &ln.data_objects {
            if !names.insert(object.name.as_str()) {
                return Err(E::DuplicatePath(object.name.clone()));
            }
            pending.push(Object(object.type_id.as_str()));
        }
        let mut visited = BTreeSet::new();
        while let Some(owner) = pending.pop() {
            if !visited.insert(owner) {
                continue;
            }
            names.clear();
            match owner {
                Object(id) => {
                    for field in &resolve(&objects, id)?.members {
                        let name = match field {
                            DataObjectMember::Attribute(a) => {
                                inventory.inspect(owner, a, &enums, &mut pending)?;
                                &a.name
                            }
                            DataObjectMember::Structured(o, _) => {
                                pending.push(Object(o.type_id.as_str()));
                                &o.name
                            }
                        };
                        if !names.insert(name) {
                            return Err(E::DuplicatePath(name.clone()));
                        }
                    }
                }
                Structure(id) => {
                    for a in &resolve(&structures, id)?.attributes {
                        if !names.insert(&a.name) {
                            return Err(E::DuplicatePath(a.name.clone()));
                        }
                        inventory.inspect(owner, a, &enums, &mut pending)?;
                    }
                }
            }
        }
        Ok(inventory)
    }
}
