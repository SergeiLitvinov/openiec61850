//! One normalized declaration flatten/link pass shared by Rust navigation and the C inspector.
use super::super::{DataAttribute, DataObjectMember, TypeModel, ValueKind};
use super::{DeclarationNode, OwnedDeclarationRow, Vec};
use alloc::{collections::BTreeMap, string::String};
fn push(
    rows: &mut Vec<OwnedDeclarationRow>,
    kind: u32,
    parent: usize,
    first: String,
    second: String,
) -> usize {
    let index = rows.len();
    rows.push(OwnedDeclarationRow {
        issue: 0,
        incomplete: false,
        node: DeclarationNode {
            kind,
            parent,
            reference: usize::MAX,
            ..Default::default()
        },
        fields: [first, second, String::new(), String::new()],
    });
    index
}
fn attribute(
    rows: &mut Vec<OwnedDeclarationRow>,
    kind: u32,
    parent: usize,
    value: DataAttribute,
    cancelled: &mut dyn FnMut() -> bool,
) -> Option<()> {
    let index = push(rows, kind, parent, value.name, value.basic_type);
    let row = &mut rows[index];
    row.node.count = value.count;
    row.node.value_kind = match value.value_kind {
        ValueKind::Spec => 1,
        ValueKind::Conf => 2,
        ValueKind::ReadOnly => 3,
        ValueKind::Set => 4,
    };
    row.node.flags = (u32::from(value.trigger_options.data_change) << 1)
        | (u32::from(value.trigger_options.quality_change) << 2)
        | (u32::from(value.trigger_options.data_update) << 3)
        | (u32::from(value.value_import) << 4)
        | (u32::from(value.type_id.is_some()) << 6)
        | (u32::from(value.functional_constraint.is_some()) << 7);
    row.fields[2] = value.type_id.unwrap_or_default();
    row.fields[3] = value.functional_constraint.unwrap_or_default();
    for initial in value.initial_values {
        if cancelled() {
            return None;
        }
        let child = push(rows, 10, index, initial.lexical, String::new());
        rows[child].node.flags = u32::from(initial.setting_group.is_some()) << 5;
        rows[child].node.setting_group = initial.setting_group.unwrap_or_default();
    }
    Some(())
}
/// Normalize the existing typed declarations without reparsing XML or expanding arrays.
/// Local-inspection mode preserves missing/ambiguous references as local issue rows.
/// Returns None on cancellation or a missing reference in strict mode. No source authority
/// or whole-document validity is created; row order matches TypeInspection::sources.
pub fn flatten(
    model: TypeModel,
    cancelled: &mut dyn FnMut() -> bool,
    inspection: bool,
) -> Option<Vec<OwnedDeclarationRow>> {
    let mut rows = Vec::new();
    for ln in model.logical_node_types {
        if cancelled() {
            return None;
        }
        let parent = push(&mut rows, 1, usize::MAX, ln.id, ln.class);
        for member in ln.data_objects {
            if cancelled() {
                return None;
            }
            let i = push(&mut rows, 5, parent, member.name, String::new());
            rows[i].node.flags = u32::from(member.transient) | (1 << 6);
            rows[i].fields[2] = member.type_id;
        }
    }
    for object in model.data_object_types {
        if cancelled() {
            return None;
        }
        let parent = push(&mut rows, 2, usize::MAX, object.id, object.cdc);
        for member in object.members {
            if cancelled() {
                return None;
            }
            match member {
                DataObjectMember::Attribute(value) => {
                    attribute(&mut rows, 7, parent, value, cancelled)?;
                }
                DataObjectMember::Structured(value, count) => {
                    let i = push(&mut rows, 6, parent, value.name, String::new());
                    rows[i].node.flags = u32::from(value.transient) | (1 << 6);
                    rows[i].node.count = count;
                    rows[i].fields[2] = value.type_id;
                }
            }
        }
    }
    for da in model.data_attribute_types {
        if cancelled() {
            return None;
        }
        let parent = push(&mut rows, 3, usize::MAX, da.id, String::new());
        for value in da.attributes {
            if cancelled() {
                return None;
            }
            attribute(&mut rows, 8, parent, value, cancelled)?;
        }
    }
    for enumeration in model.enum_types {
        if cancelled() {
            return None;
        }
        let parent = push(&mut rows, 4, usize::MAX, enumeration.id, String::new());
        for value in enumeration.values {
            if cancelled() {
                return None;
            }
            let i = push(&mut rows, 9, parent, value.value, String::new());
            rows[i].node.ordinal = value.ordinal;
        }
    }
    link(&mut rows, cancelled, inspection)?;
    Some(rows)
}
fn link(
    rows: &mut [OwnedDeclarationRow],
    cancelled: &mut dyn FnMut() -> bool,
    inspection: bool,
) -> Option<()> {
    // Index by template kind too: identifiers from different namespaces may be equal.
    let mut keys = BTreeMap::new();
    for (i, row) in rows.iter().enumerate() {
        if cancelled() {
            return None;
        }
        if row.node.kind <= 4 {
            keys.entry((row.node.kind, row.fields[0].clone()))
                .and_modify(|value| *value = None)
                .or_insert(Some(i));
        }
    }
    for row in rows {
        if cancelled() {
            return None;
        }
        if row.node.kind <= 4 && keys.get(&(row.node.kind, row.fields[0].clone())) == Some(&None) {
            row.issue = 202;
        }
        let target = match row.node.kind {
            5 | 6 => 2,
            7 | 8 if row.fields[1] == "Struct" => 3,
            7 | 8 if row.fields[1] == "Enum" => 4,
            _ => continue,
        };
        row.node.reference = keys
            .get(&(target, row.fields[2].clone()))
            .copied()
            .flatten()
            .unwrap_or(usize::MAX);
        if row.node.reference == usize::MAX {
            if !inspection {
                return None;
            }
            row.issue = if keys.contains_key(&(target, row.fields[2].clone())) {
                202
            } else {
                205
            };
        }
    }
    Some(())
}
