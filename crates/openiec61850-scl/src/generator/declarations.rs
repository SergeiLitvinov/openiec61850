//! Static template and instance declarations accompanying the exact engineering source.
use super::{
    GeneratorError, GeneratorLimits, Language, Output, c_string, rust_string, write_engineering,
};
use crate::{
    engineering::EngineeringDocument,
    instance_model::InstanceModel,
    type_model::{DataAttribute, DataObjectMember, ValueKind},
};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
#[derive(Clone, Copy)]
struct Row<'a> {
    kind: &'a str,
    owner: &'a str,
    name: &'a str,
    target: &'a str,
    basic: &'a str,
    fc: &'a str,
    count: u32,
    flags: u8,
    value_kind: u8,
    ordinal: i32,
}
fn kind(value: ValueKind) -> u8 {
    match value {
        ValueKind::Spec => 0,
        ValueKind::Conf => 1,
        ValueKind::ReadOnly => 2,
        ValueKind::Set => 3,
    }
}
fn row(output: &mut Output, language: Language, value: Row<'_>) -> Result<(), GeneratorError> {
    let quote = if language == Language::Rust {
        rust_string
    } else {
        c_string
    };
    if language == Language::Rust {
        output.line(format_args!("SclDeclaration {{ kind: {}, owner: {}, name: {}, target: {}, basic_type: {}, fc: {}, count: {}, flags: {}, value_kind: {}, ordinal: {} }},",
            quote(value.kind), quote(value.owner), quote(value.name), quote(value.target), quote(value.basic), quote(value.fc),
            value.count, value.flags, value.value_kind, value.ordinal))
    } else {
        output.line(format_args!(
            "{{ {}, {}, {}, {}, {}, {}, {}, {}, {}, {} }},",
            quote(value.kind),
            quote(value.owner),
            quote(value.name),
            quote(value.target),
            quote(value.basic),
            quote(value.fc),
            value.count,
            value.flags,
            value.value_kind,
            value.ordinal
        ))
    }
}
fn attribute(
    output: &mut Output,
    language: Language,
    owner: &str,
    value: &DataAttribute,
    bda: bool,
) -> Result<(), GeneratorError> {
    let flags = u8::from(value.trigger_options.data_change)
        | (u8::from(value.trigger_options.quality_change) << 1)
        | (u8::from(value.trigger_options.data_update) << 2)
        | (u8::from(value.value_import) << 4);
    row(
        output,
        language,
        Row {
            kind: if bda { "BDA" } else { "DA" },
            owner,
            name: &value.name,
            target: value.type_id.as_deref().unwrap_or(""),
            basic: &value.basic_type,
            fc: value.functional_constraint.as_deref().unwrap_or(""),
            count: value.count,
            flags,
            value_kind: kind(value.value_kind),
            ordinal: 0,
        },
    )
}
/// Generate hierarchy, source-preserving engineering tables, type declarations and instance values.
/// Type/member order is stable; typed references carry their SCL type IDs and basic-type discriminator.
/// Flags: dchg=1, qchg=2, dupd=4, transient=8, valImport=16. Value kind: Spec=0, Conf=1, RO=2, Set=3,
/// unspecified instance override=255. Value setting-group zero means the ungrouped default.
/// # Errors
/// Output/resource/format limits. Both arguments must originate from the same source document.
pub fn generate_model(
    model: &InstanceModel,
    document: &EngineeringDocument,
    language: Language,
    limits: GeneratorLimits,
) -> Result<String, GeneratorError> {
    generate_model_cancellable(model, document, language, limits, &mut || false)
}

/// Generate the complete static model with cooperative cancellation.
///
/// # Errors
/// Formatting, output quota or cancellation. Both inputs must come from the same document.
#[allow(
    clippy::too_many_lines,
    reason = "deterministic sequential emission of the complete declaration tables"
)]
pub fn generate_model_cancellable(
    model: &InstanceModel,
    document: &EngineeringDocument,
    language: Language,
    limits: GeneratorLimits,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<String, GeneratorError> {
    generate_model_with_locations(model, document, language, limits, cancelled, None)
}

#[allow(
    clippy::too_many_lines,
    reason = "Keep deterministic declaration emission and its shared output budget together"
)]
#[allow(
    clippy::format_push_string,
    reason = "Format generated text in complete fragments"
)]
pub(super) fn generate_model_with_locations(
    model: &InstanceModel,
    document: &EngineeringDocument,
    language: Language,
    limits: GeneratorLimits,
    cancelled: &mut dyn FnMut() -> bool,
    locations: Option<&crate::instance_model::Locations>,
) -> Result<String, GeneratorError> {
    let mut output = Output::new(limits.max_output_size, cancelled);
    write_engineering(&model.runtime, document, language, &mut output)?;
    if language == Language::Rust {
        output.push("\n#[derive(Clone, Copy, Debug)]\npub struct SclDeclaration { pub kind: &'static str, pub owner: &'static str, pub name: &'static str, pub target: &'static str, pub basic_type: &'static str, pub fc: &'static str, pub count: u32, pub flags: u8, pub value_kind: u8, pub ordinal: i32 }\npub static SCL_DECLARATIONS: &[SclDeclaration] = &[\n")?;
    } else {
        output.push("\ntypedef struct { const char *kind, *owner, *name, *target, *basic_type, *fc; unsigned long count; unsigned flags, value_kind; long ordinal; } openiec61850_scl_declaration;\nstatic const openiec61850_scl_declaration openiec61850_scl_declarations[] = {\n")?;
    }
    let mut count = 0usize;
    for (index, node) in model.types.logical_node_types.iter().enumerate() {
        let location = locations.map(|locations| &locations.types.ln[index]);
        output.span = location.map(|location| location.span);
        row(
            &mut output,
            language,
            Row {
                kind: "LNodeType",
                owner: "",
                name: &node.id,
                target: "",
                basic: &node.class,
                fc: "",
                count: 0,
                flags: 0,
                value_kind: 255,
                ordinal: 0,
            },
        )?;
        count += 1;
        for (index, object) in node.data_objects.iter().enumerate() {
            output.span = location.map(|location| location.members[index].span);
            row(
                &mut output,
                language,
                Row {
                    kind: "DO",
                    owner: &node.id,
                    name: &object.name,
                    target: &object.type_id,
                    basic: "",
                    fc: "",
                    count: 0,
                    flags: u8::from(object.transient) * 8,
                    value_kind: 255,
                    ordinal: 0,
                },
            )?;
            count += 1;
        }
    }
    for (index, object) in model.types.data_object_types.iter().enumerate() {
        let location = locations.map(|locations| &locations.types.object[index]);
        output.span = location.map(|location| location.span);
        row(
            &mut output,
            language,
            Row {
                kind: "DOType",
                owner: "",
                name: &object.id,
                target: "",
                basic: &object.cdc,
                fc: "",
                count: 0,
                flags: 0,
                value_kind: 255,
                ordinal: 0,
            },
        )?;
        count += 1;
        for (index, member) in object.members.iter().enumerate() {
            output.span = location.map(|location| location.members[index].span);
            match member {
                DataObjectMember::Attribute(value) => {
                    attribute(&mut output, language, &object.id, value, false)?;
                }
                DataObjectMember::Structured(value, size) => row(
                    &mut output,
                    language,
                    Row {
                        kind: "SDO",
                        owner: &object.id,
                        name: &value.name,
                        target: &value.type_id,
                        basic: "",
                        fc: "",
                        count: *size,
                        flags: u8::from(value.transient) * 8,
                        value_kind: 255,
                        ordinal: 0,
                    },
                )?,
            }
            count += 1;
        }
    }
    for (index, object) in model.types.data_attribute_types.iter().enumerate() {
        let location = locations.map(|locations| &locations.types.attribute[index]);
        output.span = location.map(|location| location.span);
        row(
            &mut output,
            language,
            Row {
                kind: "DAType",
                owner: "",
                name: &object.id,
                target: "",
                basic: "",
                fc: "",
                count: 0,
                flags: 0,
                value_kind: 255,
                ordinal: 0,
            },
        )?;
        count += 1;
        for (index, value) in object.attributes.iter().enumerate() {
            output.span = location.map(|location| location.members[index].span);
            attribute(&mut output, language, &object.id, value, true)?;
            count += 1;
        }
    }
    for (index, enumeration) in model.types.enum_types.iter().enumerate() {
        let location = locations.map(|locations| &locations.types.enumeration[index]);
        output.span = location.map(|location| location.span);
        row(
            &mut output,
            language,
            Row {
                kind: "EnumType",
                owner: "",
                name: &enumeration.id,
                target: "",
                basic: "",
                fc: "",
                count: 0,
                flags: 0,
                value_kind: 255,
                ordinal: 0,
            },
        )?;
        count += 1;
        for (index, value) in enumeration.values.iter().enumerate() {
            output.span = location.map(|location| location.members[index].span);
            row(
                &mut output,
                language,
                Row {
                    kind: "EnumVal",
                    owner: &enumeration.id,
                    name: &value.value,
                    target: "",
                    basic: "",
                    fc: "",
                    count: 0,
                    flags: 0,
                    value_kind: 255,
                    ordinal: value.ordinal,
                },
            )?;
            count += 1;
        }
    }
    for (node_index, node) in model.logical_nodes.iter().enumerate() {
        let location = locations.map(|locations| &locations.nodes[node_index]);
        output.span = location.map(|location| location.span);
        let owner = format!(
            "{}/{}/{}/{}",
            node.ied_name, node.access_point_name, node.logical_device_inst, node.name
        );
        row(
            &mut output,
            language,
            Row {
                kind: "LN",
                owner: &owner,
                name: &node.name,
                target: &node.type_id,
                basic: "",
                fc: "",
                count: 0,
                flags: 0,
                value_kind: 255,
                ordinal: 0,
            },
        )?;
        count += 1;
        for (object_index, object) in node.data_objects.iter().enumerate() {
            let object_name = object.index.map_or_else(
                || object.name.clone(),
                |index| format!("{}[{index}]", object.name),
            );
            for (parent, fields) in core::iter::once((&[][..], &object.array_counts)).chain(
                object
                    .nested_array_counts
                    .iter()
                    .map(|(p, m)| (p.as_slice(), m)),
            ) {
                let mut prefix = object_name.clone();
                for component in parent {
                    prefix.push('.');
                    prefix.push_str(&component.name);
                    if let Some(i) = component.index {
                        prefix.push_str(&format!("[{i}]"));
                    }
                }
                for (member, size) in fields {
                    output.span = location.map(|loc| loc.objects[object_index].span);
                    row(
                        &mut output,
                        language,
                        Row {
                            kind: "ArrayCount",
                            owner: &owner,
                            name: &format!("{prefix}.{member}"),
                            target: "",
                            basic: "",
                            fc: "",
                            count: *size,
                            flags: 0,
                            value_kind: 255,
                            ordinal: 0,
                        },
                    )?;
                    count += 1;
                }
            }
            for (index, value) in object.overrides.iter().enumerate() {
                output.span =
                    location.map(|location| location.objects[object_index].overrides[index].span);
                let path = value
                    .path
                    .iter()
                    .map(|p| {
                        p.index
                            .map_or_else(|| p.name.clone(), |i| format!("{}[{i}]", p.name))
                    })
                    .collect::<Vec<_>>()
                    .join(".");
                row(
                    &mut output,
                    language,
                    Row {
                        kind: "DAI",
                        owner: &owner,
                        name: &format!("{object_name}.{path}"),
                        target: "",
                        basic: "",
                        fc: "",
                        count: 0,
                        flags: match value.value_import {
                            None => 0,
                            Some(false) => 32,
                            Some(true) => 48,
                        },
                        value_kind: value.value_kind.map_or(255, kind),
                        ordinal: 0,
                    },
                )?;
                count += 1;
            }
        }
    }
    output.span = None;
    if language == Language::Rust {
        output.push("];\n")?;
    } else {
        if count == 0 {
            output.push("{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },\n")?;
        }
        output.line(format_args!(
            "}};\nstatic const size_t openiec61850_scl_declaration_count = {count};"
        ))?;
    }
    if language == Language::Rust {
        output.push("#[derive(Clone, Copy, Debug)]\npub struct SclInitialValue { pub owner_kind: &'static str, pub owner: &'static str, pub path: &'static str, pub setting_group: u32, pub lexical: &'static str }\npub static SCL_INITIAL_VALUES: &[SclInitialValue] = &[\n")?;
    } else {
        output.push("typedef struct { const char *owner_kind, *owner, *path; unsigned long setting_group; const char *lexical; } openiec61850_scl_initial_value;\nstatic const openiec61850_scl_initial_value openiec61850_scl_initial_values[] = {\n")?;
    }
    let quote = if language == Language::Rust {
        rust_string
    } else {
        c_string
    };
    let mut count = 0;
    let mut value = |kind: &str,
                     owner: &str,
                     path: &str,
                     group: Option<u32>,
                     lexical: &str,
                     span|
     -> Result<(), GeneratorError> {
        output.span = span;
        if language == Language::Rust {
            output.line(format_args!("SclInitialValue {{ owner_kind: {}, owner: {}, path: {}, setting_group: {}, lexical: {} }},",
            quote(kind), quote(owner), quote(path), group.unwrap_or(0), quote(lexical)))?;
        } else {
            output.line(format_args!(
                "{{ {}, {}, {}, {}, {} }},",
                quote(kind),
                quote(owner),
                quote(path),
                group.unwrap_or(0),
                quote(lexical)
            ))?;
        }
        count += 1;
        Ok(())
    };
    for (index, object) in model.types.data_object_types.iter().enumerate() {
        for (member_index, member) in object.members.iter().enumerate() {
            if let DataObjectMember::Attribute(a) = member {
                for (value_index, v) in a.initial_values.iter().enumerate() {
                    value(
                        "DOType",
                        &object.id,
                        &a.name,
                        v.setting_group,
                        &v.lexical,
                        locations.map(|locations| {
                            locations.types.object[index].members[member_index].values[value_index]
                        }),
                    )?;
                }
            }
        }
    }
    for (index, object) in model.types.data_attribute_types.iter().enumerate() {
        for (member_index, a) in object.attributes.iter().enumerate() {
            for (value_index, v) in a.initial_values.iter().enumerate() {
                value(
                    "DAType",
                    &object.id,
                    &a.name,
                    v.setting_group,
                    &v.lexical,
                    locations.map(|locations| {
                        locations.types.attribute[index].members[member_index].values[value_index]
                    }),
                )?;
            }
        }
    }
    for (node_index, node) in model.logical_nodes.iter().enumerate() {
        let owner = format!(
            "{}/{}/{}/{}",
            node.ied_name, node.access_point_name, node.logical_device_inst, node.name
        );
        for (object_index, object) in node.data_objects.iter().enumerate() {
            let object_name = object
                .index
                .map_or_else(|| object.name.clone(), |i| format!("{}[{i}]", object.name));
            for (index, a) in object.overrides.iter().enumerate() {
                let path = format!(
                    "{object_name}.{}",
                    a.path
                        .iter()
                        .map(|p| p
                            .index
                            .map_or_else(|| p.name.clone(), |i| format!("{}[{i}]", p.name)))
                        .collect::<Vec<_>>()
                        .join(".")
                );
                for (value_index, v) in a.values.iter().enumerate() {
                    value(
                        "LN",
                        &owner,
                        &path,
                        v.setting_group,
                        &v.lexical,
                        locations.map(|locations| {
                            locations.nodes[node_index].objects[object_index].overrides[index]
                                .values[value_index]
                        }),
                    )?;
                }
            }
        }
    }
    output.span = None;
    if language == Language::Rust {
        output.push("];\n")?;
    } else {
        if count == 0 {
            output.push("{ 0, 0, 0, 0, 0 },\n")?;
        }
        output.line(format_args!(
            "}};\nstatic const size_t openiec61850_scl_initial_value_count = {count};"
        ))?;
    }
    output.finish()
}
