//! SCL SettingControl and grouped Val materialization. Same provisional baseline as configuration.
use super::super::materialize_instances;
use super::{
    EngineeringDocument, FixedMmsModel, SclBuildError, SclBuildLimits, SclServerSelection,
};
use crate::{
    fixed_model::FixedVariable,
    setting_group::{SettingGroupControl, SettingGroupLimits},
};
use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String;
use alloc::string::ToString;
use alloc::vec::Vec;
use openiec61850_mms::{
    data::{Data, encode_data},
    variable_access::type_description::TypeDescription as T,
};
use openiec61850_scl::{instance_model::InstanceModel, type_model::DataObjectMember};

fn validate_template_groups(
    instances: &InstanceModel,
    owner: &openiec61850_scl::engineering::NodeIdentity,
    count: u16,
) -> Result<(), String> {
    let types = &instances.types;
    let mut pending_objects = BTreeSet::new();
    let mut visited_objects = BTreeSet::new();
    let mut pending_structures = BTreeSet::new();
    let mut visited_structures = BTreeSet::new();
    for device in instances
        .runtime
        .ieds
        .iter()
        .filter(|ied| ied.name == owner.ied)
        .flat_map(|ied| &ied.access_points)
        .filter(|ap| ap.name == owner.access_point)
        .flat_map(|ap| &ap.logical_devices)
        .filter(|ld| ld.inst == owner.logical_device)
    {
        for node in &device.logical_nodes {
            if let Some(kind) = types
                .logical_node_types
                .iter()
                .find(|kind| kind.id == node.ln_type)
            {
                pending_objects.extend(
                    kind.data_objects
                        .iter()
                        .map(|object| object.type_id.as_str()),
                );
            }
        }
    }
    let check = |kind: &str, attribute: &openiec61850_scl::type_model::DataAttribute| {
        if let Some(group) = attribute
            .initial_values
            .iter()
            .filter_map(|value| value.setting_group)
            .find(|group| !(1..=u32::from(count)).contains(group))
        {
            return Err(format!(
                "setting group {group} outside 1..={count} at template {kind}.{}",
                attribute.name
            ));
        }
        Ok(())
    };
    while let Some(id) = pending_objects.pop_first() {
        if !visited_objects.insert(id) {
            continue;
        }
        if let Some(kind) = types.data_object_types.iter().find(|kind| kind.id == id) {
            for member in &kind.members {
                match member {
                    DataObjectMember::Structured(reference, _) => {
                        pending_objects.insert(reference.type_id.as_str());
                    }
                    DataObjectMember::Attribute(attribute)
                        if matches!(
                            attribute.functional_constraint.as_deref(),
                            Some("SG" | "SE")
                        ) =>
                    {
                        check(id, attribute)?;
                        if attribute.basic_type == "Struct"
                            && let Some(id) = attribute.type_id.as_deref()
                        {
                            pending_structures.insert(id);
                        }
                    }
                    DataObjectMember::Attribute(_) => {}
                }
            }
        }
    }
    while let Some(id) = pending_structures.pop_first() {
        if !visited_structures.insert(id) {
            continue;
        }
        if let Some(kind) = types.data_attribute_types.iter().find(|kind| kind.id == id) {
            for attribute in &kind.attributes {
                check(id, attribute)?;
                if attribute.basic_type == "Struct"
                    && let Some(id) = attribute.type_id.as_deref()
                {
                    pending_structures.insert(id);
                }
            }
        }
    }
    Ok(())
}
#[allow(
    clippy::too_many_lines,
    reason = "setting groups are validated and assembled before publishing the model"
)]
#[allow(
    clippy::cast_possible_truncation,
    reason = "Bounded field or fixture width"
)]
pub(super) fn attach(
    live: &mut FixedMmsModel,
    graph: &EngineeringDocument,
    instances: &InstanceModel,
    selection: SclServerSelection<'_>,
    limits: &SclBuildLimits,
) -> Result<(), SclBuildError> {
    let controls = graph.controls.iter().filter(|c| {
        c.owner.ied == selection.ied_name
            && c.owner.access_point == selection.access_point_name
            && c.kind == openiec61850_scl::engineering::ControlBlockKind::SettingGroup
    });
    let mut devices = BTreeSet::new();
    let mut prepared = Vec::new();
    for control in controls {
        let node = graph
            .nodes
            .get(control.node)
            .ok_or_else(|| SclBuildError::Reference {
                span: openiec61850_scl::SourceSpan { start: 0, end: 0 },
                detail: "SettingControl node is missing".into(),
            })?;
        if !devices.insert(control.owner.logical_device.as_str()) {
            return Err(SclBuildError::Reference {
                span: node.span,
                detail: format!(
                    "duplicate SettingControl for logical device {}",
                    control.owner.logical_device
                ),
            });
        }
        let parameters = control.setting_control_parameters(graph).map_err(|error| {
            SclBuildError::Reference {
                span: error.span,
                detail: error.detail,
            }
        })?;
        prepared.push((control, node, parameters));
    }
    for (control, node, parameters) in prepared {
        let fail = |detail: String| SclBuildError::Reference {
            span: node.span,
            detail,
        };
        let mut group_limits = SettingGroupLimits::default();
        let attribute_error = |field, detail| SclBuildError::Reference {
            span: graph
                .attribute_value_span(control.node, field)
                .unwrap_or(node.opening),
            detail,
        };
        let count = u16::try_from(parameters.count)
            .ok()
            .filter(|n| usize::from(*n) <= group_limits.max_groups)
            .ok_or_else(|| {
                attribute_error(
                    "numOfSGs",
                    format!(
                        "numOfSGs={} exceeds server limit {}",
                        parameters.count, group_limits.max_groups
                    ),
                )
            })?;
        let active = parameters.active as u16; // Bounded by the validated count.
        if let Some(seconds) = parameters.reservation_seconds {
            if seconds == 0 {
                return Err(attribute_error(
                    "resvTms",
                    "zero setting-group edit timeout is unsupported".into(),
                ));
            }
            group_limits.edit_timeout = u64::from(seconds) * 1000;
        }
        validate_template_groups(instances, &control.owner, count).map_err(fail)?;
        for instance in instances.logical_nodes.iter().filter(|instance| {
            instance.ied_name == control.owner.ied
                && instance.access_point_name == control.owner.access_point
                && instance.logical_device_inst == control.owner.logical_device
        }) {
            for object in &instance.data_objects {
                for attribute in &object.overrides {
                    if let Some(group) = attribute
                        .values
                        .iter()
                        .filter_map(|value| value.setting_group)
                        .find(|group| parameters.select_group(Some(*group)).is_none())
                    {
                        return Err(fail(format!(
                            "setting group {group} outside 1..={count} at {}/{}.{}",
                            instance.name,
                            object.name,
                            super::super::path_text(&attribute.path)
                        )));
                    }
                }
            }
        }
        let domain = control.owner.domain();
        let mut settings: Vec<_> = live
            .declarations()
            .filter(|(v, _)| {
                v.domain == domain.as_bytes()
                    && v.item.split(|b| *b == b'$').nth(1) == Some(b"SG".as_slice())
            })
            .map(|(v, t)| (v.clone(), t.cloned()))
            .collect();
        let mut additions = Vec::new();
        let committed: BTreeSet<_> = settings.iter().map(|(v, _)| v.item.clone()).collect();
        for (editable, kind) in live.declarations().filter(|(v, _)| {
            v.domain == domain.as_bytes()
                && v.item.split(|b| *b == b'$').nth(1) == Some(b"SE".as_slice())
        }) {
            let mut variable = editable.clone();
            variable.item = String::from_utf8_lossy(&variable.item)
                .replacen("$SE$", "$SG$", 1)
                .into_bytes();
            if !committed.contains(&variable.item) {
                let kind = kind
                    .cloned()
                    .ok_or_else(|| fail("untyped setting".into()))?;
                additions.push((variable.clone(), kind.clone()));
                settings.push((variable, Some(kind)));
            }
        }
        if settings.is_empty() {
            return Err(fail("SettingControl has no SG/SE declarations".into()));
        }
        if settings.len() > group_limits.max_settings_per_group {
            return Err(fail("grouped setting count limit".into()));
        }
        let mut bindings = Vec::new();
        for (variable, kind) in &settings {
            let item = String::from_utf8_lossy(&variable.item).into_owned();
            let edit = item.replacen("$SG$", "$SE$", 1);
            if !live
                .declarations()
                .any(|(v, _)| v.domain == variable.domain && v.item == edit.as_bytes())
            {
                let mut v = variable.clone();
                v.item = edit.as_bytes().to_vec();
                additions.push((
                    v,
                    kind.clone().ok_or_else(|| fail("untyped setting".into()))?,
                ));
            }
            bindings.push((format!("{domain}/{item}"), format!("{domain}/{edit}")));
        }
        let mut groups = Vec::with_capacity(usize::from(count));
        let mut retained = 0usize;
        let source_items: Vec<_> = settings
            .iter()
            .map(|(variable, _)| {
                if committed.contains(&variable.item) {
                    variable.item.clone()
                } else {
                    String::from_utf8_lossy(&variable.item)
                        .replacen("$SG$", "$SE$", 1)
                        .into_bytes()
                }
            })
            .collect();
        for group in 1..=count {
            let model = materialize_instances(
                instances,
                selection,
                Some((&control.owner.logical_device, u32::from(group))),
                b"SCL",
                b"settings",
                b"1",
                limits.model,
            )
            .map_err(SclBuildError::Model)?;
            let mut by_item: BTreeMap<_, _> = model
                .into_variables()
                .into_iter()
                .filter(|variable| variable.domain == domain.as_bytes())
                .map(|variable| (variable.item, variable.encoded_value))
                .collect();
            let mut values = Vec::with_capacity(source_items.len());
            for item in &source_items {
                let bytes = by_item
                    .remove(item.as_slice())
                    .ok_or_else(|| fail("missing grouped setting".into()))?;
                if bytes.len() > group_limits.max_value_octets {
                    return Err(fail("grouped setting value byte limit".into()));
                }
                retained = retained
                    .checked_add(bytes.len())
                    .filter(|n| *n <= group_limits.max_total_octets)
                    .ok_or_else(|| fail("grouped setting byte limit".into()))?;
                values.push(bytes);
            }
            groups.push(values);
        }
        let mut core =
            SettingGroupControl::new(groups, group_limits).map_err(|e| fail(e.to_string()))?;
        core.activate(active, 0, &mut |_: u16, _: &[Vec<u8>]| Ok::<(), u16>(()))
            .map_err(|e| fail(e.to_string()))?;
        let item = format!("{}$SP$SGCB", control.owner.logical_node);
        for (name, kind, value) in [
            ("NumOfSG", T::Unsigned(8), Data::Unsigned(u64::from(count))),
            ("ActSG", T::Unsigned(8), Data::Unsigned(u64::from(active))),
            ("EditSG", T::Unsigned(8), Data::Unsigned(0)),
            ("CnfEdit", T::Boolean, Data::Boolean(false)),
            (
                "LActTm",
                T::UtcTime,
                Data::UtcTime(&[0, 0, 0, 0, 0, 0, 0, 0x60]),
            ),
            (
                "ResvTms",
                T::Unsigned(16),
                Data::Unsigned(group_limits.edit_timeout.div_ceil(1000)),
            ),
        ] {
            let mut encoded_value = Vec::new();
            encode_data(&value, &mut encoded_value).map_err(|e| fail(e.to_string()))?;
            additions.push((
                FixedVariable {
                    domain: domain.as_bytes().to_vec(),
                    item: format!("{item}${name}").into_bytes(),
                    encoded_value,
                },
                kind,
            ));
        }
        live.add_variables(additions)
            .map_err(|e| fail(e.to_string()))?;
        live.attach_setting_groups(
            domain.as_bytes(),
            item.as_bytes(),
            core,
            &bindings,
            Box::new(|_: u16, _: &[Vec<u8>]| Ok::<(), u16>(())),
        )
        .map_err(|e| fail(e.to_string()))?;
    }
    Ok(())
}
