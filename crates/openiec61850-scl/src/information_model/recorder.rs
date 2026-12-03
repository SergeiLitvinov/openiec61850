//! Engineering state and settings of disturbance recorder and channel nodes.
use super::calculation::{
    extension_type, read_analogue_setting, read_enum_field, read_integer_setting,
};
use super::indication::{
    IndicationError as E, node_integer_status, read_boolean_indication, scalar_attribute, select,
};
use super::{EnumSettingCatalog, MeasurementAnalogueSetting, MeasurementIntegerSetting};
use crate::{instance_model::InstanceModel, type_model::DataObjectType};
use alloc::vec::Vec;

/// RDRE record state, timing settings and configured storage mode.
#[derive(Debug, PartialEq)]
pub struct DisturbanceRecorder<'a> {
    /// Initial RcdMade status.
    pub record_made: Option<bool>,
    /// Initial RcdStr status.
    pub started: Option<bool>,
    /// Initial fault number (FltNum).
    pub fault_number: Option<i32>,
    /// Memory use in the source model's units.
    pub memory_used: Option<i32>,
    /// PerTrgTms setting, declared bounds and increment.
    pub periodic_trigger: MeasurementIntegerSetting,
    /// ExclTmms setting, declared bounds and increment.
    pub exclusion_time: MeasurementIntegerSetting,
    /// Source catalog for RcdMod and its optional selected entry.
    pub recording_mode: EnumSettingCatalog<'a>,
}

fn declaration<'a>(
    model: &'a InstanceModel,
    node: usize,
    class: &str,
    object: &str,
    cdc: &str,
) -> Result<&'a DataObjectType, E> {
    let ln = model.logical_nodes.get(node).ok_or(E::LogicalNode)?;
    select(&model.types, &ln.type_id, &[class], object, cdc)
}

/// Read the RDRE engineering profile from the selected logical node.
///
/// # Errors
/// Missing objects, incompatible CDC or fields, invalid bounds or enum selection.
pub fn disturbance_recorder(
    model: &InstanceModel,
    node: usize,
) -> Result<DisturbanceRecorder<'_>, E> {
    let status = |object| {
        read_boolean_indication(
            model,
            node,
            object,
            declaration(model, node, "RDRE", object, "SPS")?,
        )
    };
    let setting = |object| {
        read_integer_setting(
            model,
            node,
            object,
            declaration(model, node, "RDRE", object, "ING")?,
            "SP",
            None,
        )
    };
    Ok(DisturbanceRecorder {
        record_made: status("RcdMade")?,
        started: status("RcdStr")?,
        fault_number: node_integer_status(model, node, "RDRE", "FltNum", "INS")?,
        memory_used: node_integer_status(model, node, "RDRE", "MemUsed", "INS")?,
        periodic_trigger: setting("PerTrgTms")?,
        exclusion_time: setting("ExclTmms")?,
        recording_mode: read_enum_field(
            model,
            node,
            "RcdMod",
            declaration(model, node, "RDRE", "RcdMod", "ENG")?,
            "setVal",
            "SP",
        )?,
    })
}

/// Memory supervision and declared quantity selectors of an RLRC load profile recorder.
#[derive(Debug, PartialEq)]
pub struct LoadProfileRecorder<'a> {
    /// Initial MemUsed status in model units.
    pub memory_used: Option<i32>,
    /// Initial MemWrn status.
    pub warning: Option<bool>,
    /// Initial MemAlm status.
    pub alarm: Option<bool>,
    /// MemWrnLev setting and bounds.
    pub warning_level: MeasurementIntegerSetting,
    /// MemAlmLev setting and bounds.
    pub alarm_level: MeasurementIntegerSetting,
    /// Numbered QtySel objects and their catalogs, in declaration order.
    pub quantities: Vec<(&'a str, EnumSettingCatalog<'a>)>,
}

/// Read a vendor RLRC by its effective NamPlt.lnNs. Quantity selectors are
/// discovered from the selected node template and may be absent.
///
/// # Errors
/// Incorrect class or namespace, incompatible memory fields or quantity catalog.
pub fn load_profile_recorder<'a>(
    model: &'a InstanceModel,
    node: usize,
    namespace: &str,
) -> Result<LoadProfileRecorder<'a>, E> {
    use super::indication::{InitialAttribute, logical_node_nameplate, unique};
    let instance = model.logical_nodes.get(node).ok_or(E::LogicalNode)?;
    let template = unique(
        model
            .types
            .logical_node_types
            .iter()
            .filter(|ln| ln.id == instance.type_id),
    )
    .filter(|ln| ln.class == "RLRC")
    .ok_or(E::LogicalNode)?;
    if namespace.trim().is_empty()
        || logical_node_nameplate(model, node)?.node_namespace
            != InitialAttribute::Assigned(namespace)
    {
        return Err(E::Attribute("lnNs"));
    }
    let status = |name| {
        read_boolean_indication(
            model,
            node,
            name,
            declaration(model, node, "RLRC", name, "SPS")?,
        )
    };
    let level = |name| {
        read_integer_setting(
            model,
            node,
            name,
            declaration(model, node, "RLRC", name, "ING")?,
            "SP",
            None,
        )
    };
    let mut quantities = Vec::new();
    for object in &template.data_objects {
        let name = object.name.as_str();
        if name
            .strip_prefix("QtySel")
            .is_some_and(|suffix| !suffix.is_empty() && suffix.bytes().all(|c| c.is_ascii_digit()))
        {
            let ty = declaration(model, node, "RLRC", name, "ING")?;
            quantities.push((
                name,
                read_enum_field(model, node, name, ty, "setVal", "SP")?,
            ));
        }
    }
    Ok(LoadProfileRecorder {
        memory_used: node_integer_status(model, node, "RLRC", "MemUsed", "INS")?,
        warning: status("MemWrn")?,
        alarm: status("MemAlm")?,
        warning_level: level("MemWrnLev")?,
        alarm_level: level("MemAlmLev")?,
        quantities,
    })
}

/// Namespaced RDRE recording settings and initial capacity from an SCL model.
#[derive(Debug, PartialEq)]
pub struct RecorderStorage<'a> {
    /// Initial RmnRcdCap indication.
    pub remaining_capacity: Option<i32>,
    /// Initial MemFullSt indication.
    pub memory_full: Option<bool>,
    /// PreTrgLen setting and declared bounds.
    pub pretrigger_length: MeasurementIntegerSetting,
    /// RcdLen setting and declared bounds.
    pub record_length: MeasurementIntegerSetting,
    /// StoRteSel rate catalog and optional selection.
    pub storage_rate: EnumSettingCatalog<'a>,
    /// StoModPer mode for periodic triggers.
    pub periodic_mode: EnumSettingCatalog<'a>,
    /// StoModMan mode for manual triggers.
    pub manual_mode: EnumSettingCatalog<'a>,
}

/// Read the RDRE storage extension, checking the effective namespace of every object.
///
/// # Errors
/// Missing or incompatible declarations, namespace mismatch, or invalid settings.
pub fn recorder_storage<'a>(
    model: &'a InstanceModel,
    node: usize,
    namespace: &str,
) -> Result<RecorderStorage<'a>, E> {
    let ty =
        |object: &str, cdc: &str| extension_type(model, node, object, namespace, &["RDRE"], cdc);
    let length = |object| read_integer_setting(model, node, object, ty(object, "ING")?, "SP", None);
    let mode = |object| {
        let declaration = match ty(object, "ENG") {
            Err(E::ObjectType) => ty(object, "ING")?,
            result => result?,
        };
        read_enum_field(model, node, object, declaration, "setVal", "SP")
    };
    Ok(RecorderStorage {
        remaining_capacity: super::indication::integer_extension_indication(
            model,
            node,
            "RDRE",
            "RmnRcdCap",
            namespace,
        )?,
        memory_full: super::indication::boolean_extension_indication(
            model,
            node,
            "RDRE",
            "MemFullSt",
            namespace,
        )?,
        pretrigger_length: length("PreTrgLen")?,
        record_length: length("RcdLen")?,
        storage_rate: mode("StoRteSel")?,
        periodic_mode: mode("StoModPer")?,
        manual_mode: mode("StoModMan")?,
    })
}

/// Trigger and storage settings observed in namespaced RADR/RBDR channel profiles.
#[derive(Debug, PartialEq)]
pub enum RecorderChannel<'a> {
    /// Analog channel trigger state, high/low thresholds and storage catalog.
    Analog {
        /// Effective ChTrg status.
        trigger: Option<bool>,
        /// HiTrgLev setting and declared limits.
        high: MeasurementAnalogueSetting,
        /// LoTrgLev setting and declared limits.
        low: MeasurementAnalogueSetting,
        /// StoMod catalog and selected entry.
        storage: EnumSettingCatalog<'a>,
    },
    /// Binary channel trigger state, edge/level selection and storage catalog.
    Binary {
        /// Effective ChTrg status.
        trigger: Option<bool>,
        /// LevMod catalog and selected entry.
        level_mode: EnumSettingCatalog<'a>,
        /// StoMod catalog and selected entry.
        storage: EnumSettingCatalog<'a>,
    },
}

/// Read a channel's trigger configuration. The supplied namespace selects StoMod.
/// Unassigned values remain optional; catalogs come from the selected CID.
///
/// # Errors
/// Unknown channel class, missing objects, wrong storage namespace or invalid settings.
pub fn recorder_channel<'a>(
    model: &'a InstanceModel,
    node: usize,
    namespace: &str,
) -> Result<RecorderChannel<'a>, E> {
    let ln = model.logical_nodes.get(node).ok_or(E::LogicalNode)?;
    let class = ln_class(model, &ln.type_id)?;
    let storage = read_enum_field(
        model,
        node,
        "StoMod",
        extension_type(model, node, "StoMod", namespace, &[class], "ENG")?,
        "setVal",
        "SP",
    )?;
    let trigger = read_boolean_indication(
        model,
        node,
        "ChTrg",
        declaration(model, node, class, "ChTrg", "SPS")?,
    )?;
    if class == "RADR" {
        let threshold = |object| {
            let ty = declaration(model, node, class, object, "ASG")?;
            let set =
                scalar_attribute(ty, "setMag", "Struct", "SP")?.ok_or(E::Presence("setMag"))?;
            read_analogue_setting(model, node, object, ty, set, None)
        };
        Ok(RecorderChannel::Analog {
            trigger,
            high: threshold("HiTrgLev")?,
            low: threshold("LoTrgLev")?,
            storage,
        })
    } else {
        let level_mode = read_enum_field(
            model,
            node,
            "LevMod",
            declaration(model, node, class, "LevMod", "ENG")?,
            "setVal",
            "SP",
        )?;
        Ok(RecorderChannel::Binary {
            trigger,
            level_mode,
            storage,
        })
    }
}
fn ln_class<'a>(model: &'a InstanceModel, id: &str) -> Result<&'a str, E> {
    let ln = super::indication::unique(
        model
            .types
            .logical_node_types
            .iter()
            .filter(|ln| ln.id == id),
    )
    .ok_or(E::LogicalNode)?;
    match ln.class.as_str() {
        "RADR" => Ok("RADR"),
        "RBDR" => Ok("RBDR"),
        _ => Err(E::LogicalNode),
    }
}
