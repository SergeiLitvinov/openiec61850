//! Built-in engineering checks for selected status, protection and switch-position objects.
use super::{ControlPresence, NsdPresenceProfile, NsdPresenceRequirement};
use crate::type_model::{DataObjectMember, TypeModel};
use alloc::format;

/// Reason a selected object could not be admitted by its built-in profile.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum IndicationError {
    /// The selected logical-node template is missing, duplicated or has an incompatible class.
    LogicalNode,
    /// The selected object is missing, duplicated or incorrectly named.
    Object,
    /// The referenced object template is missing, duplicated or has an incompatible CDC.
    ObjectType,
    /// A covered data attribute has an incorrect role, multiplicity, type or FC.
    Attribute(&'static str),
    /// The attribute's presence conflicts with its group or service requirements.
    Presence(&'static str),
}

pub(super) fn unique<T>(mut matches: impl Iterator<Item = T>) -> Option<T> {
    let first = matches.next()?;
    matches.next().is_none().then_some(first)
}

/// An assigned generator indication, with its model-defined label for Enum values.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GeneratorIndication<'a> {
    /// INT32 value or signed enumeration ordinal.
    pub value: i32,
    /// Normalized catalog label for an enumerated stVal.
    pub label: Option<&'a str>,
}

/// Read the effective ST.stVal of DGEN.GnOpSt, OpTmh or OpTmsRs.
/// GnOpSt accepts a model-defined Enum or the INT32 representation in the
/// upstream generator example. Missing assignments return None.
///
/// # Errors
/// Invalid selector, incompatible status fields, invalid value or ambiguous catalog.
pub fn generator_indication<'a>(
    model: &'a crate::instance_model::InstanceModel,
    node_index: usize,
    object: &str,
) -> Result<Option<GeneratorIndication<'a>>, IndicationError> {
    use IndicationError as E;
    let cdc = match object {
        "GnOpSt" => "ENS",
        "OpTmh" | "OpTmsRs" => "INS",
        _ => return Err(E::Object),
    };
    let node = model.logical_nodes.get(node_index).ok_or(E::LogicalNode)?;
    let ty = select(&model.types, &node.type_id, &["DGEN"], object, cdc)?;
    required(ty, "q", "Quality", "ST")?;
    required(ty, "t", "Timestamp", "ST")?;
    numeric_or_enum(model, node_index, object, ty, "stVal", "ST", cdc == "ENS")
}

/// Read a ZINV grid mode (ENS), behaviour or health (ENS), or AC type (ENG).
/// Integer declarations preserve their signed value. Enum declarations use the
/// catalog of the selected model. Unassigned values return None.
///
/// # Errors
/// Wrong node, object, CDC, field declaration, catalog or assigned value.
pub fn inverter_discrete_value<'a>(
    model: &'a crate::instance_model::InstanceModel,
    node_index: usize,
    object: &str,
) -> Result<Option<GeneratorIndication<'a>>, IndicationError> {
    let (cdc, field, fc) = match object {
        "ACTyp" => ("ENG", "setVal", "SP"),
        "GridModSt" | "Beh" | "Health" => ("ENS", "stVal", "ST"),
        _ => return Err(IndicationError::Object),
    };
    let ty = declared_node_object(model, node_index, "ZINV", object)?;
    if ty.cdc != cdc {
        return Err(IndicationError::ObjectType);
    }
    if fc == "ST" {
        required(ty, "q", "Quality", "ST")?;
        required(ty, "t", "Timestamp", "ST")?;
    }
    numeric_or_enum(model, node_index, object, ty, field, fc, true)
}

/// Read the initial ZINV standby or current-level flag.
/// # Errors
/// Wrong selector, missing object, incompatible SPS or invalid boolean.
pub fn inverter_indication(
    model: &crate::instance_model::InstanceModel,
    node_index: usize,
    object: &str,
) -> Result<Option<bool>, IndicationError> {
    if !matches!(object, "Stdby" | "CurLev") {
        return Err(IndicationError::Object);
    }
    let node = model
        .logical_nodes
        .get(node_index)
        .ok_or(IndicationError::LogicalNode)?;
    let ty = select(&model.types, &node.type_id, &["ZINV"], object, "SPS")?;
    read_boolean_indication(model, node_index, object, ty)
}

fn numeric_or_enum<'a>(
    model: &'a crate::instance_model::InstanceModel,
    node_index: usize,
    object: &str,
    ty: &crate::type_model::DataObjectType,
    field: &'static str,
    fc: &str,
    allow_enum: bool,
) -> Result<Option<GeneratorIndication<'a>>, IndicationError> {
    use IndicationError as E;
    let enumerated = allow_enum && ty.members.iter().any(|member| {
        matches!(member, DataObjectMember::Attribute(a) if a.name == field && a.basic_type == "Enum")
    });
    let basic = if enumerated { "Enum" } else { "INT32" };
    let attr = scalar_attribute(ty, field, basic, fc)?.ok_or(E::Presence(field))?;
    let value = super::calculation::effective_field(model, node_index, object, field)?;
    if enumerated {
        let catalog =
            crate::type_model::checked_enum(&model.types, attr).ok_or(E::Attribute(field))?;
        value
            .map(|v| {
                let entry = catalog.entry(v).ok_or(E::Attribute(field))?;
                Ok(GeneratorIndication {
                    value: entry.ordinal,
                    label: Some(entry.label()),
                })
            })
            .transpose()
    } else {
        value
            .map(|v| {
                let value = crate::lexical::normalize_value(basic, v)
                    .parse()
                    .map_err(|_| E::Attribute(field))?;
                Ok(GeneratorIndication { value, label: None })
            })
            .transpose()
    }
}

/// Read QVUB.Blk or the variation start indication under its declared name
/// (VarStr or VaStr). A declared SPS without an initial value returns None.
///
/// # Errors
/// Incorrect selector, status declaration or initial value.
pub fn voltage_unbalance_indication(
    model: &crate::instance_model::InstanceModel,
    node_index: usize,
    object: &str,
) -> Result<Option<bool>, IndicationError> {
    if !matches!(object, "Blk" | "VarStr" | "VaStr") {
        return Err(IndicationError::Object);
    }
    let node = model
        .logical_nodes
        .get(node_index)
        .ok_or(IndicationError::LogicalNode)?;
    let ty = select(&model.types, &node.type_id, &["QVUB"], object, "SPS")?;
    read_boolean_indication(model, node_index, object, ty)
}

/// Three independent position indications declared as single-point extensions.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SwitchPositionContacts {
    /// PosOpn.ST.stVal.
    pub open: Option<bool>,
    /// PosCls.ST.stVal.
    pub closed: Option<bool>,
    /// PosOk.ST.stVal.
    pub position_ok: Option<bool>,
}

/// Read the PosOpn, PosCls and PosOk SPS extensions from one CSWI or XSWI.
/// Each object's effective EX.dataNs must match the requested namespace.
///
/// # Errors
/// Invalid node, missing contact, mismatched namespace or invalid SPS status.
pub fn switch_position_contacts(
    model: &crate::instance_model::InstanceModel,
    node_index: usize,
    namespace: &str,
) -> Result<SwitchPositionContacts, IndicationError> {
    let read = |object| {
        let ty = super::calculation::extension_type(
            model,
            node_index,
            object,
            namespace,
            &["CSWI", "XSWI"],
            "SPS",
        )?;
        read_boolean_indication(model, node_index, object, ty)
    };
    Ok(SwitchPositionContacts {
        open: read("PosOpn")?,
        closed: read("PosCls")?,
        position_ok: read("PosOk")?,
    })
}

/// Read the initial CILO opening or closing permission (EnaOpn or EnaCls).
/// An unassigned ST.stVal is returned as None.
///
/// # Errors
/// Invalid selector, SPS declaration or boolean value.
pub fn interlocking_permission(
    model: &crate::instance_model::InstanceModel,
    node_index: usize,
    object: &str,
) -> Result<Option<bool>, IndicationError> {
    if !matches!(object, "EnaOpn" | "EnaCls") {
        return Err(IndicationError::Object);
    }
    let node = model
        .logical_nodes
        .get(node_index)
        .ok_or(IndicationError::LogicalNode)?;
    let ty = select(&model.types, &node.type_id, &["CILO"], object, "SPS")?;
    read_boolean_indication(model, node_index, object, ty)
}

/// Read an initial breaker, insulation, motor or physical-device supervision SPS from a CID model.
/// Missing assignments return None. Namespaced extensions use
/// [`boolean_extension_indication`] instead.
///
/// # Errors
/// Unknown object, incompatible logical node, declaration or initial value.
pub fn supervision_indication(
    model: &crate::instance_model::InstanceModel,
    node_index: usize,
    object: &str,
) -> Result<Option<bool>, IndicationError> {
    let class = match object {
        "Blk" | "ColOpn" => "SCBR",
        "InsAlm" | "InsBlk" | "PresAlm" => "SIMG",
        "MotOp" | "MotAlm" => "SOPM",
        "Proxy" | "PwrUp" | "PwrDn" | "PwrDn1" | "OutOv" | "OutOv1" => "LPHD",
        _ => return Err(IndicationError::Object),
    };
    let node = model
        .logical_nodes
        .get(node_index)
        .ok_or(IndicationError::LogicalNode)?;
    let ty = select(&model.types, &node.type_id, &[class], object, "SPS")?;
    if scalar_attribute(ty, "dataNs", "VisString255", "EX")?.is_some() {
        return Err(IndicationError::Attribute("dataNs"));
    }
    read_boolean_indication(model, node_index, object, ty)
}

/// Read ST.stVal of a vendor SPS after checking the effective EX.dataNs.
///
/// # Errors
/// Incorrect selector, namespace, status declaration or initial value.
pub fn boolean_extension_indication(
    model: &crate::instance_model::InstanceModel,
    node_index: usize,
    class: &str,
    object: &str,
    namespace: &str,
) -> Result<Option<bool>, IndicationError> {
    let ty =
        super::calculation::extension_type(model, node_index, object, namespace, &[class], "SPS")?;
    read_boolean_indication(model, node_index, object, ty)
}

pub(super) fn read_boolean_indication(
    model: &crate::instance_model::InstanceModel,
    node_index: usize,
    object: &str,
    ty: &crate::type_model::DataObjectType,
) -> Result<Option<bool>, IndicationError> {
    required(ty, "q", "Quality", "ST")?;
    required(ty, "t", "Timestamp", "ST")?;
    scalar_attribute(ty, "stVal", "BOOLEAN", "ST")?.ok_or(IndicationError::Presence("stVal"))?;
    super::calculation::effective_field(model, node_index, object, "stVal")?
        .map(|value| {
            crate::instance_model::parse_xml_bool(crate::lexical::normalize_value("BOOLEAN", value))
                .ok_or(IndicationError::Attribute("stVal"))
        })
        .transpose()
}

/// Read the engineering initial ST.stVal of a namespaced INS object.
/// A missing instance assignment and template default returns None.
///
/// # Errors
/// Invalid selector, namespace, status declaration or signed value.
pub fn integer_extension_indication(
    model: &crate::instance_model::InstanceModel,
    node_index: usize,
    class: &str,
    object: &str,
    namespace: &str,
) -> Result<Option<i32>, IndicationError> {
    integer_indication_type(model, node_index, class, object, namespace)?;
    integer_status_value(model, node_index, object)
}

fn integer_status_value(
    model: &crate::instance_model::InstanceModel,
    node_index: usize,
    object: &str,
) -> Result<Option<i32>, IndicationError> {
    super::calculation::effective_field(model, node_index, object, "stVal")?
        .map(|v| {
            crate::lexical::normalize_value("INT32", v)
                .parse()
                .map_err(|_| IndicationError::Attribute("stVal"))
        })
        .transpose()
}

/// QVVR dip or swell counts by duration category.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DipOrSwellCounters {
    /// InstCnt.
    pub instantaneous: Option<i32>,
    /// MomCnt.
    pub momentary: Option<i32>,
    /// TmpCnt.
    pub temporary: Option<i32>,
    /// MaxCnt.
    pub maximum_duration: Option<i32>,
}

/// QVVR interruption counts by duration category.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InterruptionCounters {
    /// IntrMomCnt.
    pub momentary: Option<i32>,
    /// IntrTmpCnt.
    pub temporary: Option<i32>,
    /// IntrSstCnt.
    pub sustained: Option<i32>,
    /// IntrMaxCnt.
    pub maximum_duration: Option<i32>,
}

/// Effective initial counts on one QVVR node. None denotes an unassigned stVal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VoltageVariationCounters {
    /// Dip counters.
    pub dip: DipOrSwellCounters,
    /// Swell counters.
    pub swell: DipOrSwellCounters,
    /// Interruption counters.
    pub interruption: InterruptionCounters,
}

/// Read all twelve QVVR counter extensions from their declared namespace.
///
/// # Errors
/// Missing or incompatible counter, mismatched dataNs or invalid integer assignment.
pub fn voltage_variation_counters(
    model: &crate::instance_model::InstanceModel,
    node: usize,
    namespace: &str,
) -> Result<VoltageVariationCounters, IndicationError> {
    let read = |name| integer_extension_indication(model, node, "QVVR", name, namespace);
    Ok(VoltageVariationCounters {
        dip: DipOrSwellCounters {
            instantaneous: read("DipInstCnt")?,
            momentary: read("DipMomCnt")?,
            temporary: read("DipTmpCnt")?,
            maximum_duration: read("DipMaxCnt")?,
        },
        swell: DipOrSwellCounters {
            instantaneous: read("SwlInstCnt")?,
            momentary: read("SwlMomCnt")?,
            temporary: read("SwlTmpCnt")?,
            maximum_duration: read("SwlMaxCnt")?,
        },
        interruption: InterruptionCounters {
            momentary: read("IntrMomCnt")?,
            temporary: read("IntrTmpCnt")?,
            sustained: read("IntrSstCnt")?,
            maximum_duration: read("IntrMaxCnt")?,
        },
    })
}

/// Resolve CF.units for a namespaced integer indication, including when ST.stVal
/// has no initial assignment. An absent units declaration returns None.
///
/// # Errors
/// Invalid selector, status declaration, namespace, units catalog or assignment.
pub fn integer_extension_indication_units<'a>(
    model: &'a crate::instance_model::InstanceModel,
    node_index: usize,
    class: &str,
    object: &str,
    namespace: &str,
) -> Result<Option<super::MeasurementUnits<'a>>, IndicationError> {
    let ty = integer_indication_type(model, node_index, class, object, namespace)?;
    super::measurement::read_units(model, node_index, object, ty)
}

fn integer_indication_type<'a>(
    model: &'a crate::instance_model::InstanceModel,
    node_index: usize,
    class: &str,
    object: &str,
    namespace: &str,
) -> Result<&'a crate::type_model::DataObjectType, IndicationError> {
    let ty =
        super::calculation::extension_type(model, node_index, object, namespace, &[class], "INS")?;
    check_integer_status(ty)?;
    Ok(ty)
}

fn check_integer_status(ty: &crate::type_model::DataObjectType) -> Result<(), IndicationError> {
    required(ty, "q", "Quality", "ST")?;
    required(ty, "t", "Timestamp", "ST")?;
    scalar_attribute(ty, "stVal", "INT32", "ST")?.ok_or(IndicationError::Presence("stVal"))?;
    Ok(())
}

/// Read corporate OpCntRs (INC) or ASPF.OpTmh (INS) from the selected instance.
/// Missing optional objects are distinct from declared but unassigned counters.
///
/// # Errors
/// Unsupported selector, wrong namespace, absent mandatory counter or invalid integer status.
pub fn sto_counter(
    model: &crate::instance_model::InstanceModel,
    node_index: usize,
    object: &str,
) -> Result<InitialAttribute<i32>, IndicationError> {
    let (classes, cdc): (&[&str], &str) = match object {
        "OpCntRs" => (
            &[
                "ABTS", "ANSR", "AREA", "PALC", "PDHF", "PCRC", "PPHC", "PSOF", "PZRC", "RAGS",
                "RDIS", "RDSC", "SCTR", "SVTR",
            ],
            "INC",
        ),
        "OpTmh" => (&["ASPF"], "INS"),
        _ => return Err(IndicationError::Object),
    };
    let template = sto_template(model, node_index, classes)?;
    if !template.data_objects.iter().any(|o| o.name == object) {
        return if matches!(
            template.class.as_str(),
            "AREA" | "PALC" | "PCRC" | "PZRC" | "RAGS"
        ) {
            Err(IndicationError::Presence("OpCntRs"))
        } else {
            Ok(InitialAttribute::Absent)
        };
    }
    let ty = selected_object_type(&model.types, template, object)?;
    if ty.cdc != cdc {
        return Err(IndicationError::ObjectType);
    }
    check_integer_status(ty)?;
    Ok(integer_status_value(model, node_index, object)?
        .map_or(InitialAttribute::Unassigned, InitialAttribute::Assigned))
}

/// Read the initial RREC cycle (RecCyc/INS) or operation count (OpCntRs/INC).
///
/// # Errors
/// Invalid node, selector, status declaration or signed value.
pub fn recloser_counter(
    model: &crate::instance_model::InstanceModel,
    node_index: usize,
    object: &str,
) -> Result<Option<i32>, IndicationError> {
    let cdc = match object {
        "RecCyc" => "INS",
        "OpCntRs" => "INC",
        _ => return Err(IndicationError::Object),
    };
    node_integer_status(model, node_index, "RREC", object, cdc)
}

/// Read an LPHD power-up, warm-start or watchdog counter from its INS declaration.
///
/// # Errors
/// Invalid logical node, object, status declaration or counter value.
pub fn physical_device_counter(
    model: &crate::instance_model::InstanceModel,
    node_index: usize,
    object: &str,
) -> Result<Option<i32>, IndicationError> {
    if !matches!(object, "NumPwrUp" | "WrmStr" | "WacTrg") {
        return Err(IndicationError::Object);
    }
    node_integer_status(model, node_index, "LPHD", object, "INS")
}

/// Read LPHD.PhyHealth and the health catalog declared by its ENS or legacy INS.
///
/// # Errors
/// Invalid node, status declaration, catalog or selected health value.
pub fn physical_device_health(
    model: &crate::instance_model::InstanceModel,
    node_index: usize,
) -> Result<super::EnumSettingCatalog<'_>, IndicationError> {
    let node = model
        .logical_nodes
        .get(node_index)
        .ok_or(IndicationError::LogicalNode)?;
    let ln = selected_node_type(&model.types, &node.type_id)?;
    if ln.class != "LPHD" {
        return Err(IndicationError::LogicalNode);
    }
    let ty = selected_object_type(&model.types, ln, "PhyHealth")?;
    node_enum_status(model, node_index, ty, "PhyHealth", &["ENS", "INS"])
}

/// Read the initial ST.stVal of the SCBR.OpCntRs operation counter.
///
/// # Errors
/// Invalid node, INC status declaration or initial counter value.
pub fn breaker_operation_count(
    model: &crate::instance_model::InstanceModel,
    node_index: usize,
) -> Result<Option<i32>, IndicationError> {
    node_integer_status(model, node_index, "SCBR", "OpCntRs", "INC")
}

pub(super) fn node_integer_status(
    model: &crate::instance_model::InstanceModel,
    node_index: usize,
    class: &str,
    object: &str,
    cdc: &str,
) -> Result<Option<i32>, IndicationError> {
    let node = model
        .logical_nodes
        .get(node_index)
        .ok_or(IndicationError::LogicalNode)?;
    let ty = select(&model.types, &node.type_id, &[class], object, cdc)?;
    check_integer_status(ty)?;
    integer_status_value(model, node_index, object)
}

/// Read an INS status belonging to a device-defined logical-node namespace.
/// The object name and LN class must match the instance declaration. For objects
/// declaring their own EX.dataNs, use integer_extension_indication.
///
/// # Errors
/// Invalid selector, namespace, INS structure or assigned integer.
pub fn namespaced_node_integer_status(
    model: &crate::instance_model::InstanceModel,
    node_index: usize,
    class: &str,
    object: &str,
    node_namespace: &str,
) -> Result<Option<i32>, IndicationError> {
    let node = model
        .logical_nodes
        .get(node_index)
        .ok_or(IndicationError::LogicalNode)?;
    let ty = select(&model.types, &node.type_id, &[class], object, "INS")?;
    check_node_namespace(model, node_index, ty, node_namespace)?;
    check_integer_status(ty)?;
    integer_status_value(model, node_index, object)
}

/// Read the initial ST.stVal of an LN-owned SPS indication or SPC control.
///
/// # Errors
/// Invalid selector, namespace, status declaration or boolean value.
pub fn namespaced_node_boolean_status(
    model: &crate::instance_model::InstanceModel,
    node_index: usize,
    class: &str,
    object: &str,
    node_namespace: &str,
) -> Result<Option<bool>, IndicationError> {
    let ty = node_owned_object(model, node_index, class, object, node_namespace)?;
    if !matches!(ty.cdc.as_str(), "SPS" | "SPC") {
        return Err(IndicationError::ObjectType);
    }
    read_boolean_indication(model, node_index, object, ty)
}

/// Read the initial ST.stVal of an LN-owned DPS indication or DPC control.
///
/// # Errors
/// Invalid selector, namespace, status declaration or double-point value.
pub fn namespaced_node_double_point_status(
    model: &crate::instance_model::InstanceModel,
    node_index: usize,
    class: &str,
    object: &str,
    node_namespace: &str,
) -> Result<Option<SwitchPosition>, IndicationError> {
    let ty = node_owned_object(model, node_index, class, object, node_namespace)?;
    if !matches!(ty.cdc.as_str(), "DPS" | "DPC") {
        return Err(IndicationError::ObjectType);
    }
    read_double_point_status(model, node_index, object, ty)
}

/// Read a catalog owned by the LN namespace. ENG and enumerated ING use
/// SP.setVal. ENS, ENC and enumerated INS/INC use ST.stVal with quality and timestamp.
///
/// # Errors
/// Unknown class, object or namespace, unsupported CDC, invalid catalog or value.
pub fn namespaced_node_enum_catalog<'a>(
    model: &'a crate::instance_model::InstanceModel,
    node_index: usize,
    class: &str,
    object: &str,
    node_namespace: &str,
) -> Result<super::EnumSettingCatalog<'a>, IndicationError> {
    let ty = node_owned_object(model, node_index, class, object, node_namespace)?;
    read_declared_enum(model, node_index, object, ty)
}

/// Inspect the ungrouped Enum catalog and effective value of a declared
/// status, control status or setting by LN class and object name.
///
/// # Errors
/// Invalid node, class, object, CDC, enum declaration or assignment.
pub fn declared_enum_catalog<'a>(
    model: &'a crate::instance_model::InstanceModel,
    node_index: usize,
    class: &str,
    object: &str,
) -> Result<super::EnumSettingCatalog<'a>, IndicationError> {
    let ty = declared_node_object(model, node_index, class, object)?;
    read_declared_enum(model, node_index, object, ty)
}

fn read_declared_enum<'a>(
    model: &'a crate::instance_model::InstanceModel,
    node_index: usize,
    object: &str,
    ty: &'a crate::type_model::DataObjectType,
) -> Result<super::EnumSettingCatalog<'a>, IndicationError> {
    match ty.cdc.as_str() {
        "ENG" | "ING" => {
            super::calculation::read_enum_field(model, node_index, object, ty, "setVal", "SP")
        }
        "ENS" | "ENC" | "INS" | "INC" => {
            node_enum_status(model, node_index, ty, object, &["ENS", "ENC", "INS", "INC"])
        }
        _ => Err(IndicationError::ObjectType),
    }
}

pub(super) fn node_owned_object<'a>(
    model: &'a crate::instance_model::InstanceModel,
    node_index: usize,
    class: &str,
    object: &str,
    node_namespace: &str,
) -> Result<&'a crate::type_model::DataObjectType, IndicationError> {
    let ty = declared_node_object(model, node_index, class, object)?;
    check_node_namespace(model, node_index, ty, node_namespace)?;
    Ok(ty)
}

fn declared_node_object<'a>(
    model: &'a crate::instance_model::InstanceModel,
    node_index: usize,
    class: &str,
    object: &str,
) -> Result<&'a crate::type_model::DataObjectType, IndicationError> {
    let node = model
        .logical_nodes
        .get(node_index)
        .ok_or(IndicationError::LogicalNode)?;
    let template = selected_node_type(&model.types, &node.type_id)?;
    if template.class != class {
        return Err(IndicationError::LogicalNode);
    }
    selected_object_type(&model.types, template, object)
}

/// Read ST.stVal of a VSS owned by the selected LN namespace.
/// Unassigned values return None. Assigned values preserve their spaces.
///
/// # Errors
/// Invalid selector, namespace, VisString255 status, quality or timestamp declaration.
pub fn namespaced_node_string_status<'a>(
    model: &'a crate::instance_model::InstanceModel,
    node_index: usize,
    class: &str,
    object: &str,
    node_namespace: &str,
) -> Result<Option<&'a str>, IndicationError> {
    let node = model
        .logical_nodes
        .get(node_index)
        .ok_or(IndicationError::LogicalNode)?;
    let ty = select(&model.types, &node.type_id, &[class], object, "VSS")?;
    check_node_namespace(model, node_index, ty, node_namespace)?;
    read_string_status(model, node_index, object, ty)
}

/// Read the initial VSS status of an object declaring EX.dataNs.
///
/// # Errors
/// Missing object, namespace mismatch or invalid VSS declaration or value.
pub fn string_extension_indication<'a>(
    model: &'a crate::instance_model::InstanceModel,
    node_index: usize,
    class: &str,
    object: &str,
    namespace: &str,
) -> Result<Option<&'a str>, IndicationError> {
    let ty =
        super::calculation::extension_type(model, node_index, object, namespace, &[class], "VSS")?;
    read_string_status(model, node_index, object, ty)
}

fn read_string_status<'a>(
    model: &'a crate::instance_model::InstanceModel,
    node_index: usize,
    object: &str,
    ty: &crate::type_model::DataObjectType,
) -> Result<Option<&'a str>, IndicationError> {
    required(ty, "q", "Quality", "ST")?;
    required(ty, "t", "Timestamp", "ST")?;
    visible_string_value(model, node_index, object, ty, "stVal", "ST", None)
}

/// Read SP.setVal of a VSG after checking the object's effective EX.dataNs.
///
/// # Errors
/// Invalid selector, namespace, VisString255 declaration or lexical value.
pub fn string_extension_setting<'a>(
    model: &'a crate::instance_model::InstanceModel,
    node_index: usize,
    class: &str,
    object: &str,
    namespace: &str,
) -> Result<Option<&'a str>, IndicationError> {
    let ty =
        super::calculation::extension_type(model, node_index, object, namespace, &[class], "VSG")?;
    visible_string_value(model, node_index, object, ty, "setVal", "SP", None)
}

/// Read a VSG owned by the effective LN namespace. SP is shared and SG/SE
/// select the requested group. Assigned strings retain their whitespace.
///
/// # Errors
/// Invalid selector, namespace, setVal declaration or visible string.
pub fn namespaced_node_string_setting<'a>(
    model: &'a crate::instance_model::InstanceModel,
    node_index: usize,
    class: &str,
    object: &str,
    namespace: &str,
    group: core::num::NonZeroU32,
) -> Result<Option<&'a str>, IndicationError> {
    let ty = node_owned_object(model, node_index, class, object, namespace)?;
    if ty.cdc != "VSG" {
        return Err(IndicationError::ObjectType);
    }
    let (fc, selected) = super::calculation::setting_scope(ty, "setVal", group)?;
    visible_string_value(model, node_index, object, ty, "setVal", fc, selected)
}

fn visible_string_value<'a>(
    model: &'a crate::instance_model::InstanceModel,
    node_index: usize,
    object: &str,
    ty: &crate::type_model::DataObjectType,
    name: &'static str,
    fc: &str,
    group: Option<u32>,
) -> Result<Option<&'a str>, IndicationError> {
    let attr =
        scalar_attribute(ty, name, "VisString255", fc)?.ok_or(IndicationError::Presence(name))?;
    let path = [crate::instance_model::PathComponent {
        name: name.into(),
        index: None,
    }];
    let value = model
        .effective_initial_value(node_index, object, &path, group)
        .map_err(|_| IndicationError::Attribute(name))?;
    if value.is_some_and(|v| !crate::type_model::validates_lexical_value(&model.types, attr, v)) {
        return Err(IndicationError::Attribute(name));
    }
    Ok(value)
}

pub(super) fn check_node_namespace(
    model: &crate::instance_model::InstanceModel,
    node_index: usize,
    ty: &crate::type_model::DataObjectType,
    node_namespace: &str,
) -> Result<(), IndicationError> {
    if node_namespace.trim().is_empty()
        || logical_node_nameplate(model, node_index)?.node_namespace
            != InitialAttribute::Assigned(node_namespace)
    {
        return Err(IndicationError::Attribute("lnNs"));
    }
    if scalar_attribute(ty, "dataNs", "VisString255", "EX")?.is_some() {
        return Err(IndicationError::Attribute("dataNs"));
    }
    Ok(())
}

/// Read the engineering initial state of RREC.BlkRec (SPC).
///
/// # Errors
/// Invalid node, status declaration or boolean value.
pub fn recloser_blocked(
    model: &crate::instance_model::InstanceModel,
    node_index: usize,
) -> Result<Option<bool>, IndicationError> {
    let node = model
        .logical_nodes
        .get(node_index)
        .ok_or(IndicationError::LogicalNode)?;
    let ty = select(&model.types, &node.type_id, &["RREC"], "BlkRec", "SPC")?;
    read_boolean_indication(model, node_index, "BlkRec", ty)
}

/// Read RREC.AutoRecSt and its device-declared state catalog.
///
/// # Errors
/// Invalid instance, status declaration, catalog or selected value.
pub fn recloser_state(
    model: &crate::instance_model::InstanceModel,
    node_index: usize,
) -> Result<super::EnumSettingCatalog<'_>, IndicationError> {
    let node = model
        .logical_nodes
        .get(node_index)
        .ok_or(IndicationError::LogicalNode)?;
    let node_type = selected_node_type(&model.types, &node.type_id)?;
    if node_type.class != "RREC" {
        return Err(IndicationError::LogicalNode);
    }
    let ty = selected_object_type(&model.types, node_type, "AutoRecSt")?;
    node_enum_status(model, node_index, ty, "AutoRecSt", &["ENS", "INS"])
}

/// Read INT32 status in legacy INS/INC declarations of Mod, Beh, Health or LPHD.PhyHealth.
/// The integer is preserved as declared, without assigning an enumeration label.
///
/// # Errors
/// Unsupported selector, wrong CDC, missing or incompatible ST fields, or invalid integer.
pub fn logical_node_integer_status(
    model: &crate::instance_model::InstanceModel,
    node_index: usize,
    object: &str,
) -> Result<Option<i32>, IndicationError> {
    let cdc = match object {
        "PhyHealth" => return node_integer_status(model, node_index, "LPHD", object, "INS"),
        "Mod" => "INC",
        "Beh" | "Health" => "INS",
        _ => return Err(IndicationError::Object),
    };
    let ty = instance_object_type(model, node_index, object)?;
    if ty.cdc != cdc {
        return Err(IndicationError::ObjectType);
    }
    check_integer_status(ty)?;
    integer_status_value(model, node_index, object)
}

/// Read the engineering initial Mod, Beh or Health and its model-defined enum catalog.
/// Mod uses enumerated ENC/INC, while Beh and Health use enumerated ENS/INS.
///
/// # Errors
/// Unsupported object, missing or ambiguous declaration, invalid status fields or catalog.
pub fn logical_node_status<'a>(
    model: &'a crate::instance_model::InstanceModel,
    node_index: usize,
    object: &str,
) -> Result<super::EnumSettingCatalog<'a>, IndicationError> {
    let classes: &[&str] = match object {
        "Mod" => &["ENC", "INC"],
        "Beh" | "Health" => &["ENS", "INS"],
        _ => return Err(IndicationError::Object),
    };
    let ty = instance_object_type(model, node_index, object)?;
    node_enum_status(model, node_index, ty, object, classes)
}

/// Engineering initial values of the local-mode and blocking indications.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SwitchgearControlState {
    /// Loc (SPS).
    pub local: InitialAttribute<bool>,
    /// BlkOpn (SPC).
    pub opening_blocked: InitialAttribute<bool>,
    /// BlkCls (SPC).
    pub closing_blocked: InitialAttribute<bool>,
    /// BlkUpd (SPC), if declared by the instance template.
    pub updates_blocked: InitialAttribute<bool>,
}

/// Read Loc and blocking states from one XCBR or XSWI engineering model.
/// Each field distinguishes an absent object from an unassigned status.
///
/// # Errors
/// Unknown node, wrong LN class or invalid status declaration or value.
pub fn switchgear_control_state(
    model: &crate::instance_model::InstanceModel,
    node_index: usize,
) -> Result<SwitchgearControlState, IndicationError> {
    let node = model
        .logical_nodes
        .get(node_index)
        .ok_or(IndicationError::LogicalNode)?;
    let template = selected_node_type(&model.types, &node.type_id)?;
    if !matches!(template.class.as_str(), "XCBR" | "XSWI") {
        return Err(IndicationError::LogicalNode);
    }
    let read = |name, cdc| optional_boolean_state(model, node_index, template, name, cdc);
    Ok(SwitchgearControlState {
        local: read("Loc", "SPS")?,
        opening_blocked: read("BlkOpn", "SPC")?,
        closing_blocked: read("BlkCls", "SPC")?,
        updates_blocked: read("BlkUpd", "SPC")?,
    })
}

/// Read the engineering initial OpCnt of an XCBR or XSWI instance.
/// An unassigned counter returns None, including when a DOI only binds its address.
///
/// # Errors
/// Invalid logical node, OpCnt declaration or initial value.
pub fn switchgear_operation_count(
    model: &crate::instance_model::InstanceModel,
    node_index: usize,
) -> Result<Option<i32>, IndicationError> {
    let node = model
        .logical_nodes
        .get(node_index)
        .ok_or(IndicationError::LogicalNode)?;
    let ty = select(
        &model.types,
        &node.type_id,
        &["XCBR", "XSWI"],
        "OpCnt",
        "INS",
    )?;
    check_integer_status(ty)?;
    integer_status_value(model, node_index, "OpCnt")
}

/// Model-declared switchgear characteristics with enumerated ST.stVal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SwitchgearCharacteristic {
    /// XCBR.CBOpCap
    BreakerOperatingCapability,
    /// XSWI.SwOpCap
    SwitchOperatingCapability,
    /// XSWI.SwTyp
    SwitchType,
}

/// Read a switchgear catalog and its optional effective initial selection.
///
/// # Errors
/// Wrong LN class, missing object, invalid status declaration or enum assignment.
pub fn switchgear_characteristic(
    model: &crate::instance_model::InstanceModel,
    node_index: usize,
    characteristic: SwitchgearCharacteristic,
) -> Result<super::EnumSettingCatalog<'_>, IndicationError> {
    let (class, object) = match characteristic {
        SwitchgearCharacteristic::BreakerOperatingCapability => ("XCBR", "CBOpCap"),
        SwitchgearCharacteristic::SwitchOperatingCapability => ("XSWI", "SwOpCap"),
        SwitchgearCharacteristic::SwitchType => ("XSWI", "SwTyp"),
    };
    let ty = declared_node_object(model, node_index, class, object)?;
    node_enum_status(model, node_index, ty, object, &["INS", "ENS"])
}

pub(super) fn node_enum_status<'a>(
    model: &'a crate::instance_model::InstanceModel,
    node_index: usize,
    ty: &'a crate::type_model::DataObjectType,
    object: &str,
    classes: &[&str],
) -> Result<super::EnumSettingCatalog<'a>, IndicationError> {
    if !classes.contains(&ty.cdc.as_str()) {
        return Err(IndicationError::ObjectType);
    }
    required(ty, "q", "Quality", "ST")?;
    required(ty, "t", "Timestamp", "ST")?;
    super::calculation::read_enum_field(model, node_index, object, ty, "stVal", "ST")
}

/// Initial LTMS accuracy and the two state catalogs declared by the device.
#[derive(Debug, PartialEq)]
pub struct ClockSynchronization<'a> {
    /// Initial TmAcc value if assigned.
    pub accuracy: Option<i32>,
    /// TmSyn catalog and initial state.
    pub synchronization: super::EnumSettingCatalog<'a>,
    /// TmSrcTyp catalog and initial source type.
    pub source_type: super::EnumSettingCatalog<'a>,
}

/// Read the TmAcc, TmSyn and TmSrcTyp profile from a single LTMS instance.
///
/// # Errors
/// Missing node or profile member, invalid status declaration, catalog or value.
pub fn clock_synchronization(
    model: &crate::instance_model::InstanceModel,
    node_index: usize,
) -> Result<ClockSynchronization<'_>, IndicationError> {
    let node = model
        .logical_nodes
        .get(node_index)
        .ok_or(IndicationError::LogicalNode)?;
    let state = |name| {
        let ty = select(&model.types, &node.type_id, &["LTMS"], name, "ENS")?;
        node_enum_status(model, node_index, ty, name, &["ENS"])
    };
    Ok(ClockSynchronization {
        accuracy: node_integer_status(model, node_index, "LTMS", "TmAcc", "INS")?,
        synchronization: state("TmSyn")?,
        source_type: state("TmSrcTyp")?,
    })
}

/// Read a namespaced enumerated ST.stVal in an ENS or legacy INS declaration.
/// The model supplies the catalog even when no value is assigned.
///
/// # Errors
/// Invalid selector, namespace, status declaration, catalog or literal.
pub fn enum_extension_indication<'a>(
    model: &'a crate::instance_model::InstanceModel,
    node_index: usize,
    class: &str,
    object: &str,
    namespace: &str,
) -> Result<super::EnumSettingCatalog<'a>, IndicationError> {
    let resolve = |cdc| {
        super::calculation::extension_type(model, node_index, object, namespace, &[class], cdc)
    };
    let ty = match resolve("ENS") {
        Err(IndicationError::ObjectType) => resolve("INS")?,
        result => result?,
    };
    required(ty, "q", "Quality", "ST")?;
    required(ty, "t", "Timestamp", "ST")?;
    super::calculation::read_enum_field(model, node_index, object, ty, "stVal", "ST")
}

/// Check one GGIO Ind indication without loading an NSD file. Each call selects
/// its own substitution capability. Other objects and extension members are outside this check.
///
/// # Errors
/// Returns the first unresolved selector, attribute mismatch or presence violation.
pub fn validate_ggio_indication(
    model: &TypeModel,
    ln_type: &str,
    object_name: &str,
    substitution: bool,
) -> Result<(), IndicationError> {
    let suffix = object_name
        .strip_prefix("Ind")
        .ok_or(IndicationError::Object)?;
    if suffix.is_empty() || !suffix.bytes().all(|b| b.is_ascii_digit()) {
        return Err(IndicationError::Object);
    }
    let template = select(model, ln_type, &["GGIO"], object_name, "SPS")?;
    validate_status_members(template, "BOOLEAN", substitution)
}

fn validate_status_members(
    template: &crate::type_model::DataObjectType,
    value_type: &str,
    substitution: bool,
) -> Result<(), IndicationError> {
    let profile = NsdPresenceProfile {
        substitution: Some(substitution),
    };
    for (name, basic, fc, condition) in [
        ("stVal", value_type, "ST", "M"),
        ("q", "Quality", "ST", "M"),
        ("t", "Timestamp", "ST", "M"),
        ("subEna", "BOOLEAN", "SV", "MFsubst"),
        ("subVal", value_type, "SV", "MFsubst"),
        ("subQ", "Quality", "SV", "MFsubst"),
        ("subID", "VisString64", "SV", "MFsubst"),
        ("d", "VisString255", "DC", "O"),
    ] {
        let found = attribute(template, name, basic, fc)?;
        match (profile.requirement(Some(condition)), found) {
            (Some(NsdPresenceRequirement::Required), false)
            | (Some(NsdPresenceRequirement::Forbidden), true) => {
                return Err(IndicationError::Presence(name));
            }
            _ => {}
        }
    }
    Ok(())
}

pub(super) fn select<'m>(
    model: &'m TypeModel,
    ln_type: &str,
    classes: &[&str],
    object_name: &str,
    cdc: &str,
) -> Result<&'m crate::type_model::DataObjectType, IndicationError> {
    let node = selected_node_type(model, ln_type)?;
    if !classes.contains(&node.class.as_str()) {
        return Err(IndicationError::LogicalNode);
    }
    let ty = selected_object_type(model, node, object_name)?;
    if ty.cdc != cdc {
        return Err(IndicationError::ObjectType);
    }
    Ok(ty)
}

pub(super) fn selected_node_type<'m>(
    model: &'m TypeModel,
    ln_type: &str,
) -> Result<&'m crate::type_model::LogicalNodeType, IndicationError> {
    unique(
        model
            .logical_node_types
            .iter()
            .filter(|node| node.id == ln_type),
    )
    .ok_or(IndicationError::LogicalNode)
}

pub(super) fn selected_object_type<'m>(
    model: &'m TypeModel,
    node: &crate::type_model::LogicalNodeType,
    object_name: &str,
) -> Result<&'m crate::type_model::DataObjectType, IndicationError> {
    use IndicationError as E;
    let object =
        unique(node.data_objects.iter().filter(|o| o.name == object_name)).ok_or(E::Object)?;
    unique(
        model
            .data_object_types
            .iter()
            .filter(|t| t.id == object.type_id),
    )
    .ok_or(E::ObjectType)
}

fn attribute(
    template: &crate::type_model::DataObjectType,
    name: &'static str,
    basic: &str,
    fc: &str,
) -> Result<bool, IndicationError> {
    scalar_attribute(template, name, basic, fc).map(|attribute| attribute.is_some())
}

pub(super) fn scalar_attribute<'m>(
    template: &'m crate::type_model::DataObjectType,
    name: &'static str,
    basic: &str,
    fc: &str,
) -> Result<Option<&'m crate::type_model::DataAttribute>, IndicationError> {
    let field = scalar_in_fc(template, name, fc)?;
    if field.is_some_and(|a| a.basic_type != basic) {
        return Err(IndicationError::Attribute(name));
    }
    Ok(field)
}

pub(super) fn scalar_in_fc<'m>(
    template: &'m crate::type_model::DataObjectType,
    name: &'static str,
    fc: &str,
) -> Result<Option<&'m crate::type_model::DataAttribute>, IndicationError> {
    use IndicationError as E;
    let mut found = None;
    for member in &template.members {
        match member {
            DataObjectMember::Structured(o, _) if o.name == name => {
                return Err(E::Attribute(name));
            }
            DataObjectMember::Attribute(a) if a.name == name => {
                if found.is_some() || a.functional_constraint.as_deref() != Some(fc) || a.count != 0
                {
                    return Err(E::Attribute(name));
                }
                found = Some(a);
            }
            _ => {}
        }
    }
    Ok(found)
}

pub(super) fn required(
    template: &crate::type_model::DataObjectType,
    name: &'static str,
    basic: &str,
    fc: &str,
) -> Result<(), IndicationError> {
    if attribute(template, name, basic, fc)? {
        Ok(())
    } else {
        Err(IndicationError::Presence(name))
    }
}

/// Check a PTOC start (Str/ACD) or operate (Op/ACT) object. Each directional
/// phase indication belongs to its own all-or-none group.
///
/// # Errors
/// Reports selector, type, FC or presence violations in the selected status fields.
pub fn validate_ptoc_status(
    model: &TypeModel,
    ln_type: &str,
    object: &str,
) -> Result<(), IndicationError> {
    let cdc = match object {
        "Str" => "ACD",
        "Op" => "ACT",
        _ => return Err(IndicationError::Object),
    };
    protection_status_type(model, ln_type, &["PTOC"], object, cdc).map(|_| ())
}

/// Component of a protection start or operate indication.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProtectionComponent {
    /// Combined indication.
    General,
    /// Phase A.
    PhaseA,
    /// Phase B.
    PhaseB,
    /// Phase C.
    PhaseC,
    /// Neutral.
    Neutral,
}

/// Initial status and the optional directional catalog for one component.
#[derive(Debug, PartialEq)]
pub struct ProtectionSignal<'a> {
    /// Configured initial BOOLEAN value, if assigned.
    pub active: Option<bool>,
    /// Direction catalog and optional selected value for ACD.
    pub direction: Option<super::EnumSettingCatalog<'a>>,
}

/// Read Str/ACD or Op/ACT in protection stages, or RDIR.Dir/ACD. An undeclared optional component
/// returns None; a declared but unassigned component retains its metadata.
///
/// # Errors
/// Invalid selector, status declaration, phase/direction pair, catalog or value.
pub fn protection_signal<'a>(
    model: &'a crate::instance_model::InstanceModel,
    node_index: usize,
    object: &str,
    component: ProtectionComponent,
) -> Result<Option<ProtectionSignal<'a>>, IndicationError> {
    let ty = selected_protection_type(model, node_index, object)?;
    read_protection_signal(model, node_index, object, component, ty)
}

fn selected_protection_type<'a>(
    model: &'a crate::instance_model::InstanceModel,
    node_index: usize,
    object: &str,
) -> Result<&'a crate::type_model::DataObjectType, IndicationError> {
    let node = model
        .logical_nodes
        .get(node_index)
        .ok_or(IndicationError::LogicalNode)?;
    let common: &[&str] = &[
        "PTOC", "PTTR", "PTUV", "PTOV", "PTOF", "PTUF", "PFRC", "PTRC",
    ];
    let (classes, cdc): (&[&str], &str) = match object {
        "Dir" => (&["RDIR"], "ACD"),
        "Tr" => (&["PTRC"], "ACT"),
        "OpCls" | "OpOpn" => (&["RREC", "CSWI"], "ACT"),
        "OpEx" | "OpIn" => (&["RBRF"], "ACT"),
        "Str" => (
            &[
                "PTOC", "PTTR", "PTUV", "PTOV", "PTOF", "PTUF", "PFRC", "RBRF", "PTRC",
            ],
            "ACD",
        ),
        "Op" => (common, "ACT"),
        _ => return Err(IndicationError::Object),
    };
    protection_status_type(&model.types, &node.type_id, classes, object, cdc)
}

pub(super) const PSPL_REQUIRED_STATUS: &[&str] = &[
    "ACtrl",
    "Str",
    "Stp",
    "Man",
    "TXsign",
    "ACtrlAlm1",
    "LoSnr1",
    "RxOp",
    "RXsign",
    "ChAlarm1",
    "ChAlarm2",
    "ACtrlBtn",
    "StrBtn",
    "CStrBtn",
    "ACntlDis",
    "StrIn",
    "FstStrIn",
    "PRDisOut",
];
pub(super) const PSPL_OPTIONAL_STATUS: &[&str] = &["ACtrlAlm2", "LoSnr2"];

/// Read one SPS from a corporate protection profile. The object name is case-sensitive.
///
/// # Errors
/// Unsupported selector, wrong namespace, missing mandatory object or invalid SPS.
pub fn sto_protection_status(
    model: &crate::instance_model::InstanceModel,
    node_index: usize,
    object: &str,
) -> Result<InitialAttribute<bool>, IndicationError> {
    let template = sto_template(
        model,
        node_index,
        &["PDHF", "PPHC", "PSOF", "PSPL", "PZRC", "RDIS"],
    )?;
    let (required, optional): (&[&str], &[&str]) = match template.class.as_str() {
        "PDHF" => (&["dI1Blk", "I2Blk", "dI2Blk", "U2Blk"], &[]),
        "PPHC" => (&["dI1Blk", "dI2Blk", "I2Blk", "I0Blk", "ILBlk"], &[]),
        "PSOF" => (&[], &["OpAccEx", "BlkRec"]),
        "PSPL" => (PSPL_REQUIRED_STATUS, PSPL_OPTIONAL_STATUS),
        "PZRC" => (&[], &["BlkV"]),
        "RDIS" => (&["RelZnS", "RelZnF"], &[]),
        _ => return Err(IndicationError::LogicalNode),
    };
    if let Some(&name) = required.iter().find(|&&name| name == object) {
        return sto_boolean_status(model, node_index, template, name, true);
    }
    if optional.contains(&object) {
        return optional_boolean_state(model, node_index, template, object, "SPS");
    }
    Err(IndicationError::Object)
}

/// Read a declared corporate protection start, operation or saturation indication.
/// An undeclared phase on a declared protection object yields None.
///
/// # Errors
/// Unknown selector, wrong namespace, missing object or invalid ACT/ACD declaration.
pub fn sto_protection_signal<'a>(
    model: &'a crate::instance_model::InstanceModel,
    node_index: usize,
    object: &str,
    component: ProtectionComponent,
) -> Result<Option<ProtectionSignal<'a>>, IndicationError> {
    let ty = sto_signal_type(model, node_index, object)?.ok_or(IndicationError::Object)?;
    read_protection_signal(model, node_index, object, component, ty)
}

/// All declared flags and direction catalogs of one protection object.
#[derive(Debug, PartialEq)]
pub struct ProtectionSignals<'a> {
    /// Mandatory general indication.
    pub general: ProtectionSignal<'a>,
    /// Optional phase indications in A, B, C order.
    pub phases: [Option<ProtectionSignal<'a>>; 3],
    /// Optional neutral indication.
    pub neutral: Option<ProtectionSignal<'a>>,
}

/// Flags and direction catalogs of a corporate protection object.
pub type StoProtectionSignals<'a> = ProtectionSignals<'a>;

/// Effective engineering values of one ACT or ACD, including its shared ST.q and ST.t.
#[derive(Debug, PartialEq)]
pub struct ProtectionSnapshot<'a> {
    /// General, phase and neutral signals.
    pub signals: ProtectionSignals<'a>,
    /// Object-level quality and time, each optional when no Val is assigned.
    pub quality_time: InitialQualityTime<'a>,
}

/// Read an entire protection object using the class and object selectors of [`protection_signal`].
///
/// # Errors
/// Invalid selector, declaration, direction catalog or initial value.
pub fn protection_snapshot<'a>(
    model: &'a crate::instance_model::InstanceModel,
    node_index: usize,
    object: &str,
) -> Result<ProtectionSnapshot<'a>, IndicationError> {
    let ty = selected_protection_type(model, node_index, object)?;
    read_protection_snapshot(model, node_index, object, ty)
}

/// Read the initial signals, quality and time of a corporate protection object.
/// Returns None for an undeclared optional object.
///
/// # Errors
/// Wrong namespace, invalid selector, declaration, direction catalog or initial value.
pub fn sto_protection_snapshot<'a>(
    model: &'a crate::instance_model::InstanceModel,
    node_index: usize,
    object: &str,
) -> Result<Option<ProtectionSnapshot<'a>>, IndicationError> {
    sto_signal_type(model, node_index, object)?
        .map(|ty| read_protection_snapshot(model, node_index, object, ty))
        .transpose()
}

fn read_protection_snapshot<'a>(
    model: &'a crate::instance_model::InstanceModel,
    node_index: usize,
    object: &str,
    ty: &'a crate::type_model::DataObjectType,
) -> Result<ProtectionSnapshot<'a>, IndicationError> {
    Ok(ProtectionSnapshot {
        signals: read_protection_signals(model, node_index, object, ty)?,
        quality_time: read_quality_time(model, node_index, object)?,
    })
}

/// Read the complete declared ACT/ACD indication, preserving unassigned flags and catalogs.
/// An omitted optional object returns None.
///
/// # Errors
/// Unsupported selector, missing required object, wrong namespace or invalid declaration or value.
pub fn sto_protection_signals<'a>(
    model: &'a crate::instance_model::InstanceModel,
    node_index: usize,
    object: &str,
) -> Result<Option<StoProtectionSignals<'a>>, IndicationError> {
    sto_signal_type(model, node_index, object)?
        .map(|ty| read_protection_signals(model, node_index, object, ty))
        .transpose()
}

fn read_protection_signals<'a>(
    model: &'a crate::instance_model::InstanceModel,
    node_index: usize,
    object: &str,
    ty: &'a crate::type_model::DataObjectType,
) -> Result<ProtectionSignals<'a>, IndicationError> {
    let read = |part| read_protection_signal(model, node_index, object, part, ty);
    use ProtectionComponent::{General, Neutral, PhaseA, PhaseB, PhaseC};
    Ok(ProtectionSignals {
        general: read(General)?.ok_or(IndicationError::Presence("general"))?,
        phases: [read(PhaseA)?, read(PhaseB)?, read(PhaseC)?],
        neutral: read(Neutral)?,
    })
}

fn sto_signal_type<'a>(
    model: &'a crate::instance_model::InstanceModel,
    node_index: usize,
    object: &str,
) -> Result<Option<&'a crate::type_model::DataObjectType>, IndicationError> {
    let protection: Option<(&[&str], &str)> = match object {
        "Str" => Some((
            &[
                "PALC", "PCRC", "PDHF", "PPHC", "PSOF", "PZRC", "RAGS", "RDIS", "RDSC", "RVTR",
            ],
            "ACD",
        )),
        "Op" => Some((
            &[
                "PALC", "PCRC", "PDHF", "PPHC", "PSOF", "PZRC", "RAGS", "RDSC", "RVTR",
            ],
            "ACT",
        )),
        "I2StrT" => Some((&["PDHF"], "ACD")),
        "I2OpT" => Some((&["PDHF"], "ACT")),
        "dI1Op" | "dI2Op" | "I2Op" | "U2Op" => Some((&["PDHF", "PPHC"], "ACT")),
        "Zop" | "I0Op" | "ILOp" | "PhsCmpr" => Some((&["PPHC"], "ACT")),
        "SatDet" => Some((&["SCTR"], "ACT")),
        _ => None,
    };
    let (template, cdc, optional) = if let Some((classes, cdc)) = protection {
        let template = sto_template(model, node_index, classes)?;
        let optional = matches!(
            (template.class.as_str(), object),
            ("PSOF" | "RAGS", "Str") | ("RAGS", "Op") | ("SCTR", "SatDet")
        );
        (template, cdc, optional)
    } else {
        let node = model
            .logical_nodes
            .get(node_index)
            .ok_or(IndicationError::LogicalNode)?;
        let template = selected_node_type(&model.types, &node.type_id)?;
        if !matches!(
            template.class.as_str(),
            "ABTS" | "ANSR" | "AREA" | "ASPF" | "CFPS"
        ) {
            return Err(IndicationError::Object);
        }
        let profile = super::switching::switching_objects(&template.class);
        if !profile.operations.contains(&object) {
            return Err(IndicationError::Object);
        }
        check_sto_namespace(model, node_index)?;
        (template, "ACT", !profile.mandatory.contains(&object))
    };
    if optional
        && !template
            .data_objects
            .iter()
            .any(|entry| entry.name == object)
    {
        return Ok(None);
    }
    let ty = selected_object_type(&model.types, template, object)?;
    if ty.cdc != cdc {
        return Err(IndicationError::ObjectType);
    }
    check_protection_status(ty)?;
    Ok(Some(ty))
}

pub(super) fn read_protection_signal<'a>(
    model: &'a crate::instance_model::InstanceModel,
    node_index: usize,
    object: &str,
    component: ProtectionComponent,
    ty: &'a crate::type_model::DataObjectType,
) -> Result<Option<ProtectionSignal<'a>>, IndicationError> {
    let (flag, dir) = match component {
        ProtectionComponent::General => ("general", "dirGeneral"),
        ProtectionComponent::PhaseA => ("phsA", "dirPhsA"),
        ProtectionComponent::PhaseB => ("phsB", "dirPhsB"),
        ProtectionComponent::PhaseC => ("phsC", "dirPhsC"),
        ProtectionComponent::Neutral => ("neut", "dirNeut"),
    };
    if !attribute(ty, flag, "BOOLEAN", "ST")? {
        return Ok(None);
    }
    let active = super::calculation::effective_field(model, node_index, object, flag)?
        .map(|v| {
            crate::instance_model::parse_xml_bool(crate::lexical::normalize_value("BOOLEAN", v))
                .ok_or(IndicationError::Attribute(flag))
        })
        .transpose()?;
    let direction = if ty.cdc == "ACD" {
        Some(super::calculation::read_enum_field(
            model, node_index, object, ty, dir, "ST",
        )?)
    } else {
        None
    };
    Ok(Some(ProtectionSignal { active, direction }))
}

fn protection_status_type<'a>(
    model: &'a TypeModel,
    ln_type: &str,
    classes: &[&str],
    object: &str,
    cdc: &str,
) -> Result<&'a crate::type_model::DataObjectType, IndicationError> {
    let ty = select(model, ln_type, classes, object, cdc)?;
    check_protection_status(ty)?;
    Ok(ty)
}

pub(super) fn check_protection_status(
    ty: &crate::type_model::DataObjectType,
) -> Result<(), IndicationError> {
    required(ty, "general", "BOOLEAN", "ST")?;
    required(ty, "q", "Quality", "ST")?;
    required(ty, "t", "Timestamp", "ST")?;
    if ty.cdc == "ACD" {
        required(ty, "dirGeneral", "Enum", "ST")?;
    }
    for (phase, direction) in [
        ("phsA", "dirPhsA"),
        ("phsB", "dirPhsB"),
        ("phsC", "dirPhsC"),
        ("neut", "dirNeut"),
    ] {
        let phase_present = attribute(ty, phase, "BOOLEAN", "ST")?;
        if ty.cdc == "ACD" && attribute(ty, direction, "Enum", "ST")? != phase_present {
            return Err(IndicationError::Presence(if phase_present {
                direction
            } else {
                phase
            }));
        }
    }
    Ok(())
}

const SWITCH_POSITION_CLASSES: &[&str] = &["XCBR", "XSWI", "CSWI"];

/// Double-point position encoded by a DPC status value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SwitchPosition {
    /// Both position bits are clear.
    Intermediate,
    /// Off position.
    Off,
    /// On position.
    On,
    /// Both position bits are set.
    BadState,
}

/// Read the engineering initial ST.stVal of CSWI, XCBR or XSWI Pos.
/// An instance assignment overrides the template. An unassigned position
/// returns None. Reading status does not require a configured control model.
///
/// # Errors
/// Invalid selector, status declaration or double-point literal.
pub fn initial_switch_position(
    model: &crate::instance_model::InstanceModel,
    node_index: usize,
) -> Result<Option<SwitchPosition>, IndicationError> {
    let node = model
        .logical_nodes
        .get(node_index)
        .ok_or(IndicationError::LogicalNode)?;
    let ty = select(
        &model.types,
        &node.type_id,
        SWITCH_POSITION_CLASSES,
        "Pos",
        "DPC",
    )?;
    read_double_point_status(model, node_index, "Pos", ty)
}

fn read_double_point_status(
    model: &crate::instance_model::InstanceModel,
    node_index: usize,
    object: &str,
    ty: &crate::type_model::DataObjectType,
) -> Result<Option<SwitchPosition>, IndicationError> {
    required(ty, "q", "Quality", "ST")?;
    required(ty, "t", "Timestamp", "ST")?;
    scalar_attribute(ty, "stVal", "Dbpos", "ST")?.ok_or(IndicationError::Presence("stVal"))?;
    super::calculation::effective_field(model, node_index, object, "stVal")?
        .map(|value| decode_position(value).ok_or(IndicationError::Attribute("stVal")))
        .transpose()
}

/// Initial position, quality and timestamp of a switch Pos in SCL.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SwitchPositionStatus<'a> {
    /// ST.stVal.
    pub position: Option<SwitchPosition>,
    /// ST.q as thirteen binary digits in SCL order.
    pub quality_bits: Option<&'a str>,
    /// ST.t in IEC timestamp octets.
    pub timestamp: Option<[u8; 8]>,
}

/// Initial quality and time of an SCL data object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InitialQualityTime<'a> {
    /// Thirteen quality bits in SCL order, if assigned.
    pub quality_bits: Option<&'a str>,
    /// Timestamp in eight IEC octets, if assigned.
    pub timestamp: Option<[u8; 8]>,
}

/// Read the declared q and t of an object owned by its logical node's namespace.
/// Both attributes must be scalar and share the ST or MX functional constraint.
/// Each assignment overrides its own template default.
///
/// # Errors
/// Invalid selector, namespace, quality or time declaration, or invalid assigned value.
pub fn namespaced_node_quality_time<'a>(
    model: &'a crate::instance_model::InstanceModel,
    node_index: usize,
    class: &str,
    object: &str,
    node_namespace: &str,
) -> Result<InitialQualityTime<'a>, IndicationError> {
    let ty = node_owned_object(model, node_index, class, object, node_namespace)?;
    let fc = ty
        .members
        .iter()
        .find_map(|member| match member {
            crate::type_model::DataObjectMember::Attribute(a) if a.name == "q" => {
                a.functional_constraint.as_deref()
            }
            _ => None,
        })
        .ok_or(IndicationError::Presence("q"))?;
    if !matches!(fc, "MX" | "ST") {
        return Err(IndicationError::Attribute("q"));
    }
    scalar_attribute(ty, "q", "Quality", fc)?.ok_or(IndicationError::Presence("q"))?;
    scalar_attribute(ty, "t", "Timestamp", fc)?.ok_or(IndicationError::Presence("t"))?;
    read_quality_time(model, node_index, object)
}

fn read_quality_time<'a>(
    model: &'a crate::instance_model::InstanceModel,
    node_index: usize,
    object: &str,
) -> Result<InitialQualityTime<'a>, IndicationError> {
    let read = |field| super::calculation::effective_field(model, node_index, object, field);
    let quality_bits = read("q")?
        .map(|value| {
            crate::lexical::bit_string_digits("Quality", value)
                .ok_or(IndicationError::Attribute("q"))
        })
        .transpose()?;
    let timestamp = read("t")?
        .map(|value| crate::lexical::decode_timestamp(value).ok_or(IndicationError::Attribute("t")))
        .transpose()?;
    Ok(InitialQualityTime {
        quality_bits,
        timestamp,
    })
}

/// Read the three ST fields of CSWI, XCBR or XSWI Pos. Each field resolves
/// its instance assignment or template default independently.
///
/// # Errors
/// Invalid selector, status declaration, position, quality or timestamp.
pub fn initial_switch_position_status(
    model: &crate::instance_model::InstanceModel,
    node_index: usize,
) -> Result<SwitchPositionStatus<'_>, IndicationError> {
    let position = initial_switch_position(model, node_index)?;
    let InitialQualityTime {
        quality_bits,
        timestamp,
    } = read_quality_time(model, node_index, "Pos")?;
    Ok(SwitchPositionStatus {
        position,
        quality_bits,
        timestamp,
    })
}

fn decode_position(value: &str) -> Option<SwitchPosition> {
    match crate::lexical::bit_string_digits("Dbpos", value)? {
        "00" => Some(SwitchPosition::Intermediate),
        "01" => Some(SwitchPosition::Off),
        "10" => Some(SwitchPosition::On),
        "11" => Some(SwitchPosition::BadState),
        _ => None,
    }
}

/// Engineering initial assignments for the SV substitution attributes of Pos.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SwitchSubstitution<'a> {
    /// SV.subEna.
    pub enabled: Option<bool>,
    /// SV.subVal.
    pub position: Option<SwitchPosition>,
    /// SV.subQ as thirteen binary digits in SCL order.
    pub quality_bits: Option<&'a str>,
    /// SV.subID, preserving the visible string's spaces.
    pub identifier: Option<&'a str>,
}

/// Read the substitution group on CSWI, XCBR or XSWI Pos. An absent group
/// yields None. Each declared field retains its own optional initial value.
///
/// # Errors
/// Invalid switch, position declaration, incomplete group or malformed value.
pub fn initial_switch_substitution(
    model: &crate::instance_model::InstanceModel,
    node_index: usize,
) -> Result<Option<SwitchSubstitution<'_>>, IndicationError> {
    let node = model
        .logical_nodes
        .get(node_index)
        .ok_or(IndicationError::LogicalNode)?;
    let ty = select(
        &model.types,
        &node.type_id,
        SWITCH_POSITION_CLASSES,
        "Pos",
        "DPC",
    )?;
    read_substitution(model, node_index, "Pos", ty)?
        .map(|group| {
            let SubstituteValue::DoublePoint(position) = group.value else {
                return Err(IndicationError::ObjectType);
            };
            Ok(SwitchSubstitution {
                enabled: group.enabled,
                position,
                quality_bits: group.quality_bits,
                identifier: group.identifier,
            })
        })
        .transpose()
}

/// Effective replacement value in the declared CDC representation.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum SubstituteValue {
    /// Boolean SV.subVal.
    SinglePoint(Option<bool>),
    /// Double-point SV.subVal.
    DoublePoint(Option<SwitchPosition>),
    /// Integer and floating components of SV.subMag.
    Magnitude(super::MeasurementAnalogueValue),
}

/// Initial values of a declared substitution group.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct InitialSubstitution<'a> {
    /// SV.subEna.
    pub enabled: Option<bool>,
    /// SV.subVal or SV.subMag.
    pub value: SubstituteValue,
    /// SV.subQ in SCL bit order.
    pub quality_bits: Option<&'a str>,
    /// SV.subID with its original spaces.
    pub identifier: Option<&'a str>,
}

/// Inspect substitution declarations on SPS, SPC, DPS, DPC and MV objects.
/// Returns None for an absent group, or an error for a partial group.
///
/// # Errors
/// Invalid selector, CDC, declaration or assigned value.
pub fn initial_substitution<'a>(
    model: &'a crate::instance_model::InstanceModel,
    node_index: usize,
    object: &str,
) -> Result<Option<InitialSubstitution<'a>>, IndicationError> {
    let ty = instance_object_type(model, node_index, object)?;
    read_substitution(model, node_index, object, ty)
}

/// Read the optional BL.blkEna flag independently of substitution.
///
/// # Errors
/// Invalid selector, declaration or assigned value.
pub fn initial_blocking(
    model: &crate::instance_model::InstanceModel,
    node_index: usize,
    object: &str,
) -> Result<InitialAttribute<bool>, IndicationError> {
    let ty = instance_object_type(model, node_index, object)?;
    if scalar_attribute(ty, "blkEna", "BOOLEAN", "BL")?.is_none() {
        return Ok(InitialAttribute::Absent);
    }
    let value = super::calculation::effective_field(model, node_index, object, "blkEna")?;
    Ok(match value {
        None => InitialAttribute::Unassigned,
        Some(v) => InitialAttribute::Assigned(
            crate::lexical::xml_boolean(v).ok_or(IndicationError::Attribute("blkEna"))?,
        ),
    })
}

fn read_substitution<'a>(
    model: &'a crate::instance_model::InstanceModel,
    node_index: usize,
    object: &str,
    ty: &crate::type_model::DataObjectType,
) -> Result<Option<InitialSubstitution<'a>>, IndicationError> {
    let value_field = match ty.cdc.as_str() {
        "SPS" | "SPC" => ("subVal", "BOOLEAN"),
        "DPS" | "DPC" => ("subVal", "Dbpos"),
        "MV" => ("subMag", "Struct"),
        _ => return Err(IndicationError::ObjectType),
    };
    let fields = [
        ("subEna", "BOOLEAN"),
        value_field,
        ("subQ", "Quality"),
        ("subID", "VisString64"),
    ];
    let mut declared = 0;
    let mut missing = None;
    for (field, basic) in fields {
        if scalar_attribute(ty, field, basic, "SV")?.is_some() {
            declared += 1;
        } else {
            missing.get_or_insert(field);
        }
    }
    if declared == 0 {
        return Ok(None);
    }
    if let Some(field) = missing {
        return Err(IndicationError::Presence(field));
    }
    let read = |field| super::calculation::effective_field(model, node_index, object, field);
    let boolean = |field| {
        read(field)?
            .map(|v| crate::lexical::xml_boolean(v).ok_or(IndicationError::Attribute(field)))
            .transpose()
    };
    let value = match value_field {
        ("subMag", _) => {
            let attr = scalar_attribute(ty, "subMag", "Struct", "SV")?
                .ok_or(IndicationError::Presence("subMag"))?;
            SubstituteValue::Magnitude(super::calculation::read_analogue_value(
                model, node_index, object, "subMag", attr, None,
            )?)
        }
        (_, "Dbpos") => SubstituteValue::DoublePoint(
            read("subVal")?
                .map(|v| decode_position(v).ok_or(IndicationError::Attribute("subVal")))
                .transpose()?,
        ),
        _ => SubstituteValue::SinglePoint(boolean("subVal")?),
    };
    Ok(Some(InitialSubstitution {
        enabled: boolean("subEna")?,
        value,
        quality_bits: read("subQ")?
            .map(|v| {
                crate::lexical::bit_string_digits("Quality", v)
                    .ok_or(IndicationError::Attribute("subQ"))
            })
            .transpose()?,
        identifier: read("subID")?
            .map(|value| {
                if crate::lexical::valid_visible_string(value, 64) {
                    Ok(value)
                } else {
                    Err(IndicationError::Attribute("subID"))
                }
            })
            .transpose()?,
    }))
}

/// State of an optional attribute in an engineering initial-value projection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InitialAttribute<T> {
    /// No such attribute is declared.
    Absent,
    /// The attribute exists without an instance value or template default.
    Unassigned,
    /// The effective value of the attribute.
    Assigned(T),
}

pub(super) fn sto_circuit_template(
    model: &crate::instance_model::InstanceModel,
    node_index: usize,
) -> Result<&crate::type_model::LogicalNodeType, IndicationError> {
    sto_template(model, node_index, &["SCTR", "SVTR"])
}

pub(super) fn sto_template<'a>(
    model: &'a crate::instance_model::InstanceModel,
    node_index: usize,
    classes: &[&str],
) -> Result<&'a crate::type_model::LogicalNodeType, IndicationError> {
    sto_template_matching(model, node_index, |class| classes.contains(&class))
}

pub(super) fn sto_template_matching(
    model: &crate::instance_model::InstanceModel,
    node_index: usize,
    accepts: impl FnOnce(&str) -> bool,
) -> Result<&crate::type_model::LogicalNodeType, IndicationError> {
    let node = model
        .logical_nodes
        .get(node_index)
        .ok_or(IndicationError::LogicalNode)?;
    let template = selected_node_type(&model.types, &node.type_id)?;
    if !accepts(&template.class) {
        return Err(IndicationError::LogicalNode);
    }
    check_sto_namespace(model, node_index)?;
    Ok(template)
}

fn check_sto_namespace(
    model: &crate::instance_model::InstanceModel,
    node_index: usize,
) -> Result<(), IndicationError> {
    let ns = super::instance_namespace(model, node_index, super::NamespaceField::LogicalNode)?;
    if ns != Some(super::ModelNamespace::FskRu61850_2017A.identifier()) {
        return Err(IndicationError::Attribute("lnNs"));
    }
    Ok(())
}

/// Read Beh, Health or Mod on a registered STO class, ASPF pump states/modes,
/// PSPL signal levels, panel modes and indicators, SOCC circuit supervision,
/// or channel diagnostics with unspecified equipment. An undeclared optional object returns None.
///
/// # Errors
/// Unsupported selector, wrong namespace, missing mandatory object or invalid catalog.
pub fn sto_enum_status<'a>(
    model: &'a crate::instance_model::InstanceModel,
    node_index: usize,
    object: &str,
) -> Result<Option<super::EnumSettingCatalog<'a>>, IndicationError> {
    sto_enum_status_with_equipment(
        model,
        node_index,
        object,
        super::ChannelEquipment::Unspecified,
    )
}

/// Read one registered STO status catalog. Equipment determines whether a missing
/// ISTX/ISRX diagnostic is required. Other objects follow their LN class profile.
///
/// # Errors
/// Unsupported selector, wrong namespace, missing required object or invalid status.
pub fn sto_enum_status_with_equipment<'a>(
    model: &'a crate::instance_model::InstanceModel,
    node_index: usize,
    object: &str,
    equipment: super::ChannelEquipment,
) -> Result<Option<super::EnumSettingCatalog<'a>>, IndicationError> {
    let node = model
        .logical_nodes
        .get(node_index)
        .ok_or(IndicationError::LogicalNode)?;
    let template = selected_node_type(&model.types, &node.type_id)?;
    let class = template.class.as_str();
    if !super::FSK_STO_309_2020_LOGICAL_NODE_CLASSES
        .iter()
        .any(|entry| entry.name == class)
    {
        return Err(IndicationError::LogicalNode);
    }
    let (profile_name, cdc, required) = match (class, object) {
        (_, "Beh") => ("Beh", "ENS", true),
        (_, "Health") => ("Health", "ENS", class != "PSPL"),
        (_, "Mod") => ("Mod", "ENC", true),
        ("ASPF", "PMP1Beh") => ("PMP1Beh", "ENS", false),
        ("ASPF", "PMP2Beh") => ("PMP2Beh", "ENS", false),
        ("ASPF", "PMP1Mod") => ("PMP1Mod", "ENC", true),
        ("ASPF", "PMP2Mod") => ("PMP2Mod", "ENC", true),
        ("PSPL", "TxSigLev") => ("TxSigLev", "ENS", true),
        ("PSPL", "SigLev1") => ("SigLev1", "ENS", true),
        ("PSPL", "SigLev2") => ("SigLev2", "ENS", false),
        ("ISTX", "TxSigLev") => ("TxSigLev", "ENS", equipment.requires(object)),
        ("ISRX", "ErProb") => ("ErProb", "ENS", equipment.requires(object)),
        ("ISRX", "RxSigLev") => ("RxSigLev", "ENS", equipment.requires(object)),
        ("ISRX", "LoopTest") => ("LoopTest", "ENS", equipment.requires(object)),
        ("SOCC", "CirSupr") => ("CirSupr", "ENS", false),
        ("IHND", "KeyMod") => ("KeyMod", "ENC", false),
        ("ILED", "LedMod") => ("LedMod", "ENC", false),
        ("IHND" | "ILED", indicator) if super::panel::is_indicator(indicator) => {
            ("LedSt", "ENS", false)
        }
        _ => return Err(IndicationError::Object),
    };
    check_sto_namespace(model, node_index)?;
    if !template.data_objects.iter().any(|o| o.name == object) {
        return if required {
            Err(IndicationError::Presence(profile_name))
        } else {
            Ok(None)
        };
    }
    let ty = selected_object_type(&model.types, template, object)?;
    node_enum_status(model, node_index, ty, object, &[cdc]).map(Some)
}

/// Initial SPS indications of an SCTR or SVTR circuit supervisor.
#[derive(Debug, PartialEq)]
pub struct CircuitIndications {
    /// General alarm, mandatory on SVTR and optional on SCTR.
    pub alarm: InitialAttribute<bool>,
    /// Optional blocking indication.
    pub blocked: InitialAttribute<bool>,
    /// Optional SVTR fuse failure. Absent on the SCTR profile.
    pub fuse_failure: InitialAttribute<bool>,
}

/// Read the SPS indications in STO Tables B.22 and B.25.
///
/// # Errors
/// Unknown node or namespace, missing mandatory alarm or invalid SPS declaration.
pub fn sto_circuit_indications(
    model: &crate::instance_model::InstanceModel,
    node_index: usize,
) -> Result<CircuitIndications, IndicationError> {
    let template = sto_circuit_template(model, node_index)?;
    let voltage = template.class == "SVTR";
    let read = |name, mandatory| sto_boolean_status(model, node_index, template, name, mandatory);
    Ok(CircuitIndications {
        alarm: read("Alm", voltage)?,
        blocked: read("BlkOp", false)?,
        fuse_failure: if voltage {
            read("FuFail", false)?
        } else {
            InitialAttribute::Absent
        },
    })
}

pub(super) fn sto_boolean_status(
    model: &crate::instance_model::InstanceModel,
    node_index: usize,
    template: &crate::type_model::LogicalNodeType,
    name: &'static str,
    mandatory: bool,
) -> Result<InitialAttribute<bool>, IndicationError> {
    let status = optional_boolean_state(model, node_index, template, name, "SPS")?;
    if mandatory && status == InitialAttribute::Absent {
        return Err(IndicationError::Presence(name));
    }
    Ok(status)
}

/// Read the initial ST.stVal of a corporate single-point control.
/// Optional controls preserve the distinction between absent and unassigned.
///
/// # Errors
/// Unsupported selector, wrong LN class or namespace, missing mandatory
/// control or invalid SPC status declaration.
pub fn sto_control_state(
    model: &crate::instance_model::InstanceModel,
    node_index: usize,
    object: &str,
) -> Result<InitialAttribute<bool>, IndicationError> {
    let (class, name, required) = match object {
        "OpCtl" => ("ASPF", "OpCtl", true),
        "BlkFF" => ("CFPS", "BlkFF", true),
        "RelFF" => ("CFPS", "RelFF", true),
        "AutoEna" => ("CFPS", "AutoEna", true),
        "OpFF" => ("CFPS", "OpFF", true),
        "ManACtrl" => ("PSPL", "ManACtrl", true),
        "ManRes" => ("RRER", "ManRes", false),
        "CmdDirMod" => ("RTPC", "CmdDirMod", false),
        _ => return Err(IndicationError::Object),
    };
    let template = sto_template(model, node_index, &[class])?;
    let state = optional_boolean_state(model, node_index, template, name, "SPC")?;
    if required && state == InitialAttribute::Absent {
        return Err(IndicationError::Presence(name));
    }
    Ok(state)
}

pub(super) fn optional_boolean_state(
    model: &crate::instance_model::InstanceModel,
    node_index: usize,
    template: &crate::type_model::LogicalNodeType,
    name: &str,
    cdc: &str,
) -> Result<InitialAttribute<bool>, IndicationError> {
    if !template
        .data_objects
        .iter()
        .any(|object| object.name == name)
    {
        return Ok(InitialAttribute::Absent);
    }
    let ty = selected_object_type(&model.types, template, name)?;
    if ty.cdc != cdc {
        return Err(IndicationError::ObjectType);
    }
    Ok(
        match read_boolean_indication(model, node_index, name, ty)? {
            Some(value) => InitialAttribute::Assigned(value),
            None => InitialAttribute::Unassigned,
        },
    )
}

/// Engineering initial SPS values for one STO transmitter or receiver.
#[derive(Debug, PartialEq)]
pub struct CommandChannelStatus {
    /// AutoBlk.
    pub blocked: InitialAttribute<bool>,
    /// TxOp on ISTX or RxOp on ISRX.
    pub operating: InitialAttribute<bool>,
    /// ChAlarm on ISRX. Absent on ISTX.
    pub channel_alarm: InitialAttribute<bool>,
    /// CmdTx or CmdRx indications. Index zero corresponds to command 1.
    pub commands: [InitialAttribute<bool>; 64],
}

/// Read blocking, operation and command indications in STO Tables B.9 and B.10.
///
/// # Errors
/// Invalid node, namespace or SPS declaration, or a missing mandatory object.
pub fn sto_command_channel_status(
    model: &crate::instance_model::InstanceModel,
    node_index: usize,
) -> Result<CommandChannelStatus, IndicationError> {
    let template = sto_template(model, node_index, &["ISTX", "ISRX"])?;
    let receive = template.class == "ISRX";
    let (prefix, first, operation) = if receive {
        ("CmdRx", "CmdRx1", "RxOp")
    } else {
        ("CmdTx", "CmdTx1", "TxOp")
    };
    let required = |name| sto_boolean_status(model, node_index, template, name, true);
    let mut commands = [InitialAttribute::Absent; 64];
    commands[0] = required(first)?;
    for (index, slot) in commands.iter_mut().enumerate().skip(1) {
        *slot = optional_boolean_state(
            model,
            node_index,
            template,
            &format!("{prefix}{}", index + 1),
            "SPS",
        )?;
    }
    Ok(CommandChannelStatus {
        blocked: required("AutoBlk")?,
        operating: required(operation)?,
        channel_alarm: if receive {
            required("ChAlarm")?
        } else {
            InitialAttribute::Absent
        },
        commands,
    })
}

/// Engineering indications of an SOCC operating-current circuit supervisor.
#[derive(Debug, PartialEq)]
pub struct OperatingCircuitStatus<'a> {
    /// Optional CirSupr catalog and selected engineering state.
    pub supervision: Option<super::EnumSettingCatalog<'a>>,
    /// SwApSupr.
    pub switchgear_supervision: InitialAttribute<bool>,
    /// OCAlm.
    pub current_alarm: InitialAttribute<bool>,
    /// CirSt.
    pub circuit_enabled: InitialAttribute<bool>,
    /// OpnCirAlm.
    pub open_circuit_alarm: InitialAttribute<bool>,
}

/// Read the five optional SOCC status objects from a corporate-profile instance.
///
/// # Errors
/// Wrong LN class or namespace, invalid declaration, catalog or assigned value.
pub fn sto_operating_circuit_status(
    model: &crate::instance_model::InstanceModel,
    node_index: usize,
) -> Result<OperatingCircuitStatus<'_>, IndicationError> {
    let template = sto_template(model, node_index, &["SOCC"])?;
    let supervision = if template
        .data_objects
        .iter()
        .any(|object| object.name == "CirSupr")
    {
        let ty = selected_object_type(&model.types, template, "CirSupr")?;
        Some(node_enum_status(
            model,
            node_index,
            ty,
            "CirSupr",
            &["ENS"],
        )?)
    } else {
        None
    };
    let read = |name| sto_boolean_status(model, node_index, template, name, false);
    Ok(OperatingCircuitStatus {
        supervision,
        switchgear_supervision: read("SwApSupr")?,
        current_alarm: read("OCAlm")?,
        circuit_enabled: read("CirSt")?,
        open_circuit_alarm: read("OpnCirAlm")?,
    })
}

/// Engineering states declared by the SEEQ external equipment monitor.
#[derive(Debug, PartialEq)]
pub struct ExternalEquipmentStatus<'a> {
    /// ExtEqAlm ST.stVal, if assigned.
    pub alarm: Option<bool>,
    /// Beh state catalog and selected value.
    pub behaviour: super::EnumSettingCatalog<'a>,
    /// Health state catalog and selected value.
    pub health: super::EnumSettingCatalog<'a>,
    /// Mod state catalog and selected value.
    pub mode: super::EnumSettingCatalog<'a>,
}

/// Read the SEEQ status objects from STO Table B.23, including the ENC mode state.
///
/// # Errors
/// Invalid node, namespace, missing object, incorrect CDC or invalid status value.
pub fn sto_external_equipment_status(
    model: &crate::instance_model::InstanceModel,
    node_index: usize,
) -> Result<ExternalEquipmentStatus<'_>, IndicationError> {
    let template = sto_template(model, node_index, &["SEEQ"])?;
    let state = |name, cdc| {
        let ty = selected_object_type(&model.types, template, name)?;
        node_enum_status(model, node_index, ty, name, &[cdc])
    };
    let ty = selected_object_type(&model.types, template, "ExtEqAlm")?;
    if ty.cdc != "SPS" {
        return Err(IndicationError::ObjectType);
    }
    Ok(ExternalEquipmentStatus {
        alarm: read_boolean_indication(model, node_index, "ExtEqAlm", ty)?,
        behaviour: state("Beh", "ENS")?,
        health: state("Health", "ENS")?,
        mode: state("Mod", "ENC")?,
    })
}

/// Engineering values of a top-level VSD in the FSK corporate namespace.
#[derive(Debug, PartialEq)]
pub struct StoVisibleDescription<'a> {
    /// DC.val is declared; its initial assignment may be absent.
    pub value: Option<&'a str>,
    /// Optional visible description, DC.d.
    pub description: InitialAttribute<&'a str>,
    /// Optional Unicode description, DC.dU.
    pub unicode_description: InitialAttribute<&'a str>,
}

/// Optional textual ratings from STO Tables A.63 and A.64.
#[derive(Debug, PartialEq)]
pub struct TransformerRatings<'a> {
    /// NamARtg for TCTR or NamVRtg for TVTR.
    pub primary: Option<StoVisibleDescription<'a>>,
    /// NamAccRtg.
    pub accuracy: Option<StoVisibleDescription<'a>>,
    /// NamClipRtg.
    pub clipping: Option<StoVisibleDescription<'a>>,
}

/// Read the ratings declared on an instrument transformer. Each VSD has
/// its own corporate cdcNs; the owning TCTR or TVTR is an IEC base class.
///
/// # Errors
/// Invalid node class, ambiguous declaration, wrong VSD namespace or invalid field.
pub fn sto_transformer_ratings(
    model: &crate::instance_model::InstanceModel,
    node_index: usize,
) -> Result<TransformerRatings<'_>, IndicationError> {
    let node = model
        .logical_nodes
        .get(node_index)
        .ok_or(IndicationError::LogicalNode)?;
    let template = selected_node_type(&model.types, &node.type_id)?;
    let primary = match template.class.as_str() {
        "TCTR" => "NamARtg",
        "TVTR" => "NamVRtg",
        _ => return Err(IndicationError::LogicalNode),
    };
    let read = |name| {
        if template
            .data_objects
            .iter()
            .any(|object| object.name == name)
        {
            sto_visible_description(model, node_index, name).map(Some)
        } else {
            Ok(None)
        }
    };
    Ok(TransformerRatings {
        primary: read(primary)?,
        accuracy: read("NamAccRtg")?,
        clipping: read("NamClipRtg")?,
    })
}

/// Read the VSD description fields in STO 309-2020 Annex G, Table G.1.
/// Selects a top-level object whose effective EX.cdcNs identifies the profile.
///
/// # Errors
/// Missing object, incorrect CDC namespace, missing val or invalid field declaration or value.
pub fn sto_visible_description<'a>(
    model: &'a crate::instance_model::InstanceModel,
    node_index: usize,
    object: &str,
) -> Result<StoVisibleDescription<'a>, IndicationError> {
    let ty = instance_object_type(model, node_index, object)?;
    if ty.cdc != "VSD" {
        return Err(IndicationError::ObjectType);
    }
    let ns = super::instance_namespace(
        model,
        node_index,
        super::NamespaceField::CommonDataClass(object),
    )?;
    if ns != Some(super::ModelNamespace::FskRu61850_2017A.identifier()) {
        return Err(IndicationError::Attribute("cdcNs"));
    }
    let read = |name, basic| {
        let Some(attr) = scalar_attribute(ty, name, basic, "DC")? else {
            return Ok(InitialAttribute::Absent);
        };
        match super::calculation::effective_field(model, node_index, object, name)? {
            None => Ok(InitialAttribute::Unassigned),
            Some(v) if crate::type_model::validates_lexical_value(&model.types, attr, v) => {
                Ok(InitialAttribute::Assigned(v))
            }
            Some(_) => Err(IndicationError::Attribute(name)),
        }
    };
    let value = match read("val", "VisString255")? {
        InitialAttribute::Absent => return Err(IndicationError::Presence("val")),
        InitialAttribute::Unassigned => None,
        InitialAttribute::Assigned(v) => Some(v),
    };
    Ok(StoVisibleDescription {
        value,
        description: read("d", "VisString255")?,
        unicode_description: read("dU", "Unicode255")?,
    })
}

/// Descriptive DC attributes of LPHD.PhyNam in the selected engineering model.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PhysicalNameplate<'a> {
    /// Device manufacturer.
    pub vendor: InitialAttribute<&'a str>,
    /// Hardware revision.
    pub hardware_revision: InitialAttribute<&'a str>,
    /// Software revision.
    pub software_revision: InitialAttribute<&'a str>,
    /// Device serial number.
    pub serial_number: InitialAttribute<&'a str>,
    /// Device model.
    pub model: InitialAttribute<&'a str>,
    /// Installation location.
    pub location: InitialAttribute<&'a str>,
    /// Device name when declared.
    pub name: InitialAttribute<&'a str>,
}

/// Read descriptive fields from the selected LPHD.PhyNam (DPL).
/// Preserves visible-string spaces and distinguishes missing declarations from unassigned values.
///
/// # Errors
/// Invalid node, DPL declaration, attribute type or visible-string value.
pub fn physical_nameplate(
    model: &crate::instance_model::InstanceModel,
    node_index: usize,
) -> Result<PhysicalNameplate<'_>, IndicationError> {
    let node = model
        .logical_nodes
        .get(node_index)
        .ok_or(IndicationError::LogicalNode)?;
    let ty = select(&model.types, &node.type_id, &["LPHD"], "PhyNam", "DPL")?;
    let plate = NameplateFields {
        model,
        node_index,
        object: "PhyNam",
        ty,
    };
    let field = |name, basic| plate.text(name, basic, "DC");
    Ok(PhysicalNameplate {
        vendor: field("vendor", "VisString255")?,
        hardware_revision: field("hwRev", "VisString255")?,
        software_revision: field("swRev", "VisString255")?,
        serial_number: field("serNum", "VisString255")?,
        model: field("model", "VisString255")?,
        location: field("location", "VisString255")?,
        name: field("name", "VisString64")?,
    })
}

/// Identity, revision and namespace fields of the selected logical node's LPL.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LogicalNodeNameplate<'a> {
    /// DC.vendor.
    pub vendor: InitialAttribute<&'a str>,
    /// DC.swRev.
    pub software_revision: InitialAttribute<&'a str>,
    /// DC.d.
    pub description: InitialAttribute<&'a str>,
    /// DC.configRev.
    pub configuration_revision: InitialAttribute<&'a str>,
    /// ST.paramRev.
    pub parameter_revision: InitialAttribute<i32>,
    /// ST.valRev.
    pub value_revision: InitialAttribute<i32>,
    /// EX.ldNs.
    pub device_namespace: InitialAttribute<&'a str>,
    /// EX.lnNs.
    pub node_namespace: InitialAttribute<&'a str>,
}

/// Determine whether the selected LN's nameplate differs from its owning LLN0.
/// Distinct assigned DC vendor, swRev, d or configRev values establish a
/// difference. Matching or missing fields on distinct instances leave the
/// fact unknown. The LLN0 compared with itself returns Some(false).
/// # Errors
/// Invalid owner, ambiguous nameplate or incompatible field declaration.
pub fn instance_nameplate_difference(
    model: &crate::instance_model::InstanceModel,
    node_index: usize,
) -> Result<Option<bool>, IndicationError> {
    let node = super::instance_node_template(model, node_index)?;
    let (owner, device) = super::owning_device_template(model, node_index, node)?;
    if owner == node_index {
        return Ok(Some(false));
    }
    let plate = |index, template: &crate::type_model::LogicalNodeType| {
        if !template.data_objects.iter().any(|o| o.name == "NamPlt") {
            return Ok(None);
        }
        let ty = selected_object_type(&model.types, template, "NamPlt")?;
        if ty.cdc != "LPL" {
            return Err(IndicationError::ObjectType);
        }
        Ok(Some(NameplateFields {
            model,
            node_index: index,
            object: "NamPlt",
            ty,
        }))
    };
    let (Some(local), Some(device)) = (plate(node_index, node)?, plate(owner, device)?) else {
        return Ok(None);
    };
    let mut different = false;
    for field in ["vendor", "swRev", "d", "configRev"] {
        if let (InitialAttribute::Assigned(a), InitialAttribute::Assigned(b)) = (
            local.text(field, "VisString255", "DC")?,
            device.text(field, "VisString255", "DC")?,
        ) {
            different |= a != b;
        }
    }
    Ok(different.then_some(true))
}

/// Resolve NamPlt fields from the selected instance and its own LPL template.
///
/// # Errors
/// Missing or ambiguous object, incompatible CDC, invalid field declaration or value.
pub fn logical_node_nameplate(
    model: &crate::instance_model::InstanceModel,
    node_index: usize,
) -> Result<LogicalNodeNameplate<'_>, IndicationError> {
    let ty = instance_object_type(model, node_index, "NamPlt")?;
    if ty.cdc != "LPL" {
        return Err(IndicationError::ObjectType);
    }
    let plate = NameplateFields {
        model,
        node_index,
        object: "NamPlt",
        ty,
    };
    let revision = |name| {
        plate.read(name, "INT32", "ST", |value| {
            crate::lexical::normalize_value("INT32", value).parse().ok()
        })
    };
    Ok(LogicalNodeNameplate {
        vendor: plate.text("vendor", "VisString255", "DC")?,
        software_revision: plate.text("swRev", "VisString255", "DC")?,
        description: plate.text("d", "VisString255", "DC")?,
        configuration_revision: plate.text("configRev", "VisString255", "DC")?,
        parameter_revision: revision("paramRev")?,
        value_revision: revision("valRev")?,
        device_namespace: plate.text("ldNs", "VisString255", "EX")?,
        node_namespace: plate.text("lnNs", "VisString255", "EX")?,
    })
}

struct NameplateFields<'a> {
    model: &'a crate::instance_model::InstanceModel,
    node_index: usize,
    object: &'static str,
    ty: &'a crate::type_model::DataObjectType,
}

impl<'a> NameplateFields<'a> {
    fn read<T>(
        &self,
        name: &'static str,
        basic: &str,
        fc: &str,
        parse: impl FnOnce(&'a str) -> Option<T>,
    ) -> Result<InitialAttribute<T>, IndicationError> {
        if scalar_attribute(self.ty, name, basic, fc)?.is_none() {
            return Ok(InitialAttribute::Absent);
        }
        match super::calculation::effective_field(self.model, self.node_index, self.object, name)? {
            None => Ok(InitialAttribute::Unassigned),
            Some(value) => parse(value)
                .map(InitialAttribute::Assigned)
                .ok_or(IndicationError::Attribute(name)),
        }
    }

    fn text(
        &self,
        name: &'static str,
        basic: &str,
        fc: &str,
    ) -> Result<InitialAttribute<&'a str>, IndicationError> {
        self.read(name, basic, fc, |value| {
            crate::lexical::visible_string_max(basic)
                .filter(|max| crate::lexical::valid_visible_string(value, *max))
                .map(|_| value)
        })
    }
}

/// Initial SCL selection status and operation feedback on a switch Pos.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SwitchOperationStatus {
    /// ST.stSeld.
    pub selected: InitialAttribute<bool>,
    /// OR.opRcvd.
    pub received: InitialAttribute<bool>,
    /// OR.opOk.
    pub ok: InitialAttribute<bool>,
    /// OR.tOpOk in IEC timestamp octets.
    pub ok_time: InitialAttribute<[u8; 8]>,
}

/// Read engineering initial feedback on CSWI, XCBR or XSWI Pos.
///
/// # Errors
/// Invalid switch, position type, attribute declaration or initial value.
pub fn initial_switch_operation_status(
    model: &crate::instance_model::InstanceModel,
    node_index: usize,
) -> Result<SwitchOperationStatus, IndicationError> {
    let node = model
        .logical_nodes
        .get(node_index)
        .ok_or(IndicationError::LogicalNode)?;
    let ty = select(
        &model.types,
        &node.type_id,
        SWITCH_POSITION_CLASSES,
        "Pos",
        "DPC",
    )?;
    let read = |field, basic, fc| -> Result<InitialAttribute<&str>, IndicationError> {
        if scalar_attribute(ty, field, basic, fc)?.is_none() {
            return Ok(InitialAttribute::Absent);
        }
        Ok(
            match super::calculation::effective_field(model, node_index, "Pos", field)? {
                None => InitialAttribute::Unassigned,
                Some(value) => InitialAttribute::Assigned(value),
            },
        )
    };
    fn decode<T>(
        raw: InitialAttribute<&str>,
        field: &'static str,
        parse: impl FnOnce(&str) -> Option<T>,
    ) -> Result<InitialAttribute<T>, IndicationError> {
        Ok(match raw {
            InitialAttribute::Absent => InitialAttribute::Absent,
            InitialAttribute::Unassigned => InitialAttribute::Unassigned,
            InitialAttribute::Assigned(v) => {
                InitialAttribute::Assigned(parse(v).ok_or(IndicationError::Attribute(field))?)
            }
        })
    }
    let flag = |field, fc| {
        decode(read(field, "BOOLEAN", fc)?, field, |v| {
            crate::instance_model::parse_xml_bool(crate::lexical::normalize_value("BOOLEAN", v))
        })
    };
    Ok(SwitchOperationStatus {
        selected: flag("stSeld", "ST")?,
        received: flag("opRcvd", "OR")?,
        ok: flag("opOk", "OR")?,
        ok_time: decode(
            read("tOpOk", "Timestamp", "OR")?,
            "tOpOk",
            crate::lexical::decode_timestamp,
        )?,
    })
}

/// Effective engineering timeout values of a switch position in milliseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SwitchControlTimeouts {
    /// CF.sboTimeout.
    pub select_timeout_ms: Option<u32>,
    /// CF.operTimeout.
    pub operate_timeout_ms: Option<u32>,
}

/// Read the two CF timeouts of CSWI, XCBR or XSWI Pos independently.
/// A missing declaration or unassigned value yields None for that field.
/// Use validate_switch_position_instance to additionally check conditional presence.
///
/// # Errors
/// Invalid switch, position type, timeout declaration or unsigned value.
pub fn switch_control_timeouts(
    model: &crate::instance_model::InstanceModel,
    node_index: usize,
) -> Result<SwitchControlTimeouts, IndicationError> {
    let node = model
        .logical_nodes
        .get(node_index)
        .ok_or(IndicationError::LogicalNode)?;
    let ty = select(
        &model.types,
        &node.type_id,
        SWITCH_POSITION_CLASSES,
        "Pos",
        "DPC",
    )?;
    let read = |field| {
        if scalar_attribute(ty, field, "INT32U", "CF")?.is_none() {
            return Ok(None);
        }
        super::calculation::effective_field(model, node_index, "Pos", field)?
            .map(|value| {
                crate::lexical::normalize_value("INT32U", value)
                    .parse::<u32>()
                    .map_err(|_| IndicationError::Attribute(field))
            })
            .transpose()
    };
    Ok(SwitchControlTimeouts {
        select_timeout_ms: read("sboTimeout")?,
        operate_timeout_ms: read("operTimeout")?,
    })
}

/// Engineering pulse configuration declared on a switch position.
#[derive(Debug, PartialEq)]
pub struct SwitchPulseConfiguration<'a> {
    /// Declared cmdQual catalog and its optional initial selection.
    pub command_qualifier: Option<super::EnumSettingCatalog<'a>>,
    /// Initial onDur.
    pub on_duration: Option<u32>,
    /// Initial offDur.
    pub off_duration: Option<u32>,
    /// Initial numPls.
    pub pulse_count: Option<u32>,
}

/// Read Pos.CF.pulseConfig on CSWI, XCBR or XSWI. Each declared member
/// resolves its own instance assignment or template default.
///
/// # Errors
/// Invalid node, position type, pulse declaration, catalog or value.
pub fn switch_pulse_configuration(
    model: &crate::instance_model::InstanceModel,
    node_index: usize,
) -> Result<Option<SwitchPulseConfiguration<'_>>, IndicationError> {
    use super::measurement::{component, structure};
    use crate::instance_model::PathComponent;
    let node = model
        .logical_nodes
        .get(node_index)
        .ok_or(IndicationError::LogicalNode)?;
    let ty = select(
        &model.types,
        &node.type_id,
        SWITCH_POSITION_CLASSES,
        "Pos",
        "DPC",
    )?;
    let Some(attr) = scalar_attribute(ty, "pulseConfig", "Struct", "CF")? else {
        return Ok(None);
    };
    let config = structure(&model.types, attr, "pulseConfig")?;
    let read = |field: &'static str| {
        let path = ["pulseConfig", field].map(|name| PathComponent {
            name: name.into(),
            index: None,
        });
        model
            .effective_initial_value(node_index, "Pos", &path, None)
            .map_err(|_| IndicationError::Attribute(field))
    };
    let unsigned = |field| {
        if component(config, field, "INT32U")?.is_none() {
            return Ok(None);
        }
        read(field)?
            .map(|v| {
                crate::lexical::normalize_value("INT32U", v)
                    .parse::<u32>()
                    .map_err(|_| IndicationError::Attribute(field))
            })
            .transpose()
    };
    let command_qualifier = if let Some(attr) = component(config, "cmdQual", "Enum")? {
        let catalog = crate::type_model::checked_enum(&model.types, attr)
            .ok_or(IndicationError::Attribute("cmdQual"))?;
        let selected = super::calculation::selected_enum(catalog, read("cmdQual")?, "cmdQual")?;
        Some(super::EnumSettingCatalog { catalog, selected })
    } else {
        None
    };
    Ok(Some(SwitchPulseConfiguration {
        command_qualifier,
        on_duration: unsigned("onDur")?,
        off_duration: unsigned("offDur")?,
        pulse_count: unsigned("numPls")?,
    }))
}

/// Check XCBR, XSWI or CSWI Pos/DPC status and control configuration for the declared
/// capabilities. The caller selects the capabilities of this specific object.
///
/// # Errors
/// Reports missing or malformed status, substitution or control configuration attributes.
pub fn validate_switch_position(
    model: &TypeModel,
    ln_type: &str,
    substitution: bool,
    control: ControlPresence,
) -> Result<(), IndicationError> {
    let ty = select(model, ln_type, SWITCH_POSITION_CLASSES, "Pos", "DPC")?;
    required(ty, "ctlModel", "Enum", "CF")?;
    check_switch_members(ty, substitution, control)
}

/// Resolve control capabilities from a DOType's scalar CF ctlModel. Pass the
/// selected DAI literal when available, or use the ungrouped template default.
///
/// # Errors
/// Reports missing, ambiguous or unsupported control configuration.
pub fn configured_control_presence(
    model: &TypeModel,
    ty: &crate::type_model::DataObjectType,
    instance_literal: Option<&str>,
) -> Result<ControlPresence, IndicationError> {
    let error = || IndicationError::Attribute("ctlModel");
    let attribute = scalar_attribute(ty, "ctlModel", "Enum", "CF")?
        .ok_or(IndicationError::Presence("ctlModel"))?;
    let literal = match instance_literal {
        Some(value) => value,
        None => match attribute.initial_values.as_slice() {
            [value] if value.setting_group.is_none() => &value.lexical,
            _ => return Err(error()),
        },
    };
    let catalog = crate::type_model::checked_enum(model, attribute).ok_or_else(error)?;
    let ordinal = catalog.entry(literal).ok_or_else(error)?.ordinal;
    if !(0..=4).contains(&ordinal) {
        return Err(error());
    }
    Ok(ControlPresence {
        select_before_operate: matches!(ordinal, 2 | 4),
        enhanced_security: matches!(ordinal, 3 | 4),
    })
}

/// Validate XCBR/XSWI/CSWI Pos using an instance literal or the template default.
///
/// # Errors
/// Reports unresolved control configuration or invalid switch-position members.
pub fn validate_configured_switch_position(
    model: &TypeModel,
    ln_type: &str,
    substitution: bool,
    instance_literal: Option<&str>,
) -> Result<(), IndicationError> {
    let ty = select(model, ln_type, SWITCH_POSITION_CLASSES, "Pos", "DPC")?;
    let control = configured_control_presence(model, ty, instance_literal)?;
    check_switch_members(ty, substitution, control)
}

/// Read the configured control capabilities of a top-level DO in a generated instance model.
/// The ungrouped DAI value on the selected LN takes precedence over the DA default.
///
/// # Errors
/// Reports an invalid node, object, template or control configuration.
pub fn instance_control_presence(
    model: &crate::instance_model::InstanceModel,
    node_index: usize,
    object: &str,
) -> Result<ControlPresence, IndicationError> {
    let ty = instance_object_type(model, node_index, object)?;
    instance_control_for_type(model, node_index, object, ty)
}

/// Inspect CF.ctlModel on a top-level object, retaining the declared labels,
/// ordinals and optional selection. An unassigned setting retains its catalog.
///
/// # Errors
/// Invalid object or enumeration, unknown label, or selected ordinal outside 0..=4.
pub fn instance_control_catalog<'a>(
    model: &'a crate::instance_model::InstanceModel,
    node_index: usize,
    object: &str,
) -> Result<super::EnumSettingCatalog<'a>, IndicationError> {
    let ty = instance_object_type(model, node_index, object)?;
    let result =
        super::calculation::read_enum_field(model, node_index, object, ty, "ctlModel", "CF")?;
    if result
        .selected
        .as_ref()
        .is_some_and(|entry| !(0..=4).contains(&entry.ordinal))
    {
        return Err(IndicationError::Attribute("ctlModel"));
    }
    Ok(result)
}

pub(super) fn instance_object_type<'a>(
    model: &'a crate::instance_model::InstanceModel,
    node_index: usize,
    object: &str,
) -> Result<&'a crate::type_model::DataObjectType, IndicationError> {
    let node = model
        .logical_nodes
        .get(node_index)
        .ok_or(IndicationError::LogicalNode)?;
    let ln = selected_node_type(&model.types, &node.type_id)?;
    selected_object_type(&model.types, ln, object)
}

fn instance_control_for_type(
    model: &crate::instance_model::InstanceModel,
    node_index: usize,
    object: &str,
    ty: &crate::type_model::DataObjectType,
) -> Result<ControlPresence, IndicationError> {
    let path = [crate::instance_model::PathComponent {
        name: "ctlModel".into(),
        index: None,
    }];
    let value = model
        .effective_initial_value(node_index, object, &path, None)
        .map_err(|_| IndicationError::Attribute("ctlModel"))?;
    configured_control_presence(&model.types, ty, value)
}

/// Validate XCBR/XSWI/CSWI Pos with the effective control model of the selected LN instance.
///
/// # Errors
/// Reports an invalid selector, unresolved control configuration or invalid switch members.
pub fn validate_switch_position_instance(
    model: &crate::instance_model::InstanceModel,
    node_index: usize,
    substitution: bool,
) -> Result<(), IndicationError> {
    let node = model
        .logical_nodes
        .get(node_index)
        .ok_or(IndicationError::LogicalNode)?;
    let ty = select(
        &model.types,
        &node.type_id,
        SWITCH_POSITION_CLASSES,
        "Pos",
        "DPC",
    )?;
    let control = instance_control_for_type(model, node_index, "Pos", ty)?;
    check_switch_members(ty, substitution, control)
}

fn check_switch_members(
    ty: &crate::type_model::DataObjectType,
    substitution: bool,
    control: ControlPresence,
) -> Result<(), IndicationError> {
    validate_status_members(ty, "Dbpos", substitution)?;
    for (name, basic, fc, rule) in [
        ("stSeld", "BOOLEAN", "ST", "MOsbo"),
        ("sboTimeout", "INT32U", "CF", "MOsbo"),
        ("operTimeout", "INT32U", "CF", "MOenhanced"),
    ] {
        if !attribute(ty, name, basic, fc)?
            && control.requirement(rule) == Some(NsdPresenceRequirement::Required)
        {
            return Err(IndicationError::Presence(name));
        }
    }
    Ok(())
}
