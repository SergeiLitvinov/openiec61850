//! Measurement calculation settings in MMXU and MHAI.
use super::indication::{IndicationError as E, scalar_attribute, select};
use super::measurement::check_enum;
use crate::instance_model::{InstanceModel, PathComponent};
use crate::type_model::{DataAttribute, TypeModel, validates_lexical_value};

const METHODS: &[&str] = &[
    "UNSPECIFIED",
    "TRUE_RMS",
    "PEAK_FUNDAMENTAL",
    "RMS_FUNDAMENTAL",
    "MIN",
    "MAX",
    "AVG",
    "SDV",
    "PREDICTION",
    "RATE",
];
const MODES: &[&str] = &["TOTAL", "PERIOD", "SLIDING"];

fn calculation_attribute<'a>(
    types: &'a TypeModel,
    ln_type: &str,
    object: &str,
) -> Result<(&'static str, &'a DataAttribute), E> {
    let (cdc, name, basic, labels) = match object {
        "ClcMth" => ("ENG", "setVal", "Enum", METHODS),
        "ClcMod" => ("ENG", "setVal", "Enum", MODES),
        "ClcSrc" => ("ORG", "setSrcRef", "ObjRef", &[][..]),
        _ => return Err(E::Object),
    };
    let ty = select(types, ln_type, &["MMXU", "MHAI"], object, cdc)?;
    let attribute = scalar_attribute(ty, name, basic, "SP")?.ok_or(E::Presence(name))?;
    if !labels.is_empty() {
        check_enum(types, ty, name, "SP", 1, labels)?;
    } else if attribute
        .initial_values
        .iter()
        .any(|v| !validates_lexical_value(types, attribute, &v.lexical))
    {
        return Err(E::Attribute(name));
    }
    Ok((name, attribute))
}

/// Check the SP declaration and catalog for a selected ClcMth, ClcMod or ClcSrc.
///
/// # Errors
/// Invalid selector, object type, attribute, catalog or initial value.
pub fn validate_measurement_calculation(
    types: &TypeModel,
    ln_type: &str,
    object: &str,
) -> Result<(), E> {
    calculation_attribute(types, ln_type, object).map(|_| ())
}

/// Read the ungrouped method, mode or source reference on a selected MMXU or MHAI
/// instance. A DAI assignment overrides its template default. None means unassigned.
///
/// # Errors
/// Invalid node, declaration or effective value.
pub fn measurement_calculation_setting<'a>(
    model: &'a InstanceModel,
    node_index: usize,
    object: &str,
) -> Result<Option<&'a str>, E> {
    let ln = model.logical_nodes.get(node_index).ok_or(E::LogicalNode)?;
    let (name, attribute) = calculation_attribute(&model.types, &ln.type_id, object)?;
    let path = [PathComponent {
        name: name.into(),
        index: None,
    }];
    let value = model
        .effective_initial_value(node_index, object, &path, None)
        .map_err(|_| E::Attribute(name))?;
    if value.is_some_and(|v| !validates_lexical_value(&model.types, attribute, v)) {
        return Err(E::Attribute(name));
    }
    Ok(value)
}

/// Selected literal and ordinal from an extension's own SCL EnumType.
#[derive(Debug, PartialEq, Eq)]
pub struct MeasurementEnumSetting<'a> {
    /// Literal declared in the catalog.
    pub label: &'a str,
    /// Ordinal paired with that literal.
    pub ordinal: i32,
}

/// Effective setting and the complete catalog declared by its SCL model.
#[derive(Debug, PartialEq)]
pub struct EnumSettingCatalog<'a> {
    /// Catalog is available even when no value is assigned.
    pub catalog: &'a crate::type_model::EnumType,
    /// Entry selected by the instance or its template.
    pub selected: Option<MeasurementEnumSetting<'a>>,
}

/// Catalog and selected entry for a grouped PTOC setting.
pub type OvercurrentEnumSetting<'a> = EnumSettingCatalog<'a>;

/// Inspect an ungrouped enumerated extension by LN class, object and EX.dataNs.
/// Accepts ENG and enumerated ING with SP.setVal. The catalog remains available
/// even if neither the instance nor its template assigns a value.
///
/// # Errors
/// Invalid selector, namespace, member declaration, catalog or assigned value.
pub fn enum_extension_catalog<'a>(
    model: &'a InstanceModel,
    node_index: usize,
    class: &str,
    object: &str,
    namespace: &str,
) -> Result<EnumSettingCatalog<'a>, E> {
    let ty = enum_setting_type(model, node_index, &[class], object)?;
    check_extension_namespace(model, node_index, object, ty, namespace)?;
    enum_setting(model, node_index, object, ty)
}

/// Inspect the declared SG/SE.setVal catalog and assignment for one exact
/// group on a caller-selected LN class and object. For namespace ownership
/// checks use grouped_enum_extension_catalog or grouped_namespaced_node_enum_catalog.
///
/// # Errors
/// Unknown node, class or object, incompatible ENG/ING declaration, invalid catalog or assignment.
pub fn declared_grouped_enum_setting<'a>(
    model: &'a InstanceModel,
    node_index: usize,
    class: &str,
    object: &str,
    group: core::num::NonZeroU32,
) -> Result<EnumSettingCatalog<'a>, E> {
    let ty = enum_setting_type(model, node_index, &[class], object)?;
    grouped_enum_setting(model, node_index, object, ty, group)
}

/// Inspect a vendor SG or SE enumerated setting for the selected group.
/// Both ENG and enumerated ING are resolved against the instance's EX.dataNs.
///
/// # Errors
/// Invalid selector, namespace, grouped declaration, catalog or assigned value.
pub fn grouped_enum_extension_catalog<'a>(
    model: &'a InstanceModel,
    node_index: usize,
    class: &str,
    object: &str,
    namespace: &str,
    group: core::num::NonZeroU32,
) -> Result<EnumSettingCatalog<'a>, E> {
    let ty = enum_setting_type(model, node_index, &[class], object)?;
    check_extension_namespace(model, node_index, object, ty, namespace)?;
    grouped_enum_setting(model, node_index, object, ty, group)
}

/// Read SG/SE.setVal and its catalog from an ENG or enumerated ING owned
/// by the logical node's effective namespace. Group numbers are one-based.
///
/// # Errors
/// Invalid selector, namespace, grouped declaration, catalog or assigned value.
pub fn grouped_namespaced_node_enum_catalog<'a>(
    model: &'a InstanceModel,
    node_index: usize,
    class: &str,
    object: &str,
    node_namespace: &str,
    group: core::num::NonZeroU32,
) -> Result<EnumSettingCatalog<'a>, E> {
    let ty = enum_setting_type(model, node_index, &[class], object)?;
    super::indication::check_node_namespace(model, node_index, ty, node_namespace)?;
    grouped_enum_setting(model, node_index, object, ty, group)
}

/// Read the trigger or current measurement mode declared by an RFRC recorder.
/// The declared catalog remains available when the setting is unassigned.
///
/// # Errors
/// Unknown node, unsupported object, invalid enumerated ENG/ING SP declaration or value.
pub fn fault_recorder_enum_setting<'a>(
    model: &'a InstanceModel,
    node_index: usize,
    object: &str,
) -> Result<EnumSettingCatalog<'a>, E> {
    if !matches!(object, "TrgSet" | "AMeasMod") {
        return Err(E::Object);
    }
    let ty = enum_setting_type(model, node_index, &["RFRC"], object)?;
    enum_setting(model, node_index, object, ty)
}

/// Read PTOC.TypRsCrv or PTOC.DirMod for a one-based setting group.
/// Supports enumerated ING and ENG declarations with SG or SE setVal.
///
/// # Errors
/// Unsupported selector, malformed declaration, ambiguous catalog or unknown literal.
pub fn overcurrent_enum_setting<'a>(
    model: &'a InstanceModel,
    node_index: usize,
    object: &str,
    group: core::num::NonZeroU32,
) -> Result<OvercurrentEnumSetting<'a>, E> {
    if !matches!(object, "TypRsCrv" | "DirMod") {
        return Err(E::Object);
    }
    declared_grouped_enum_setting(model, node_index, "PTOC", object, group)
}

/// Read the reset curve catalog and the entry assigned to the exact setting group
/// for overcurrent, undervoltage or overvoltage protection.
///
/// # Errors
/// Invalid node, incompatible declaration, malformed catalog or unknown assignment.
pub fn protection_reset_curve(
    model: &InstanceModel,
    node_index: usize,
    group: core::num::NonZeroU32,
) -> Result<EnumSettingCatalog<'_>, E> {
    let ty = enum_setting_type(model, node_index, &["PTOC", "PTUV", "PTOV"], "TypRsCrv")?;
    grouped_enum_setting(model, node_index, "TypRsCrv", ty, group)
}

/// Read RSYN.LivDeaMod for the requested setting group, including its catalog.
///
/// # Errors
/// Invalid node, missing object, incompatible declaration, catalog or assignment.
pub fn synchronism_live_dead_mode(
    model: &InstanceModel,
    node_index: usize,
    group: core::num::NonZeroU32,
) -> Result<EnumSettingCatalog<'_>, E> {
    declared_grouped_enum_setting(model, node_index, "RSYN", "LivDeaMod", group)
}

fn enum_setting_type<'a>(
    model: &'a InstanceModel,
    node_index: usize,
    classes: &[&str],
    object: &str,
) -> Result<&'a crate::type_model::DataObjectType, E> {
    let node = model.logical_nodes.get(node_index).ok_or(E::LogicalNode)?;
    let select_type = |cdc| select(&model.types, &node.type_id, classes, object, cdc);
    match select_type("ENG") {
        Err(E::ObjectType) => select_type("ING"),
        other => other,
    }
}

fn grouped_enum_setting<'a>(
    model: &'a InstanceModel,
    node_index: usize,
    object: &str,
    ty: &crate::type_model::DataObjectType,
    group: core::num::NonZeroU32,
) -> Result<EnumSettingCatalog<'a>, E> {
    let attr = scalar_attribute(ty, "setVal", "Enum", "SG")
        .or_else(|_| scalar_attribute(ty, "setVal", "Enum", "SE"))?
        .ok_or(E::Presence("setVal"))?;
    let catalog =
        crate::type_model::checked_enum(&model.types, attr).ok_or(E::Attribute("setVal"))?;
    let path = [PathComponent {
        name: "setVal".into(),
        index: None,
    }];
    let label = model
        .effective_initial_value(node_index, object, &path, Some(group.get()))
        .map_err(|_| E::Attribute("setVal"))?;
    Ok(EnumSettingCatalog {
        catalog,
        selected: selected_enum(catalog, label, "setVal")?,
    })
}

/// Read an explicitly namespaced ENG setting on an MMXU or MHAI instance.
/// Both dataNs and setVal use the selected instance's ungrouped values with
/// independent template fallback. A declared setting without a value returns None.
///
/// # Errors
/// Incorrect node, missing or mismatched namespace, malformed declaration,
/// ambiguous catalog or unknown assigned value.
pub fn measurement_extension_setting<'a>(
    model: &'a InstanceModel,
    node_index: usize,
    object: &str,
    namespace: &str,
) -> Result<Option<MeasurementEnumSetting<'a>>, E> {
    let ty = extension_type(
        model,
        node_index,
        object,
        namespace,
        &["MMXU", "MHAI"],
        "ENG",
    )?;
    Ok(enum_setting(model, node_index, object, ty)?.selected)
}

/// Read an enumerated SP.setVal in a namespaced ING extension on MMXU or MSTA.
/// The selected model supplies both the labels and their ordinals.
///
/// # Errors
/// Incorrect selector, namespace, member type, catalog or assigned value.
pub fn measurement_ing_enum_setting<'a>(
    model: &'a InstanceModel,
    node_index: usize,
    object: &str,
    namespace: &str,
) -> Result<Option<MeasurementEnumSetting<'a>>, E> {
    let ty = extension_type(
        model,
        node_index,
        object,
        namespace,
        &["MMXU", "MSTA"],
        "ING",
    )?;
    Ok(enum_setting(model, node_index, object, ty)?.selected)
}

fn enum_setting<'a>(
    model: &'a InstanceModel,
    node_index: usize,
    object: &str,
    ty: &crate::type_model::DataObjectType,
) -> Result<EnumSettingCatalog<'a>, E> {
    read_enum_field(model, node_index, object, ty, "setVal", "SP")
}

pub(super) fn read_enum_field<'a>(
    model: &'a InstanceModel,
    node_index: usize,
    object: &str,
    ty: &crate::type_model::DataObjectType,
    field: &'static str,
    fc: &str,
) -> Result<EnumSettingCatalog<'a>, E> {
    let attr = scalar_attribute(ty, field, "Enum", fc)?.ok_or(E::Presence(field))?;
    let catalog = crate::type_model::checked_enum(&model.types, attr).ok_or(E::Attribute(field))?;
    let selected = selected_enum(
        catalog,
        effective_field(model, node_index, object, field)?,
        field,
    )?;
    Ok(EnumSettingCatalog { catalog, selected })
}

pub(super) fn selected_enum<'a>(
    catalog: &'a crate::type_model::EnumType,
    label: Option<&str>,
    field: &'static str,
) -> Result<Option<MeasurementEnumSetting<'a>>, E> {
    let Some(label) = label else {
        return Ok(None);
    };
    let entry = catalog.entry(label).ok_or(E::Attribute(field))?;
    Ok(Some(MeasurementEnumSetting {
        label: entry.label(),
        ordinal: entry.ordinal,
    }))
}

pub(super) fn effective_field<'a>(
    model: &'a InstanceModel,
    node_index: usize,
    object: &str,
    name: &'static str,
) -> Result<Option<&'a str>, E> {
    let path = [PathComponent {
        name: name.into(),
        index: None,
    }];
    model
        .effective_initial_value(node_index, object, &path, None)
        .map_err(|_| E::Attribute(name))
}

pub(super) fn extension_type<'a>(
    model: &'a InstanceModel,
    node_index: usize,
    object: &str,
    namespace: &str,
    classes: &[&str],
    cdc: &str,
) -> Result<&'a crate::type_model::DataObjectType, E> {
    let node = model.logical_nodes.get(node_index).ok_or(E::LogicalNode)?;
    let ty = select(&model.types, &node.type_id, classes, object, cdc)?;
    check_extension_namespace(model, node_index, object, ty, namespace)?;
    Ok(ty)
}

fn check_extension_namespace(
    model: &InstanceModel,
    node_index: usize,
    object: &str,
    ty: &crate::type_model::DataObjectType,
    namespace: &str,
) -> Result<(), E> {
    let ns = scalar_attribute(ty, "dataNs", "VisString255", "EX")?.ok_or(E::Presence("dataNs"))?;
    if namespace.trim().is_empty()
        || effective_field(model, node_index, object, "dataNs")? != Some(namespace)
        || !validates_lexical_value(&model.types, ns, namespace)
    {
        return Err(E::Attribute("dataNs"));
    }
    Ok(())
}

/// Effective integer setting and declared configuration limits.
#[derive(Debug, PartialEq, Eq)]
pub struct MeasurementIntegerSetting {
    /// Signed setVal for the selected instance and setting group.
    pub value: Option<i32>,
    /// Configured lower bound.
    pub minimum: Option<i32>,
    /// Configured upper bound.
    pub maximum: Option<i32>,
    /// Unsigned CF.stepSize.
    pub step_size: Option<u32>,
}

/// Read a namespaced ING setting for MMXU, MSQI or MMTR. Checks the effective
/// bounds and validates each supplied declaration before reading its value.
///
/// # Errors
/// Bad selector, namespace, field type, numeric value or inconsistent bounds.
pub fn measurement_integer_setting(
    model: &InstanceModel,
    node_index: usize,
    object: &str,
    namespace: &str,
) -> Result<MeasurementIntegerSetting, E> {
    let ty = extension_type(
        model,
        node_index,
        object,
        namespace,
        &["MMXU", "MSQI", "MMTR"],
        "ING",
    )?;
    read_integer_setting(model, node_index, object, ty, "SP", None)
}

/// Read an ungrouped SCBR operation alarm count or trip-circuit supervision delay.
/// The returned setting includes the effective CF limits and increment, if assigned.
/// Use [`integer_extension_setting`] for declarations with EX.dataNs.
///
/// # Errors
/// Unknown selector, incompatible declaration, namespace extension or invalid bounds.
pub fn breaker_supervision_setting(
    model: &InstanceModel,
    node_index: usize,
    object: &str,
) -> Result<MeasurementIntegerSetting, E> {
    if !matches!(object, "OpDlTmms" | "RsDlTmms" | "OpAlmNum") {
        return Err(E::Object);
    }
    supervision_integer_setting(model, node_index, "SCBR", object)
}

/// Travel-time correction settings and the optional calculation-mode catalog.
#[derive(Debug, PartialEq)]
pub struct BreakerTravelSettings<'a> {
    /// CorOpnTmms, in milliseconds.
    pub opening: MeasurementIntegerSetting,
    /// CorClsTmms, in milliseconds.
    pub closing: MeasurementIntegerSetting,
    /// CorDifTmms, in milliseconds.
    pub difference: MeasurementIntegerSetting,
    /// TrvClcMod when declared, including a catalog with no initial selection.
    pub mode: Option<EnumSettingCatalog<'a>>,
}

/// Read the namespaced SCBR travel corrections and the declared TrvClcMod.
///
/// # Errors
/// Invalid class, namespace, setting bounds, enum catalog or effective assignment.
pub fn breaker_travel_settings<'a>(
    model: &'a InstanceModel,
    node_index: usize,
    namespace: &str,
) -> Result<BreakerTravelSettings<'a>, E> {
    let node = model.logical_nodes.get(node_index).ok_or(E::LogicalNode)?;
    let template = super::indication::selected_node_type(&model.types, &node.type_id)?;
    let read = |object| integer_extension_setting(model, node_index, "SCBR", object, namespace);
    Ok(BreakerTravelSettings {
        opening: read("CorOpnTmms")?,
        closing: read("CorClsTmms")?,
        difference: read("CorDifTmms")?,
        mode: template
            .data_objects
            .iter()
            .any(|d| d.name == "TrvClcMod")
            .then(|| enum_extension_catalog(model, node_index, "SCBR", "TrvClcMod", namespace))
            .transpose()?,
    })
}

/// Read the SOPM motor alarm delay (MotAlmTms) and its configured bounds.
///
/// # Errors
/// Incompatible node, missing object, namespaced declaration or invalid setting.
pub fn motor_alarm_delay(
    model: &InstanceModel,
    node_index: usize,
) -> Result<MeasurementIntegerSetting, E> {
    supervision_integer_setting(model, node_index, "SOPM", "MotAlmTms")
}

fn supervision_integer_setting(
    model: &InstanceModel,
    node_index: usize,
    class: &str,
    object: &str,
) -> Result<MeasurementIntegerSetting, E> {
    let node = model.logical_nodes.get(node_index).ok_or(E::LogicalNode)?;
    let ty = select(&model.types, &node.type_id, &[class], object, "ING")?;
    if scalar_attribute(ty, "dataNs", "VisString255", "EX")?.is_some() {
        return Err(E::Attribute("dataNs"));
    }
    read_integer_setting(model, node_index, object, ty, "SP", None)
}

/// LTIM local-time offset and daylight-saving state from SCL.
#[derive(Debug, PartialEq)]
pub struct LocalTimeSettings {
    /// Shared TmOfsTmm offset and its declared limits in minutes.
    pub offset_minutes: MeasurementIntegerSetting,
    /// Configured TmUseDT switch.
    pub daylight_enabled: Option<bool>,
    /// Initial TmDT status, when assigned.
    pub daylight_active: Option<bool>,
}

/// Read the local-time profile declared on one LTIM node.
///
/// # Errors
/// Missing node or object, invalid setting, status declaration or value.
pub fn local_time_settings(
    model: &InstanceModel,
    node_index: usize,
) -> Result<LocalTimeSettings, E> {
    let node = model.logical_nodes.get(node_index).ok_or(E::LogicalNode)?;
    let ty = |name, cdc| select(&model.types, &node.type_id, &["LTIM"], name, cdc);
    Ok(LocalTimeSettings {
        offset_minutes: supervision_integer_setting(model, node_index, "LTIM", "TmOfsTmm")?,
        daylight_enabled: read_boolean_setting(
            model,
            node_index,
            "TmUseDT",
            ty("TmUseDT", "SPG")?,
            "SP",
            None,
        )?,
        daylight_active: super::indication::read_boolean_indication(
            model,
            node_index,
            "TmDT",
            ty("TmDT", "SPS")?,
        )?,
    })
}

/// Engineering peer delay and configured limit on a single LTTP port, in nanoseconds.
#[derive(Debug, PartialEq)]
pub struct PeerDelay {
    /// Initial P2pDlTmns status, when supplied by the model.
    pub initial_ns: Option<i32>,
    /// P2pDlLimTmns setting and declared bounds.
    pub limit_ns: MeasurementIntegerSetting,
}

/// Read the LTTP port delay and its shared limit.
///
/// # Errors
/// Missing port or object, invalid INS or ING declaration, value or bounds.
pub fn peer_delay(model: &InstanceModel, node_index: usize) -> Result<PeerDelay, E> {
    Ok(PeerDelay {
        initial_ns: super::indication::node_integer_status(
            model,
            node_index,
            "LTTP",
            "P2pDlTmns",
            "INS",
        )?,
        limit_ns: supervision_integer_setting(model, node_index, "LTTP", "P2pDlLimTmns")?,
    })
}

/// One MMTR pulse duration with the units supplied by the device model.
#[derive(Debug, PartialEq)]
pub struct EnergyPulseDuration<'a> {
    /// Pulse duration and its declared limits and increment.
    pub setting: MeasurementAnalogueSetting,
    /// CF.units, including the optional multiplier.
    pub units: Option<super::MeasurementUnits<'a>>,
}

/// MMTR pulse generator configuration and initial output indications.
#[derive(Debug, PartialEq)]
pub struct EnergyPulseConfiguration<'a> {
    /// PlsOnTm.
    pub on: EnergyPulseDuration<'a>,
    /// PlsOffTm.
    pub off: EnergyPulseDuration<'a>,
    /// PlsQty setting and declared bounds.
    pub quantity: MeasurementIntegerSetting,
    /// Initial DmdWhPls status.
    pub demand_active: Option<bool>,
    /// Initial DmdVArhPls status.
    pub demand_reactive: Option<bool>,
    /// Initial SupWhPls status.
    pub supply_active: Option<bool>,
    /// Initial SupVArhPls status.
    pub supply_reactive: Option<bool>,
}

/// Read the seven namespaced MMTR pulse output objects from one logical node.
///
/// # Errors
/// Missing or incompatible declaration, namespace mismatch, invalid units or settings.
pub fn energy_pulse_configuration<'a>(
    model: &'a InstanceModel,
    node: usize,
    namespace: &str,
) -> Result<EnergyPulseConfiguration<'a>, E> {
    let ty = |name: &str, cdc: &str| extension_type(model, node, name, namespace, &["MMTR"], cdc);
    let duration = |name| -> Result<_, E> {
        let declaration = ty(name, "ASG")?;
        Ok(EnergyPulseDuration {
            setting: shared_analogue_setting(model, node, name, declaration)?,
            units: super::measurement::read_units(model, node, name, declaration)?,
        })
    };
    let status = |name| {
        super::indication::boolean_extension_indication(model, node, "MMTR", name, namespace)
    };
    Ok(EnergyPulseConfiguration {
        on: duration("PlsOnTm")?,
        off: duration("PlsOffTm")?,
        quantity: read_integer_setting(model, node, "PlsQty", ty("PlsQty", "ING")?, "SP", None)?,
        demand_active: status("DmdWhPls")?,
        demand_reactive: status("DmdVArhPls")?,
        supply_active: status("SupWhPls")?,
        supply_reactive: status("SupVArhPls")?,
    })
}

/// Engineering status and settings of an SOPT operating-time monitor.
#[derive(Debug, PartialEq)]
pub struct OperatingTimeMonitor<'a> {
    /// Initial OpTmh counter.
    pub hours: Option<i32>,
    /// Initial TmOp status.
    pub running: Option<bool>,
    /// Initial OpTmWrn indication.
    pub warning: Option<bool>,
    /// Initial OpTmAlm indication.
    pub alarm: Option<bool>,
    /// OpWrnTmh threshold and declared bounds.
    pub warning_hours: MeasurementIntegerSetting,
    /// OpAlmTmh threshold and declared bounds.
    pub alarm_hours: MeasurementIntegerSetting,
    /// IniOpTmh setting and declared bounds.
    pub initial_hours: MeasurementIntegerSetting,
    /// OpActTmh setting and declared bounds.
    pub activation_hour: MeasurementIntegerSetting,
    /// OpActMod catalog and optional selected entry.
    pub activation_mode: EnumSettingCatalog<'a>,
}

/// Read the SOPT profile from its declared LN namespace. For OpTmh,
/// OpTmWrn, OpTmAlm, OpWrnTmh and OpAlmTmh, pass the expected dataNs or
/// None for the REF620 form without a dataNs declaration.
///
/// # Errors
/// Missing objects, namespace mismatch or invalid status, bounds or catalog.
pub fn operating_time_monitor<'a>(
    model: &'a InstanceModel,
    node: usize,
    node_namespace: &str,
    data_namespace: Option<&str>,
) -> Result<OperatingTimeMonitor<'a>, E> {
    let ln = model.logical_nodes.get(node).ok_or(E::LogicalNode)?;
    let ty = |name: &str, cdc: &str| select(&model.types, &ln.type_id, &["SOPT"], name, cdc);
    if node_namespace.trim().is_empty()
        || super::instance_namespace(model, node, super::NamespaceField::LogicalNode)?
            != Some(node_namespace)
    {
        return Err(E::Attribute("lnNs"));
    }
    for (name, cdc) in [
        ("OpTmh", "INS"),
        ("OpTmWrn", "SPS"),
        ("OpTmAlm", "SPS"),
        ("OpWrnTmh", "ING"),
        ("OpAlmTmh", "ING"),
    ] {
        let declaration = ty(name, cdc)?;
        match data_namespace {
            Some(ns) => check_extension_namespace(model, node, name, declaration, ns)?,
            None if scalar_attribute(declaration, "dataNs", "VisString255", "EX")?.is_some() => {
                return Err(E::Attribute("dataNs"));
            }
            None => (),
        }
    }
    let status =
        |name| super::indication::read_boolean_indication(model, node, name, ty(name, "SPS")?);
    let setting = |name| read_integer_setting(model, node, name, ty(name, "ING")?, "SP", None);
    let mode = match ty("OpActMod", "ENG") {
        Err(E::ObjectType) => ty("OpActMod", "ING")?,
        result => result?,
    };
    Ok(OperatingTimeMonitor {
        hours: super::indication::node_integer_status(model, node, "SOPT", "OpTmh", "INS")?,
        running: status("TmOp")?,
        warning: status("OpTmWrn")?,
        alarm: status("OpTmAlm")?,
        warning_hours: setting("OpWrnTmh")?,
        alarm_hours: setting("OpAlmTmh")?,
        initial_hours: setting("IniOpTmh")?,
        activation_hour: setting("OpActTmh")?,
        activation_mode: read_enum_field(model, node, "OpActMod", mode, "setVal", "SP")?,
    })
}

/// Read an ungrouped vendor ING with signed SP.setVal and its CF limits.
///
/// # Errors
/// Incorrect LN class, namespace, ING shape, assigned value or bounds.
pub fn integer_extension_setting(
    model: &InstanceModel,
    node_index: usize,
    class: &str,
    object: &str,
    namespace: &str,
) -> Result<MeasurementIntegerSetting, E> {
    let ty = extension_type(model, node_index, object, namespace, &[class], "ING")?;
    read_integer_setting(model, node_index, object, ty, "SP", None)
}

/// An effective ING setting and its optional CF.units declaration.
#[derive(Debug, PartialEq)]
pub struct IntegerSettingWithUnits<'a> {
    /// Selected setVal and shared bounds and increment.
    pub setting: MeasurementIntegerSetting,
    /// Declared unit and multiplier from the model's catalogs.
    pub units: Option<super::MeasurementUnits<'a>>,
}

/// Read a vendor ING extension with its declared units. Pass None for SP
/// or the desired nonzero group for SG/SE. CF fields are shared across groups.
///
/// # Errors
/// Wrong owner, namespace or setting scope, invalid bounds or units catalog.
pub fn integer_extension_with_units<'a>(
    model: &'a InstanceModel,
    node_index: usize,
    class: &str,
    object: &str,
    namespace: &str,
    group: Option<core::num::NonZeroU32>,
) -> Result<IntegerSettingWithUnits<'a>, E> {
    let ty = extension_type(model, node_index, object, namespace, &[class], "ING")?;
    let setting = match group {
        Some(group) => read_grouped_integer_setting(model, node_index, object, ty, group)?,
        None => read_integer_setting(model, node_index, object, ty, "SP", None)?,
    };
    Ok(IntegerSettingWithUnits {
        setting,
        units: super::measurement::read_units(model, node_index, object, ty)?,
    })
}

/// Read a vendor ING for the requested group, with shared CF bounds and step.
/// Only grouped SG or SE setVal declarations are accepted.
///
/// # Errors
/// Incorrect selector, namespace, member declaration, value or effective bounds.
pub fn grouped_integer_extension(
    model: &InstanceModel,
    node_index: usize,
    class: &str,
    object: &str,
    namespace: &str,
    group: core::num::NonZeroU32,
) -> Result<MeasurementIntegerSetting, E> {
    let ty = extension_type(model, node_index, object, namespace, &[class], "ING")?;
    read_grouped_integer_setting(model, node_index, object, ty, group)
}

fn node_owned_setting_type<'a>(
    model: &'a InstanceModel,
    node_index: usize,
    class: &str,
    object: &str,
    namespace: &str,
    cdc: &str,
) -> Result<&'a crate::type_model::DataObjectType, E> {
    let node = model.logical_nodes.get(node_index).ok_or(E::LogicalNode)?;
    let ty = select(&model.types, &node.type_id, &[class], object, cdc)?;
    super::indication::check_node_namespace(model, node_index, ty, namespace)?;
    Ok(ty)
}

/// Read an LN-owned ING value and its shared limits and step. SP is shared;
/// SG and SE select the given one-based group.
///
/// # Errors
/// Invalid selector, namespace, declaration, bounds or assigned value.
pub fn namespaced_node_integer_setting(
    model: &InstanceModel,
    node_index: usize,
    class: &str,
    object: &str,
    namespace: &str,
    group: core::num::NonZeroU32,
) -> Result<MeasurementIntegerSetting, E> {
    let ty = node_owned_setting_type(model, node_index, class, object, namespace, "ING")?;
    let (fc, selected) = setting_scope(ty, "setVal", group)?;
    read_integer_setting(model, node_index, object, ty, fc, selected)
}

/// Read an LN-owned ASG setMag, limits and step in their declared representations.
/// SP is shared; SG and SE select the given one-based group.
///
/// # Errors
/// Invalid selector, namespace, declaration, bounds or assigned value.
pub fn namespaced_node_analogue_setting(
    model: &InstanceModel,
    node_index: usize,
    class: &str,
    object: &str,
    namespace: &str,
    group: core::num::NonZeroU32,
) -> Result<MeasurementAnalogueSetting, E> {
    let ty = node_owned_setting_type(model, node_index, class, object, namespace, "ASG")?;
    scoped_analogue_setting(model, node_index, object, ty, group)
}

/// Read an LN-owned SPG switch for the specified group or the shared SP value.
///
/// # Errors
/// Invalid selector, namespace, declaration or boolean value.
pub fn namespaced_node_boolean_setting(
    model: &InstanceModel,
    node_index: usize,
    class: &str,
    object: &str,
    namespace: &str,
    group: core::num::NonZeroU32,
) -> Result<Option<bool>, E> {
    let ty = node_owned_setting_type(model, node_index, class, object, namespace, "SPG")?;
    let (fc, selected) = setting_scope(ty, "setVal", group)?;
    read_boolean_setting(model, node_index, object, ty, fc, selected)
}

/// Read PTTR.ConsTms1 for the requested group, with the model's shared limits and step.
///
/// # Errors
/// Invalid selector, grouped ING declaration, value or limits.
pub fn thermal_time_constant(
    model: &InstanceModel,
    node_index: usize,
    group: core::num::NonZeroU32,
) -> Result<MeasurementIntegerSetting, E> {
    let node = model.logical_nodes.get(node_index).ok_or(E::LogicalNode)?;
    let ty = select(&model.types, &node.type_id, &["PTTR"], "ConsTms1", "ING")?;
    read_grouped_integer_setting(model, node_index, "ConsTms1", ty, group)
}

fn read_grouped_integer_setting(
    model: &InstanceModel,
    node_index: usize,
    object: &str,
    ty: &crate::type_model::DataObjectType,
    group: core::num::NonZeroU32,
) -> Result<MeasurementIntegerSetting, E> {
    let (fc, selected) = setting_scope(ty, "setVal", group)?;
    if selected.is_none() {
        return Err(E::Attribute("setVal"));
    }
    read_integer_setting(model, node_index, object, ty, fc, selected)
}

pub(super) fn sto_circuit_object<'a>(
    model: &'a InstanceModel,
    node_index: usize,
    object: &str,
    cdc: &str,
) -> Result<&'a crate::type_model::DataObjectType, E> {
    let template = super::indication::sto_circuit_template(model, node_index)?;
    let ty = super::indication::selected_object_type(&model.types, template, object)?;
    if ty.cdc != cdc {
        return Err(E::ObjectType);
    }
    Ok(ty)
}

/// Read UnbAlmLev or UnbBlkLev on an SCTR or SVTR in the STO namespace.
///
/// # Errors
/// Invalid selector, namespace, analogue setting, selected value or limits.
pub fn sto_unbalance_threshold(
    model: &InstanceModel,
    node: usize,
    object: &str,
    group: core::num::NonZeroU32,
) -> Result<MeasurementAnalogueSetting, E> {
    if !matches!(object, "UnbAlmLev" | "UnbBlkLev") {
        return Err(E::Object);
    }
    let ty = sto_circuit_object(model, node, object, "ASG")?;
    scoped_analogue_setting(model, node, object, ty, group)
}

/// Read an ASG by its corporate LN class and exact SCL object name.
/// Optional objects return None when undeclared. Both AnalogueValue
/// representations and their shared CF bounds are preserved.
///
/// # Errors
/// Unsupported object, wrong namespace, missing mandatory ASG or invalid setting.
pub fn sto_analogue_setting(
    model: &InstanceModel,
    node: usize,
    object: &str,
    group: core::num::NonZeroU32,
) -> Result<Option<MeasurementAnalogueSetting>, E> {
    let classes: &[&str] = match object {
        "BlkResValV" | "BlkObjValV" => &["ABTS"],
        "BlkValV" => &["ANSR"],
        "VolVal" | "CurVal" | "Pval" | "Qval" | "DropoutVal" => &["AREA"],
        "StrVal" => &["ASPF", "CFPS", "PCRC", "PZRC", "RAGS"],
        "StrValC" | "StrValT" => &["PALC"],
        name if super::protection_profile::PDHF_PPHC_THRESHOLDS.contains(&name) => {
            &["PDHF", "PPHC"]
        }
        "SetPhV" | "SetA" | "BlkValPhV" | "BlkValA" => &["PSOF"],
        "BlkVal" => &["PZRC"],
        "dI1F" | "FstEnbTS" | "FstEnbTF" => &["RDIS"],
        "DUVal" | "ValU2" | "ValI2" | "MinValV" => &["RVTR"],
        "UnbAlmLev" | "UnbBlkLev" => &["SCTR", "SVTR"],
        _ => return Err(E::Object),
    };
    let template = super::indication::sto_template(model, node, classes)?;
    if !template.data_objects.iter().any(|o| o.name == object) {
        return if matches!(template.class.as_str(), "ABTS" | "RVTR") {
            Err(E::Object)
        } else {
            Ok(None)
        };
    }
    let ty = super::indication::selected_object_type(&model.types, template, object)?;
    if ty.cdc != "ASG" {
        return Err(E::ObjectType);
    }
    scoped_analogue_setting(model, node, object, ty, group).map(Some)
}

fn scoped_analogue_setting(
    model: &InstanceModel,
    node: usize,
    object: &str,
    ty: &crate::type_model::DataObjectType,
    group: core::num::NonZeroU32,
) -> Result<MeasurementAnalogueSetting, E> {
    let (fc, selected) = setting_scope(ty, "setMag", group)?;
    let set = scalar_attribute(ty, "setMag", "Struct", fc)?.ok_or(E::Presence("setMag"))?;
    read_analogue_setting(model, node, object, ty, set, selected)
}

/// RVTR settings for voltage circuit supervision in STO Table B.21.
#[derive(Debug, PartialEq)]
pub struct VoltageCircuitSettings<'a> {
    /// DUVal.
    pub voltage_difference: MeasurementAnalogueSetting,
    /// ValU2.
    pub negative_sequence_voltage: MeasurementAnalogueSetting,
    /// ValI2.
    pub negative_sequence_current: MeasurementAnalogueSetting,
    /// MinValV.
    pub minimum_voltage: MeasurementAnalogueSetting,
    /// SpPhs catalog and effective selection.
    pub special_phase: EnumSettingCatalog<'a>,
}

/// Read all five settings of a corporate RVTR for the requested group.
///
/// # Errors
/// Incorrect namespace or class, absent or incompatible setting, invalid catalog or bounds.
pub fn sto_voltage_circuit_settings(
    model: &InstanceModel,
    node: usize,
    group: core::num::NonZeroU32,
) -> Result<VoltageCircuitSettings<'_>, E> {
    let template = super::indication::sto_template(model, node, &["RVTR"])?;
    let object_type = |name, cdc| {
        let ty = super::indication::selected_object_type(&model.types, template, name)?;
        if ty.cdc != cdc {
            return Err(E::ObjectType);
        }
        Ok(ty)
    };
    let analogue =
        |name| scoped_analogue_setting(model, node, name, object_type(name, "ASG")?, group);
    let phase = object_type("SpPhs", "ENG")?;
    let special_phase = scoped_enum_setting(model, node, "SpPhs", phase, group)?;
    Ok(VoltageCircuitSettings {
        voltage_difference: analogue("DUVal")?,
        negative_sequence_voltage: analogue("ValU2")?,
        negative_sequence_current: analogue("ValI2")?,
        minimum_voltage: analogue("MinValV")?,
        special_phase,
    })
}

/// Read AlmDlTmms or BlkDlTmms in milliseconds from a STO circuit supervisor.
///
/// # Errors
/// Invalid selector, namespace, integer setting, selected value or bounds.
pub fn sto_unbalance_delay(
    model: &InstanceModel,
    node: usize,
    object: &str,
    group: core::num::NonZeroU32,
) -> Result<MeasurementIntegerSetting, E> {
    if !matches!(object, "AlmDlTmms" | "BlkDlTmms") {
        return Err(E::Object);
    }
    sto_timer_setting(model, node, object, group)?.ok_or(E::Object)
}

/// Alarm and blocking configuration for one SCTR or SVTR instance and group.
#[derive(Debug, PartialEq)]
pub struct CircuitUnbalanceSettings {
    /// UnbAlmLev, when declared.
    pub alarm_threshold: Option<MeasurementAnalogueSetting>,
    /// UnbBlkLev, when declared.
    pub blocking_threshold: Option<MeasurementAnalogueSetting>,
    /// AlmDlTmms, when declared.
    pub alarm_delay: Option<MeasurementIntegerSetting>,
    /// BlkDlTmms, when declared.
    pub blocking_delay: Option<MeasurementIntegerSetting>,
    /// EnaBlk and its assignment state.
    pub blocking_enabled: super::InitialAttribute<bool>,
}

/// Read the five optional unbalance settings using their declared FCs.
///
/// # Errors
/// Wrong class or namespace, malformed declaration, assignment or bounds.
pub fn sto_circuit_unbalance_settings(
    model: &InstanceModel,
    node: usize,
    group: core::num::NonZeroU32,
) -> Result<CircuitUnbalanceSettings, E> {
    Ok(CircuitUnbalanceSettings {
        alarm_threshold: sto_analogue_setting(model, node, "UnbAlmLev", group)?,
        blocking_threshold: sto_analogue_setting(model, node, "UnbBlkLev", group)?,
        alarm_delay: sto_timer_setting(model, node, "AlmDlTmms", group)?,
        blocking_delay: sto_timer_setting(model, node, "BlkDlTmms", group)?,
        blocking_enabled: sto_boolean_setting(model, node, "EnaBlk", group)?,
    })
}

/// Read a protection or automation timer in the corporate namespace.
/// Optional objects return None when undeclared. RDSC requires OpDlTmms.
/// SP is shared; SG and SE select the requested group. Limits and step are shared.
///
/// # Errors
/// Unsupported selector, namespace, missing mandatory timer or invalid ING setting.
pub fn sto_timer_setting(
    model: &InstanceModel,
    node: usize,
    object: &str,
    group: core::num::NonZeroU32,
) -> Result<Option<MeasurementIntegerSetting>, E> {
    let classes: &[&str] = match object {
        "OpDlTmms" => &[
            "AREA", "ASPF", "CFPS", "PALC", "PDHF", "PCRC", "PPHC", "PZRC", "RDSC",
        ],
        "RsDlTmms" => &[
            "AREA", "ASPF", "CFPS", "PALC", "PDHF", "PCRC", "PPHC", "PZRC",
        ],
        "StrDlTmms" => &["PALC"],
        "EnaTmms" => &["PSOF"],
        "SlwEnbT" => &["RDIS"],
        "AlmDlTmms" | "BlkDlTmms" => &["SCTR", "SVTR"],
        _ => return Err(E::Object),
    };
    let template = super::indication::sto_template(model, node, classes)?;
    if !template.data_objects.iter().any(|o| o.name == object) {
        return if template.class == "RDSC" {
            Err(E::Presence("OpDlTmms"))
        } else {
            Ok(None)
        };
    }
    let ty = super::indication::selected_object_type(&model.types, template, object)?;
    if ty.cdc != "ING" {
        return Err(E::ObjectType);
    }
    let (fc, selected) = setting_scope(ty, "setVal", group)?;
    read_integer_setting(model, node, object, ty, fc, selected).map(Some)
}

/// Read RVTR.SpPhs independently of the analogue settings. SP uses the
/// ungrouped value, while SG and SE use the exact requested group.
///
/// # Errors
/// Wrong class or namespace, missing SpPhs, malformed ENG or invalid assignment.
pub fn sto_special_phase(
    model: &InstanceModel,
    node: usize,
    group: core::num::NonZeroU32,
) -> Result<EnumSettingCatalog<'_>, E> {
    let template = super::indication::sto_template(model, node, &["RVTR"])?;
    if !template.data_objects.iter().any(|o| o.name == "SpPhs") {
        return Err(E::Presence("SpPhs"));
    }
    let ty = super::indication::selected_object_type(&model.types, template, "SpPhs")?;
    scoped_enum_setting(model, node, "SpPhs", ty, group)
}

/// Read the model-defined activation or operating mode of a PSOF instance.
/// An undeclared optional object returns None; an unassigned ENG retains its catalog.
///
/// # Errors
/// Unsupported selector, wrong node or namespace, malformed ENG or invalid value.
pub fn sto_activation_mode<'a>(
    model: &'a InstanceModel,
    node: usize,
    object: &str,
    group: core::num::NonZeroU32,
) -> Result<Option<EnumSettingCatalog<'a>>, E> {
    if !matches!(object, "EnaMod" | "OpMod") {
        return Err(E::Object);
    }
    let template = super::indication::sto_template(model, node, &["PSOF"])?;
    if !template.data_objects.iter().any(|o| o.name == object) {
        return Ok(None);
    }
    let ty = super::indication::selected_object_type(&model.types, template, object)?;
    scoped_enum_setting(model, node, object, ty, group).map(Some)
}

pub(super) fn scoped_enum_setting<'a>(
    model: &'a InstanceModel,
    node: usize,
    object: &str,
    ty: &'a crate::type_model::DataObjectType,
    group: core::num::NonZeroU32,
) -> Result<EnumSettingCatalog<'a>, E> {
    if ty.cdc != "ENG" {
        return Err(E::ObjectType);
    }
    match setting_scope(ty, "setVal", group)? {
        (_, Some(_)) => grouped_enum_setting(model, node, object, ty, group),
        _ => enum_setting(model, node, object, ty),
    }
}

/// Read a corporate SPG without conflating a missing object with an unset group.
///
/// # Errors
/// Unsupported selector, wrong class or namespace, invalid SPG declaration or boolean.
pub fn sto_boolean_setting(
    model: &InstanceModel,
    node: usize,
    object: &str,
    group: core::num::NonZeroU32,
) -> Result<super::InitialAttribute<bool>, E> {
    use super::InitialAttribute::{Absent, Assigned, Unassigned};
    let classes: &[&str] = match object {
        "PaDschEna" => &["AREA"],
        "dI2S" | "dI2F" | "dI1S" => &["RDIS"],
        "EnaBlk" => &["SCTR", "SVTR"],
        _ => return Err(E::Object),
    };
    let template = super::indication::sto_template(model, node, classes)?;
    if !template.data_objects.iter().any(|o| o.name == object) {
        return Ok(Absent);
    }
    let ty = super::indication::selected_object_type(&model.types, template, object)?;
    if ty.cdc != "SPG" {
        return Err(E::ObjectType);
    }
    let (fc, selected) = setting_scope(ty, "setVal", group)?;
    Ok(read_boolean_setting(model, node, object, ty, fc, selected)?.map_or(Unassigned, Assigned))
}

/// Read the EnaBlk switch from a STO circuit supervisor.
///
/// # Errors
/// Invalid node, namespace, setting declaration or boolean value.
pub fn sto_unbalance_block_enabled(
    model: &InstanceModel,
    node: usize,
    group: core::num::NonZeroU32,
) -> Result<Option<bool>, E> {
    let ty = sto_circuit_object(model, node, "EnaBlk", "SPG")?;
    let (fc, selected) = setting_scope(ty, "setVal", group)?;
    read_boolean_setting(model, node, "EnaBlk", ty, fc, selected)
}

/// Read the grouped PHAR phase start threshold and its engineering limits.
///
/// # Errors
/// Missing PHAR node or PhStr, invalid grouped ASG declaration, value or bounds.
pub fn harmonic_restraint_pickup(
    model: &InstanceModel,
    node_index: usize,
    group: core::num::NonZeroU32,
) -> Result<MeasurementAnalogueSetting, E> {
    builtin_grouped_setting(model, node_index, &["PHAR"], "PhStr", group)
}

/// Read PHAR operating or reset delay in milliseconds. SG and SE select the
/// requested group. An SP setting is shared by all groups.
///
/// # Errors
/// Unsupported selector, malformed ING declaration, invalid value or bounds.
pub fn harmonic_restraint_delay(
    model: &InstanceModel,
    node_index: usize,
    object: &str,
    group: core::num::NonZeroU32,
) -> Result<MeasurementIntegerSetting, E> {
    if !matches!(object, "OpDlTmms" | "RsDlTmms") {
        return Err(E::Object);
    }
    protection_delay(model, node_index, &["PHAR"], object, group)
}

/// Read a PTOC operating, minimum operating or reset delay in milliseconds.
/// SG and SE select the requested group. SP applies to every group.
///
/// # Errors
/// Unsupported selector, malformed ING declaration, invalid value or bounds.
pub fn overcurrent_delay(
    model: &InstanceModel,
    node_index: usize,
    object: &str,
    group: core::num::NonZeroU32,
) -> Result<MeasurementIntegerSetting, E> {
    if !matches!(object, "OpDlTmms" | "MinOpTmms" | "RsDlTmms") {
        return Err(E::Object);
    }
    protection_delay(model, node_index, &["PTOC"], object, group)
}

/// Read PTUV or PTOV operating or reset delay in milliseconds.
/// SG and SE use the requested group; SP applies to every group.
///
/// # Errors
/// Unsupported selector, invalid ING declaration, value or bounds.
pub fn voltage_protection_delay(
    model: &InstanceModel,
    node_index: usize,
    object: &str,
    group: core::num::NonZeroU32,
) -> Result<MeasurementIntegerSetting, E> {
    if !matches!(object, "OpDlTmms" | "RsDlTmms") {
        return Err(E::Object);
    }
    protection_delay(model, node_index, &["PTUV", "PTOV"], object, group)
}

const FREQUENCY_PROTECTION: &[&str] = &["PTOF", "PTUF", "PFRC"];

/// Read the selected frequency protection stage's StrVal with its model-defined limits.
///
/// # Errors
/// Returns an error for an incompatible stage, declaration, value or bounds.
pub fn frequency_protection_pickup(
    model: &InstanceModel,
    node_index: usize,
    group: core::num::NonZeroU32,
) -> Result<MeasurementAnalogueSetting, E> {
    builtin_grouped_setting(model, node_index, FREQUENCY_PROTECTION, "StrVal", group)
}

/// Read a declared operating or reset delay on a frequency protection stage.
///
/// # Errors
/// Returns an error for an unsupported or absent object or an invalid ING setting.
pub fn frequency_protection_delay(
    model: &InstanceModel,
    node_index: usize,
    object: &str,
    group: core::num::NonZeroU32,
) -> Result<MeasurementIntegerSetting, E> {
    if !matches!(object, "OpDlTmms" | "RsDlTmms") {
        return Err(E::Object);
    }
    protection_delay(model, node_index, FREQUENCY_PROTECTION, object, group)
}

fn protection_delay(
    model: &InstanceModel,
    node_index: usize,
    classes: &[&str],
    object: &str,
    group: core::num::NonZeroU32,
) -> Result<MeasurementIntegerSetting, E> {
    let node = model.logical_nodes.get(node_index).ok_or(E::LogicalNode)?;
    let ty = select(&model.types, &node.type_id, classes, object, "ING")?;
    let (fc, group) = setting_scope(ty, "setVal", group)?;
    read_integer_setting(model, node_index, object, ty, fc, group)
}

/// Read a vendor SPG with an effective EX.dataNs. SP is shared across groups,
/// while SG and SE use the requested group's assignment or template value.
///
/// # Errors
/// Incorrect selector, namespace, declaration or boolean value.
pub fn boolean_extension_setting(
    model: &InstanceModel,
    node_index: usize,
    class: &str,
    object: &str,
    namespace: &str,
    group: core::num::NonZeroU32,
) -> Result<Option<bool>, E> {
    let ty = extension_type(model, node_index, object, namespace, &[class], "SPG")?;
    let (fc, group) = setting_scope(ty, "setVal", group)?;
    read_boolean_setting(model, node_index, object, ty, fc, group)
}

/// Read the shared rate-change or seal-in switch on an SPVC instance.
///
/// # Errors
/// Unsupported selector, invalid SPG declaration or malformed boolean.
pub fn circuit_supervision_switch(
    model: &InstanceModel,
    node_index: usize,
    object: &str,
) -> Result<Option<bool>, E> {
    if !matches!(object, "ChgRteEna" | "EnaSealIn") {
        return Err(E::Object);
    }
    let node = model.logical_nodes.get(node_index).ok_or(E::LogicalNode)?;
    let ty = select(&model.types, &node.type_id, &["SPVC"], object, "SPG")?;
    read_boolean_setting(model, node_index, object, ty, "SP", None)
}

fn read_boolean_setting(
    model: &InstanceModel,
    node_index: usize,
    object: &str,
    ty: &crate::type_model::DataObjectType,
    fc: &str,
    group: Option<u32>,
) -> Result<Option<bool>, E> {
    scalar_attribute(ty, "setVal", "BOOLEAN", fc)?.ok_or(E::Presence("setVal"))?;
    let path = [PathComponent {
        name: "setVal".into(),
        index: None,
    }];
    model
        .effective_initial_value(node_index, object, &path, group)
        .map_err(|_| E::Attribute("setVal"))?
        .map(|value| {
            crate::instance_model::parse_xml_bool(crate::lexical::normalize_value("BOOLEAN", value))
                .ok_or(E::Attribute("setVal"))
        })
        .transpose()
}

pub(super) fn setting_scope<'a>(
    ty: &'a crate::type_model::DataObjectType,
    name: &'static str,
    group: core::num::NonZeroU32,
) -> Result<(&'a str, Option<u32>), E> {
    let fc = ty.members.iter().find_map(|member| match member {
        crate::type_model::DataObjectMember::Attribute(a) if a.name == name => {
            a.functional_constraint.as_deref()
        }
        _ => None,
    });
    match fc {
        Some("SP") => Ok(("SP", None)),
        Some(fc @ ("SG" | "SE")) => Ok((fc, Some(group.get()))),
        _ => Err(E::Attribute(name)),
    }
}

pub(super) fn read_integer_setting(
    model: &InstanceModel,
    node_index: usize,
    object: &str,
    ty: &crate::type_model::DataObjectType,
    value_fc: &str,
    group: Option<u32>,
) -> Result<MeasurementIntegerSetting, E> {
    let field = |name, basic, fc, group| {
        if scalar_attribute(ty, name, basic, fc)?.is_none() {
            return if name == "setVal" {
                Err(E::Presence(name))
            } else {
                Ok(None)
            };
        }
        let path = [PathComponent {
            name: name.into(),
            index: None,
        }];
        Ok(model
            .effective_initial_value(node_index, object, &path, group)
            .map_err(|_| E::Attribute(name))?
            .map(|v| crate::lexical::normalize_value(basic, v)))
    };
    let signed = |name, fc, group| {
        field(name, "INT32", fc, group)?
            .map(|v| v.parse::<i32>().map_err(|_| E::Attribute(name)))
            .transpose()
    };
    let value = signed("setVal", value_fc, group)?;
    let minimum = signed("minVal", "CF", None)?;
    let maximum = signed("maxVal", "CF", None)?;
    check_bounds(value, minimum, maximum, "setVal")?;
    let step_size = field("stepSize", "INT32U", "CF", None)?
        .map(|v| v.parse::<u32>().map_err(|_| E::Attribute("stepSize")))
        .transpose()?;
    Ok(MeasurementIntegerSetting {
        value,
        minimum,
        maximum,
        step_size,
    })
}

/// Effective SCL AnalogueValue components, kept in their declared representations.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct MeasurementAnalogueValue {
    /// Assigned INT32 component.
    pub integer: Option<i32>,
    /// Assigned FLOAT32 component.
    pub float: Option<f32>,
}

/// Effective ASG value, bounds and increment.
#[derive(Debug, PartialEq)]
pub struct MeasurementAnalogueSetting {
    /// Selected setMag value.
    pub value: MeasurementAnalogueValue,
    /// CF.minVal.
    pub minimum: MeasurementAnalogueValue,
    /// CF.maxVal.
    pub maximum: MeasurementAnalogueValue,
    /// CF.stepSize.
    pub step_size: MeasurementAnalogueValue,
}

/// An effective ASG setting and its optional CF.units declaration.
#[derive(Debug, PartialEq)]
pub struct AnalogueSettingWithUnits<'a> {
    /// Effective setMag, bounds and step size.
    pub setting: MeasurementAnalogueSetting,
    /// Model-defined SIUnit and multiplier, when CF.units is declared.
    pub units: Option<super::MeasurementUnits<'a>>,
}

/// Resolve a vendor ASG by logical-node class, object and effective EX.dataNs.
/// For breaker wear settings on SCBR, select AExpn, AOpRtg or AFltRtg.
///
/// # Errors
/// Wrong owner or namespace, incompatible setting, invalid bounds or units catalog.
pub fn analogue_extension_with_units<'a>(
    model: &'a InstanceModel,
    node_index: usize,
    class: &str,
    object: &str,
    namespace: &str,
) -> Result<AnalogueSettingWithUnits<'a>, E> {
    extension_setting_with_units(model, node_index, class, object, namespace, None)
}

/// Read a vendor SG or SE analogue setting for one group, with shared CF units and bounds.
///
/// # Errors
/// Wrong owner or namespace, incompatible setting, invalid bounds or units catalog.
pub fn grouped_analogue_extension_with_units<'a>(
    model: &'a InstanceModel,
    node_index: usize,
    class: &str,
    object: &str,
    namespace: &str,
    group: core::num::NonZeroU32,
) -> Result<AnalogueSettingWithUnits<'a>, E> {
    extension_setting_with_units(model, node_index, class, object, namespace, Some(group))
}

fn extension_setting_with_units<'a>(
    model: &'a InstanceModel,
    node_index: usize,
    class: &str,
    object: &str,
    namespace: &str,
    group: Option<core::num::NonZeroU32>,
) -> Result<AnalogueSettingWithUnits<'a>, E> {
    let ty = extension_type(model, node_index, object, namespace, &[class], "ASG")?;
    let setting = match group {
        Some(g) => read_grouped_setting(model, node_index, object, ty, g)?,
        None => shared_analogue_setting(model, node_index, object, ty)?,
    };
    Ok(AnalogueSettingWithUnits {
        setting,
        units: super::measurement::read_units(model, node_index, object, ty)?,
    })
}

/// Read an explicitly namespaced measurement or instrument-transformer analogue setting. Resolve each
/// component independently from the instance and its template. Check bounds
/// within the same representation.
///
/// # Errors
/// Bad namespace, selector, declaration, lexical value or effective bounds.
pub fn measurement_analogue_setting(
    model: &InstanceModel,
    node_index: usize,
    object: &str,
    namespace: &str,
) -> Result<MeasurementAnalogueSetting, E> {
    let ty = extension_type(
        model,
        node_index,
        object,
        namespace,
        &["MHAI", "MMTR", "QVUB", "PTTR", "TCTR", "TVTR"],
        "ASG",
    )?;
    shared_analogue_setting(model, node_index, object, ty)
}

/// Traffic classes of the LCCH rate-limit extension.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChannelTraffic {
    /// GOOSE frames.
    Goose,
    /// Sampled value frames.
    SampledValues,
    /// Unicast frames.
    Unicast,
    /// Default traffic class.
    Default,
}

/// Engineering values for one traffic class on one LCCH instance.
#[derive(Debug, PartialEq)]
pub struct ChannelRateLimit {
    /// Shared bandwidth setting and its bounds, for classes that declare one.
    pub bandwidth: Option<MeasurementAnalogueSetting>,
    /// Initial limit-exceeded count, when assigned.
    pub count: Option<i32>,
    /// Initial alarm state, when assigned.
    pub alarm: Option<bool>,
}

/// Read the namespaced LCCH bandwidth, counter and alarm for one traffic class.
/// The unicast profile consists of ULimCnt and ULimAlm.
///
/// # Errors
/// Missing object, namespace mismatch, invalid declaration, value or bounds.
pub fn channel_rate_limit(
    model: &InstanceModel,
    node_index: usize,
    traffic: ChannelTraffic,
    namespace: &str,
) -> Result<ChannelRateLimit, E> {
    let (bandwidth, count, alarm) = match traffic {
        ChannelTraffic::Goose => (Some("GoBndWid"), "GoLimCnt", "GoLimAlm"),
        ChannelTraffic::SampledValues => (Some("MsvBndWid"), "MsvLimCnt", "MsvLimAlm"),
        ChannelTraffic::Unicast => (None, "ULimCnt", "ULimAlm"),
        ChannelTraffic::Default => (Some("DftBndWid"), "DftLimCnt", "DftLimAlm"),
    };
    let bandwidth = bandwidth
        .map(|name| {
            let ty = extension_type(model, node_index, name, namespace, &["LCCH"], "ASG")?;
            shared_analogue_setting(model, node_index, name, ty)
        })
        .transpose()?;
    Ok(ChannelRateLimit {
        bandwidth,
        count: super::indication::integer_extension_indication(
            model, node_index, "LCCH", count, namespace,
        )?,
        alarm: super::indication::boolean_extension_indication(
            model, node_index, "LCCH", alarm, namespace,
        )?,
    })
}

/// Read a current or voltage transformer's shared analogue rating or correction.
/// ARtg selects TCTR and VRtg selects TVTR. Both classes can declare HzRtg,
/// Cor and AngCor. Limits and initial values are taken from the selected model.
///
/// # Errors
/// Unsupported class/object, invalid ASG declaration, value or bounds.
pub fn instrument_transformer_setting(
    model: &InstanceModel,
    node_index: usize,
    object: &str,
) -> Result<MeasurementAnalogueSetting, E> {
    let classes: &[&str] = match object {
        "ARtg" => &["TCTR"],
        "VRtg" => &["TVTR"],
        "HzRtg" | "Cor" | "AngCor" => &["TCTR", "TVTR"],
        _ => return Err(E::Object),
    };
    let node = model.logical_nodes.get(node_index).ok_or(E::LogicalNode)?;
    let ty = select(&model.types, &node.type_id, classes, object, "ASG")?;
    shared_analogue_setting(model, node_index, object, ty)
}

/// Read RREC.RclTmms, PlsTmms or a numbered Rec1Tmms / Rec3Tmms timer.
/// The exact object must be declared as an ING with SP.setVal.
///
/// # Errors
/// Invalid selector, declaration, value or bounds.
pub fn recloser_delay(
    model: &InstanceModel,
    node_index: usize,
    object: &str,
) -> Result<MeasurementIntegerSetting, E> {
    let numbered = object
        .strip_prefix("Rec1Tmms")
        .or_else(|| object.strip_prefix("Rec3Tmms"));
    if !matches!(object, "RclTmms" | "PlsTmms")
        && !numbered.is_some_and(|digits| {
            !digits.is_empty()
                && !digits.starts_with('0')
                && digits.bytes().all(|b| b.is_ascii_digit())
        })
    {
        return Err(E::Object);
    }
    let node = model.logical_nodes.get(node_index).ok_or(E::LogicalNode)?;
    let ty = select(&model.types, &node.type_id, &["RREC"], object, "ING")?;
    read_integer_setting(model, node_index, object, ty, "SP", None)
}

/// Read a PTRC trip pulse, operating delay or reset delay in milliseconds.
/// SP applies to every group. SG and SE use the requested group.
///
/// # Errors
/// Invalid selector, ING declaration, group value or bounds.
pub fn trip_conditioning_delay(
    model: &InstanceModel,
    node_index: usize,
    object: &str,
    group: core::num::NonZeroU32,
) -> Result<MeasurementIntegerSetting, E> {
    if !matches!(object, "TrPlsTmms" | "OpDlTmms" | "RsDlTmms") {
        return Err(E::Object);
    }
    protection_delay(model, node_index, &["PTRC"], object, group)
}

/// Read the shared RBRF.DetValA current threshold and its declared CF limits.
///
/// # Errors
/// Invalid node, ASG declaration, initial value or bounds.
pub fn breaker_failure_threshold(
    model: &InstanceModel,
    node_index: usize,
) -> Result<MeasurementAnalogueSetting, E> {
    let node = model.logical_nodes.get(node_index).ok_or(E::LogicalNode)?;
    let ty = select(&model.types, &node.type_id, &["RBRF"], "DetValA", "ASG")?;
    shared_analogue_setting(model, node_index, "DetValA", ty)
}

/// Read RBRF.FailTmms or TPTrTmms in milliseconds.
///
/// # Errors
/// Invalid selector, ING declaration, initial value or bounds.
pub fn breaker_failure_delay(
    model: &InstanceModel,
    node_index: usize,
    object: &str,
) -> Result<MeasurementIntegerSetting, E> {
    if !matches!(object, "FailTmms" | "TPTrTmms") {
        return Err(E::Object);
    }
    let node = model.logical_nodes.get(node_index).ok_or(E::LogicalNode)?;
    let ty = select(&model.types, &node.type_id, &["RBRF"], object, "ING")?;
    read_integer_setting(model, node_index, object, ty, "SP", None)
}

/// Read the FailMod or ReTrMod catalog from an RBRF instance.
///
/// # Errors
/// Invalid selector, catalog, declaration or selected label.
pub fn breaker_failure_mode<'a>(
    model: &'a InstanceModel,
    node_index: usize,
    object: &str,
) -> Result<EnumSettingCatalog<'a>, E> {
    if !matches!(object, "FailMod" | "ReTrMod") {
        return Err(E::Object);
    }
    let ty = enum_setting_type(model, node_index, &["RBRF"], object)?;
    enum_setting(model, node_index, object, ty)
}

/// Read RDIR direction angles from the selected setting group, or the shared
/// current/voltage blocking threshold. The selected ASG supplies the CF limits.
///
/// # Errors
/// Unsupported object, incompatible ASG, invalid value or bounds.
pub fn directional_setting(
    model: &InstanceModel,
    node_index: usize,
    object: &str,
    group: core::num::NonZeroU32,
) -> Result<MeasurementAnalogueSetting, E> {
    match object {
        "ChrAng" | "MinFwdAng" | "MaxFwdAng" | "MinRvAng" | "MaxRvAng" => {
            builtin_grouped_setting(model, node_index, &["RDIR"], object, group)
        }
        "BlkValA" | "BlkValV" => {
            let node = model.logical_nodes.get(node_index).ok_or(E::LogicalNode)?;
            let ty = select(&model.types, &node.type_id, &["RDIR"], object, "ASG")?;
            shared_analogue_setting(model, node_index, object, ty)
        }
        _ => Err(E::Object),
    }
}

/// Read RDIR.PolQty from an ENG or enumerated ING, retaining the device catalog.
///
/// # Errors
/// Invalid node, declaration, catalog or assigned value.
pub fn directional_polarization(
    model: &InstanceModel,
    node_index: usize,
) -> Result<EnumSettingCatalog<'_>, E> {
    let ty = enum_setting_type(model, node_index, &["RDIR"], "PolQty")?;
    enum_setting(model, node_index, "PolQty", ty)
}

/// Read QVUB.StrVal and the shared limits and step from its ASG.
///
/// # Errors
/// Invalid selector, ASG declaration, initial value or bounds.
pub fn voltage_unbalance_threshold(
    model: &InstanceModel,
    node_index: usize,
) -> Result<MeasurementAnalogueSetting, E> {
    let node = model.logical_nodes.get(node_index).ok_or(E::LogicalNode)?;
    let ty = select(&model.types, &node.type_id, &["QVUB"], "StrVal", "ASG")?;
    shared_analogue_setting(model, node_index, "StrVal", ty)
}

/// Read QVUB.UnbDetMth, including all declared methods when SP.setVal is absent.
///
/// # Errors
/// Invalid selector, enumerated ING or ENG declaration, catalog or initial value.
pub fn voltage_unbalance_method(
    model: &InstanceModel,
    node_index: usize,
) -> Result<EnumSettingCatalog<'_>, E> {
    let ty = enum_setting_type(model, node_index, &["QVUB"], "UnbDetMth")?;
    enum_setting(model, node_index, "UnbDetMth", ty)
}

/// Read a shared SPVC threshold with its magnitude, bounds and step size.
///
/// # Errors
/// Unsupported selector, missing object, invalid SP magnitude or limits.
pub fn circuit_supervision_threshold(
    model: &InstanceModel,
    node_index: usize,
    object: &str,
) -> Result<MeasurementAnalogueSetting, E> {
    if !matches!(
        object,
        "NgSeqLevA"
            | "NgSeqLevV"
            | "ChgRteA"
            | "ChgRteV"
            | "SealInV"
            | "DeaLinValA"
            | "StrVal"
            | "MaxOpA"
    ) {
        return Err(E::Object);
    }
    let node = model.logical_nodes.get(node_index).ok_or(E::LogicalNode)?;
    let ty = select(&model.types, &node.type_id, &["SPVC"], object, "ASG")?;
    shared_analogue_setting(model, node_index, object, ty)
}

/// Read ZINV power ratings and output settings with their declared units.
/// # Errors
/// Wrong selector, missing setMag, incompatible value, bounds or units.
pub fn inverter_power_setting<'a>(
    model: &'a InstanceModel,
    node_index: usize,
    object: &str,
) -> Result<AnalogueSettingWithUnits<'a>, E> {
    if !matches!(object, "WRtg" | "VarRtg" | "OutWSet" | "OutVarSet") {
        return Err(E::Object);
    }
    let node = model.logical_nodes.get(node_index).ok_or(E::LogicalNode)?;
    let ty = select(&model.types, &node.type_id, &["ZINV"], object, "ASG")?;
    Ok(AnalogueSettingWithUnits {
        setting: shared_analogue_setting(model, node_index, object, ty)?,
        units: super::measurement::read_units(model, node_index, object, ty)?,
    })
}

fn shared_analogue_setting(
    model: &InstanceModel,
    node_index: usize,
    object: &str,
    ty: &crate::type_model::DataObjectType,
) -> Result<MeasurementAnalogueSetting, E> {
    let set = scalar_attribute(ty, "setMag", "Struct", "SP")?.ok_or(E::Presence("setMag"))?;
    read_analogue_setting(model, node_index, object, ty, set, None)
}

/// Read the selected setting group of RSYN.DifAng, DifHz or DifV. Both SG
/// and SE declarations are supported. CF limits and step are ungrouped.
///
/// # Errors
/// Unsupported selector, malformed ASG declaration, invalid value or bounds.
pub fn synchronism_setting(
    model: &InstanceModel,
    node_index: usize,
    object: &str,
    group: core::num::NonZeroU32,
) -> Result<MeasurementAnalogueSetting, E> {
    if !matches!(object, "DifAng" | "DifHz" | "DifV") {
        return Err(E::Object);
    }
    builtin_grouped_setting(model, node_index, &["RSYN"], object, group)
}

/// Read PTOC.StrVal or PTOC.TmMult for a one-based setting group.
///
/// # Errors
/// Unsupported selector, malformed ASG declaration, invalid value or bounds.
pub fn overcurrent_setting(
    model: &InstanceModel,
    node_index: usize,
    object: &str,
    group: core::num::NonZeroU32,
) -> Result<MeasurementAnalogueSetting, E> {
    if !matches!(object, "StrVal" | "TmMult") {
        return Err(E::Object);
    }
    builtin_grouped_setting(model, node_index, &["PTOC"], object, group)
}

/// Read the selected QVVR voltage dip, swell or interruption threshold.
///
/// # Errors
/// Invalid selector, incompatible grouped ASG, invalid value or bounds.
pub fn voltage_variation_setting(
    model: &InstanceModel,
    node_index: usize,
    object: &str,
    group: core::num::NonZeroU32,
) -> Result<MeasurementAnalogueSetting, E> {
    if !matches!(object, "DipStrVal" | "SwlStrVal" | "IntrStrVal") {
        return Err(E::Object);
    }
    builtin_grouped_setting(model, node_index, &["QVVR"], object, group)
}

/// Read PTTR.TmpMax, AlmVal or DropoutVal for one setting group.
///
/// # Errors
/// Invalid selector, incompatible grouped ASG, invalid value or bounds.
pub fn thermal_protection_setting(
    model: &InstanceModel,
    node_index: usize,
    object: &str,
    group: core::num::NonZeroU32,
) -> Result<MeasurementAnalogueSetting, E> {
    if !matches!(object, "TmpMax" | "AlmVal" | "DropoutVal") {
        return Err(E::Object);
    }
    builtin_grouped_setting(model, node_index, &["PTTR"], object, group)
}

/// Read the selected group's PTUV or PTOV StrVal pickup and its shared CF limits.
///
/// # Errors
/// Invalid selector, grouped ASG declaration, value or bounds.
pub fn voltage_protection_pickup(
    model: &InstanceModel,
    node_index: usize,
    group: core::num::NonZeroU32,
) -> Result<MeasurementAnalogueSetting, E> {
    builtin_grouped_setting(model, node_index, &["PTUV", "PTOV"], "StrVal", group)
}

fn builtin_grouped_setting(
    model: &InstanceModel,
    node_index: usize,
    classes: &[&str],
    object: &str,
    group: core::num::NonZeroU32,
) -> Result<MeasurementAnalogueSetting, E> {
    let node = model.logical_nodes.get(node_index).ok_or(E::LogicalNode)?;
    let ty = select(&model.types, &node.type_id, classes, object, "ASG")?;
    read_grouped_setting(model, node_index, object, ty, group)
}

/// Read a grouped vendor ASG by its LN class, object name and effective EX.dataNs.
///
/// # Errors
/// Invalid selector, namespace, grouped ASG declaration, initial value or bounds.
pub fn grouped_analogue_extension(
    model: &InstanceModel,
    node_index: usize,
    class: &str,
    object: &str,
    namespace: &str,
    group: core::num::NonZeroU32,
) -> Result<MeasurementAnalogueSetting, E> {
    let ty = extension_type(model, node_index, object, namespace, &[class], "ASG")?;
    read_grouped_setting(model, node_index, object, ty, group)
}

fn read_grouped_setting(
    model: &InstanceModel,
    node_index: usize,
    object: &str,
    ty: &crate::type_model::DataObjectType,
    group: core::num::NonZeroU32,
) -> Result<MeasurementAnalogueSetting, E> {
    let set = scalar_attribute(ty, "setMag", "Struct", "SG")
        .or_else(|_| scalar_attribute(ty, "setMag", "Struct", "SE"))?
        .ok_or(E::Presence("setMag"))?;
    read_analogue_setting(model, node_index, object, ty, set, Some(group.get()))
}

pub(super) fn read_analogue_setting(
    model: &InstanceModel,
    node_index: usize,
    object: &str,
    ty: &crate::type_model::DataObjectType,
    set: &DataAttribute,
    group: Option<u32>,
) -> Result<MeasurementAnalogueSetting, E> {
    let read = |name: &'static str| {
        let Some(attr) = scalar_attribute(ty, name, "Struct", "CF")? else {
            return Ok(MeasurementAnalogueValue::default());
        };
        read_analogue_value(model, node_index, object, name, attr, None)
    };
    let value = read_analogue_value(model, node_index, object, "setMag", set, group)?;
    let minimum = read("minVal")?;
    let maximum = read("maxVal")?;
    check_bounds(value.integer, minimum.integer, maximum.integer, "setMag")?;
    check_bounds(value.float, minimum.float, maximum.float, "setMag")?;
    Ok(MeasurementAnalogueSetting {
        value,
        minimum,
        maximum,
        step_size: read("stepSize")?,
    })
}

pub(super) fn read_analogue_value(
    model: &InstanceModel,
    node_index: usize,
    object: &str,
    name: &'static str,
    attr: &DataAttribute,
    group: Option<u32>,
) -> Result<MeasurementAnalogueValue, E> {
    let (integer, float) = super::measurement::analogue_components(&model.types, attr, name)?;
    let component = |field: &str| {
        let path = [
            PathComponent {
                name: name.into(),
                index: None,
            },
            PathComponent {
                name: field.into(),
                index: None,
            },
        ];
        model
            .effective_initial_value(node_index, object, &path, group)
            .map_err(|_| E::Attribute(name))
    };
    decode_analogue_components(name, integer, float, component)
}

pub(super) fn decode_analogue_components<'a>(
    name: &'static str,
    integer: bool,
    float: bool,
    component: impl Fn(&str) -> Result<Option<&'a str>, E>,
) -> Result<MeasurementAnalogueValue, E> {
    let mut value = MeasurementAnalogueValue::default();
    if integer {
        value.integer = component("i")?
            .map(|s| {
                crate::lexical::normalize_value("INT32", s)
                    .parse::<i32>()
                    .map_err(|_| E::Attribute(name))
            })
            .transpose()?;
    }
    if float {
        value.float = component("f")?
            .map(|s| crate::lexical::decode_float32(s).ok_or(E::Attribute(name)))
            .transpose()?;
    }
    Ok(value)
}

fn check_bounds<T: PartialOrd + Copy>(
    value: Option<T>,
    minimum: Option<T>,
    maximum: Option<T>,
    field: &'static str,
) -> Result<(), E> {
    if minimum.zip(maximum).is_some_and(|(min, max)| min > max) {
        return Err(E::Attribute("maxVal"));
    }
    if value
        .is_some_and(|v| minimum.is_some_and(|min| v < min) || maximum.is_some_and(|max| v > max))
    {
        return Err(E::Attribute(field));
    }
    Ok(())
}
