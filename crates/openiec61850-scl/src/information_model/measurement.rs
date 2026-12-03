//! Built-in scalar measured-value projections.
use super::indication::{IndicationError as E, required, scalar_attribute, select, unique};
use crate::type_model::{
    DataAttribute, DataAttributeType, DataObjectMember, DataObjectType, TypeModel,
};

pub(super) fn structure<'a>(
    model: &'a TypeModel,
    attribute: &DataAttribute,
    name: &'static str,
) -> Result<&'a DataAttributeType, E> {
    unique(
        model
            .data_attribute_types
            .iter()
            .filter(|t| Some(&t.id) == attribute.type_id.as_ref()),
    )
    .ok_or(E::Attribute(name))
}

fn analogue(model: &TypeModel, attribute: &DataAttribute, name: &'static str) -> Result<bool, E> {
    analogue_components(model, attribute, name).map(|(integer, _)| integer)
}

pub(super) fn analogue_components(
    model: &TypeModel,
    attribute: &DataAttribute,
    name: &'static str,
) -> Result<(bool, bool), E> {
    let ty = structure(model, attribute, name)?;
    let mut integer = false;
    let mut float = false;
    for child in &ty.attributes {
        let (seen, basic) = match child.name.as_str() {
            "i" => (&mut integer, "INT32"),
            "f" => (&mut float, "FLOAT32"),
            _ => continue,
        };
        if *seen || child.basic_type != basic || child.count != 0 {
            return Err(E::Attribute(name));
        }
        *seen = true;
    }
    if integer || float {
        Ok((integer, float))
    } else {
        Err(E::Attribute(name))
    }
}

const RANGE: [&str; 5] = ["normal", "high", "low", "high-high", "low-low"];

fn measurement_components(object: &str) -> &'static [&'static str] {
    match object {
        "A" | "PhV" | "W" | "VAr" | "VA" | "PF" | "DifCurFltr" | "DifAClc" => {
            &["phsA", "phsB", "phsC", "neut", "net", "res"]
        }
        "HA" | "HPhV" => &["phsAHar", "phsBHar", "phsCHar"],
        "ThdA" | "TddA" | "ThdPhV" => &["phsA", "phsB", "phsC"],
        "SeqA" | "SeqV" => &["c1", "c2", "c3"],
        "PPV" => &["phsAB", "phsBC", "phsCA"],
        _ => &[],
    }
}

/// Validate a supported measurement selected by logical-node class and object name. Includes analogue
/// representations, range literals and the selected object's substitution fields.
///
/// # Errors
/// Reports an invalid selector, declaration, enumeration or conditional member.
pub fn validate_measurement(
    model: &TypeModel,
    ln_type: &str,
    object: &str,
    substitution: bool,
) -> Result<(), E> {
    validated_components(model, ln_type, object, substitution).map(|_| ())
}

fn validated_components<'a>(
    model: &'a TypeModel,
    ln_type: &str,
    object: &str,
    substitution: bool,
) -> Result<(&'static [&'static str], &'a DataObjectType), E> {
    let turbine_power = object == "W"
        && unique(
            model
                .logical_node_types
                .iter()
                .filter(|ln| ln.id == ln_type),
        )
        .is_some_and(|ln| ln.class == "WTUR");
    let phases = if turbine_power {
        &[]
    } else {
        measurement_components(object)
    };
    if !phases.is_empty() {
        let (class, cdc) = match object {
            "SeqA" | "SeqV" => ("MSQI", "SEQ"),
            "PPV" => ("MMXU", "DEL"),
            "HA" | "HPhV" => ("MHAI", "HWYE"),
            "ThdA" | "TddA" | "ThdPhV" => ("MHAI", "WYE"),
            "DifCurFltr" => ("PPHC", "WYE"),
            "DifAClc" => ("SPVC", "WYE"),
            _ => ("MMXU", "WYE"),
        };
        let ty = select(model, ln_type, &[class], object, cdc)?;
        if cdc == "SEQ" {
            required(ty, "seqT", "Enum", "MX")?;
            check_enum(
                model,
                ty,
                "seqT",
                "MX",
                0,
                &["pos-neg-zero", "dir-quad-zero"],
            )?;
        }
        if cdc == "HWYE" {
            for (name, basic) in [
                ("numHar", "INT16U"),
                ("numCyc", "INT16U"),
                ("evalTm", "INT16U"),
                ("frequency", "FLOAT32"),
                ("hvRef", "Enum"),
            ] {
                required(ty, name, basic, "CF")?;
            }
            check_enum(
                model,
                ty,
                "hvRef",
                "CF",
                0,
                &["fundamental", "rms", "absolute"],
            )?;
        }
        let mut found = false;
        for &phase in phases {
            let mut seen = false;
            for member in &ty.members {
                match member {
                    DataObjectMember::Structured(o, count) if o.name == phase => {
                        if seen || (*count != 0) != (cdc == "HWYE") {
                            return Err(E::Attribute(phase));
                        }
                        validate_complex_measurement(model, &o.type_id, substitution)?;
                        seen = true;
                        found = true;
                    }
                    DataObjectMember::Attribute(a) if a.name == phase => {
                        return Err(E::Attribute(phase));
                    }
                    _ => {}
                }
            }
            if matches!(cdc, "SEQ" | "HWYE") && !seen {
                return Err(E::Presence(phase));
            }
        }
        return if found {
            Ok((phases, ty))
        } else {
            Err(E::Presence("CMV phase"))
        };
    }
    Ok((
        phases,
        builtin_scalar_type(model, ln_type, object, substitution)?,
    ))
}

fn builtin_scalar_type<'a>(
    model: &'a TypeModel,
    ln_type: &str,
    object: &str,
    substitution: bool,
) -> Result<&'a DataObjectType, E> {
    let classes: &[&str] = match object {
        "HeatSinkTmp" => &["ZINV"],
        "W" => &["WTUR"],
        "Hz" => &["MMXU", "MHAI"],
        "TotW" | "TotVAr" | "TotVA" | "TotPF" | "TotPFAng" => &["MMXU"],
        "TotWh" => &["DGEN"],
        "AvAmps1" | "AvAmps2" | "AvAmps3" | "MaxAmps1" | "MaxAmps2" | "MaxAmps3" => &["MSTA"],
        "DifAngClc" | "DifHzClc" | "DifVClc" => &["RSYN"],
        "OpTmOpn" | "OpTmCls" => &["SCBR"],
        "HzRteChg" => &["RFRC"],
        "ImbNgA" => &["PTOC"],
        "VVa" | "VVaTm" => &["QVVR"],
        "MaxVVa" => &["QVUB"],
        "Tmp" | "TmpRl" => &["PTTR"],
        "Amp" | "Vol" | "Watt" => &["MMXN", "MMDC"],
        name if name
            .strip_prefix("AnIn")
            .is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())) =>
        {
            &["GGIO"]
        }
        _ => return Err(E::Object),
    };
    let ty = select(model, ln_type, classes, object, "MV")?;
    validate_scalar_mv(model, ty, substitution, object == "W")?;
    Ok(ty)
}

/// Validate a vendor-defined scalar MV by its selected LN class, object name
/// and effective EX.dataNs. Instance namespace assignments override DA defaults.
///
/// # Errors
/// Invalid selector, namespace, MV declaration, enumeration or substitution fields.
pub fn validate_measurement_extension(
    model: &crate::instance_model::InstanceModel,
    node_index: usize,
    class: &str,
    object: &str,
    namespace: &str,
    substitution: bool,
) -> Result<(), E> {
    validated_extension(model, node_index, class, object, namespace, substitution).map(|_| ())
}

fn validated_extension<'a>(
    model: &'a crate::instance_model::InstanceModel,
    node_index: usize,
    class: &str,
    object: &str,
    namespace: &str,
    substitution: bool,
) -> Result<&'a DataObjectType, E> {
    let ty =
        super::calculation::extension_type(model, node_index, object, namespace, &[class], "MV")?;
    validate_scalar_mv(&model.types, ty, substitution, false)?;
    Ok(ty)
}

/// Initial values of a QVVR voltage variation event.
#[derive(Debug, PartialEq)]
pub struct VoltageVariationMeasurements<'a> {
    /// VVaTyp catalog and effective initial selection.
    pub event_type: super::EnumSettingCatalog<'a>,
    /// VVa.
    pub variation: ScalarMeasurement<'a>,
    /// VVaTm.
    pub duration: ScalarMeasurement<'a>,
    /// APreVa.
    pub preceding_current: ScalarMeasurement<'a>,
}

/// Read one QVVR instance's engineering event type and associated quantities.
///
/// # Errors
/// Missing or incompatible objects, invalid assignments, or mismatched extension namespace.
pub fn voltage_variation_measurements<'a>(
    model: &'a crate::instance_model::InstanceModel,
    node: usize,
    namespace: &str,
) -> Result<VoltageVariationMeasurements<'a>, E> {
    Ok(VoltageVariationMeasurements {
        event_type: super::indication::enum_extension_indication(
            model, node, "QVVR", "VVaTyp", namespace,
        )?,
        variation: scalar_measurement(model, node, "VVa", false)?,
        duration: scalar_measurement(model, node, "VVaTm", false)?,
        preceding_current: scalar_measurement_extension(
            model, node, "QVVR", "APreVa", namespace, false,
        )?,
    })
}

/// Initial values of a three-phase RQRC voltage variation record.
/// The three arrays are ordered A, B, C. An unassigned magnitude stays absent.
#[derive(Debug, PartialEq)]
pub struct VoltageVariationRecord<'a> {
    /// Model-declared event type catalog and selected status.
    pub event_type: super::EnumSettingCatalog<'a>,
    /// Recorded voltage variation per phase.
    pub variation: [super::MeasurementAnalogueValue; 3],
    /// Recorded variation duration per phase.
    pub duration: [super::MeasurementAnalogueValue; 3],
    /// Current preceding the variation per phase.
    pub preceding_current: [super::MeasurementAnalogueValue; 3],
}

/// Initial values of an RQRC unbalance record in the source model's units.
#[derive(Debug, PartialEq)]
pub struct VoltageUnbalanceRecord {
    /// Maximum recorded deviation.
    pub maximum: super::MeasurementAnalogueValue,
    /// Recorded duration.
    pub duration: super::MeasurementAnalogueValue,
}

/// QVUB observation measurements with their effective magnitudes and unit selections.
#[derive(Debug, PartialEq)]
pub struct VoltageUnbalanceMeasurements<'a> {
    /// MaxVVa.
    pub maximum: ScalarMeasurement<'a>,
    /// PctUnbVal, the percentile within the observation period.
    pub percentile: ScalarMeasurement<'a>,
    /// VUnb3sMn or VUnb3sAv.
    pub three_second_mean: ScalarMeasurement<'a>,
    /// VUnb10mMn or VUnb10mAv.
    pub ten_minute_mean: ScalarMeasurement<'a>,
}

/// Resolve each averaging interval from the declarations of the selected QVUB.
/// All three extension objects must match the requested dataNs.
///
/// # Errors
/// Missing or ambiguous mean, incompatible node, namespace, MV or assignment.
pub fn voltage_unbalance_measurements<'a>(
    model: &'a crate::instance_model::InstanceModel,
    node: usize,
    namespace: &str,
) -> Result<VoltageUnbalanceMeasurements<'a>, E> {
    let maximum = scalar_measurement(model, node, "MaxVVa", false)?;
    let template =
        super::indication::selected_node_type(&model.types, &model.logical_nodes[node].type_id)?;
    let read = |name| scalar_measurement_extension(model, node, "QVUB", name, namespace, false);
    let mean = |names: [&str; 2]| {
        let object = unique(
            template
                .data_objects
                .iter()
                .filter(|d| names.contains(&d.name.as_str())),
        )
        .ok_or(E::Object)?;
        read(&object.name)
    };
    Ok(VoltageUnbalanceMeasurements {
        maximum,
        percentile: read("PctUnbVal")?,
        three_second_mean: mean(["VUnb3sMn", "VUnb3sAv"])?,
        ten_minute_mean: mean(["VUnb10mMn", "VUnb10mAv"])?,
    })
}

fn recorder_magnitude(
    model: &crate::instance_model::InstanceModel,
    node: usize,
    name: &str,
    namespace: &str,
) -> Result<super::MeasurementAnalogueValue, E> {
    let ty = super::calculation::extension_type(model, node, name, namespace, &["RQRC"], "MV")?;
    // The recorder exports analogue i/f declarations without an sVC setting.
    validate_scalar_mv(&model.types, ty, false, true)?;
    Ok(read_initial_magnitudes(model, node, name, ty)?.magnitude)
}

/// Three measured values on an earth-fault directional stage.
#[derive(Debug, PartialEq)]
pub struct DirectionalEarthFaultMeasurements<'a> {
    /// OpAEF.
    pub operating_current: ScalarMeasurement<'a>,
    /// OpPolAng.
    pub polarizing_angle: ScalarMeasurement<'a>,
    /// OpChrAng.
    pub characteristic_angle: ScalarMeasurement<'a>,
}

/// Read the earth-fault current and both angles of one RDIR instance.
///
/// # Errors
/// A required MV is missing, has a different dataNs or has invalid fields or values.
pub fn directional_earth_fault_measurements<'a>(
    model: &'a crate::instance_model::InstanceModel,
    node: usize,
    namespace: &str,
) -> Result<DirectionalEarthFaultMeasurements<'a>, E> {
    let read = |name| scalar_measurement_extension(model, node, "RDIR", name, namespace, false);
    Ok(DirectionalEarthFaultMeasurements {
        operating_current: read("OpAEF")?,
        polarizing_angle: read("OpPolAng")?,
        characteristic_angle: read("OpChrAng")?,
    })
}

/// Read the OpChrAngPhsA/B/C measurements in phase order on one RDIR instance.
/// Each phase retains its effective magnitude and unit selection.
///
/// # Errors
/// A phase is missing, has a different dataNs or has invalid fields or values.
pub fn directional_phase_angles<'a>(
    model: &'a crate::instance_model::InstanceModel,
    node: usize,
    namespace: &str,
) -> Result<[ScalarMeasurement<'a>; 3], E> {
    let read = |name| scalar_measurement_extension(model, node, "RDIR", name, namespace, false);
    Ok([
        read("OpChrAngPhsA")?,
        read("OpChrAngPhsB")?,
        read("OpChrAngPhsC")?,
    ])
}

/// Read a complete RQRC three-phase variation record from SCL defaults and DOI overrides.
///
/// # Errors
/// Missing members, incompatible class/CDC/namespace, or invalid magnitudes or catalog.
pub fn voltage_variation_record<'a>(
    model: &'a crate::instance_model::InstanceModel,
    node: usize,
    namespace: &str,
) -> Result<VoltageVariationRecord<'a>, E> {
    let phases = |names: [&str; 3]| {
        Ok::<_, E>([
            recorder_magnitude(model, node, names[0], namespace)?,
            recorder_magnitude(model, node, names[1], namespace)?,
            recorder_magnitude(model, node, names[2], namespace)?,
        ])
    };
    let ty =
        super::calculation::extension_type(model, node, "VVaTyp", namespace, &["RQRC"], "ENS")?;
    required(ty, "q", "Quality", "ST")?;
    required(ty, "t", "Timestamp", "ST")?;
    Ok(VoltageVariationRecord {
        event_type: super::calculation::read_enum_field(model, node, "VVaTyp", ty, "stVal", "ST")?,
        variation: phases(["VVaPhsA", "VVaPhsB", "VVaPhsC"])?,
        duration: phases(["VVaTmPhsA", "VVaTmPhsB", "VVaTmPhsC"])?,
        preceding_current: phases(["APreVaPhsA", "APreVaPhsB", "APreVaPhsC"])?,
    })
}

/// Read the maximum deviation and duration from an RQRC unbalance record.
///
/// # Errors
/// Missing members or incompatible class, namespace, MV structure or value.
pub fn voltage_unbalance_record(
    model: &crate::instance_model::InstanceModel,
    node: usize,
    namespace: &str,
) -> Result<VoltageUnbalanceRecord, E> {
    Ok(VoltageUnbalanceRecord {
        maximum: recorder_magnitude(model, node, "MaxVVa", namespace)?,
        duration: recorder_magnitude(model, node, "VVaTm", namespace)?,
    })
}

/// Initial magnitudes declared by a namespaced MV in an engineering model.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct InitialMagnitudes {
    /// Effective MX.mag components.
    pub magnitude: super::MeasurementAnalogueValue,
    /// MX.instMag, if the attribute is declared.
    pub instantaneous: Option<super::MeasurementAnalogueValue>,
    /// SV.subMag, if substitution is enabled.
    pub substitute: Option<super::MeasurementAnalogueValue>,
}

/// Read the effective initial magnitudes of a vendor-defined MV. Each component
/// uses its ungrouped DAI assignment or its own BDA default.
///
/// # Errors
/// Invalid selector, namespace, MV declaration, substitution profile or initial value.
pub fn measurement_extension_initial_magnitudes(
    model: &crate::instance_model::InstanceModel,
    node_index: usize,
    class: &str,
    object: &str,
    namespace: &str,
    substitution: bool,
) -> Result<InitialMagnitudes, E> {
    let ty = validated_extension(model, node_index, class, object, namespace, substitution)?;
    read_initial_magnitudes(model, node_index, object, ty)
}

fn read_initial_magnitudes(
    model: &crate::instance_model::InstanceModel,
    node_index: usize,
    object: &str,
    ty: &DataObjectType,
) -> Result<InitialMagnitudes, E> {
    let read = |name, fc| {
        scalar_attribute(ty, name, "Struct", fc)?
            .map(|attr| {
                super::calculation::read_analogue_value(model, node_index, object, name, attr, None)
            })
            .transpose()
    };
    Ok(InitialMagnitudes {
        magnitude: read("mag", "MX")?.ok_or(E::Presence("mag"))?,
        instantaneous: read("instMag", "MX")?,
        substitute: read("subMag", "SV")?,
    })
}

/// Effective entries in the selected MV's CF.units catalogs.
#[derive(Debug, PartialEq, Eq)]
pub struct MeasurementUnits<'a> {
    /// Assigned SIUnit literal and ordinal, if any.
    pub unit: Option<super::MeasurementEnumSetting<'a>>,
    /// Assigned multiplier literal and ordinal, if any.
    pub multiplier: Option<super::MeasurementEnumSetting<'a>>,
}

/// Read the declared CF.units of a namespaced scalar MV. None means that units
/// is absent. A declared units structure can have unassigned values.
/// The SCL catalog supplies both labels and ordinals.
///
/// # Errors
/// Invalid selector, namespace, MV shape, units structure, catalog or value.
pub fn measurement_extension_units<'a>(
    model: &'a crate::instance_model::InstanceModel,
    node_index: usize,
    class: &str,
    object: &str,
    namespace: &str,
    substitution: bool,
) -> Result<Option<MeasurementUnits<'a>>, E> {
    let ty = validated_extension(model, node_index, class, object, namespace, substitution)?;
    read_units(model, node_index, object, ty)
}

pub(super) fn read_units<'a>(
    model: &'a crate::instance_model::InstanceModel,
    node_index: usize,
    object: &str,
    ty: &DataObjectType,
) -> Result<Option<MeasurementUnits<'a>>, E> {
    Ok(component_unit_catalogs(model, node_index, object, ty, None)?.map(UnitCatalogs::selections))
}

/// Read CF.units on a selected CMV phase, sequence component or indexed harmonic.
/// An absent structure returns None. Its enum entries can be individually unassigned.
///
/// # Errors
/// Invalid measurement profile, phase, index, unit declaration, catalog or value.
pub fn complex_measurement_units<'a>(
    model: &'a crate::instance_model::InstanceModel,
    node_index: usize,
    object: &str,
    phase: &str,
    index: Option<u32>,
    substitution: bool,
) -> Result<Option<MeasurementUnits<'a>>, E> {
    Ok(
        complex_measurement_unit_catalogs(model, node_index, object, phase, index, substitution)?
            .map(UnitCatalogs::selections),
    )
}

/// Inspect CF.units catalogs at one CMV phase, sequence component or harmonic index.
/// A shared type supplies the catalogs while the selected instance supplies overrides.
///
/// # Errors
/// Invalid profile, component, index, unit declaration, catalog or selection.
pub fn complex_measurement_unit_catalogs<'a>(
    model: &'a crate::instance_model::InstanceModel,
    node_index: usize,
    object: &str,
    phase: &str,
    index: Option<u32>,
    substitution: bool,
) -> Result<Option<UnitCatalogs<'a>>, E> {
    let cmv = complex_component_type(model, node_index, object, phase, index, substitution)?;
    component_unit_catalogs(model, node_index, object, cmv, Some((phase, index)))
}

/// CF.units catalogs and their effective selections on a data object.
#[derive(Debug, PartialEq)]
pub struct UnitCatalogs<'a> {
    /// Required SIUnit member of a declared units structure.
    pub unit: super::EnumSettingCatalog<'a>,
    /// Optional multiplier member, including a catalog with no assigned value.
    pub multiplier: Option<super::EnumSettingCatalog<'a>>,
}

impl<'a> UnitCatalogs<'a> {
    fn selections(self) -> MeasurementUnits<'a> {
        MeasurementUnits {
            unit: self.unit.selected,
            multiplier: self.multiplier.and_then(|m| m.selected),
        }
    }
}

/// Inspect CF.units on a top-level object. Returns None when units is absent.
///
/// # Errors
/// Unknown object, ambiguous declaration, invalid units structure or selection.
pub fn declared_unit_catalogs<'a>(
    model: &'a crate::instance_model::InstanceModel,
    node_index: usize,
    object: &str,
) -> Result<Option<UnitCatalogs<'a>>, E> {
    let ty = super::indication::instance_object_type(model, node_index, object)?;
    component_unit_catalogs(model, node_index, object, ty, None)
}

fn component_unit_catalogs<'a>(
    model: &'a crate::instance_model::InstanceModel,
    node_index: usize,
    object: &str,
    ty: &DataObjectType,
    phase: Option<(&str, Option<u32>)>,
) -> Result<Option<UnitCatalogs<'a>>, E> {
    let Some(attr) = scalar_attribute(ty, "units", "Struct", "CF")? else {
        return Ok(None);
    };
    let units = structure(&model.types, attr, "units")?;
    let read = |field: &'static str, attr| {
        let catalog =
            crate::type_model::checked_enum(&model.types, attr).ok_or(E::Attribute(field))?;
        let path = ["units", field].map(|name| crate::instance_model::PathComponent {
            name: name.into(),
            index: None,
        });
        let value = if let Some((phase, index)) = phase {
            let [units, leaf] = path;
            let path = [
                crate::instance_model::PathComponent {
                    name: phase.into(),
                    index,
                },
                units,
                leaf,
            ];
            model.effective_initial_value(node_index, object, &path, None)
        } else {
            model.effective_initial_value(node_index, object, &path, None)
        }
        .map_err(|_| E::Attribute(field))?;
        let selected = super::calculation::selected_enum(catalog, value, field)?;
        Ok::<_, E>(super::EnumSettingCatalog { catalog, selected })
    };
    let si = component(units, "SIUnit", "Enum")?.ok_or(E::Presence("SIUnit"))?;
    let multiplier = match component(units, "multiplier", "Enum")? {
        Some(attr) => Some(read("multiplier", attr)?),
        None => None,
    };
    Ok(Some(UnitCatalogs {
        unit: read("SIUnit", si)?,
        multiplier,
    }))
}

/// Engineering initial magnitudes and units of a scalar MV.
#[derive(Debug, PartialEq)]
pub struct ScalarMeasurement<'a> {
    /// Effective measured, instantaneous and substitute magnitudes.
    pub magnitudes: InitialMagnitudes,
    /// Declared units and multiplier if the object has CF.units.
    pub units: Option<MeasurementUnits<'a>>,
}

/// Read one supported scalar MV from its LN instance. The class and object
/// select the built-in profile. Each ungrouped instance value overrides its
/// own template default.
///
/// # Errors
/// Invalid node, unsupported selector, incompatible declaration or invalid value.
pub fn scalar_measurement<'a>(
    model: &'a crate::instance_model::InstanceModel,
    node_index: usize,
    object: &str,
    substitution: bool,
) -> Result<ScalarMeasurement<'a>, E> {
    let node = model.logical_nodes.get(node_index).ok_or(E::LogicalNode)?;
    let ty = builtin_scalar_type(&model.types, &node.type_id, object, substitution)?;
    read_scalar_measurement(model, node_index, object, ty)
}

/// Read the UnbVal measurement on an SCTR or SVTR in the FSK STO namespace.
/// The optional object's declaration and effective magnitude come from the selected LN.
///
/// # Errors
/// Unknown node, absent UnbVal, incorrect namespace or incompatible MV declaration.
pub fn sto_circuit_unbalance(
    model: &crate::instance_model::InstanceModel,
    node_index: usize,
    substitution: bool,
) -> Result<ScalarMeasurement<'_>, E> {
    let ty = super::calculation::sto_circuit_object(model, node_index, "UnbVal", "MV")?;
    validate_scalar_mv(&model.types, ty, substitution, false)?;
    read_scalar_measurement(model, node_index, "UnbVal", ty)
}

/// Engineering values and conversion metadata of a scalar MV.
#[derive(Debug, PartialEq)]
pub struct ScalarMeasurementProfile<'a> {
    /// Magnitudes and unit catalog.
    pub measurement: ScalarMeasurement<'a>,
    /// Optional declared range catalog and its initial selection.
    pub range: Option<super::EnumSettingCatalog<'a>>,
    /// CF.sVC, when declared.
    pub scaling: Option<MeasurementScaling>,
    /// Shared CF deadband settings.
    pub deadbands: MeasurementDeadbands,
    /// Engineering reference values for the deadbands.
    pub references: DeadbandReferences,
}

/// Engineering values and conversion metadata for an STO scalar measurement.
pub use ScalarMeasurementProfile as StoScalarMeasurement;

/// Read an MV owned by the effective logical-node namespace, including its
/// magnitudes, units, range catalog, scaling and deadband configuration.
/// A model with analogue i/f components may omit sVC, as in RFRC recorder exports.
///
/// # Errors
/// Invalid selector, namespace, declaration, catalog or initial value.
pub fn namespaced_node_scalar_measurement<'a>(
    model: &'a crate::instance_model::InstanceModel,
    node_index: usize,
    class: &str,
    object: &str,
    namespace: &str,
    substitution: bool,
) -> Result<ScalarMeasurementProfile<'a>, E> {
    let ty = super::indication::node_owned_object(model, node_index, class, object, namespace)?;
    if ty.cdc != "MV" {
        return Err(E::ObjectType);
    }
    validate_scalar_mv(&model.types, ty, substitution, true)?;
    read_scalar_profile(model, node_index, object, ty)
}

/// Read a scalar MV on AREA, ASPF, PPHC, SCTR or SVTR.
///
/// # Errors
/// Invalid selector or namespace, missing mandatory object or incompatible MV.
pub fn sto_scalar_measurement<'a>(
    model: &'a crate::instance_model::InstanceModel,
    node_index: usize,
    object: &str,
    substitution: bool,
) -> Result<Option<StoScalarMeasurement<'a>>, E> {
    let classes: &[&str] = match object {
        "Vol" | "Amp" | "P" | "Q" => &["AREA"],
        "DrnLev" | "DchPrs" | "WtrLev1" | "WtrLev2" | "OilLev" => &["ASPF"],
        "ManSig" => &["PPHC"],
        "UnbVal" => &["SCTR", "SVTR"],
        _ => return Err(E::Object),
    };
    let template = super::indication::sto_template(model, node_index, classes)?;
    if !template.data_objects.iter().any(|o| o.name == object) {
        return match object {
            "DrnLev" => Err(E::Presence("DrnLev")),
            "ManSig" => Err(E::Presence("ManSig")),
            _ => Ok(None),
        };
    }
    let ty = super::indication::selected_object_type(&model.types, template, object)?;
    if ty.cdc != "MV" {
        return Err(E::ObjectType);
    }
    validate_scalar_mv(&model.types, ty, substitution, false)?;
    read_scalar_profile(model, node_index, object, ty).map(Some)
}

fn read_scalar_profile<'a>(
    model: &'a crate::instance_model::InstanceModel,
    node_index: usize,
    object: &str,
    ty: &DataObjectType,
) -> Result<ScalarMeasurementProfile<'a>, E> {
    let scaling = if scalar_attribute(ty, "sVC", "Struct", "CF")?.is_some() {
        Some(scaling_values(
            model, node_index, object, "sVC", None, None,
        )?)
    } else {
        None
    };
    Ok(ScalarMeasurementProfile {
        measurement: read_scalar_measurement(model, node_index, object, ty)?,
        range: read_scalar_range(model, node_index, object, ty)?,
        scaling,
        deadbands: read_deadbands(model, node_index, object, ty, None)?,
        references: read_deadband_references(model, node_index, object, ty, None)?,
    })
}

/// Read a vendor-defined scalar MV after checking the LN class and effective EX.dataNs.
///
/// # Errors
/// Invalid selector, namespace, MV declaration, units catalog or initial value.
pub fn scalar_measurement_extension<'a>(
    model: &'a crate::instance_model::InstanceModel,
    node_index: usize,
    class: &str,
    object: &str,
    namespace: &str,
    substitution: bool,
) -> Result<ScalarMeasurement<'a>, E> {
    let ty = validated_extension(model, node_index, class, object, namespace, substitution)?;
    read_scalar_measurement(model, node_index, object, ty)
}

/// Location of the three accumulated-current measurements in a breaker model.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BreakerCurrentLayout {
    /// One SCBR with AccAPwrPhA, AccAPwrPhB and AccAPwrPhC.
    SingleNode(usize),
    /// Three distinct SCBRs with AccmAPwr, in caller-specified A, B, C order.
    PerPhase([usize; 3]),
}

/// Read the three model-defined SCBR accumulated-current MV extensions in phase order.
/// Each result retains its declared units, multiplier and initial magnitudes.
///
/// # Errors
/// Repeated phase node, missing SCBR or MV, wrong namespace or invalid measurement.
pub fn breaker_accumulated_currents<'a>(
    model: &'a crate::instance_model::InstanceModel,
    layout: BreakerCurrentLayout,
    namespace: &str,
) -> Result<[ScalarMeasurement<'a>; 3], E> {
    let read =
        |node, object| scalar_measurement_extension(model, node, "SCBR", object, namespace, false);
    match layout {
        BreakerCurrentLayout::SingleNode(node) => Ok([
            read(node, "AccAPwrPhA")?,
            read(node, "AccAPwrPhB")?,
            read(node, "AccAPwrPhC")?,
        ]),
        BreakerCurrentLayout::PerPhase([a, b, c]) => {
            if a == b || a == c || b == c {
                return Err(E::LogicalNode);
            }
            Ok([
                read(a, "AccmAPwr")?,
                read(b, "AccmAPwr")?,
                read(c, "AccmAPwr")?,
            ])
        }
    }
}

/// Read the declared MX.range catalog and effective initial selection for a built-in MV.
/// An undeclared range returns None. A declared range can have no selected value.
///
/// # Errors
/// Invalid node, unsupported profile, malformed catalog or unknown selected label.
pub fn scalar_measurement_range<'a>(
    model: &'a crate::instance_model::InstanceModel,
    node_index: usize,
    object: &str,
    substitution: bool,
) -> Result<Option<super::EnumSettingCatalog<'a>>, E> {
    let node = model.logical_nodes.get(node_index).ok_or(E::LogicalNode)?;
    let ty = builtin_scalar_type(&model.types, &node.type_id, object, substitution)?;
    read_scalar_range(model, node_index, object, ty)
}

/// Read MX.range for a vendor MV after resolving its effective EX.dataNs.
///
/// # Errors
/// Invalid selector, namespace, MV declaration, catalog or selected value.
pub fn measurement_extension_range<'a>(
    model: &'a crate::instance_model::InstanceModel,
    node_index: usize,
    class: &str,
    object: &str,
    namespace: &str,
    substitution: bool,
) -> Result<Option<super::EnumSettingCatalog<'a>>, E> {
    let ty = validated_extension(model, node_index, class, object, namespace, substitution)?;
    read_scalar_range(model, node_index, object, ty)
}

fn read_scalar_range<'a>(
    model: &'a crate::instance_model::InstanceModel,
    node_index: usize,
    object: &str,
    ty: &DataObjectType,
) -> Result<Option<super::EnumSettingCatalog<'a>>, E> {
    if scalar_attribute(ty, "range", "Enum", "MX")?.is_none() {
        return Ok(None);
    }
    super::calculation::read_enum_field(model, node_index, object, ty, "range", "MX").map(Some)
}

fn read_scalar_measurement<'a>(
    model: &'a crate::instance_model::InstanceModel,
    node_index: usize,
    object: &str,
    ty: &DataObjectType,
) -> Result<ScalarMeasurement<'a>, E> {
    Ok(ScalarMeasurement {
        magnitudes: read_initial_magnitudes(model, node_index, object, ty)?,
        units: read_units(model, node_index, object, ty)?,
    })
}

fn validate_scalar_mv(
    model: &TypeModel,
    ty: &DataObjectType,
    substitution: bool,
    allow_omitted_scaling: bool,
) -> Result<(), E> {
    required(ty, "q", "Quality", "MX")?;
    required(ty, "t", "Timestamp", "MX")?;
    let mut integer = false;
    for (name, fc) in [("mag", "MX"), ("instMag", "MX"), ("subMag", "SV")] {
        let attr = scalar_attribute(ty, name, "Struct", fc)?;
        if (name == "mag" && attr.is_none()) || (name == "subMag" && substitution != attr.is_some())
        {
            return Err(E::Presence(name));
        }
        if let Some(attr) = attr {
            integer |= analogue(model, attr, name)?;
        }
    }
    // The upstream WTUR example declares both analogue representations without sVC.
    if !allow_omitted_scaling || scalar_attribute(ty, "sVC", "Struct", "CF")?.is_some() {
        scaling(model, ty, "sVC", integer)?;
    }
    substitution_fields(ty, substitution)?;
    check_enum(model, ty, "range", "MX", 0, &RANGE)
}

fn substitution_fields(ty: &DataObjectType, substitution: bool) -> Result<(), E> {
    for (name, basic) in [
        ("subEna", "BOOLEAN"),
        ("subQ", "Quality"),
        ("subID", "VisString64"),
    ] {
        if scalar_attribute(ty, name, basic, "SV")?.is_some() != substitution {
            return Err(E::Presence(name));
        }
    }
    Ok(())
}

#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    reason = "Bounded field or fixture width. Bounded signed range"
)]
pub(super) fn check_enum(
    model: &TypeModel,
    ty: &DataObjectType,
    name: &'static str,
    fc: &str,
    first_ordinal: i32,
    labels: &[&str],
) -> Result<(), E> {
    if let Some(range) = scalar_attribute(ty, name, "Enum", fc)? {
        let ty = unique(
            model
                .enum_types
                .iter()
                .filter(|e| Some(&e.id) == range.type_id.as_ref()),
        )
        .ok_or(E::Attribute(name))?;
        if ty.values.len() != labels.len()
            || !labels.iter().enumerate().all(|(i, label)| {
                ty.entry_by_ordinal(first_ordinal + i as i32)
                    .is_some_and(|v| v.label() == *label)
            })
            || !range
                .initial_values
                .iter()
                .all(|v| labels.contains(&crate::lexical::normalize_value("Enum", &v.lexical)))
        {
            return Err(E::Attribute(name));
        }
    }
    Ok(())
}

pub(super) fn component<'a>(
    ty: &'a DataAttributeType,
    name: &'static str,
    basic: &str,
) -> Result<Option<&'a DataAttribute>, E> {
    let mut matches = ty.attributes.iter().filter(|a| a.name == name);
    let first = matches.next();
    if matches.next().is_some() || first.is_some_and(|a| a.count != 0 || a.basic_type != basic) {
        return Err(E::Attribute(name));
    }
    Ok(first)
}

fn scaling(
    model: &TypeModel,
    ty: &DataObjectType,
    name: &'static str,
    integer: bool,
) -> Result<(), E> {
    let attr = scalar_attribute(ty, name, "Struct", "CF")?;
    if integer != attr.is_some() {
        return Err(E::Presence(name));
    }
    if let Some(attr) = attr {
        let config = structure(model, attr, name)?;
        for field in ["scaleFactor", "offset"] {
            component(config, field, "FLOAT32")?.ok_or(E::Presence(field))?;
        }
    }
    Ok(())
}

/// Validate one CMV template, including the magnitude and optional angle in each
/// declared vector and the independent scaling requirements of those components.
///
/// # Errors
/// Reports invalid references, member types, FCs, substitution or scaling fields.
pub fn validate_complex_measurement(
    model: &TypeModel,
    type_id: &str,
    substitution: bool,
) -> Result<(), E> {
    let ty = unique(model.data_object_types.iter().filter(|t| t.id == type_id))
        .filter(|t| t.cdc == "CMV")
        .ok_or(E::ObjectType)?;
    required(ty, "q", "Quality", "MX")?;
    required(ty, "t", "Timestamp", "MX")?;
    let mut integer_mag = false;
    let mut integer_ang = false;
    for (name, fc) in [("cVal", "MX"), ("instCVal", "MX"), ("subCVal", "SV")] {
        let attr = scalar_attribute(ty, name, "Struct", fc)?;
        if (name == "cVal" && attr.is_none())
            || (name == "subCVal" && substitution != attr.is_some())
        {
            return Err(E::Presence(name));
        }
        if let Some(attr) = attr {
            let vector = structure(model, attr, name)?;
            let mag = component(vector, "mag", "Struct")?.ok_or(E::Presence("mag"))?;
            integer_mag |= analogue(model, mag, "mag")?;
            if let Some(ang) = component(vector, "ang", "Struct")? {
                integer_ang |= analogue(model, ang, "ang")?;
            }
        }
    }
    scaling(model, ty, "magSVC", integer_mag)?;
    scaling(model, ty, "angSVC", integer_ang)?;
    substitution_fields(ty, substitution)?;
    check_enum(model, ty, "range", "MX", 0, &RANGE)?;
    check_enum(model, ty, "rangeAng", "MX", 0, &RANGE)
}

/// Range field within a complex measured value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ComplexRange {
    /// MX.range.
    Magnitude,
    /// MX.rangeAng.
    Angle,
}

/// Resolve the catalog and effective range of one phase or sequence component.
/// Pass a zero-based index for harmonic arrays and None for scalar components.
/// An undeclared range on the selected CMV returns None.
///
/// # Errors
/// Invalid object, phase, index, catalog or selected value.
pub fn complex_measurement_range<'a>(
    model: &'a crate::instance_model::InstanceModel,
    node_index: usize,
    object: &str,
    phase: &str,
    index: Option<u32>,
    range: ComplexRange,
    substitution: bool,
) -> Result<Option<super::EnumSettingCatalog<'a>>, E> {
    use crate::instance_model::PathComponent;
    let cmv = complex_component_type(model, node_index, object, phase, index, substitution)?;
    let field = match range {
        ComplexRange::Magnitude => "range",
        ComplexRange::Angle => "rangeAng",
    };
    let Some(attr) = scalar_attribute(cmv, field, "Enum", "MX")? else {
        return Ok(None);
    };
    let catalog = crate::type_model::checked_enum(&model.types, attr).ok_or(E::Attribute(field))?;
    let path = [
        PathComponent {
            name: phase.into(),
            index,
        },
        PathComponent {
            name: field.into(),
            index: None,
        },
    ];
    let label = model
        .effective_initial_value(node_index, object, &path, None)
        .map_err(|_| E::Attribute(field))?;
    let selected = super::calculation::selected_enum(catalog, label, field)?;
    Ok(Some(super::EnumSettingCatalog { catalog, selected }))
}

/// A declared CMV component of a supported measurement object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MeasurementComponent<'a> {
    /// SDO name used by the vector, range, units and scaling readers.
    pub name: &'a str,
    /// Referenced CMV DOType identifier.
    pub type_id: &'a str,
    /// Array length for indexed components. None denotes an unindexed SDO.
    pub count: Option<core::num::NonZeroU32>,
}

/// Enumerate declared CMV components in SCL declaration order. A supported
/// scalar MV has no CMV components. Symbolic SDO counts use the selected DOI's bound.
///
/// # Errors
/// Invalid instance, unsupported measurement or malformed profile.
pub fn declared_measurement_components<'a>(
    model: &'a crate::instance_model::InstanceModel,
    node_index: usize,
    object: &str,
    substitution: bool,
) -> Result<impl Iterator<Item = MeasurementComponent<'a>> + use<'a>, E> {
    let (phases, ty) = instance_components(model, node_index, object, substitution)?;
    let mut objects = model.logical_nodes[node_index]
        .data_objects
        .iter()
        .filter(|doi| doi.name == object);
    let instance = objects.next();
    if instance.is_some_and(|doi| doi.index.is_some()) || objects.next().is_some() {
        return Err(E::Object);
    }
    Ok(ty.members.iter().filter_map(move |member| match member {
        DataObjectMember::Structured(decl, count) if phases.contains(&decl.name.as_str()) => {
            Some(MeasurementComponent {
                name: &decl.name,
                type_id: &decl.type_id,
                count: core::num::NonZeroU32::new(
                    instance.map_or(*count, |doi| doi.member_count(&[], &decl.name, *count)),
                ),
            })
        }
        _ => None,
    }))
}

fn instance_components<'a>(
    model: &'a crate::instance_model::InstanceModel,
    node_index: usize,
    object: &str,
    substitution: bool,
) -> Result<(&'static [&'static str], &'a DataObjectType), E> {
    let node = model.logical_nodes.get(node_index).ok_or(E::LogicalNode)?;
    if object == "DifCurFltr" {
        super::indication::sto_template(model, node_index, &["PPHC"])?;
    }
    validated_components(&model.types, &node.type_id, object, substitution)
}

fn complex_component_type<'a>(
    model: &'a crate::instance_model::InstanceModel,
    node_index: usize,
    object: &str,
    phase: &str,
    index: Option<u32>,
    substitution: bool,
) -> Result<&'a DataObjectType, E> {
    let component = declared_measurement_components(model, node_index, object, substitution)?
        .find(|component| component.name == phase)
        .ok_or(E::Object)?;
    match (component.count, index) {
        (None, None) => {}
        (Some(count), Some(i)) if i < count.get() => {}
        _ => return Err(E::Object),
    }
    unique(
        model
            .types
            .data_object_types
            .iter()
            .filter(|t| t.id == component.type_id),
    )
    .ok_or(E::ObjectType)
}

/// Read the declared seqT catalog and effective initial selection of MSQI.SeqA or SeqV.
///
/// # Errors
/// Invalid selector, SEQ profile, catalog or selected literal.
pub fn sequence_type_catalog<'a>(
    model: &'a crate::instance_model::InstanceModel,
    node_index: usize,
    object: &str,
    substitution: bool,
) -> Result<super::EnumSettingCatalog<'a>, E> {
    if !matches!(object, "SeqA" | "SeqV") {
        return Err(E::Object);
    }
    let node = model.logical_nodes.get(node_index).ok_or(E::LogicalNode)?;
    let (_, ty) = validated_components(&model.types, &node.type_id, object, substitution)?;
    super::calculation::read_enum_field(model, node_index, object, ty, "seqT", "MX")
}

/// Initial high- or low-limit indications for one sequence component.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SequenceLimitStatus {
    /// Initial warning indication, if assigned.
    pub warning: Option<bool>,
    /// Initial alarm indication, if assigned.
    pub alarm: Option<bool>,
}

/// High-limit indications and supervision delays for a sequence component.
#[derive(Debug, PartialEq)]
pub struct SequenceComponentSupervision {
    /// High warning and alarm.
    pub high: SequenceLimitStatus,
    /// Pickup delay in milliseconds with its declared range and increment.
    pub on_delay: super::MeasurementIntegerSetting,
    /// Dropout delay in milliseconds with its declared range and increment.
    pub off_delay: super::MeasurementIntegerSetting,
}

/// Namespaced MSQI supervision observed in the REX640 current and voltage profiles.
#[derive(Debug, PartialEq)]
pub struct SequenceSupervision {
    /// Positive sequence high-limit indications and delays.
    pub positive: SequenceComponentSupervision,
    /// Additional positive sequence low-limit indications.
    pub positive_low: SequenceLimitStatus,
    /// Negative sequence high-limit indications and delays.
    pub negative: SequenceComponentSupervision,
    /// Zero sequence high-limit indications and delays.
    pub zero: SequenceComponentSupervision,
}

/// Read the supervision settings and indications associated with SeqA or SeqV.
/// Each extension must declare the supplied data namespace.
///
/// # Errors
/// Invalid node or measurement selector, missing extension, namespace mismatch
/// or incompatible declaration or value.
pub fn sequence_supervision(
    model: &crate::instance_model::InstanceModel,
    node_index: usize,
    object: &str,
    namespace: &str,
) -> Result<SequenceSupervision, E> {
    let names = match object {
        "SeqA" => [
            ("APsHiWrn", "APsHiAlm"),
            ("APsLoWrn", "APsLoAlm"),
            ("ANgHiWrn", "ANgHiAlm"),
            ("AZroHiWrn", "AZroHiAlm"),
        ],
        "SeqV" => [
            ("VPsHiWrn", "VPsHiAlm"),
            ("VPsLoWrn", "VPsLoAlm"),
            ("VNgHiWrn", "VNgHiAlm"),
            ("VZroHiWrn", "VZroHiAlm"),
        ],
        _ => return Err(E::Object),
    };
    let node = model.logical_nodes.get(node_index).ok_or(E::LogicalNode)?;
    select(&model.types, &node.type_id, &["MSQI"], object, "SEQ")?;
    let indication = |name| {
        super::indication::boolean_extension_indication(model, node_index, "MSQI", name, namespace)
    };
    let status = |(warning, alarm)| -> Result<_, E> {
        Ok(SequenceLimitStatus {
            warning: indication(warning)?,
            alarm: indication(alarm)?,
        })
    };
    let delay =
        |name| super::calculation::measurement_integer_setting(model, node_index, name, namespace);
    let component = |names, on, off| -> Result<_, E> {
        Ok(SequenceComponentSupervision {
            high: status(names)?,
            on_delay: delay(on)?,
            off_delay: delay(off)?,
        })
    };
    let [positive, low, negative, zero] = names;
    Ok(SequenceSupervision {
        positive: component(positive, "PsOnTmms", "PsOffTmms")?,
        positive_low: status(low)?,
        negative: component(negative, "NgOnTmms", "NgOffTmms")?,
        zero: component(zero, "ZroOnTmms", "ZroOffTmms")?,
    })
}

/// Effective raw engineering values of a measurement's CF deadbands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MeasurementDeadbands {
    /// Configured db, when assigned.
    pub db: Option<u32>,
    /// Configured zeroDb, when assigned.
    pub zero_db: Option<u32>,
}

/// Read ungrouped db and zeroDb independently on a phase, sequence component
/// or indexed harmonic. An absent or unassigned field returns None.
///
/// # Errors
/// Invalid measurement profile, selector, declaration or unsigned value.
pub fn complex_measurement_deadbands(
    model: &crate::instance_model::InstanceModel,
    node_index: usize,
    object: &str,
    phase: &str,
    index: Option<u32>,
    substitution: bool,
) -> Result<MeasurementDeadbands, E> {
    let cmv = complex_component_type(model, node_index, object, phase, index, substitution)?;
    read_deadbands(model, node_index, object, cmv, Some((phase, index)))
}

/// Read CF.db and CF.zeroDb for a built-in scalar MV.
///
/// # Errors
/// Invalid node, profile, declaration or unsigned value.
pub fn scalar_measurement_deadbands(
    model: &crate::instance_model::InstanceModel,
    node_index: usize,
    object: &str,
    substitution: bool,
) -> Result<MeasurementDeadbands, E> {
    let node = model.logical_nodes.get(node_index).ok_or(E::LogicalNode)?;
    let ty = builtin_scalar_type(&model.types, &node.type_id, object, substitution)?;
    read_deadbands(model, node_index, object, ty, None)
}

/// Read CF.db and CF.zeroDb after checking a vendor MV's effective EX.dataNs.
///
/// # Errors
/// Invalid selector, namespace, declaration or unsigned value.
pub fn measurement_extension_deadbands(
    model: &crate::instance_model::InstanceModel,
    node_index: usize,
    class: &str,
    object: &str,
    namespace: &str,
    substitution: bool,
) -> Result<MeasurementDeadbands, E> {
    let ty = validated_extension(model, node_index, class, object, namespace, substitution)?;
    read_deadbands(model, node_index, object, ty, None)
}

fn deadband_field<'a>(
    model: &'a crate::instance_model::InstanceModel,
    node_index: usize,
    object: &str,
    ty: &DataObjectType,
    phase: Option<(&str, Option<u32>)>,
    field: &'static str,
    basic: &str,
) -> Result<Option<&'a str>, E> {
    use crate::instance_model::PathComponent;
    if scalar_attribute(ty, field, basic, "CF")?.is_none() {
        return Ok(None);
    }
    let leaf = PathComponent {
        name: field.into(),
        index: None,
    };
    let value = if let Some((name, index)) = phase {
        model.effective_initial_value(
            node_index,
            object,
            &[
                PathComponent {
                    name: name.into(),
                    index,
                },
                leaf,
            ],
            None,
        )
    } else {
        model.effective_initial_value(node_index, object, &[leaf], None)
    };
    value.map_err(|_| E::Attribute(field))
}

fn read_deadbands(
    model: &crate::instance_model::InstanceModel,
    node_index: usize,
    object: &str,
    ty: &DataObjectType,
    phase: Option<(&str, Option<u32>)>,
) -> Result<MeasurementDeadbands, E> {
    let read = |field| {
        deadband_field(model, node_index, object, ty, phase, field, "INT32U")?
            .map(|s| {
                crate::lexical::normalize_value("INT32U", s)
                    .parse::<u32>()
                    .map_err(|_| E::Attribute(field))
            })
            .transpose()
    };
    Ok(MeasurementDeadbands {
        db: read("db")?,
        zero_db: read("zeroDb")?,
    })
}

/// Effective CF.dbRef and CF.zeroDbRef in engineering units.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DeadbandReferences {
    /// Assigned dbRef value.
    pub db_ref: Option<f32>,
    /// Assigned zeroDbRef value.
    pub zero_db_ref: Option<f32>,
}

fn read_deadband_references(
    model: &crate::instance_model::InstanceModel,
    node_index: usize,
    object: &str,
    ty: &DataObjectType,
    phase: Option<(&str, Option<u32>)>,
) -> Result<DeadbandReferences, E> {
    let read = |field| {
        deadband_field(model, node_index, object, ty, phase, field, "FLOAT32")?
            .map(|s| crate::lexical::decode_float32(s).ok_or(E::Attribute(field)))
            .transpose()
    };
    Ok(DeadbandReferences {
        db_ref: read("dbRef")?,
        zero_db_ref: read("zeroDbRef")?,
    })
}

/// Read optional deadband reference values on a built-in MV.
///
/// # Errors
/// Invalid selector, declaration or value.
pub fn scalar_deadband_references(
    model: &crate::instance_model::InstanceModel,
    node_index: usize,
    object: &str,
    substitution: bool,
) -> Result<DeadbandReferences, E> {
    let node = model.logical_nodes.get(node_index).ok_or(E::LogicalNode)?;
    let ty = builtin_scalar_type(&model.types, &node.type_id, object, substitution)?;
    read_deadband_references(model, node_index, object, ty, None)
}

/// Read optional deadband reference values on a namespaced MV.
///
/// # Errors
/// Invalid selector, namespace, declaration or value.
pub fn measurement_extension_deadband_references(
    model: &crate::instance_model::InstanceModel,
    node_index: usize,
    class: &str,
    object: &str,
    namespace: &str,
    substitution: bool,
) -> Result<DeadbandReferences, E> {
    let ty = validated_extension(model, node_index, class, object, namespace, substitution)?;
    read_deadband_references(model, node_index, object, ty, None)
}

/// Read optional deadband reference values on one CMV component.
///
/// # Errors
/// Invalid selector, index, declaration or value.
pub fn complex_deadband_references(
    model: &crate::instance_model::InstanceModel,
    node_index: usize,
    object: &str,
    phase: &str,
    index: Option<u32>,
    substitution: bool,
) -> Result<DeadbandReferences, E> {
    let ty = complex_component_type(model, node_index, object, phase, index, substitution)?;
    read_deadband_references(model, node_index, object, ty, Some((phase, index)))
}

/// Initial engineering values of a complex measured vector.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct MeasurementVector {
    /// Magnitude in the declared integer and/or float representations.
    pub magnitude: super::MeasurementAnalogueValue,
    /// Angle when the selected vector declares it.
    pub angle: Option<super::MeasurementAnalogueValue>,
}

/// Select a CMV vector attribute.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VectorAttribute {
    /// MX.cVal.
    Measured,
    /// MX.instCVal.
    Instantaneous,
    /// SV.subCVal.
    Substitute,
}

/// Read a CMV vector from one phase, sequence component or indexed harmonic.
/// Each numeric leaf resolves its own template default and instance assignment.
/// An undeclared optional vector returns None.
///
/// # Errors
/// Invalid profile, component, index, substitution capability or value.
pub fn complex_measurement_vector(
    model: &crate::instance_model::InstanceModel,
    node_index: usize,
    object: &str,
    phase: &str,
    index: Option<u32>,
    attribute: VectorAttribute,
    substitution: bool,
) -> Result<Option<MeasurementVector>, E> {
    let cmv = complex_component_type(model, node_index, object, phase, index, substitution)?;
    let (name, fc) = match attribute {
        VectorAttribute::Measured => ("cVal", "MX"),
        VectorAttribute::Instantaneous => ("instCVal", "MX"),
        VectorAttribute::Substitute => ("subCVal", "SV"),
    };
    let Some(attr) = scalar_attribute(cmv, name, "Struct", fc)? else {
        return Ok(None);
    };
    let vector = structure(&model.types, attr, name)?;
    let read = |part| {
        read_nested_analogue(
            model,
            node_index,
            object,
            Some((phase, index)),
            name,
            vector,
            part,
        )
    };
    Ok(Some(MeasurementVector {
        magnitude: read("mag")?.ok_or(E::Presence("mag"))?,
        angle: read("ang")?,
    }))
}

fn read_nested_analogue(
    model: &crate::instance_model::InstanceModel,
    node_index: usize,
    object: &str,
    phase: Option<(&str, Option<u32>)>,
    name: &'static str,
    structure: &DataAttributeType,
    part: &'static str,
) -> Result<Option<super::MeasurementAnalogueValue>, E> {
    use crate::instance_model::PathComponent;
    let Some(attr) = component(structure, part, "Struct")? else {
        return Ok(None);
    };
    let (integer, float) = analogue_components(&model.types, attr, part)?;
    super::calculation::decode_analogue_components(part, integer, float, |field| {
        let tail = [name, part, field].map(|name| PathComponent {
            name: name.into(),
            index: None,
        });
        let value = if let Some((phase, index)) = phase {
            let [a, b, c] = tail;
            model.effective_initial_value(
                node_index,
                object,
                &[
                    PathComponent {
                        name: phase.into(),
                        index,
                    },
                    a,
                    b,
                    c,
                ],
                None,
            )
        } else {
            model.effective_initial_value(node_index, object, &tail, None)
        };
        value.map_err(|_| E::Attribute(part))
    })
    .map(Some)
}

/// Limits declared in CF.rangeC. A declared limit can have no initial value.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct MeasurementRangeLimits {
    /// min.
    pub minimum: Option<super::MeasurementAnalogueValue>,
    /// llLim.
    pub low_low: Option<super::MeasurementAnalogueValue>,
    /// lLim.
    pub low: Option<super::MeasurementAnalogueValue>,
    /// hLim.
    pub high: Option<super::MeasurementAnalogueValue>,
    /// hhLim.
    pub high_high: Option<super::MeasurementAnalogueValue>,
    /// max.
    pub maximum: Option<super::MeasurementAnalogueValue>,
}

fn range_limits(
    model: &crate::instance_model::InstanceModel,
    node_index: usize,
    object: &str,
    ty: &DataObjectType,
    phase: Option<(&str, Option<u32>)>,
) -> Result<Option<MeasurementRangeLimits>, E> {
    let Some(attr) = scalar_attribute(ty, "rangeC", "Struct", "CF")? else {
        return Ok(None);
    };
    let config = structure(&model.types, attr, "rangeC")?;
    let read =
        |part| read_nested_analogue(model, node_index, object, phase, "rangeC", config, part);
    Ok(Some(MeasurementRangeLimits {
        minimum: read("min")?,
        low_low: read("llLim")?,
        low: read("lLim")?,
        high: read("hLim")?,
        high_high: read("hhLim")?,
        maximum: read("max")?,
    }))
}

/// Read the configured CF.rangeC limits of a built-in scalar MV.
///
/// # Errors
/// Invalid selector, declaration or numeric value.
pub fn scalar_measurement_range_limits(
    model: &crate::instance_model::InstanceModel,
    node_index: usize,
    object: &str,
    substitution: bool,
) -> Result<Option<MeasurementRangeLimits>, E> {
    let node = model.logical_nodes.get(node_index).ok_or(E::LogicalNode)?;
    let ty = builtin_scalar_type(&model.types, &node.type_id, object, substitution)?;
    range_limits(model, node_index, object, ty, None)
}

/// Read CF.rangeC after checking a vendor MV's effective EX.dataNs.
///
/// # Errors
/// Invalid selector, namespace, declaration or numeric value.
pub fn measurement_extension_range_limits(
    model: &crate::instance_model::InstanceModel,
    node_index: usize,
    class: &str,
    object: &str,
    namespace: &str,
    substitution: bool,
) -> Result<Option<MeasurementRangeLimits>, E> {
    let ty = validated_extension(model, node_index, class, object, namespace, substitution)?;
    range_limits(model, node_index, object, ty, None)
}

/// Read the configured CF.rangeC limits of a selected CMV component.
///
/// # Errors
/// Invalid selector, index, declaration or numeric value.
pub fn complex_measurement_range_limits(
    model: &crate::instance_model::InstanceModel,
    node_index: usize,
    object: &str,
    phase: &str,
    index: Option<u32>,
    substitution: bool,
) -> Result<Option<MeasurementRangeLimits>, E> {
    let ty = complex_component_type(model, node_index, object, phase, index, substitution)?;
    range_limits(model, node_index, object, ty, Some((phase, index)))
}

/// Requested scaling structure in a scalar or phased measurement.
#[derive(Debug, Clone, Copy)]
pub enum MeasurementScale<'a> {
    /// Scalar MV sVC.
    Scalar,
    /// CMV magSVC on a phase of a WYE or DEL.
    Magnitude(&'a str),
    /// CMV angSVC on a phase of a WYE or DEL.
    Angle(&'a str),
}

/// Ungrouped engineering values from the selected instance or its template.
/// A missing value remains unspecified.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct MeasurementScaling {
    /// Multiplicative coefficient.
    pub scale_factor: Option<f32>,
    /// Additive offset.
    pub offset: Option<f32>,
}

/// Read the effective scale of one measurement from a generated instance model.
///
/// # Errors
/// Invalid measurement profile, node or phase selector, missing scaling
/// structure or invalid numeric value.
pub fn measurement_scaling(
    model: &crate::instance_model::InstanceModel,
    node_index: usize,
    object: &str,
    scale: MeasurementScale<'_>,
    substitution: bool,
) -> Result<MeasurementScaling, E> {
    read_scaling(model, node_index, object, scale, None, substitution)
}

/// Read CF.sVC for a namespaced scalar MV. An omitted structure returns None;
/// an unassigned field in a declared structure retains its own None value.
///
/// # Errors
/// Invalid selector, namespace, declaration or numeric value.
pub fn measurement_extension_scaling(
    model: &crate::instance_model::InstanceModel,
    node_index: usize,
    class: &str,
    object: &str,
    namespace: &str,
    substitution: bool,
) -> Result<Option<MeasurementScaling>, E> {
    let ty = validated_extension(model, node_index, class, object, namespace, substitution)?;
    if scalar_attribute(ty, "sVC", "Struct", "CF")?.is_none() {
        return Ok(None);
    }
    scaling_values(model, node_index, object, "sVC", None, None).map(Some)
}

/// Read the effective magnitude or angle scaling of a zero-based phase array
/// element in MHAI.HA or HPhV. The declared SDO count bounds the index.
///
/// # Errors
/// Invalid profile, phase, index, scaling declaration or numeric value.
pub fn harmonic_scaling(
    model: &crate::instance_model::InstanceModel,
    node_index: usize,
    object: &str,
    scale: MeasurementScale<'_>,
    index: u32,
    substitution: bool,
) -> Result<MeasurementScaling, E> {
    if !matches!(object, "HA" | "HPhV") {
        return Err(E::Object);
    }
    read_scaling(model, node_index, object, scale, Some(index), substitution)
}

fn read_scaling(
    model: &crate::instance_model::InstanceModel,
    node_index: usize,
    object: &str,
    scale: MeasurementScale<'_>,
    index: Option<u32>,
    substitution: bool,
) -> Result<MeasurementScaling, E> {
    let (phases, _) = instance_components(model, node_index, object, substitution)?;
    let (phase, name) = match scale {
        MeasurementScale::Scalar if phases.is_empty() => (None, "sVC"),
        MeasurementScale::Magnitude(p) if phases.contains(&p) => (Some(p), "magSVC"),
        MeasurementScale::Angle(p) if phases.contains(&p) => (Some(p), "angSVC"),
        _ => return Err(E::Object),
    };
    scaling_values(model, node_index, object, name, phase, index)
}

fn scaling_values(
    model: &crate::instance_model::InstanceModel,
    node_index: usize,
    object: &str,
    name: &'static str,
    phase: Option<&str>,
    index: Option<u32>,
) -> Result<MeasurementScaling, E> {
    use crate::instance_model::PathComponent;
    let value = |field: &'static str| {
        let path: alloc::vec::Vec<_> = phase
            .into_iter()
            .map(|part| PathComponent {
                name: part.into(),
                index,
            })
            .chain([name, field].map(|part| PathComponent {
                name: part.into(),
                index: None,
            }))
            .collect();
        model
            .effective_initial_value(node_index, object, &path, None)
            .map_err(|_| E::Attribute(name))?
            .map(|v| crate::lexical::decode_float32(v).ok_or(E::Attribute(field)))
            .transpose()
    };
    Ok(MeasurementScaling {
        scale_factor: value("scaleFactor")?,
        offset: value("offset")?,
    })
}

/// Reference selected by the HWYE hvRef attribute.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HarmonicReference {
    /// Fundamental component.
    Fundamental,
    /// Root mean square.
    Rms,
    /// Absolute value.
    Absolute,
}

/// Effective, ungrouped HWYE configuration of a single LN instance.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct HarmonicConfiguration {
    /// numHar.
    pub harmonic_count: Option<u16>,
    /// numCyc.
    pub cycle_count: Option<u16>,
    /// evalTm.
    pub evaluation_time: Option<u16>,
    /// frequency.
    pub frequency: Option<f32>,
    /// hvRef.
    pub reference: Option<HarmonicReference>,
}

/// Read the acquisition settings of MHAI.HA or HPhV after validating the
/// profile. Each field falls back independently to its template default.
///
/// # Errors
/// Invalid selector, HWYE profile, enumeration or configured value.
pub fn harmonic_configuration(
    model: &crate::instance_model::InstanceModel,
    node_index: usize,
    object: &str,
    substitution: bool,
) -> Result<HarmonicConfiguration, E> {
    if !matches!(object, "HA" | "HPhV") {
        return Err(E::Object);
    }
    let node = model.logical_nodes.get(node_index).ok_or(E::LogicalNode)?;
    validate_measurement(&model.types, &node.type_id, object, substitution)?;
    let value = |field| super::calculation::effective_field(model, node_index, object, field);
    let unsigned = |field| {
        value(field)?
            .map(|v| {
                crate::lexical::normalize_value("INT16U", v)
                    .parse::<u16>()
                    .map_err(|_| E::Attribute(field))
            })
            .transpose()
    };
    let reference = match value("hvRef")?.map(|v| crate::lexical::normalize_value("Enum", v)) {
        None => None,
        Some("fundamental") => Some(HarmonicReference::Fundamental),
        Some("rms") => Some(HarmonicReference::Rms),
        Some("absolute") => Some(HarmonicReference::Absolute),
        Some(_) => return Err(E::Attribute("hvRef")),
    };
    Ok(HarmonicConfiguration {
        harmonic_count: unsigned("numHar")?,
        cycle_count: unsigned("numCyc")?,
        evaluation_time: unsigned("evalTm")?,
        frequency: value("frequency")?
            .map(|v| crate::lexical::decode_float32(v).ok_or(E::Attribute("frequency")))
            .transpose()?,
        reference,
    })
}

/// Engineering configuration of a supplied or demanded MMTR energy counter.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct EnergyMeterConfiguration {
    /// Width of actVal in the selected BCR declaration.
    pub counter_bits: u8,
    /// Configured SI unit label, Wh or VArh, if assigned.
    pub unit: Option<&'static str>,
    /// Configured decimal prefix exponent. An explicit neutral prefix is zero.
    pub decimal_exponent: Option<i32>,
    /// Configured pulsQty in the SCL document.
    pub pulse_quantity: Option<f32>,
}

/// One MMTR BCR and the corresponding namespaced initial energy setting.
#[derive(Debug, PartialEq)]
pub struct EnergyCounterChannel {
    /// Counter width, unit, multiplier and pulse quantity.
    pub configuration: EnergyMeterConfiguration,
    /// Effective unscaled ST.actVal, when present in the CID.
    pub count: Option<i128>,
    /// Separate Ini* SP.setVal and its CF bounds.
    pub preset: super::MeasurementIntegerSetting,
}

/// Engineering status and control model of a declared MMTR energy reset.
#[derive(Debug, PartialEq)]
pub struct EnergyResetControl<'a> {
    /// Effective ST.stVal, if initialized in the model.
    pub state: Option<bool>,
    /// CF.ctlModel catalog and the selected entry, if assigned.
    pub control_model: super::EnumSettingCatalog<'a>,
}

/// Inspect the SupDmdRs or EnValRs SPC extension in the selected MMTR instance.
///
/// # Errors
/// Unknown reset object, incompatible declaration, mismatched dataNs or invalid assignment.
pub fn energy_reset_control<'a>(
    model: &'a crate::instance_model::InstanceModel,
    node_index: usize,
    object: &str,
    namespace: &str,
) -> Result<EnergyResetControl<'a>, E> {
    if !matches!(object, "SupDmdRs" | "EnValRs") {
        return Err(E::Object);
    }
    let ty =
        super::calculation::extension_type(model, node_index, object, namespace, &["MMTR"], "SPC")?;
    Ok(EnergyResetControl {
        state: super::indication::read_boolean_indication(model, node_index, object, ty)?,
        control_model: super::indication::instance_control_catalog(model, node_index, object)?,
    })
}

/// Resolve an MMTR counter and its matching Ini* object on the same LN instance.
///
/// # Errors
/// Unsupported counter, missing or malformed BCR or ING, incorrect namespace
/// or invalid initial value or bounds.
pub fn energy_counter_channel(
    model: &crate::instance_model::InstanceModel,
    node_index: usize,
    object: &str,
    preset_namespace: &str,
) -> Result<EnergyCounterChannel, E> {
    let preset = match object {
        "DmdWh" => "IniDmdWh",
        "SupWh" => "IniSupWh",
        "DmdVArh" => "IniDmdVArh",
        "SupVArh" => "IniSupVArh",
        _ => return Err(E::Object),
    };
    Ok(EnergyCounterChannel {
        configuration: energy_meter_configuration(model, node_index, object)?,
        count: energy_meter_initial_count(model, node_index, object)?,
        preset: super::calculation::integer_extension_setting(
            model,
            node_index,
            "MMTR",
            preset,
            preset_namespace,
        )?,
    })
}

fn energy_counter_type<'a>(
    model: &'a crate::instance_model::InstanceModel,
    node_index: usize,
    object: &str,
) -> Result<(&'a DataObjectType, &'a DataAttribute, u8), E> {
    if !matches!(object, "SupWh" | "DmdWh" | "SupVArh" | "DmdVArh") {
        return Err(E::Object);
    }
    let node = model.logical_nodes.get(node_index).ok_or(E::LogicalNode)?;
    let ty = select(&model.types, &node.type_id, &["MMTR"], object, "BCR")?;
    let mut matches = ty.members.iter().filter(|m| match m {
        DataObjectMember::Attribute(a) => a.name == "actVal",
        DataObjectMember::Structured(o, _) => o.name == "actVal",
    });
    let attr = match (matches.next(), matches.next()) {
        (None, _) => return Err(E::Presence("actVal")),
        (Some(DataObjectMember::Attribute(a)), None)
            if a.count == 0 && a.functional_constraint.as_deref() == Some("ST") =>
        {
            a
        }
        _ => return Err(E::Attribute("actVal")),
    };
    let bits = match attr.basic_type.as_str() {
        "INT32" => 32,
        "INT64" => 64,
        "INT128" if model.types.profile == crate::type_model::TypeProfile::LegacyInt128 => 128,
        _ => return Err(E::Attribute("actVal")),
    };
    Ok((ty, attr, bits))
}

/// Read the unscaled engineering initial value of MMTR's active or reactive energy
/// counter. The selected instance overrides the DA default. No assignment yields None.
///
/// # Errors
/// Unsupported selector or profile, invalid actVal declaration or out-of-range literal.
pub fn energy_meter_initial_count(
    model: &crate::instance_model::InstanceModel,
    node_index: usize,
    object: &str,
) -> Result<Option<i128>, E> {
    let (_, attr, _) = energy_counter_type(model, node_index, object)?;
    super::calculation::effective_field(model, node_index, object, "actVal")?
        .map(|v| {
            if !crate::type_model::validates_lexical_value(&model.types, attr, v) {
                return Err(E::Attribute("actVal"));
            }
            crate::lexical::normalize_value(&attr.basic_type, v)
                .parse()
                .map_err(|_| E::Attribute("actVal"))
        })
        .transpose()
}

/// Inspect an MMTR energy counter on a specific logical node. Ungrouped DAI
/// overrides take precedence over the DA/BDA template values.
///
/// # Errors
/// Unsupported selector, incorrect BCR member, unit or multiplier.
pub fn energy_meter_configuration(
    model: &crate::instance_model::InstanceModel,
    node_index: usize,
    object: &str,
) -> Result<EnergyMeterConfiguration, E> {
    use crate::instance_model::PathComponent;
    use crate::type_model::checked_enum;
    let (unit, ordinal) = match object {
        "SupWh" | "DmdWh" => ("Wh", 72),
        "SupVArh" | "DmdVArh" => ("VArh", 73),
        _ => return Err(E::Object),
    };
    let (ty, _, bits) = energy_counter_type(model, node_index, object)?;
    required(ty, "q", "Quality", "ST")?;
    required(ty, "t", "Timestamp", "ST")?;
    required(ty, "pulsQty", "FLOAT32", "CF")?;
    let units = scalar_attribute(ty, "units", "Struct", "CF")?.ok_or(E::Presence("units"))?;
    let units = structure(&model.types, units, "units")?;
    let si = component(units, "SIUnit", "Enum")?.ok_or(E::Presence("SIUnit"))?;
    let catalog = checked_enum(&model.types, si).ok_or(E::Attribute("SIUnit"))?;
    if catalog
        .entry_by_ordinal(ordinal)
        .is_none_or(|e| e.label() != unit)
    {
        return Err(E::Attribute("SIUnit"));
    }
    let effective = |parent: Option<&str>, field: &'static str| {
        let path: alloc::vec::Vec<_> = parent
            .into_iter()
            .chain([field])
            .map(|s| PathComponent {
                name: s.into(),
                index: None,
            })
            .collect();
        model
            .effective_initial_value(node_index, object, &path, None)
            .map_err(|_| E::Attribute(field))
    };
    let assigned_unit = effective(Some("units"), "SIUnit")?;
    if assigned_unit.is_some_and(|s| crate::lexical::normalize_value("Enum", s) != unit) {
        return Err(E::Attribute("SIUnit"));
    }
    let mut decimal_exponent = None;
    if let Some(attr) = component(units, "multiplier", "Enum")? {
        let catalog = checked_enum(&model.types, attr).ok_or(E::Attribute("multiplier"))?;
        const PREFIXES: &[(i32, &str)] = &[
            (-24, "y"),
            (-21, "z"),
            (-18, "a"),
            (-15, "f"),
            (-12, "p"),
            (-9, "n"),
            (-6, "µ"),
            (-3, "m"),
            (-2, "c"),
            (-1, "d"),
            (0, ""),
            (1, "da"),
            (2, "h"),
            (3, "k"),
            (6, "M"),
            (9, "G"),
            (12, "T"),
            (15, "P"),
            (18, "E"),
            (21, "Z"),
            (24, "Y"),
        ];
        if catalog
            .values
            .iter()
            .any(|v| !PREFIXES.contains(&(v.ordinal, v.label())))
        {
            return Err(E::Attribute("multiplier"));
        }
        if let Some(label) = effective(Some("units"), "multiplier")? {
            decimal_exponent = Some(
                catalog
                    .entry(label)
                    .ok_or(E::Attribute("multiplier"))?
                    .ordinal,
            );
        }
    }
    let pulse_quantity = effective(None, "pulsQty")?
        .map(|v| crate::lexical::decode_float32(v).ok_or(E::Attribute("pulsQty")))
        .transpose()?;
    Ok(EnergyMeterConfiguration {
        counter_bits: bits,
        unit: assigned_unit.map(|_| unit),
        decimal_exponent,
        pulse_quantity,
    })
}
