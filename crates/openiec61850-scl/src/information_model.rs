//! Versioned IEC 61850 information-model and corporate-profile registries.
//!
//! Normative baselines: IEC 61850-6:2009, IEC 61850-7-3:2010, IEC 61850-7-4:2010,
//! Edition 2.0; STO 56947007-25.040.30.309-2020, Annexes A, B, G, and D. Verification is
//! `PROVISIONAL`: the registries are checked against the locally controlled publications but do
//! not yet contain every per-class data-object and per-CDC data-attribute row.

mod presence;
pub use presence::{ControlPresence, NsdPresenceProfile, NsdPresenceRequirement};

mod calculation;
pub use calculation::{
    AnalogueSettingWithUnits, BreakerTravelSettings, ChannelRateLimit, ChannelTraffic,
    CircuitUnbalanceSettings, EnergyPulseConfiguration, EnergyPulseDuration, EnumSettingCatalog,
    IntegerSettingWithUnits, LocalTimeSettings, MeasurementAnalogueSetting,
    MeasurementAnalogueValue, MeasurementEnumSetting, MeasurementIntegerSetting,
    OperatingTimeMonitor, OvercurrentEnumSetting, PeerDelay, VoltageCircuitSettings,
    analogue_extension_with_units, boolean_extension_setting, breaker_failure_delay,
    breaker_failure_mode, breaker_failure_threshold, breaker_supervision_setting,
    breaker_travel_settings, channel_rate_limit, circuit_supervision_switch,
    circuit_supervision_threshold, declared_grouped_enum_setting, directional_polarization,
    directional_setting, energy_pulse_configuration, enum_extension_catalog,
    fault_recorder_enum_setting, frequency_protection_delay, frequency_protection_pickup,
    grouped_analogue_extension, grouped_analogue_extension_with_units,
    grouped_enum_extension_catalog, grouped_integer_extension,
    grouped_namespaced_node_enum_catalog, harmonic_restraint_delay, harmonic_restraint_pickup,
    instrument_transformer_setting, integer_extension_setting, integer_extension_with_units,
    inverter_power_setting, local_time_settings, measurement_analogue_setting,
    measurement_calculation_setting, measurement_extension_setting, measurement_ing_enum_setting,
    measurement_integer_setting, motor_alarm_delay, namespaced_node_analogue_setting,
    namespaced_node_boolean_setting, namespaced_node_integer_setting, operating_time_monitor,
    overcurrent_delay, overcurrent_enum_setting, overcurrent_setting, peer_delay,
    protection_reset_curve, recloser_delay, sto_activation_mode, sto_analogue_setting,
    sto_boolean_setting, sto_circuit_unbalance_settings, sto_special_phase, sto_timer_setting,
    sto_unbalance_block_enabled, sto_unbalance_delay, sto_unbalance_threshold,
    sto_voltage_circuit_settings, synchronism_live_dead_mode, synchronism_setting,
    thermal_protection_setting, thermal_time_constant, trip_conditioning_delay,
    validate_measurement_calculation, voltage_protection_delay, voltage_protection_pickup,
    voltage_unbalance_method, voltage_unbalance_threshold, voltage_variation_setting,
};
mod indication;
mod tracking;
pub use tracking::{
    InitialTrackedService, TrackedCommandOrigin, TrackedCommandResponse, TrackedCommandValue,
    TrackedGoose, TrackedLog, TrackedReport, TrackedReportMode, TrackedSettingGroup,
    TrackingCatalogs, initial_tracked_service, tracked_command_analogue, tracked_command_enum,
    tracked_command_origin, tracked_command_response, tracked_command_value, tracked_goose,
    tracked_log, tracked_report, tracked_setting_group, tracking_catalogs,
};
mod panel;
mod protection_profile;
mod switching;
pub use panel::{PanelIndicator, PanelStatus, sto_panel_status};
pub use protection_profile::{StoCommonStatus, sto_common_status, sto_enum_catalogs};
pub use protection_profile::{
    validate_sto_automation_objects, validate_sto_channel_objects, validate_sto_objects,
    validate_sto_panel_objects, validate_sto_protection_objects, validate_sto_supervision_objects,
};
pub use switching::{SwitchingIndications, sto_switching_indications};
mod channel;
pub use channel::{
    ChannelDiagnostics, ChannelEquipment, ReceiverDiagnostics, sto_channel_diagnostics,
    sto_relay_indication,
};
mod measurement;
mod schedule;
pub use schedule::{
    AbsoluteTimeSchedule, CalendarSetting, ScheduleEntry, calendar_extension_setting,
    local_time_transition, nameplate_extension_calendar, nameplate_time_transition,
};
mod recorder;
mod turbine;
pub use indication::{
    CircuitIndications, ClockSynchronization, CommandChannelStatus, DipOrSwellCounters,
    ExternalEquipmentStatus, GeneratorIndication, IndicationError, InitialAttribute,
    InitialQualityTime, InitialSubstitution, InterruptionCounters, LogicalNodeNameplate,
    OperatingCircuitStatus, PhysicalNameplate, ProtectionComponent, ProtectionSignal,
    ProtectionSignals, ProtectionSnapshot, StoProtectionSignals, StoVisibleDescription,
    SubstituteValue, SwitchControlTimeouts, SwitchOperationStatus, SwitchPosition,
    SwitchPositionContacts, SwitchPositionStatus, SwitchPulseConfiguration, SwitchSubstitution,
    SwitchgearCharacteristic, SwitchgearControlState, TransformerRatings, VoltageVariationCounters,
    boolean_extension_indication, breaker_operation_count, clock_synchronization,
    configured_control_presence, declared_enum_catalog, enum_extension_indication,
    generator_indication, initial_blocking, initial_substitution, initial_switch_operation_status,
    initial_switch_position, initial_switch_position_status, initial_switch_substitution,
    instance_control_catalog, instance_control_presence, instance_nameplate_difference,
    integer_extension_indication, integer_extension_indication_units, interlocking_permission,
    inverter_discrete_value, inverter_indication, logical_node_integer_status,
    logical_node_nameplate, logical_node_status, namespaced_node_boolean_status,
    namespaced_node_double_point_status, namespaced_node_enum_catalog,
    namespaced_node_integer_status, namespaced_node_quality_time, namespaced_node_string_setting,
    namespaced_node_string_status, physical_device_counter, physical_device_health,
    physical_nameplate, protection_signal, protection_snapshot, recloser_blocked, recloser_counter,
    recloser_state, sto_circuit_indications, sto_command_channel_status, sto_control_state,
    sto_counter, sto_enum_status, sto_enum_status_with_equipment, sto_external_equipment_status,
    sto_operating_circuit_status, sto_protection_signal, sto_protection_signals,
    sto_protection_snapshot, sto_protection_status, sto_transformer_ratings,
    sto_visible_description, string_extension_indication, string_extension_setting,
    supervision_indication, switch_control_timeouts, switch_position_contacts,
    switch_pulse_configuration, switchgear_characteristic, switchgear_control_state,
    switchgear_operation_count, validate_configured_switch_position, validate_ggio_indication,
    validate_ptoc_status, validate_switch_position, validate_switch_position_instance,
    voltage_unbalance_indication, voltage_variation_counters,
};
pub use measurement::{
    BreakerCurrentLayout, ComplexRange, DeadbandReferences, DirectionalEarthFaultMeasurements,
    EnergyCounterChannel, EnergyMeterConfiguration, EnergyResetControl, HarmonicConfiguration,
    HarmonicReference, InitialMagnitudes, MeasurementComponent, MeasurementDeadbands,
    MeasurementRangeLimits, MeasurementScale, MeasurementScaling, MeasurementUnits,
    MeasurementVector, ScalarMeasurement, ScalarMeasurementProfile, SequenceComponentSupervision,
    SequenceLimitStatus, SequenceSupervision, StoScalarMeasurement, UnitCatalogs, VectorAttribute,
    VoltageUnbalanceMeasurements, VoltageUnbalanceRecord, VoltageVariationMeasurements,
    VoltageVariationRecord, breaker_accumulated_currents, complex_deadband_references,
    complex_measurement_deadbands, complex_measurement_range, complex_measurement_range_limits,
    complex_measurement_unit_catalogs, complex_measurement_units, complex_measurement_vector,
    declared_measurement_components, declared_unit_catalogs, directional_earth_fault_measurements,
    directional_phase_angles, energy_counter_channel, energy_meter_configuration,
    energy_meter_initial_count, energy_reset_control, harmonic_configuration, harmonic_scaling,
    measurement_extension_deadband_references, measurement_extension_deadbands,
    measurement_extension_initial_magnitudes, measurement_extension_range,
    measurement_extension_range_limits, measurement_extension_scaling, measurement_extension_units,
    measurement_scaling, namespaced_node_scalar_measurement, scalar_deadband_references,
    scalar_measurement, scalar_measurement_deadbands, scalar_measurement_extension,
    scalar_measurement_range, scalar_measurement_range_limits, sequence_supervision,
    sequence_type_catalog, sto_circuit_unbalance, sto_scalar_measurement,
    validate_complex_measurement, validate_measurement, validate_measurement_extension,
    voltage_unbalance_measurements, voltage_unbalance_record, voltage_variation_measurements,
    voltage_variation_record,
};
pub use recorder::{
    DisturbanceRecorder, LoadProfileRecorder, RecorderChannel, RecorderStorage,
    disturbance_recorder, load_profile_recorder, recorder_channel, recorder_storage,
};
pub use turbine::{
    TurbineCommandState, TurbineCounterConfiguration, TurbineHistory, TurbineHistoryPeriod,
    TurbineRecordingConfiguration, TurbineStates, turbine_command_state,
    turbine_counter_configuration, turbine_history_configuration, turbine_history_entry,
    turbine_recording_configuration, turbine_states,
};

use alloc::borrow::ToOwned;
use alloc::string::String;
use alloc::vec::Vec;
/// Origin and namespace of a catalog entry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ModelNamespace {
    /// IEC 61850 Edition 2.0 base model.
    Iec61850Edition2,
    /// FSK corporate extension namespace declared by STO 309-2020.
    FskRu61850_2017A,
}

impl ModelNamespace {
    /// Namespace identifier used by the relevant publication.
    #[must_use]
    pub const fn identifier(self) -> &'static str {
        match self {
            Self::Iec61850Edition2 => "IEC 61850-7-4:2007A2",
            Self::FskRu61850_2017A => "RU61850:2017/A",
        }
    }
}

/// One logical-node class known to a versioned profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LogicalNodeClass {
    /// Four-character LN class name.
    pub name: &'static str,
    /// Owning standard/profile namespace.
    pub namespace: ModelNamespace,
}

/// IEC 61850-7-4:2010 Edition 2.0 logical-node classes, including `LLN0`.
///
/// The common logical-node base is not an instantiable four-character class and is therefore not
/// included. Domain-specific 7-410/7-420 catalogs remain separate future registries.
pub const IEC_61850_7_4_ED2_LOGICAL_NODE_CLASSES: &[LogicalNodeClass] = &ln_classes!(
    ModelNamespace::Iec61850Edition2;
    LLN0, LPHD, LCCH, LGOS, LSVS, LTIM, LTMS, LTRK,
    ANCR, ARCO, ARIS, ATCC, AVCO,
    CALH, CCGR, CILO, CPOW, CSWI, CSYN,
    FCNT, FCSD, FFIL, FLIM, FPID, FRMP, FSPT, FXOT, FXUT,
    GAPC, GGIO, GLOG, GSAL,
    IARC, IHMI, ISAF, ITCI, ITMI, ITPC,
    KFAN, KFIL, KPMP, KTNK, KVLV,
    MENV, MFLK, MHAI, MHAN, MHYD, MMDC, MMET, MMTN, MMTR, MMXN, MMXU, MSQI, MSTA,
    PDIF, PDIR, PDIS, PDOP, PDUP, PFRC, PHAR, PHIZ, PIOC, PMRI, PMSS, POPF, PPAM, PRTR, PSCH,
    PSDE, PTEF, PTHF, PTOC, PTOF, PTOV, PTRC, PTTR, PTUC, PTUF, PTUV, PUPF, PVOC, PVPH, PZSU,
    QFVR, QITR, QIUB, QVTR, QVUB, QVVR,
    RADR, RBDR, RBRF, RDIR, RDRE, RDRS, RFLO, RMXU, RPSB, RREC, RSYN,
    SARC, SCBR, SIMG, SIML, SLTC, SOPM, SPDC, SPTR, SSWI, STMP, SVBR,
    TANG, TAXD, TCTR, TDST, TFLW, TFRQ, TGSN, THUM, TLVL, TMGF, TMVM, TPOS, TPRS, TRTN, TSND,
    TTMP, TTNS, TVBR, TVTR, TWPH,
    XCBR, XSWI,
    YEFN, YLTC, YPSH, YPTR,
    ZAXN, ZBAT, ZBSH, ZCAB, ZCAP, ZCON, ZGEN, ZGIL, ZLIN, ZMOT, ZREA, ZRES, ZRRC
);

/// Corporate LN classes in STO 56947007-25.040.30.309-2020, Annex B with Amendment 1.
pub const FSK_STO_309_2020_LOGICAL_NODE_CLASSES: &[LogicalNodeClass] = &ln_classes!(
    ModelNamespace::FskRu61850_2017A;
    ABTS, ANSR, AREA, ASPF, CFPS, IDOR, IHND, ILED, ISTX, ISRX, PALC, PCRC, PDHF, PPHC, PSOF, PSPL, PZRC,
    RAGS, RDIS, RDSC, RRER, RTPC, RVTR, SCTR, SEEQ, SOCC, SVTR
);

macro_rules! ln_classes {
    ($namespace:expr; $($name:ident),+ $(,)?) => {
        [$(LogicalNodeClass { name: stringify!($name), namespace: $namespace }),+]
    };
}
use ln_classes;

/// IEC 61850-7-3:2010 Edition 2.0 common data class.
#[allow(
    missing_docs,
    reason = "variant names are the normative IEC CDC abbreviations returned by name()"
)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CommonDataClass {
    Sps,
    Dps,
    Ins,
    Ens,
    Act,
    Acd,
    Sec,
    Bcr,
    Hst,
    Vss,
    Mv,
    Cmv,
    Sav,
    Wye,
    Del,
    Seq,
    Hmv,
    Hwye,
    Hdel,
    Spc,
    Dpc,
    Inc,
    Enc,
    Bsc,
    Isc,
    Apc,
    Bac,
    Spg,
    Ing,
    Eng,
    Org,
    Tsg,
    Cug,
    Vsg,
    Asg,
    Curv,
    Csg,
    Dpl,
    Lpl,
    Csd,
    /// Visible string description introduced by STO 309-2020 Annex G.
    Vsd,
}

impl CommonDataClass {
    /// Canonical SCL CDC token.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Sps => "SPS",
            Self::Dps => "DPS",
            Self::Ins => "INS",
            Self::Ens => "ENS",
            Self::Act => "ACT",
            Self::Acd => "ACD",
            Self::Sec => "SEC",
            Self::Bcr => "BCR",
            Self::Hst => "HST",
            Self::Vss => "VSS",
            Self::Mv => "MV",
            Self::Cmv => "CMV",
            Self::Sav => "SAV",
            Self::Wye => "WYE",
            Self::Del => "DEL",
            Self::Seq => "SEQ",
            Self::Hmv => "HMV",
            Self::Hwye => "HWYE",
            Self::Hdel => "HDEL",
            Self::Spc => "SPC",
            Self::Dpc => "DPC",
            Self::Inc => "INC",
            Self::Enc => "ENC",
            Self::Bsc => "BSC",
            Self::Isc => "ISC",
            Self::Apc => "APC",
            Self::Bac => "BAC",
            Self::Spg => "SPG",
            Self::Ing => "ING",
            Self::Eng => "ENG",
            Self::Org => "ORG",
            Self::Tsg => "TSG",
            Self::Cug => "CUG",
            Self::Vsg => "VSG",
            Self::Asg => "ASG",
            Self::Curv => "CURVE",
            Self::Csg => "CSG",
            Self::Dpl => "DPL",
            Self::Lpl => "LPL",
            Self::Csd => "CSD",
            Self::Vsd => "VSD",
        }
    }

    /// Namespace which defines the CDC.
    #[must_use]
    pub const fn namespace(self) -> ModelNamespace {
        match self {
            Self::Vsd => ModelNamespace::FskRu61850_2017A,
            _ => ModelNamespace::Iec61850Edition2,
        }
    }
}

/// Complete IEC 61850-7-3:2010 Edition 2.0 CDC token set.
pub const IEC_61850_7_3_ED2_COMMON_DATA_CLASSES: &[CommonDataClass] = &[
    CommonDataClass::Sps,
    CommonDataClass::Dps,
    CommonDataClass::Ins,
    CommonDataClass::Ens,
    CommonDataClass::Act,
    CommonDataClass::Acd,
    CommonDataClass::Sec,
    CommonDataClass::Bcr,
    CommonDataClass::Hst,
    CommonDataClass::Vss,
    CommonDataClass::Mv,
    CommonDataClass::Cmv,
    CommonDataClass::Sav,
    CommonDataClass::Wye,
    CommonDataClass::Del,
    CommonDataClass::Seq,
    CommonDataClass::Hmv,
    CommonDataClass::Hwye,
    CommonDataClass::Hdel,
    CommonDataClass::Spc,
    CommonDataClass::Dpc,
    CommonDataClass::Inc,
    CommonDataClass::Enc,
    CommonDataClass::Bsc,
    CommonDataClass::Isc,
    CommonDataClass::Apc,
    CommonDataClass::Bac,
    CommonDataClass::Spg,
    CommonDataClass::Ing,
    CommonDataClass::Eng,
    CommonDataClass::Org,
    CommonDataClass::Tsg,
    CommonDataClass::Cug,
    CommonDataClass::Vsg,
    CommonDataClass::Asg,
    CommonDataClass::Curv,
    CommonDataClass::Csg,
    CommonDataClass::Dpl,
    CommonDataClass::Lpl,
    CommonDataClass::Csd,
];

/// IEC 61850-6:2009 SCL `bType` values.
pub const IEC_61850_6_2009_BASIC_TYPES: &[&str] = &[
    "BOOLEAN",
    "INT8",
    "INT16",
    "INT24",
    "INT32",
    "INT64",
    "INT128",
    "INT8U",
    "INT16U",
    "INT24U",
    "INT32U",
    "FLOAT32",
    "FLOAT64",
    "Enum",
    "Dbpos",
    "Tcmd",
    "Quality",
    "Timestamp",
    "VisString32",
    "VisString64",
    "VisString65",
    "VisString129",
    "VisString255",
    "Octet64",
    "Unicode255",
    "Struct",
    "EntryTime",
    "Check",
    "ObjRef",
    "Currency",
    "PhyComAddr",
    "TrgOps",
    "OptFlds",
    "SvOptFlds",
    "EntryID",
];

/// Explicit namespace declaration to read from a logical-node instance.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NamespaceField<'a> {
    /// NamPlt.ldNs of LLN0 in the selected node's logical device.
    LogicalDevice,
    /// NamPlt.lnNs in the selected logical node.
    LogicalNode,
    /// cdcNs of the named top-level data object.
    CommonDataClass(&'a str),
    /// dataNs of the named top-level data object.
    DataObject(&'a str),
}

fn device_lln0_index(
    model: &crate::instance_model::InstanceModel,
    node: &crate::instance_model::LogicalNodeInstance,
    device: &str,
) -> Result<usize, IndicationError> {
    indication::unique(
        model
            .logical_nodes
            .iter()
            .enumerate()
            .filter(|(_, candidate)| {
                candidate.name == "LLN0"
                    && candidate.ied_name == node.ied_name
                    && candidate.access_point_name == node.access_point_name
                    && candidate.logical_device_inst == device
            }),
    )
    .map(|(index, _)| index)
    .ok_or(IndicationError::LogicalNode)
}

/// Effective LLN0.GrRef setting and the local LD target when resolvable.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DeviceGroupReference<'a> {
    /// Original ObjRef spelling.
    pub reference: &'a str,
    /// LLN0 instance index for a local @LD reference.
    pub local_lln0: Option<usize>,
}

/// Inspect the owning LLN0's ungrouped GrRef.SP.setSrcRef from any LN instance.
/// Resolve a bare @LD instance name within the same IED and server access point.
/// Other ObjRef forms are returned verbatim.
///
/// # Errors
/// Invalid model path, incompatible ORG declaration, invalid value or unresolved local LD.
pub fn device_group_reference(
    model: &crate::instance_model::InstanceModel,
    node_index: usize,
) -> Result<InitialAttribute<DeviceGroupReference<'_>>, IndicationError> {
    let selected = instance_node_template(model, node_index)?;
    let (owner, template) = owning_device_template(model, node_index, selected)?;
    Ok(match read_group_reference(model, owner, template)? {
        InitialAttribute::Assigned(reference) => {
            let local_lln0 = local_group_device(reference)
                .map(|ld| device_lln0_index(model, &model.logical_nodes[owner], ld))
                .transpose()?;
            if let Some(index) = local_lln0 {
                lln0_template(model, index)?;
            }
            InitialAttribute::Assigned(DeviceGroupReference {
                reference,
                local_lln0,
            })
        }
        InitialAttribute::Absent => InitialAttribute::Absent,
        InitialAttribute::Unassigned => InitialAttribute::Unassigned,
    })
}

fn lln0_template(
    model: &crate::instance_model::InstanceModel,
    index: usize,
) -> Result<&crate::type_model::LogicalNodeType, IndicationError> {
    let template = instance_node_template(model, index)?;
    if template.class != "LLN0" {
        return Err(IndicationError::LogicalNode);
    }
    Ok(template)
}

fn read_group_reference<'a>(
    model: &'a crate::instance_model::InstanceModel,
    owner: usize,
    template: &crate::type_model::LogicalNodeType,
) -> Result<InitialAttribute<&'a str>, IndicationError> {
    use IndicationError as E;
    if !template.data_objects.iter().any(|d| d.name == "GrRef") {
        return Ok(InitialAttribute::Absent);
    }
    let ty = indication::selected_object_type(&model.types, template, "GrRef")?;
    if ty.cdc != "ORG" {
        return Err(E::ObjectType);
    }
    let field = indication::scalar_attribute(ty, "setSrcRef", "ObjRef", "SP")?
        .ok_or(E::Presence("setSrcRef"))?;
    let Some(reference) = calculation::effective_field(model, owner, "GrRef", "setSrcRef")? else {
        return Ok(InitialAttribute::Unassigned);
    };
    if !crate::type_model::validates_lexical_value(&model.types, field, reference) {
        return Err(E::Attribute("setSrcRef"));
    }
    Ok(InitialAttribute::Assigned(reference))
}

/// The local GrRef form uses the 2007B/B4/C5 tLDInst spelling.
fn local_group_device(reference: &str) -> Option<&str> {
    let ld = reference.strip_prefix('@')?;
    let (first, rest) = ld.as_bytes().split_first()?;
    (ld.len() <= 64
        && first.is_ascii_alphanumeric()
        && rest.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'_'))
    .then_some(ld)
}

/// Where traversal of locally resolvable GrRef declarations stopped.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeviceGroupChainEnd<'a> {
    /// The last LLN0 does not declare GrRef.
    Absent,
    /// The last LLN0 declares GrRef without an initial assignment.
    Unassigned,
    /// An assigned ObjRef outside the supported local @LD form.
    OtherReference(&'a str),
    /// LLN0 index reached for a second time, including a self-reference.
    Cycle(usize),
}

/// Ordered local LLN0 indices, including the starting device exactly once.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeviceGroupChain<'a> {
    /// Each visited LLN0 in traversal order, without a duplicate cycle entry.
    pub logical_nodes: alloc::vec::Vec<usize>,
    /// Declaration or cycle at the end of the path.
    pub end: DeviceGroupChainEnd<'a>,
}

impl DeviceGroupChain<'_> {
    /// Whether the starting device has a parent in a fully resolved local chain.
    /// A missing link alone does not establish root status.
    pub fn has_resolved_parent(&self) -> bool {
        self.logical_nodes.len() > 1
            && matches!(
                self.end,
                DeviceGroupChainEnd::Absent | DeviceGroupChainEnd::Unassigned
            )
    }
}

/// Follow local GrRef links beginning at the logical device of any LN instance.
///
/// # Errors
/// Invalid declaration, ambiguous owner or unresolved local reference at any hop.
pub fn device_group_chain(
    model: &crate::instance_model::InstanceModel,
    node_index: usize,
) -> Result<DeviceGroupChain<'_>, IndicationError> {
    walk_device_group_chain(model, node_index, &mut || Ok(()))
}

pub(crate) fn walk_device_group_chain<'a, E: From<IndicationError>>(
    model: &'a crate::instance_model::InstanceModel,
    node_index: usize,
    checkpoint: &mut dyn FnMut() -> Result<(), E>,
) -> Result<DeviceGroupChain<'a>, E> {
    checkpoint()?;
    let selected = instance_node_template(model, node_index)?;
    let (mut owner, mut template) = owning_device_template(model, node_index, selected)?;
    let mut logical_nodes = alloc::vec::Vec::new();
    let mut visited = alloc::collections::BTreeSet::new();
    let mut devices = None;
    let end = loop {
        checkpoint()?;
        visited.insert(owner);
        logical_nodes.push(owner);
        match read_group_reference(model, owner, template)? {
            InitialAttribute::Absent => break DeviceGroupChainEnd::Absent,
            InitialAttribute::Unassigned => break DeviceGroupChainEnd::Unassigned,
            InitialAttribute::Assigned(reference) => match local_group_device(reference) {
                Some(target) => {
                    if devices.is_none() {
                        devices = Some(group_device_index(model, owner, checkpoint)?);
                    }
                    let (next, runtime_type) = devices
                        .as_ref()
                        .and_then(|index| index.get(target))
                        .and_then(|&(instance, runtime)| instance.zip(runtime))
                        .ok_or(IndicationError::LogicalNode)?;
                    if visited.contains(&next) {
                        break DeviceGroupChainEnd::Cycle(next);
                    }
                    if model.logical_nodes[next].type_id != runtime_type {
                        return Err(IndicationError::LogicalNode.into());
                    }
                    template = indication::selected_node_type(&model.types, runtime_type)?;
                    if template.class != "LLN0" {
                        return Err(IndicationError::LogicalNode.into());
                    }
                    owner = next;
                }
                None => break DeviceGroupChainEnd::OtherReference(reference),
            },
        }
    };
    Ok(DeviceGroupChain { logical_nodes, end })
}

// Each side is resolved independently. An ambiguous device stays in the index
// with a missing side and only fails a traversal that actually reaches it.
type GroupDevices<'a> = alloc::collections::BTreeMap<&'a str, (Option<usize>, Option<&'a str>)>;

fn group_device_index<'a, E: From<IndicationError>>(
    model: &'a crate::instance_model::InstanceModel,
    owner: usize,
    checkpoint: &mut dyn FnMut() -> Result<(), E>,
) -> Result<GroupDevices<'a>, E> {
    use alloc::collections::btree_map::Entry;
    let start = &model.logical_nodes[owner];
    let mut index = GroupDevices::new();
    for (i, node) in model.logical_nodes.iter().enumerate() {
        checkpoint()?;
        if node.name == "LLN0"
            && node.ied_name == start.ied_name
            && node.access_point_name == start.access_point_name
        {
            match index.entry(&node.logical_device_inst) {
                Entry::Vacant(entry) => {
                    entry.insert((Some(i), None));
                }
                Entry::Occupied(mut entry) => entry.get_mut().0 = None,
            }
        }
    }
    let ied = indication::unique(
        model
            .runtime
            .ieds
            .iter()
            .filter(|ied| ied.name == start.ied_name),
    )
    .ok_or(IndicationError::LogicalNode)?;
    let ap = indication::unique(
        ied.access_points
            .iter()
            .filter(|ap| ap.name == start.access_point_name),
    )
    .ok_or(IndicationError::LogicalNode)?;
    let mut seen = alloc::collections::BTreeSet::new();
    for device in &ap.logical_devices {
        checkpoint()?;
        let Some(entry) = index.get_mut(device.inst.as_str()) else {
            continue;
        };
        if !seen.insert(device.inst.as_str()) {
            entry.1 = None;
            continue;
        }
        for node in &device.logical_nodes {
            checkpoint()?;
            if node.matches_instance_name("LLN0") {
                if entry.1.is_some()
                    || node.kind != crate::runtime::LogicalNodeKind::Ln0
                    || node.class != "LLN0"
                {
                    entry.1 = None;
                    break;
                }
                entry.1 = Some(node.ln_type.as_str());
            }
        }
    }
    Ok(index)
}

/// Read the explicit EX namespace string for a selected instance. An ungrouped
/// instance assignment overrides its DA default. An absent field, unassigned
/// value or absent nameplate yields None. No namespace is inferred from a token.
///
/// # Errors
/// Unknown instance or named object, ambiguous declaration, or invalid field type or value.
pub fn instance_namespace<'a>(
    model: &'a crate::instance_model::InstanceModel,
    node_index: usize,
    field: NamespaceField<'_>,
) -> Result<Option<&'a str>, IndicationError> {
    let selected = instance_node_template(model, node_index)?;
    if field == NamespaceField::LogicalDevice {
        let (index, template) = owning_device_template(model, node_index, selected)?;
        return read_namespace_field(model, index, template, field);
    }
    read_namespace_field(model, node_index, selected, field)
}

/// Effective EX namespace declarations for an LN and its owning logical device.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InstanceNamespaces<'a> {
    /// NamPlt.lnNs of the selected logical node.
    pub logical_node: Option<&'a str>,
    /// NamPlt.ldNs of the owning LLN0.
    pub logical_device: Option<&'a str>,
}

/// Resolve both namespace owners in one query, preserving individually absent values.
///
/// # Errors
/// Invalid or ambiguous node, device owner, template or namespace declaration.
pub fn instance_namespaces(
    model: &crate::instance_model::InstanceModel,
    node_index: usize,
) -> Result<InstanceNamespaces<'_>, IndicationError> {
    let selected = instance_node_template(model, node_index)?;
    let logical_node =
        read_namespace_field(model, node_index, selected, NamespaceField::LogicalNode)?;
    let (index, template) = owning_device_template(model, node_index, selected)?;
    let logical_device =
        read_namespace_field(model, index, template, NamespaceField::LogicalDevice)?;
    Ok(InstanceNamespaces {
        logical_node,
        logical_device,
    })
}

fn instance_node_template(
    model: &crate::instance_model::InstanceModel,
    index: usize,
) -> Result<&crate::type_model::LogicalNodeType, IndicationError> {
    let runtime = crate::instance_model::resolve_runtime_node(model, index, &mut || false)
        .map_err(|_| IndicationError::LogicalNode)?;
    let template = indication::selected_node_type(&model.types, &runtime.ln_type)?;
    if template.class != runtime.class
        || (runtime.class == "LLN0") != (runtime.kind == crate::runtime::LogicalNodeKind::Ln0)
    {
        return Err(IndicationError::LogicalNode);
    }
    Ok(template)
}

fn owning_device_template<'a>(
    model: &'a crate::instance_model::InstanceModel,
    index: usize,
    selected: &'a crate::type_model::LogicalNodeType,
) -> Result<(usize, &'a crate::type_model::LogicalNodeType), IndicationError> {
    let node = &model.logical_nodes[index];
    let owner = device_lln0_index(model, node, &node.logical_device_inst)?;
    let template = if owner == index {
        if selected.class != "LLN0" {
            return Err(IndicationError::LogicalNode);
        }
        selected
    } else {
        lln0_template(model, owner)?
    };
    Ok((owner, template))
}

fn read_namespace_field<'a>(
    model: &'a crate::instance_model::InstanceModel,
    owner_index: usize,
    ln: &crate::type_model::LogicalNodeType,
    field: NamespaceField<'_>,
) -> Result<Option<&'a str>, IndicationError> {
    use IndicationError as E;
    let nameplate = matches!(
        field,
        NamespaceField::LogicalDevice | NamespaceField::LogicalNode
    );
    let (object, name) = match field {
        NamespaceField::LogicalDevice => ("NamPlt", "ldNs"),
        NamespaceField::LogicalNode => ("NamPlt", "lnNs"),
        NamespaceField::CommonDataClass(object) => (object, "cdcNs"),
        NamespaceField::DataObject(object) => (object, "dataNs"),
    };
    let mut declarations = ln.data_objects.iter().filter(|o| o.name == object);
    let Some(decl) = declarations.next() else {
        return if nameplate { Ok(None) } else { Err(E::Object) };
    };
    if declarations.next().is_some() {
        return Err(E::Object);
    }
    let ty = indication::unique(
        model
            .types
            .data_object_types
            .iter()
            .filter(|ty| ty.id == decl.type_id),
    )
    .ok_or(E::ObjectType)?;
    if nameplate && ty.cdc != "LPL" {
        return Err(E::ObjectType);
    }
    let Some(attr) = indication::scalar_attribute(ty, name, "VisString255", "EX")? else {
        return Ok(None);
    };
    let value = calculation::effective_field(model, owner_index, object, name)?;
    if value.is_some_and(|v| !crate::type_model::validates_lexical_value(&model.types, attr, v)) {
        return Err(E::Attribute(name));
    }
    Ok(value)
}

/// Finds an exact four-character logical-node class in the IEC base catalog and optional FSK
/// extension. Corporate entries never replace base entries.
#[must_use]
pub fn find_logical_node_class(name: &str, include_fsk: bool) -> Option<LogicalNodeClass> {
    IEC_61850_7_4_ED2_LOGICAL_NODE_CLASSES
        .iter()
        .chain(
            include_fsk
                .then_some(FSK_STO_309_2020_LOGICAL_NODE_CLASSES)
                .into_iter()
                .flatten(),
        )
        .copied()
        .find(|class| class.name == name)
}

/// Find an exact CDC token in the Edition 2 catalog, optionally extended by STO 309.
#[must_use]
pub fn find_common_data_class(name: &str, include_fsk: bool) -> Option<CommonDataClass> {
    IEC_61850_7_3_ED2_COMMON_DATA_CLASSES
        .iter()
        .copied()
        .chain(include_fsk.then_some(CommonDataClass::Vsd))
        .find(|cdc| cdc.name() == name)
}

/// A type declaration outside the selected Edition 2 / STO token catalog.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TypeCatalogViolation<'a> {
    /// LNodeType whose lnClass is outside the catalog.
    LogicalNode(&'a crate::type_model::LogicalNodeType),
    /// DOType whose cdc is outside the catalog.
    DataObject(&'a crate::type_model::DataObjectType),
}

/// An explicit namespace that differs from the STO catalog identifier or is unassigned.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StoNamespaceDifference<'a> {
    /// LN nameplate or top-level object's CDC namespace.
    pub field: NamespaceField<'a>,
    /// Exact effective value, or None for an absent or unassigned field.
    pub actual: Option<&'a str>,
}

/// Compare a selected instance's explicit namespaces with the STO catalog.
/// Checks lnNs for STO logical-node classes and cdcNs for top-level VSD objects
/// regardless of the owning LN class. Object dataNs is independent.
/// Returns differences in declaration order with the LN first. A missing
/// assignment is reported for review without inferring a namespace.
///
/// # Errors
/// Unknown or ambiguous declarations, or an invalid checked namespace field.
pub fn sto_namespace_differences(
    model: &crate::instance_model::InstanceModel,
    node_index: usize,
) -> Result<Vec<StoNamespaceDifference<'_>>, IndicationError> {
    let node = model
        .logical_nodes
        .get(node_index)
        .ok_or(IndicationError::LogicalNode)?;
    let template = indication::unique(
        model
            .types
            .logical_node_types
            .iter()
            .filter(|t| t.id == node.type_id),
    )
    .ok_or(IndicationError::LogicalNode)?;
    let namespace = ModelNamespace::FskRu61850_2017A;
    let mut differences = Vec::new();
    let mut compare = |field| -> Result<(), IndicationError> {
        let actual = instance_namespace(model, node_index, field)?;
        if actual != Some(namespace.identifier()) {
            differences.push(StoNamespaceDifference { field, actual });
        }
        Ok(())
    };
    if find_logical_node_class(&template.class, true)
        .is_some_and(|class| class.namespace == namespace)
    {
        compare(NamespaceField::LogicalNode)?;
    }
    for object in &template.data_objects {
        let ty = indication::unique(
            model
                .types
                .data_object_types
                .iter()
                .filter(|ty| ty.id == object.type_id),
        )
        .ok_or(IndicationError::ObjectType)?;
        if find_common_data_class(&ty.cdc, true).is_some_and(|cdc| cdc.namespace() == namespace) {
            compare(NamespaceField::CommonDataClass(&object.name))?;
        }
    }
    Ok(differences)
}

/// Check LN class and CDC tokens in all type templates, including unused types.
/// Results borrow the offending declarations, with LN types first and DO types
/// second, in their respective declaration orders. This checks catalog membership
/// only. Domain-specific and vendor profiles can supply additional classes.
pub fn type_catalog_violations(
    types: &crate::type_model::TypeModel,
    include_fsk: bool,
) -> impl Iterator<Item = TypeCatalogViolation<'_>> {
    let nodes = types
        .logical_node_types
        .iter()
        .filter(move |ty| find_logical_node_class(&ty.class, include_fsk).is_none())
        .map(TypeCatalogViolation::LogicalNode);
    let objects = types
        .data_object_types
        .iter()
        .filter(move |ty| find_common_data_class(&ty.cdc, include_fsk).is_none())
        .map(TypeCatalogViolation::DataObject);
    nodes.chain(objects)
}

/// Validates the lexical composition of an IEC logical-node instance name.
///
/// `LLN0` is the only zero logical-node spelling. Other names consist of an optional ASCII
/// alphanumeric prefix, a catalog class, and an optional decimal instance number.
#[must_use]
pub fn is_valid_logical_node_name(name: &str, include_fsk: bool) -> bool {
    if name == "LLN0" {
        return true;
    }
    if !name.is_ascii() || !name.bytes().all(|byte| byte.is_ascii_alphanumeric()) {
        return false;
    }
    (0..=name.len().saturating_sub(4)).any(|offset| {
        let Some(class_name) = name.get(offset..offset + 4) else {
            return false;
        };
        let prefix = &name[..offset];
        let instance = &name[offset + 4..];
        !prefix
            .bytes()
            .next()
            .is_some_and(|byte| byte.is_ascii_digit())
            && (instance.is_empty() || instance.bytes().all(|byte| byte.is_ascii_digit()))
            && class_name != "LLN0"
            && find_logical_node_class(class_name, include_fsk).is_some()
    })
}

/// One class violation found in an owned SCL runtime hierarchy.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LogicalNodeClassViolation {
    /// IED containing the violation.
    pub ied_name: String,
    /// Access point containing the violation.
    pub access_point_name: String,
    /// Logical-device instance, absent for a client logical node below the access point.
    pub logical_device_inst: Option<String>,
    /// Rejected `lnClass` value.
    pub logical_node_class: String,
}

/// Validates every server and client logical-node class in an owned SCL hierarchy.
///
/// The corporate profile is an explicit opt-in. It extends the IEC catalog but cannot replace or
/// redefine a standard class.
#[must_use]
pub fn validate_runtime_logical_node_classes(
    runtime: &crate::runtime::RuntimeModel,
    include_fsk: bool,
) -> Vec<LogicalNodeClassViolation> {
    let mut violations = Vec::new();
    for ied in &runtime.ieds {
        for access_point in &ied.access_points {
            for node in &access_point.client_logical_nodes {
                push_violation(
                    &mut violations,
                    ied,
                    access_point,
                    None,
                    &node.class,
                    include_fsk,
                );
            }
            for device in &access_point.logical_devices {
                for node in &device.logical_nodes {
                    push_violation(
                        &mut violations,
                        ied,
                        access_point,
                        Some(&device.inst),
                        &node.class,
                        include_fsk,
                    );
                }
            }
        }
    }
    violations
}

fn push_violation(
    violations: &mut Vec<LogicalNodeClassViolation>,
    ied: &crate::runtime::RuntimeIed,
    access_point: &crate::runtime::RuntimeAccessPoint,
    logical_device_inst: Option<&str>,
    class: &str,
    include_fsk: bool,
) {
    if find_logical_node_class(class, include_fsk).is_none() {
        violations.push(LogicalNodeClassViolation {
            ied_name: ied.name.clone(),
            access_point_name: access_point.name.clone(),
            logical_device_inst: logical_device_inst.map(str::to_owned),
            logical_node_class: class.to_owned(),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::DocumentKind;
    use crate::runtime::{RuntimeLimits, generate};
    use crate::version::{CompatibilityPolicy, SclEdition};

    #[test]
    fn catalogs_are_unique_and_version_separated() {
        assert_eq!(IEC_61850_7_4_ED2_LOGICAL_NODE_CLASSES.len(), 153);
        assert_eq!(IEC_61850_7_3_ED2_COMMON_DATA_CLASSES.len(), 40);
        assert_eq!(FSK_STO_309_2020_LOGICAL_NODE_CLASSES.len(), 27);
        for (index, class) in IEC_61850_7_4_ED2_LOGICAL_NODE_CLASSES.iter().enumerate() {
            assert_eq!(class.name.len(), 4);
            assert!(
                !IEC_61850_7_4_ED2_LOGICAL_NODE_CLASSES[..index]
                    .iter()
                    .any(|prior| prior.name == class.name)
            );
        }
        assert!(find_logical_node_class("ABTS", false).is_none());
        assert_eq!(
            find_logical_node_class("ABTS", true).map(|entry| entry.namespace),
            Some(ModelNamespace::FskRu61850_2017A)
        );
    }

    #[test]
    fn validates_standard_and_corporate_instance_names() {
        assert!(is_valid_logical_node_name("LLN0", false));
        assert!(!is_valid_logical_node_name("LLN01", true));
        assert!(!is_valid_logical_node_name("ALLN0", false));
        assert!(is_valid_logical_node_name("XCBR1", false));
        assert!(is_valid_logical_node_name("QA1XCBR12", false));
        assert!(!is_valid_logical_node_name("ABTS1", false));
        assert!(is_valid_logical_node_name("ABTS1", true));
        assert!(!is_valid_logical_node_name("1XCBR1", false));
        assert!(!is_valid_logical_node_name("XCBR-1", false));
    }

    #[test]
    fn type_catalog_preserves_declarations_and_separates_sto_from_other_extensions() {
        let source = include_str!("../tests/fixtures/v1/ed2_1.cid").replace(
            "</DataTypeTemplates>",
            r#"<LNodeType id="extension" lnClass="ABTS"/><DOType id="desc" cdc="VSD"/>
            <DOType id="turbine" cdc="STV"/></DataTypeTemplates>"#,
        );
        let types = crate::type_model::generate(
            source.as_bytes(),
            DocumentKind::Cid,
            CompatibilityPolicy::Exact(SclEdition::Edition2_1),
            Default::default(),
        )
        .unwrap();
        let node = TypeCatalogViolation::LogicalNode(&types.logical_node_types[1]);
        let vsd = TypeCatalogViolation::DataObject(&types.data_object_types[1]);
        let stv = TypeCatalogViolation::DataObject(&types.data_object_types[2]);
        assert!(type_catalog_violations(&types, false).eq([node, vsd, stv]));
        assert!(type_catalog_violations(&types, true).eq([stv]));
        for &cdc in IEC_61850_7_3_ED2_COMMON_DATA_CLASSES {
            assert_eq!(find_common_data_class(cdc.name(), false), Some(cdc));
        }
        assert_eq!(
            find_common_data_class("VSD", true).unwrap().namespace(),
            ModelNamespace::FskRu61850_2017A
        );
    }

    #[test]
    fn corporate_runtime_validation_is_explicitly_opt_in() {
        let input = br#"<SCL xmlns="http://www.iec.ch/61850/2003/SCL" version="2007" revision="A"><Header id="fsk"/><IED name="IED1"><AccessPoint name="AP1"><Server><LDevice inst="LD0"><LN0 lnClass="LLN0" inst="" lnType="T0"/><LN lnClass="ABTS" inst="1" lnType="T1"/></LDevice></Server></AccessPoint></IED><DataTypeTemplates><LNodeType id="T0" lnClass="LLN0"/><LNodeType id="T1" lnClass="ABTS"/></DataTypeTemplates></SCL>"#;
        let runtime = generate(
            input,
            DocumentKind::Icd,
            CompatibilityPolicy::Exact(SclEdition::Edition2_0),
            RuntimeLimits::default(),
        )
        .expect("runtime");
        assert_eq!(
            validate_runtime_logical_node_classes(&runtime, false).len(),
            1
        );
        assert_eq!(
            validate_runtime_logical_node_classes(&runtime, true),
            [] as [LogicalNodeClassViolation; 0]
        );
    }
}
