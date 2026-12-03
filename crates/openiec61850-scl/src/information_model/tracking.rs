//! Engineering projections of LTRK service tracking objects.
use super::indication::{
    IndicationError, scalar_attribute, scalar_in_fc, select, selected_node_type,
    selected_object_type,
};
use crate::instance_model::InstanceModel;

/// Model-declared catalogs and effective initial values of a service tracking object.
#[derive(Debug, PartialEq)]
pub struct TrackingCatalogs<'a> {
    /// SR.serviceType of the tracked service.
    pub service_type: super::EnumSettingCatalog<'a>,
    /// SR.errorCode of the tracked service.
    pub error_code: super::EnumSettingCatalog<'a>,
}

/// Inspect the two common enumerations on LTRK tracking objects.
///
/// # Errors
/// Invalid LTRK selector, unsupported tracking CDC, missing or malformed SR field or catalog.
pub fn tracking_catalogs<'a>(
    model: &'a crate::instance_model::InstanceModel,
    node_index: usize,
    object: &str,
) -> Result<TrackingCatalogs<'a>, IndicationError> {
    let ty = tracking_type(model, node_index, object)?;
    tracking_enum_fields(model, node_index, object, ty)
}

fn tracking_type<'a>(
    model: &'a crate::instance_model::InstanceModel,
    node_index: usize,
    object: &str,
) -> Result<&'a crate::type_model::DataObjectType, IndicationError> {
    let node = model
        .logical_nodes
        .get(node_index)
        .ok_or(IndicationError::LogicalNode)?;
    let template = selected_node_type(&model.types, &node.type_id)?;
    if template.class != "LTRK" {
        return Err(IndicationError::LogicalNode);
    }
    let ty = selected_object_type(&model.types, template, object)?;
    if !matches!(
        ty.cdc.as_str(),
        "CTS" | "UTS" | "BTS" | "GTS" | "STS" | "LTS"
    ) {
        return Err(IndicationError::ObjectType);
    }
    Ok(ty)
}

fn tracking_enum_fields<'a>(
    model: &'a crate::instance_model::InstanceModel,
    node_index: usize,
    object: &str,
    ty: &crate::type_model::DataObjectType,
) -> Result<TrackingCatalogs<'a>, IndicationError> {
    let read =
        |field| super::calculation::read_enum_field(model, node_index, object, ty, field, "SR");
    Ok(TrackingCatalogs {
        service_type: read("serviceType")?,
        error_code: read("errorCode")?,
    })
}

/// Effective initial values of the common LTRK service tracking fields.
#[derive(Debug, PartialEq)]
pub struct InitialTrackedService<'a> {
    /// SR.objRef after SCL token normalization.
    pub object_reference: Option<&'a str>,
    /// SR.originatorID decoded from Octet64.
    pub originator_id: Option<alloc::vec::Vec<u8>>,
    /// SR.t encoded as IEC UTC time octets.
    pub timestamp: Option<[u8; 8]>,
    /// SR.serviceType and SR.errorCode.
    pub catalogs: TrackingCatalogs<'a>,
}

/// Read a tracking object's common SR fields and model-defined service and error catalogs.
///
/// # Errors
/// Unsupported LTRK object, missing or malformed declaration, catalog or assigned value.
pub fn initial_tracked_service<'a>(
    model: &'a crate::instance_model::InstanceModel,
    node_index: usize,
    object: &str,
) -> Result<InitialTrackedService<'a>, IndicationError> {
    let ty = tracking_type(model, node_index, object)?;
    let read = |field, basic| {
        let attr =
            scalar_attribute(ty, field, basic, "SR")?.ok_or(IndicationError::Presence(field))?;
        Ok::<_, IndicationError>((
            attr,
            super::calculation::effective_field(model, node_index, object, field)?,
        ))
    };
    let (reference, value) = read("objRef", "ObjRef")?;
    let object_reference = value
        .map(|v| {
            crate::type_model::validates_lexical_value(&model.types, reference, v)
                .then(|| crate::lexical::normalize_value("ObjRef", v))
                .ok_or(IndicationError::Attribute("objRef"))
        })
        .transpose()?;
    let originator_id = read("originatorID", "Octet64")?
        .1
        .map(|v| {
            crate::lexical::decode_octet64(v).ok_or(IndicationError::Attribute("originatorID"))
        })
        .transpose()?;
    let timestamp = read("t", "Timestamp")?
        .1
        .map(|v| crate::lexical::decode_timestamp(v).ok_or(IndicationError::Attribute("t")))
        .transpose()?;
    Ok(InitialTrackedService {
        object_reference,
        originator_id,
        timestamp,
        catalogs: tracking_enum_fields(model, node_index, object, ty)?,
    })
}

/// Initial CTS command value, retaining the declared representation when unassigned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrackedCommandValue<'a> {
    /// BOOLEAN command.
    Boolean(Option<bool>),
    /// INT32 command.
    Integer(Option<i32>),
    /// Tcmd command, normalized to two bits in SCL order.
    TapCommand(Option<&'a str>),
}

/// Read the effective SR.ctlVal from a CTS object using its own declaration.
///
/// # Errors
/// Invalid selector, missing or unsupported scalar declaration or invalid value.
pub fn tracked_command_value<'a>(
    model: &'a crate::instance_model::InstanceModel,
    node_index: usize,
    object: &str,
) -> Result<TrackedCommandValue<'a>, IndicationError> {
    let node = model
        .logical_nodes
        .get(node_index)
        .ok_or(IndicationError::LogicalNode)?;
    let ty = select(&model.types, &node.type_id, &["LTRK"], object, "CTS")?;
    let field = scalar_in_fc(ty, "ctlVal", "SR")?.ok_or(IndicationError::Presence("ctlVal"))?;
    let value = super::calculation::effective_field(model, node_index, object, "ctlVal")?;
    let invalid = IndicationError::Attribute("ctlVal");
    match field.basic_type.as_str() {
        "BOOLEAN" => Ok(TrackedCommandValue::Boolean(
            value
                .map(|v| crate::lexical::xml_boolean(v).ok_or(invalid))
                .transpose()?,
        )),
        "INT32" => Ok(TrackedCommandValue::Integer(
            value
                .map(|v| {
                    crate::lexical::normalize_value("INT32", v)
                        .parse()
                        .map_err(|_| invalid)
                })
                .transpose()?,
        )),
        "Tcmd" => Ok(TrackedCommandValue::TapCommand(
            value
                .map(|v| crate::lexical::bit_string_digits("Tcmd", v).ok_or(invalid))
                .transpose()?,
        )),
        _ => Err(invalid),
    }
}

/// Read an enumerated CTS command using the catalog declared on SR.ctlVal.
///
/// # Errors
/// Wrong LN or CDC, invalid declaration, ambiguous catalog or unknown assignment.
pub fn tracked_command_enum<'a>(
    model: &'a InstanceModel,
    node_index: usize,
    object: &str,
) -> Result<super::EnumSettingCatalog<'a>, IndicationError> {
    let node = model
        .logical_nodes
        .get(node_index)
        .ok_or(IndicationError::LogicalNode)?;
    let ty = select(&model.types, &node.type_id, &["LTRK"], object, "CTS")?;
    super::calculation::read_enum_field(model, node_index, object, ty, "ctlVal", "SR")
}

/// Resolve the integer and floating-point components of an analogue CTS command.
/// Each component retains its own instance override or template assignment.
///
/// # Errors
/// Wrong LN or CDC, invalid SR.ctlVal structure, component declaration or value.
pub fn tracked_command_analogue(
    model: &InstanceModel,
    node_index: usize,
    object: &str,
) -> Result<super::MeasurementAnalogueValue, IndicationError> {
    let node = model
        .logical_nodes
        .get(node_index)
        .ok_or(IndicationError::LogicalNode)?;
    let ty = select(&model.types, &node.type_id, &["LTRK"], object, "CTS")?;
    let field = scalar_attribute(ty, "ctlVal", "Struct", "SR")?
        .ok_or(IndicationError::Presence("ctlVal"))?;
    super::calculation::read_analogue_value(model, node_index, object, "ctlVal", field, None)
}

/// Initial SR command metadata and response cause from a CTS declaration.
#[derive(Debug, PartialEq)]
pub struct TrackedCommandResponse<'a> {
    /// SR.ctlNum.
    pub control_number: Option<u8>,
    /// SR.T as IEC UTC time octets.
    pub command_time: Option<[u8; 8]>,
    /// SR.Test.
    pub test: Option<bool>,
    /// SR.Check in SCL bit order.
    pub check_bits: Option<&'a str>,
    /// Model-declared SR.respAddCause catalog and effective selection.
    pub additional_cause: super::EnumSettingCatalog<'a>,
}

/// Read the command metadata and additional response cause of an LTRK CTS object.
/// Each field takes its instance assignment or template default independently.
///
/// # Errors
/// Invalid selector, missing or malformed SR declaration, catalog or assignment.
pub fn tracked_command_response<'a>(
    model: &'a crate::instance_model::InstanceModel,
    node_index: usize,
    object: &str,
) -> Result<TrackedCommandResponse<'a>, IndicationError> {
    let node = model
        .logical_nodes
        .get(node_index)
        .ok_or(IndicationError::LogicalNode)?;
    let ty = select(&model.types, &node.type_id, &["LTRK"], object, "CTS")?;
    let read = |field, basic| {
        scalar_attribute(ty, field, basic, "SR")?.ok_or(IndicationError::Presence(field))?;
        super::calculation::effective_field(model, node_index, object, field)
    };
    Ok(TrackedCommandResponse {
        control_number: read("ctlNum", "INT8U")?
            .map(|v| {
                crate::lexical::normalize_value("INT8U", v)
                    .parse()
                    .map_err(|_| IndicationError::Attribute("ctlNum"))
            })
            .transpose()?,
        command_time: read("T", "Timestamp")?
            .map(|v| crate::lexical::decode_timestamp(v).ok_or(IndicationError::Attribute("T")))
            .transpose()?,
        test: read("Test", "BOOLEAN")?
            .map(|v| crate::lexical::xml_boolean(v).ok_or(IndicationError::Attribute("Test")))
            .transpose()?,
        check_bits: read("Check", "Check")?
            .map(|v| {
                crate::lexical::bit_string_digits("Check", v)
                    .ok_or(IndicationError::Attribute("Check"))
            })
            .transpose()?,
        additional_cause: super::calculation::read_enum_field(
            model,
            node_index,
            object,
            ty,
            "respAddCause",
            "SR",
        )?,
    })
}

/// Mode-specific fields in the upstream UTS and BTS tracking profiles.
#[derive(Debug, PartialEq, Eq)]
pub enum TrackedReportMode {
    /// UTS reservation and eight-bit sequence number.
    Unbuffered {
        /// SR.resv.
        reserved: Option<bool>,
        /// SR.sqNum.
        sequence_number: Option<u8>,
    },
    /// BTS buffer management and sixteen-bit sequence number.
    Buffered {
        /// SR.sqNum.
        sequence_number: Option<u16>,
        /// SR.purgeBuf.
        purge_buffer: Option<bool>,
        /// SR.entryID.
        entry_id: Option<[u8; 8]>,
        /// SR.timeOfEntry in six-octet MMS binary time format.
        time_of_entry: Option<[u8; 6]>,
        /// SR.resvTms.
        reservation_time: Option<i16>,
    },
}

/// Initial reporting parameters from the selected LTRK tracking object.
#[derive(Debug, PartialEq, Eq)]
pub struct TrackedReport<'a> {
    /// SR.rptID.
    pub report_id: Option<&'a str>,
    /// SR.rptEna.
    pub enabled: Option<bool>,
    /// SR.datSet.
    pub data_set: Option<&'a str>,
    /// SR.confRev.
    pub configuration_revision: Option<u32>,
    /// SR.optFlds in SCL bit order.
    pub optional_fields: Option<&'a str>,
    /// SR.bufTm.
    pub buffer_time: Option<u32>,
    /// SR.trgOps in SCL bit order.
    pub trigger_options: Option<&'a str>,
    /// SR.intgPd.
    pub integrity_period: Option<u32>,
    /// SR.gi.
    pub general_interrogation: Option<bool>,
    /// Fields specific to the selected report CDC.
    pub mode: TrackedReportMode,
}

/// Read effective initial SR parameters for an LTRK UTS or BTS object.
///
/// # Errors
/// Invalid selector, missing or malformed profiled declaration, or invalid assignment.
pub fn tracked_report<'a>(
    model: &'a crate::instance_model::InstanceModel,
    node_index: usize,
    object: &str,
) -> Result<TrackedReport<'a>, IndicationError> {
    let ty = tracking_type(model, node_index, object)?;
    let fields = TrackingFields {
        model,
        node_index,
        object,
        ty,
    };
    let mode = match ty.cdc.as_str() {
        "UTS" => TrackedReportMode::Unbuffered {
            reserved: fields.boolean("resv")?,
            sequence_number: fields.number("sqNum", "INT8U")?,
        },
        "BTS" => TrackedReportMode::Buffered {
            sequence_number: fields.number("sqNum", "INT16U")?,
            purge_buffer: fields.boolean("purgeBuf")?,
            entry_id: fields
                .read("entryID", "EntryID")?
                .and_then(crate::lexical::decode_entry_id),
            time_of_entry: fields
                .read("timeOfEntry", "EntryTime")?
                .and_then(crate::lexical::decode_entry_time),
            reservation_time: fields.number("resvTms", "INT16")?,
        },
        _ => return Err(IndicationError::ObjectType),
    };
    Ok(TrackedReport {
        report_id: fields.read("rptID", "VisString129")?,
        enabled: fields.boolean("rptEna")?,
        data_set: fields.read("datSet", "ObjRef")?,
        configuration_revision: fields.number("confRev", "INT32U")?,
        optional_fields: fields.read("optFlds", "OptFlds")?,
        buffer_time: fields.number("bufTm", "INT32U")?,
        trigger_options: fields.read("trgOps", "TrgOps")?,
        integrity_period: fields.number("intgPd", "INT32U")?,
        general_interrogation: fields.boolean("gi")?,
        mode,
    })
}

struct TrackingFields<'a, 's> {
    model: &'a crate::instance_model::InstanceModel,
    node_index: usize,
    object: &'s str,
    ty: &'a crate::type_model::DataObjectType,
}

impl<'a> TrackingFields<'a, '_> {
    fn read(&self, field: &'static str, basic: &str) -> Result<Option<&'a str>, IndicationError> {
        let attr = scalar_attribute(self.ty, field, basic, "SR")?
            .ok_or(IndicationError::Presence(field))?;
        super::calculation::effective_field(self.model, self.node_index, self.object, field)?
            .map(|v| {
                crate::type_model::validates_lexical_value(&self.model.types, attr, v)
                    .then(|| crate::lexical::normalize_value(basic, v))
                    .ok_or(IndicationError::Attribute(field))
            })
            .transpose()
    }

    fn boolean(&self, field: &'static str) -> Result<Option<bool>, IndicationError> {
        Ok(self
            .read(field, "BOOLEAN")?
            .and_then(crate::lexical::xml_boolean))
    }

    fn number<T: core::str::FromStr>(
        &self,
        field: &'static str,
        basic: &str,
    ) -> Result<Option<T>, IndicationError> {
        self.read(field, basic)?
            .map(str::parse)
            .transpose()
            .map_err(|_| IndicationError::Attribute(field))
    }
}

/// Effective initial SR fields of an LTRK LTS log-control tracker.
#[derive(Debug, PartialEq, Eq)]
pub struct TrackedLog<'a> {
    /// SR.logEna.
    pub enabled: Option<bool>,
    /// SR.datSet.
    pub data_set: Option<&'a str>,
    /// SR.bufTm.
    pub buffer_time: Option<u32>,
    /// SR.trgOps in SCL bit order.
    pub trigger_options: Option<&'a str>,
    /// SR.intgPd.
    pub integrity_period: Option<u32>,
    /// SR.logRef.
    pub log_reference: Option<&'a str>,
}

/// Read the initial log-control parameters declared on an LTRK LTS object.
///
/// # Errors
/// Invalid selector, missing or malformed SR declaration or invalid assignment.
pub fn tracked_log<'a>(
    model: &'a crate::instance_model::InstanceModel,
    node_index: usize,
    object: &str,
) -> Result<TrackedLog<'a>, IndicationError> {
    let ty = tracking_type(model, node_index, object)?;
    if ty.cdc != "LTS" {
        return Err(IndicationError::ObjectType);
    }
    let fields = TrackingFields {
        model,
        node_index,
        object,
        ty,
    };
    Ok(TrackedLog {
        enabled: fields.boolean("logEna")?,
        data_set: fields.read("datSet", "ObjRef")?,
        buffer_time: fields.number("bufTm", "INT32U")?,
        trigger_options: fields.read("trgOps", "TrgOps")?,
        integrity_period: fields.number("intgPd", "INT32U")?,
        log_reference: fields.read("logRef", "ObjRef")?,
    })
}

/// Effective initial SR fields of an LTRK STS setting-group tracker.
#[derive(Debug, PartialEq, Eq)]
pub struct TrackedSettingGroup {
    /// SR.numOfSG.
    pub group_count: Option<u8>,
    /// SR.actSG.
    pub active_group: Option<u8>,
    /// SR.editSG.
    pub edit_group: Option<u8>,
    /// SR.cnfEdit.
    pub confirm_edit: Option<bool>,
    /// SR.lActTm in IEC UTC time octets.
    pub last_activation: Option<[u8; 8]>,
    /// SR.resvTms.
    pub reservation_time: Option<u16>,
}

/// Read the initial setting-group control parameters declared on an LTRK STS object.
///
/// # Errors
/// Invalid selector, missing or malformed SR declaration or invalid assignment.
pub fn tracked_setting_group(
    model: &crate::instance_model::InstanceModel,
    node_index: usize,
    object: &str,
) -> Result<TrackedSettingGroup, IndicationError> {
    let ty = tracking_type(model, node_index, object)?;
    if ty.cdc != "STS" {
        return Err(IndicationError::ObjectType);
    }
    let fields = TrackingFields {
        model,
        node_index,
        object,
        ty,
    };
    Ok(TrackedSettingGroup {
        group_count: fields.number("numOfSG", "INT8U")?,
        active_group: fields.number("actSG", "INT8U")?,
        edit_group: fields.number("editSG", "INT8U")?,
        confirm_edit: fields.boolean("cnfEdit")?,
        last_activation: fields
            .read("lActTm", "Timestamp")?
            .and_then(crate::lexical::decode_timestamp),
        reservation_time: fields.number("resvTms", "INT16U")?,
    })
}

/// Effective initial GOOSE control fields and the destination declaration of a GTS tracker.
#[derive(Debug, PartialEq, Eq)]
pub struct TrackedGoose<'a> {
    /// SR.goEna.
    pub enabled: Option<bool>,
    /// SR.goID, preserving visible-string spaces.
    pub goose_id: Option<&'a str>,
    /// SR.datSet.
    pub data_set: Option<&'a str>,
    /// SR.confRev.
    pub configuration_revision: Option<u32>,
    /// SR.ndsCom.
    pub needs_commissioning: Option<bool>,
    /// SR.dstAddress declaration. Scalar PhyComAddr text has no engineering decoder.
    pub destination_declaration: &'a crate::type_model::DataAttribute,
}

/// Read initial GOOSE control settings from an LTRK GTS object.
///
/// # Errors
/// Invalid selector, missing or malformed SR declaration or invalid projected value.
pub fn tracked_goose<'a>(
    model: &'a crate::instance_model::InstanceModel,
    node_index: usize,
    object: &str,
) -> Result<TrackedGoose<'a>, IndicationError> {
    let ty = tracking_type(model, node_index, object)?;
    if ty.cdc != "GTS" {
        return Err(IndicationError::ObjectType);
    }
    let fields = TrackingFields {
        model,
        node_index,
        object,
        ty,
    };
    Ok(TrackedGoose {
        enabled: fields.boolean("goEna")?,
        goose_id: fields.read("goID", "VisString129")?,
        data_set: fields.read("datSet", "ObjRef")?,
        configuration_revision: fields.number("confRev", "INT32U")?,
        needs_commissioning: fields.boolean("ndsCom")?,
        destination_declaration: scalar_attribute(ty, "dstAddress", "PhyComAddr", "SR")?
            .ok_or(IndicationError::Presence("dstAddress"))?,
    })
}

/// Model-defined origin category and binary identifier of a tracked command.
#[derive(Debug, PartialEq)]
pub struct TrackedCommandOrigin<'a> {
    /// SR.origin.orCat catalog and effective selection.
    pub category: super::EnumSettingCatalog<'a>,
    /// SR.origin.orIdent decoded from Octet64.
    pub identifier: Option<alloc::vec::Vec<u8>>,
}

/// Read the nested origin fields of an LTRK CTS command.
///
/// # Errors
/// Invalid selector, malformed origin structure, category catalog or field assignment.
pub fn tracked_command_origin<'a>(
    model: &'a crate::instance_model::InstanceModel,
    node_index: usize,
    object: &str,
) -> Result<TrackedCommandOrigin<'a>, IndicationError> {
    use crate::instance_model::PathComponent;
    let node = model
        .logical_nodes
        .get(node_index)
        .ok_or(IndicationError::LogicalNode)?;
    let ty = select(&model.types, &node.type_id, &["LTRK"], object, "CTS")?;
    let origin = scalar_attribute(ty, "origin", "Struct", "SR")?
        .ok_or(IndicationError::Presence("origin"))?;
    let structure = super::measurement::structure(&model.types, origin, "origin")?;
    let read = |field: &'static str, basic| {
        let attr = super::measurement::component(structure, field, basic)?
            .ok_or(IndicationError::Presence(field))?;
        let path = ["origin", field].map(|name| PathComponent {
            name: name.into(),
            index: None,
        });
        let value = model
            .effective_initial_value(node_index, object, &path, None)
            .map_err(|_| IndicationError::Attribute(field))?;
        Ok::<_, IndicationError>((attr, value))
    };
    let (attr, value) = read("orCat", "Enum")?;
    let catalog = crate::type_model::checked_enum(&model.types, attr)
        .ok_or(IndicationError::Attribute("orCat"))?;
    let selected = super::calculation::selected_enum(catalog, value, "orCat")?;
    let (_, identifier) = read("orIdent", "Octet64")?;
    Ok(TrackedCommandOrigin {
        category: super::EnumSettingCatalog { catalog, selected },
        identifier: identifier
            .map(|v| crate::lexical::decode_octet64(v).ok_or(IndicationError::Attribute("orIdent")))
            .transpose()?,
    })
}
