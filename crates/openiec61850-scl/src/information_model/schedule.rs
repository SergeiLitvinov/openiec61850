//! Engineering values of DSCH schedules and calendar settings.
use super::indication::{IndicationError as E, select};
use crate::instance_model::{InstanceModel, PathComponent};
use crate::type_model::DataObjectMember;

/// Initial value and IEC UTC timestamp at one declared schedule index.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ScheduleEntry {
    /// SP.val, when assigned.
    pub value: Option<f32>,
    /// SP.time, when assigned, encoded as an eight-octet IEC timestamp.
    pub timestamp: Option<[u8; 8]>,
}

/// Borrowed view of the parallel val and time arrays in DSCH.SchdAbsTm.
pub struct AbsoluteTimeSchedule<'a> {
    model: &'a InstanceModel,
    node_index: usize,
    count: u32,
}

impl<'a> AbsoluteTimeSchedule<'a> {
    /// Select a DSCH instance and check both SCA arrays and their common length.
    ///
    /// # Errors
    /// Invalid selector, incompatible member type or FC, or unequal lengths.
    pub fn new(model: &'a InstanceModel, node_index: usize) -> Result<Self, E> {
        let node = model.logical_nodes.get(node_index).ok_or(E::LogicalNode)?;
        let ty = select(&model.types, &node.type_id, &["DSCH"], "SchdAbsTm", "SCA")?;
        let count = |name, basic| {
            let mut found = None;
            for member in &ty.members {
                match member {
                    DataObjectMember::Structured(o, _) if o.name == name => {
                        return Err(E::Attribute(name));
                    }
                    DataObjectMember::Attribute(a)
                        if a.name == name
                            && (a.count == 0
                                || a.basic_type != basic
                                || a.functional_constraint.as_deref() != Some("SP")
                                || found.replace(a.count).is_some()) =>
                    {
                        return Err(E::Attribute(name));
                    }
                    _ => {}
                }
            }
            found.ok_or(E::Presence(name))
        };
        let count_values = count("val", "FLOAT32")?;
        if count("time", "Timestamp")? != count_values {
            return Err(E::Attribute("time"));
        }
        Ok(Self {
            model,
            node_index,
            count: count_values,
        })
    }

    /// Number of declared slots, including unassigned slots.
    pub fn slot_count(&self) -> u32 {
        self.count
    }

    /// Read one zero-based slot. Returns None outside the declared arrays.
    ///
    /// # Errors
    /// An effective field value or its path is invalid.
    pub fn entry(&self, index: u32) -> Result<Option<ScheduleEntry>, E> {
        if index >= self.count {
            return Ok(None);
        }
        let field = |name: &'static str, basic| {
            let path = [PathComponent {
                name: name.into(),
                index: Some(index),
            }];
            self.model
                .effective_initial_value(self.node_index, "SchdAbsTm", &path, None)
                .map(|value| value.map(|v| crate::lexical::normalize_value(basic, v)))
                .map_err(|_| E::Attribute(name))
        };
        let value = field("val", "FLOAT32")?
            .map(|v| crate::lexical::decode_float32(v).ok_or(E::Attribute("val")))
            .transpose()?;
        let timestamp = field("time", "Timestamp")?
            .map(|v| crate::lexical::decode_timestamp(v).ok_or(E::Attribute("time")))
            .transpose()?;
        Ok(Some(ScheduleEntry { value, timestamp }))
    }
}

/// Effective components of a calendar declared in the engineering model.
/// Unassigned or undeclared components are returned as None.
#[derive(Debug, PartialEq)]
pub struct CalendarSetting<'a> {
    /// occ (INT16U).
    pub occurrence: Option<u16>,
    /// occType from the model's catalog.
    pub occurrence_type: Option<super::MeasurementEnumSetting<'a>>,
    /// occPer from the model's catalog.
    pub period: Option<super::MeasurementEnumSetting<'a>>,
    /// weekDay from the model's catalog.
    pub weekday: Option<super::MeasurementEnumSetting<'a>>,
    /// month from the model's catalog.
    pub month: Option<super::MeasurementEnumSetting<'a>>,
    /// day (INT8U).
    pub day: Option<u8>,
    /// hr (INT8U).
    pub hour: Option<u8>,
    /// mn (INT8U).
    pub minute: Option<u8>,
}

/// Read calendar components declared by a vendor TSG, resolving each instance
/// assignment independently against its BDA default.
///
/// # Errors
/// Invalid namespace, selector, structure, recognized component or initial value.
pub fn calendar_extension_setting<'a>(
    model: &'a InstanceModel,
    node_index: usize,
    class: &str,
    object: &str,
    namespace: &str,
) -> Result<CalendarSetting<'a>, E> {
    let ty =
        super::calculation::extension_type(model, node_index, object, namespace, &[class], "TSG")?;
    calendar_setting(model, node_index, object, ty)
}

/// Read TmChgDT or TmChgST from an LTIM that declares the transition as a TSG.
///
/// # Errors
/// Missing node, invalid selector, calendar declaration or component value.
pub fn local_time_transition<'a>(
    model: &'a InstanceModel,
    node_index: usize,
    object: &str,
) -> Result<CalendarSetting<'a>, E> {
    if !matches!(object, "TmChgDT" | "TmChgST") {
        return Err(E::Object);
    }
    let node = model.logical_nodes.get(node_index).ok_or(E::LogicalNode)?;
    let ty = select(&model.types, &node.type_id, &["LTIM"], object, "TSG")?;
    calendar_setting(model, node_index, object, ty)
}

fn calendar_setting<'a>(
    model: &'a InstanceModel,
    node_index: usize,
    object: &str,
    ty: &'a crate::type_model::DataObjectType,
) -> Result<CalendarSetting<'a>, E> {
    let attr = super::indication::scalar_attribute(ty, "setCal", "Struct", "SP")?
        .ok_or(E::Presence("setCal"))?;
    let calendar = super::measurement::structure(&model.types, attr, "setCal")?;
    let value = |name: &'static str| {
        let path = ["setCal", name].map(|part| PathComponent {
            name: part.into(),
            index: None,
        });
        model
            .effective_initial_value(node_index, object, &path, None)
            .map_err(|_| E::Attribute(name))
    };
    read_calendar(
        &model.types,
        CALENDAR_FIELDS,
        |name, basic| super::measurement::component(calendar, name, basic),
        value,
    )
}

/// Read calendar fields declared directly on an extended LPL nameplate under EX.
/// Both the effective cdcNs and cdcName must match the caller's extension identity.
///
/// # Errors
/// Invalid selector, identity, recognized component declaration or value.
pub fn nameplate_extension_calendar<'a>(
    model: &'a InstanceModel,
    node_index: usize,
    class: &str,
    namespace: &str,
    cdc_name: &str,
) -> Result<CalendarSetting<'a>, E> {
    nameplate_calendar(
        model,
        node_index,
        class,
        namespace,
        cdc_name,
        CALENDAR_FIELDS,
    )
}

const CALENDAR_FIELDS: [&str; 8] = [
    "occ", "occType", "occPer", "weekDay", "month", "day", "hr", "mn",
];

/// Read the daylight or standard-time calendar encoded in LTIM.NamPlt.EX.
/// Pass TmChgDT or TmChgST and the declared nameplate extension identity.
///
/// # Errors
/// Unsupported transition, unknown extension, missing calendar or malformed value.
pub fn nameplate_time_transition<'a>(
    model: &'a InstanceModel,
    node_index: usize,
    object: &str,
    namespace: &str,
    cdc_name: &str,
) -> Result<CalendarSetting<'a>, E> {
    let fields = match object {
        "TmChgDT" => [
            "occDT",
            "occTypeDT",
            "occPerDT",
            "weekDayDT",
            "monthDT",
            "dayDT",
            "hrDT",
            "mnDT",
        ],
        "TmChgST" => [
            "occST",
            "occTypeST",
            "occPerST",
            "weekDayST",
            "monthST",
            "dayST",
            "hrST",
            "mnST",
        ],
        _ => return Err(E::Object),
    };
    nameplate_calendar(model, node_index, "LTIM", namespace, cdc_name, fields)
}

#[allow(
    clippy::match_wildcard_for_single_variants,
    reason = "Fallback for other variants"
)]
fn nameplate_calendar<'a>(
    model: &'a InstanceModel,
    node_index: usize,
    class: &str,
    namespace: &str,
    cdc_name: &str,
    fields: [&'static str; 8],
) -> Result<CalendarSetting<'a>, E> {
    let node = model.logical_nodes.get(node_index).ok_or(E::LogicalNode)?;
    let ty = select(&model.types, &node.type_id, &[class], "NamPlt", "LPL")?;
    let value = |name| super::calculation::effective_field(model, node_index, "NamPlt", name);
    for (name, expected) in [("cdcNs", namespace), ("cdcName", cdc_name)] {
        let attr = super::indication::scalar_attribute(ty, name, "VisString255", "EX")?
            .ok_or(E::Presence(name))?;
        if expected.trim().is_empty()
            || value(name)? != Some(expected)
            || !crate::type_model::validates_lexical_value(&model.types, attr, expected)
        {
            return Err(E::Attribute(name));
        }
    }
    if fields != CALENDAR_FIELDS
        && !ty.members.iter().any(|member| match member {
            crate::type_model::DataObjectMember::Attribute(attr) => {
                fields.contains(&attr.name.as_str())
            }
            _ => false,
        })
    {
        return Err(E::Object);
    }
    read_calendar(
        &model.types,
        fields,
        |name, basic| super::indication::scalar_attribute(ty, name, basic, "EX"),
        value,
    )
}

fn read_calendar<'a>(
    types: &'a crate::type_model::TypeModel,
    [occ, occ_type, period, weekday, month, day, hour, minute]: [&'static str; 8],
    component: impl Fn(&'static str, &str) -> Result<Option<&'a crate::type_model::DataAttribute>, E>,
    value: impl Fn(&'static str) -> Result<Option<&'a str>, E>,
) -> Result<CalendarSetting<'a>, E> {
    let literal = |name| {
        let Some(attr) = component(name, "Enum")? else {
            return Ok(None);
        };
        let catalog = crate::type_model::checked_enum(types, attr).ok_or(E::Attribute(name))?;
        super::calculation::selected_enum(catalog, value(name)?, name)
    };
    let digits = |name, basic| {
        if component(name, basic)?.is_none() {
            return Ok(None);
        }
        Ok(value(name)?.map(|v| crate::lexical::normalize_value(basic, v)))
    };
    let byte = |name| {
        digits(name, "INT8U")?
            .map(|v| v.parse::<u8>().map_err(|_| E::Attribute(name)))
            .transpose()
    };
    Ok(CalendarSetting {
        occurrence: digits(occ, "INT16U")?
            .map(|v| v.parse::<u16>().map_err(|_| E::Attribute(occ)))
            .transpose()?,
        occurrence_type: literal(occ_type)?,
        period: literal(period)?,
        weekday: literal(weekday)?,
        month: literal(month)?,
        day: byte(day)?,
        hour: byte(hour)?,
        minute: byte(minute)?,
    })
}
