//! Wind-turbine counter and state recording configuration.
use super::calculation::effective_field;
use super::indication::{IndicationError as E, required, scalar_attribute, select, unique};
use super::measurement::check_enum;
use crate::instance_model::{InstanceModel, PathComponent};
use crate::type_model::{DataObjectMember, DataObjectType, validates_lexical_value};

/// History capacities and selected reset period of a WTUR counter or time archive.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TurbineCounterConfiguration<'a> {
    /// Declared ST.dly array length.
    pub daily_count: u32,
    /// Declared ST.mly array length.
    pub monthly_count: u32,
    /// Declared ST.yly array length.
    pub yearly_count: u32,
    /// Effective CF.rsPer label, if assigned.
    pub reset_period: Option<&'a str>,
}

/// Inspect the history and reset settings of the WTUR.TotWh CTE profile.
/// Counts are taken from the model. An ungrouped rsPer assignment overrides the DA default.
///
/// # Errors
/// Invalid selector, incompatible counter fields, malformed reset catalog or unknown value.
pub fn turbine_counter_configuration(
    model: &InstanceModel,
    node_index: usize,
) -> Result<TurbineCounterConfiguration<'_>, E> {
    turbine_history_configuration(model, node_index, TurbineHistory::Energy)
}

/// Archive selected within a WTUR logical node.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TurbineHistory {
    /// TotWh (CTE).
    Energy,
    /// TurSt.stCt (CTE).
    StateCount,
    /// TurSt.stTm (TMS).
    StateTime,
    /// SetTurOp.cmCt (CTE).
    CommandCount,
    /// SetTurOp.cmTm (TMS).
    CommandTime,
}

impl TurbineHistory {
    fn location(self) -> (&'static str, &'static str, Option<&'static str>) {
        match self {
            Self::Energy => ("TotWh", "CTE", None),
            Self::StateCount => ("TurSt", "STV", Some("stCt")),
            Self::StateTime => ("TurSt", "STV", Some("stTm")),
            Self::CommandCount => ("SetTurOp", "CMD", Some("cmCt")),
            Self::CommandTime => ("SetTurOp", "CMD", Some("cmTm")),
        }
    }
}

/// Periodic array within a WTUR archive.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TurbineHistoryPeriod {
    /// ST.dly archive.
    Daily,
    /// ST.mly archive.
    Monthly,
    /// ST.yly archive.
    Yearly,
}

/// Read the engineering initial value of a zero-based archive slot.
/// An unassigned slot within the selected archive returns `None`.
///
/// # Errors
/// Invalid archive profile, index or unsigned integer assignment.
pub fn turbine_history_entry(
    model: &InstanceModel,
    node_index: usize,
    archive: TurbineHistory,
    period: TurbineHistoryPeriod,
    index: u32,
) -> Result<Option<u32>, E> {
    let config = turbine_history_configuration(model, node_index, archive)?;
    let (field, count) = match period {
        TurbineHistoryPeriod::Daily => ("dly", config.daily_count),
        TurbineHistoryPeriod::Monthly => ("mly", config.monthly_count),
        TurbineHistoryPeriod::Yearly => ("yly", config.yearly_count),
    };
    if index >= count {
        return Err(E::Attribute(field));
    }
    let (object, _, child) = archive.location();
    let parent = child.map(|name| PathComponent {
        name: name.into(),
        index: None,
    });
    let leaf = PathComponent {
        name: field.into(),
        index: Some(index),
    };
    let value = match parent {
        Some(parent) => model.effective_initial_value(node_index, object, &[parent, leaf], None),
        None => model.effective_initial_value(node_index, object, &[leaf], None),
    }
    .map_err(|_| E::Attribute(field))?;
    value
        .map(|v| {
            crate::lexical::normalize_value("INT32U", v)
                .parse()
                .map_err(|_| E::Attribute(field))
        })
        .transpose()
}

/// Read the capacities and effective reset period of one declared archive.
/// Nested overrides are resolved on the selected state or command branch.
///
/// # Errors
/// Invalid selector, ambiguous or incompatible archive, invalid member or reset period.
pub fn turbine_history_configuration(
    model: &InstanceModel,
    node_index: usize,
    archive: TurbineHistory,
) -> Result<TurbineCounterConfiguration<'_>, E> {
    let node = model.logical_nodes.get(node_index).ok_or(E::LogicalNode)?;
    let (object, parent_cdc, child) = archive.location();
    let (cdc, total) = match archive {
        TurbineHistory::Energy | TurbineHistory::StateCount | TurbineHistory::CommandCount => {
            ("CTE", "ctTot")
        }
        TurbineHistory::StateTime | TurbineHistory::CommandTime => ("TMS", "tmTot"),
    };
    let parent = select(&model.types, &node.type_id, &["WTUR"], object, parent_cdc)?;
    let ty = if let Some(name) = child {
        nested_type(model, parent, name, cdc)?
    } else {
        parent
    };
    for name in [total, "tot"] {
        required(ty, name, "INT32U", "ST")?;
    }
    let instance = node.data_objects.iter().find(|doi| doi.name == object);
    let parent_path = child.map(|name| PathComponent {
        name: name.into(),
        index: None,
    });
    let history = |name| {
        let mut matches = ty.members.iter().filter(|m| match m {
            DataObjectMember::Attribute(a) => a.name == name,
            DataObjectMember::Structured(o, _) => o.name == name,
        });
        match (matches.next(), matches.next()) {
            (None, _) => Err(E::Presence(name)),
            (Some(DataObjectMember::Attribute(a)), None)
                if a.basic_type == "INT32U"
                    && a.functional_constraint.as_deref() == Some("ST")
                    && a.count > 0 =>
            {
                Ok(instance.map_or(a.count, |doi| {
                    doi.member_count(parent_path.as_slice(), name, a.count)
                }))
            }
            _ => Err(E::Attribute(name)),
        }
    };
    const PERIODS: &[&str] = &["dly", "wly", "mly", "yly", "manual"];
    required(ty, "rsPer", "Enum", "CF")?;
    check_enum(&model.types, ty, "rsPer", "CF", 1, PERIODS)?;
    let path: alloc::vec::Vec<_> = child
        .into_iter()
        .chain(["rsPer"])
        .map(|name| PathComponent {
            name: name.into(),
            index: None,
        })
        .collect();
    let reset_period = model
        .effective_initial_value(node_index, object, &path, None)
        .map_err(|_| E::Attribute("rsPer"))?
        .map(|value| crate::lexical::normalize_value("Enum", value));
    if reset_period.is_some_and(|label| !PERIODS.contains(&label)) {
        return Err(E::Attribute("rsPer"));
    }
    Ok(TurbineCounterConfiguration {
        daily_count: history("dly")?,
        monthly_count: history("mly")?,
        yearly_count: history("yly")?,
        reset_period,
    })
}

fn nested_type<'a>(
    model: &'a InstanceModel,
    parent: &DataObjectType,
    name: &'static str,
    cdc: &str,
) -> Result<&'a DataObjectType, E> {
    let member = unique(parent.members.iter().filter(|m| match m {
        DataObjectMember::Structured(o, _) => o.name == name,
        DataObjectMember::Attribute(a) => a.name == name,
    }))
    .ok_or(E::Attribute(name))?;
    let DataObjectMember::Structured(o, 0) = member else {
        return Err(E::Attribute(name));
    };
    unique(
        model
            .types
            .data_object_types
            .iter()
            .filter(|t| t.id == o.type_id),
    )
    .filter(|t| t.cdc == cdc)
    .ok_or(E::Attribute(name))
}

/// Engineering values of the current and previous turbine states.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TurbineStates {
    /// Effective ST.stVal under actSt, if assigned.
    pub current: Option<i32>,
    /// Effective ST.stVal under oldSt, if assigned.
    pub previous: Option<i32>,
}

/// Engineering values of WTUR.SetTurOp in the pinned wind-turbine profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TurbineCommandState {
    /// Current INC state and previous INS state.
    pub states: TurbineStates,
    /// Raw CF.cmAcs value, if assigned.
    pub command_access: Option<u8>,
}

fn state_pair(
    model: &InstanceModel,
    node_index: usize,
    object: &'static str,
    parent: &DataObjectType,
    current_cdc: &str,
) -> Result<TurbineStates, E> {
    let read = |name, cdc| {
        let child = nested_type(model, parent, name, cdc)?;
        required(child, "stVal", "INT32", "ST")?;
        let path = [name, "stVal"].map(|part| PathComponent {
            name: part.into(),
            index: None,
        });
        model
            .effective_initial_value(node_index, object, &path, None)
            .map_err(|_| E::Attribute("stVal"))?
            .map(|v| {
                crate::lexical::normalize_value("INT32", v)
                    .parse()
                    .map_err(|_| E::Attribute("stVal"))
            })
            .transpose()
    };
    Ok(TurbineStates {
        current: read("actSt", current_cdc)?,
        previous: read("oldSt", "INS")?,
    })
}

/// Read WTUR.TurSt state values from the selected SCL instance and its defaults.
///
/// # Errors
/// Invalid node, incompatible STV or INS declaration, or invalid status value.
pub fn turbine_states(model: &InstanceModel, node_index: usize) -> Result<TurbineStates, E> {
    let node = model.logical_nodes.get(node_index).ok_or(E::LogicalNode)?;
    let parent = select(&model.types, &node.type_id, &["WTUR"], "TurSt", "STV")?;
    state_pair(model, node_index, "TurSt", parent, "INS")
}

/// Read WTUR.SetTurOp status values and its raw command-access setting.
///
/// # Errors
/// Invalid node, incompatible CMD, INC or INS declaration, or invalid value.
pub fn turbine_command_state(
    model: &InstanceModel,
    node_index: usize,
) -> Result<TurbineCommandState, E> {
    let node = model.logical_nodes.get(node_index).ok_or(E::LogicalNode)?;
    let parent = select(&model.types, &node.type_id, &["WTUR"], "SetTurOp", "CMD")?;
    required(parent, "cmAcs", "INT8U", "CF")?;
    let command_access = effective_field(model, node_index, "SetTurOp", "cmAcs")?
        .map(|v| {
            crate::lexical::normalize_value("INT8U", v)
                .parse()
                .map_err(|_| E::Attribute("cmAcs"))
        })
        .transpose()?;
    Ok(TurbineCommandState {
        states: state_pair(model, node_index, "SetTurOp", parent, "INC")?,
        command_access,
    })
}

/// Effective CF fields of the WTUR.TurSt state recording profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TurbineRecordingConfiguration<'a> {
    /// Value of preTmms in milliseconds.
    pub pre_time_ms: Option<u32>,
    /// Value of pstTmms in milliseconds.
    pub post_time_ms: Option<u32>,
    /// Value of smpTmms in milliseconds.
    pub sample_time_ms: Option<u16>,
    /// Object reference assigned to datSetMx.
    pub data_set_reference: Option<&'a str>,
}

/// Read the four recording settings independently, using each DA default when
/// the selected LN has no ungrouped DAI assignment. Unassigned fields yield None.
///
/// # Errors
/// Invalid selector, incompatible STV field declaration or invalid effective value.
pub fn turbine_recording_configuration(
    model: &InstanceModel,
    node_index: usize,
) -> Result<TurbineRecordingConfiguration<'_>, E> {
    let node = model.logical_nodes.get(node_index).ok_or(E::LogicalNode)?;
    let ty = select(&model.types, &node.type_id, &["WTUR"], "TurSt", "STV")?;
    let field = |name, basic| {
        let attr = scalar_attribute(ty, name, basic, "CF")?.ok_or(E::Presence(name))?;
        let value = effective_field(model, node_index, "TurSt", name)?;
        if value.is_some_and(|v| !validates_lexical_value(&model.types, attr, v)) {
            return Err(E::Attribute(name));
        }
        Ok(value.map(|v| crate::lexical::normalize_value(basic, v)))
    };
    Ok(TurbineRecordingConfiguration {
        pre_time_ms: field("preTmms", "INT32U")?
            .map(str::parse)
            .transpose()
            .map_err(|_| E::Attribute("preTmms"))?,
        post_time_ms: field("pstTmms", "INT32U")?
            .map(str::parse)
            .transpose()
            .map_err(|_| E::Attribute("pstTmms"))?,
        sample_time_ms: field("smpTmms", "INT16U")?
            .map(str::parse)
            .transpose()
            .map_err(|_| E::Attribute("smpTmms"))?,
        data_set_reference: field("datSetMx", "ObjRef")?,
    })
}
