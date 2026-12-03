//! Binary automation indications in STO 309 Tables B.1–B.5.

use super::indication::{
    check_protection_status, read_protection_signal, selected_object_type, sto_boolean_status,
    sto_template,
};
use super::{IndicationError, InitialAttribute, ProtectionComponent};
use crate::instance_model::InstanceModel;
use alloc::collections::BTreeMap;

/// Initial operation and status flags for the selected switching automation node.
#[derive(Debug, PartialEq)]
pub struct SwitchingIndications {
    /// Declared ACT objects. Absent denotes an undeclared component on that object.
    pub operations: BTreeMap<&'static str, InitialAttribute<bool>>,
    /// Declared SPS objects, independent of the selected ACT component.
    pub status: BTreeMap<&'static str, InitialAttribute<bool>>,
}

/// Read the selected component of each declared operation together with the SPS states.
///
/// # Errors
/// Invalid selector, namespace, mandatory object, CDC, component or initial value.
#[allow(clippy::similar_names, reason = "Names follow the protocol fields")]
pub fn sto_switching_indications(
    model: &InstanceModel,
    node_index: usize,
    component: ProtectionComponent,
) -> Result<SwitchingIndications, IndicationError> {
    let template = sto_template(model, node_index, &["ABTS", "ANSR", "AREA", "ASPF", "CFPS"])?;
    let SwitchingObjects {
        operations,
        flags,
        mandatory,
    } = switching_objects(&template.class);
    let mut states = BTreeMap::new();
    for &name in operations {
        if !template
            .data_objects
            .iter()
            .any(|object| object.name == name)
        {
            if mandatory.contains(&name) {
                return Err(IndicationError::Presence(name));
            }
            continue;
        }
        let ty = selected_object_type(&model.types, template, name)?;
        if ty.cdc != "ACT" {
            return Err(IndicationError::ObjectType);
        }
        check_protection_status(ty)?;
        let value = match read_protection_signal(model, node_index, name, component, ty)? {
            None => InitialAttribute::Absent,
            Some(signal) => signal
                .active
                .map_or(InitialAttribute::Unassigned, InitialAttribute::Assigned),
        };
        states.insert(name, value);
    }
    let mut status = BTreeMap::new();
    for &name in flags {
        let value =
            sto_boolean_status(model, node_index, template, name, mandatory.contains(&name))?;
        if value != InitialAttribute::Absent {
            status.insert(name, value);
        }
    }
    Ok(SwitchingIndications {
        operations: states,
        status,
    })
}

pub(super) struct SwitchingObjects {
    pub(super) operations: &'static [&'static str],
    pub(super) flags: &'static [&'static str],
    pub(super) mandatory: &'static [&'static str],
}

pub(super) fn switching_objects(class: &str) -> SwitchingObjects {
    let operations: &[&str] = match class {
        "ASPF" => &[
            "PMPStr1",
            "PMPStop1",
            "PMPStr2",
            "PMPStop2",
            "DrnPMPStr",
            "DrnPMPStop",
            "JocPMPStr",
            "JocPMPStop",
            "WtrPMPStr1",
            "WtrPMPStop1",
            "WtrPMPStr2",
            "WtrPMPStop2",
            "VlvOpCls1",
            "VlvOpOpn1",
            "VlvOpCls2",
            "VlvOpOpn2",
        ],
        "CFPS" => &[
            "CoolStop",
            "ShVlvOpCls",
            "VlvOpCls1",
            "VlvOpOpn1",
            "VlvOpCls2",
            "VlvOpOpn2",
            "PMPStr",
            "PMPStop",
        ],
        "AREA" => &[
            "ShROpCls",
            "ShROpOpn",
            "CRConn",
            "CRDisconn",
            "CWOpCls",
            "CWOpOpn",
        ],
        _ => &[
            "OpOpnQC", "OpClsQC", "OpOpnQ1", "OpClsQ1", "OpOpnQ2", "OpClsQ2",
        ],
    };
    let mandatory: &[&str] = match class {
        "ABTS" => &["OpClsQC", "EnaBlk"],
        "ANSR" => &["OpOpnQC", "EnaBlk"],
        "CFPS" => &["ShVlvOpCls", "VlvOpCls1"],
        "ASPF" => &["LocKey", "Loc"],
        _ => &[],
    };
    let flags: &[&str] = match class {
        "ASPF" => &[
            "LocKey",
            "Loc",
            "DchLoPrs",
            "DchLoPrsAlm",
            "WtrPrs",
            "WtrLevLoAlm1",
            "WtrLevLoAlm2",
            "WtrLevLo1",
            "WtrLevLo2",
            "WtrLevHiAlm1",
            "WtrLevHiAlm2",
            "WtrLevHi1",
            "WtrLevHi2",
            "DrnLevHiAlm",
            "DrnLevHi",
            "DrnLevLo",
            "OilLevHiAlm",
            "OilLevHi",
            "OilLevLo",
        ],
        "CFPS" => &[],
        "AREA" => &["SphRecRel", "FrcdLd", "FrcdUnkd"],
        _ => &["EnaBlk"],
    };
    SwitchingObjects {
        operations,
        flags,
        mandatory,
    }
}
