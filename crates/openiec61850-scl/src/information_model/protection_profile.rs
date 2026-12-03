//! Object presence and CDC checks for corporate protection profiles.

use super::IndicationError;
use super::indication::{selected_object_type, sto_template};
use crate::instance_model::InstanceModel;
use crate::type_model::{DataObjectType, LogicalNodeType};
use alloc::collections::BTreeMap;

pub(super) const PDHF_PPHC_THRESHOLDS: &[&str] = &[
    "I2BlkVal",
    "I2OpVal",
    "ILBlkVal",
    "ILOpVal",
    "dI2BlkVal",
    "dI2OpVal",
    "dI1BlkVal",
    "XopVal",
    "RopVal",
    "AngVal",
    "Rval",
    "RangVal",
    "kVal",
    "AngBlkVal",
];

/// Validate declarations for any registered STO 309 LN in its explicit corporate namespace.
/// Equipment affects conditional diagnostics on ISTX and ISRX only.
///
/// # Errors
/// Unsupported node, wrong namespace, missing mandatory object or incompatible DOType.
pub fn validate_sto_objects(
    model: &InstanceModel,
    node_index: usize,
    equipment: super::ChannelEquipment,
) -> Result<(), IndicationError> {
    validate_template(model, registered_template(model, node_index)?, equipment)
}

fn registered_template(
    model: &InstanceModel,
    node_index: usize,
) -> Result<&LogicalNodeType, IndicationError> {
    super::indication::sto_template_matching(model, node_index, |class| {
        super::FSK_STO_309_2020_LOGICAL_NODE_CLASSES
            .iter()
            .any(|entry| entry.name == class)
    })
}

/// Resolve the declared ENS and ENC status catalogs and ENG setting catalogs
/// for a complete registered STO node. Equipment controls conditional presence.
/// SP settings use the ungrouped value; SG and SE select the requested group.
/// Keys borrow the profiled DO names, including numbered panel indicators.
/// An unassigned object retains its catalog; an omitted optional object has no entry.
///
/// # Errors
/// Wrong namespace, incomplete or ambiguous model, invalid catalog or assignment.
/// No partial map is returned on error.
pub fn sto_enum_catalogs(
    model: &InstanceModel,
    node_index: usize,
    equipment: super::ChannelEquipment,
    group: core::num::NonZeroU32,
) -> Result<BTreeMap<&str, super::EnumSettingCatalog<'_>>, IndicationError> {
    let template = registered_template(model, node_index)?;
    let mut catalogs = BTreeMap::new();
    visit_template(model, template, equipment, |name, ty| {
        let catalog = match ty.cdc.as_str() {
            "ENS" | "ENC" => {
                super::indication::node_enum_status(model, node_index, ty, name, &["ENS", "ENC"])?
            }
            "ENG" => super::calculation::scoped_enum_setting(model, node_index, name, ty, group)?,
            _ => return Ok(()),
        };
        catalogs.insert(name, catalog);
        Ok(())
    })?;
    Ok(catalogs)
}

/// Declared ST.stVal catalogs and initial selections of a corporate LN instance.
#[derive(Debug, PartialEq)]
pub struct StoCommonStatus<'a> {
    /// Beh, including its model-defined ordinals.
    pub behaviour: super::EnumSettingCatalog<'a>,
    /// Mod status readback.
    pub mode: super::EnumSettingCatalog<'a>,
    /// Health, optional for PSPL.
    pub health: Option<super::EnumSettingCatalog<'a>>,
}

/// Resolve the common status objects of a registered STO node in its corporate namespace.
///
/// # Errors
/// Invalid node, namespace, required object, status declaration, catalog or assignment.
pub fn sto_common_status(
    model: &InstanceModel,
    node_index: usize,
) -> Result<StoCommonStatus<'_>, IndicationError> {
    let read = |name| super::indication::sto_enum_status(model, node_index, name);
    Ok(StoCommonStatus {
        behaviour: read("Beh")?.ok_or(IndicationError::Presence("Beh"))?,
        mode: read("Mod")?.ok_or(IndicationError::Presence("Mod"))?,
        health: read("Health")?,
    })
}

/// Check the corporate namespace and the presence and CDC of the profiled objects
/// on a supported protection or protection-related LN. Additional objects are permitted.
/// This check operates on DO declarations; it does not require initial values.
///
/// # Errors
/// Unsupported node, wrong namespace, missing mandatory object or incompatible DOType.
pub fn validate_sto_protection_objects(
    model: &InstanceModel,
    node_index: usize,
) -> Result<(), IndicationError> {
    validate_objects(
        model,
        node_index,
        &[
            "PALC", "PCRC", "PDHF", "PPHC", "PSOF", "PSPL", "PZRC", "RAGS", "RDIS", "RDSC", "RRER",
            "RTPC", "RVTR",
        ],
    )
}

/// Check DO declarations of an SCTR, SEEQ, SOCC or SVTR in the corporate namespace.
/// Additional device objects and unassigned initial values are permitted.
///
/// # Errors
/// Unsupported node, wrong namespace, missing mandatory object or incompatible DOType.
pub fn validate_sto_supervision_objects(
    model: &InstanceModel,
    node_index: usize,
) -> Result<(), IndicationError> {
    validate_objects(model, node_index, &["SCTR", "SEEQ", "SOCC", "SVTR"])
}

/// Check the declarations of an ABTS, ANSR, AREA, ASPF or CFPS automation node.
///
/// # Errors
/// Unsupported node, wrong namespace, missing mandatory object or incompatible DOType.
pub fn validate_sto_automation_objects(
    model: &InstanceModel,
    node_index: usize,
) -> Result<(), IndicationError> {
    validate_objects(model, node_index, &["ABTS", "ANSR", "AREA", "ASPF", "CFPS"])
}

/// Check DO declarations on a corporate cabinet door, key or LED node.
///
/// # Errors
/// Unsupported node, wrong namespace, missing mandatory object or incompatible DOType.
pub fn validate_sto_panel_objects(
    model: &InstanceModel,
    node_index: usize,
) -> Result<(), IndicationError> {
    validate_objects(model, node_index, &["IDOR", "IHND", "ILED"])
}

/// Check declarations for an ISTX transmitter or ISRX receiver, including equipment-specific diagnostics.
/// Unspecified equipment checks the CDC of every declared diagnostic.
///
/// # Errors
/// Unsupported node, wrong namespace, missing mandatory object or incompatible DOType.
pub fn validate_sto_channel_objects(
    model: &InstanceModel,
    node_index: usize,
    equipment: super::ChannelEquipment,
) -> Result<(), IndicationError> {
    let template = sto_template(model, node_index, &["ISTX", "ISRX"])?;
    validate_template(model, template, equipment)
}

fn validate_objects(
    model: &InstanceModel,
    node_index: usize,
    classes: &[&str],
) -> Result<(), IndicationError> {
    let template = sto_template(model, node_index, classes)?;
    validate_template(model, template, super::ChannelEquipment::Unspecified)
}

fn validate_template(
    model: &InstanceModel,
    template: &crate::type_model::LogicalNodeType,
    equipment: super::ChannelEquipment,
) -> Result<(), IndicationError> {
    visit_template(model, template, equipment, |_, _| Ok(()))
}

#[allow(clippy::too_many_lines, reason = "Keep the ordered steps together")]
fn visit_template<'a>(
    model: &'a InstanceModel,
    template: &'a LogicalNodeType,
    equipment: super::ChannelEquipment,
    mut visit: impl FnMut(&'a str, &'a DataObjectType) -> Result<(), IndicationError>,
) -> Result<(), IndicationError> {
    let mut check = |name: &str, cdc: &str, missing: Option<&'static str>| {
        let Some(object) = template
            .data_objects
            .iter()
            .find(|object| object.name == name)
        else {
            return missing.map_or(Ok(()), |required| Err(IndicationError::Presence(required)));
        };
        let ty = selected_object_type(&model.types, template, name)?;
        if ty.cdc != cdc {
            return Err(IndicationError::ObjectType);
        }
        visit(&object.name, ty)
    };
    for (name, cdc) in [
        ("NamPlt", "LPL"),
        ("Beh", "ENS"),
        ("Health", "ENS"),
        ("Mod", "ENC"),
    ] {
        check(
            name,
            cdc,
            (template.class != "PSPL" || !matches!(name, "NamPlt" | "Health")).then_some(name),
        )?;
    }
    let class = template.class.as_str();
    if matches!(
        class,
        "PALC" | "PCRC" | "PDHF" | "PPHC" | "PSOF" | "PZRC" | "RAGS" | "RDIS" | "RDSC" | "RVTR"
    ) {
        check(
            "Str",
            "ACD",
            (!matches!(class, "PSOF" | "RAGS")).then_some("Str"),
        )?;
        if class != "RDIS" {
            check("Op", "ACT", (class != "RAGS").then_some("Op"))?;
        }
        if class != "RVTR" {
            check(
                "OpCntRs",
                "INC",
                matches!(class, "PALC" | "PCRC" | "PZRC" | "RAGS").then_some("OpCntRs"),
            )?;
        }
    }
    let fields: &[(&str, &str, bool)] = match class {
        "ABTS" | "ANSR" | "AREA" | "ASPF" | "CFPS" => {
            let signals = super::switching::switching_objects(class);
            for (names, cdc) in [(signals.operations, "ACT"), (signals.flags, "SPS")] {
                for &name in names {
                    check(name, cdc, signals.mandatory.contains(&name).then_some(name))?;
                }
            }
            match class {
                "ABTS" => &[
                    ("OpCntRs", "INC", false),
                    ("BlkResValV", "ASG", true),
                    ("BlkObjValV", "ASG", true),
                ],
                "ANSR" => &[("OpCntRs", "INC", false), ("BlkValV", "ASG", false)],
                "AREA" => &[
                    ("Vol", "MV", false),
                    ("Amp", "MV", false),
                    ("P", "MV", false),
                    ("Q", "MV", false),
                    ("OpCntRs", "INC", true),
                    ("VolVal", "ASG", false),
                    ("CurVal", "ASG", false),
                    ("Pval", "ASG", false),
                    ("Qval", "ASG", false),
                    ("OpDlTmms", "ING", false),
                    ("RsDlTmms", "ING", false),
                    ("DropoutVal", "ASG", false),
                    ("PaDschEna", "SPG", false),
                ],
                "ASPF" => &[
                    ("OpTmh", "INS", false),
                    ("PMP1Beh", "ENS", false),
                    ("PMP2Beh", "ENS", false),
                    ("DrnLev", "MV", true),
                    ("DchPrs", "MV", false),
                    ("WtrLev1", "MV", false),
                    ("WtrLev2", "MV", false),
                    ("OilLev", "MV", false),
                    ("PMP1Mod", "ENC", true),
                    ("PMP2Mod", "ENC", true),
                    ("OpCtl", "SPC", true),
                    ("OpDlTmms", "ING", false),
                    ("RsDlTmms", "ING", false),
                    ("StrVal", "ASG", false),
                ],
                _ => &[
                    ("BlkFF", "SPC", true),
                    ("RelFF", "SPC", true),
                    ("AutoEna", "SPC", true),
                    ("OpFF", "SPC", true),
                    ("OpDlTmms", "ING", false),
                    ("RsDlTmms", "ING", false),
                    ("StrVal", "ASG", false),
                ],
            }
        }
        "ISRX" | "ISTX" => {
            check("AutoBlk", "SPS", Some("AutoBlk"))?;
            let (prefix, first, operation) = if class == "ISRX" {
                ("CmdRx", "CmdRx1", "RxOp")
            } else {
                ("CmdTx", "CmdTx1", "TxOp")
            };
            check(first, "SPS", Some(first))?;
            check(operation, "SPS", Some(operation))?;
            for object in &template.data_objects {
                if let Some(number) = object.name.strip_prefix(prefix)
                    && !number.starts_with('0')
                    && number.bytes().all(|b| b.is_ascii_digit())
                    && matches!(number.parse::<u8>(), Ok(2..=64))
                    && selected_object_type(&model.types, template, &object.name)?.cdc != "SPS"
                {
                    return Err(IndicationError::ObjectType);
                }
            }
            let diagnostics: &[(&str, &str)] = if class == "ISTX" {
                &[("TxSigLev", "ENS")]
            } else {
                check("ChAlarm", "SPS", Some("ChAlarm"))?;
                &[
                    ("RxLosInfSeq", "SPS"),
                    ("RxErNum", "SPS"),
                    ("RxLosSig", "SPS"),
                    ("RxRdi", "SPS"),
                    ("SecHzSig", "SPS"),
                    ("LoSnr", "SPS"),
                    ("ErProb", "ENS"),
                    ("RxSigLev", "ENS"),
                    ("LoopTest", "ENS"),
                ]
            };
            for &(name, cdc) in diagnostics {
                check(name, cdc, equipment.requires(name).then_some(name))?;
            }
            &[]
        }
        "PSPL" => {
            for &name in super::indication::PSPL_REQUIRED_STATUS {
                check(name, "SPS", Some(name))?;
            }
            for &name in super::indication::PSPL_OPTIONAL_STATUS {
                check(name, "SPS", None)?;
            }
            &[
                ("TxSigLev", "ENS", true),
                ("SigLev1", "ENS", true),
                ("SigLev2", "ENS", false),
                ("ManACtrl", "SPC", true),
            ]
        }
        "RTPC" => {
            for &name in super::channel::RTPC_INDICATIONS {
                check(name, "SPS", None)?;
            }
            &[("CmdDirMod", "SPC", false)]
        }
        "IDOR" => &[("Dopn", "SPS", true)],
        "IHND" | "ILED" => {
            let mut has_indicator = false;
            for object in &template.data_objects {
                if super::panel::is_indicator(&object.name) {
                    has_indicator = true;
                    check(&object.name, "ENS", None)?;
                }
            }
            if class == "IHND" {
                &[("KeySt", "SPS", false), ("KeyMod", "ENC", false)]
            } else {
                if !has_indicator {
                    return Err(IndicationError::Presence("LedSt"));
                }
                &[("LedMod", "ENC", false)]
            }
        }
        "SEEQ" => &[("ExtEqAlm", "SPS", true)],
        "SOCC" => &[
            ("SwApSupr", "SPS", false),
            ("OCAlm", "SPS", false),
            ("CirSupr", "ENS", false),
            ("CirSt", "SPS", false),
            ("OpnCirAlm", "SPS", false),
        ],
        "SCTR" | "SVTR" => {
            let voltage = class == "SVTR";
            check("Alm", "SPS", voltage.then_some("Alm"))?;
            if voltage {
                check("FuFail", "SPS", None)?;
            } else {
                check("SatDet", "ACT", None)?;
            }
            &[
                ("BlkOp", "SPS", false),
                ("UnbVal", "MV", false),
                ("OpCntRs", "INC", false),
                ("UnbAlmLev", "ASG", false),
                ("UnbBlkLev", "ASG", false),
                ("AlmDlTmms", "ING", false),
                ("BlkDlTmms", "ING", false),
                ("EnaBlk", "SPG", false),
            ]
        }
        "PDHF" | "PPHC" => {
            for name in ["dI1Blk", "dI2Blk", "I2Blk"] {
                check(name, "SPS", Some(name))?;
            }
            for name in ["dI1Op", "dI2Op", "I2Op", "U2Op"] {
                check(name, "ACT", Some(name))?;
            }
            for name in ["OpDlTmms", "RsDlTmms"] {
                check(name, "ING", None)?;
            }
            for &name in PDHF_PPHC_THRESHOLDS {
                check(name, "ASG", None)?;
            }
            if class == "PDHF" {
                &[
                    ("U2Blk", "SPS", true),
                    ("I2StrT", "ACD", true),
                    ("I2OpT", "ACT", true),
                ]
            } else {
                &[
                    ("I0Blk", "SPS", true),
                    ("ILBlk", "SPS", true),
                    ("Zop", "ACT", true),
                    ("I0Op", "ACT", true),
                    ("ILOp", "ACT", true),
                    ("PhsCmpr", "ACT", true),
                    ("ManSig", "MV", true),
                    ("DifCurFltr", "WYE", true),
                ]
            }
        }
        "PALC" => &[
            ("OpDlTmms", "ING", false),
            ("RsDlTmms", "ING", false),
            ("StrDlTmms", "ING", false),
            ("StrValC", "ASG", false),
            ("StrValT", "ASG", false),
        ],
        "PCRC" | "PZRC" => {
            if class == "PZRC" {
                check("BlkV", "SPS", None)?;
                check("BlkVal", "ASG", None)?;
            }
            &[
                ("OpDlTmms", "ING", false),
                ("RsDlTmms", "ING", false),
                ("StrVal", "ASG", false),
            ]
        }
        "PSOF" => &[
            ("OpAccEx", "SPS", false),
            ("BlkRec", "SPS", false),
            ("EnaMod", "ENG", false),
            ("EnaTmms", "ING", false),
            ("OpMod", "ENG", false),
            ("SetPhV", "ASG", false),
            ("SetA", "ASG", false),
            ("BlkValPhV", "ASG", false),
            ("BlkValA", "ASG", false),
        ],
        "RAGS" => &[("StrVal", "ASG", false)],
        "RRER" => &[
            ("ClsFlRes", "SPS", false),
            ("TrFlRes", "SPS", false),
            ("TstRes", "SPS", false),
            ("ExRes", "SPS", false),
            ("ManRes", "SPC", false),
        ],
        "RVTR" => &[
            ("DUVal", "ASG", true),
            ("SpPhs", "ENG", true),
            ("ValU2", "ASG", true),
            ("ValI2", "ASG", true),
            ("MinValV", "ASG", true),
        ],
        "RDIS" => &[
            ("RelZnS", "SPS", true),
            ("RelZnF", "SPS", true),
            ("dI2S", "SPG", false),
            ("dI2F", "SPG", false),
            ("dI1S", "SPG", false),
            ("dI1F", "ASG", false),
            ("FstEnbTS", "ASG", false),
            ("FstEnbTF", "ASG", false),
            ("SlwEnbT", "ING", false),
        ],
        "RDSC" => &[("OpDlTmms", "ING", true)],
        _ => return Err(IndicationError::LogicalNode),
    };
    for &(name, cdc, required) in fields {
        check(name, cdc, required.then_some(name))?;
    }
    Ok(())
}
