//! Channel and relay engineering indications in STO 309.

use super::indication::{node_enum_status, selected_object_type, sto_boolean_status, sto_template};
use super::{EnumSettingCatalog, IndicationError, InitialAttribute};
use crate::instance_model::InstanceModel;

pub(super) const RTPC_INDICATIONS: &[&str] = &[
    "Bnc",
    "InTr",
    "TphIntr",
    "SrecAcc",
    "DisAcc",
    "NeuOCAcc",
    "SRecAcc",
    "LinOpOpn",
    "LinOpCls",
    "DLinOpOpn",
    "PTranOpOpn",
    "PTranOpCls",
    "DPTranOpOpn",
    "GTUnitOpOpn",
    "BusBayOpOpn",
    "PowOp",
    "LoadOpOpn",
    "LoadOpCls",
    "GenOpOpn",
    "GenOpCls",
    "AutoSUnLd",
    "TurbDSloadOp",
    "TurbDloadOp",
    "ShReaOpCls",
    "ShReaOpOpn",
    "GrSepOp",
    "UndHzSepOp",
    "LinRepFix",
    "OvrVolTr",
];

/// Read an RRER restraint or RTPC teleprotection indication (Tables B.19 and B.20).
/// The object selector is case-sensitive. ManRes and CmdDirMod expose the
/// initial ST.stVal of an SPC. Every supported object is optional.
///
/// # Errors
/// Unknown selector, wrong node class, namespace, CDC or status declaration.
pub fn sto_relay_indication(
    model: &InstanceModel,
    node_index: usize,
    object: &str,
) -> Result<InitialAttribute<bool>, IndicationError> {
    let class = match object {
        "ClsFlRes" | "TrFlRes" | "TstRes" | "ExRes" => "RRER",
        "ManRes" | "CmdDirMod" => return super::sto_control_state(model, node_index, object),
        name if RTPC_INDICATIONS.contains(&name) => "RTPC",
        _ => return Err(IndicationError::Object),
    };
    let template = sto_template(model, node_index, &[class])?;
    super::indication::optional_boolean_state(model, node_index, template, object, "SPS")
}

/// Physical equipment selected by the caller for conditional presence checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChannelEquipment {
    /// The physical equipment is unknown. Read every declared diagnostic.
    Unspecified,
    /// Optical or digital UPASK (identical diagnostic requirements).
    OpticalOrDigital {
        /// The device combines a transmitter and a receiver.
        transceiver: bool,
    },
    /// High-frequency UPASK.
    HighFrequency {
        /// The device combines a transmitter and a receiver.
        transceiver: bool,
    },
    /// VChPPK.
    Vchppk,
}

impl ChannelEquipment {
    pub(super) fn requires(self, diagnostic: &str) -> bool {
        use ChannelEquipment::{HighFrequency, OpticalOrDigital, Vchppk};
        match diagnostic {
            "RxLosInfSeq" | "RxErNum" | "RxLosSig" | "ErProb" => {
                matches!(self, OpticalOrDigital { .. })
            }
            "TxSigLev" | "SecHzSig" | "LoSnr" | "RxSigLev" => {
                matches!(self, HighFrequency { .. } | Vchppk)
            }
            "RxRdi" => matches!(self, OpticalOrDigital { transceiver: true }),
            "LoopTest" => matches!(
                self,
                OpticalOrDigital { transceiver: true }
                    | HighFrequency { transceiver: true }
                    | Vchppk
            ),
            _ => false,
        }
    }
}

/// ISRX initial indications and declared state catalogs.
#[derive(Debug, PartialEq)]
pub struct ReceiverDiagnostics<'a> {
    /// RxLosInfSeq.
    pub lost_sequence: InitialAttribute<bool>,
    /// RxErNum.
    pub channel_number_error: InitialAttribute<bool>,
    /// RxLosSig.
    pub lost_signal: InitialAttribute<bool>,
    /// RxRdi.
    pub remote_defect: InitialAttribute<bool>,
    /// SecHzSig.
    pub guard_and_command_signal: InitialAttribute<bool>,
    /// LoSnr.
    pub low_signal_to_noise: InitialAttribute<bool>,
    /// ErProb.
    pub error_probability: Option<EnumSettingCatalog<'a>>,
    /// RxSigLev.
    pub signal_level: Option<EnumSettingCatalog<'a>>,
    /// LoopTest.
    pub loop_test: Option<EnumSettingCatalog<'a>>,
}

/// Diagnostics from the selected logical node.
#[derive(Debug, PartialEq)]
pub enum ChannelDiagnostics<'a> {
    /// ISTX TxSigLev.
    Transmitter(Option<EnumSettingCatalog<'a>>),
    /// ISRX diagnostics.
    Receiver(ReceiverDiagnostics<'a>),
}

/// Read initial diagnostic values and check mandatory objects for the supplied equipment.
///
/// # Errors
/// Incorrect class or namespace, missing required object, or invalid SPS/ENS model.
pub fn sto_channel_diagnostics(
    model: &InstanceModel,
    node_index: usize,
    equipment: ChannelEquipment,
) -> Result<ChannelDiagnostics<'_>, IndicationError> {
    let template = sto_template(model, node_index, &["ISTX", "ISRX"])?;
    let catalog = |name| {
        if !template
            .data_objects
            .iter()
            .any(|object| object.name == name)
        {
            return if equipment.requires(name) {
                Err(IndicationError::Presence(name))
            } else {
                Ok(None)
            };
        }
        let ty = selected_object_type(&model.types, template, name)?;
        node_enum_status(model, node_index, ty, name, &["ENS"]).map(Some)
    };
    if template.class == "ISTX" {
        return Ok(ChannelDiagnostics::Transmitter(catalog("TxSigLev")?));
    }
    let flag =
        |name| sto_boolean_status(model, node_index, template, name, equipment.requires(name));
    Ok(ChannelDiagnostics::Receiver(ReceiverDiagnostics {
        lost_sequence: flag("RxLosInfSeq")?,
        channel_number_error: flag("RxErNum")?,
        lost_signal: flag("RxLosSig")?,
        remote_defect: flag("RxRdi")?,
        guard_and_command_signal: flag("SecHzSig")?,
        low_signal_to_noise: flag("LoSnr")?,
        error_probability: catalog("ErProb")?,
        signal_level: catalog("RxSigLev")?,
        loop_test: catalog("LoopTest")?,
    }))
}
