//! Cabinet door, key and indicator engineering values from STO 309 Tables B.6–B.8.

use super::indication::{node_enum_status, selected_object_type, sto_boolean_status, sto_template};
use super::{EnumSettingCatalog, IndicationError, InitialAttribute};
use crate::instance_model::InstanceModel;
use alloc::vec::Vec;

/// A declared LedSt or numbered LedSt object and its own ENS state catalog.
#[derive(Debug, PartialEq)]
pub struct PanelIndicator<'a> {
    /// Exact SCL data object name.
    pub name: &'a str,
    /// Catalog and optional initial selection.
    pub state: EnumSettingCatalog<'a>,
}

/// Class-specific engineering state of one panel component.
#[derive(Debug, PartialEq)]
pub enum PanelStatus<'a> {
    /// IDOR Dopn. A declared door can have no initial state.
    Door(InitialAttribute<bool>),
    /// IHND key state, optional mode and attached indicators.
    Key {
        /// KeySt.
        state: InitialAttribute<bool>,
        /// KeyMod.
        mode: Option<EnumSettingCatalog<'a>>,
        /// Declared indicators in SCL order.
        indicators: Vec<PanelIndicator<'a>>,
    },
    /// ILED mode and at least one indicator state.
    Indicator {
        /// LedMod.
        mode: Option<EnumSettingCatalog<'a>>,
        /// Declared indicators in SCL order.
        indicators: Vec<PanelIndicator<'a>>,
    },
}

pub(super) fn is_indicator(name: &str) -> bool {
    name.strip_prefix("LedSt")
        .is_some_and(|suffix| suffix.bytes().all(|b| b.is_ascii_digit()))
}

/// Read a corporate IDOR, IHND or ILED instance, preserving each LED's name and catalog.
///
/// # Errors
/// Unsupported node or namespace, missing mandatory object, invalid declaration or value.
pub fn sto_panel_status(
    model: &InstanceModel,
    node_index: usize,
) -> Result<PanelStatus<'_>, IndicationError> {
    let template = sto_template(model, node_index, &["IDOR", "IHND", "ILED"])?;
    let flag = |name, mandatory| sto_boolean_status(model, node_index, template, name, mandatory);
    if template.class == "IDOR" {
        return Ok(PanelStatus::Door(flag("Dopn", true)?));
    }
    let key = template.class == "IHND";
    let mode_name = if key { "KeyMod" } else { "LedMod" };
    let state = |name: &str, cdc| {
        let ty = selected_object_type(&model.types, template, name)?;
        node_enum_status(model, node_index, ty, name, &[cdc])
    };
    let mut mode = None;
    let mut indicators = Vec::new();
    for object in &template.data_objects {
        if object.name == mode_name {
            mode = Some(state(mode_name, "ENC")?);
        } else if is_indicator(&object.name) {
            indicators.push(PanelIndicator {
                name: &object.name,
                state: state(&object.name, "ENS")?,
            });
        }
    }
    if key {
        Ok(PanelStatus::Key {
            state: flag("KeySt", false)?,
            mode,
            indicators,
        })
    } else if indicators.is_empty() {
        Err(IndicationError::Presence("LedSt"))
    } else {
        Ok(PanelStatus::Indicator { mode, indicators })
    }
}
