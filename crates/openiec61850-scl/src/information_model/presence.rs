//! Presence rules shared by the information model and optional NSD importer.
/// Applicability of a condition in one concrete model context.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NsdPresenceRequirement {
    /// The target must exist.
    Required,
    /// Either presence or absence is valid.
    Optional,
    /// The target must not exist.
    Forbidden,
}

/// Built-in presence rules for a model with a uniform substitution capability.
/// An unspecified capability or an unsupported condition remains unevaluable.
#[derive(Clone, Copy, Debug, Default)]
pub struct NsdPresenceProfile {
    /// Explicit substitution capability for the selected model scope.
    pub substitution: Option<bool>,
}

impl NsdPresenceProfile {
    /// Evaluate a supported condition without allocating.
    pub fn requirement(self, condition: Option<&str>) -> Option<NsdPresenceRequirement> {
        use NsdPresenceRequirement::{Forbidden, Optional, Required};
        match condition? {
            "M" => Some(Required),
            "O" => Some(Optional),
            "F" => Some(Forbidden),
            "MFsubst" => self
                .substitution
                .map(|enabled| if enabled { Required } else { Forbidden }),
            _ => None,
        }
    }
}

/// Control capabilities declared for a selected data object.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct ControlPresence {
    /// The object supports select-before-operate.
    pub select_before_operate: bool,
    /// The object supports enhanced-security control.
    pub enhanced_security: bool,
}
impl ControlPresence {
    /// Evaluate a control-dependent presence condition for this object.
    pub fn requirement(self, condition: &str) -> Option<NsdPresenceRequirement> {
        let enabled = match condition {
            "MOsbo" => self.select_before_operate,
            "MOenhanced" => self.enhanced_security,
            _ => return None,
        };
        Some(if enabled {
            NsdPresenceRequirement::Required
        } else {
            NsdPresenceRequirement::Optional
        })
    }
}
