//! Shared control wire model/check/origin types.
/// Control model read from the peer's CF.ctlModel attribute.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ControlModel {
    /// Direct, normal security.
    DirectNormal,
    /// Select-before-operate, normal security.
    SboNormal,
    /// Direct, enhanced security with termination.
    DirectEnhanced,
    /// Select-before-operate, enhanced security.
    SboEnhanced,
}
impl ControlModel {
    pub(crate) fn sbo(self) -> bool {
        matches!(self, Self::SboNormal | Self::SboEnhanced)
    }
    pub(crate) fn enhanced(self) -> bool {
        matches!(self, Self::DirectEnhanced | Self::SboEnhanced)
    }
}
/// Explicit wire check bits, independent of any upstream API's integer masks.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ControlChecks(pub(crate) [u8; 1]);
impl ControlChecks {
    /// Set synchrocheck (wire bit 0) and interlock-check (wire bit 1).
    pub fn new(synchrocheck: bool, interlock: bool) -> Self {
        Self([(u8::from(synchrocheck) << 7) | (u8::from(interlock) << 6)])
    }
}
/// Bounded origin supplied explicitly by the application.
#[derive(Clone, Copy)]
pub struct ControlOrigin<'a> {
    /// IEC origin category, 0 through 8.
    pub category: u8,
    /// Origin identifier, at most 64 octets.
    pub identifier: &'a [u8],
}

impl core::fmt::Debug for ControlOrigin<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ControlOrigin")
            .field("category", &self.category)
            .finish_non_exhaustive()
    }
}

/// Correlated enhanced command termination; negative details are retained verbatim.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CommandTermination {
    /// Positive Oper information report.
    Success,
    /// LastApplError for this object, origin and control number.
    Failure {
        /// Peer error code.
        error: i64,
        /// Peer additional cause.
        additional_cause: i64,
    },
}
