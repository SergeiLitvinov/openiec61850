//! Explicit isolated-lab admission, shared by the device and its no-heap host checks.
use openiec61850_mms::server::*;
pub struct LabPolicy {
    pub specialized: bool,
}
impl openiec61850_mms::server::control_service::ControlGroupAttributesPolicy for LabPolicy {
    fn authorize_control_attributes(
        &mut self,
        _: openiec61850_mms::server::control_service::ControlGroupAttributesAccess<'_>,
    ) -> bool {
        self.specialized
    }
}
impl CallerMmsAccessPolicy for LabPolicy {
    fn authorize_batch(&mut self, _: CallerMmsAccessBatch<'_>) -> bool {
        true
    }
    fn authorize_named_list(&mut self, _: CallerMmsNamedListAccess<'_>) -> bool {
        self.specialized
    }
    fn authorize_member(&mut self, _: CallerMmsAccessRequest<'_>) -> bool {
        true
    }
}
impl CallerNamedListManagementPolicy for LabPolicy {
    fn authorize_attributes(&mut self, _: CallerNamedListAttributesAccess<'_>) -> bool {
        self.specialized
    }
} // Dynamic Define/Delete remain denied.
impl CallerNamedListDirectoryPolicy for LabPolicy {
    fn authorize_directory(&mut self, _: CallerNamedListDirectoryRequest<'_>) -> bool {
        true
    }
    fn authorize_directory_entry(&mut self, _: CallerNamedListDirectoryEntryAccess<'_>) -> bool {
        true
    }
}
impl CallerMmsModelDirectoryPolicy for LabPolicy {
    fn authorize_variable_attributes(&mut self, _: CallerMmsVariableAttributesAccess<'_>) -> bool {
        true
    }
    fn authorize_model_directory(&mut self, _: CallerMmsModelDirectoryRequest<'_>) -> bool {
        true
    }
    fn authorize_model_directory_candidate(
        &mut self,
        _: CallerMmsModelDirectoryCandidate<'_>,
    ) -> bool {
        true
    }
}
