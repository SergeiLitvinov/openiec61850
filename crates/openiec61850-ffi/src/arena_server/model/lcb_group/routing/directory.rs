//! Merged engineering/model discovery, independent of value and configuration rights.
use super::{ModelState, OpenIec61850ArenaModelPolicy};
use crate::arena_server::model::lcb_group::{Endpoint, Slots};
use core::{mem::MaybeUninit, slice};
use openiec61850_mms::{
    runner::BorrowedMmsRequest,
    server::{
        BorrowedServerRequest, CallerMmsDirectoryLimits, CallerMmsLcbGroupService,
        CallerMmsLcbServiceError, CallerMmsModelDirectoryCandidate, CallerMmsModelDirectoryPolicy,
        CallerMmsModelDirectoryRequest, ServerServiceLimits,
    },
    services::NameListLimits,
    variable_access::ObjectName,
};
pub(in crate::arena_server::model) struct Workspace<'a> {
    pub names: &'a mut [[[u8; 64]; 11]],
    pub references: &'a mut [MaybeUninit<ObjectName<'static>>],
    pub directory: &'a mut [usize],
    pub visibility: &'a [bool],
    pub controls: usize,
}
pub(super) fn serve(
    model: &ModelState,
    group: &CallerMmsLcbGroupService<'_, '_, '_, Endpoint<'_>>,
    request: BorrowedServerRequest<'_>,
    workspace: &mut Workspace<'_>,
    policy: OpenIec61850ArenaModelPolicy,
    limits: &ServerServiceLimits,
    output: &mut [u8],
) -> Result<usize, CallerMmsLcbServiceError> {
    let BorrowedMmsRequest::GetNameList(query) = request.value else {
        return Err(CallerMmsLcbServiceError::Access);
    };
    let slots: &mut [MaybeUninit<ObjectName<'_>>] = unsafe {
        slice::from_raw_parts_mut(
            workspace.references.as_mut_ptr().cast(),
            workspace.controls * 11,
        )
    };
    let mut names = Slots::new(slots);
    for _ in 0..workspace.controls * 11 {
        names.push(ObjectName::VmdSpecific(b""));
    }
    group.directory_names_into(workspace.names, names.as_mut())?;
    let config = model.config;
    let mut visibility = Visibility {
        model_rows: model.model.len(),
        model: policy.permissions & 16 != 0,
        lg: workspace.visibility,
    };
    model
        .model
        .encode_directory_with_names_authorized_into(
            CallerMmsModelDirectoryRequest {
                invoke_id: request.invoke_id,
                query,
                association: policy.association,
            },
            CallerMmsDirectoryLimits {
                page: NameListLimits {
                    max_identifiers: config.maximum_batch,
                    max_identifier_length: config.maximum_identifier_bytes,
                },
                max_response_bytes: limits.max_pdu_size,
                max_name_comparisons: config.maximum_work,
            },
            &mut visibility,
            workspace.directory,
            names.as_mut(),
            output,
        )
        .map_err(CallerMmsLcbServiceError::Directory)
}
struct Visibility<'a> {
    model_rows: usize,
    model: bool,
    lg: &'a [bool],
}
impl CallerMmsModelDirectoryPolicy for Visibility<'_> {
    fn authorize_model_directory(&mut self, _: CallerMmsModelDirectoryRequest<'_>) -> bool {
        self.model || self.lg.iter().any(|v| *v)
    }
    fn authorize_model_directory_candidate(
        &mut self,
        candidate: CallerMmsModelDirectoryCandidate<'_>,
    ) -> bool {
        if candidate.model_index < self.model_rows {
            self.model
        } else {
            self.lg[(candidate.model_index - self.model_rows) / 11]
        }
    }
}
