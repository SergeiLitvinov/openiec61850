//! Merge LG and original model names using the shared protected directory page engine.
use super::{
    BorrowedMmsRequest, BorrowedServerRequest, CallerConfirmedPduHandler, CallerMmsErrorResponder,
    CallerMmsLcbServiceError, ErrorClass, Lg, buffered,
};
use openiec61850_mms::{
    server::{
        CallerMmsDirectoryLimits, CallerMmsModelDirectoryCandidate, CallerMmsModelDirectoryPolicy,
        CallerMmsModelDirectoryRequest, CallerMmsServiceAdapter, ServerServiceLimits,
    },
    services::NameListLimits,
};
struct Visibility {
    model_rows: usize,
    model: bool,
    lg: bool,
}
impl CallerMmsModelDirectoryPolicy for Visibility {
    fn authorize_model_directory(&mut self, _: CallerMmsModelDirectoryRequest<'_>) -> bool {
        self.model || self.lg
    }
    fn authorize_model_directory_candidate(
        &mut self,
        c: CallerMmsModelDirectoryCandidate<'_>,
    ) -> bool {
        if c.model_index < self.model_rows {
            self.model
        } else {
            self.lg
        }
    }
}
impl Lg<'_> {
    pub(super) fn directory(
        &mut self,
        context: &mut buffered::Context<'_, '_, '_, '_>,
        request: &[u8],
        output: &mut [u8],
        mut limits: ServerServiceLimits,
    ) -> Result<usize, ()> {
        let config = context.model.config;
        let maximum = config.maximum_pdu.min(output.len());
        limits.max_pdu_size = maximum;
        limits.negative.max_pdu_size = maximum;
        let mut visibility = Visibility {
            model_rows: context.model.model.len(),
            model: context.policy.permissions & 16 != 0,
            lg: self.workspace.metadata_permissions & 1 != 0,
        };
        let names = self
            .binding
            .metadata_names_into(&mut self.workspace.names)
            .map_err(|_| ())?;
        let mut handler = |request: BorrowedServerRequest<'_>, output: &mut [u8]| {
            let BorrowedMmsRequest::GetNameList(query) = request.value else {
                return Err(CallerMmsLcbServiceError::Access);
            };
            context
                .model
                .model
                .encode_directory_with_names_authorized_into(
                    CallerMmsModelDirectoryRequest {
                        invoke_id: request.invoke_id,
                        query,
                        association: context.policy.association,
                    },
                    CallerMmsDirectoryLimits {
                        page: NameListLimits {
                            max_identifiers: config.maximum_batch,
                            max_identifier_length: config.maximum_identifier_bytes,
                        },
                        max_response_bytes: maximum,
                        max_name_comparisons: config.maximum_work,
                    },
                    &mut visibility,
                    self.workspace.directory,
                    &names,
                    output,
                )
                .map_err(CallerMmsLcbServiceError::Directory)
        };
        if self.policy.has_error == 0 {
            return CallerMmsServiceAdapter::new(&mut handler, limits)
                .handle_pdu(request, output)
                .map_err(|_| ());
        }
        let classes = [ErrorClass {
            class: u8::try_from(self.policy.error_class).map_err(|_| ())?,
            value: self.policy.error_value,
        }];
        let mut map = |_: BorrowedServerRequest<'_>, _: &CallerMmsLcbServiceError| Some(0);
        CallerMmsErrorResponder::new(&mut handler, &mut map, &classes, limits)
            .map_err(|_| ())?
            .adapter()
            .handle_pdu(request, output)
            .map_err(|_| ())
    }
}
