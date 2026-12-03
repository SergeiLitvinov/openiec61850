//! Discovery and mixed CO/data dispatch over the same retained model and connection.
use super::{
    BorrowedServerRequest, CallerMmsAccessPolicy, CallerMmsDirectoryDataServiceError,
    CallerMmsDirectoryDataServices, CallerMmsDirectoryLimits, CallerMmsLocalDataServices,
    CallerMmsModelDirectoryPolicy, CallerMmsServiceHandler, CallerNamedListDirectoryPolicy,
    CallerNamedListManagementPolicy,
};
use crate::server::{
    CallerMmsControlDataWorkspace,
    control_service::{
        CallerControlGroupHandler, CallerMmsControlGroup, ControlDispatch,
        ControlGroupAttributesPolicy, ControlGroupErrorPolicy, ControlServiceError,
        ControlServicePolicy,
    },
};

/// Original directory/data or explicit control dispatch refusal.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CallerMmsControlDirectoryError {
    /// Protected discovery or ordinary data service failed.
    Directory(CallerMmsDirectoryDataServiceError),
    /// Control composition failed before a complete reply could be produced.
    Control(ControlServiceError),
}
impl core::fmt::Display for CallerMmsControlDirectoryError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Directory(error) => error.fmt(f),
            Self::Control(error) => error.fmt(f),
        }
    }
}
impl core::error::Error for CallerMmsControlDirectoryError {}

impl<
    P: CallerMmsAccessPolicy
        + CallerNamedListManagementPolicy
        + CallerNamedListDirectoryPolicy
        + CallerMmsModelDirectoryPolicy
        + ControlGroupAttributesPolicy,
> CallerMmsLocalDataServices<'_, '_, '_, '_, '_, '_, '_, '_, P>
{
    /// Compose protected discovery, original CO lifecycle and ordinary data services.
    /// All views borrow the same original model, lists, association and policies. The
    /// control handler runs only after the original command and complete reply preflight.
    /// Ordinary-only Write retains its atomic batch semantics. Dropping the view releases
    /// every temporary borrow; the caller retains controls across requests and explicitly
    /// polls timers, publishes application feedback and disconnects the original owner.
    #[allow(
        clippy::too_many_arguments,
        reason = "Explicit independent caller-owned workspaces and policies"
    )]
    pub fn with_control_discovery<'a, C, H>(
        &'a mut self,
        directory: &'a mut [usize],
        directory_limits: CallerMmsDirectoryLimits,
        controls: &'a mut CallerMmsControlGroup<'_, '_, '_>,
        dispatch: &'a mut ControlDispatch<'_, '_, C, H>,
        workspace: &'a mut CallerMmsControlDataWorkspace<'_, '_>,
        errors: &'a mut impl ControlGroupErrorPolicy,
    ) -> CallerMmsDirectoryDataServices<
        impl CallerMmsServiceHandler<Error = CallerMmsControlDirectoryError> + 'a,
    >
    where
        C: ControlServicePolicy,
        H: CallerControlGroupHandler<Error = u16>,
    {
        let (directory_limits, limits) = self.directory_profile(directory_limits);
        let handler = move |request: BorrowedServerRequest<'_>, output: &mut [u8]| {
            if let crate::runner::BorrowedMmsRequest::GetVariableAccessAttributes {
                name,
                limits: types,
            } = request.value
                && let Some(size) = controls
                    .encode_control_attributes(
                        self.model,
                        crate::server::CallerMmsVariableAttributesRequest {
                            invoke_id: request.invoke_id,
                            name,
                            association: self.association,
                        },
                        crate::server::CallerMmsVariableAttributesLimits {
                            types,
                            max_response_bytes: limits.max_pdu_size,
                        },
                        self.policy,
                        output,
                    )
                    .map_err(CallerMmsControlDirectoryError::Control)?
            {
                return Ok(size);
            }
            if let Some(result) =
                self.dispatch_discovery(request, directory, directory_limits, output)
            {
                return result.map_err(CallerMmsControlDirectoryError::Directory);
            }
            if let Some(size) = self
                .handle_control_data(controls, request, dispatch, workspace, errors, output)
                .map_err(CallerMmsControlDirectoryError::Control)?
            {
                return Ok(size);
            }
            self.handle_service(request, output).map_err(|error| {
                CallerMmsControlDirectoryError::Directory(CallerMmsDirectoryDataServiceError::Data(
                    error,
                ))
            })
        };
        CallerMmsDirectoryDataServices { handler, limits }
    }
}
