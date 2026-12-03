//! Whole live RCB values reuse the original scalar source and per-field permissions.
use super::group::ScalarSource;
use super::{
    A, BorrowedAccessResult, BorrowedAccessResults, BorrowedReadRequest, BorrowedVariables,
    CallerMmsRcbAccessPolicy, CallerMmsRcbService, CallerMmsRcbServiceError, CallerRcbAttribute,
    CallerRcbReference, VariableAccessError, VariableAccessLimits, explicit, preflight, resolve,
    variable_access, writer,
};
/// Exact original read target; buffered structures require attached original history.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CallerMmsRcbReadTarget {
    /// One existing class-specific scalar.
    Attribute(CallerRcbAttribute),
    /// Complete class-specific RCB in original wire order; BR includes attached history metadata.
    Control,
}
impl CallerMmsRcbReadTarget {
    pub(super) fn attribute(self) -> Result<CallerRcbAttribute, CallerMmsRcbServiceError> {
        match self {
            Self::Attribute(a) => Ok(a),
            Self::Control => Err(CallerMmsRcbServiceError::Access),
        }
    }
}
pub(super) fn resolve_read(
    reference: CallerRcbReference<'_>,
    variable: variable_access::BorrowedVariableSpecification<'_>,
    limits: VariableAccessLimits,
) -> Result<CallerMmsRcbReadTarget, CallerMmsRcbServiceError> {
    if variable.alternate_access.is_some() {
        return Err(CallerMmsRcbServiceError::Access);
    }
    let mut name = [0; 64];
    if reference
        .control_into(limits.max_identifier_length, &mut name)
        .map_err(CallerMmsRcbServiceError::Scalar)?
        == variable.name
    {
        return Ok(CallerMmsRcbReadTarget::Control);
    }
    let mut scalar = [CallerRcbAttribute::Unbuffered(A::ReportId)];
    resolve(
        reference,
        BorrowedVariables::from_slice(&[variable]),
        &mut scalar,
        limits,
    )?;
    Ok(CallerMmsRcbReadTarget::Attribute(scalar[0]))
}
impl<P: CallerMmsRcbAccessPolicy + ?Sized> CallerMmsRcbService<'_, '_, '_, '_, '_, '_, P> {
    fn encode_structured_read(
        &self,
        id: u32,
        request: BorrowedReadRequest<'_>,
        w: &mut writer::Writer<'_>,
    ) -> Result<(), VariableAccessError> {
        let vars = explicit(request.variables).expect("validated original RCB read");
        let encoding = self.limits.services.variables;
        variable_access::borrowed::encode_read_response_with(
            id,
            request
                .specification_with_result
                .then_some(request.variables),
            vars.len(),
            encoding,
            |w| {
                for variable in vars.iter() {
                    let target = resolve_read(self.binding.reference, variable, encoding)
                        .expect("validated original RCB target");
                    self.with_value(target, |value| {
                        variable_access::borrowed::encode_access_results(
                            BorrowedAccessResults::from_slice(&[BorrowedAccessResult::Success(
                                value,
                            )]),
                            encoding,
                            w,
                        )
                    })?;
                }
                Ok(())
            },
            w,
        )
    }
    pub(super) fn read_structured(
        &mut self,
        id: u32,
        request: BorrowedReadRequest<'_>,
        output: &mut [u8],
    ) -> Result<usize, CallerMmsRcbServiceError> {
        let vars = explicit(request.variables)?;
        writer::measured(|w| {
            variable_access::requests::encode_read(id, request, self.limits.services.variables, w)
        })?;
        for variable in vars.iter() {
            self.validate_target(resolve_read(
                self.binding.reference,
                variable,
                self.limits.services.variables,
            )?)?;
        }
        preflight(output.len().min(self.limits.max_pdu_size), |w| {
            self.encode_structured_read(id, request, w)
        })?;
        if !self.policy.authorize_batch(self.context, false, vars.len()) {
            return Err(CallerMmsRcbServiceError::Denied(None));
        }
        for (index, variable) in vars.iter().enumerate() {
            self.authorize_read_target(
                index,
                resolve_read(
                    self.binding.reference,
                    variable,
                    self.limits.services.variables,
                )?,
            )?;
        }
        writer::encode_into(output, |w| self.encode_structured_read(id, request, w))
            .map_err(Into::into)
    }
    pub(super) fn authorize_read_target(
        &mut self,
        index: usize,
        target: CallerMmsRcbReadTarget,
    ) -> Result<(), CallerMmsRcbServiceError> {
        let allow = match target {
            CallerMmsRcbReadTarget::Attribute(attribute) => {
                self.policy
                    .authorize_attribute(self.context, index, attribute, None)
            }
            CallerMmsRcbReadTarget::Control => {
                if !self
                    .policy
                    .authorize_read_control(self.context, index, self.binding.reference)
                {
                    return Err(CallerMmsRcbServiceError::Denied(Some(index)));
                }
                super::attributes(self.binding.reference.class()).all(|a| {
                    self.policy
                        .authorize_attribute(self.context, index, a, None)
                })
            }
        };
        if allow {
            Ok(())
        } else {
            Err(CallerMmsRcbServiceError::Denied(Some(index)))
        }
    }
}
