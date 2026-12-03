//! Shared bounded enhanced termination correlation, without temporary containers.
use super::{
    BorrowedData, BorrowedType, BorrowedTypeDescription, BorrowedVariableAccess,
    CallerControlError, CallerIedClient, CallerIedClientError, CommandTermination, ControlOrigin,
    DataLimits, TypeLimits,
};
use crate::variable_access::{
    BorrowedAccessResult, ObjectName,
    information_report::{BorrowedInformationReport, InformationReportLimits},
};
/// Explicit association/application binding for one enhanced command.
/// Inputs must come from the exact original Oper schema and admitted command. This does
/// not authenticate a remote report or establish an atomic configuration snapshot.
#[derive(Clone, Copy)]
pub struct CallerTerminationBinding<'a> {
    oper: ObjectName<'a>,
    schema: BorrowedType<'a>,
    origin: ControlOrigin<'a>,
    number: u8,
    types: TypeLimits,
    data: DataLimits,
}

impl core::fmt::Debug for CallerTerminationBinding<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CallerTerminationBinding")
            .field("origin", &self.origin)
            .field("number", &self.number)
            .finish_non_exhaustive()
    }
}
impl<'a> CallerTerminationBinding<'a> {
    /// Validate explicit CO.Oper name, supported schema and bounded origin.
    /// # Errors
    /// Wrong address, origin or unsupported/beyond-quota schema.
    pub fn new(
        oper: ObjectName<'a>,
        schema: BorrowedType<'a>,
        origin: ControlOrigin<'a>,
        number: u8,
        types: TypeLimits,
        data: DataLimits,
    ) -> Result<Self, CallerControlError> {
        let ObjectName::DomainSpecific { domain_id, item_id } = oper else {
            return Err(CallerControlError::Schema);
        };
        if domain_id.is_empty()
            || !item_id.ends_with(b"$Oper")
            || item_id.split(|b| *b == b'$').nth(1) != Some(&b"CO"[..])
        {
            return Err(CallerControlError::Schema);
        }
        if origin.category > 8 || origin.identifier.len() > 64 {
            return Err(CallerControlError::Origin);
        }
        validate_control_schema(schema, types, data)?;
        Ok(Self {
            oper,
            schema,
            origin,
            number,
            types,
            data,
        })
    }
    /// Interpret an already envelope-validated report without outgoing operation mutation.
    /// Normal RPT/named-list reports, alternate selections, wrong object/origin/number,
    /// per-member failures and invalid positive values do not terminate this command.
    /// An Oper echo with a nonzero activation time is not a positive termination.
    /// LastApplError's five fields preserve signed error/additional-cause values verbatim.
    /// A matching diagnostic and Oper echo in one report form a negative outcome in either order.
    /// # Errors
    /// Variable/result count mismatch or distinct matching diagnostics in one report.
    pub fn correlate(
        self,
        report: BorrowedInformationReport<'_>,
    ) -> Result<Option<CommandTermination>, CallerControlError> {
        let BorrowedVariableAccess::ListOfVariables(variables) = report.variables else {
            return Ok(None);
        };
        if variables.iter().len() != report.results.iter().len() {
            return Err(CallerControlError::Value);
        }
        if variables
            .iter()
            .any(|variable| variable.alternate_access.is_some())
        {
            return Ok(None);
        }
        let mut diagnostic = None;
        let mut echoed = false;
        for (variable, result) in variables.iter().zip(report.results.iter()) {
            let BorrowedAccessResult::Success(BorrowedData::Structure(values)) = result else {
                continue;
            };
            let candidate = if variable.name == self.oper {
                let full = BorrowedData::Structure(values);
                if !self
                    .schema
                    .check_value(full, self.types, self.data)
                    .unwrap_or(false)
                {
                    continue;
                }
                let BorrowedTypeDescription::Structure(components) = self.schema.node() else {
                    continue;
                };
                let field = |wanted: &[u8]| {
                    components
                        .iter()
                        .position(|field| field.name == Some(wanted))
                        .and_then(|index| values.iter().nth(index))
                };
                let terminal_echo = match field(b"operTm") {
                    None => true,
                    Some(BorrowedData::UtcTime(bytes)) => bytes.len() == 8 && bytes[..7] == [0; 7],
                    _ => false,
                };
                if terminal_echo
                    && field(b"origin").is_some_and(|value| self.matches_origin(value))
                    && field(b"ctlNum") == Some(BorrowedData::Unsigned(u64::from(self.number)))
                {
                    Some(CommandTermination::Success)
                } else {
                    None
                }
            } else if variable.name == ObjectName::VmdSpecific(b"LastApplError")
                && values.iter().len() == 5
            {
                let mut fields = values.iter();
                match (
                    fields.next(),
                    fields.next(),
                    fields.next(),
                    fields.next(),
                    fields.next(),
                ) {
                    (
                        Some(BorrowedData::VisibleString(object)),
                        Some(BorrowedData::Integer(error)),
                        Some(origin),
                        Some(BorrowedData::Unsigned(number)),
                        Some(BorrowedData::Integer(additional_cause)),
                    ) if number == u64::from(self.number)
                        && self.matches_object(object)
                        && self.matches_origin(origin) =>
                    {
                        Some(CommandTermination::Failure {
                            error,
                            additional_cause,
                        })
                    }
                    _ => None,
                }
            } else {
                None
            };
            if let Some(candidate) = candidate {
                if candidate == CommandTermination::Success {
                    echoed = true;
                } else {
                    if diagnostic.is_some_and(|previous| previous != candidate) {
                        return Err(CallerControlError::TerminationConflict);
                    }
                    diagnostic = Some(candidate);
                }
            }
        }
        // A matching diagnostic and Oper echo in the same report form one negative outcome,
        // regardless of member order. Distinct matching diagnostics remain ambiguous.
        Ok(diagnostic.or(echoed.then_some(CommandTermination::Success)))
    }
    fn matches_origin(self, value: BorrowedData<'_>) -> bool {
        let BorrowedData::Structure(values) = value else {
            return false;
        };
        values.iter().len() == 2
            && values.iter().next() == Some(BorrowedData::Integer(i64::from(self.origin.category)))
            && values.iter().nth(1) == Some(BorrowedData::OctetString(self.origin.identifier))
    }
    fn matches_object(self, object: &[u8]) -> bool {
        let ObjectName::DomainSpecific { domain_id, item_id } = self.oper else {
            return false;
        };
        object.len() == domain_id.len() + 1 + item_id.len()
            && object.starts_with(domain_id)
            && object.get(domain_id.len()) == Some(&b'/')
            && object[domain_id.len() + 1..] == *item_id
    }
}
impl CallerIedClient<'_, '_, '_, '_> {
    /// Correlate retained enhanced termination DATA without retiring any Write invocation.
    /// Applications retain early terminations and still require original Oper acknowledgement.
    /// # Errors
    /// Existing MMS envelope quotas/state, binding count or conflicting outcome failure.
    pub fn accept_control_termination<E>(
        &self,
        binding: CallerTerminationBinding<'_>,
        limits: InformationReportLimits,
    ) -> Result<Option<CommandTermination>, CallerIedClientError<E>> {
        binding
            .correlate(self.client.accept_information_report(limits)?)
            .map_err(CallerIedClientError::Control)
    }
}

/// Validate the complete bounded supported named control structure independently of ctlVal.
/// # Errors
/// Unsupported/missing/duplicate fields or complete type/Data quota/shape failure.
pub fn validate_control_schema(
    schema: BorrowedType<'_>,
    types: TypeLimits,
    data: DataLimits,
) -> Result<(), CallerControlError> {
    // Validates the complete type tree even though Boolean cannot match its Structure root.
    schema
        .check_value(BorrowedData::Boolean(false), types, data)
        .map_err(|_| CallerControlError::Value)?;
    let BorrowedTypeDescription::Structure(components) = schema.node() else {
        return Err(CallerControlError::Schema);
    };
    if !(5..=7).contains(&components.iter().len()) {
        return Err(CallerControlError::Schema);
    }
    let mut seen = 0u8;
    for field in components.iter() {
        let bit = match field.name {
            Some(b"ctlVal") => 1,
            Some(b"operTm") => 2,
            Some(b"origin") => 4,
            Some(b"ctlNum") => 8,
            Some(b"T") => 16,
            Some(b"Test") => 32,
            Some(b"Check") => 64,
            _ => return Err(CallerControlError::Schema),
        };
        if seen & bit != 0 {
            return Err(CallerControlError::Schema);
        }
        seen |= bit;
    }
    if seen & 0b0011_1101 != 0b0011_1101 {
        return Err(CallerControlError::Schema);
    }
    Ok(())
}
