//! Shared schema-bound command parsing and unsolicited control outcome encoding.
use super::{
    BorrowedAccessResult, BorrowedAccessResults, BorrowedData, BorrowedDataValues,
    BorrowedInformationReport, BorrowedReadRequest, BorrowedType, BorrowedTypeDescription,
    BorrowedVariableAccess, BorrowedVariables, BorrowedWriteResults, CheckOptions, ControlBinding,
    ControlOrigin, ControlServiceError, DataLimits, ObjectName, TypeLimits, VariableAccessError,
    VariableAccessLimits, WriteResult, validate_control_schema, variable_access, writer,
};
#[derive(Clone, Copy, Debug)]
pub(super) struct Command<'a> {
    pub value: BorrowedData<'a>,
    pub origin: ControlOrigin<'a>,
    pub number: u8,
    pub test: bool,
    pub checks: CheckOptions,
    pub at: Option<[u8; 8]>,
    operate_time_index: Option<usize>,
}
impl Command<'_> {
    pub fn same_selection(self, other: Self) -> bool {
        self.value == other.value
            && self.origin == other.origin
            && self.number == other.number
            && self.test == other.test
            && self.checks == other.checks
            && self.at == other.at
    }
    pub fn same_command(self, other: Self) -> bool {
        self.origin == other.origin && self.number == other.number
    }
    pub fn matches_operate(mut self, mut other: Self) -> bool {
        // SBOw selects command parameters; activation is decided by the subsequent Oper.
        // In particular, the public upstream selectWithValue API sends a zero operTm.
        self.at = None;
        other.at = None;
        self.same_selection(other)
    }
}
pub(super) fn parse<'a>(
    value: BorrowedData<'a>,
    schema: BorrowedType<'_>,
    types: TypeLimits,
    data: DataLimits,
) -> Result<Command<'a>, ControlServiceError> {
    validate_control_schema(schema, types, data).map_err(|_| ControlServiceError::Schema)?;
    if !schema
        .check_value(value, types, data)
        .map_err(|_| ControlServiceError::Schema)?
    {
        return Err(ControlServiceError::Schema);
    }
    let (BorrowedData::Structure(values), BorrowedTypeDescription::Structure(fields)) =
        (value, schema.node())
    else {
        return Err(ControlServiceError::Schema);
    };
    let field = |wanted: &[u8]| {
        fields
            .iter()
            .position(|f| f.name == Some(wanted))
            .and_then(|i| values.iter().nth(i))
    };
    let Some(BorrowedData::Structure(origin)) = field(b"origin") else {
        return Err(ControlServiceError::Schema);
    };
    let (Some(BorrowedData::Integer(category)), Some(BorrowedData::OctetString(identifier))) =
        (origin.iter().next(), origin.iter().nth(1))
    else {
        return Err(ControlServiceError::Schema);
    };
    if origin.len() != 2 || !(0..=8).contains(&category) || identifier.len() > 64 {
        return Err(ControlServiceError::Schema);
    }
    let Some(BorrowedData::Unsigned(number)) = field(b"ctlNum") else {
        return Err(ControlServiceError::Schema);
    };
    let number = u8::try_from(number).map_err(|_| ControlServiceError::Schema)?;
    let Some(BorrowedData::Boolean(test)) = field(b"Test") else {
        return Err(ControlServiceError::Schema);
    };
    if !matches!(field(b"T"),Some(BorrowedData::UtcTime(bytes)) if bytes.len()==8) {
        return Err(ControlServiceError::Schema);
    }
    let operate_time_index = fields
        .iter()
        .position(|field| field.name == Some(b"operTm"));
    let at = match operate_time_index.and_then(|index| values.iter().nth(index)) {
        None => None,
        Some(BorrowedData::UtcTime(bytes)) if bytes.len() == 8 => {
            let bytes: [u8; 8] = bytes.try_into().map_err(|_| ControlServiceError::Schema)?;
            // UTC octet 7 is time quality, not part of seconds/fraction.
            if bytes[..7] == [0; 7] {
                None
            } else {
                Some(bytes)
            }
        }
        _ => return Err(ControlServiceError::Schema),
    };
    let checks = match field(b"Check") {
        None => CheckOptions::default(),
        Some(BorrowedData::BitString(bits)) if bits.unused_bits == 6 && bits.bytes.len() == 1 => {
            CheckOptions::new(bits.bytes[0] & 0x40 != 0, bits.bytes[0] & 0x80 != 0)
        }
        _ => return Err(ControlServiceError::Schema),
    };
    Ok(Command {
        value: field(b"ctlVal").ok_or(ControlServiceError::Schema)?,
        origin: ControlOrigin {
            category: u8::try_from(category).map_err(|_| ControlServiceError::Schema)?,
            identifier,
        },
        number,
        test,
        checks,
        at,
        operate_time_index,
    })
}
pub(super) fn information<R>(
    binding: ControlBinding<'_>,
    command: Command<'_>,
    payload: BorrowedData<'_>,
    failure: Option<(i64, i64)>,
    emit: impl FnOnce(BorrowedInformationReport<'_>) -> R,
) -> R {
    outcome(binding, command, payload, failure, false, emit)
}

/// Write a command-specific diagnostic without copying its variable-length reference.
pub(super) fn named_diagnostic(
    binding: ControlBinding<'_>,
    suffix: &[u8],
    command: Command<'_>,
    failure: (i64, i64),
    limits: super::information_report::InformationReportLimits,
    writer: &mut writer::Writer<'_>,
) -> Result<(), ControlServiceError> {
    use crate::data::{self, DataError, STRUCTURE, VISIBLE_STRING};
    let prefix = binding
        .oper_reference
        .as_bytes()
        .strip_suffix(b"Oper")
        .ok_or(ControlServiceError::Schema)?;
    let length = prefix
        .len()
        .checked_add(suffix.len())
        .ok_or(ControlServiceError::Schema)?;
    let bounds = limits.variables.data;
    if length > bounds.max_value_octets {
        return Err(DataError::ResourceLimitExceeded {
            resource: "value octets",
            limit: bounds.max_value_octets,
        }
        .into());
    }
    let origin = [
        BorrowedData::Integer(i64::from(command.origin.category)),
        BorrowedData::OctetString(command.origin.identifier),
    ];
    let fields = [
        BorrowedData::VisibleString(prefix),
        BorrowedData::Integer(failure.0),
        BorrowedData::Structure(BorrowedDataValues::from_slice(&origin)),
        BorrowedData::Unsigned(u64::from(command.number)),
        BorrowedData::Integer(failure.1),
    ];
    // Check nesting, count and primitive constraints using the same Data validation.
    // The command suffix is an internal ASCII literal.
    data::validate_data_fragment(
        BorrowedData::Structure(BorrowedDataValues::from_slice(&fields)),
        0,
        &mut 0,
        bounds,
    )?;
    let diagnostic = |writer: &mut writer::Writer<'_>| {
        writer.tlv_with(STRUCTURE, |writer| {
            writer.header(VISIBLE_STRING, length)?;
            writer.raw(prefix)?;
            writer.raw(suffix)?;
            for &field in &fields[1..] {
                data::write_data_fragment(field, writer)?;
            }
            Ok::<(), DataError>(())
        })
    };
    if writer::measured(diagnostic)? > bounds.max_encoded_size {
        return Err(DataError::ResourceLimitExceeded {
            resource: "encoded size",
            limit: bounds.max_encoded_size,
        }
        .into());
    }
    let names = [ObjectName::VmdSpecific(b"LastApplError")];
    super::information_report::encode_report_results(
        BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(&names)),
        1,
        limits,
        writer,
        |writer| diagnostic(writer).map_err(VariableAccessError::from),
    )?;
    Ok(())
}
/// A failed execution carries diagnostics followed by the original Oper echo in one report.
/// Admission refusal uses `information` and must not signal execution completion.
pub(super) fn completion_information<R>(
    binding: ControlBinding<'_>,
    command: Command<'_>,
    payload: BorrowedData<'_>,
    failure: Option<(i64, i64)>,
    emit: impl FnOnce(BorrowedInformationReport<'_>) -> R,
) -> R {
    if failure.is_none()
        && let Some(index) = command.operate_time_index
        && let BorrowedData::Structure(fields) = payload
    {
        // Schema admission bounds the command to seven fields. Keep the
        // retained Oper intact and clear operTm only in the termination echo.
        let mut echo = [BorrowedData::Boolean(false); 7];
        for (output, field) in echo.iter_mut().zip(fields.iter()) {
            *output = field;
        }
        echo[index] = BorrowedData::UtcTime(&[0; 8]);
        return outcome(
            binding,
            command,
            BorrowedData::Structure(BorrowedDataValues::from_slice(&echo[..fields.len()])),
            failure,
            true,
            emit,
        );
    }
    outcome(binding, command, payload, failure, true, emit)
}
pub(super) fn outcome<R>(
    binding: ControlBinding<'_>,
    command: Command<'_>,
    payload: BorrowedData<'_>,
    failure: Option<(i64, i64)>,
    completion: bool,
    emit: impl FnOnce(BorrowedInformationReport<'_>) -> R,
) -> R {
    let origin = [
        BorrowedData::Integer(i64::from(command.origin.category)),
        BorrowedData::OctetString(command.origin.identifier),
    ];
    let error = failure.unwrap_or((0, 0));
    let diagnostic = [
        BorrowedData::VisibleString(binding.oper_reference.as_bytes()),
        BorrowedData::Integer(error.0),
        BorrowedData::Structure(BorrowedDataValues::from_slice(&origin)),
        BorrowedData::Unsigned(u64::from(command.number)),
        BorrowedData::Integer(error.1),
    ];
    let names = [
        if failure.is_some() {
            ObjectName::VmdSpecific(b"LastApplError")
        } else {
            binding.oper
        },
        binding.oper,
    ];
    let values = [
        BorrowedAccessResult::Success(if failure.is_some() {
            BorrowedData::Structure(BorrowedDataValues::from_slice(&diagnostic))
        } else {
            payload
        }),
        BorrowedAccessResult::Success(payload),
    ];
    let count = if completion && failure.is_some() {
        2
    } else {
        1
    };
    emit(BorrowedInformationReport {
        variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(
            &names[..count],
        )),
        results: BorrowedAccessResults::from_slice(&values[..count]),
    })
}
pub(super) fn fit(required: usize, available: usize) -> Result<(), ControlServiceError> {
    if required > available {
        Err(ControlServiceError::Capacity { required })
    } else {
        Ok(())
    }
}
pub(super) fn read(
    id: u32,
    request: BorrowedReadRequest<'_>,
    value: BorrowedData<'_>,
    limits: VariableAccessLimits,
    w: &mut writer::Writer<'_>,
) -> Result<(), VariableAccessError> {
    let values = [BorrowedAccessResult::Success(value)];
    let values = BorrowedAccessResults::from_slice(&values);
    variable_access::borrowed::encode_read_response_with(
        id,
        request
            .specification_with_result
            .then_some(request.variables),
        1,
        limits,
        |w| variable_access::borrowed::encode_access_results(values, limits, w),
        w,
    )
}
pub(super) fn write(
    id: u32,
    result: WriteResult,
    limits: VariableAccessLimits,
    w: &mut writer::Writer<'_>,
) -> Result<(), VariableAccessError> {
    variable_access::borrowed::encode_write_response(
        id,
        BorrowedWriteResults::from_slice(&[result]),
        limits,
        w,
    )
}
