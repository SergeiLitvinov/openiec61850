//! Shared complete response encoders over staged caller Data and per-member outcomes.
pub(super) use super::super::limits::{data_intersection, intersection};
use super::{
    Batch, CallerMmsControlDataWorkspace, ControlServiceError, VariableAccessLimits, WriteResult,
    writer,
};
use crate::{
    data::{self, BorrowedData, DataLimits},
    variable_access::{
        self, BorrowedAccessResult, BorrowedAccessResults, BorrowedWriteResults,
        VariableAccessError,
    },
};
pub(super) fn fit(required: usize, available: usize) -> Result<(), ControlServiceError> {
    if required > available {
        Err(ControlServiceError::Capacity { required })
    } else {
        Ok(())
    }
}
pub(super) fn write(
    batch: &Batch<'_>,
    outcomes: &[WriteResult],
    limits: VariableAccessLimits,
    w: &mut writer::Writer<'_>,
) -> Result<(), VariableAccessError> {
    variable_access::borrowed::encode_write_response(
        batch.invoke,
        BorrowedWriteResults::from_slice(&outcomes[..batch.variables.len()]),
        limits,
        w,
    )
}
pub(super) fn read(
    batch: &Batch<'_>,
    workspace: &CallerMmsControlDataWorkspace<'_, '_>,
    limits: VariableAccessLimits,
    worst: bool,
    w: &mut writer::Writer<'_>,
) -> Result<(), VariableAccessError> {
    let count = batch.variables.len();
    variable_access::borrowed::encode_read_response_with(
        batch.invoke,
        batch.specification.then_some(batch.original),
        count,
        limits,
        |w| {
            for index in 0..count {
                let failure = BorrowedAccessResult::Failure(i64::MIN);
                let result = match workspace.outcomes[index] {
                    WriteResult::Failure(code) => BorrowedAccessResult::Failure(code),
                    WriteResult::Success => {
                        let bytes = workspace.values[index].prepared().ok_or(
                            VariableAccessError::MissingField("staged control/data Read"),
                        )?;
                        let value = data::decode_data_borrowed_with_limits(bytes, limits.data)?;
                        let success = BorrowedAccessResult::Success(value);
                        if worst && size(success, limits)? < size(failure, limits)? {
                            failure
                        } else {
                            success
                        }
                    }
                };
                variable_access::borrowed::encode_access_results(
                    BorrowedAccessResults::from_slice(&[result]),
                    limits,
                    w,
                )?;
            }
            Ok(())
        },
        w,
    )
}
fn size(
    result: BorrowedAccessResult<'_>,
    limits: VariableAccessLimits,
) -> Result<usize, VariableAccessError> {
    writer::measured(|w| {
        variable_access::borrowed::encode_access_results(
            BorrowedAccessResults::from_slice(&[result]),
            limits,
            w,
        )
    })
}
// Keep payload construction shared with the singleton endpoint path.
pub(super) fn value(
    value: BorrowedData<'_>,
    limits: DataLimits,
    out: &mut [u8],
) -> Result<usize, ControlServiceError> {
    Ok(data::encode_data_into_with_limits(value, limits, out)?)
}
