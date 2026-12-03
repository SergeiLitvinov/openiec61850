//! Explicit immutable Read contracts retained in caller bytes, without fingerprints or allocation.
use super::{
    BorrowedMmsClient, BorrowedMmsRequest, BorrowedMmsResponse, BorrowedMmsRunnerError,
    MmsOperation, MmsResponseLimits, TypedMmsClientError,
};
use crate::variable_access::{
    self, BorrowedReadRequest, BorrowedVariableAccess, BorrowedVariables, VariableAccessError,
    VariableAccessLimits,
};
use crate::writer;
use openiec61850_ber::SliceEncodeError;

/// Original Read request and expected returned members, detached into caller-owned storage.
/// Explicit requests retain their own ordered names/selections. Named requests require an explicit
/// application-resolved snapshot: this type cannot prove that snapshot belongs to the remote list.
/// Use the same contract for queue and acceptance on the same live client association. It contains
/// no client identity or reconnect generation; it does not authorize rebinding across associations.
/// Immutable borrows protect the stored contract until it is consumed by `into_buffer`.
#[derive(Debug)]
pub struct CallerMmsReadContract<'memory> {
    bytes: &'memory mut [u8],
    request_length: usize,
    total_length: usize,
    id: u32,
    limits: VariableAccessLimits,
}
impl<'memory> CallerMmsReadContract<'memory> {
    /// Retain a request with specification-with-result enabled and, for named lists, resolved members.
    /// Explicit requests accept no snapshot or an exactly matching snapshot. Named requests require
    /// one, retaining the scoped list name separately from the expected explicit members.
    /// Entire input/size/capacity preflight precedes writes; errors preserve the complete buffer.
    /// The request and snapshot arrays need not survive this call. Success preserves the unused tail.
    /// # Errors
    /// Disabled specification flag, absent/inconsistent snapshot, names/selections/quotas or capacity.
    pub fn new(
        id: u32,
        request: BorrowedReadRequest<'_>,
        resolved: Option<BorrowedVariables<'_>>,
        limits: VariableAccessLimits,
        bytes: &'memory mut [u8],
    ) -> Result<Self, VariableAccessError> {
        if !request.specification_with_result {
            return Err(VariableAccessError::MissingField(
                "Read contract specification-with-result",
            ));
        }
        let snapshot = match request.variables {
            BorrowedVariableAccess::ListOfVariables(variables) => {
                if resolved.is_some_and(|resolved| resolved != variables) {
                    return Err(VariableAccessError::ReadSpecificationMismatch);
                }
                None
            }
            BorrowedVariableAccess::VariableListName(_) => Some(BorrowedReadRequest {
                specification_with_result: true,
                variables: BorrowedVariableAccess::ListOfVariables(resolved.ok_or(
                    VariableAccessError::MissingField("resolved named Read members"),
                )?),
            }),
        };
        let measure = |request| {
            writer::measured(|writer| {
                variable_access::requests::encode_read(id, request, limits, writer)
            })
        };
        let request_length = measure(request)?;
        let snapshot_length = snapshot.map(measure).transpose()?.unwrap_or(0);
        let total_length = request_length
            .checked_add(snapshot_length)
            .ok_or(SliceEncodeError::SizeOverflow)?;
        if bytes.len() < total_length {
            return Err(SliceEncodeError::BufferTooSmall {
                required: total_length,
            }
            .into());
        }
        variable_access::encode_read_request_into_with_limits(
            id,
            request,
            limits,
            &mut bytes[..request_length],
        )?;
        if let Some(snapshot) = snapshot {
            variable_access::encode_read_request_into_with_limits(
                id,
                snapshot,
                limits,
                &mut bytes[request_length..total_length],
            )?;
        }
        Ok(Self {
            bytes,
            request_length,
            total_length,
            id,
            limits,
        })
    }
    /// Original invoke ID. Local cancellation does not fence remote replies; recycle only when
    /// the prior operation can no longer deliver a response on this association.
    pub const fn invoke_id(&self) -> u32 {
        self.id
    }
    /// Occupied caller bytes, including any detached named-list snapshot.
    pub const fn encoded_len(&self) -> usize {
        self.total_length
    }
    /// Original immutable request, borrowing retained caller bytes.
    /// # Panics
    /// Only if internal immutable validated wire invariants are violated.
    pub fn request(&self) -> BorrowedReadRequest<'_> {
        variable_access::decode_read_request_borrowed_with_limits(
            &self.bytes[..self.request_length],
            self.limits,
        )
        .expect("immutable validated Read contract")
        .1
    }
    /// Ordered explicit members expected in the response, with exact scope and AlternateAccess.
    /// # Panics
    /// Only if internal immutable validated wire invariants are violated.
    pub fn expected_variables(&self) -> BorrowedVariables<'_> {
        let bytes = if self.request_length == self.total_length {
            &self.bytes[..self.request_length]
        } else {
            &self.bytes[self.request_length..self.total_length]
        };
        let request = variable_access::decode_read_request_borrowed_with_limits(bytes, self.limits)
            .expect("immutable validated Read members")
            .1;
        let BorrowedVariableAccess::ListOfVariables(variables) = request.variables else {
            unreachable!("retained explicit member contract")
        };
        variables
    }
    /// Recover the complete original caller buffer, including unused tail.
    pub fn into_buffer(self) -> &'memory mut [u8] {
        self.bytes
    }
}
impl BorrowedMmsClient<'_, '_, '_> {
    /// Queue exactly the detached contract request using its original ID and encoding quotas.
    /// Caller bytes are immutable; protocol/metadata admission retains existing atomicity.
    /// # Errors
    /// Existing queue phase, metadata, codec, protocol or lower admission errors.
    pub fn queue_read_with_contract<E>(
        &mut self,
        deadline: u64,
        contract: &CallerMmsReadContract<'_>,
    ) -> Result<(), TypedMmsClientError<E>> {
        self.queue(
            contract.id,
            deadline,
            BorrowedMmsRequest::Read(contract.request()),
            contract.limits,
        )
    }
    /// Match a response's exact scoped ordered names/selections before retiring either registry.
    /// Use the same contract passed to queue_read_with_contract on this association. Negative
    /// replies bypass member matching, retaining existing full negative validation/correlation.
    /// Any mismatch preserves client operations and contract bytes for retry/cancellation.
    /// # Errors
    /// Wrong/missing operation or response ID, wrong contract/service, malformed fields/quotas,
    /// missing/different specification, or normal acceptance/deadline failure.
    pub fn accept_read_response_with_contract<E>(
        &mut self,
        now: u64,
        limits: MmsResponseLimits,
        contract: &CallerMmsReadContract<'_>,
    ) -> Result<BorrowedMmsResponse<'_>, TypedMmsClientError<E>> {
        let index = self
            .search(contract.id)
            .map_err(|_| TypedMmsClientError::UnknownInvokeId(contract.id))?;
        if !matches!(self.slots[index].operation, MmsOperation::Read { .. })
            || !self.slots[index].read_specification_required
        {
            return Err(local(VariableAccessError::ReadSpecificationMismatch));
        }
        if self.response_invoke_id::<E>()? != contract.id {
            return Err(local(VariableAccessError::ReadSpecificationMismatch));
        }
        let bytes = self.runner.response_payload()?;
        if !matches!(bytes.first(), Some(0xa2 | 0xa4)) {
            let (_, response) = variable_access::decode_read_response_with_specification_borrowed(
                bytes,
                limits.variables,
            )
            .map_err(local)?;
            if response.variables
                != Some(BorrowedVariableAccess::ListOfVariables(
                    contract.expected_variables(),
                ))
            {
                return Err(local(VariableAccessError::ReadSpecificationMismatch));
            }
        }
        self.accept_response(now, limits)
    }
}
fn local<E>(error: VariableAccessError) -> TypedMmsClientError<E> {
    BorrowedMmsRunnerError::VariableAccess(error).into()
}
