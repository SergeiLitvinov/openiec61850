//! Pure-CO batch dispatch with original target/association-aware actuation.
use super::{
    ARG, CallerControlGroupHandler, CallerControlOperation, CallerMmsReportAssociation,
    ControlAccess, ControlAccessRequest, ControlDispatch, ControlGroupFailure,
    ControlGroupWorkspace, ControlServicePolicy, MALFORMED, ObjectName,
    OpenIec61850ArenaServerControlGroupOperation, OpenIec61850ArenaServerControlGroupPolicy,
    OpenIec61850ArenaServerControlOperation, OpenIec61850Bytes, ServerServiceLimits, boundary,
    c_void, data, decode_server_request, failure, read, region, separate, slice,
};
pub(super) struct Policy(pub(super) OpenIec61850ArenaServerControlGroupPolicy);
impl openiec61850_mms::server::CallerMmsModelDirectoryPolicy for Policy {
    fn authorize_variable_attributes(
        &mut self,
        _: openiec61850_mms::server::CallerMmsVariableAttributesAccess<'_>,
    ) -> bool {
        self.0.permissions & 16 != 0
    }
}
impl openiec61850_mms::server::control_service::ControlGroupAttributesPolicy for Policy {
    fn authorize_control_attributes(
        &mut self,
        _: openiec61850_mms::server::control_service::ControlGroupAttributesAccess<'_>,
    ) -> bool {
        self.0.permissions & 16 != 0
    }
}
impl ControlServicePolicy for Policy {
    fn authorize(&mut self, request: ControlAccessRequest<'_>) -> bool {
        let bit = match request.operation {
            ControlAccess::Select => 1,
            ControlAccess::SelectWithValue => 2,
            ControlAccess::Operate => 4,
            ControlAccess::Cancel => 8,
        };
        self.0.permissions & bit != 0
    }
    fn activation_time(&mut self, utc: [u8; 8], now: u64) -> Option<u64> {
        let f = self.0.activation_time?;
        let mut out = 0;
        (unsafe { f(self.0.context, utc.as_ptr(), now, &raw mut out) } == 0).then_some(out)
    }
}
pub(super) struct Handler<'a> {
    pub(super) policy: OpenIec61850ArenaServerControlGroupPolicy,
    pub(super) value: &'a mut [u8],
}
impl CallerControlGroupHandler for Handler<'_> {
    type Error = u16;
    fn operate(&mut self, _: ObjectName<'_>, _: CallerControlOperation<'_>) -> Result<(), u16> {
        // Native callbacks require the full original association. Shared group dispatch and
        // polling invoke operate_associated; do not fabricate a generation on legacy entry.
        Err(u16::MAX)
    }
    fn operate_associated(
        &mut self,
        association: CallerMmsReportAssociation,
        target: ObjectName<'_>,
        operation: CallerControlOperation<'_>,
    ) -> Result<(), u16> {
        let ObjectName::DomainSpecific { domain_id, item_id } = target else {
            return Err(u16::MAX);
        };
        let size = data::encode_data_into_with_limits(
            operation.value,
            data::DataLimits::default(),
            self.value,
        )
        .map_err(|_| u16::MAX)?;
        let row = OpenIec61850ArenaServerControlGroupOperation {
            domain: OpenIec61850Bytes {
                data: domain_id.as_ptr(),
                length: domain_id.len(),
            },
            item: OpenIec61850Bytes {
                data: item_id.as_ptr(),
                length: item_id.len(),
            },
            operation: OpenIec61850ArenaServerControlOperation {
                value: OpenIec61850Bytes {
                    data: self.value.as_ptr(),
                    length: size,
                },
                origin: OpenIec61850Bytes {
                    data: operation.origin.identifier.as_ptr(),
                    length: operation.origin.identifier.len(),
                },
                association: association.id,
                association_generation: association.generation,
                origin_category: u32::from(operation.origin.category),
                control_number: u32::from(operation.control_number),
                test: u32::from(operation.test),
                checks: u32::from(operation.checks.interlock())
                    | u32::from(operation.checks.synchrocheck()) << 1,
            },
        };
        let Some(f) = self.policy.operate else {
            return Err(u16::MAX);
        };
        match unsafe { f(self.policy.context, &raw const row) } {
            0 => Ok(()),
            cause => Err(cause),
        }
    }
}
pub(super) fn valid_policy(policy: OpenIec61850ArenaServerControlGroupPolicy) -> Result<(), i32> {
    if policy.permissions & !31 != 0 || (policy.permissions & 4 != 0 && policy.operate.is_none()) {
        Err(ARG)
    } else {
        Ok(())
    }
}
/// Dispatch a complete confirmed MMS pure-CO Write or normal-SBO Read batch in wire order.
/// Mixed ordinary/CO and non-SBO mixed Read profiles refuse before callbacks. handled=0 delegates
/// unrelated services; handled=1 returns one complete response. Explicit member_error maps each
/// local refusal; earlier successful members are NOT rolled back. Whole-response/workspace
/// preflight precedes commands. Retain completed replies before I/O retry, never replay dispatch.
/// Errors preserve used/handled; no whole-service normative negative mapping is guessed.
/// # Safety
/// Original exclusive live group/model and request/response/used/handled mutually disjoint.
/// Temporary callback context is external. Callbacks are bounded, non-reentrant/non-unwinding;
/// never mutate/retain target or transient views. Bind policy to the real authenticated transport.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_control_group_handle(
    arena: *mut c_void,
    length: usize,
    model: *mut c_void,
    model_length: usize,
    policy: OpenIec61850ArenaServerControlGroupPolicy,
    now: u64,
    request: OpenIec61850Bytes,
    response: *mut u8,
    capacity: usize,
    used: *mut usize,
    handled: *mut u32,
) -> i32 {
    boundary(|| {
        valid_policy(policy)?;
        let regions = [
            region(arena.cast::<u8>(), length).ok_or(ARG)?,
            region(model.cast::<u8>(), model_length).ok_or(ARG)?,
            region(request.data, request.length).ok_or(ARG)?,
            region(response, capacity).ok_or(ARG)?,
            region(used, 1).ok_or(ARG)?,
            region(handled, 1).ok_or(ARG)?,
        ];
        if !separate(&regions) {
            return Err(ARG);
        }
        let s = unsafe { read(arena, length)? };
        s.owner(model, model_length)?;
        let input = if request.length == 0 {
            &[]
        } else {
            unsafe { slice::from_raw_parts(request.data, request.length) }
        };
        let output = if capacity == 0 {
            &mut []
        } else {
            unsafe { slice::from_raw_parts_mut(response, capacity) }
        };
        let limits = ServerServiceLimits {
            max_pdu_size: s.config.endpoint.maximum_pdu,
            ..Default::default()
        };
        let decoded = decode_server_request(input, &limits).map_err(|_| MALFORMED)?;
        s.clock(now)?;
        let mut authorization = Policy(policy);
        let mut actuator = Handler {
            policy,
            value: s.callback_value,
        };
        let mut errors = |_: ControlGroupFailure<'_>| policy.member_error;
        let result = unsafe {
            crate::arena_server::model::with_model_mut(model, model_length, |target, candidates| {
                if let openiec61850_mms::runner::BorrowedMmsRequest::GetVariableAccessAttributes {
                    name,
                    limits: types,
                } = decoded.value
                {
                    return s
                        .runtime
                        .encode_control_attributes(
                            target,
                            openiec61850_mms::server::CallerMmsVariableAttributesRequest {
                                invoke_id: decoded.invoke_id,
                                name,
                                association: policy.association.id,
                            },
                            openiec61850_mms::server::CallerMmsVariableAttributesLimits {
                                types,
                                max_response_bytes: s.config.endpoint.maximum_pdu,
                            },
                            &mut authorization,
                            output,
                        )
                        .map_err(|e| failure(&e));
                }
                s.runtime
                    .handle(
                        target,
                        decoded.invoke_id,
                        decoded.value,
                        &mut ControlDispatch {
                            association: policy.association.into(),
                            now,
                            max_response_bytes: s.config.endpoint.maximum_pdu,
                            policy: &mut authorization,
                            handler: &mut actuator,
                            value: s.value,
                            candidates,
                        },
                        &mut ControlGroupWorkspace {
                            writes: s.writes,
                            reads: s.reads,
                            reply: s.reply,
                        },
                        &mut errors,
                        output,
                    )
                    .map_err(|e| failure(&e))
            })
        }??;
        unsafe {
            used.write(result.unwrap_or(0));
            handled.write(u32::from(result.is_some()));
        };
        Ok(())
    })
}
