//! Temporary authorization/actuator adapter and original MMS command dispatch.
use super::{
    ARG, CallerControlHandler, CallerControlOperation, ControlAccess, ControlAccessRequest,
    ControlDispatch, ControlServicePolicy, MALFORMED, OpenIec61850ArenaServerControlOperation,
    OpenIec61850ArenaServerControlPolicy, OpenIec61850Bytes, ServerServiceLimits, boundary, c_void,
    data, decode_server_request, failure, read, region, separate, slice,
};
struct Policy(OpenIec61850ArenaServerControlPolicy);
impl ControlServicePolicy for Policy {
    fn authorize(&mut self, r: ControlAccessRequest<'_>) -> bool {
        let bit = match r.operation {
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
    pub(super) policy: OpenIec61850ArenaServerControlPolicy,
    pub(super) value: &'a mut [u8],
}
impl CallerControlHandler for Handler<'_> {
    type Error = u16;
    fn operate(&mut self, operation: CallerControlOperation<'_>) -> Result<(), u16> {
        // The admitted ctlVal already fits the equal-sized dispatch value workspace.
        let size = data::encode_data_into_with_limits(
            operation.value,
            data::DataLimits::default(),
            self.value,
        )
        .map_err(|_| u16::MAX)?;
        let row = OpenIec61850ArenaServerControlOperation {
            value: OpenIec61850Bytes {
                data: self.value.as_ptr(),
                length: size,
            },
            origin: OpenIec61850Bytes {
                data: operation.origin.identifier.as_ptr(),
                length: operation.origin.identifier.len(),
            },
            association: operation.association.0,
            association_generation: self.policy.association.generation,
            origin_category: u32::from(operation.origin.category),
            control_number: u32::from(operation.control_number),
            test: u32::from(operation.test),
            checks: u32::from(operation.checks.interlock())
                | u32::from(operation.checks.synchrocheck()) << 1,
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
pub(super) fn valid_policy(p: OpenIec61850ArenaServerControlPolicy) -> Result<(), i32> {
    if p.permissions & !15 != 0 || (p.permissions & 4 != 0 && p.operate.is_none()) {
        Err(ARG)
    } else {
        Ok(())
    }
}
/// Process one complete confirmed MMS PDU through the shared singleton CO service.
/// Success sets handled=0 for delegation (ordinary reads, other controls/services) or 1 and
/// used for a completed response. Save successful replies before transport retry; never repeat
/// dispatch to retry queue admission. Errors preserve used/handled; actuator refusal can consume
/// selection and retain LastApplError as in the original core. No negative mapping is guessed.
/// # Safety
/// Original exclusive endpoint/model, request, response, used and handled mutually disjoint.
/// Callback context is external; callbacks are bounded/non-reentrant/non-unwinding and cannot
/// mutate/retain target, request or callback views. Bind association to the actual connection.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_control_handle(
    arena: *mut c_void,
    length: usize,
    model: *mut c_void,
    model_length: usize,
    policy: OpenIec61850ArenaServerControlPolicy,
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
            max_pdu_size: s.config.maximum_pdu,
            ..Default::default()
        };
        let decoded = decode_server_request(input, &limits).map_err(|_| MALFORMED)?;
        s.clock(now)?;
        let mut authorization = Policy(policy);
        let mut actuator = Handler {
            policy,
            value: s.callback_value,
        };
        let result = unsafe {
            crate::arena_server::model::with_model_mut(model, model_length, |target, candidates| {
                s.service
                    .handle(
                        target,
                        decoded.invoke_id,
                        decoded.value,
                        &mut ControlDispatch {
                            association: policy.association.into(),
                            now,
                            max_response_bytes: s.config.maximum_pdu,
                            policy: &mut authorization,
                            handler: &mut actuator,
                            value: s.value,
                            candidates,
                        },
                        output,
                    )
                    .map_err(|e| failure(&e))
            })
        }??;
        unsafe {
            handled.write(u32::from(result.is_some()));
            used.write(result.unwrap_or(0));
        }
        Ok(())
    })
}
