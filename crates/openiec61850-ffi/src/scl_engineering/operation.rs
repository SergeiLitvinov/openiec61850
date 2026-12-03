//! Original monotonic deadline/token and cumulative graph/inventory work control.
use super::{ARGUMENT, LIMIT, MALFORMED, OpenIec61850SclEngineeringInfo, span};
use crate::{OPENIEC61850_STATUS_CANCELLED as CANCELLED, OpenIec61850Cancellation};
use openiec61850_platform::Cancellation;
use openiec61850_scl::engineering::EngineeringError;
use std::{
    cell::Cell,
    sync::Arc,
    time::{Duration, Instant},
};
/// One copied token, work quota and monotonic deadline for an entire engineering operation.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850SclEngineeringOperation {
    /// Optional shared permanent token; keep its handle live through return.
    pub cancellation: *const OpenIec61850Cancellation,
    /// Nonzero cumulative parser/byte/declaration/comparison units; never reset between phases.
    pub max_work_units: usize,
    /// Relative monotonic milliseconds; zero disables the deadline. Cooperative, not hard realtime.
    pub timeout_ms: u64,
}
pub(crate) struct Operation {
    token: Option<Arc<openiec61850_platform::CancellationToken>>,
    deadline: Option<Instant>,
    timed_out: Cell<bool>,
    pub(crate) limit: usize,
}
impl Operation {
    pub(crate) unsafe fn new(config: OpenIec61850SclEngineeringOperation) -> Result<Self, i32> {
        if config.max_work_units == 0 {
            return Err(ARGUMENT);
        }
        let deadline = if config.timeout_ms == 0 {
            None
        } else {
            Some(
                Instant::now()
                    .checked_add(Duration::from_millis(config.timeout_ms))
                    .ok_or(ARGUMENT)?,
            )
        };
        let token = if config.cancellation.is_null() {
            None
        } else {
            Some(unsafe { crate::application::shared_cancellation(config.cancellation)? })
        };
        Ok(Self {
            token,
            deadline,
            timed_out: Cell::new(false),
            limit: config.max_work_units,
        })
    }
    pub(crate) fn cancelled(&self) -> bool {
        if self
            .token
            .as_ref()
            .is_some_and(|token| token.is_cancelled())
        {
            return true;
        }
        if self
            .deadline
            .is_some_and(|deadline| Instant::now() >= deadline)
        {
            self.timed_out.set(true);
            return true;
        }
        false
    }
    pub(crate) fn refusal(&self, error: &EngineeringError) -> (u32, i32) {
        if error.is_cancelled() {
            if self.timed_out.get() {
                (9, LIMIT)
            } else {
                (8, CANCELLED)
            }
        } else if error.code == "SCL_LIMIT" {
            (7, LIMIT)
        } else {
            (
                match error.code {
                    "SCL_OWNER" => 2,
                    "SCL_REFERENCE" => 3,
                    "SCL_DUPLICATE" => 4,
                    "SCL_ATTRIBUTE" => 5,
                    "SCL_TEXT" => 6,
                    _ => 1,
                },
                MALFORMED,
            )
        }
    }
    pub(super) unsafe fn graph_failure(
        &self,
        error: &EngineeringError,
        info: *mut OpenIec61850SclEngineeringInfo,
    ) -> i32 {
        let (diagnostic, status) = self.refusal(error);
        unsafe {
            info.write(OpenIec61850SclEngineeringInfo {
                diagnostic,
                source: span(error.span),
                ..Default::default()
            });
        }
        status
    }
}
