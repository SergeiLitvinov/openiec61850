//! Bounded round-robin local admission, with explicit expired-head recovery.
use super::{
    BorrowedMmsRunner, BorrowedMmsRunnerError, CallerReportOutbox, CallerReportOutboxDelivery,
    CallerReportOutboxError, CallerReportOutboxSendError, CallerReportOutboxToken,
};
use core::{convert::Infallible, fmt};

/// One bounded scheduling observation; at most one packet is admitted per call.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CallerReportOutboxSchedule {
    /// All queues are empty or their heads are in the future.
    Idle {
        /// Earliest future head send time, or None when all queues are empty.
        wake_at: Option<u64>,
    },
    /// Exactly one original packet was copied to the lower queue and retired locally.
    Accepted {
        /// Position in the supplied stable stream list.
        stream: usize,
        /// Original local packet identity; no remote ACK is implied.
        token: CallerReportOutboxToken,
        /// Complete PDU bytes admitted.
        bytes: usize,
    },
    /// Explicit recovery event; bytes, identity and deadline remain in the original FIFO.
    Expired {
        /// Position in the supplied stable stream list.
        stream: usize,
        /// Exact original head identity for application-controlled retirement/discard.
        token: CallerReportOutboxToken,
        /// Original local admission deadline.
        deadline: u64,
    },
}

/// Failed scheduling with no packet retirement. Lower refusal advances fairness to the
/// next stream, so a packet exceeding the negotiated PDU cannot starve smaller packets.
#[derive(Debug)]
pub enum CallerReportOutboxScheduleError {
    /// Zero configured stream bound, or more queues than that bound.
    Storage,
    /// The scheduling clock regressed; queue clocks and cursor remain unchanged.
    ClockRegression,
    /// A queue had already observed a later time, or refused local admission.
    Queue {
        /// Original stream position.
        stream: usize,
        /// Original local refusal.
        error: CallerReportOutboxError,
    },
    /// Lower admission refused; original head remains queued and is not replayed automatically.
    Runner {
        /// Original stream position.
        stream: usize,
        /// Original head identity.
        token: CallerReportOutboxToken,
        /// Original lower queue refusal.
        error: BorrowedMmsRunnerError<Infallible>,
    },
}
impl fmt::Display for CallerReportOutboxScheduleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Storage => f.write_str("invalid report scheduler stream bound"),
            Self::ClockRegression => f.write_str("report scheduler clock regressed"),
            Self::Queue { stream, error } => write!(f, "report stream {stream}: {error}"),
            Self::Runner { stream, error, .. } => write!(f, "report stream {stream}: {error}"),
        }
    }
}
impl core::error::Error for CallerReportOutboxScheduleError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Queue { error, .. } => Some(error),
            Self::Runner { error, .. } => Some(error),
            _ => None,
        }
    }
}

/// Caller-driven bounded round-robin admission across independent report FIFOs.
/// No allocation, I/O, callbacks, automatic drops or RCB/model/history mutations occur.
///
/// Supply a stable ordered list of queues bound by the application to the same original
/// destination. This object keeps only a cursor and clock, not queue pointers or route identity.
/// Authentication, association provenance/reconnect, replay policy and list replacement belong
/// to the application. Reordering/replacing the list starts a new fairness interpretation.
#[derive(Debug)]
pub struct CallerReportOutboxScheduler {
    maximum_streams: usize,
    next: usize,
    last_now: Option<u64>,
}
impl CallerReportOutboxScheduler {
    /// Set a nonzero bound on queues visited per scheduling call.
    /// # Errors
    /// A zero stream bound.
    pub const fn new(maximum_streams: usize) -> Result<Self, CallerReportOutboxScheduleError> {
        if maximum_streams == 0 {
            return Err(CallerReportOutboxScheduleError::Storage);
        }
        Ok(Self {
            maximum_streams,
            next: 0,
            last_now: None,
        })
    }

    /// Visit at most the configured number of queues and attempt at most one lower admission.
    /// Future heads are skipped; an expired head produces an explicit event and advances the
    /// cursor without dropping it. FIFO order within each queue is unchanged. Success and lower
    /// refusal also advance the cursor; this prevents one busy/unfit stream from monopolizing
    /// repeated calls, while leaving lower-queue pressure handling to the caller.
    ///
    /// All queue clocks are checked before any clock/cursor change or lower admission. Then
    /// every queue observes `now`, including empty/future queues and lower refusal cases.
    /// A later call with an earlier time cannot revive an expired packet.
    /// # Errors
    /// Too many streams, scheduler/queue clock regression, or original lower queue refusal.
    pub fn try_send(
        &mut self,
        queues: &mut [&mut CallerReportOutbox<'_, '_>],
        runner: &mut BorrowedMmsRunner<'_, '_>,
        now: u64,
    ) -> Result<CallerReportOutboxSchedule, CallerReportOutboxScheduleError> {
        if queues.len() > self.maximum_streams {
            return Err(CallerReportOutboxScheduleError::Storage);
        }
        if self.last_now.is_some_and(|last| now < last) {
            return Err(CallerReportOutboxScheduleError::ClockRegression);
        }
        for (stream, queue) in queues.iter().enumerate() {
            queue
                .clock(now)
                .map_err(|error| CallerReportOutboxScheduleError::Queue { stream, error })?;
        }
        self.last_now = Some(now);
        for queue in queues.iter_mut() {
            queue.last_now = Some(now);
        }
        if queues.is_empty() {
            return Ok(CallerReportOutboxSchedule::Idle { wake_at: None });
        }
        let start = self.next % queues.len();
        let mut wake_at: Option<u64> = None;
        for offset in 0..queues.len() {
            // Avoid adding two arbitrary caller-supplied counts before reduction.
            let stream = if offset < queues.len() - start {
                start + offset
            } else {
                offset - (queues.len() - start)
            };
            let queue = &mut *queues[stream];
            let Some(head) = queue.front() else {
                continue;
            };
            let token = head.token;
            if now >= head.deadline {
                let deadline = head.deadline;
                self.next = (stream + 1) % queues.len();
                return Ok(CallerReportOutboxSchedule::Expired {
                    stream,
                    token,
                    deadline,
                });
            }
            if now < head.not_before {
                wake_at = Some(wake_at.map_or(head.not_before, |n| n.min(head.not_before)));
                continue;
            }
            // Cursor advancement also applies on lower refusal, with no slot retirement.
            self.next = (stream + 1) % queues.len();
            return match queues[stream].try_send(runner, now) {
                Ok(CallerReportOutboxDelivery::Accepted { token, bytes }) => {
                    Ok(CallerReportOutboxSchedule::Accepted {
                        stream,
                        token,
                        bytes,
                    })
                }
                // Callback-free admission cannot change the examined head or time; retain
                // defensive handling without manufacturing a successful delivery.
                Ok(CallerReportOutboxDelivery::Empty) => {
                    Ok(CallerReportOutboxSchedule::Idle { wake_at })
                }
                Ok(CallerReportOutboxDelivery::NotDue { not_before, .. }) => {
                    Ok(CallerReportOutboxSchedule::Idle {
                        wake_at: Some(not_before),
                    })
                }
                Err(CallerReportOutboxSendError::Queue(error)) => {
                    Err(CallerReportOutboxScheduleError::Queue { stream, error })
                }
                Err(CallerReportOutboxSendError::Runner(error)) => {
                    Err(CallerReportOutboxScheduleError::Runner {
                        stream,
                        token,
                        error,
                    })
                }
            };
        }
        Ok(CallerReportOutboxSchedule::Idle { wake_at })
    }
}
