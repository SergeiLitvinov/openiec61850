//! One bounded original-request future; no executor, queue, thread or automatic command.
use super::{CallerLcbError, LcbError, LcbEvent, LcbSession};
use crate::ied::asynchronous::IedWake;
use core::{
    future::Future,
    pin::Pin,
    task::{Context, Poll},
};
use openiec61850_platform::{ByteStream, OperationContext, OperationStop};
/// Exclusive wait for one original response or report. Dropping an unfinished admitted
/// request disarms the runtime and closes the original transport, retaining uncertainty.
/// A returned report leaves the same request pending for explicit routing and continuation.
pub struct LcbNext<'a, 'g, 'c, S: ByteStream, W: IedWake<S>> {
    session: &'a mut LcbSession<'g, S>,
    wake: &'a mut W,
    context: OperationContext<'c>,
    started: bool,
    complete: bool,
}
impl<'g, S: ByteStream> LcbSession<'g, S> {
    /// Wait asynchronously for the current canonical step; queue it only if none is pending.
    /// Configure/enable/disable and their readbacks remain explicit phases. Existing pending
    /// requests resume without replay. Uses IedWake timers/readiness, never busy-wakes on arm.
    pub fn next_async<'a, 'c, W: IedWake<S>>(
        &'a mut self,
        wake: &'a mut W,
        context: OperationContext<'c>,
    ) -> LcbNext<'a, 'g, 'c, S, W> {
        let started = self.progress().pending.is_some();
        LcbNext {
            session: self,
            wake,
            context,
            started,
            complete: false,
        }
    }
}
impl<S: ByteStream, W: IedWake<S>> LcbNext<'_, '_, '_, S, W> {
    fn finish(
        &mut self,
        result: Result<LcbEvent, LcbError<S::Error>>,
    ) -> Poll<Result<LcbEvent, LcbError<S::Error>>> {
        self.complete = true;
        self.wake.disarm();
        Poll::Ready(result)
    }
}
impl<S: ByteStream, W: IedWake<S>> Future for LcbNext<'_, '_, '_, S, W> {
    type Output = Result<LcbEvent, LcbError<S::Error>>;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        if this.complete {
            return Poll::Ready(Err(CallerLcbError::State.into()));
        }
        let wake_at = this
            .context
            .now_ms()
            .saturating_add(10)
            .min(this.context.deadline_ms())
            .min(this.session.progress().deadline_ms);
        this.wake.arm(this.session.transport(), cx.waker(), wake_at);
        if let Err(stop) = this.context.checkpoint() {
            let reason = match stop {
                OperationStop::Cancelled => CallerLcbError::Cancelled,
                OperationStop::DeadlineElapsed => CallerLcbError::Deadline,
            };
            this.session.stop(reason);
            return this.finish(Err(reason.into()));
        }
        if !this.started {
            if let Err(error) = this.session.next(this.context.now_ms()) {
                return this.finish(Err(error));
            }
            this.started = true;
        }
        for _ in 0..16 {
            match this.session.poll(this.context) {
                Ok(LcbEvent::WouldBlock) => return Poll::Pending,
                Ok(LcbEvent::Progress) => {}
                result => return this.finish(result),
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}
impl<S: ByteStream, W: IedWake<S>> Drop for LcbNext<'_, '_, '_, S, W> {
    fn drop(&mut self) {
        if !self.complete {
            self.wake.disarm();
            if self.started {
                self.session.abandon();
            }
        }
    }
}
