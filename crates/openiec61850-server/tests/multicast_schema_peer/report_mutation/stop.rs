//! Fixed original deadline/token at the second-pass boundary; no new MMS adapter turns.
use super::{
    Duration, InputProjectionLimits, OperationContext, Peer, R, SclInputProjectionEvent, Stage,
    client, plan, thread,
};
use openiec61850_platform::{CancellationToken, MonotonicClock};
use std::cell::Cell;
struct Clock<'a> {
    original: OperationContext<'a>,
    offset: Cell<u64>,
}
impl MonotonicClock for Clock<'_> {
    fn now_ms(&self) -> u64 {
        self.original
            .now_ms()
            .checked_add(self.offset.get())
            .unwrap()
    }
}
fn case(buffered: bool, cancelled: bool, ctx: OperationContext<'_>) {
    let mut peer = Peer::new();
    let (mut client, packets) = client(peer.address, ctx);
    let plan = plan(buffered);
    let mut baseline = plan
        .begin_report_binding_projection(
            &mut client,
            "native-rpt",
            InputProjectionLimits::default(),
            ctx.deadline_ms(),
        )
        .unwrap();
    let previous = loop {
        match baseline.poll(&mut client, ctx, ctx.now_ms()).unwrap() {
            SclInputProjectionEvent::Complete(p) => break p,
            SclInputProjectionEvent::Progress => {}
            SclInputProjectionEvent::WouldBlock => thread::sleep(Duration::from_millis(1)),
            SclInputProjectionEvent::InformationReport(_) => panic!("unexpected report"),
        }
    };
    assert_eq!(packets.borrow().count, 14);
    packets.borrow_mut().reset();
    let clock = Clock {
        original: ctx,
        offset: Cell::new(0),
    };
    let token = CancellationToken::default();
    let end = clock.now_ms().checked_add(5000).unwrap();
    let mut pending = plan
        .begin_report_binding_projection(
            &mut client,
            "native-rpt",
            InputProjectionLimits::default(),
            end,
        )
        .unwrap();
    // The later caller context must never extend the deadline captured by begin.
    let caller = OperationContext::new(u64::MAX, &clock, &token);
    loop {
        match pending.poll(&mut client, caller, caller.now_ms()).unwrap() {
            SclInputProjectionEvent::Progress => {}
            SclInputProjectionEvent::WouldBlock => thread::sleep(Duration::from_millis(1)),
            SclInputProjectionEvent::Complete(_) => panic!("stop checkpoint missed"),
            SclInputProjectionEvent::InformationReport(_) => panic!("unexpected report"),
        }
        if packets.borrow().count == 7 && pending.stage() == Stage::MemberTypeAfter {
            break;
        }
    }
    peer.checkpoint();
    let before = packets.borrow().io_turns;
    if cancelled {
        token.cancel();
    } else {
        clock.offset.set(10000);
    }
    assert!(pending.poll(&mut client, caller, caller.now_ms()).is_err());
    assert_eq!(
        packets.borrow().io_turns,
        before,
        "no additional receive/transmit after stop"
    );
    let d = pending.diagnostic().unwrap();
    assert_eq!(d.stage, Stage::MemberTypeAfter);
    assert_eq!(d.detail.member, Some(0));
    assert_eq!(d.reason, if cancelled { R::Cancelled } else { R::Deadline });
    assert_ne!(
        client.state(),
        openiec61850_mms::client::MmsClientState::Ready
    );
    assert!(pending.poll(&mut client, caller, caller.now_ms()).is_err());
    assert_eq!(packets.borrow().io_turns, before);
    assert_eq!(previous.members(), 2);
    assert!(!previous.admission().unwrap().matches_client(&client));
    // Disconnect/OS socket cleanup is allowed; no new application receive/transmit is admitted.
    peer.finish_checkpoint();
}
pub(super) fn exercise(ctx: OperationContext<'_>) {
    for buffered in [false, true] {
        for cancelled in [false, true] {
            case(buffered, cancelled, ctx);
        }
    }
    println!("REPORT VERIFY STOP PASS profiles=2 cancelled=2 deadline=2 no_mms_io=4 no_partial=4");
}
