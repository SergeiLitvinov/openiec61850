//! Report-binding observations share the same column verifier and actual native model changes.
use super::mutation::{Peer, client};
use super::{OperationContext, R, Stage};
use openiec61850_mms::ied::{
    scl_inputs::{SclInputProjectionEvent, SclReportInputs},
    scl_values::InputProjectionLimits,
};
use openiec61850_scl::{
    engineering::{
        EngineeringDocument, EngineeringLimits, InputArraySelection, PublisherBindingLimits,
    },
    model::DocumentKind,
    version::{CompatibilityPolicy, SclEdition},
};
use std::{thread, time::Duration};

fn plan(buffered: bool) -> SclReportInputs {
    let xml=include_str!("../fixtures/multicast_schema.cid")
        .replace("serviceType=\"GOOSE\" srcCBName=\"gcb\"","serviceType=\"MMS\" srcCBName=\"report\"")
        .replace("<GSEControl name=\"gcb\"",&format!("<ReportControl name=\"report\" rptID=\"native-rpt\" datSet=\"inputs\" confRev=\"7\" buffered=\"{buffered}\" indexed=\"false\"><TrgOps/><OptFields/></ReportControl><GSEControl name=\"gcb\""));
    let graph = EngineeringDocument::parse(
        xml.as_bytes(),
        DocumentKind::Cid,
        CompatibilityPolicy::Exact(SclEdition::Edition2_1),
        EngineeringLimits::default(),
    )
    .unwrap();
    SclReportInputs::from_document(
        &graph,
        &[0, 1],
        &[
            InputArraySelection { input: 1, index: 1 },
            InputArraySelection { input: 3, index: 1 },
        ],
        None,
        PublisherBindingLimits::default(),
    )
    .unwrap()
}
fn case(buffered: bool, mode: &str, stage: Stage, reason: R, ctx: OperationContext<'_>) {
    let mut peer = Peer::new();
    let (mut client, packets) = client(peer.address, ctx);
    let plan = plan(buffered);
    let mut pending = plan
        .begin_report_binding_projection(
            &mut client,
            "native-rpt",
            InputProjectionLimits::default(),
            ctx.deadline_ms(),
        )
        .unwrap();
    let previous = loop {
        match pending.poll(&mut client, ctx, ctx.now_ms()).unwrap() {
            SclInputProjectionEvent::Complete(projection) => break projection,
            SclInputProjectionEvent::Progress => {}
            SclInputProjectionEvent::WouldBlock => thread::sleep(Duration::from_millis(1)),
            SclInputProjectionEvent::InformationReport(_) => panic!("unexpected report"),
        }
    };
    assert_eq!(previous.members(), 2);
    assert!(previous.admission().unwrap().report_binding().is_some());
    assert_eq!(
        packets.borrow().count,
        14,
        "two preflights and two column-type passes"
    );
    packets.borrow_mut().reset();
    let mut pending = plan
        .begin_report_binding_projection(
            &mut client,
            "native-rpt",
            InputProjectionLimits::default(),
            ctx.deadline_ms(),
        )
        .unwrap();
    let mut changed = false;
    loop {
        let result = pending.poll(&mut client, ctx, ctx.now_ms());
        if !changed && packets.borrow().count == 7 {
            peer.mutate(mode, if buffered { "BR" } else { "RP" });
            changed = true;
        }
        match result {
            Err(_) => break,
            Ok(SclInputProjectionEvent::Complete(_)) => {
                panic!("partial report schema escaped: {mode}")
            }
            Ok(SclInputProjectionEvent::Progress) => {}
            Ok(SclInputProjectionEvent::WouldBlock) => thread::sleep(Duration::from_millis(1)),
            Ok(SclInputProjectionEvent::InformationReport(_)) => panic!("unexpected report"),
        }
    }
    assert!(changed);
    let d = pending.diagnostic().unwrap();
    assert_eq!(
        (d.stage, d.reason),
        (stage, reason),
        "buffered={buffered} {mode}: {d:?}"
    );
    assert_eq!(
        client.state(),
        openiec61850_mms::client::MmsClientState::Ready
    );
    assert!(pending.poll(&mut client, ctx, ctx.now_ms()).is_err());
    // Previous observations remain historical; Ready/association identity alone grants no
    // fresh live-schema assertion. A failed observation never replaces their stored bytes.
    assert_eq!(previous.members(), 2);
    assert!(previous.admission().unwrap().matches_client(&client));
    client.blocking().close(ctx).unwrap();
    peer.finish();
}
#[path = "report_mutation/stop.rs"]
mod stop;
pub(super) fn exercise(ctx: OperationContext<'_>) {
    stop::exercise(ctx);
    for buffered in [false, true] {
        for (mode, stage, reason) in [
            ("revision", Stage::RevisionAfter, R::RevisionMismatch),
            ("identifier", Stage::ReportIdAfter, R::ReportIdMismatch),
            ("dataset", Stage::DataSetAfter, R::DataSetMismatch),
            ("membership", Stage::MembersAfter, R::MemberMismatch),
            ("missing", Stage::MemberTypeAfter, R::PeerService),
            ("column", Stage::MemberTypeAfter, R::SchemaMismatch),
            ("array", Stage::MemberTypeAfter, R::ArrayCardinality),
        ] {
            case(buffered, mode, stage, reason, ctx);
        }
    }
    println!(
        "REPORT LIVE MUTATION PASS profiles=2 cases=14 baseline=14 same_association=14 no_partial=14"
    );
}
