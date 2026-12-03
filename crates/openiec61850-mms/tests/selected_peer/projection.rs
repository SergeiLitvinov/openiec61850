//! Live public IED observation of explicit indexed structured-parent schemas.
use super::{
    Client, MmsClientState, ObjectName, OperationContext, ReadResult, VariableAccess, read,
};
use openiec61850_mms::{
    data::BorrowedData,
    ied::{
        scl_inputs::{SclInputProjectionEvent, SclReportInputs},
        scl_values::{
            InputProjectionLimits, InputValueProjection, ProjectionReason as R,
            ProjectionStage as S,
        },
    },
    variable_access::type_description::{
        BorrowedTypeDescription, TypeLimits, decode_type_borrowed,
    },
};
use openiec61850_scl::{
    engineering::{
        EngineeringDocument, EngineeringLimits, InputArrayLocation, InputPathArraySelection,
        PublisherBindingLimits,
    },
    model::DocumentKind,
    version::{CompatibilityPolicy, SclEdition},
};
use std::time::Duration;

fn plan(mode: &str) -> SclReportInputs {
    let indexed = mode != "projection-whole";
    let index = if mode == "projection-member" { 2 } else { 1 };
    let count = if mode == "projection-count" { 4 } else { 3 };
    let revision = if mode == "projection-revision" { 2 } else { 1 };
    let selection = if indexed {
        format!(" ix=\"{index}\"")
    } else {
        String::new()
    };
    let xml = format!(
        r#"<SCL xmlns="http://www.iec.ch/61850/2003/SCL" version="2007" revision="B" release="4">
      <Header id="authored-live-array-projection"/>
      <IED name="Peer"><AccessPoint name="AP1"><Server><Authentication/><LDevice inst="LD0">
      <LN0 lnClass="LLN0" inst="" lnType="ln0"/>
      <LN lnClass="GGIO" inst="1" lnType="gg">
        <Inputs><ExtRef iedName="Peer" ldInst="LD0" lnClass="GGIO" lnInst="1" doName="Settings" daName="banks.gain" serviceType="MMS" srcCBName="report"/></Inputs>
        <DataSet name="inputs"><FCDA ldInst="LD0" lnClass="GGIO" lnInst="1" doName="Settings" daName="banks" fc="SP"{selection}/></DataSet>
        <ReportControl name="report" datSet="inputs" confRev="{revision}" buffered="false" indexed="true"><RptEnabled max="1"/></ReportControl>
      </LN></LDevice></Server></AccessPoint></IED>
      <DataTypeTemplates><LNodeType id="ln0" lnClass="LLN0"/><LNodeType id="gg" lnClass="GGIO"><DO name="Settings" type="settings"/></LNodeType>
      <DOType id="settings" cdc="SPS"><DA name="banks" bType="Struct" type="bank" count="{count}" fc="SP"/></DOType>
      <DAType id="bank"><BDA name="gain" bType="INT32"/><BDA name="enabled" bType="BOOLEAN"/></DAType></DataTypeTemplates></SCL>"#
    );
    let graph = EngineeringDocument::parse(
        xml.as_bytes(),
        DocumentKind::Cid,
        CompatibilityPolicy::Exact(SclEdition::Edition2_1),
        EngineeringLimits::default(),
    )
    .unwrap();
    SclReportInputs::from_document_paths(
        &graph,
        &[0],
        &[InputPathArraySelection {
            input: 0,
            location: InputArrayLocation::DataAttribute(0),
            index,
        }],
        Some(1),
        PublisherBindingLimits::default(),
    )
    .unwrap()
}
fn expected_failure(mode: &str) -> Option<(S, R)> {
    match mode {
        "projection-count" => Some((S::MemberType, R::ArrayCardinality)),
        "projection-member" => Some((S::MembersBefore, R::MemberMismatch)),
        "projection-binding" => Some((S::ReportIdBefore, R::ReportIdMismatch)),
        "projection-revision" => Some((S::RevisionBefore, R::RevisionMismatch)),
        _ => None,
    }
}
pub(super) fn run(c: &mut Client, ctx: OperationContext<'_>, mode: &str) {
    let plan = plan(mode);
    let mut operation = if matches!(mode, "projection-indexed" | "projection-binding") {
        plan.begin_report_binding_projection(
            c,
            if mode == "projection-binding" {
                "wrong-report"
            } else {
                "projection-report"
            },
            InputProjectionLimits::default(),
            ctx.deadline_ms(),
        )
    } else {
        plan.begin_value_projection(c, InputProjectionLimits::default(), ctx.deadline_ms())
    }
    .unwrap();
    loop {
        match operation.poll(c, ctx, ctx.now_ms()) {
            Ok(SclInputProjectionEvent::WouldBlock) => std::thread::sleep(Duration::from_millis(1)),
            Ok(SclInputProjectionEvent::Progress) => {}
            Ok(SclInputProjectionEvent::InformationReport(_)) => {
                panic!("read-only fixture emitted a report")
            }
            Ok(SclInputProjectionEvent::Complete(projection)) => {
                assert_eq!(expected_failure(mode), None);
                accepted(c, ctx, mode, &projection);
                break;
            }
            Err(error) => {
                let expected = expected_failure(mode)
                    .unwrap_or_else(|| panic!("unexpected projection refusal: {error:?}"));
                let diagnostic = operation.diagnostic().expect("retained typed refusal");
                assert_eq!(
                    (diagnostic.stage, diagnostic.reason),
                    expected,
                    "{diagnostic:?}"
                );
                if mode == "projection-count" {
                    assert_eq!(
                        (
                            diagnostic.detail.expected_count,
                            diagnostic.detail.observed_count
                        ),
                        (Some(4), Some(3))
                    );
                }
                assert_eq!(c.state(), MmsClientState::Ready);
                break;
            }
        }
    }
    println!("PROJECTION CLIENT PASS mode={mode} original=1 source=1 schema=1 readonly=1");
}
fn accepted(
    c: &mut Client,
    ctx: OperationContext<'_>,
    mode: &str,
    projection: &InputValueProjection,
) {
    let admission = projection
        .admission()
        .expect("original live schema admission");
    assert!(admission.matches_client(c));
    assert_eq!(
        admission.report_binding().is_some(),
        mode == "projection-indexed"
    );
    let kind = decode_type_borrowed(projection.schema(0).unwrap(), TypeLimits::default()).unwrap();
    if mode == "projection-whole" {
        assert!(matches!(
            kind.node(),
            BorrowedTypeDescription::Array { count: 3, .. }
        ));
    } else {
        assert!(
            matches!(kind.node(),BorrowedTypeDescription::Structure(fields) if fields.len()==2)
        );
    }
    let values = read(
        c,
        ctx,
        VariableAccess::VariableListName(ObjectName::DomainSpecific {
            domain_id: b"PeerLD0",
            item_id: b"GGIO1$inputs",
        }),
    )
    .into_iter()
    .map(|result| match result {
        ReadResult::Success(value) => value,
        other @ ReadResult::Failure(_) => panic!("selected DataSet read failed: {other:?}"),
    })
    .collect::<Vec<_>>();
    assert_eq!(
        projection.project_owned(&values).unwrap(),
        [BorrowedData::Integer(200)]
    );
}
