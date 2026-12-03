use super::*;
use crate::version::SclEdition;
const INPUT: &[u8] = br#"<SCL xmlns="http://www.iec.ch/61850/2003/SCL" version="2007" revision="A"><Header id="P"/><IED name="A"><AccessPoint name="AP"><Server><LDevice inst="LD"><LN0 lnClass="LLN0" inst="" lnType="T0"/></LDevice></Server><LN lnClass="XCBR" inst="1" lnType="T1"/></AccessPoint></IED><IED name="B"><AccessPoint name="EMPTY"/></IED><DataTypeTemplates><LNodeType id="T0" lnClass="LLN0"/><LNodeType id="T1" lnClass="XCBR"/></DataTypeTemplates></SCL>"#;
#[test]
fn final_runtime_cancellation_identifies_each_node_and_publication_eof() {
    let limits = RuntimeLimits::default();
    let mut total = 0;
    generate_cancellable(
        INPUT,
        DocumentKind::Icd,
        CompatibilityPolicy::Exact(SclEdition::Edition2_0),
        limits,
        &mut || {
            total += 1;
            false
        },
    )
    .unwrap();
    let tags = [
        "<IED name=\"A\">",
        "<AccessPoint name=\"AP\">",
        "<LDevice inst=\"LD\">",
        "<LN0 lnClass=\"LLN0\" inst=\"\" lnType=\"T0\"/>",
        "<LN0 lnClass=\"LLN0\" inst=\"\" lnType=\"T0\"/>",
        "<LN lnClass=\"XCBR\" inst=\"1\" lnType=\"T1\"/>",
        "<IED name=\"B\">",
        "<AccessPoint name=\"EMPTY\"/>",
    ];
    for (index, tag) in tags.iter().enumerate() {
        let target = total - tags.len() + index;
        let mut calls = 0;
        let error = generate_cancellable(
            INPUT,
            DocumentKind::Icd,
            CompatibilityPolicy::Exact(SclEdition::Edition2_0),
            limits,
            &mut || {
                calls += 1;
                calls == target
            },
        )
        .unwrap_err();
        assert!(matches!(
            error.kind,
            RuntimeErrorKind::Namespace(NamespaceError::Cancelled)
        ));
        assert_eq!(&INPUT[error.span.start..error.span.end], tag.as_bytes());
    }
    let mut calls = 0;
    let error = generate_cancellable(
        INPUT,
        DocumentKind::Icd,
        CompatibilityPolicy::Exact(SclEdition::Edition2_0),
        limits,
        &mut || {
            calls += 1;
            calls == total
        },
    )
    .unwrap_err();
    assert_eq!(
        error.span,
        SourceSpan {
            start: INPUT.len(),
            end: INPUT.len()
        }
    );
    assert!(matches!(
        error.kind,
        RuntimeErrorKind::Namespace(NamespaceError::Cancelled)
    ));
}
