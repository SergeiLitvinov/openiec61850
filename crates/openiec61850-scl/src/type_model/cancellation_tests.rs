use super::*;
use alloc::borrow::ToOwned;
const INPUT: &[u8] = br#"<SCL xmlns="http://www.iec.ch/61850/2003/SCL" version="2007" revision="A"><Header id="P"/><DataTypeTemplates><LNodeType id="T" lnClass="LLN0"><DO name="Mode" type="D"/></LNodeType><DOType id="D" cdc="SPS"><DA name="stVal" bType="BOOLEAN" fc="ST"><Val>true</Val></DA><DA name="detail" bType="Struct" type="A" fc="ST"/></DOType><DAType id="A"><BDA name="state" bType="Enum" type="E"><Val>open</Val></BDA></DAType><EnumType id="E"><EnumVal ord="0">open</EnumVal><EnumVal ord="1">closed</EnumVal></EnumType></DataTypeTemplates></SCL>"#;
#[test]
fn every_post_scan_type_checkpoint_has_a_declaration_member_value_or_eof_span() {
    let limits = TypeModelLimits::default();
    let mut scan_calls = 1;
    let mut reader = NamespaceReader::with_limits(INPUT, limits.validation.xml).unwrap();
    while reader
        .next_spanned_event_cancellable(&mut || {
            scan_calls += 1;
            false
        })
        .unwrap()
        .is_some()
    {}
    let mut total = 0;
    generate_validated_cancellable(INPUT, limits, &mut || {
        total += 1;
        false
    })
    .unwrap();
    assert!(total > scan_calls + 1);
    let mut seen = alloc::collections::BTreeSet::new();
    for target in scan_calls + 1..=total {
        let mut calls = 0;
        let error = generate_validated_cancellable(INPUT, limits, &mut || {
            calls += 1;
            calls == target
        })
        .unwrap_err();
        assert!(matches!(
            error.kind,
            TypeModelErrorKind::Namespace(NamespaceError::Cancelled)
        ));
        if target == total {
            assert_eq!(
                error.span,
                SourceSpan {
                    start: INPUT.len(),
                    end: INPUT.len()
                }
            );
        } else {
            assert!(error.span.start > 0 && error.span.end > error.span.start);
            let tag = core::str::from_utf8(&INPUT[error.span.start..error.span.end]).unwrap();
            assert!(tag.starts_with('<') && tag.ends_with('>'));
            seen.insert(
                tag.split_whitespace()
                    .next()
                    .unwrap()
                    .trim_end_matches('>')
                    .to_owned(),
            );
        }
    }
    for tag in [
        "<LNodeType",
        "<DOType",
        "<DAType",
        "<EnumType",
        "<EnumVal",
        "<DO",
        "<DA",
        "<BDA",
        "<Val",
    ] {
        assert!(seen.contains(tag), "missing cancellation coverage: {tag}");
    }
}
