//! Original byte/editor-coordinate and semantic attribution fixtures.
use openiec61850_scl::{
    SourceSpan,
    model::DocumentKind,
    runtime::{self, RuntimeLimits},
    type_model::{self, TypeModelLimits},
    version::{CompatibilityPolicy, SclEdition},
};
#[test]
fn source_coordinates_preserve_bom_unicode_tabs_crlf_cr_and_eof() {
    let source = "\u{feff}Aé😀\t\r\nB\rC\n";
    let emoji = source.find('😀').unwrap();
    let range = SourceSpan {
        start: emoji,
        end: emoji + 4,
    }
    .locate(source)
    .unwrap();
    assert_eq!(
        (
            range.start.line,
            range.start.byte_column,
            range.start.scalar_column,
            range.start.utf16_column
        ),
        (1, 7, 3, 3)
    );
    assert_eq!(
        (
            range.end.byte_column,
            range.end.scalar_column,
            range.end.utf16_column
        ),
        (11, 4, 5)
    );
    let after_cr = source.find('\r').unwrap() + 1;
    let before_lf = SourceSpan {
        start: after_cr,
        end: after_cr,
    }
    .locate(source)
    .unwrap();
    assert_eq!(
        (before_lf.start.line, before_lf.start.scalar_column),
        (2, 1)
    );
    for (value, line) in [('B', 2), ('C', 3)] {
        let offset = source.find(value).unwrap();
        let range = SourceSpan {
            start: offset,
            end: offset + 1,
        }
        .locate(source)
        .unwrap();
        assert_eq!(
            (
                range.start.line,
                range.start.byte_column,
                range.start.utf16_column
            ),
            (line, 1, 1)
        );
    }
    let eof = SourceSpan {
        start: source.len(),
        end: source.len(),
    }
    .locate(source)
    .unwrap();
    assert_eq!((eof.end.line, eof.end.scalar_column), (4, 1));
    assert_eq!(
        SourceSpan { start: 0, end: 0 }
            .locate("")
            .unwrap()
            .start
            .line,
        1
    );
    for span in [
        SourceSpan {
            start: emoji + 1,
            end: emoji + 4,
        },
        SourceSpan {
            start: source.len() + 1,
            end: source.len() + 1,
        },
        SourceSpan { start: 8, end: 3 },
    ] {
        assert!(span.locate(source).is_none());
    }
}
fn policy() -> CompatibilityPolicy {
    CompatibilityPolicy::Exact(SclEdition::Edition2_1)
}
fn fixture() -> String {
    include_str!("fixtures/v1/ed2_1.cid").to_owned()
}
#[test]
fn type_failures_point_to_raw_attribute_values_and_propagate_to_instances() {
    for (old, new, value) in [
        (r#"bType="BOOLEAN""#, r#"bType="BROKEN""#, "BROKEN"),
        (r#"fc="ST" dchg="true""#, r#"fc="XX" dchg="true""#, "XX"),
        (r#"type="sps""#, r#"type="missing""#, "missing"),
    ] {
        let source = fixture().replace(old, new);
        let error = type_model::generate(
            source.as_bytes(),
            DocumentKind::Cid,
            policy(),
            TypeModelLimits::default(),
        )
        .unwrap_err();
        assert_eq!(
            &source[error.span.start..error.span.end],
            value,
            "{error:?}"
        );
        let instance = openiec61850_scl::instance_model::generate(
            source.as_bytes(),
            DocumentKind::Cid,
            policy(),
            RuntimeLimits::default(),
            TypeModelLimits::default(),
            openiec61850_scl::instance_model::InstanceLimits::default(),
        )
        .unwrap_err();
        assert_eq!(instance.span, error.span);
        assert!(error.span.locate(&source).unwrap().start.line > 1);
    }
}
#[test]
fn unknown_runtime_template_points_to_ln_type_and_missing_attributes_keep_tag_context() {
    let source = fixture().replace(r#"lnType="ln0""#, r#"lnType="missing""#);
    let error = runtime::generate(
        source.as_bytes(),
        DocumentKind::Cid,
        policy(),
        RuntimeLimits::default(),
    )
    .unwrap_err();
    assert_eq!(&source[error.span.start..error.span.end], "missing");
    let source = fixture().replace(r#" bType="BOOLEAN""#, "");
    let error = type_model::generate(
        source.as_bytes(),
        DocumentKind::Cid,
        policy(),
        TypeModelLimits::default(),
    )
    .unwrap_err();
    assert!(source[error.span.start..error.span.end].starts_with("<DA "));
}

#[test]
fn raw_value_contents_preserve_comments_cdata_and_empty_values() {
    for body in ["\r\n<!--note--><![CDATA[bogus]]>\r\n", "", "wrong"] {
        let source = fixture().replace("<Val>false</Val>", &format!("<Val>{body}</Val>"));
        let error = type_model::generate(
            source.as_bytes(),
            DocumentKind::Cid,
            policy(),
            TypeModelLimits::default(),
        )
        .unwrap_err();
        assert_eq!(&source[error.span.start..error.span.end], body);
        assert_eq!(
            error.span.start,
            source.find(&format!("<Val>{body}</Val>")).unwrap() + 5
        );
    }
    let source = fixture().replace(
        "<DataSet name=",
        r#"<DOI name="Mod"><DAI name="stVal"><Val><![CDATA[bad]]></Val></DAI></DOI><DataSet name="#,
    );
    let error = openiec61850_scl::instance_model::generate(
        source.as_bytes(),
        DocumentKind::Cid,
        policy(),
        RuntimeLimits::default(),
        TypeModelLimits::default(),
        openiec61850_scl::instance_model::InstanceLimits::default(),
    )
    .unwrap_err();
    assert_eq!(&source[error.span.start..error.span.end], "<![CDATA[bad]]>");
    let source = fixture()
        .replace("<SCL ", r#"<SCL xmlns:f="urn:foreign" "#)
        .replace("<Val>false</Val>", "<Val>wrong<f:ignored/></Val>");
    let error = type_model::generate(
        source.as_bytes(),
        DocumentKind::Cid,
        policy(),
        TypeModelLimits::default(),
    )
    .unwrap_err();
    assert_eq!(&source[error.span.start..error.span.end], "<Val>");
}
