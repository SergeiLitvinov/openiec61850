use super::*;
#[test]
fn cancellation_after_fingerprint_retains_the_root_tag() {
    let input = br#"<?xml version="1.0"?><SCL xmlns="http://www.iec.ch/61850/2003/SCL" version="2007" revision="A"><Header id="P"/></SCL>"#;
    let mut fingerprint_calls = 0;
    let detected = version::detect_spanned_cancellable(input, XmlLimits::default(), &mut || {
        fingerprint_calls += 1;
        false
    })
    .unwrap();
    let mut calls = 0;
    let error = validate_cancellable(
        input,
        CompatibilityPolicy::Exact(version::SclEdition::Edition2_0),
        ValidationLimits::default(),
        &mut || {
            calls += 1;
            calls == fingerprint_calls + 1
        },
    )
    .unwrap_err();
    assert_eq!(error.span, detected.span);
    assert!(matches!(
        error.kind,
        ValidationErrorKind::Namespace(NamespaceError::Cancelled)
    ));
    assert!(input[error.span.start..error.span.end].starts_with(b"<SCL "));
}
