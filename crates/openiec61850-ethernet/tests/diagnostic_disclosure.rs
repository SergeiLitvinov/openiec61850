//! Implicit SV acquisition diagnostics do not invoke application-controlled formatting.
use core::{error::Error, fmt};
use openiec61850_ethernet::sampled_values::SampledValuesPublisherError;
struct Opaque;
impl fmt::Debug for Opaque {
    fn fmt(&self, _: &mut fmt::Formatter<'_>) -> fmt::Result {
        panic!("application Debug invoked")
    }
}
impl fmt::Display for Opaque {
    fn fmt(&self, _: &mut fmt::Formatter<'_>) -> fmt::Result {
        panic!("application Display invoked")
    }
}
impl Error for Opaque {}
#[test]
fn publisher_error_formats_category_and_keeps_explicit_application_cause() {
    let error = SampledValuesPublisherError::Application(Opaque);
    assert_eq!(error.to_string(), "SV sample acquisition failed");
    assert!(format!("{error:?}").contains("REDACTED"));
    assert!(format!("{error:#?}").contains("REDACTED"));
    assert!(error.source().unwrap().is::<Opaque>());
    assert!(
        format!(
            "{:?}",
            SampledValuesPublisherError::<Opaque>::SampleLimit(123)
        )
        .contains("123")
    );
}
