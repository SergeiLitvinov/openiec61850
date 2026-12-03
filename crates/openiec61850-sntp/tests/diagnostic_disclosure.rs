//! External driver diagnostic code must not run through SNTP or pool Debug formatting.
use core::{error::Error, fmt};
use openiec61850_sntp::{ClientError, PoolEvent};
struct Opaque;
impl fmt::Debug for Opaque {
    fn fmt(&self, _: &mut fmt::Formatter<'_>) -> fmt::Result {
        panic!("driver Debug invoked")
    }
}
impl fmt::Display for Opaque {
    fn fmt(&self, _: &mut fmt::Formatter<'_>) -> fmt::Result {
        panic!("driver Display invoked")
    }
}
impl Error for Opaque {}
#[test]
fn sntp_and_pool_hide_driver_details_without_removing_the_original_cause() {
    let error = ClientError::Transport(Opaque);
    assert_eq!(error.to_string(), "SNTP transport failure");
    assert!(format!("{error:?}").contains("REDACTED"));
    assert!(format!("{error:#?}").contains("REDACTED"));
    assert!(error.source().unwrap().is::<Opaque>());
    let event = PoolEvent::PeerFailed { source: 2, error };
    for text in [format!("{event:?}"), format!("{event:#?}")] {
        assert!(text.contains("REDACTED") && text.contains("source: 2"));
    }
    assert!(format!("{:?}", ClientError::<Opaque>::RateLimited(12345)).contains("12345"));
}
