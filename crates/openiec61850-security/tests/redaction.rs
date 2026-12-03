//! Provider text remains opt-in through typed causes, never implicit in outer formatting.
#![cfg(any(feature = "stream", feature = "rustls-ring"))]
use std::error::Error;
#[cfg(feature = "stream")]
use std::fmt;

#[cfg(feature = "stream")]
#[derive(Debug)]
struct Sensitive;
#[cfg(feature = "stream")]
impl fmt::Display for Sensitive {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("secret-peer-name/private-key")
    }
}
#[cfg(feature = "stream")]
impl Error for Sensitive {}

#[cfg(feature = "stream")]
#[test]
fn tls_stream_preserves_original_sources_without_serializing_them() {
    use openiec61850_security::stream::TlsStreamError;
    struct Unformattable;
    for error in [
        TlsStreamError::<Sensitive, Sensitive>::Transport(Sensitive),
        TlsStreamError::Tls(Sensitive),
    ] {
        for text in [
            format!("{error}"),
            format!("{error:?}"),
            format!("{error:#?}"),
        ] {
            assert!(!text.contains("secret-peer-name"));
        }
        assert!(error.source().unwrap().is::<Sensitive>());
    }
    assert!(
        format!(
            "{:?}",
            TlsStreamError::<Unformattable, Unformattable>::Tls(Unformattable)
        )
        .contains("REDACTED")
    );
    assert!(
        format!(
            "{}",
            TlsStreamError::<Unformattable, Unformattable>::Truncated
        )
        .contains("close-notify")
    );
}

#[cfg(feature = "rustls-ring")]
#[test]
fn rustls_provider_errors_keep_typed_diagnostics_behind_explicit_access() {
    use openiec61850_security::rustls::RustlsError;
    let secret = "confidential-device/key/path";
    for error in [
        RustlsError::Tls(rustls::Error::General(secret.to_owned())),
        RustlsError::Io(std::io::Error::other(secret)),
        RustlsError::ProfileMismatch(secret),
    ] {
        for text in [
            format!("{error}"),
            format!("{error:?}"),
            format!("{error:#?}"),
        ] {
            assert!(!text.contains(secret));
        }
        match &error {
            RustlsError::Tls(_) => assert!(
                error
                    .source()
                    .unwrap()
                    .downcast_ref::<rustls::Error>()
                    .unwrap()
                    .to_string()
                    .contains(secret)
            ),
            RustlsError::Io(_) => assert_eq!(
                error
                    .source()
                    .unwrap()
                    .downcast_ref::<std::io::Error>()
                    .unwrap()
                    .to_string(),
                secret
            ),
            RustlsError::ProfileMismatch(reason) => assert_eq!(*reason, secret),
            _ => unreachable!(),
        }
    }
}
