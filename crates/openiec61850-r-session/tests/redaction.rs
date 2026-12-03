//! Default diagnostic output must not transitively serialize process or backend data.
use openiec61850_r_session::*;
use std::{error::Error, fmt};

#[derive(Debug)]
struct Sensitive(&'static str);
impl fmt::Display for Sensitive {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}
impl Error for Sensitive {}

#[test]
fn source_and_transport_causes_remain_typed_without_implicit_disclosure() {
    struct Unformattable;
    let secret = "device/private/key=confidential";
    let source = SessionEpochError::Source(Sensitive(secret));
    let transport = SessionSendError::Transport(Sensitive(secret));
    for error in [&source as &dyn Error, &transport] {
        assert!(!format!("{error}").contains(secret));
        assert!(!format!("{error:?}").contains(secret));
        assert!(!format!("{error:#?}").contains(secret));
        assert_eq!(
            error
                .source()
                .unwrap()
                .downcast_ref::<Sensitive>()
                .unwrap()
                .0,
            secret
        );
    }
    // Formatting must not require or invoke the backend formatter at all.
    assert!(format!("{:?}", SessionEpochError::Source(Unformattable)).contains("REDACTED"));
    assert!(format!("{}", SessionSendError::Transport(Unformattable)).contains("transport"));
    let local = SessionEpochError::<Sensitive>::Session(SessionError::SequenceExhausted);
    assert!(format!("{local:?}").contains("SequenceExhausted"));
    assert!(local.source().unwrap().is::<SessionError>());
}

fn diagnostics(apdu: &[u8], provider: &impl Protection, nonce: Option<&[u8; 12]>) -> Vec<String> {
    let payload = Payload {
        kind: SessionKind::Goose,
        simulation: false,
        app_id: 0x1000,
        apdu,
    };
    let header = SessionHeader {
        kind: SessionKind::Goose,
        sequence: 17,
        time_of_next_key: 0,
        time_to_next_key: 0,
        key_id: provider.key_id(),
    };
    let payloads = [payload];
    let mut packet = [0; 512];
    let n = encode_into(
        SessionMessage {
            header,
            payloads: &payloads,
            nonce,
        },
        provider,
        SessionLimits::default(),
        &mut [0; 512],
        &mut packet,
    )
    .unwrap();
    let mut workspace = [0; 512];
    let decoded = decode_into(
        &packet[..n],
        provider,
        SessionLimits::default(),
        &mut workspace,
    )
    .unwrap();
    assert_eq!(decoded.payloads.clone().next().unwrap(), payload);
    let mut iterator = decoded.payloads.clone();
    let before = format!("{iterator:?}");
    let original = iterator.next().unwrap();
    assert_eq!(original.apdu, apdu);
    assert_eq!(iterator.len(), 0);
    vec![
        format!("{payload:?}"),
        format!("{payload:#?}"),
        format!("{decoded:?}"),
        format!("{decoded:#?}"),
        before,
        format!("{iterator:?}"),
    ]
}
#[test]
fn decoded_process_payloads_are_explicitly_accessible_but_not_formatted() {
    let plain = Unprotected { key_id: 7 };
    assert_eq!(
        diagnostics(b"short secret", &plain, None),
        diagnostics(b"different longer private process values", &plain, None)
    );
    #[cfg(feature = "rustcrypto")]
    {
        let key = [0x42; 16];
        let provider = rustcrypto::RustCryptoKey::new(
            7,
            SecurityProfile {
                encryption: Encryption::Aes128Gcm,
                signature: Signature::HmacSha256_128,
            },
            &key,
        )
        .unwrap();
        // Distinct nonces: this regression never encrypts different contents under a reused nonce.
        assert_eq!(
            diagnostics(b"secret after decrypt", &provider, Some(&[1; 12])),
            diagnostics(
                b"another longer secret after decrypt",
                &provider,
                Some(&[2; 12])
            )
        );
    }
}

#[test]
fn session_diagnostics_do_not_identify_sources_or_replay_positions() {
    #[allow(
        clippy::cast_possible_truncation,
        reason = "Bounded field or fixture width"
    )]
    fn formatted(id: u32) -> Vec<String> {
        let scope = ReplayScope {
            source: u64::from(id),
            key_id: id,
            generation: u64::from(id),
        };
        let mut window = ReplayWindow::new(scope);
        let header = SessionHeader {
            kind: SessionKind::Goose,
            sequence: id,
            key_id: id,
            time_of_next_key: id,
            time_to_next_key: id as u16,
        };
        let snapshot = ReplaySnapshot {
            scope,
            highest: Some(id),
            seen: u64::from(id),
        };
        assert_eq!(window.scope().key_id, id);
        window.prepare(scope, header).unwrap().commit();
        let payload = Payload {
            kind: header.kind,
            simulation: false,
            app_id: id as u16,
            apdu: b"private",
        };
        vec![
            format!("{payload:?}"),
            format!("{header:?}"),
            format!("{header:#?}"),
            format!("{scope:?}"),
            format!("{snapshot:#?}"),
            format!("{window:?}"),
            #[cfg(feature = "host-group-keys")]
            format!(
                "{:#?}",
                sqlite_epochs::group_keys::GroupKeyId {
                    generation: id,
                    fingerprint: [id as u8; 32]
                }
            ),
        ]
    }
    assert_eq!(formatted(32101), formatted(43202));
}
