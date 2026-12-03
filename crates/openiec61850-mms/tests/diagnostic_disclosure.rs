//! Formatting must never call an opaque provider or print an unexpected peer payload.
#![cfg(feature = "alloc")]
use core::{error::Error, fmt};
use openiec61850_mms::{
    caller_ied::files::CallerStreamingDownloadError,
    client::MmsClientError,
    connection::{
        ClientCloseError, ClientConnectError, MmsAcceptError, MmsConnectionError, MmsPumpStatus,
    },
    ied::IedError,
    runner::{MmsEvent, MmsRunnerError, NegativeResponse},
    server::{
        CallerMmsErrorResponseError, CallerMmsInformationError, DispatchError,
        TypedMmsHandlerError, control::ControlError, setting_group::CallerSettingGroupError,
    },
};
use openiec61850_osi::{CotpRunnerError, SessionRunnerError, TpktStreamError};

struct Opaque;
impl fmt::Debug for Opaque {
    fn fmt(&self, _: &mut fmt::Formatter<'_>) -> fmt::Result {
        panic!("opaque Debug invoked")
    }
}
impl fmt::Display for Opaque {
    fn fmt(&self, _: &mut fmt::Formatter<'_>) -> fmt::Result {
        panic!("opaque Display invoked")
    }
}
impl Error for Opaque {}

fn render<T: fmt::Debug + fmt::Display + ?Sized>(value: &T) -> Vec<String> {
    vec![
        format!("{value}"),
        format!("{value:#}"),
        format!("{value:?}"),
        format!("{value:#?}"),
    ]
}
#[test]
fn direct_provider_boundaries_do_not_invoke_either_opaque_formatter() {
    let errors: Vec<Box<dyn Error>> = vec![
        Box::new(TpktStreamError::Transport(Opaque)),
        Box::new(MmsAcceptError::<Opaque, Opaque>::Transport(Opaque)),
        Box::new(MmsAcceptError::<Opaque, Opaque>::Configure(Opaque)),
        Box::new(MmsConnectionError::Shutdown(Opaque)),
        Box::new(ClientConnectError::Transport(Opaque)),
        Box::new(DispatchError::Handler(Opaque)),
        Box::new(ControlError::Application(Opaque)),
        Box::new(TypedMmsHandlerError::Handler(Opaque)),
        Box::new(CallerMmsInformationError::Service(Opaque)),
        Box::new(CallerMmsErrorResponseError::Service(Opaque)),
        Box::new(CallerMmsErrorResponseError::Mapping {
            error: Opaque,
            index: 7,
            classes: 2,
        }),
        Box::new(CallerSettingGroupError::Application(Opaque)),
        Box::new(CallerStreamingDownloadError::<Opaque, Opaque>::Sink(Opaque)),
    ];
    for error in errors {
        assert!(render(error.as_ref()).iter().all(|v| !v.is_empty()));
    }
    let error = CallerMmsErrorResponseError::Mapping {
        error: Opaque,
        index: 7,
        classes: 2,
    };
    let debug = format!("{error:?}");
    assert!(debug.contains("index: 7") && debug.contains("classes: 2"));
    assert!(error.source().unwrap().is::<Opaque>());
    let sink = CallerStreamingDownloadError::<Opaque, Opaque>::Sink(Opaque);
    assert!(sink.source().unwrap().is::<Opaque>());
}

#[test]
fn transport_cause_stays_available_through_owned_and_borrowed_ied_layers() {
    use openiec61850_acse::runner::{AcseRunnerError, BorrowedAcseRunnerError};
    use openiec61850_presentation::runner::{
        BorrowedPresentationRunnerError, PresentationRunnerError,
    };
    let lower =
        || SessionRunnerError::Cotp(CotpRunnerError::Stream(TpktStreamError::Transport(Opaque)));
    let owned = IedError::Client(MmsClientError::Connection(MmsConnectionError::Runner(
        MmsRunnerError::Acse(AcseRunnerError::Presentation(
            PresentationRunnerError::Session(lower()),
        )),
    )));
    assert!(
        render(&owned)
            .iter()
            .all(|v| v.contains("TPKT") || v.contains("Transport"))
    );
    let mut cause: &dyn Error = &owned;
    let mut depth = 0;
    while let Some(next) = cause.source() {
        cause = next;
        depth += 1;
        assert!(depth < 20);
    }
    assert!(depth >= 7 && cause.is::<Opaque>());
    let borrowed = openiec61850_mms::caller_ied::CallerIedClientError::Mms(
        openiec61850_mms::runner::TypedMmsClientError::Runner(
            openiec61850_mms::runner::BorrowedMmsRunnerError::Acse(
                BorrowedAcseRunnerError::Presentation(BorrowedPresentationRunnerError::Session(
                    lower(),
                )),
            ),
        ),
    );
    assert!(
        render(&borrowed)
            .iter()
            .all(|v| v.contains("TPKT") || v.contains("Transport"))
    );
    assert!(
        format!(
            "{:?}",
            TpktStreamError::<Opaque>::PacketTooLarge {
                maximum: 64,
                actual: 65
            }
        )
        .contains("maximum: 64")
    );
}

#[test]
fn unexpected_peer_bytes_are_explicitly_recoverable_but_not_formatted_by_client_errors() {
    const PAYLOAD: &[u8] = b"PRIVATE-PROCESS-DATA";
    let status = || Box::new(MmsPumpStatus::Event(MmsEvent::Data(PAYLOAD.to_vec())));
    let errors: Vec<Box<dyn Error>> = vec![
        Box::new(ClientConnectError::<Opaque>::Unexpected(status())),
        Box::new(ClientCloseError::<Opaque>::Unexpected(status())),
        Box::new(MmsClientError::<Opaque>::Unexpected(status())),
    ];
    for error in errors {
        for text in render(error.as_ref()) {
            assert!(!text.contains("PRIVATE") && !text.contains("80, 82, 73"));
        }
    }
    let error = MmsClientError::<Opaque>::Unexpected(status());
    let MmsClientError::Unexpected(value) = error else {
        panic!("variant changed")
    };
    assert_eq!(
        *value,
        MmsPumpStatus::Event(MmsEvent::Data(PAYLOAD.to_vec()))
    );
    let negative = IedError::<Opaque>::Negative(NegativeResponse::Service {
        modifier_position: None,
        error_class: openiec61850_mms::error_pdu::ErrorClass { class: 1, value: 2 },
        additional_code: None,
        additional_description: Some(PAYLOAD.to_vec()),
        service_specific_information: Some(PAYLOAD.to_vec()),
    });
    for text in render(&negative) {
        assert!(!text.contains("80, 82, 73") && !text.contains("PRIVATE"));
    }
    let IedError::Negative(NegativeResponse::Service {
        additional_description,
        ..
    }) = negative
    else {
        panic!("negative variant changed")
    };
    assert_eq!(additional_description.as_deref(), Some(PAYLOAD));
}

#[cfg(feature = "std")]
#[test]
fn local_file_diagnostics_keep_the_original_io_error_out_of_implicit_output() {
    let error = IedError::<Opaque>::Io(std::io::Error::other("private-path-driver-marker"));
    for text in render(&error) {
        assert!(!text.contains("private-path-driver-marker"));
    }
    assert!(
        error
            .source()
            .unwrap()
            .to_string()
            .contains("private-path-driver-marker")
    );
}
