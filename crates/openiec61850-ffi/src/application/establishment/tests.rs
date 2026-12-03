//! Native establishment stops retain their cause, ownership and failure-output contract.
use super::*;
use crate::*;
use openiec61850_platform::{
    CancellationToken, MonotonicClock, NeverCancel, OperationStop, SystemMonotonicClock,
};
use std::{
    io::Read,
    net::TcpListener,
    ptr,
    sync::{
        Arc,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::Instant,
};
struct Clock(AtomicU64);
impl MonotonicClock for Clock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}
fn span(bytes: &[u8]) -> OpenIec61850Bytes {
    OpenIec61850Bytes {
        data: bytes.as_ptr(),
        length: bytes.len(),
    }
}
struct Token(*mut OpenIec61850Cancellation);
impl Token {
    fn new() -> Self {
        let mut p = ptr::null_mut();
        assert_eq!(unsafe { openiec61850_cancellation_create(&raw mut p) }, 0);
        Self(p)
    }
    fn cancel(&self) {
        assert_eq!(unsafe { openiec61850_cancellation_request(self.0) }, 0);
    }
}
impl Drop for Token {
    fn drop(&mut self) {
        unsafe {
            openiec61850_cancellation_destroy(self.0);
        }
    }
}
fn native(address: std::net::SocketAddr, timeout: u32, token: &Token) -> i32 {
    let text = address.to_string();
    let sentinel = ptr::dangling_mut();
    let mut out = sentinel;
    let status = unsafe {
        openiec61850_ied_client_connect_unsecured_cancellable(
            span(text.as_bytes()),
            timeout,
            token.0,
            &raw mut out,
        )
    };
    assert_eq!(out, sentinel, "failed connect changed out");
    status
}
#[test]
fn precancel_opens_no_socket_and_pending_tcp_handoff_preserves_cancel_and_deadline() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let token = Token::new();
    token.cancel();
    assert_eq!(
        native(listener.local_addr().unwrap(), 2000, &token),
        OPENIEC61850_STATUS_CANCELLED
    );
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    let clock = SystemMonotonicClock::new();
    let cancellation = CancellationToken::default();
    let context = OperationContext::new(2000, &clock, &cancellation);
    let attempt = StdTcpConnect::start(listener.local_addr().unwrap(), context).unwrap();
    cancellation.cancel();
    assert_eq!(
        finish_tcp(attempt, context).unwrap_err(),
        OPENIEC61850_STATUS_CANCELLED
    );
    let clock = Clock(AtomicU64::new(0));
    let context = OperationContext::new(100, &clock, &NeverCancel);
    let attempt = StdTcpConnect::start(listener.local_addr().unwrap(), context).unwrap();
    clock.0.store(100, Ordering::SeqCst);
    assert_eq!(
        finish_tcp(attempt, context).unwrap_err(),
        OPENIEC61850_STATUS_RESOURCE_LIMIT
    );
}
#[test]
fn stalled_native_peer_is_interrupted_by_token_only_and_transport_close_stays_distinct() {
    for cancel in [true, false] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let token = Token::new();
        let token_address = token.0 as usize;
        let peer = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut byte = [0];
            assert_eq!(socket.read(&mut byte).unwrap(), 1);
            if cancel {
                // Handle stays live until join; cancellation is the sole stop source.
                assert_eq!(
                    unsafe {
                        openiec61850_cancellation_request(
                            token_address as *const OpenIec61850Cancellation,
                        )
                    },
                    0
                );
                let mut closed = false;
                let end = Instant::now() + Duration::from_secs(2);
                while Instant::now() < end {
                    match socket.read(&mut byte) {
                        Ok(0) => {
                            closed = true;
                            break;
                        }
                        Ok(_) => {}
                        Err(_) => break,
                    }
                }
                assert!(closed, "cancelled connect retained its socket");
            }
        });
        let start = Instant::now();
        let status = native(address, 30_000, &token);
        assert_eq!(
            status,
            if cancel {
                OPENIEC61850_STATUS_CANCELLED
            } else {
                OPENIEC61850_STATUS_OPERATION_FAILED
            }
        );
        assert!(start.elapsed() < Duration::from_secs(2));
        peer.join().unwrap();
    }
}
#[test]
fn native_deadline_refusal_and_successful_retry_use_fresh_token_and_original_outputs() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let peer = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut data = [0; 64];
        loop {
            match socket.read(&mut data) {
                Ok(0) => break,
                Ok(_) => {}
                Err(error) => panic!("deadline socket {error}"),
            }
        }
    });
    let token = Token::new();
    assert_eq!(
        native(address, 50, &token),
        OPENIEC61850_STATUS_RESOURCE_LIMIT
    );
    peer.join().unwrap();
    let refused = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = refused.local_addr().unwrap();
    drop(refused);
    assert_eq!(
        native(address, 2000, &Token::new()),
        OPENIEC61850_STATUS_OPERATION_FAILED
    );
    let (ready, address) = std::sync::mpsc::sync_channel(1);
    let (stop, done) = std::sync::mpsc::channel();
    let server = std::thread::spawn(move || serve(&ready, &done));
    let address = address.recv_timeout(Duration::from_secs(2)).unwrap();
    token.cancel();
    assert_eq!(native(address, 2000, &token), OPENIEC61850_STATUS_CANCELLED);
    let retry = Token::new();
    let text = address.to_string();
    let mut client = ptr::null_mut();
    assert_eq!(
        unsafe {
            openiec61850_ied_client_connect_unsecured_cancellable(
                span(text.as_bytes()),
                2000,
                retry.0,
                &raw mut client,
            )
        },
        0
    );
    assert!(!client.is_null());
    unsafe {
        openiec61850_ied_client_destroy(client);
    }
    stop.send(()).unwrap();
    server.join().unwrap();
}
fn serve(
    ready: &std::sync::mpsc::SyncSender<std::net::SocketAddr>,
    stop: &std::sync::mpsc::Receiver<()>,
) {
    use openiec61850_mms::{
        runner::{MmsRunner, MmsRunnerError},
        server::ServerPolicy,
        stack::MmsStackConfig,
    };
    use openiec61850_platform::{AdmissionLimits, ByteStream, PeerMetadata};
    use openiec61850_server::{authorization::*, fixed_model::*, fixed_server::*};
    struct App;
    impl AuthorizationPolicy for App {
        fn authorize(&self, _: AuthorizationRequest<'_>) -> AuthorizationDecision {
            AuthorizationDecision::Permit
        }
    }
    impl<S: ByteStream> FixedServerApplication<S> for App {
        fn responder(&mut self, _: PeerMetadata) -> Result<MmsRunner, MmsRunnerError<S::Error>> {
            let services = openiec61850_server::services::ServerServices::fixed_model(false);
            MmsStackConfig::default().responder(
                1,
                ServerPolicy {
                    max_confirmed_pdu_size: 65000,
                    local_detail_called: Some(65000),
                    max_outstanding_calling: 4,
                    max_outstanding_called: 4,
                    max_nesting_level: Some(16),
                    version: 1,
                    parameter_cbb: openiec61850_mms::BitString {
                        unused_bits: 4,
                        bytes: &[0xf0],
                    },
                    services_supported: services.bit_string(),
                },
            )
        }
        fn authenticate(&mut self, _: &S) -> Option<ServerIdentity> {
            Some(ServerIdentity::anonymous())
        }
    }
    let model =
        FixedMmsModel::new_variables(b"test", b"model", b"1", vec![], FixedModelLimits::default())
            .unwrap();
    let mut server = StdFixedMmsServer::bind(
        "127.0.0.1:0".parse().unwrap(),
        model,
        App,
        FixedServerLimits {
            admission: AdmissionLimits {
                max_connections: 2,
                max_handshakes: 2,
                max_buffered_octets: 16 * 1024 * 1024,
            },
            buffered_octets_per_connection: 8 * 1024 * 1024,
            handshake_timeout_ms: 2000,
            association_timeout_ms: 10_000,
            close_timeout_ms: 2000,
        },
    )
    .unwrap();
    ready.send(server.local_address().unwrap()).unwrap();
    let clock = SystemMonotonicClock::new();
    while stop.try_recv().is_err() && clock.now_ms() < 5000 {
        server
            .poll(
                OperationContext::new(6000, &clock, &NeverCancel),
                clock.now_ms(),
            )
            .unwrap();
        std::thread::sleep(Duration::from_millis(1));
    }
}
#[derive(Default)]
struct Counts {
    io: AtomicUsize,
    drops: AtomicUsize,
}
struct Probe {
    counts: Arc<Counts>,
    cancel: usize,
}
unsafe extern "C" fn read(context: *mut std::ffi::c_void, _: *mut u8, _: usize) -> isize {
    unsafe { write(context, ptr::null(), 0) }
}
unsafe extern "C" fn write(context: *mut std::ffi::c_void, _: *const u8, _: usize) -> isize {
    let probe = unsafe { &*context.cast::<Probe>() };
    probe.counts.io.fetch_add(1, Ordering::SeqCst);
    if probe.cancel != 0 {
        unsafe {
            openiec61850_cancellation_request(probe.cancel as *const OpenIec61850Cancellation);
        }
    }
    -1
}
unsafe extern "C" fn shutdown(_: *mut std::ffi::c_void) -> i32 {
    0
}
unsafe extern "C" fn destroy(context: *mut std::ffi::c_void) {
    let probe = unsafe { Box::from_raw(context.cast::<Probe>()) };
    probe.counts.drops.fetch_add(1, Ordering::SeqCst);
}
fn transport(counts: &Arc<Counts>, cancel: usize) -> OpenIec61850Transport {
    OpenIec61850Transport {
        context: Box::into_raw(Box::new(Probe {
            counts: counts.clone(),
            cancel,
        }))
        .cast(),
        receive: Some(read),
        transmit: Some(write),
        shutdown: Some(shutdown),
        destroy: Some(destroy),
    }
}
unsafe extern "C" fn now(context: *mut std::ffi::c_void) -> u64 {
    unsafe { &*context.cast::<AtomicU64>() }.load(Ordering::SeqCst)
}
#[test]
fn callback_establishment_consumes_only_valid_transports_and_preserves_stop_causes() {
    for mode in 0..4 {
        let token = Token::new();
        if mode == 0 {
            token.cancel();
        }
        let counts = Arc::new(Counts::default());
        let callbacks = transport(&counts, if mode == 1 { token.0 as usize } else { 0 });
        let sentinel = ptr::dangling_mut();
        let mut out = sentinel;
        let status = unsafe {
            openiec61850_ied_client_connect_transport_cancellable(
                callbacks,
                if mode == 3 { 0 } else { 20 },
                token.0,
                &raw mut out,
            )
        };
        assert_eq!(
            status,
            match mode {
                0 | 1 => OPENIEC61850_STATUS_CANCELLED,
                2 => OPENIEC61850_STATUS_RESOURCE_LIMIT,
                _ => OPENIEC61850_STATUS_INVALID_ARGUMENT,
            }
        );
        assert_eq!(out, sentinel);
        assert_eq!(counts.drops.load(Ordering::SeqCst), usize::from(mode != 3));
        assert_eq!(counts.io.load(Ordering::SeqCst) > 0, matches!(mode, 1 | 2));
        if mode == 3 {
            unsafe {
                destroy(callbacks.context);
            }
        }
        assert_eq!(counts.drops.load(Ordering::SeqCst), 1);
    }
}
#[test]
fn polling_association_reports_stop_status_and_retains_detail_without_duplicate_completion() {
    for cancel in [true, false] {
        let token = Token::new();
        let counts = Arc::new(Counts::default());
        let clock = AtomicU64::new(1);
        let clock_arg = OpenIec61850Clock {
            context: (&raw const clock).cast_mut().cast(),
            now_ms: Some(now),
        };
        let mut client = ptr::null_mut();
        assert_eq!(
            unsafe {
                openiec61850_ied_client_start_transport(
                    transport(&counts, 0),
                    clock_arg,
                    100,
                    token.0,
                    &raw mut client,
                )
            },
            0
        );
        if cancel {
            token.cancel();
        } else {
            clock.store(101, Ordering::SeqCst);
        }
        let mut event = OpenIec61850ClientEvent::default();
        assert_eq!(
            unsafe { openiec61850_ied_client_poll_event(client, &raw mut event) },
            0
        );
        assert_eq!(
            (event.kind, event.operation, event.status),
            (
                2,
                1,
                if cancel {
                    OPENIEC61850_STATUS_CANCELLED
                } else {
                    OPENIEC61850_STATUS_RESOURCE_LIMIT
                }
            )
        );
        let mut error = OpenIec61850ClientError::default();
        assert_eq!(
            unsafe { openiec61850_ied_client_error(client, &raw mut error) },
            0
        );
        assert_eq!(error.kind, if cancel { 4 } else { 5 });
        let status = unsafe { openiec61850_ied_client_poll_event(client, &raw mut event) };
        assert!(status != 0 || event.kind != 2);
        unsafe {
            openiec61850_ied_client_destroy(client);
        }
        assert_eq!(counts.drops.load(Ordering::SeqCst), 1);
    }
    let token = Token::new();
    token.cancel();
    let counts = Arc::new(Counts::default());
    let clock = AtomicU64::new(0);
    let sentinel = ptr::dangling_mut();
    let mut out = sentinel;
    assert_eq!(
        unsafe {
            openiec61850_ied_client_start_transport(
                transport(&counts, 0),
                OpenIec61850Clock {
                    context: (&raw const clock).cast_mut().cast(),
                    now_ms: Some(now),
                },
                100,
                token.0,
                &raw mut out,
            )
        },
        OPENIEC61850_STATUS_CANCELLED
    );
    assert_eq!(out, sentinel);
    assert_eq!(counts.io.load(Ordering::SeqCst), 0);
    assert_eq!(counts.drops.load(Ordering::SeqCst), 1);
}
#[test]
fn nested_association_stop_is_classified_from_original_error_not_later_token_state() {
    use openiec61850_mms::{
        client::MmsClientError,
        connection::{ClientConnectError, MmsConnectionError},
    };
    use openiec61850_osi::TpktStreamError;
    for (stop, status) in [
        (OperationStop::Cancelled, OPENIEC61850_STATUS_CANCELLED),
        (
            OperationStop::DeadlineElapsed,
            OPENIEC61850_STATUS_RESOURCE_LIMIT,
        ),
    ] {
        let error = MmsConnectionError::<std::io::Error>::Framing(TpktStreamError::Stopped(stop));
        assert_eq!(
            protocol(IedError::Client(MmsClientError::Connect(
                ClientConnectError::Connection(error)
            ))),
            status
        );
    }
    assert_eq!(
        protocol(IedError::<std::io::Error>::Invalid("unrelated failure")),
        OPENIEC61850_STATUS_OPERATION_FAILED
    );
}
