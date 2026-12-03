//! Async reverse-upload final ACK, receipt and original-owner Drop evidence.
use super::upload::{Peer, ack, client, close_file, open, read, upload_peer};
use super::*;
use crate::{
    file_service as f,
    ied::{
        asynchronous::IedWake,
        files::{FileTransferLimits, RemoteFilePath, UploadOutcome, UploadRecovery},
    },
};
use openiec61850_platform::SystemMonotonicClock;
use std::{
    future::Future,
    task::{Context, Poll, Waker},
};
#[derive(Default)]
struct Wake {
    arms: usize,
    disarms: usize,
}
impl IedWake<Peer> for Wake {
    fn arm(&mut self, stream: Option<&Peer>, _: &Waker, deadline: u64) {
        assert!(stream.is_some());
        assert!(deadline <= 5000);
        self.arms += 1;
    }
    fn disarm(&mut self) {
        self.disarms += 1;
    }
}
fn seed() -> UploadRecovery {
    UploadRecovery {
        invoke_id: 99,
        deadline_ms: 9,
        bytes_supplied: 0,
        total_bytes: 0,
        source_opened: false,
        source_close_queued: false,
        destination_uncertain: true,
        outcome: UploadOutcome::Abandoned,
    }
}

#[test]
fn async_upload_resumes_after_write_backpressure_without_replaying_read() {
    let delayed = Rc::new(Cell::new(0));
    let (mut client, transcript) = upload_peer(
        vec![open(b"source"), read(1), vec![], close_file(), ack()],
        Rc::default(),
        true,
        delayed.clone(),
    );
    let clock = SystemMonotonicClock::new();
    let context = OperationContext::new(5000, &clock, &NeverCancel);
    client.blocking().associate(context).unwrap();
    let source = RemoteFilePath::parse("source").unwrap();
    let destination = RemoteFilePath::parse("destination").unwrap();
    let mut wake = Wake::default();
    let mut receipt = None;
    let mut observed_backpressure = false;
    {
        let mut adapter = client.asynchronous(&mut wake);
        let mut future = Box::pin(adapter.upload(
            &source,
            &destination,
            b"abc".to_vec(),
            FileTransferLimits::default(),
            &mut receipt,
            context,
        ));
        let mut cx = Context::from_waker(Waker::noop());
        for _ in 0..1000 {
            match future.as_mut().poll(&mut cx) {
                Poll::Pending if delayed.get() != 0 => {
                    observed_backpressure = true;
                    assert_eq!(transcript.borrow().len(), 1);
                }
                Poll::Pending => {}
                Poll::Ready(result) => {
                    assert_eq!(result.unwrap(), 3);
                    break;
                }
            }
        }
    }
    assert!(observed_backpressure);
    assert_eq!(receipt.unwrap().outcome, UploadOutcome::Confirmed);
    assert!(wake.arms > 1);
    assert_eq!(wake.disarms, 1);
    let transcript = transcript.borrow();
    assert_eq!(transcript.len(), 4);
    let (_, response) =
        f::decode_file_read_response(&transcript[2], f::FileLimits::default()).unwrap();
    assert_eq!(response.data, b"abc");
    assert!(!response.more_follows);
}
#[test]
fn async_upload_confirms_only_after_original_reverse_close_and_final_ack() {
    const CHUNK: usize = 768;
    for size in [0usize, 1, 512, 513, 1537] {
        let mut script = vec![open(b"source")];
        script.extend((0..size.div_ceil(CHUNK).max(1)).map(|_| read(1)));
        script.extend([close_file(), ack()]);
        let (mut client, transcript) = client(script);
        let clock = SystemMonotonicClock::new();
        let ctx = OperationContext::new(5000, &clock, &NeverCancel);
        client.blocking().associate(ctx).unwrap();
        let (source, destination) = (
            RemoteFilePath::parse("source").unwrap(),
            RemoteFilePath::parse("destination").unwrap(),
        );
        let data: Vec<_> = (0..size).map(|n| u8::try_from(n % 251).unwrap()).collect();
        let mut receipt = None;
        let mut wake = Wake::default();
        let mut complete = false;
        let limits = FileTransferLimits {
            max_chunks: size.div_ceil(CHUNK).max(1),
            wire: f::FileLimits {
                max_read_size: CHUNK,
                ..Default::default()
            },
            ..Default::default()
        };
        {
            let mut adapter = client.asynchronous(&mut wake);
            let mut future = Box::pin(adapter.upload(
                &source,
                &destination,
                data.clone(),
                limits,
                &mut receipt,
                ctx,
            ));
            let mut cx = Context::from_waker(Waker::noop());
            for _ in 0..10000 {
                if let Poll::Ready(result) = future.as_mut().poll(&mut cx) {
                    assert_eq!(result.unwrap(), u64::try_from(size).unwrap());
                    complete = true;
                    break;
                }
            }
        }
        assert!(complete);
        let receipt = receipt.unwrap();
        assert_eq!(receipt.outcome, UploadOutcome::Confirmed);
        assert_eq!(receipt.invoke_id, 1);
        assert_eq!(receipt.deadline_ms, 5000);
        assert_eq!(receipt.bytes_supplied, size);
        assert!(!receipt.destination_uncertain);
        assert!(receipt.source_opened && receipt.source_close_queued);
        let captured = transcript.borrow();
        let bytes: Vec<_> = captured
            .iter()
            .filter_map(|packet| {
                f::decode_file_read_response(packet, f::FileLimits::default()).ok()
            })
            .flat_map(|(_, chunk)| chunk.data.iter().copied())
            .collect();
        assert_eq!(bytes, data);
        assert_eq!(client.state(), MmsClientState::Ready);
        assert_eq!(wake.disarms, 1);
    }
}
#[test]
fn async_upload_final_refusal_keeps_association_and_recovery_receipt() {
    use crate::error_pdu::{ConfirmedErrorPdu, ErrorClass, ServiceError, encode_confirmed_error};

    let mut refusal = Vec::new();
    encode_confirmed_error(
        ConfirmedErrorPdu {
            invoke_id: 1,
            modifier_position: None,
            service_error: ServiceError {
                error_class: ErrorClass {
                    class: 11,
                    value: 8,
                },
                additional_code: None,
                additional_description: None,
                service_specific_information: None,
            },
        },
        &mut refusal,
    )
    .unwrap();
    let (mut client, transcript) = client(vec![open(b"source"), read(1), close_file(), refusal]);
    let clock = SystemMonotonicClock::new();
    let ctx = OperationContext::new(5000, &clock, &NeverCancel);
    client.blocking().associate(ctx).unwrap();
    let source = RemoteFilePath::parse("source").unwrap();
    let destination = RemoteFilePath::parse("destination").unwrap();
    let mut receipt = None;
    let mut wake = Wake::default();
    {
        let mut adapter = client.asynchronous(&mut wake);
        let mut future = Box::pin(adapter.upload(
            &source,
            &destination,
            b"data".to_vec(),
            FileTransferLimits::default(),
            &mut receipt,
            ctx,
        ));
        let mut cx = Context::from_waker(Waker::noop());
        let result = (0..10_000)
            .find_map(|_| match future.as_mut().poll(&mut cx) {
                Poll::Ready(result) => Some(result),
                Poll::Pending => None,
            })
            .expect("expected a terminal refusal");
        assert!(matches!(
            result,
            Err(crate::ied::blocking::IedError::Negative(_))
        ));
    }
    let receipt = receipt.unwrap();
    assert_eq!(receipt.outcome, UploadOutcome::Failed);
    assert_eq!((receipt.invoke_id, receipt.bytes_supplied), (1, 4));
    assert!(receipt.source_opened && receipt.source_close_queued && receipt.destination_uncertain);
    assert_eq!(client.state(), MmsClientState::Ready);
    assert_eq!(transcript.borrow().len(), 4);
}

#[test]
fn async_upload_lost_final_ack_drop_keeps_closed_source_and_destination_uncertainty() {
    for cancel in [false, true] {
        let (mut client, transcript) = client(vec![open(b"source"), read(1), close_file()]);
        let clock = SystemMonotonicClock::new();
        let cancellation = CancellationToken::default();
        let ctx = OperationContext::new(5000, &clock, &cancellation);
        client.blocking().associate(ctx).unwrap();
        let (source, destination) = (
            RemoteFilePath::parse("source").unwrap(),
            RemoteFilePath::parse("destination").unwrap(),
        );
        let mut receipt = None;
        let mut wake = Wake::default();
        let mut closed = false;
        {
            let mut adapter = client.asynchronous(&mut wake);
            let mut future = Box::pin(adapter.upload(
                &source,
                &destination,
                b"abc".to_vec(),
                FileTransferLimits::default(),
                &mut receipt,
                ctx,
            ));
            let mut cx = Context::from_waker(Waker::noop());
            for _ in 0..10000 {
                assert!(future.as_mut().poll(&mut cx).is_pending());
                if transcript
                    .borrow()
                    .last()
                    .is_some_and(|p| f::decode_file_close_response(p).is_ok())
                {
                    closed = true;
                    if cancel {
                        cancellation.cancel();
                        assert!(matches!(future.as_mut().poll(&mut cx), Poll::Ready(Err(_))));
                    }
                    break;
                }
            }
        }
        assert!(closed);
        let receipt = receipt.unwrap();
        assert_eq!(
            receipt.outcome,
            if cancel {
                UploadOutcome::Failed
            } else {
                UploadOutcome::Abandoned
            }
        );
        assert!(
            receipt.destination_uncertain && receipt.source_close_queued && receipt.source_opened
        );
        assert_eq!(receipt.bytes_supplied, 3);
        assert!(matches!(
            client.state(),
            MmsClientState::Disconnected | MmsClientState::Failed
        ));
        assert!(client.mms_mut().transport().is_none());
        assert_eq!(wake.disarms, 1);
    }
}

#[test]
fn async_upload_unauthorized_reverse_requests_preserve_failed_receipt_without_commit_claim() {
    for script in [
        vec![ack()],
        vec![open(b"other")],
        vec![read(1)],
        vec![open(b"source"), read(7)],
        vec![open(b"source"), read(1), ack()],
    ] {
        let (mut client, _) = client(script);
        let clock = SystemMonotonicClock::new();
        let ctx = OperationContext::new(5000, &clock, &NeverCancel);
        client.blocking().associate(ctx).unwrap();
        let (source, destination) = (
            RemoteFilePath::parse("source").unwrap(),
            RemoteFilePath::parse("destination").unwrap(),
        );
        let mut receipt = None;
        let mut wake = Wake::default();
        let mut failed = false;
        {
            let mut adapter = client.asynchronous(&mut wake);
            let mut future = Box::pin(adapter.upload(
                &source,
                &destination,
                b"abc".to_vec(),
                FileTransferLimits::default(),
                &mut receipt,
                ctx,
            ));
            let mut cx = Context::from_waker(Waker::noop());
            for _ in 0..10000 {
                if let Poll::Ready(result) = future.as_mut().poll(&mut cx) {
                    assert!(result.is_err());
                    failed = true;
                    break;
                }
            }
        }
        assert!(failed);
        let receipt = receipt.unwrap();
        assert_eq!(receipt.outcome, UploadOutcome::Failed);
        assert!(receipt.destination_uncertain);
        assert_eq!(client.state(), MmsClientState::Disconnected);
        assert_eq!(wake.disarms, 1);
    }
}
#[test]
fn async_upload_unpolled_and_invalid_admission_receipts_are_distinct() {
    let (mut client, transcript) = client(vec![]);
    let clock = SystemMonotonicClock::new();
    let ctx = OperationContext::new(5000, &clock, &NeverCancel);
    client.blocking().associate(ctx).unwrap();
    let (source, destination) = (
        RemoteFilePath::parse("source").unwrap(),
        RemoteFilePath::parse("destination").unwrap(),
    );
    let mut receipt = Some(seed());
    let mut wake = Wake::default();
    {
        let mut adapter = client.asynchronous(&mut wake);
        drop(adapter.upload(
            &source,
            &destination,
            vec![],
            FileTransferLimits::default(),
            &mut receipt,
            ctx,
        ));
    }
    assert_eq!(receipt.unwrap().invoke_id, 99);
    {
        let mut adapter = client.asynchronous(&mut wake);
        let mut future = Box::pin(adapter.upload(
            &source,
            &destination,
            vec![],
            FileTransferLimits {
                max_chunks: 0,
                ..Default::default()
            },
            &mut receipt,
            ctx,
        ));
        assert!(matches!(
            future
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop())),
            Poll::Ready(Err(_))
        ));
    }
    assert!(receipt.is_none());
    assert!(transcript.borrow().is_empty());
    assert_eq!(client.state(), MmsClientState::Ready);
    assert_eq!(wake.arms, 0);
    assert_eq!(wake.disarms, 0);
}
