//! Shared upload source authorization and transactional reverse queue admission.
use core::convert::Infallible;
use openiec61850_mms::{caller_ied::files::*, file_service::*};
fn limits(max_chunks: usize) -> CallerUploadLimits {
    CallerUploadLimits {
        max_bytes: 3,
        max_chunks,
        max_chunk_bytes: 2,
        wire: FileLimits::default(),
    }
}
#[test]
fn prepared_read_fits_pdu_without_committing_unqueued_bytes() {
    let parts = [b"source".as_slice()];
    let name = BorrowedFileName::from_slice(&parts);
    let mut config = limits(3);
    config.max_chunk_bytes = 3;
    let mut source = CallerUploadSource::new(name, b"abc", 1, config).unwrap();
    source.admitted().unwrap();
    source
        .prepare_reverse::<Infallible>(BorrowedFileRequest::Open { name, position: 0 }, 3)
        .unwrap()
        .commit();
    let read = BorrowedFileRequest::Read(1);
    let maximum = measure_file_response(
        128,
        BorrowedFileResponse::Read(FileReadResponse {
            data: b"ab",
            more_follows: true,
        }),
        config.wire,
    )
    .unwrap();
    let mut turn = source.prepare_reverse::<Infallible>(read, 3).unwrap();
    assert!(!turn.fit_response_pdu(128, 0));
    assert!(turn.fit_response_pdu(128, maximum));
    assert!(matches!(turn.response(), BorrowedFileResponse::Read(chunk)
        if chunk.data == b"ab" && chunk.more_follows));
    turn.abandon();
    assert_eq!(source.progress(), (0, 0));
    let mut turn = source.prepare_reverse::<Infallible>(read, 3).unwrap();
    assert!(turn.fit_response_pdu(128, maximum));
    assert_eq!(turn.commit(), CallerUploadPhase::Reading);
    assert_eq!(source.progress(), (2, 1));
}

#[test]
fn reverse_turns_preserve_queue_refusal_and_require_eof_close_final_ack() {
    let parts = [b"a".as_slice(), b"b".as_slice()];
    let name = BorrowedFileName::from_slice(&parts);
    for bytes in [b"".as_slice(), b"abc".as_slice()] {
        let mut source = CallerUploadSource::new(name, bytes, 0, limits(3)).unwrap();
        assert!(source.finish().is_err());
        assert!(
            source
                .prepare_reverse::<Infallible>(BorrowedFileRequest::Open { name, position: 0 }, 2)
                .is_err()
        );
        source.admitted().unwrap();
        assert!(source.admitted().is_err());
        let mut turn = source
            .prepare_reverse::<Infallible>(BorrowedFileRequest::Open { name, position: 0 }, 2)
            .unwrap();
        assert!(matches!(
            turn.response(),
            BorrowedFileResponse::Open(FileOpenResponse { frsm_id: 0, .. })
        ));
        let maximum = measure_file_response(128, turn.response(), limits(3).wire).unwrap();
        assert!(!turn.fit_response_pdu(128, maximum - 1));
        turn.abandon();
        assert_eq!(source.history(), (false, false));
        assert_eq!(source.phase(), CallerUploadPhase::AwaitOpen);
        let mut turn = source
            .prepare_reverse::<Infallible>(BorrowedFileRequest::Open { name, position: 0 }, 2)
            .unwrap();
        assert!(turn.fit_response_pdu(128, maximum));
        turn.commit();
        let chunks = [(b"ab".as_slice(), true), (b"c".as_slice(), false)];
        let empty = [(&[][..], false)];
        for &(data, more_follows) in if bytes.is_empty() {
            empty.as_slice()
        } else {
            chunks.as_slice()
        } {
            let before = source.progress();
            let turn = source
                .prepare_reverse::<Infallible>(BorrowedFileRequest::Read(0), 2)
                .unwrap();
            assert_eq!(
                turn.response(),
                BorrowedFileResponse::Read(FileReadResponse { data, more_follows })
            );
            turn.abandon();
            assert_eq!(source.progress(), before);
            assert!(source.finish().is_err());
            source
                .prepare_reverse::<Infallible>(BorrowedFileRequest::Read(0), 2)
                .unwrap()
                .commit();
        }
        assert_eq!(source.phase(), CallerUploadPhase::Eof);
        assert!(source.finish().is_err());
        let before = source.progress();
        let mut turn = source
            .prepare_reverse::<Infallible>(BorrowedFileRequest::Close(0), 2)
            .unwrap();
        let maximum = measure_file_response(128, turn.response(), limits(3).wire).unwrap();
        assert!(!turn.fit_response_pdu(128, maximum - 1));
        turn.abandon();
        assert_eq!(source.progress(), before);
        assert_eq!(source.history(), (true, false));
        assert_eq!(source.phase(), CallerUploadPhase::Eof);
        let mut turn = source
            .prepare_reverse::<Infallible>(BorrowedFileRequest::Close(0), 2)
            .unwrap();
        assert!(turn.fit_response_pdu(128, maximum));
        turn.commit();
        assert_eq!(source.history(), (true, true));
        assert_eq!(source.phase(), CallerUploadPhase::Closed);
        assert_eq!(source.finish(), Ok(CallerUploadPhase::Complete));
        source.discard();
        assert_eq!(source.phase(), CallerUploadPhase::Complete);
        assert_eq!(source.progress().0, bytes.len());
    }
}
#[test]
fn exact_components_handle_order_and_chunk_quota_fail_without_guessed_reply() {
    let parts = [b"a".as_slice(), b"b".as_slice()];
    let other = [b"ab".as_slice()];
    let name = BorrowedFileName::from_slice(&parts);
    for case in 0..4 {
        let mut source = CallerUploadSource::new(name, b"abc", -7, limits(1)).unwrap();
        source.admitted().unwrap();
        let request = match case {
            0 => BorrowedFileRequest::Open {
                name: BorrowedFileName::from_slice(&other),
                position: 0,
            },
            1 => BorrowedFileRequest::Open { name, position: 1 },
            2 => BorrowedFileRequest::Read(7),
            _ => BorrowedFileRequest::Close(7),
        };
        if case >= 2 {
            source
                .prepare_reverse::<Infallible>(BorrowedFileRequest::Open { name, position: 0 }, 2)
                .unwrap()
                .commit();
        }
        assert!(matches!(
            source.prepare_reverse::<Infallible>(request, 2),
            Err(CallerUploadError::Unauthorized)
        ));
        assert_eq!(source.phase(), CallerUploadPhase::Failed);
        assert_eq!(source.progress(), (0, 0));
    }
    let mut source = CallerUploadSource::new(name, b"abc", -7, limits(1)).unwrap();
    source.admitted().unwrap();
    source
        .prepare_reverse::<Infallible>(BorrowedFileRequest::Open { name, position: 0 }, 2)
        .unwrap()
        .commit();
    assert!(matches!(
        source.prepare_reverse::<Infallible>(BorrowedFileRequest::Read(-7), 0),
        Err(CallerUploadError::State)
    ));
    assert_eq!(source.phase(), CallerUploadPhase::Reading);
    source
        .prepare_reverse::<Infallible>(BorrowedFileRequest::Read(-7), 2)
        .unwrap()
        .commit();
    assert!(matches!(
        source.prepare_reverse::<Infallible>(BorrowedFileRequest::Read(-7), 2),
        Err(CallerUploadError::Limit)
    ));
    assert_eq!(source.progress(), (2, 1));
    assert_eq!(source.phase(), CallerUploadPhase::Failed);
    assert_eq!(source.history(), (true, false));
}
