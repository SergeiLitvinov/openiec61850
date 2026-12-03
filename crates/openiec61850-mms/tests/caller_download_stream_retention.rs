//! External destination acknowledgment uses the same chunk/EOF/remote cleanup engine.
use openiec61850_mms::{caller_ied::files::*, file_service::*};
fn limits() -> CallerDownloadLimits {
    CallerDownloadLimits {
        max_bytes: 1_048_576,
        max_chunks: 3,
        wire: FileLimits {
            max_read_size: 2,
            ..FileLimits::default()
        },
    }
}
fn open(size: u32) -> BorrowedFileResponse<'static> {
    BorrowedFileResponse::Open(FileOpenResponse {
        frsm_id: 0,
        attributes: FileAttributes {
            size,
            last_modified: None,
        },
    })
}
#[test]
fn external_chunks_require_explicit_ack_and_never_publish_private_storage() {
    let parts = [b"f".as_slice()];
    let name = BorrowedFileName::from_slice(&parts);
    for bytes in [b"".as_slice(), b"abc".as_slice()] {
        let mut s = CallerDownloadRetention::new_streaming(limits()).unwrap();
        assert!(s.is_streaming());
        s.next_request(name).unwrap();
        s.admitted().unwrap();
        s.accept(open(u32::try_from(bytes.len()).unwrap())).unwrap();
        let mut offset = 0;
        loop {
            s.next_request(name).unwrap();
            s.admitted().unwrap();
            let end = (offset + 2).min(bytes.len());
            let response = BorrowedFileResponse::Read(FileReadResponse {
                data: &bytes[offset..end],
                more_follows: end < bytes.len(),
            });
            let before = s.progress();
            s.preflight(response).unwrap();
            s.preflight(response).unwrap();
            assert_eq!(s.progress(), before);
            assert_eq!(s.accept(response), Err(CallerDownloadError::State));
            assert_eq!(s.progress(), before);
            assert!(s.outstanding());
            s.accept_streamed_read(response).unwrap();
            assert!(!s.outstanding());
            assert!(s.complete().is_none());
            offset = end;
            if end == bytes.len() {
                break;
            }
        }
        assert_eq!(s.phase(), CallerDownloadPhase::Close);
        assert!(
            s.accept_streamed_read(BorrowedFileResponse::Closed)
                .is_err()
        );
        s.next_request(name).unwrap();
        s.admitted().unwrap();
        s.accept(BorrowedFileResponse::Closed).unwrap();
        assert_eq!(s.phase(), CallerDownloadPhase::Complete);
        assert_eq!(s.progress().0, bytes.len());
        assert!(s.complete().is_none());
        assert_eq!(s.into_storage(), []);
    }
}
#[test]
fn external_refusal_preserves_progress_and_known_handle_for_explicit_cleanup() {
    let mut s = CallerDownloadRetention::new_streaming(limits()).unwrap();
    s.admitted().unwrap();
    s.accept(open(3)).unwrap();
    s.admitted().unwrap();
    let premature = BorrowedFileResponse::Read(FileReadResponse {
        data: b"ab",
        more_follows: false,
    });
    assert_eq!(
        s.accept_streamed_read(premature),
        Err(CallerDownloadError::SizeMismatch)
    );
    assert_eq!(s.progress(), (0, Some(3), 1));
    assert!(s.outstanding());
    s.cancelled();
    assert_eq!(s.handle(), Some(0));
    s.begin_cleanup().unwrap();
    s.admitted().unwrap();
    s.accept(BorrowedFileResponse::Closed).unwrap();
    assert_eq!(s.phase(), CallerDownloadPhase::Aborted);
    assert!(s.complete().is_none());
    let mut buffered = [0; 3];
    let mut ordinary = CallerDownloadRetention::new(
        &mut buffered,
        CallerDownloadLimits {
            max_bytes: 3,
            ..limits()
        },
    )
    .unwrap();
    assert_eq!(
        ordinary.accept_streamed_read(premature),
        Err(CallerDownloadError::State)
    );
}
