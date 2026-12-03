//! Owner-coordinated whole-file staging and explicit remote-resource recovery.
use openiec61850_mms::{caller_ied::files::*, file_service::*};
fn limits(max_bytes: usize, max_chunks: usize) -> CallerDownloadLimits {
    CallerDownloadLimits {
        max_bytes,
        max_chunks,
        wire: FileLimits {
            max_read_size: 2,
            ..FileLimits::default()
        },
    }
}
fn opened(size: u32) -> BorrowedFileResponse<'static> {
    BorrowedFileResponse::Open(FileOpenResponse {
        frsm_id: 0,
        attributes: FileAttributes {
            size,
            last_modified: None,
        },
    })
}
fn read(data: &[u8], more_follows: bool) -> BorrowedFileResponse<'_> {
    BorrowedFileResponse::Read(FileReadResponse { data, more_follows })
}
#[test]
fn whole_file_requires_exact_eof_and_acknowledged_close() {
    let components = [b"a.cid".as_slice()];
    let name = BorrowedFileName::from_slice(&components);
    for size in [0, 3] {
        let mut bytes = [0xa5; 3];
        let mut store = CallerDownloadRetention::new(&mut bytes, limits(size, 2)).unwrap();
        assert!(matches!(
            store.next_request(name).unwrap(),
            BorrowedFileRequest::Open { position: 0, .. }
        ));
        store.admitted().unwrap();
        assert!(store.open_uncertain());
        assert!(store.admitted().is_err());
        store.accept(opened(u32::try_from(size).unwrap())).unwrap();
        assert_eq!(store.handle(), Some(0));
        assert!(!store.open_uncertain());
        let chunks = [(b"ab".as_slice(), true), (b"c".as_slice(), false)];
        let empty = [(&[][..], false)];
        for &(chunk, more) in if size == 0 {
            empty.as_slice()
        } else {
            chunks.as_slice()
        } {
            assert!(store.complete().is_none());
            assert!(matches!(
                store.next_request(name).unwrap(),
                BorrowedFileRequest::Read(0)
            ));
            store.admitted().unwrap();
            store.preflight(read(chunk, more)).unwrap();
            store.accept(read(chunk, more)).unwrap();
        }
        assert!(store.complete().is_none());
        assert!(matches!(
            store.next_request(name).unwrap(),
            BorrowedFileRequest::Close(0)
        ));
        store.admitted().unwrap();
        store.accept(BorrowedFileResponse::Closed).unwrap();
        assert_eq!(store.complete().unwrap(), &b"abc"[..size]);
        assert_eq!(store.handle(), None);
        assert!(store.next_request(name).is_err());
    }
}
#[test]
fn refused_chunks_preserve_original_admission_and_staged_prefix() {
    let mut bytes = [0xa5; 3];
    let mut store = CallerDownloadRetention::new(&mut bytes, limits(3, 2)).unwrap();
    store.admitted().unwrap();
    store.accept(opened(3)).unwrap();
    store.admitted().unwrap();
    store.accept(read(b"a", true)).unwrap();
    store.admitted().unwrap();
    for candidate in [
        read(b"", true),
        read(b"b", false),
        read(b"bcd", false),
        BorrowedFileResponse::Closed,
    ] {
        assert!(store.preflight(candidate).is_err());
        assert!(store.accept(candidate).is_err());
        assert_eq!(store.progress(), (1, Some(3), 2));
        assert_eq!(store.phase(), CallerDownloadPhase::Read);
        assert!(store.outstanding());
        assert!(store.complete().is_none());
    }
    store.accept(read(b"bc", false)).unwrap();
    assert_eq!(store.progress(), (3, Some(3), 2));
    let bytes = store.into_storage();
    assert_eq!(bytes, b"abc"); // Still not published: Close was never acknowledged.
}
#[test]
fn oversized_open_retains_handle_for_explicit_unpublished_cleanup() {
    let mut bytes = [0xa5; 2];
    let mut store = CallerDownloadRetention::new(&mut bytes, limits(2, 1)).unwrap();
    store.admitted().unwrap();
    store.preflight(opened(3)).unwrap();
    assert_eq!(store.accept(opened(3)), Err(CallerDownloadError::Limit));
    assert_eq!(store.phase(), CallerDownloadPhase::Failed);
    assert_eq!(store.handle(), Some(0));
    assert!(!store.open_uncertain());
    assert!(!store.outstanding());
    store.begin_cleanup().unwrap();
    store.admitted().unwrap();
    store.accept(BorrowedFileResponse::Closed).unwrap();
    assert_eq!(store.phase(), CallerDownloadPhase::Aborted);
    assert!(store.complete().is_none());
    assert_eq!(store.into_storage(), &[0xa5; 2]);
}
#[test]
fn cancellation_negative_and_read_quota_preserve_resource_obligations() {
    let mut bytes = [0; 3];
    let mut store = CallerDownloadRetention::new(&mut bytes, limits(3, 1)).unwrap();
    store.admitted().unwrap();
    store.cancelled();
    assert!(store.open_uncertain());
    assert!(store.begin_cleanup().is_err());
    assert!(store.negative().is_err());
    let mut bytes = [0; 3];
    let mut store = CallerDownloadRetention::new(&mut bytes, limits(3, 1)).unwrap();
    store.admitted().unwrap();
    store.discard();
    store.negative().unwrap(); // Definitive late Open negative still resolves uncertainty.
    assert!(!store.open_uncertain());
    assert!(store.begin_cleanup().is_err());
    let mut bytes = [0; 3];
    let mut store = CallerDownloadRetention::new(&mut bytes, limits(3, 1)).unwrap();
    store.admitted().unwrap();
    assert_eq!(store.accept(opened(3)), Err(CallerDownloadError::Limit));
    assert_eq!(store.handle(), Some(0));
    assert!(!store.outstanding());
    store.begin_cleanup().unwrap();

    let mut bytes = [0; 3];
    let mut store = CallerDownloadRetention::new(&mut bytes, limits(3, 1)).unwrap();
    store.admitted().unwrap();
    store.accept(opened(2)).unwrap();
    store.admitted().unwrap();
    assert_eq!(
        store.accept(read(b"a", true)),
        Err(CallerDownloadError::Limit)
    );
    assert!(store.outstanding());
    assert_eq!(store.progress(), (0, Some(2), 1));
    assert_eq!(store.handle(), Some(0));
    store.cancelled();
    store.begin_cleanup().unwrap();
    store.admitted().unwrap();
    store.negative().unwrap(); // Refused Close cannot release the known resource.
    assert_eq!(store.handle(), Some(0));
    assert!(store.complete().is_none());
}
