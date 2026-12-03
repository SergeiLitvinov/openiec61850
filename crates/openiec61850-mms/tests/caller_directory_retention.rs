//! Shared directory retention admission independent of association ownership.
use openiec61850_mms::{caller_ied::files::*, file_service::*};

#[test]
fn comparison_quotas_are_cumulative_atomic_and_exact() {
    for (comparisons, bytes, succeeds) in [(3, 12, true), (2, 12, false), (3, 11, false)] {
        let mut first = [0xa5; 512];
        let mut second = [0xb6; 512];
        let mut slots = [
            CallerDirectorySlot::new(&mut first),
            CallerDirectorySlot::new(&mut second),
        ];
        let mut store = CallerDirectoryRetention::new(
            &mut slots,
            CallerDirectoryLimits {
                max_pages: 2,
                max_entries: 4,
                max_name_bytes: 128,
                max_pdu_bytes: 1024,
                max_comparisons: comparisons,
                max_comparison_bytes: bytes,
                wire: FileLimits::default(),
            },
        )
        .unwrap();
        let names = [[b"aa".as_slice()], [b"bb".as_slice()], [b"cc".as_slice()]];
        let entries: [_; 3] = core::array::from_fn(|index| BorrowedDirectoryEntry {
            name: BorrowedFileName::from_slice(&names[index]),
            attributes: FileAttributes {
                size: 0,
                last_modified: None,
            },
        });
        let mut pdu = [0; 512];
        let length = encode_file_response_into(
            1,
            BorrowedFileResponse::Directory(BorrowedFileDirectoryResponse {
                entries: BorrowedDirectoryEntries::from_slice(&entries[..2]),
                more_follows: true,
            }),
            FileLimits::default(),
            &mut pdu,
        )
        .unwrap();
        store.accept_page(&pdu[..length]).unwrap();
        assert_eq!(store.comparison_work(), (1, 4));
        let retained = store.progress();
        let length = encode_file_response_into(
            2,
            BorrowedFileResponse::Directory(BorrowedFileDirectoryResponse {
                entries: BorrowedDirectoryEntries::from_slice(&entries[2..]),
                more_follows: false,
            }),
            FileLimits::default(),
            &mut pdu,
        )
        .unwrap();
        if succeeds {
            assert_eq!(store.preflight(&pdu[..length]), Ok(2));
            assert_eq!(store.comparison_work(), (1, 4));
            store.accept_page(&pdu[..length]).unwrap();
            assert_eq!(store.comparison_work(), (3, 12));
            assert_eq!(store.complete().unwrap().len(), 3);
        } else {
            assert_eq!(
                store.preflight(&pdu[..length]),
                Err(CallerDirectoryError::Limit)
            );
            assert_eq!(
                store.accept_page(&pdu[..length]),
                Err(CallerDirectoryError::Limit)
            );
            assert_eq!(store.progress(), retained);
            assert_eq!(store.comparison_work(), (1, 4));
            assert_eq!(store.phase(), CallerDirectoryPhase::Scanning);
            assert!(store.complete().is_none());
            let _ = store.into_storage();
            assert_eq!(second, [0xb6; 512]);
        }
    }
}

#[test]
fn zero_comparison_budget_allows_single_name_and_empty_final_page() {
    let mut first = [0; 256];
    let mut second = [0; 256];
    let mut slots = [
        CallerDirectorySlot::new(&mut first),
        CallerDirectorySlot::new(&mut second),
    ];
    let mut store = CallerDirectoryRetention::new(
        &mut slots,
        CallerDirectoryLimits {
            max_pages: 2,
            max_entries: 2,
            max_name_bytes: 128,
            max_pdu_bytes: 512,
            max_comparisons: 0,
            max_comparison_bytes: 0,
            wire: FileLimits::default(),
        },
    )
    .unwrap();
    let name = [b"ab".as_slice()];
    let entries = [BorrowedDirectoryEntry {
        name: BorrowedFileName::from_slice(&name),
        attributes: FileAttributes {
            size: 0,
            last_modified: None,
        },
    }];
    let mut pdu = [0; 256];
    for (id, page, more) in [(1, entries.as_slice(), true), (2, &[][..], false)] {
        let length = encode_file_response_into(
            id,
            BorrowedFileResponse::Directory(BorrowedFileDirectoryResponse {
                entries: BorrowedDirectoryEntries::from_slice(page),
                more_follows: more,
            }),
            FileLimits::default(),
            &mut pdu,
        )
        .unwrap();
        store.accept_page(&pdu[..length]).unwrap();
    }
    assert_eq!(store.comparison_work(), (0, 0));
    assert_eq!(store.complete().unwrap().len(), 1);
}
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "One shared state fixture checks five admission refusals and repaired completion"
)]
fn retained_directory_refusal_and_repaired_final_page() {
    for case in 0..5 {
        let mut first = [0xa5; 512];
        let mut second = [0xb6; 512];
        let mut slots = [
            CallerDirectorySlot::new(&mut first),
            CallerDirectorySlot::new(&mut second[..if case == 4 { 4 } else { 512 }]),
        ];
        let mut store = CallerDirectoryRetention::new(
            &mut slots,
            CallerDirectoryLimits {
                max_pages: 2,
                max_entries: 4,
                max_name_bytes: if case == 3 { 2 } else { 128 },
                max_pdu_bytes: 1024,
                max_comparisons: 16,
                max_comparison_bytes: 1024,
                wire: FileLimits::default(),
            },
        )
        .unwrap();
        assert!(store.complete().is_none());
        assert!(store.next_marker().unwrap().is_none());
        let original = [b"ab".as_slice()];
        let split = [b"a".as_slice(), b"b".as_slice()];
        let next = [b"cd".as_slice()];
        let attrs = FileAttributes {
            size: 1,
            last_modified: None,
        };
        let entry = |name| BorrowedDirectoryEntry {
            name,
            attributes: attrs,
        };
        let mut pdu = [0; 512];
        let n = encode_file_response_into(
            1,
            BorrowedFileResponse::Directory(BorrowedFileDirectoryResponse {
                entries: BorrowedDirectoryEntries::from_slice(&[entry(
                    BorrowedFileName::from_slice(&original),
                )]),
                more_follows: true,
            }),
            FileLimits::default(),
            &mut pdu,
        )
        .unwrap();
        assert_eq!(store.preflight(&pdu[..n]), Ok(1));
        assert_eq!(store.progress(), (0, 0, 0, 0));
        assert_eq!(store.accept_page(&pdu[..n]), Ok(1));
        let accepted = store.progress();
        assert!(store.complete().is_none());
        let entries = [entry(BorrowedFileName::from_slice(match case {
            0 => &original,
            1 => &split,
            _ => &next,
        }))];
        let n = encode_file_response_into(
            2,
            BorrowedFileResponse::Directory(BorrowedFileDirectoryResponse {
                entries: BorrowedDirectoryEntries::from_slice(if case == 2 {
                    &[]
                } else {
                    &entries
                }),
                more_follows: case == 2,
            }),
            FileLimits::default(),
            &mut pdu,
        )
        .unwrap();
        let expected = match case {
            0 | 1 => CallerDirectoryError::Duplicate,
            2 => CallerDirectoryError::Stalled,
            _ => CallerDirectoryError::Limit,
        };
        assert_eq!(store.preflight(&pdu[..n]), Err(expected));
        assert!(store.accept_page(&pdu[..n]).is_err());
        assert_eq!(store.progress(), accepted);
        assert_eq!(store.phase(), CallerDirectoryPhase::Scanning);
        assert_eq!(
            store.next_marker().unwrap(),
            Some(BorrowedFileName::from_slice(&original))
        );
        if case == 4 {
            store.discard();
            assert!(store.complete().is_none());
            assert_eq!(store.phase(), CallerDirectoryPhase::Failed);
            assert!(store.preflight(&pdu[..n]).is_err());
            let _ = store.into_storage();
            assert_eq!(second, [0xb6; 512]);
            continue;
        }
        let n = encode_file_response_into(
            3,
            BorrowedFileResponse::Directory(BorrowedFileDirectoryResponse {
                entries: BorrowedDirectoryEntries::from_slice(&[]),
                more_follows: false,
            }),
            FileLimits::default(),
            &mut pdu,
        )
        .unwrap();
        assert_eq!(store.accept_page(&pdu[..n]), Ok(3));
        let complete = store.complete().unwrap();
        assert_eq!((complete.pages(), complete.len()), (2, 1));
        assert_eq!(
            complete.entries().next().unwrap().name,
            BorrowedFileName::from_slice(&original)
        );
    }
}
