//! Complete caller-memory file wire/profile and atomic-output regressions.
use openiec61850_mms::file_service::*;

#[test]
fn file_continuations_accept_every_ber_true_octet_but_reject_wrong_lengths() {
    let limits = FileLimits::default();
    for value in 0..=255u8 {
        let read = [0xa1, 11, 2, 1, 1, 0xbf, 0x49, 5, 0x80, 0, 0x81, 1, value];
        assert_eq!(
            decode_file_read_response(&read, limits)
                .unwrap()
                .1
                .more_follows,
            value != 0
        );
        assert!(
            matches!(decode_file_response_borrowed(&read, limits).unwrap().1, BorrowedFileResponse::Read(response) if response.more_follows == (value != 0))
        );
        let directory = [
            0xa1, 13, 2, 1, 1, 0xbf, 0x4d, 7, 0xa0, 2, 0x30, 0, 0x81, 1, value,
        ];
        #[cfg(feature = "alloc")]
        assert_eq!(
            decode_file_directory_response(&directory, limits)
                .unwrap()
                .1
                .more_follows,
            value != 0
        );
        assert!(
            matches!(decode_file_response_borrowed(&directory, limits).unwrap().1, BorrowedFileResponse::Directory(response) if response.more_follows == (value != 0))
        );
    }
    for bytes in [
        [0xa1, 10, 2, 1, 1, 0xbf, 0x49, 4, 0x80, 0, 0x81, 0].as_slice(),
        &[0xa1, 12, 2, 1, 1, 0xbf, 0x49, 6, 0x80, 0, 0x81, 2, 1, 1],
    ] {
        assert_eq!(
            decode_file_response_borrowed(bytes, limits),
            Err(FileError::InvalidBoolean)
        );
    }
}

#[test]
fn every_request_roundtrips_and_high_tag_vectors_are_stable() {
    let components = [&b"cfg"[..], &b"x.cid"[..]];
    let name = BorrowedFileName::from_slice(&components);
    let limits = FileLimits::default();
    for request in [
        BorrowedFileRequest::Open {
            name,
            position: u32::MAX,
        },
        BorrowedFileRequest::Read(i32::MIN),
        BorrowedFileRequest::Close(i32::MAX),
        BorrowedFileRequest::Obtain {
            source: name,
            destination: name,
        },
        BorrowedFileRequest::Rename {
            current: name,
            new: name,
        },
        BorrowedFileRequest::Delete(name),
        BorrowedFileRequest::Directory {
            specification: None,
            after: None,
        },
        BorrowedFileRequest::Directory {
            specification: None,
            after: Some(name),
        },
        BorrowedFileRequest::Directory {
            specification: Some(name),
            after: Some(name),
        },
    ] {
        let mut output = [0xa5; 256];
        let length = encode_file_request_into(0, request, limits, &mut output).unwrap();
        assert_eq!(
            decode_file_request_borrowed(&output[..length], limits).unwrap(),
            (0, request)
        );
        assert!(output[length..].iter().all(|byte| *byte == 0xa5));
        let mut short = vec![0x5a; length - 1];
        assert!(encode_file_request_into(0, request, limits, &mut short).is_err());
        assert!(short.iter().all(|byte| *byte == 0x5a));
    }
    let mut output = [0; 32];
    let length =
        encode_file_request_into(0, BorrowedFileRequest::Read(-1), limits, &mut output).unwrap();
    assert_eq!(&output[..length], &[0xa0, 7, 2, 1, 0, 0x9f, 0x49, 1, 0xff]);
    let single = [&b"x"[..]];
    let length = encode_file_request_into(
        0,
        BorrowedFileRequest::Delete(BorrowedFileName::from_slice(&single)),
        limits,
        &mut output,
    )
    .unwrap();
    assert_eq!(
        &output[..length],
        &[0xa0, 9, 2, 1, 0, 0xbf, 0x4c, 3, 0x19, 1, b'x']
    );
}

#[test]
fn directory_and_scalar_responses_validate_whole_pages_and_preserve_views() {
    let components = [&b"x.cid"[..]];
    let name = BorrowedFileName::from_slice(&components);
    let attributes = FileAttributes {
        size: u32::MAX,
        last_modified: Some(b"raw-time"),
    };
    let entries = [BorrowedDirectoryEntry { name, attributes }; 2];
    let page = BorrowedFileDirectoryResponse {
        entries: BorrowedDirectoryEntries::from_slice(&entries),
        more_follows: true,
    };
    let limits = FileLimits::default();
    for response in [
        BorrowedFileResponse::Open(FileOpenResponse {
            frsm_id: i32::MIN,
            attributes,
        }),
        BorrowedFileResponse::Read(FileReadResponse {
            data: b"abc",
            more_follows: true,
        }),
        BorrowedFileResponse::Read(FileReadResponse {
            data: b"",
            more_follows: false,
        }),
        BorrowedFileResponse::Closed,
        BorrowedFileResponse::Obtained,
        BorrowedFileResponse::Renamed,
        BorrowedFileResponse::Deleted,
        BorrowedFileResponse::Directory(page),
        BorrowedFileResponse::Directory(BorrowedFileDirectoryResponse {
            entries: BorrowedDirectoryEntries::from_slice(&[]),
            more_follows: false,
        }),
    ] {
        let mut output = [0xa5; 512];
        let length = encode_file_response_into(u32::MAX, response, limits, &mut output).unwrap();
        assert_eq!(
            decode_file_response_borrowed(&output[..length], limits).unwrap(),
            (u32::MAX, response)
        );
        assert!(output[length..].iter().all(|byte| *byte == 0xa5));
        let mut short = vec![0x5a; length - 1];
        assert!(encode_file_response_into(u32::MAX, response, limits, &mut short).is_err());
        assert!(short.iter().all(|byte| *byte == 0x5a));
    }
    let mut output = [0; 512];
    let length = encode_file_response_into(
        1,
        BorrowedFileResponse::Directory(page),
        limits,
        &mut output,
    )
    .unwrap();
    let (_, decoded) = decode_file_directory_response_borrowed(&output[..length], limits).unwrap();
    let mut iter = decoded.entries.iter();
    assert_eq!(iter.len(), 2);
    assert_eq!(iter.clone().count(), 2);
    assert_eq!(iter.next(), Some(entries[0]));
    assert_eq!(iter.next(), Some(entries[1]));
    assert_eq!(iter.next(), None);
    assert_eq!(iter.next(), None);
    let mut names = entries[0].name.iter();
    assert_eq!(names.len(), 1);
    assert_eq!(names.next(), Some(&b"x.cid"[..]));
    assert_eq!(names.next(), None);
    assert_eq!(names.next(), None);
}

#[test]
fn invalid_names_read_and_page_quotas_preserve_caller_output() {
    let valid = [&b"x"[..]];
    let invalid = [&b"bad\n"[..]];
    let name = BorrowedFileName::from_slice(&valid);
    let limits = FileLimits::default();
    for (request, quotas) in [
        (
            BorrowedFileRequest::Delete(BorrowedFileName::from_slice(&invalid)),
            limits,
        ),
        (
            BorrowedFileRequest::Delete(BorrowedFileName::from_slice(&[])),
            limits,
        ),
        (
            BorrowedFileRequest::Delete(name),
            FileLimits {
                max_name_components: 0,
                ..limits
            },
        ),
        (
            BorrowedFileRequest::Delete(name),
            FileLimits {
                max_component_length: 0,
                ..limits
            },
        ),
    ] {
        let mut output = [0x5a; 128];
        assert!(encode_file_request_into(0, request, quotas, &mut output).is_err());
        assert_eq!(output, [0x5a; 128]);
    }
    let entry = [BorrowedDirectoryEntry {
        name,
        attributes: FileAttributes {
            size: 1,
            last_modified: None,
        },
    }];
    for (value, quotas) in [
        (
            BorrowedFileResponse::Read(FileReadResponse {
                data: b"abc",
                more_follows: false,
            }),
            FileLimits {
                max_read_size: 2,
                ..limits
            },
        ),
        (
            BorrowedFileResponse::Directory(BorrowedFileDirectoryResponse {
                entries: BorrowedDirectoryEntries::from_slice(&entry),
                more_follows: false,
            }),
            FileLimits {
                max_directory_entries: 0,
                ..limits
            },
        ),
    ] {
        let mut output = [0x5a; 128];
        assert!(encode_file_response_into(0, value, quotas, &mut output).is_err());
        assert_eq!(output, [0x5a; 128]);
    }
}

#[test]
fn ber_boolean_defaults_trailing_data_and_late_invalid_directory_entry() {
    let limits = FileLimits::default();
    let mut bytes = [0; 256];
    let read = BorrowedFileResponse::Read(FileReadResponse {
        data: b"abc",
        more_follows: false,
    });
    let length = encode_file_response_into(0, read, limits, &mut bytes).unwrap();
    bytes[length - 1] = 1;
    assert!(matches!(
        decode_file_response_borrowed(&bytes[..length], limits)
            .unwrap()
            .1,
        BorrowedFileResponse::Read(FileReadResponse {
            more_follows: true,
            ..
        })
    ));
    bytes[length - 1] = 0xff;
    assert!(matches!(
        decode_file_response_borrowed(&bytes[..length], limits)
            .unwrap()
            .1,
        BorrowedFileResponse::Read(FileReadResponse {
            more_follows: true,
            ..
        })
    ));
    assert!(
        decode_file_response_borrowed(
            &bytes[..length],
            FileLimits {
                max_read_size: 2,
                ..limits
            }
        )
        .is_err()
    );
    let components = [&b"x.cid"[..]];
    let name = BorrowedFileName::from_slice(&components);
    let entries = [BorrowedDirectoryEntry {
        name,
        attributes: FileAttributes {
            size: 1,
            last_modified: None,
        },
    }; 2];
    let value = BorrowedFileResponse::Directory(BorrowedFileDirectoryResponse {
        entries: BorrowedDirectoryEntries::from_slice(&entries),
        more_follows: false,
    });
    let length = encode_file_response_into(0, value, limits, &mut bytes).unwrap();
    for end in 0..length {
        assert!(decode_file_response_borrowed(&bytes[..end], limits).is_err());
    }
    assert!(
        decode_file_response_borrowed(
            &bytes[..length],
            FileLimits {
                max_directory_entries: 1,
                ..limits
            }
        )
        .is_err()
    );
    let offset = bytes[..length]
        .windows(5)
        .rposition(|value| value == b"x.cid")
        .unwrap();
    bytes[offset] = b'\n';
    assert!(decode_file_response_borrowed(&bytes[..length], limits).is_err());
    let length =
        encode_file_response_into(0, BorrowedFileResponse::Closed, limits, &mut bytes).unwrap();
    bytes[length] = 0;
    assert!(decode_file_response_borrowed(&bytes[..=length], limits).is_err());
}

#[cfg(feature = "alloc")]
#[test]
fn core_owned_wire_and_detached_reverse_request_parity() {
    let components = [&b"cfg"[..], &b"x.cid"[..]];
    let name = BorrowedFileName::from_slice(&components);
    let owned = FileName {
        components: components.to_vec(),
    };
    let limits = FileLimits::default();
    let requests = [
        BorrowedFileRequest::Open { name, position: 9 },
        BorrowedFileRequest::Read(-7),
        BorrowedFileRequest::Close(7),
        BorrowedFileRequest::Obtain {
            source: name,
            destination: name,
        },
        BorrowedFileRequest::Rename {
            current: name,
            new: name,
        },
        BorrowedFileRequest::Delete(name),
        BorrowedFileRequest::Directory {
            specification: Some(name),
            after: Some(name),
        },
    ];
    for request in requests {
        let mut core = [0; 256];
        let length = encode_file_request_into(7, request, limits, &mut core).unwrap();
        let mut output = vec![0x5a];
        match request {
            BorrowedFileRequest::Open { position, .. } => {
                encode_file_open_request(7, &owned, position, limits, &mut output).unwrap();
            }
            BorrowedFileRequest::Read(handle) => encode_file_read_request(7, handle, &mut output),
            BorrowedFileRequest::Close(handle) => encode_file_close_request(7, handle, &mut output),
            BorrowedFileRequest::Obtain { .. } => {
                encode_obtain_file_request(7, &owned, &owned, limits, &mut output).unwrap();
            }
            BorrowedFileRequest::Rename { .. } => {
                encode_file_rename_request(7, &owned, &owned, limits, &mut output).unwrap();
            }
            BorrowedFileRequest::Delete(_) => {
                encode_file_delete_request(7, &owned, limits, &mut output).unwrap();
            }
            BorrowedFileRequest::Directory { .. } => {
                encode_file_directory_request(7, Some(&owned), Some(&owned), limits, &mut output)
                    .unwrap();
            }
        }
        assert_eq!(output[0], 0x5a);
        assert_eq!(&output[1..], &core[..length]);
        assert_eq!(decode_file_request(&output[1..], limits).unwrap().0, 7);
    }
    let mut output = vec![];
    encode_file_open_request(1, &owned, 9, limits, &mut output).unwrap();
    let (_, detached) = decode_file_source_request(&output, limits).unwrap();
    output.fill(0);
    assert_eq!(
        detached,
        FileSourceRequest::Open {
            components: vec![b"cfg".to_vec(), b"x.cid".to_vec()],
            position: 9
        }
    );
}

#[test]
fn incoming_name_quotas_optional_order_and_third_party_profile_are_enforced() {
    let components = [&b"cfg"[..], &b"x.cid"[..]];
    let name = BorrowedFileName::from_slice(&components);
    let limits = FileLimits::default();
    let mut output = [0; 128];
    let length = encode_file_request_into(
        1,
        BorrowedFileRequest::Open { name, position: 0 },
        limits,
        &mut output,
    )
    .unwrap();
    assert!(
        decode_file_request_borrowed(
            &output[..length],
            FileLimits {
                max_name_components: 1,
                ..limits
            }
        )
        .is_err()
    );
    assert!(
        decode_file_request_borrowed(
            &output[..length],
            FileLimits {
                max_component_length: 2,
                ..limits
            }
        )
        .is_err()
    );
    let length = encode_file_request_into(
        1,
        BorrowedFileRequest::Obtain {
            source: name,
            destination: name,
        },
        limits,
        &mut output,
    )
    .unwrap();
    let pdu = openiec61850_mms::confirmed::decode_confirmed_request(&output[..length]).unwrap();
    let offset = length - pdu.service.contents.len();
    output[offset] = 0xa0; // Optional third-party source-server field remains outside this profile.
    assert_eq!(
        decode_file_request_borrowed(&output[..length], limits),
        Err(FileError::UnexpectedTag)
    );
    let length = encode_file_request_into(
        1,
        BorrowedFileRequest::Directory {
            specification: Some(name),
            after: Some(name),
        },
        limits,
        &mut output,
    )
    .unwrap();
    let offset = output[..length]
        .iter()
        .rposition(|byte| *byte == 0xa1)
        .unwrap();
    output[offset] = 0xa0; // Duplicate specification instead of the required continuation tag.
    assert_eq!(
        decode_file_request_borrowed(&output[..length], limits),
        Err(FileError::UnexpectedTag)
    );
}
#[test]
fn incremental_directory_sizing_matches_complete_encoding() {
    let limits = FileLimits::default();
    let name = [b'x'; 260];
    for id in [0, 127, 128, u32::MAX] {
        for length in [1, 112, 113, 114, 126, 127, 128, 255, 256] {
            let entry = BorrowedDirectoryEntry {
                name: BorrowedFileName::from_component(&name[..length]),
                attributes: FileAttributes {
                    size: u32::MAX,
                    last_modified: None,
                },
            };
            let entries = [entry; 2];
            let entry_bytes = measure_file_directory_entry(entry, limits).unwrap();
            for count in 0..=entries.len() {
                for more_follows in [false, true] {
                    let response = BorrowedFileResponse::Directory(BorrowedFileDirectoryResponse {
                        entries: BorrowedDirectoryEntries::from_slice(&entries[..count]),
                        more_follows,
                    });
                    let mut output = [0; 1024];
                    assert_eq!(
                        measure_file_directory_pdu(id, entry_bytes * count, more_follows),
                        encode_file_response_into(id, response, limits, &mut output)
                    );
                }
            }
        }
    }
}
