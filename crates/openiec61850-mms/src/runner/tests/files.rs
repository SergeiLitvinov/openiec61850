use super::*;
use crate::file_service::*;

fn request(client: &mut MmsRunner, server: &mut MmsRunner, expected: &[u8]) {
    let mut wire = drain(client, 2);
    let Some(MmsEvent::Data(data)) = consume(server, &mut wire, 16) else {
        panic!("expected file request");
    };
    assert_eq!(data, expected);
}
fn response(client: &mut MmsRunner, server: &mut MmsRunner, encoded: &[u8]) -> Vec<u8> {
    server.queue_data::<Infallible>(encoded).unwrap();
    let mut wire = drain(server, 3);
    let Some(MmsEvent::Data(data)) = consume(client, &mut wire, 16) else {
        panic!("expected file response");
    };
    data
}
#[allow(
    clippy::too_many_lines,
    reason = "One lifecycle covers the complete file transfer over the same association"
)]
pub(super) fn cycle(client: &mut MmsRunner, server: &mut MmsRunner) {
    let name = FileName {
        components: vec![b"records", b"event.bin"],
    };
    let limits = FileLimits::default();
    let mut encoded = Vec::new();

    // Failed local validation leaves the same invoke ID available.
    assert!(
        client
            .queue_file_open::<Infallible>(
                51,
                80,
                &name,
                7,
                FileLimits {
                    max_name_components: 1,
                    ..limits
                }
            )
            .is_err()
    );
    client
        .queue_file_open::<Infallible>(51, 80, &name, 7, limits)
        .unwrap();
    assert!(client.queue_file_read::<Infallible>(51, 80, -7).is_err());
    encode_file_open_request(51, &name, 7, limits, &mut encoded).unwrap();
    request(client, server, &encoded);
    encoded.clear();
    let opened = FileOpenResponse {
        frsm_id: -7,
        attributes: FileAttributes {
            size: 10,
            last_modified: Some(b"20260909000000Z"),
        },
    };
    encode_file_open_response(51, opened, &mut encoded);
    let data = response(client, server, &encoded);
    assert!(
        client
            .accept_file_open::<Infallible>(&data[..data.len() - 1], 16)
            .is_err()
    );
    assert_eq!(
        client.accept_file_open_with::<Infallible, ()>(&data, 16, |_| {
            Err(FileError::AllocationFailed)
        }),
        Err(MmsRunnerError::File(FileError::AllocationFailed))
    );
    assert_eq!(
        client.accept_file_open::<Infallible>(&data, 16).unwrap(),
        opened
    );
    assert!(client.accept_file_open::<Infallible>(&data, 16).is_err());

    for (chunk, more) in [(b"ab".as_slice(), true), (b"c".as_slice(), false)] {
        client.queue_file_read::<Infallible>(51, 80, -7).unwrap();
        encoded.clear();
        encode_file_read_request(51, -7, &mut encoded);
        request(client, server, &encoded);
        // A valid response for a different operation cannot retire this read.
        encoded.clear();
        encode_file_close_response(51, &mut encoded);
        let wrong = response(client, server, &encoded);
        assert_eq!(
            client.accept_file_close::<Infallible>(&wrong, 16),
            Err(MmsRunnerError::UnexpectedOperation)
        );
        encoded.clear();
        encode_file_read_response(
            51,
            FileReadResponse {
                data: chunk,
                more_follows: more,
            },
            &mut encoded,
        );
        let data = response(client, server, &encoded);
        assert!(
            client
                .accept_file_read::<Infallible>(
                    &data,
                    16,
                    FileLimits {
                        max_read_size: 0,
                        ..limits
                    }
                )
                .is_err()
        );
        assert_eq!(
            client.accept_file_read_with::<Infallible, ()>(&data, 16, limits, |_| {
                Err(FileError::AllocationFailed)
            }),
            Err(MmsRunnerError::File(FileError::AllocationFailed))
        );
        let value = client
            .accept_file_read::<Infallible>(&data, 16, limits)
            .unwrap();
        assert_eq!(value.data, chunk);
        assert_eq!(value.more_follows, more);
        assert!(
            client
                .accept_file_read::<Infallible>(&data, 16, limits)
                .is_err()
        );
    }
    close(client, server);
    directory_preparation_refusal(client, server);
    timeouts_and_cancellation(client, server);
}

fn directory_preparation_refusal(client: &mut MmsRunner, server: &mut MmsRunner) {
    let limits = FileLimits::default();
    let mut encoded = Vec::new();
    client
        .queue_file_directory::<Infallible>(51, 80, None, None, limits)
        .unwrap();
    encode_file_directory_request(51, None, None, limits, &mut encoded).unwrap();
    request(client, server, &encoded);
    encoded.clear();
    let page = FileDirectoryResponse {
        entries: vec![DirectoryEntry {
            name: FileName {
                components: vec![b"record"],
            },
            attributes: FileAttributes {
                size: 17,
                last_modified: None,
            },
        }],
        more_follows: false,
    };
    encode_file_directory_response(51, &page, limits, &mut encoded).unwrap();
    let data = response(client, server, &encoded);
    assert_eq!(
        client.accept_file_directory_with::<Infallible, ()>(&data, 16, limits, |_| {
            Err(FileError::AllocationFailed)
        }),
        Err(MmsRunnerError::File(FileError::AllocationFailed))
    );
    assert_eq!(
        client
            .accept_file_directory::<Infallible>(&data, 16, limits)
            .unwrap(),
        page
    );
    assert!(matches!(
        client.accept_file_directory_with::<Infallible, ()>(&data, 16, limits, |_| {
            panic!("a retired invoke cannot prepare another result")
        }),
        Err(MmsRunnerError::UnexpectedOperation)
    ));
}

fn timeouts_and_cancellation(client: &mut MmsRunner, server: &mut MmsRunner) {
    let name = FileName {
        components: vec![b"records", b"event.bin"],
    };
    let limits = FileLimits::default();
    let mut encoded = Vec::new();
    // FileRead moves a server cursor: every file-session operation is non-replayable.
    for operation in 0..3 {
        encoded.clear();
        match operation {
            0 => {
                client
                    .queue_file_open::<Infallible>(51, 16, &name, 0, limits)
                    .unwrap();
                encode_file_open_request(51, &name, 0, limits, &mut encoded).unwrap();
            }
            1 => {
                client.queue_file_read::<Infallible>(51, 16, -7).unwrap();
                encode_file_read_request(51, -7, &mut encoded);
            }
            _ => {
                client.queue_file_close::<Infallible>(51, 16, -7).unwrap();
                encode_file_close_request(51, -7, &mut encoded);
            }
        }
        request(client, server, &encoded);
        assert_eq!(
            client.poll_timeouts::<Infallible>(16).unwrap(),
            vec![ExpiredOperation {
                invoke_id: 51,
                retry_class: Some(RetryClass::StateChanging)
            }]
        );
    }
    // Cancellation retires local tracking, never replays/implicitly closes a peer handle.
    client.queue_file_read::<Infallible>(51, 80, -7).unwrap();
    encoded.clear();
    encode_file_read_request(51, -7, &mut encoded);
    request(client, server, &encoded);
    client.cancel_operation::<Infallible>(51).unwrap();
    encoded.clear();
    encode_file_read_response(
        51,
        FileReadResponse {
            data: b"late",
            more_follows: false,
        },
        &mut encoded,
    );
    let late = response(client, server, &encoded);
    assert!(
        client
            .accept_file_read::<Infallible>(&late, 16, limits)
            .is_err()
    );
}

fn close(client: &mut MmsRunner, server: &mut MmsRunner) {
    let mut encoded = Vec::new();
    client.queue_file_close::<Infallible>(51, 80, -7).unwrap();
    encoded.clear();
    encode_file_close_request(51, -7, &mut encoded);
    request(client, server, &encoded);
    encoded.clear();
    encode_file_close_response(51, &mut encoded);
    let data = response(client, server, &encoded);
    assert!(
        client
            .accept_file_close::<Infallible>(&data[..data.len() - 1], 16)
            .is_err()
    );
    client.accept_file_close::<Infallible>(&data, 16).unwrap();
    assert!(client.accept_file_close::<Infallible>(&data, 16).is_err());
}
