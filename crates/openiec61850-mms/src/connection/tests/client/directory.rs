//! Original fragmented wire tests for whole-query directory continuations.
use super::*;
use crate::{
    file_service as f,
    ied::{
        IedClient,
        blocking::IedError,
        files::{DirectoryContinuation, DirectoryEvent, DirectoryLimits, RemoteFilePath},
    },
};
type Directory = DirectoryContinuation<std::io::Error>;

fn take_request(
    directory: &mut Directory,
    client: &mut IedClient<Pipe>,
    server: &mut MmsConnection<Pipe>,
) -> Vec<u8> {
    for _ in 0..10000 {
        assert!(matches!(
            directory.poll(client, context(), 1).unwrap(),
            DirectoryEvent::Progress | DirectoryEvent::WouldBlock
        ));
        if let MmsPumpStatus::Event(MmsEvent::Data(data)) = server.pump(context(), 1).unwrap() {
            return data;
        }
    }
    panic!("directory request");
}
fn respond(server: &mut MmsConnection<Pipe>, id: u32, names: &[Vec<&[u8]>], more: bool) {
    let entries = names
        .iter()
        .map(|parts| f::DirectoryEntry {
            name: f::FileName {
                components: parts.clone(),
            },
            attributes: f::FileAttributes {
                size: 17,
                last_modified: Some(b"20261003000000Z"),
            },
        })
        .collect();
    let mut bytes = Vec::new();
    f::encode_file_directory_response(
        id,
        &f::FileDirectoryResponse {
            entries,
            more_follows: more,
        },
        f::FileLimits::default(),
        &mut bytes,
    )
    .unwrap();
    server
        .runner_mut()
        .queue_data::<std::io::Error>(&bytes)
        .unwrap();
}
fn finish(
    directory: &mut Directory,
    client: &mut IedClient<Pipe>,
    server: &mut MmsConnection<Pipe>,
) -> Result<Vec<crate::client::FileEntry>, IedError<std::io::Error>> {
    for _ in 0..10000 {
        server.pump(context(), 1).unwrap();
        match directory.poll(client, context(), 1)? {
            DirectoryEvent::Complete(entries) => return Ok(entries),
            DirectoryEvent::Progress | DirectoryEvent::WouldBlock => {}
            DirectoryEvent::InformationReport(_) => panic!("unexpected report"),
        }
    }
    panic!("directory completion");
}

#[test]
fn file_query_storage_refusal_preserves_the_association_and_first_invoke_id() {
    use crate::ied::files::FileTransferLimits;
    use openiec61850_alloc_profile::fail_after;
    let (mms, _server, stats) = pair();
    let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
    let path = RemoteFilePath::parse("sub/destination").unwrap();
    let writes = stats.writes.get();
    for allowed in 0..2 {
        assert!(matches!(
            fail_after(allowed, || client.begin_file_directory(
                Some(&path),
                DirectoryLimits::default(),
                70
            )),
            Err(IedError::Client(MmsClientError::Protocol(
                crate::runner::MmsRunnerError::File(f::FileError::AllocationFailed)
            )))
        ));
        assert_eq!(client.state(), MmsClientState::Ready);
    }
    assert!(matches!(
        fail_after(0, || client.begin_download(
            &path,
            FileTransferLimits::default(),
            70
        )),
        Err(IedError::Client(MmsClientError::Protocol(
            crate::runner::MmsRunnerError::File(f::FileError::AllocationFailed)
        )))
    ));
    assert_eq!(stats.writes.get(), writes);
    let mut directory = client
        .begin_file_directory(Some(&path), DirectoryLimits::default(), 70)
        .unwrap();
    assert_eq!(directory.initial_invoke_id(), 1);
    directory.abandon(&mut client).unwrap();
}

#[test]
fn continuation_marker_allocation_refusal_leaves_the_association_ready() {
    let (mms, mut server, stats) = pair();
    let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
    let limits = DirectoryLimits::default();
    let mut directory = client.begin_file_directory(None, limits, 70).unwrap();
    take_request(&mut directory, &mut client, &mut server);
    respond(&mut server, 1, &[vec![b"sub/", b"file"]], true);
    let event = next(client.mms_mut(), &mut server).unwrap();
    let writes = stats.writes.get();
    // The entry vector and cycle index reserve first, then the marker components.
    let result = openiec61850_alloc_profile::fail_after(2, || {
        directory.accept_event(&mut client, context().with_deadline(70), event)
    });
    assert!(matches!(
        result,
        Err(IedError::Client(MmsClientError::Protocol(
            crate::runner::MmsRunnerError::File(f::FileError::AllocationFailed)
        )))
    ));
    assert_eq!(directory.progress(), (1, 0, 0));
    assert_eq!(client.state(), MmsClientState::Ready);
    assert_eq!(stats.writes.get(), writes);
    assert_eq!(stats.drops.get(), 0);
    assert!(directory.poll(&mut client, context(), 1).is_err());

    let mut fresh = client.begin_file_directory(None, limits, 70).unwrap();
    assert_eq!(fresh.initial_invoke_id(), 2);
    take_request(&mut fresh, &mut client, &mut server);
    respond(&mut server, 2, &[], false);
    assert_eq!(
        finish(&mut fresh, &mut client, &mut server).unwrap().len(),
        0
    );
}

#[test]
fn polling_directory_preserves_markers_attributes_original_identity_and_exact_once_result() {
    let (mms, mut server, stats) = pair();
    let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
    let path = RemoteFilePath::parse("sub").unwrap();
    let writes = stats.writes.get();
    let mut directory = client
        .begin_file_directory(Some(&path), DirectoryLimits::default(), 70)
        .unwrap();
    assert_eq!(stats.writes.get(), writes);
    assert_eq!(directory.initial_invoke_id(), 1);
    let (other, _, other_stats) = pair();
    let mut other = IedClient::from_mms(other, VariableAccessLimits::default());
    assert!(directory.poll(&mut other, context(), 1).is_err());
    assert!(directory.abandon(&mut other).is_err());
    assert_eq!(other.state(), MmsClientState::Ready);
    assert_eq!(other_stats.drops.get(), 0);
    let wire = take_request(&mut directory, &mut client, &mut server);
    let mut expected = Vec::new();
    f::encode_file_directory_request(
        1,
        Some(&path.as_file_name()),
        None,
        f::FileLimits::default(),
        &mut expected,
    )
    .unwrap();
    assert_eq!(wire, expected);
    respond(&mut server, 1, &[vec![b"sub/", b"a"]], true);
    let wire = take_request(&mut directory, &mut client, &mut server);
    expected.clear();
    f::encode_file_directory_request(
        2,
        Some(&path.as_file_name()),
        Some(&f::FileName {
            components: vec![b"sub/", b"a"],
        }),
        f::FileLimits::default(),
        &mut expected,
    )
    .unwrap();
    assert_eq!(wire, expected);
    assert_eq!(directory.initial_invoke_id(), 1);
    assert_eq!(directory.progress(), (2, 1, 5));
    respond(&mut server, 2, &[vec![b"sub/b"]], false);
    let result = finish(&mut directory, &mut client, &mut server).unwrap();
    assert_eq!(result.len(), 2);
    assert_eq!(result[0].components, [b"sub/".to_vec(), b"a".to_vec()]);
    assert_eq!(result[0].size, 17);
    assert_eq!(
        result[0].last_modified.as_deref(),
        Some(b"20261003000000Z".as_slice())
    );
    let writes = stats.writes.get();
    assert!(directory.poll(&mut client, context(), 1).is_err());
    directory.abandon(&mut client).unwrap();
    assert_eq!(stats.writes.get(), writes);
    assert_eq!(client.state(), MmsClientState::Ready);
}

#[test]
fn polling_directory_rejects_stalls_quotas_and_concatenated_duplicate_names_without_partial_result()
{
    for case in 0..5 {
        let (mms, mut server, stats) = pair();
        let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
        let mut limits = DirectoryLimits::default();
        match case {
            1 => limits.max_entries = 1,
            2 => limits.max_name_bytes = 1,
            3 => limits.max_pages = 1,
            _ => {}
        }
        let mut directory = client.begin_file_directory(None, limits, 70).unwrap();
        take_request(&mut directory, &mut client, &mut server);
        match case {
            0 => respond(&mut server, 1, &[], true),
            1 => respond(&mut server, 1, &[vec![b"a"], vec![b"b"]], false),
            2 => respond(&mut server, 1, &[vec![b"ab"]], false),
            3 => respond(&mut server, 1, &[vec![b"a"]], true),
            _ => respond(&mut server, 1, &[vec![b"a", b"b"], vec![b"ab"]], false),
        }
        assert!(matches!(
            finish(&mut directory, &mut client, &mut server),
            Err(IedError::Invalid(_))
        ));
        assert_eq!(directory.progress().1, 0);
        assert_eq!(client.state(), MmsClientState::Ready);
        let writes = stats.writes.get();
        assert!(directory.poll(&mut client, context(), 1).is_err());
        assert_eq!(stats.writes.get(), writes);
    }
    let (mms, mut server, _) = pair();
    let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
    let mut directory = client
        .begin_file_directory(None, DirectoryLimits::default(), 70)
        .unwrap();
    take_request(&mut directory, &mut client, &mut server);
    respond(&mut server, 1, &[vec![b"ab"]], true);
    take_request(&mut directory, &mut client, &mut server);
    respond(&mut server, 2, &[vec![b"a", b"b"]], false);
    assert!(matches!(
        finish(&mut directory, &mut client, &mut server),
        Err(IedError::Invalid("duplicate/cycling file directory"))
    ));
    assert_eq!(client.state(), MmsClientState::Ready);
}

#[test]
fn polling_directory_validates_before_queue_and_accepts_empty_final_page() {
    let (mms, mut server, stats) = pair();
    let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
    let writes = stats.writes.get();
    for case in 0..3 {
        let mut limits = DirectoryLimits::default();
        match case {
            0 => limits.max_pages = 0,
            1 => limits.max_entries = 0,
            _ => limits.max_name_bytes = 0,
        }
        assert!(client.begin_file_directory(None, limits, 70).is_err());
        assert_eq!(client.state(), MmsClientState::Ready);
        assert_eq!(stats.writes.get(), writes);
    }
    let mut directory = client
        .begin_file_directory(None, DirectoryLimits::default(), 70)
        .unwrap();
    assert_eq!(directory.initial_invoke_id(), 1);
    take_request(&mut directory, &mut client, &mut server);
    respond(&mut server, 1, &[], false);
    assert_eq!(
        finish(&mut directory, &mut client, &mut server).unwrap(),
        [] as [crate::client::FileEntry; 0]
    );
}

#[test]
fn polling_directory_reports_preserve_deadline_and_partial_rows_are_discarded_on_stop() {
    let (mut mms, mut server, stats) = pair();
    mms.enable_information_reports(
        crate::variable_access::information_report::InformationReportLimits::default(),
    )
    .unwrap();
    let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
    let mut directory = client
        .begin_file_directory(None, DirectoryLimits::default(), 70)
        .unwrap();
    assert!(matches!(
        directory.poll(&mut client, context().with_deadline(40), 1),
        Ok(DirectoryEvent::Progress | DirectoryEvent::WouldBlock)
    ));
    take_request(&mut directory, &mut client, &mut server);
    respond(&mut server, 1, &[vec![b"a"]], true);
    take_request(&mut directory, &mut client, &mut server);
    server
        .runner_mut()
        .queue_data::<std::io::Error>(b"\xa3\x11\xa0\x0f\xa1\x08\x80\x06events\xa0\x03\x83\x01\x01")
        .unwrap();
    let mut reported = false;
    for _ in 0..10000 {
        server.pump(context(), 1).unwrap();
        if matches!(
            directory.poll(&mut client, context(), 1).unwrap(),
            DirectoryEvent::InformationReport(_)
        ) {
            reported = true;
            break;
        }
    }
    assert!(reported);
    assert!(matches!(
        directory.poll(&mut client, context(), 40),
        Err(IedError::Client(MmsClientError::RequestTimeout(2)))
    ));
    assert_eq!(directory.progress().1, 0);
    assert_eq!(stats.drops.get(), 1);
}
