//! IED file mutations over fragmented transport, correlated completion and stop.
use super::*;
use crate::{
    client::ServiceResult,
    file_service as file,
    ied::{IedClient, files::RemoteFilePath},
};

#[test]
fn ied_file_mutations_queue_without_io_preserve_busy_and_complete_with_exact_id() {
    let (mms, mut server, stats) = pair();
    let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
    let from = RemoteFilePath::parse("sub/source.bin").unwrap();
    let to = RemoteFilePath::parse("sub/destination.bin").unwrap();
    for rename in [true, false] {
        let writes = stats.writes.get();
        let mut begin = || {
            if rename {
                client.begin_rename_file(&from, &to, 70)
            } else {
                client.begin_delete_file(&to, 70)
            }
        };
        for allowed in 0..(if rename { 3 } else { 2 }) {
            assert!(matches!(
                openiec61850_alloc_profile::fail_after(allowed, &mut begin),
                Err(MmsClientError::Protocol(
                    crate::runner::MmsRunnerError::File(file::FileError::AllocationFailed)
                ))
            ));
            assert_eq!(stats.writes.get(), writes);
        }
        let id = begin().unwrap();
        assert_eq!(id, if rename { 1 } else { 2 });
        assert_eq!(stats.writes.get(), writes);
        assert!(matches!(
            client.begin_delete_file(&from, 70),
            Err(MmsClientError::Busy)
        ));
        assert!(matches!(
            client.begin_rename_file(&from, &to, 70),
            Err(MmsClientError::Busy)
        ));
        let wire = request(client.mms_mut(), &mut server);
        let mut expected = Vec::new();
        if rename {
            file::encode_file_rename_request(
                id,
                &from.as_file_name(),
                &to.as_file_name(),
                file::FileLimits::default(),
                &mut expected,
            )
            .unwrap();
        } else {
            file::encode_file_delete_request(
                id,
                &to.as_file_name(),
                file::FileLimits::default(),
                &mut expected,
            )
            .unwrap();
        }
        assert_eq!(wire, expected);
        let mut response = Vec::new();
        if rename {
            file::encode_file_rename_response(id, &mut response);
        } else {
            file::encode_file_delete_response(id, &mut response);
        }
        server
            .runner_mut()
            .queue_data::<std::io::Error>(&response)
            .unwrap();
        match next(client.mms_mut(), &mut server).unwrap() {
            MmsClientEvent::Service { invoke_id, result } => {
                assert_eq!(invoke_id, id);
                assert!(matches!(
                    (rename, result),
                    (true, ServiceResult::FileRenamed) | (false, ServiceResult::FileDeleted)
                ));
            }
            _ => panic!("unexpected file result"),
        }
        assert_eq!(client.state(), MmsClientState::Ready);
        assert!(!matches!(
            client.poll(context(), 1).unwrap(),
            MmsClientEvent::Service { .. }
        ));
    }
}

#[test]
fn blocking_file_operations_check_stop_before_request_admission() {
    use crate::ied::{blocking::IedError, files::DirectoryLimits};
    use openiec61850_platform::{CancellationToken, OperationStop, SystemMonotonicClock};

    let (mms, _server, stats) = pair();
    let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
    let from = RemoteFilePath::parse("source").unwrap();
    let to = RemoteFilePath::parse("destination").unwrap();
    let writes = stats.writes.get();
    let clock = SystemMonotonicClock::new();
    let cancellation = CancellationToken::default();
    cancellation.cancel();
    let cancelled = OperationContext::new(u64::MAX, &clock, &cancellation);
    let expired = context().with_deadline(0);
    for (context, expected) in [
        (cancelled, OperationStop::Cancelled),
        (expired, OperationStop::DeadlineElapsed),
    ] {
        let results = {
            let mut blocking = client.blocking();
            [
                blocking.rename_file(&from, &to, context),
                blocking.delete_file(&from, context),
                blocking
                    .file_directory(None, DirectoryLimits::default(), context)
                    .map(|_| ()),
            ]
        };
        for result in results {
            assert!(
                matches!(result, Err(IedError::Client(MmsClientError::Stopped(stop))) if stop == expected)
            );
        }
        assert_eq!(client.state(), MmsClientState::Ready);
    }
    assert_eq!(stats.writes.get(), writes);
    assert_eq!(stats.drops.get(), 0);
    assert_eq!(client.begin_rename_file(&from, &to, 70).unwrap(), 1);
}

#[test]
fn ied_file_mutation_expiry_releases_transport_without_replay() {
    for rename in [false, true] {
        let (mms, _, stats) = pair();
        let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
        let from = RemoteFilePath::parse("source").unwrap();
        let to = RemoteFilePath::parse("destination").unwrap();
        if rename {
            client.begin_rename_file(&from, &to, 70)
        } else {
            client.begin_delete_file(&from, 70)
        }
        .unwrap();
        let writes = stats.writes.get();
        assert!(client.poll(context(), 71).is_err());
        assert_eq!(stats.writes.get(), writes);
        assert_eq!(stats.drops.get(), 1);
        assert_eq!(client.state(), MmsClientState::Failed);
        assert!(client.poll(context(), 72).is_err());
        assert_eq!(stats.drops.get(), 1);
    }
}
