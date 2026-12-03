//! Owned MMS download publication and cleanup retain their original local paths across CWD changes.
use super::upload;
use crate::{
    file_service as f,
    ied::files::{FileTransferLimits, RemoteFilePath},
};
use openiec61850_platform::{CancellationToken, OperationContext, SystemMonotonicClock};
use std::path::{Path, PathBuf};

struct Directory(PathBuf);
impl Directory {
    fn new(length: usize, cancel: bool) -> Self {
        let root = std::env::temp_dir().canonicalize().unwrap().join(format!(
            "iec61850-owned-download-{}-{length}-{cancel}",
            std::process::id()
        ));
        std::fs::create_dir(&root).unwrap();
        Self(root)
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        assert_eq!(self.0.canonicalize().unwrap(), self.0);
        assert_eq!(
            self.0.parent().unwrap(),
            std::env::temp_dir().canonicalize().unwrap()
        );
        assert!(
            self.0
                .file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .starts_with(&format!("iec61850-owned-download-{}-", std::process::id()))
        );
        std::fs::remove_dir_all(&self.0).unwrap();
    }
}
struct CurrentDirectory(PathBuf);
impl Drop for CurrentDirectory {
    fn drop(&mut self) {
        std::env::set_current_dir(&self.0).unwrap();
    }
}

#[test]
fn directory_sync_error_exposes_publication_and_original_io_failure() {
    use crate::ied::{blocking::IedError, files::DownloadDirectorySyncError};
    use std::{error::Error, io};

    let directory = Directory::new(4, false);
    let destination = directory.0.join("result.bin");
    std::fs::write(&destination, b"previous").unwrap();
    let (mut open, mut read, mut close) = (Vec::new(), Vec::new(), Vec::new());
    f::encode_file_open_response(
        1,
        f::FileOpenResponse {
            frsm_id: 7,
            attributes: f::FileAttributes {
                size: 3,
                last_modified: None,
            },
        },
        &mut open,
    );
    f::encode_file_read_response(
        2,
        f::FileReadResponse {
            data: b"new",
            more_follows: false,
        },
        &mut read,
    );
    f::encode_file_close_response(3, &mut close);
    let (mut client, transcript) = upload::client(vec![open, read, close]);
    let clock = SystemMonotonicClock::new();
    let cancel = CancellationToken::default();
    let context = OperationContext::new(5000, &clock, &cancel);
    client.blocking().associate(context).unwrap();
    let result = client.blocking().download_atomic_with_barrier(
        &RemoteFilePath::parse("remote.bin").unwrap(),
        &destination,
        FileTransferLimits::default(),
        context,
        |_, _| {},
        |_| {
            assert_eq!(std::fs::read(&destination).unwrap(), b"previous");
            Ok(|| {
                assert_eq!(std::fs::read(&destination).unwrap(), b"new");
                assert_eq!(transcript.borrow().len(), 3);
                Err(io::Error::from(io::ErrorKind::PermissionDenied))
            })
        },
    );
    let Err(IedError::Io(error)) = result else {
        panic!("expected directory barrier failure")
    };
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    let publication = error
        .get_ref()
        .and_then(|cause| cause.downcast_ref::<DownloadDirectorySyncError>())
        .unwrap();
    let source = publication
        .source()
        .unwrap()
        .downcast_ref::<io::Error>()
        .unwrap();
    assert_eq!(source.kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(client.state(), crate::client::MmsClientState::Ready);
    assert_eq!(std::fs::read(&destination).unwrap(), b"new");
    assert_eq!(std::fs::read_dir(&directory.0).unwrap().count(), 1);
}

#[test]
fn download_staging_uses_a_disjoint_prefix_for_hidden_destinations() {
    let directory = Directory::new(1, false);
    let destination = directory
        .0
        .join(format!(".OPENIEC61850-{}-0.part", std::process::id()));
    let (staging, file) = crate::file_staging::create(&destination).unwrap();
    assert!(!destination.exists());
    assert!(
        staging
            .file_name()
            .unwrap()
            .as_encoded_bytes()
            .starts_with(b"_")
    );
    drop(file);
    std::fs::rename(staging, &destination).unwrap();
    assert!(destination.is_file());
}

#[test]
#[cfg(unix)]
fn directory_barrier_rejects_non_directory_parent_before_request() {
    use crate::{caller_ied::files::StdFileDownloadDurability, ied::blocking::IedError};

    let directory = Directory::new(3, false);
    let parent = directory.0.join("not-a-directory");
    std::fs::write(&parent, b"previous").unwrap();
    let (mut client, transcript) = upload::client(Vec::new());
    let clock = SystemMonotonicClock::new();
    let cancel = CancellationToken::default();
    let context = OperationContext::new(5000, &clock, &cancel);
    client.blocking().associate(context).unwrap();
    let requests = transcript.borrow().len();

    let error = client
        .blocking()
        .download_atomic_with_durability(
            &RemoteFilePath::parse("remote.bin").unwrap(),
            &parent.join("result.bin"),
            FileTransferLimits::default(),
            context,
            |_, _| panic!("unexpected download progress"),
            StdFileDownloadDurability::FileAndDirectory,
        )
        .unwrap_err();
    assert!(
        matches!(error, IedError::Io(error) if error.kind() == std::io::ErrorKind::InvalidInput)
    );
    assert_eq!(transcript.borrow().len(), requests);
    assert_eq!(client.state(), crate::client::MmsClientState::Ready);
    assert_eq!(std::fs::read(&parent).unwrap(), b"previous");
    assert_eq!(std::fs::read_dir(&directory.0).unwrap().count(), 1);
}

#[test]
#[cfg(not(unix))]
fn unsupported_directory_barrier_refuses_before_request_or_staging() {
    use crate::{caller_ied::files::StdFileDownloadDurability, ied::blocking::IedError};

    let directory = Directory::new(2, false);
    let destination = directory.0.join("result.bin");
    std::fs::write(&destination, b"previous").unwrap();
    let (mut client, transcript) = upload::client(Vec::new());
    let clock = SystemMonotonicClock::new();
    let cancel = CancellationToken::default();
    let context = OperationContext::new(5000, &clock, &cancel);
    client.blocking().associate(context).unwrap();
    let requests = transcript.borrow().len();

    let error = client
        .blocking()
        .download_atomic_with_durability(
            &RemoteFilePath::parse("remote.bin").unwrap(),
            &destination,
            FileTransferLimits::default(),
            context,
            |_, _| panic!("unexpected download progress"),
            StdFileDownloadDurability::FileAndDirectory,
        )
        .unwrap_err();
    assert!(
        matches!(error, IedError::Io(error) if error.kind() == std::io::ErrorKind::Unsupported)
    );
    assert_eq!(transcript.borrow().len(), requests);
    assert_eq!(client.state(), crate::client::MmsClientState::Ready);
    assert_eq!(std::fs::read(&destination).unwrap(), b"previous");
    assert_eq!(std::fs::read_dir(&directory.0).unwrap().count(), 1);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "Keep isolated process, full MMS exchange and filesystem owners in one lifetime"
)]
fn atomic_download_keeps_destination_and_cleanup_paths_during_progress_callback() {
    const CHILD: &str = "OPENIEC61850_OWNED_FILE_CWD_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let name = format!(
            "{}::atomic_download_keeps_destination_and_cleanup_paths_during_progress_callback",
            module_path!().split_once("::").unwrap().1
        );
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &name, "--test-threads=1"])
            .env(CHILD, "1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    for bytes in [b"".as_slice(), b"new".as_slice()] {
        for cancel_after_write in [false, true] {
            let directory = Directory::new(bytes.len(), cancel_after_write);
            let original = directory.0.join("original");
            let other = directory.0.join("other");
            std::fs::create_dir(&original).unwrap();
            std::fs::create_dir(&other).unwrap();
            std::fs::write(original.join("result.bin"), b"previous").unwrap();
            std::fs::write(other.join("result.bin"), b"other").unwrap();
            let _restore = CurrentDirectory(std::env::current_dir().unwrap());
            std::env::set_current_dir(&original).unwrap();
            let (mut open, mut read, mut close) = (Vec::new(), Vec::new(), Vec::new());
            f::encode_file_open_response(
                1,
                f::FileOpenResponse {
                    frsm_id: 7,
                    attributes: f::FileAttributes {
                        size: u32::try_from(bytes.len()).unwrap(),
                        last_modified: None,
                    },
                },
                &mut open,
            );
            f::encode_file_read_response(
                2,
                f::FileReadResponse {
                    data: bytes,
                    more_follows: false,
                },
                &mut read,
            );
            f::encode_file_close_response(3, &mut close);
            let (mut client, transcript) = upload::client(vec![open, read, close]);
            let clock = SystemMonotonicClock::new();
            let cancel = CancellationToken::default();
            let context = OperationContext::new(5000, &clock, &cancel);
            client.blocking().associate(context).unwrap();
            let mut unrelated = None;
            let mut calls = 0;
            let durability = if cfg!(unix) {
                crate::caller_ied::files::StdFileDownloadDurability::FileAndDirectory
            } else {
                crate::caller_ied::files::StdFileDownloadDurability::File
            };
            let result = client.blocking().download_atomic_with_durability(
                &RemoteFilePath::parse("remote.bin").unwrap(),
                Path::new("result.bin"),
                FileTransferLimits::default(),
                context,
                |received, total| {
                    calls += 1;
                    assert_eq!(received, u64::try_from(bytes.len()).unwrap());
                    assert_eq!(received, total);
                    let staging = std::fs::read_dir(&original)
                        .unwrap()
                        .map(Result::unwrap)
                        .find(|entry| {
                            entry
                                .file_name()
                                .to_str()
                                .unwrap()
                                .starts_with(".openiec61850-")
                        })
                        .unwrap();
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        assert_eq!(staging.metadata().unwrap().permissions().mode() & 0o077, 0);
                    }
                    let path = other.join(staging.file_name());
                    std::fs::write(&path, b"do-not-touch").unwrap();
                    unrelated = Some(path);
                    std::env::set_current_dir(&other).unwrap();
                    if cancel_after_write {
                        cancel.cancel();
                    }
                },
                durability,
            );
            assert_eq!(calls, 1);
            if cancel_after_write {
                assert!(result.is_err());
                assert_eq!(
                    std::fs::read(original.join("result.bin")).unwrap(),
                    b"previous"
                );
            } else {
                assert_eq!(result.unwrap(), u64::try_from(bytes.len()).unwrap());
                assert_eq!(std::fs::read(original.join("result.bin")).unwrap(), bytes);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let permissions = std::fs::metadata(original.join("result.bin"))
                        .unwrap()
                        .permissions();
                    assert_eq!(permissions.mode() & 0o077, 0);
                }
            }
            assert_eq!(
                transcript.borrow().len(),
                if cancel_after_write { 2 } else { 3 }
            );
            assert_eq!(std::fs::read(other.join("result.bin")).unwrap(), b"other");
            assert_eq!(std::fs::read(unrelated.unwrap()).unwrap(), b"do-not-touch");
            assert_eq!(std::fs::read_dir(&original).unwrap().count(), 1);
        }
    }
}
