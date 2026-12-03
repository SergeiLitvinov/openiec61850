//! Real local filesystem staging, bounded worker polling and explicit destination recovery.
use openiec61850_mms::caller_ied::files::{
    CallerDownloadSink, CallerDownloadSinkStatus, StdFileDownloadDurability, StdFileDownloadPhase,
    StdFileDownloadSink, StdFilePublication,
};
use std::{
    path::PathBuf,
    sync::atomic::{AtomicUsize, Ordering},
    time::{Duration, Instant},
};

struct Directory(PathBuf);
impl Directory {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().canonicalize().unwrap().join(format!(
            "iec61850-sink-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&path).unwrap();
        Self(path)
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
                .starts_with(&format!("iec61850-sink-{}-", std::process::id()))
        );
        std::fs::remove_dir_all(&self.0).unwrap();
    }
}
fn wait(mut poll: impl FnMut() -> std::io::Result<CallerDownloadSinkStatus>) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while poll().unwrap() == CallerDownloadSinkStatus::Pending {
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(1));
    }
}

fn wait_for_publication_refusal(sink: &mut StdFileDownloadSink) -> std::io::Error {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match sink.poll_publish() {
            Ok(CallerDownloadSinkStatus::Pending) => {
                assert!(Instant::now() < deadline);
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(error) => return error,
            Ok(CallerDownloadSinkStatus::Ready) => panic!("expected publication refusal"),
        }
    }
}

#[test]
fn startup_refusal_preserves_destination_and_creates_no_staging() {
    use std::io::ErrorKind;
    let directory = Directory::new();
    let destination = directory.0.join("destination.bin");
    let missing = directory.0.join("missing").join("destination.bin");
    std::fs::write(&destination, b"previous").unwrap();
    for (path, capacity, kind) in [
        (&destination, 0, ErrorKind::InvalidInput),
        (&destination, usize::MAX, ErrorKind::OutOfMemory),
        (&missing, 8, ErrorKind::NotFound),
    ] {
        assert_eq!(
            StdFileDownloadSink::new(path, capacity)
                .err()
                .unwrap()
                .kind(),
            kind
        );
        assert_eq!(std::fs::read(&destination).unwrap(), b"previous");
        assert_eq!(std::fs::read_dir(&directory.0).unwrap().count(), 1);
    }
}

#[test]
fn worker_stages_bounded_chunks_and_replaces_destination_only_on_publication() {
    let directory = Directory::new();
    let destination = directory.0.join("destination.bin");
    std::fs::write(&destination, b"previous").unwrap();
    assert!(StdFileDownloadSink::new(&destination, 0).is_err());
    for length in [0, 1025] {
        let previous = std::fs::read(&destination).unwrap();
        let mut sink = StdFileDownloadSink::new(&destination, 7).unwrap();
        let staging = sink.staging_path().to_path_buf();
        assert_eq!(sink.phase(), StdFileDownloadPhase::Ready);
        assert_eq!(sink.publication(), StdFilePublication::NotStarted);
        assert_eq!(sink.durability(), StdFileDownloadDurability::File);
        assert!(!sink.publication_synchronized());
        assert!(sink.begin_chunk(1, b"x").is_err());
        assert!(sink.begin_chunk(0, &[0; 8]).is_err());
        assert_eq!(std::fs::metadata(&staging).unwrap().len(), 0);
        let bytes: Vec<u8> = (0..length)
            .map(|i| u8::try_from(i % 251).unwrap())
            .collect();
        for (index, chunk) in bytes
            .chunks(7)
            .enumerate()
            .chain((length == 0).then_some((0, &[][..])))
        {
            assert_eq!(
                sink.begin_chunk(index * 7, chunk).unwrap(),
                CallerDownloadSinkStatus::Pending
            );
            assert!(sink.begin_chunk(index * 7, chunk).is_err());
            assert!(sink.begin_publish(length).is_err());
            assert!(sink.begin_abort().is_err());
            wait(|| sink.poll_chunk());
            assert!(sink.poll_chunk().is_err());
            assert_eq!(std::fs::read(&destination).unwrap(), previous);
        }
        assert_eq!(sink.written(), length);
        assert!(sink.begin_publish(length + 1).is_err());
        assert_eq!(
            sink.begin_publish(length).unwrap(),
            CallerDownloadSinkStatus::Pending
        );
        assert!(sink.begin_publish(length).is_err());
        wait(|| sink.poll_publish());
        assert_eq!(sink.phase(), StdFileDownloadPhase::Published);
        assert_eq!(sink.publication(), StdFilePublication::Published);
        assert!(sink.publication_synchronized());
        assert!(sink.poll_publish().is_err());
        assert!(sink.begin_abort().is_err());
        assert!(!staging.exists());
        assert_eq!(std::fs::read(&destination).unwrap(), bytes);
    }
}

#[test]
fn failed_publication_and_explicit_abort_preserve_existing_destination() {
    let directory = Directory::new();
    let destination = directory.0.join("existing-directory");
    std::fs::create_dir(&destination).unwrap();
    std::fs::write(destination.join("marker"), b"preserved").unwrap();
    let mut sink = StdFileDownloadSink::new(&destination, 16).unwrap();
    let staging = sink.staging_path().to_path_buf();
    sink.begin_chunk(0, b"partial").unwrap();
    wait(|| sink.poll_chunk());
    sink.begin_publish(7).unwrap();
    wait_for_publication_refusal(&mut sink);
    assert_eq!(sink.phase(), StdFileDownloadPhase::Failed);
    assert_eq!(sink.publication(), StdFilePublication::Uncertain);
    assert!(staging.exists());
    assert!(sink.begin_publish(7).is_err());
    // External recovery already removed staging after failed rename closed its handle.
    std::fs::remove_file(&staging).unwrap();
    assert_eq!(
        sink.begin_abort().unwrap(),
        CallerDownloadSinkStatus::Pending
    );
    assert!(sink.begin_abort().is_err());
    wait(|| sink.poll_abort());
    assert_eq!(sink.phase(), StdFileDownloadPhase::Aborted);
    assert_eq!(sink.publication(), StdFilePublication::Uncertain);
    assert!(!staging.exists());
    assert_eq!(
        std::fs::read(destination.join("marker")).unwrap(),
        b"preserved"
    );
}

#[cfg(windows)]
#[test]
fn locked_windows_destination_refuses_publish_and_worker_aborts_only_staging() {
    use std::os::windows::fs::OpenOptionsExt;
    let directory = Directory::new();
    let destination = directory.0.join("destination.bin");
    std::fs::write(&destination, b"previous").unwrap();
    let lock = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(1) // FILE_SHARE_READ, without FILE_SHARE_DELETE.
        .open(&destination)
        .unwrap();
    let mut sink = StdFileDownloadSink::new(&destination, 8).unwrap();
    let staging = sink.staging_path().to_path_buf();
    sink.begin_chunk(0, b"new").unwrap();
    wait(|| sink.poll_chunk());
    sink.begin_publish(3).unwrap();
    // Windows reports access denied or a sharing violation for a locked replacement.
    assert!(matches!(
        wait_for_publication_refusal(&mut sink).raw_os_error(),
        Some(5 | 32)
    ));
    assert_eq!(sink.publication(), StdFilePublication::Uncertain);
    assert_eq!(std::fs::read(&staging).unwrap(), b"new");
    assert!(sink.begin_publish(3).is_err());
    sink.begin_abort().unwrap();
    wait(|| sink.poll_abort());
    drop(lock);
    assert_eq!(sink.phase(), StdFileDownloadPhase::Aborted);
    assert_eq!(sink.publication(), StdFilePublication::Uncertain);
    assert!(!staging.exists());
    assert_eq!(std::fs::read(&destination).unwrap(), b"previous");

    let mut replacement = StdFileDownloadSink::new(&destination, 8).unwrap();
    replacement.begin_chunk(0, b"new").unwrap();
    wait(|| replacement.poll_chunk());
    replacement.begin_publish(3).unwrap();
    wait(|| replacement.poll_publish());
    assert_eq!(std::fs::read(destination).unwrap(), b"new");
}

#[test]
fn explicit_directory_policy_never_silently_falls_back_or_creates_staging_on_refusal() {
    let directory = Directory::new();
    let destination = directory.0.join("destination.bin");
    std::fs::write(&destination, b"previous").unwrap();
    let result = StdFileDownloadSink::new_with_durability(
        &destination,
        7,
        StdFileDownloadDurability::FileAndDirectory,
    );
    #[cfg(not(unix))]
    {
        let Err(error) = result else {
            panic!("unsupported directory policy admitted");
        };
        assert_eq!(error.kind(), std::io::ErrorKind::Unsupported);
        assert_eq!(std::fs::read_dir(&directory.0).unwrap().count(), 1);
    }
    #[cfg(unix)]
    {
        let mut sink = result.unwrap();
        assert_eq!(
            sink.durability(),
            StdFileDownloadDurability::FileAndDirectory
        );
        let staging = sink.staging_path().to_path_buf();
        sink.begin_chunk(0, b"new").unwrap();
        wait(|| sink.poll_chunk());
        assert_eq!(std::fs::read(&destination).unwrap(), b"previous");
        sink.begin_publish(3).unwrap();
        wait(|| sink.poll_publish());
        assert_eq!(sink.publication(), StdFilePublication::Published);
        assert!(sink.publication_synchronized());
        assert_eq!(std::fs::read(&destination).unwrap(), b"new");
        assert!(!staging.exists());
        assert!(sink.begin_abort().is_err());
    }
    assert_eq!(std::fs::read_dir(&directory.0).unwrap().count(), 1);
    let missing = directory.0.join("missing").join("file");
    assert!(
        StdFileDownloadSink::new_with_durability(
            &missing,
            7,
            StdFileDownloadDurability::FileAndDirectory
        )
        .is_err()
    );
    assert_eq!(std::fs::read_dir(&directory.0).unwrap().count(), 1);
    for invalid in ["", ".", ".."] {
        assert_eq!(
            match StdFileDownloadSink::new(invalid, 7) {
                Err(e) => e,
                Ok(_) => panic!("invalid path admitted"),
            }
            .kind(),
            std::io::ErrorKind::InvalidInput
        );
    }
}

struct CurrentDirectory(PathBuf);
impl Drop for CurrentDirectory {
    fn drop(&mut self) {
        std::env::set_current_dir(&self.0).unwrap();
    }
}

#[test]
fn relative_destination_and_staging_survive_process_directory_changes() {
    const CHILD: &str = "OPENIEC61850_FILE_CWD_CHILD";
    let Some(mode) = std::env::var_os(CHILD) else {
        for mode in ["publish", "abort"] {
            let result = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "relative_destination_and_staging_survive_process_directory_changes",
                    "--test-threads=1",
                ])
                .env(CHILD, mode)
                .output()
                .unwrap();
            assert!(
                result.status.success(),
                "{}",
                String::from_utf8_lossy(&result.stdout).to_string()
                    + &String::from_utf8_lossy(&result.stderr)
            );
        }
        return;
    };
    // Only the isolated, single-test child changes process-global CWD.
    let directory = Directory::new();
    let original = directory.0.join("original");
    let other = directory.0.join("other");
    std::fs::create_dir(&original).unwrap();
    std::fs::create_dir(&other).unwrap();
    let _restore = CurrentDirectory(std::env::current_dir().unwrap());
    std::fs::write(original.join("result.bin"), b"previous").unwrap();
    std::fs::write(other.join("result.bin"), b"other").unwrap();
    std::env::set_current_dir(&original).unwrap();
    let mut sink = StdFileDownloadSink::new("result.bin", 7).unwrap();
    let staging = sink.staging_path().to_path_buf();
    assert!(staging.is_absolute());
    let unrelated = other.join(staging.file_name().unwrap());
    std::fs::write(&unrelated, b"do-not-touch").unwrap();
    std::env::set_current_dir(&other).unwrap();
    if mode == "publish" {
        sink.begin_chunk(0, b"new").unwrap();
        wait(|| sink.poll_chunk());
        sink.begin_publish(3).unwrap();
        wait(|| sink.poll_publish());
        assert_eq!(sink.publication(), StdFilePublication::Published);
        assert_eq!(std::fs::read(original.join("result.bin")).unwrap(), b"new");
    } else {
        assert_eq!(mode, "abort");
        sink.begin_abort().unwrap();
        wait(|| sink.poll_abort());
        assert_eq!(sink.publication(), StdFilePublication::NotStarted);
        assert_eq!(
            std::fs::read(original.join("result.bin")).unwrap(),
            b"previous"
        );
    }
    assert_eq!(std::fs::read(other.join("result.bin")).unwrap(), b"other");
    assert_eq!(std::fs::read(&unrelated).unwrap(), b"do-not-touch");
    assert!(!staging.exists());
}

#[test]
fn independent_workers_keep_their_original_paths_and_abort_only_their_staging() {
    let directory = Directory::new();
    let left_path = directory.0.join("left");
    let right_path = directory.0.join("right");
    std::fs::write(&left_path, b"left old").unwrap();
    std::fs::write(&right_path, b"right old").unwrap();
    let mut left = StdFileDownloadSink::new(&left_path, 32).unwrap();
    let mut right = StdFileDownloadSink::new(&right_path, 32).unwrap();
    assert_ne!(left.staging_path(), right.staging_path());
    left.begin_chunk(0, b"left new").unwrap();
    right.begin_chunk(0, b"right new").unwrap();
    wait(|| right.poll_chunk());
    wait(|| left.poll_chunk());
    right.begin_publish(9).unwrap();
    left.begin_abort().unwrap();
    wait(|| left.poll_abort());
    wait(|| right.poll_publish());
    assert_eq!(std::fs::read(&left_path).unwrap(), b"left old");
    assert_eq!(std::fs::read(&right_path).unwrap(), b"right new");
}
