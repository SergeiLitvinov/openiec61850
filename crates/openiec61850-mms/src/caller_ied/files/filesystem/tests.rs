//! Deterministic worker failures and blocked publication, without timing-dependent disk faults.
use super::*;
use std::{
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

#[derive(Default)]
struct Effects {
    calls: Vec<&'static str>,
    bytes: Vec<u8>,
    published: bool,
    aborted: bool,
}
struct Storage {
    effects: Arc<Mutex<Effects>>,
    fault: &'static str,
    release: Option<Receiver<()>>,
    entered: Option<SyncSender<()>>,
}
impl Storage {
    fn step(&self, name: &'static str) -> io::Result<()> {
        self.effects.lock().unwrap().calls.push(name);
        if self.fault == name {
            Err(io::Error::new(io::ErrorKind::StorageFull, name))
        } else {
            Ok(())
        }
    }
}
impl WorkerStorage for Storage {
    fn write(&mut self, bytes: &[u8]) -> io::Result<()> {
        // A failed write really leaves a partial effect; the facade must not replay it.
        let count = if self.fault == "write" {
            2.min(bytes.len())
        } else {
            bytes.len()
        };
        self.effects
            .lock()
            .unwrap()
            .bytes
            .extend_from_slice(&bytes[..count]);
        self.step("write")?;
        assert_ne!(
            self.fault, "lost-write",
            "Injected worker death after write"
        );
        Ok(())
    }
    fn flush(&mut self) -> io::Result<()> {
        self.step("flush")
    }
    fn sync(&mut self) -> io::Result<()> {
        self.step("sync")
    }
    fn publish(&mut self) -> io::Result<()> {
        if let Some(entered) = self.entered.take() {
            entered.send(()).unwrap();
        }
        if let Some(release) = self.release.take() {
            release.recv_timeout(Duration::from_secs(5)).unwrap();
        }
        self.step("publish")?;
        self.effects.lock().unwrap().published = true;
        if self.fault == "publish-effect-error" {
            return Err(io::Error::other("rename acknowledgement uncertain"));
        }
        assert_ne!(
            self.fault, "lost-publish",
            "Injected worker death after publication"
        );
        Ok(())
    }
    fn sync_directory(&mut self) -> io::Result<()> {
        self.step("directory")?;
        assert_ne!(
            self.fault, "lost-directory",
            "Injected worker death after directory synchronization"
        );
        Ok(())
    }
    fn abort(&mut self) -> io::Result<()> {
        self.step("abort")?;
        self.effects.lock().unwrap().aborted = true;
        Ok(())
    }
}
fn attach(storage: Storage) -> (StdFileDownloadSink, thread::JoinHandle<()>) {
    attach_with_durability(storage, StdFileDownloadDurability::File)
}
fn attach_with_durability(
    mut storage: Storage,
    durability: StdFileDownloadDurability,
) -> (StdFileDownloadSink, thread::JoinHandle<()>) {
    let (commands, receive) = mpsc::sync_channel(1);
    let (complete, completions) = mpsc::sync_channel(1);
    let handle = thread::spawn(move || worker(&mut storage, &receive, &complete, durability));
    (
        StdFileDownloadSink {
            commands,
            completions,
            buffer: Some(Vec::with_capacity(8)),
            capacity: 8,
            written: 0,
            phase: StdFileDownloadPhase::Ready,
            staging: PathBuf::from("injected-stage-no-filesystem-operations"),
            durability,
            publication: StdFilePublication::NotStarted,
            synchronized: false,
        },
        handle,
    )
}
fn wait(mut poll: impl FnMut() -> io::Result<CallerDownloadSinkStatus>) -> io::Result<()> {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match poll()? {
            CallerDownloadSinkStatus::Ready => return Ok(()),
            CallerDownloadSinkStatus::Pending => {
                assert!(Instant::now() < deadline);
                thread::yield_now();
            }
        }
    }
}

#[test]
fn failed_worker_effects_are_preserved_without_replay_and_require_explicit_abort() {
    for fault in ["write", "flush", "sync", "publish"] {
        let effects = Arc::new(Mutex::new(Effects::default()));
        let (mut sink, worker) = attach(Storage {
            effects: effects.clone(),
            fault,
            release: None,
            entered: None,
        });
        sink.begin_chunk(0, b"data").unwrap();
        let result = wait(|| sink.poll_chunk());
        let result = if fault == "write" {
            result
        } else {
            result.unwrap();
            sink.begin_publish(4).unwrap();
            wait(|| sink.poll_publish())
        };
        let error = result.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::StorageFull);
        assert_eq!(error.to_string(), fault);
        assert_eq!(sink.phase(), StdFileDownloadPhase::Failed);
        assert_eq!(
            sink.publication(),
            match fault {
                "write" => StdFilePublication::NotStarted,
                "publish" => StdFilePublication::Uncertain,
                _ => StdFilePublication::NotPublished,
            }
        );
        assert!(!sink.publication_synchronized());
        let publication = sink.publication();
        assert_eq!(sink.written(), if fault == "write" { 0 } else { 4 });
        assert!(sink.begin_chunk(0, b"data").is_err());
        assert!(sink.begin_publish(4).is_err());
        let before = effects.lock().unwrap().calls.clone();
        let ordered = ["write", "flush", "sync", "publish"];
        let failed_at = ordered.iter().position(|step| *step == fault).unwrap();
        assert_eq!(before, ordered[..=failed_at]);
        {
            let effects = effects.lock().unwrap();
            assert!(!effects.published && !effects.aborted);
        }
        sink.begin_abort().unwrap();
        wait(|| sink.poll_abort()).unwrap();
        worker.join().unwrap();
        assert_eq!(sink.publication(), publication);
        let effects = effects.lock().unwrap();
        assert_eq!(&effects.calls[..before.len()], &before);
        assert_eq!(effects.calls.last(), Some(&"abort"));
        assert!(effects.aborted && !effects.published);
        assert_eq!(
            effects.bytes,
            if fault == "write" {
                b"da".as_slice()
            } else {
                b"data".as_slice()
            }
        );
    }
}

#[test]
fn dropping_during_started_publication_neither_rolls_back_nor_replays_worker_job() {
    let effects = Arc::new(Mutex::new(Effects::default()));
    let (release, wait_release) = mpsc::sync_channel(1);
    let (entered, wait_entered) = mpsc::sync_channel(1);
    let (mut sink, worker) = attach(Storage {
        effects: effects.clone(),
        fault: "",
        release: Some(wait_release),
        entered: Some(entered),
    });
    sink.begin_chunk(0, b"data").unwrap();
    wait(|| sink.poll_chunk()).unwrap();
    sink.begin_publish(4).unwrap();
    wait_entered.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(
        sink.poll_publish().unwrap(),
        CallerDownloadSinkStatus::Pending
    );
    assert_eq!(sink.publication(), StdFilePublication::Pending);
    assert!(sink.begin_abort().is_err());
    assert!(sink.begin_publish(4).is_err());
    assert!(!effects.lock().unwrap().published);
    drop(sink);
    release.send(()).unwrap();
    worker.join().unwrap();
    let effects = effects.lock().unwrap();
    assert_eq!(effects.calls, ["write", "flush", "sync", "publish"]);
    assert!(effects.published && !effects.aborted);
}

#[test]
fn lost_worker_acknowledgement_returns_broken_pipe_without_guessing_publication_failure() {
    for fault in ["lost-write", "lost-publish"] {
        let effects = Arc::new(Mutex::new(Effects::default()));
        let (mut sink, worker) = attach(Storage {
            effects: effects.clone(),
            fault,
            release: None,
            entered: None,
        });
        sink.begin_chunk(0, b"data").unwrap();
        let result = wait(|| sink.poll_chunk());
        let result = if fault == "lost-write" {
            result
        } else {
            result.unwrap();
            sink.begin_publish(4).unwrap();
            wait(|| sink.poll_publish())
        };
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::BrokenPipe);
        assert!(worker.join().is_err());
        assert_eq!(sink.phase(), StdFileDownloadPhase::Failed);
        assert_eq!(
            sink.publication(),
            if fault == "lost-write" {
                StdFilePublication::NotStarted
            } else {
                StdFilePublication::Uncertain
            }
        );
        assert!(!sink.publication_synchronized());
        assert_eq!(sink.written(), if fault == "lost-write" { 0 } else { 4 });
        assert_eq!(
            sink.begin_abort().unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
        let effects = effects.lock().unwrap();
        assert_eq!(
            effects.calls,
            if fault == "lost-write" {
                ["write"].as_slice()
            } else {
                ["write", "flush", "sync", "publish"].as_slice()
            }
        );
        assert_eq!(effects.published, fault == "lost-publish");
        assert!(!effects.aborted);
        assert_eq!(effects.bytes, b"data");
    }
}

#[test]
fn selected_directory_barriers_report_effects_without_guessing_rollback_or_success() {
    for fault in ["", "directory", "lost-directory", "publish-effect-error"] {
        let effects = Arc::new(Mutex::new(Effects::default()));
        let (mut sink, worker) = attach_with_durability(
            Storage {
                effects: effects.clone(),
                fault,
                release: None,
                entered: None,
            },
            StdFileDownloadDurability::FileAndDirectory,
        );
        assert_eq!(
            sink.durability(),
            StdFileDownloadDurability::FileAndDirectory
        );
        sink.begin_chunk(0, b"data").unwrap();
        wait(|| sink.poll_chunk()).unwrap();
        sink.begin_publish(4).unwrap();
        assert_eq!(sink.publication(), StdFilePublication::Pending);
        let result = wait(|| sink.poll_publish());
        assert_eq!(sink.written(), 4);
        assert!(effects.lock().unwrap().published);
        if fault.is_empty() {
            result.unwrap();
            assert_eq!(sink.publication(), StdFilePublication::Published);
            assert!(sink.publication_synchronized());
            assert!(sink.begin_abort().is_err());
            worker.join().unwrap();
        } else if fault == "directory" {
            let error = result.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::StorageFull);
            let cause = error
                .get_ref()
                .and_then(|error| {
                    error.downcast_ref::<crate::ied::files::DownloadDirectorySyncError>()
                })
                .unwrap();
            assert_eq!(
                std::error::Error::source(cause).unwrap().to_string(),
                "directory"
            );
            assert_eq!(sink.phase(), StdFileDownloadPhase::Failed);
            assert_eq!(sink.publication(), StdFilePublication::Published);
            assert!(!sink.publication_synchronized());
            // No abort, second rename, sync retry or deletion can reinterpret a committed file.
            assert!(sink.begin_abort().is_err());
            assert!(sink.begin_publish(4).is_err());
            assert!(sink.begin_chunk(4, b"x").is_err());
            worker.join().unwrap();
        } else if fault == "lost-directory" {
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::BrokenPipe);
            assert!(worker.join().is_err());
            assert_eq!(sink.publication(), StdFilePublication::Uncertain);
            assert!(!sink.publication_synchronized());
            assert_eq!(
                sink.begin_abort().unwrap_err().kind(),
                io::ErrorKind::BrokenPipe
            );
            assert_eq!(sink.publication(), StdFilePublication::Uncertain);
        } else {
            assert_eq!(
                result.unwrap_err().to_string(),
                "rename acknowledgement uncertain"
            );
            assert_eq!(sink.publication(), StdFilePublication::Uncertain);
            assert!(!sink.publication_synchronized());
            sink.begin_abort().unwrap();
            wait(|| sink.poll_abort()).unwrap();
            assert_eq!(sink.phase(), StdFileDownloadPhase::Aborted);
            assert_eq!(sink.publication(), StdFilePublication::Uncertain);
            worker.join().unwrap();
        }
        let effects = effects.lock().unwrap();
        assert_eq!(
            effects.calls,
            if fault == "publish-effect-error" {
                ["write", "flush", "sync", "publish", "abort"]
            } else {
                ["write", "flush", "sync", "publish", "directory"]
            }
        );
        assert_eq!(effects.aborted, fault == "publish-effect-error");
        assert!(effects.published);
    }
}
