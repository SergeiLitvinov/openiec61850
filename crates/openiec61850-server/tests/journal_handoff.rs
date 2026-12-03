//! A new process reconstructs a journal with evictions and claims the old epoch once.
#![cfg(all(feature = "sqlite-journal-handoff", any(windows, unix)))]
use openiec61850_mms::{data::Data, variable_access::ObjectName};
use openiec61850_server::{
    fixed_model::{FixedMmsModel, JournalHandoffStore},
    logging::{LogLimits, LogStore},
};
use std::{
    env, fs,
    path::Path,
    process::{Command, Stdio},
};

const NAME: &str = "LD0/LLN0$Log";
const WIRE: ObjectName<'static> = ObjectName::DomainSpecific {
    domain_id: b"LD0",
    item_id: b"LLN0$Log",
};
const PEER: [u8; 32] = [9; 32];

fn install(store: LogStore) -> FixedMmsModel {
    let mut model =
        FixedMmsModel::new_variables(b"v", b"m", b"1", vec![], Default::default()).unwrap();
    model
        .add_journal(
            NAME.into(),
            "LN0$ST$value".into(),
            store,
            Default::default(),
        )
        .unwrap();
    model
}

fn limits() -> LogLimits {
    LogLimits {
        max_entries: 2,
        ..Default::default()
    }
}

#[allow(
    clippy::cast_possible_truncation,
    reason = "Bounded field or fixture width"
)]
fn reconstruct(last: bool) -> FixedMmsModel {
    let mut model = install(LogStore::new(limits()).unwrap());
    for (i, v) in [false, true, last].into_iter().enumerate() {
        model
            .append_journal(NAME, 1_700_000_000_000, i as u16, &Data::Boolean(v))
            .unwrap();
    }
    model
}

fn worker(action: &str, dir: &Path) {
    let mut db = JournalHandoffStore::open(&dir.join("authority.db")).unwrap();
    let checkpoint = dir.join("journal.bin");
    if action == "release" {
        let mut model = reconstruct(true);
        let epoch = model.activate_journal_epoch(WIRE).unwrap();
        let file = fs::File::create(&checkpoint).unwrap();
        model
            .journal_store(WIRE)
            .unwrap()
            .write_checkpoint(&file)
            .unwrap();
        file.sync_all().unwrap();
        assert!(db.release(&mut model, &PEER, NAME).unwrap());
        assert_eq!(model.journal_epoch(WIRE), None);
        fs::write(dir.join("expected"), epoch).unwrap();
        return;
    }
    let saved = LogStore::read_checkpoint(fs::File::open(checkpoint).unwrap(), limits()).unwrap();
    assert_eq!(
        saved.entries().map(|e| e.entry_id).collect::<Vec<_>>(),
        [2, 3]
    );
    let mut model = install(saved);
    if let Some(epoch) = db.acquire(&mut model, &PEER, NAME).unwrap() {
        assert_eq!(fs::read(dir.join("expected")).unwrap(), epoch);
        assert_eq!(model.journal_epoch(WIRE), Some(epoch));
        assert_eq!(
            model
                .append_journal(NAME, 1_700_000_000_001, 1, &Data::Boolean(false))
                .unwrap(),
            4
        );
        println!("acquired saved epoch");
    } else {
        assert_eq!(model.journal_epoch(WIRE), None);
    }
}

#[test]
fn checkpoint_requires_one_complete_window_within_limits() {
    let model = reconstruct(true);
    let mut data = Vec::new();
    model
        .journal_store(WIRE)
        .unwrap()
        .write_checkpoint(&mut data)
        .unwrap();
    for cut in 0..data.len() {
        assert!(LogStore::read_checkpoint(&data[..cut], limits()).is_err());
    }
    let mut bad = data.clone();
    bad[8] = 2;
    assert!(LogStore::read_checkpoint(&bad[..], limits()).is_err());
    bad = data.clone();
    bad[35..43].fill(0xff);
    assert!(LogStore::read_checkpoint(&bad[..], limits()).is_err());
    let small = LogLimits {
        max_entries: 1,
        ..limits()
    };
    assert!(LogStore::read_checkpoint(&data[..], small).is_err());
    data.push(0);
    assert!(LogStore::read_checkpoint(&data[..], limits()).is_err());
    data.clear();
    LogStore::new(limits())
        .unwrap()
        .write_checkpoint(&mut data)
        .unwrap();
    let mut empty = LogStore::read_checkpoint(&data[..], limits()).unwrap();
    assert_eq!(empty.entries().len(), 0);
    assert_eq!(empty.append(1, 0, &[0x83, 1, 0]).unwrap(), 1);
}

#[test]
fn clean_restart_and_competing_restores() {
    if let Some(dir) = env::var_os("OPENIEC_JOURNAL_HANDOFF_TEST_DIR") {
        worker(
            &env::var("OPENIEC_JOURNAL_HANDOFF_TEST_ACTION").unwrap(),
            Path::new(&dir),
        );
        return;
    }
    let dir = env::temp_dir().join(format!(
        "openiec-journal-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir(&dir).unwrap();
    let spawn = |action| {
        Command::new(env::current_exe().unwrap())
            .args([
                "--exact",
                "clean_restart_and_competing_restores",
                "--nocapture",
            ])
            .env("OPENIEC_JOURNAL_HANDOFF_TEST_DIR", &dir)
            .env("OPENIEC_JOURNAL_HANDOFF_TEST_ACTION", action)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap()
    };
    assert!(spawn("release").wait().unwrap().success());
    let mut db = JournalHandoffStore::open(&dir.join("authority.db")).unwrap();
    assert_eq!(
        db.acquire(&mut reconstruct(false), &PEER, NAME).unwrap(),
        None
    );
    assert_eq!(
        db.acquire(&mut reconstruct(true), &[1; 32], NAME).unwrap(),
        None
    );
    let contenders = [spawn("acquire"), spawn("acquire")];
    let mut successes = 0;
    for contender in contenders {
        let result = contender.wait_with_output().unwrap();
        assert!(result.status.success());
        successes += usize::from(
            String::from_utf8(result.stdout)
                .unwrap()
                .contains("acquired saved epoch"),
        );
    }
    assert_eq!(successes, 1);
    assert_eq!(
        db.acquire(&mut reconstruct(true), &PEER, NAME).unwrap(),
        None
    );
    drop(db);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn guarded_restore_rejects_replayed_files_even_with_an_identical_pending_epoch() {
    let dir = env::temp_dir().join(format!(
        "openiec-guard-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir(&dir).unwrap();
    let local = dir.join("tickets.db");
    let guard = dir.join("guard.db");
    let saved = dir.join("journal.bin");
    let backup = dir.join("tickets-copy.db");
    let second = dir.join("tickets-current.db");
    assert!(JournalHandoffStore::open_guarded(&local, &guard).is_err());
    JournalHandoffStore::create_guard(&guard).unwrap();
    assert!(JournalHandoffStore::create_guard(&guard).is_err());
    assert!(JournalHandoffStore::open_guarded(&guard, &guard).is_err());
    let open = || JournalHandoffStore::open_guarded(&local, &guard).unwrap();
    let mut model = reconstruct(true);
    let epoch = model.activate_journal_epoch(WIRE).unwrap();
    model
        .journal_store(WIRE)
        .unwrap()
        .write_checkpoint(fs::File::create(&saved).unwrap())
        .unwrap();
    let reload =
        || install(LogStore::read_checkpoint(fs::File::open(&saved).unwrap(), limits()).unwrap());
    assert!(open().release(&mut model, &PEER, NAME).unwrap());
    assert!(JournalHandoffStore::open(&local).is_err());
    fs::copy(&local, &backup).unwrap();
    let mut current = reload();
    assert_eq!(
        open().acquire(&mut current, &PEER, NAME).unwrap(),
        Some(epoch)
    );
    fs::copy(&backup, &local).unwrap();
    let mut rolled_back = reload();
    assert_eq!(open().acquire(&mut rolled_back, &PEER, NAME).unwrap(), None);
    assert_eq!(rolled_back.journal_epoch(WIRE), None);
    // Same source, epoch, retained records and digest, but a distinct handoff.
    assert!(open().release(&mut current, &PEER, NAME).unwrap());
    fs::copy(&local, &second).unwrap();
    fs::copy(&backup, &local).unwrap();
    assert_eq!(open().acquire(&mut rolled_back, &PEER, NAME).unwrap(), None);
    fs::copy(&second, &local).unwrap();
    assert_eq!(
        open().acquire(&mut rolled_back, &PEER, NAME).unwrap(),
        Some(epoch)
    );
    let old_window = fs::read(&saved).unwrap();
    rolled_back
        .append_journal(NAME, 1_700_000_000_001, 0, &Data::Boolean(false))
        .unwrap();
    rolled_back
        .journal_store(WIRE)
        .unwrap()
        .write_checkpoint(fs::File::create(&saved).unwrap())
        .unwrap();
    let current_window = fs::read(&saved).unwrap();
    assert_ne!(current_window, old_window);
    assert!(open().release(&mut rolled_back, &PEER, NAME).unwrap());
    fs::copy(&local, &second).unwrap();
    fs::write(&saved, old_window).unwrap();
    fs::copy(&backup, &local).unwrap();
    assert_eq!(open().acquire(&mut reload(), &PEER, NAME).unwrap(), None);
    fs::copy(&second, &local).unwrap();
    assert_eq!(open().acquire(&mut reload(), &PEER, NAME).unwrap(), None);
    fs::write(&saved, current_window).unwrap();
    assert_eq!(
        open().acquire(&mut reload(), &PEER, NAME).unwrap(),
        Some(epoch)
    );
    fs::remove_dir_all(dir).unwrap();
}
