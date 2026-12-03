//! Public FileStore, generated factory and host persistence acceptance.
#![cfg(all(feature = "sqlite-files", any(windows, unix)))]

use openiec61850_server::files::{
    FileBytes, FileFailure, FilePath, FileService, FileServiceLimits, FileStore, SqliteFileStore,
};
use std::{
    fs,
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};

struct Directory(PathBuf);
impl Directory {
    fn new() -> Self {
        let id = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!("openiec-files-{}-{id}", std::process::id()));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn namespace_quotas_contention_and_reopen() {
    let dir = Directory::new();
    let db = dir.0.join("service.db");
    let host = dir.0.join("private");
    fs::write(&host, b"host").unwrap();
    let mut store = SqliteFileStore::open(&db, 3, 8).unwrap();
    let mut peer = SqliteFileStore::open(&db, 3, 8).unwrap();
    let key = |s| FilePath::new(s).unwrap();
    let data = |s: &[u8]| FileBytes::from(s);
    assert!(FilePath::new("../private").is_err());
    assert_eq!(
        store.snapshot(&key("private"), 16),
        Err(FileFailure::Missing)
    );
    let a = key("a/1");
    let b = key("a/2");
    let z = key("private");
    store.commit(&a, data(b"abc"), false).unwrap();
    let snapshot = peer.snapshot(&a, 3).unwrap();
    assert_eq!(peer.snapshot(&a, 2), Err(FileFailure::Resource));
    peer.commit(&b, data(b"12345"), false).unwrap();
    assert_eq!(
        store.commit(&a, data(b"abcd"), true),
        Err(FileFailure::Resource)
    );
    assert_eq!(store.commit(&a, data(b""), false), Err(FileFailure::Exists));
    store.commit(&a, data(b"x"), true).unwrap();
    assert_eq!(&*snapshot, b"abc");
    assert_eq!(store.rename(&a, &b), Err(FileFailure::Exists));
    assert_eq!(&*peer.snapshot(&a, 1).unwrap(), b"x");
    store.commit(&z, data(b""), false).unwrap();
    assert_eq!(
        store.commit(&key("extra"), data(b""), false),
        Err(FileFailure::Resource)
    );
    for (marker, limit, expected) in [
        (None, 1, vec!["a/1"]),
        (Some("a/1"), 8, vec!["a/2"]),
        (Some("z"), 8, vec![]),
        (None, 0, vec![]),
    ] {
        let rows = store.directory("a/", marker, limit).unwrap();
        assert_eq!(
            rows.iter().map(|m| m.name.as_str()).collect::<Vec<_>>(),
            expected
        );
    }
    let mut locker = rusqlite::Connection::open(&db).unwrap();
    let lock = locker
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .unwrap();
    assert_eq!(store.delete(&a), Err(FileFailure::Resource));
    drop(lock);
    peer.delete(&b).unwrap();
    store.rename(&a, &b).unwrap();
    assert_eq!(peer.snapshot(&a, 8), Err(FileFailure::Missing));
    drop((peer, store, locker));
    assert!(matches!(
        SqliteFileStore::open(&db, 4, 8),
        Err(FileFailure::Invalid)
    ));
    let store = SqliteFileStore::open(&db, 3, 8).unwrap();
    assert_eq!(&*store.snapshot(&b, 1).unwrap(), b"x");
    assert_eq!(fs::read(host).unwrap(), b"host");
}

#[test]
#[ignore = "requires the built public C library in OPENIEC_FILE_FACTORY_LIBRARY and gcc"]
fn generated_factory_external_consumer() {
    use openiec61850_scl::generator::{GeneratorLimits, Language};
    use openiec61850_server::fixed_model::{FixedMmsModel, FixedModelLimits};
    use std::{path::Path, process::Command};
    let dir = Directory::new();
    let store = SqliteFileStore::open(&dir.0.join("service.db"), 4, 64).unwrap();
    let mut model =
        FixedMmsModel::new_variables(b"v", b"m", b"1", vec![], FixedModelLimits::default())
            .unwrap();
    model
        .set_file_service(FileService::new(Box::new(store), FileServiceLimits::default()).unwrap());
    fs::write(
        dir.0.join("model.c"),
        model
            .generate_static_model_source(Language::C, GeneratorLimits::default())
            .unwrap(),
    )
    .unwrap();
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let library =
        std::path::absolute(std::env::var_os("OPENIEC_FILE_FACTORY_LIBRARY").unwrap()).unwrap();
    let bin = dir.0.join(if cfg!(windows) {
        "consumer.exe"
    } else {
        "consumer"
    });
    let compiler = Command::new("gcc")
        .arg("-std=c11")
        .arg("-I")
        .arg(&dir.0)
        .arg("-I")
        .arg(root.join("crates/openiec61850-ffi/include"))
        .arg(root.join("tests/interop/static_file_store_consumer.c"))
        .arg(&library)
        .arg("-o")
        .arg(&bin)
        .output()
        .unwrap();
    assert!(
        compiler.status.success(),
        "{}",
        String::from_utf8_lossy(&compiler.stderr)
    );
    let loader = if cfg!(windows) {
        "PATH"
    } else {
        "LD_LIBRARY_PATH"
    };
    let search = std::env::join_paths(std::iter::once(library.parent().unwrap().to_owned()).chain(
        std::env::split_paths(&std::env::var_os(loader).unwrap_or_default()),
    ))
    .unwrap();
    assert!(
        Command::new(bin)
            .env(loader, search)
            .status()
            .unwrap()
            .success()
    );
}

#[test]
fn mms_open_retains_one_snapshot_across_external_replacement() {
    use openiec61850_mms::file_service as wire;
    use openiec61850_server::report_control::AssociationId;

    let dir = Directory::new();
    let path = dir.0.join("service.db");
    let mut writer = SqliteFileStore::open(&path, 3, 32).unwrap();
    let name = FilePath::new("status").unwrap();
    writer
        .commit(&name, FileBytes::from(&b"old"[..]), false)
        .unwrap();
    let reader = SqliteFileStore::open(&path, 3, 32).unwrap();
    let mut service = FileService::new(Box::new(reader), FileServiceLimits::default()).unwrap();
    let owner = AssociationId(1);
    let mut request = Vec::new();
    wire::encode_file_open_request(
        1,
        &wire::FileName {
            components: vec![b"status"],
        },
        0,
        wire::FileLimits::default(),
        &mut request,
    )
    .unwrap();
    let reply = service.dispatch(&request, owner, |_, _| true).unwrap();
    let handle = wire::decode_file_open_response(&reply).unwrap().1.frsm_id;
    writer
        .commit(&name, FileBytes::from(&b"new"[..]), true)
        .unwrap();
    request.clear();
    wire::encode_file_read_request(2, handle, &mut request);
    let reply = service.dispatch(&request, owner, |_, _| true).unwrap();
    assert_eq!(
        wire::decode_file_read_response(&reply, wire::FileLimits::default())
            .unwrap()
            .1
            .data,
        b"old"
    );
    assert_eq!(&*writer.snapshot(&name, 3).unwrap(), b"new");
}
