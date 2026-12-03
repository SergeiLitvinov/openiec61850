//! Local mutation/owner cleanup after an actual transport failure with retained output.
use super::*;
use crate::connection_set::{ConnectionClosed, MmsServerConnections, ServerPoll};
use crate::files::{
    FileBytes, FileFailure, FileMetadata, FilePath, FileService, FileServiceLimits, FileStore,
    MemoryFileStore,
};
use crate::report_control::AssociationId;
use core::num::NonZeroUsize;
use openiec61850_mms::file_service::{self as wire, FileLimits, FileName};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

struct FailingPipe {
    inner: Pipe,
    fail: Rc<Cell<u8>>,
    calls: Rc<Cell<usize>>,
}
impl ByteStream for FailingPipe {
    type Error = std::io::Error;
    fn peer_metadata(&self) -> PeerMetadata {
        self.inner.peer_metadata()
    }
    fn receive(&mut self, bytes: &mut [u8]) -> Result<ReceiveStatus, Self::Error> {
        Ok(self.inner.receive(bytes).unwrap())
    }
    fn transmit(&mut self, bytes: &[u8]) -> Result<TransmitStatus, Self::Error> {
        self.calls.set(self.calls.get() + 1);
        if self.fail.get() == 1 {
            return Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe));
        }
        if self.fail.get() == 2 {
            return Ok(TransmitStatus::Data(0));
        }
        Ok(self.inner.transmit(bytes).unwrap())
    }
    fn shutdown_write(&mut self) -> Result<(), Self::Error> {
        Ok(())
    }
}
struct ObservedStore {
    inner: MemoryFileStore,
    mutations: Arc<AtomicUsize>,
}
impl FileStore for ObservedStore {
    fn snapshot(&self, name: &FilePath, maximum: usize) -> Result<FileBytes, FileFailure> {
        self.inner.snapshot(name, maximum)
    }
    fn commit(
        &mut self,
        name: &FilePath,
        bytes: FileBytes,
        replace: bool,
    ) -> Result<(), FileFailure> {
        self.inner.commit(name, bytes, replace)
    }
    fn delete(&mut self, name: &FilePath) -> Result<(), FileFailure> {
        self.mutations.fetch_add(1, Ordering::SeqCst);
        self.inner.delete(name)
    }
    fn rename(&mut self, old: &FilePath, new: &FilePath) -> Result<(), FileFailure> {
        self.mutations.fetch_add(1, Ordering::SeqCst);
        self.inner.rename(old, new)
    }
    fn directory(
        &self,
        prefix: &str,
        after: Option<&str>,
        maximum: usize,
    ) -> Result<Vec<FileMetadata>, FileFailure> {
        self.inner.directory(prefix, after, maximum)
    }
}
fn open(model: &mut FixedMmsModel, owner: AssociationId, name: &[u8]) -> Vec<u8> {
    let mut request = Vec::new();
    wire::encode_file_open_request(
        10,
        &FileName {
            components: vec![name],
        },
        0,
        FileLimits::default(),
        &mut request,
    )
    .unwrap();
    model.dispatch_association(&request, owner).unwrap()
}

#[test]
fn retained_delete_reply_terminal_paths_commit_once_and_release_only_failed_owner() {
    for fault in 1..=3 {
        mutation_reply_terminal(fault, false);
    }
}

#[test]
fn retained_rename_reply_terminal_paths_commit_once_and_release_only_failed_owner() {
    for fault in 1..=3 {
        mutation_reply_terminal(fault, true);
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "One original queue-refused mutation must be followed through transport failure, owner cleanup and survivor readback"
)]
fn mutation_reply_terminal(fault: u8, rename: bool) {
    let (_client, server, _) = pair();
    let (connection, mut model) = server.into_parts();
    let (inner, runner) = connection.into_parts();
    let drops = inner.drops.clone();
    let receives = inner.receive_calls.clone();
    let fail = Rc::new(Cell::new(0));
    let calls = Rc::new(Cell::new(0));
    let mut connections = MmsServerConnections::new(NonZeroUsize::new(1).unwrap());
    let id = connections
        .insert(
            MmsConnection::new(
                FailingPipe {
                    inner,
                    fail: fail.clone(),
                    calls: calls.clone(),
                },
                runner,
            ),
            90,
        )
        .unwrap();
    connections
        .poll_unsecured(&mut model, context(), 1)
        .unwrap();
    let owner = id.association_id();
    let other = AssociationId(99);
    let mutations = Arc::new(AtomicUsize::new(0));
    let mut store = MemoryFileStore::new(2, 16).unwrap();
    for name in ["delete.bin", "keep.bin"] {
        store
            .commit(&FilePath::new(name).unwrap(), Arc::from([0x55; 8]), false)
            .unwrap();
    }
    model.set_file_service(
        FileService::new(
            alloc::boxed::Box::new(ObservedStore {
                inner: store,
                mutations: mutations.clone(),
            }),
            FileServiceLimits {
                snapshot_bytes: 16,
                file_bytes: 8,
                chunk_bytes: 8,
                ..FileServiceLimits::default()
            },
        )
        .unwrap(),
    );
    wire::decode_file_open_response(&open(&mut model, owner, b"delete.bin")).unwrap();
    let survivor = wire::decode_file_open_response(&open(&mut model, other, b"keep.bin"))
        .unwrap()
        .1
        .frsm_id;
    assert!(
        wire::decode_file_open_response(&open(&mut model, AssociationId(100), b"keep.bin"))
            .is_err()
    );
    let runner = connections.connection_mut(id).unwrap().runner_mut();
    while runner.queue_data::<std::io::Error>(&[0xa1, 0]).is_ok() {}
    let mut request = Vec::new();
    let old = FileName {
        components: vec![b"delete.bin"],
    };
    if rename {
        wire::encode_file_rename_request(
            7,
            &old,
            &FileName {
                components: vec![b"renamed.bin"],
            },
            FileLimits::default(),
            &mut request,
        )
        .unwrap();
    } else {
        wire::encode_file_delete_request(7, &old, FileLimits::default(), &mut request).unwrap();
    }
    let mut handler = super::super::AssociationFixedHandler {
        model: &mut model,
        association: owner,
    };
    assert!(
        runner
            .dispatch_confirmed_pdu::<std::io::Error, _>(&request, &mut handler)
            .is_err()
    );
    let saved = runner.prepared_server_output().unwrap().to_vec();
    let reply_id = if rename {
        wire::decode_file_rename_response(&saved)
    } else {
        wire::decode_file_delete_response(&saved)
    };
    assert_eq!(reply_id.unwrap(), 7);
    assert_eq!(mutations.load(Ordering::SeqCst), 1);
    if fault == 3 {
        assert!(connections.set_deadline(id, 1));
    } else {
        fail.set(fault);
    }
    let before_reads = receives.get();
    let before_calls = calls.get();
    let closed = connections
        .poll_unsecured(&mut model, context(), 1)
        .unwrap();
    let ServerPoll::Closed {
        id: closed_id,
        reason,
    } = closed
    else {
        panic!("terminal peer removed");
    };
    assert_eq!(closed_id, id);
    match (fault, reason) {
        (
            1,
            ConnectionClosed::Failed(crate::fixed_connection::FixedConnectionError::Connection(
                openiec61850_mms::connection::MmsConnectionError::Framing(
                    openiec61850_osi::TpktStreamError::Transport(error),
                ),
            )),
        ) => {
            assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe);
        }
        (
            2,
            ConnectionClosed::Failed(crate::fixed_connection::FixedConnectionError::Connection(
                openiec61850_mms::connection::MmsConnectionError::Framing(
                    openiec61850_osi::TpktStreamError::TransportContractViolation,
                ),
            )),
        )
        | (3, ConnectionClosed::DeadlineElapsed) => {}
        _ => panic!("original terminal reason"),
    }
    let expected_calls = before_calls + usize::from(fault != 3);
    assert_eq!(calls.get(), expected_calls);
    assert_eq!(receives.get(), before_reads);
    assert_eq!(drops.get(), 1);
    assert!(connections.is_empty());
    assert!(connections.connection_mut(id).is_none());
    for _ in 0..3 {
        connections
            .poll_unsecured(&mut model, context(), 1)
            .unwrap();
    }
    assert_eq!(calls.get(), expected_calls);
    assert_eq!(mutations.load(Ordering::SeqCst), 1);
    assert!(wire::decode_file_open_response(&open(&mut model, owner, b"delete.bin")).is_err());
    if rename {
        let renamed = open(&mut model, owner, b"renamed.bin");
        let handle = wire::decode_file_open_response(&renamed).unwrap().1.frsm_id;
        request.clear();
        wire::encode_file_read_request(11, handle, &mut request);
        let response = model.dispatch_association(&request, owner).unwrap();
        assert_eq!(
            wire::decode_file_read_response(&response, FileLimits::default())
                .unwrap()
                .1
                .data,
            &[0x55; 8]
        );
        request.clear();
        wire::encode_file_close_request(12, handle, &mut request);
        let response = model.dispatch_association(&request, owner).unwrap();
        assert_eq!(wire::decode_file_close_response(&response).unwrap(), 12);
    }
    wire::decode_file_open_response(&open(&mut model, AssociationId(100), b"keep.bin")).unwrap();
    assert!(
        wire::decode_file_open_response(&open(&mut model, AssociationId(101), b"keep.bin"))
            .is_err()
    );
    request.clear();
    wire::encode_file_read_request(11, survivor, &mut request);
    let response = model.dispatch_association(&request, other).unwrap();
    let (_, result) = wire::decode_file_read_response(&response, FileLimits::default()).unwrap();
    assert_eq!(result.data, &[0x55; 8]);
    assert!(!result.more_follows);
}
