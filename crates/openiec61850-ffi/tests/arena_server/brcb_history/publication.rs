//! Original native model publication with immutable old records and actual MMS resume.
use super::*;
use crate::server_arena::model_api::publication_api;
pub(super) struct Model {
    memory: Vec<u128>,
    length: usize,
}
impl Model {
    pub(super) fn new() -> Self {
        let (mut memory, length) = publication_api::publication();
        publication_api::stage(memory.as_mut_ptr().cast(), length, true);
        Self { memory, length }
    }
    pub(super) fn attempt(
        &mut self,
        server: *mut c_void,
        length: usize,
        history: OpenIec61850ArenaBrcbHistoryRef,
        kind: u32,
        expected: i32,
    ) {
        let source = OpenIec61850ArenaEngineeringSource {
            arena: server,
            length,
        };
        let consumer = OpenIec61850ArenaModelConsumer {
            kind,
            arena: history.arena,
            length: history.length,
        };
        let request = OpenIec61850ArenaModelPublication {
            expected_namespace: 91,
            expected_generation: 1,
            sources: &raw const source,
            source_count: 1,
            consumers: &raw const consumer,
            consumer_count: 1,
            allow_branch_structure: 0,
        };
        let before = inspect(history);
        let records = [record(history, 0), record(history, 1)];
        let mut version = OpenIec61850ArenaModelVersion {
            namespace: 99,
            generation: 99,
            ..Default::default()
        };
        if expected == 0 {
            let duplicates = [consumer, consumer];
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_model_publication_commit(
                        self.memory.as_mut_ptr().cast(),
                        self.length,
                        1,
                        OpenIec61850ArenaModelPublication {
                            consumers: duplicates.as_ptr(),
                            consumer_count: 2,
                            ..request
                        },
                        &raw mut version,
                    )
                }),
                1
            );
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_model_publication_commit(
                        self.memory.as_mut_ptr().cast(),
                        self.length,
                        1,
                        request,
                        history.arena.cast(),
                    )
                }),
                1
            );
        }
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_model_publication_commit(
                    self.memory.as_mut_ptr().cast(),
                    self.length,
                    1,
                    request,
                    &raw mut version,
                )
            }),
            expected
        );
        let after = inspect(history);
        assert_eq!(
            (
                after.records,
                after.lost,
                after.next_entry_id,
                after.enabled
            ),
            (
                before.records,
                before.lost,
                before.next_entry_id,
                before.enabled
            )
        );
        for (index, old) in records.iter().enumerate() {
            let new = record(history, index);
            assert_eq!(
                (new.entry_id, new.time, new.encoded_bytes, new.qualified),
                (old.entry_id, old.time, old.encoded_bytes, old.qualified)
            );
            assert_eq!(new.qualified, 0); // Legacy capture must never acquire a current-model proof.
            assert_eq!(
                (
                    new.model_namespace,
                    new.model_generation,
                    new.data_set.namespace
                ),
                (0, 0, 0)
            );
        }
        if expected == 0 {
            assert_eq!((version.namespace, version.generation), (91, 2));
            let mut bytes = [0; 16];
            let mut used = 99;
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_model_copy_value(
                        self.memory.as_mut_ptr().cast(),
                        self.length,
                        0,
                        bytes.as_mut_ptr(),
                        bytes.len(),
                        &raw mut used,
                    )
                }),
                0
            );
            assert_eq!(&bytes[..used], &[0x85, 1, 7]);
        } else {
            assert_eq!((version.namespace, version.generation), (99, 99));
        }
    }
    pub(super) fn clear(&mut self) {
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_model_deinit(self.memory.as_mut_ptr().cast(), self.length)
            }),
            0
        );
    }
}
fn record(h: OpenIec61850ArenaBrcbHistoryRef, index: usize) -> OpenIec61850ArenaBrcbRecordInfo {
    let mut out = OpenIec61850ArenaBrcbRecordInfo::default();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_brcb_history_record_info(h, index, &raw mut out) }),
        0
    );
    out
}
