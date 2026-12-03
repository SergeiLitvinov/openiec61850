//! Original fixed-engineering BRCB history, independent local capture and peer resume.
use super::*;
pub(super) struct History {
    _memory: Vec<u128>,
    pub region: OpenIec61850ArenaBrcbHistoryRef,
    buffering: bool,
    captured: usize,
    delivered: usize,
    pub connection_delivered: usize,
    pub identity: Option<OpenIec61850ArenaNamedListIdentity>,
    pub previous_identity: Option<OpenIec61850ArenaNamedListIdentity>,
}
impl History {
    pub fn new() -> Self {
        let config = OpenIec61850ArenaBrcbHistoryConfig {
            maximum_records: 8,
            maximum_record_bytes: 4096,
            seed: 1,
            encoding: OpenIec61850ArenaReportProducerLimits {
                class_: 2,
                maximum_members: 2,
                maximum_fields: 32,
                maximum_depth: 16,
                maximum_nodes: 1024,
                maximum_value_bytes: 1024,
            },
        };
        let mut layout = OpenIec61850ArenaBrcbHistoryLayout::default();
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_brcb_history_layout(config, &raw mut layout) }),
            0
        );
        let mut memory = vec![0u128; layout.bytes.div_ceil(16)];
        let region = OpenIec61850ArenaBrcbHistoryRef {
            arena: memory.as_mut_ptr().cast(),
            length: layout.bytes,
        };
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_brcb_history_init(region, config) }),
            0
        );
        Self {
            _memory: memory,
            region,
            buffering: false,
            captured: 0,
            delivered: 0,
            connection_delivered: 0,
            identity: None,
            previous_identity: None,
        }
    }
    fn invoke(
        &mut self,
        r: &mut Router,
        delivery: &mut Delivery,
        index: usize,
        now: u64,
        out: &mut OpenIec61850ArenaBrcbCapture,
    ) -> i32 {
        let members = snapshot_members();
        let report = &mut r.reports[index];
        let plan = OpenIec61850ArenaBrcbCapturePlan {
            model: r.runtime.model.as_mut_ptr().cast(),
            model_length: r.runtime.model_length,
            workspace: delivery.snapshot.as_mut_ptr().cast(),
            workspace_length: delivery.snapshot_length,
            members: members.as_ptr(),
            count: 2,
            time: [0, 0, 0, u8::try_from(1 + self.captured).unwrap(), 0, 0],
        };
        if index == 1
            && let Some(identity) = self.identity
        {
            return no_alloc(|| unsafe {
                openiec61850_arena_server_rcb_capture_buffered_named_history(
                    report.arena.as_mut_ptr().cast(),
                    report.layout.rcb.bytes,
                    now,
                    self.region,
                    plan,
                    identity,
                    out,
                )
            });
        }
        no_alloc(|| unsafe {
            openiec61850_arena_server_rcb_capture_buffered_history(
                report.arena.as_mut_ptr().cast(),
                report.layout.rcb.bytes,
                now,
                self.region,
                plan,
                out,
            )
        })
    }
    pub fn probe(&mut self, r: &mut Router, delivery: &mut Delivery) {
        let mut result = OpenIec61850ArenaBrcbCapture {
            kind: 999,
            reason: 998,
            entry_id: [0xa5; 8],
        };
        assert_eq!(
            self.invoke(r, delivery, 1, 0, &mut result),
            OPENIEC61850_STATUS_INVALID_STATE
        );
        assert_eq!(
            (result.kind, result.reason, result.entry_id),
            (999, 998, [0xa5; 8])
        );
        assert_eq!(
            self.invoke(r, delivery, 0, 0, &mut result),
            OPENIEC61850_STATUS_INVALID_ARGUMENT
        );
        assert_eq!(
            (result.kind, result.reason, result.entry_id),
            (999, 998, [0xa5; 8])
        );
        let info = self.inspect();
        assert_eq!(
            (info.records, info.lost, info.next_entry_id),
            (0, 0, 1u64.to_be_bytes())
        );
    }
    fn inspect(&mut self) -> OpenIec61850ArenaBrcbHistoryInfo {
        let mut info = OpenIec61850ArenaBrcbHistoryInfo::default();
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_brcb_history_inspect(self.region, &raw mut info)
            }),
            0
        );
        info
    }
    pub fn capture(&mut self, r: &mut Router, delivery: &mut Delivery, now: u64) {
        let report = &mut r.reports[1];
        let mut state = OpenIec61850ArenaServerRcbState::default();
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_rcb_state(
                    report.arena.as_mut_ptr().cast(),
                    report.layout.rcb.bytes,
                    &raw mut state,
                )
            }),
            0
        );
        if !self.buffering && state.enabled != 0 {
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_server_rcb_set_buffering(
                        report.arena.as_mut_ptr().cast(),
                        report.layout.rcb.bytes,
                        1,
                        now,
                    )
                }),
                0
            );
            self.buffering = true;
        }
        if !self.buffering || state.pending_members == 0 {
            return;
        }
        let mut result = OpenIec61850ArenaBrcbCapture::default();
        assert_eq!(self.invoke(r, delivery, 1, now, &mut result), 0);
        if result.kind != 0 {
            assert_eq!(
                (result.kind, result.reason, result.entry_id),
                (2, 0x10, (1 + self.captured as u64).to_be_bytes())
            );
            self.captured += 1;
        }
    }
    pub fn deliver(
        &mut self,
        r: &mut Router,
        server: *mut c_void,
        length: usize,
        association: OpenIec61850ArenaServerRcbAssociation,
        now: u64,
        generation: u64,
    ) {
        if self.inspect().enabled == 0 || generation == 1 && self.connection_delivered >= 1 {
            return;
        }
        let report = &mut r.reports[1];
        let mut state = OpenIec61850ArenaServerRcbState::default();
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_rcb_state(
                    report.arena.as_mut_ptr().cast(),
                    report.layout.rcb.bytes,
                    &raw mut state,
                )
            }),
            0
        );
        let mut result = OpenIec61850ArenaBrcbDelivery::default();
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_queue_brcb_history(
                    server,
                    length,
                    now,
                    self.region,
                    association,
                    u16::from_be_bytes(state.options),
                    &raw mut result,
                )
            }),
            0
        );
        if result.present != 0 {
            assert_eq!(result.entry_id, (1 + self.delivered as u64).to_be_bytes());
            self.delivered += 1;
            self.connection_delivered += 1;
        }
    }
    pub fn disconnect(
        &mut self,
        report: &mut Report,
        association: OpenIec61850ArenaServerRcbAssociation,
        now: u64,
    ) {
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_rcb_history_disconnect(
                    report.arena.as_mut_ptr().cast(),
                    report.layout.rcb.bytes,
                    self.region,
                    span(b"settings-reader"),
                    association,
                    now,
                )
            }),
            0
        );
    }
    pub fn finish(&mut self, r: &mut Router, now: u64) {
        assert_eq!(
            (self.captured, self.delivered, self.connection_delivered),
            (4, 4, 3)
        );
        let info = self.inspect();
        assert_eq!(
            (info.records, info.lost, info.enabled, info.next_entry_id),
            (4, 0, 0, 5u64.to_be_bytes())
        );
        for index in 0..4 {
            let mut record = OpenIec61850ArenaBrcbRecordInfo::default();
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_brcb_history_record_info(self.region, index, &raw mut record)
                }),
                0
            );
            assert_eq!(record.entry_id, (1 + index as u64).to_be_bytes());
            assert_eq!(
                record.time,
                [0, 0, 0, 1 + u8::try_from(index).unwrap(), 0, 0]
            );
            assert_eq!(
                (
                    record.qualified,
                    record.model_namespace,
                    record.model_generation
                ),
                if self.identity.is_some() {
                    (
                        1,
                        7001,
                        if self.previous_identity.is_some() && index >= 2 {
                            2
                        } else {
                            1
                        },
                    )
                } else {
                    (0, 0, 0)
                }
            );
            if let Some(identity) = if index < 2 {
                self.previous_identity.or(self.identity)
            } else {
                self.identity
            } {
                assert_eq!(
                    (
                        record.data_set.namespace,
                        record.data_set.slot,
                        record.data_set.generation
                    ),
                    (identity.namespace, identity.slot, identity.generation)
                );
                assert_eq!(
                    record.configuration_revision,
                    if self.previous_identity.is_some() && index >= 2 {
                        22
                    } else {
                        12
                    }
                );
            }
        }
        let report = &mut r.reports[1];
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_rcb_set_buffering(
                    report.arena.as_mut_ptr().cast(),
                    report.layout.rcb.bytes,
                    0,
                    now,
                )
            }),
            0
        );
        self.clear();
    }
    fn clear(&mut self) {
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_brcb_history_deinit(self.region) }),
            0
        );
    }
}

#[test]
fn native_legacy_background_capture_requires_buffering_and_never_fabricates_output() {
    let mut r = report::router();
    let mut delivery = Delivery::new(1);
    let mut history = History::new();
    history.probe(&mut r, &mut delivery);
    history.clear();
    delivery.clear();
    r.clear();
}
