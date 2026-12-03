//! Actual qualified capture on both sides of the original native graph transaction.
use super::*;
fn inspect(region: OpenIec61850ArenaBrcbHistoryRef) -> OpenIec61850ArenaBrcbHistoryInfo {
    let mut info = OpenIec61850ArenaBrcbHistoryInfo::default();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_brcb_history_inspect(region, &raw mut info) }),
        0
    );
    info
}

pub(super) struct Epoch {
    _memory: Vec<u128>,
    scratch: Vec<u128>,
    scratch_length: usize,
    pub target: OpenIec61850ArenaBrcbHistoryReconfiguration,
    original: OpenIec61850ArenaBrcbRecordInfo,
}
impl Epoch {
    pub fn new(
        report: &mut Report,
        runtime: &mut Runtime,
        id: OpenIec61850ArenaNamedListIdentity,
    ) -> Self {
        let config = OpenIec61850ArenaBrcbHistoryConfig {
            maximum_records: 4,
            maximum_record_bytes: 4096,
            seed: 11,
            encoding: OpenIec61850ArenaReportProducerLimits {
                class_: 2,
                maximum_members: 4,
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
        let mut memory = poisoned(layout.bytes);
        let region = OpenIec61850ArenaBrcbHistoryRef {
            arena: memory.as_mut_ptr().cast(),
            length: layout.bytes,
        };
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_brcb_history_init(region, config) }),
            0
        );
        let config = OpenIec61850ArenaCandidateReportConfig {
            maximum_reports: 1,
            maximum_members: 4,
            maximum_value_bytes: 1024,
            maximum_packet_bytes: 4096,
            maximum_data_set_members: 4,
            maximum_fields: 32,
            maximum_depth: 16,
            maximum_nodes: 1024,
            maximum_work: 4096,
            allow_branch_structure: 0,
        };
        let mut layout = OpenIec61850ArenaReportOutboxLayout::default();
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_snapshot_reports_layout(config, &raw mut layout)
            }),
            0
        );
        let mut scratch = poisoned(layout.bytes);
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_snapshot_reports_init(
                    scratch.as_mut_ptr().cast(),
                    layout.bytes,
                    config,
                )
            }),
            0
        );
        let mut result = Self {
            _memory: memory,
            scratch,
            scratch_length: layout.bytes,
            target: OpenIec61850ArenaBrcbHistoryReconfiguration {
                report_index: 0,
                history: region,
            },
            original: OpenIec61850ArenaBrcbRecordInfo::default(),
        };
        result.capture(report, runtime, id, 0);
        result.original = result.record(0);
        assert_eq!(
            (
                result.original.qualified,
                result.original.model_generation,
                result.original.configuration_revision
            ),
            (1, 1, 12)
        );
        result
    }
    pub fn descriptor(&self) -> OpenIec61850ArenaBrcbHistoryReconfigurations {
        OpenIec61850ArenaBrcbHistoryReconfigurations {
            targets: &raw const self.target,
            count: 1,
        }
    }
    fn record(&self, index: usize) -> OpenIec61850ArenaBrcbRecordInfo {
        let mut info = OpenIec61850ArenaBrcbRecordInfo::default();
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_brcb_history_record_info(
                    self.target.history,
                    index,
                    &raw mut info,
                )
            }),
            0
        );
        info
    }
    pub fn unchanged(&self) {
        let record = self.record(0);
        assert_eq!(
            (
                record.entry_id,
                record.time,
                record.encoded_bytes,
                record.model_generation,
                identity(record.data_set),
                record.configuration_revision
            ),
            (
                self.original.entry_id,
                self.original.time,
                self.original.encoded_bytes,
                1,
                identity(self.original.data_set),
                12
            )
        );
        let info = inspect(self.target.history);
        assert_eq!(
            (info.records, info.lost, info.enabled, info.next_entry_id),
            (1, 0, 0, 12u64.to_be_bytes())
        );
    }
    fn capture(
        &mut self,
        report: &mut Report,
        runtime: &mut Runtime,
        id: OpenIec61850ArenaNamedListIdentity,
        now: u64,
    ) {
        let owner = OpenIec61850ArenaServerRcbAssociation {
            id: 17,
            generation: 3,
        };
        let commands = [
            OpenIec61850ArenaServerRcbCommand { kind: 2, value: 1 },
            OpenIec61850ArenaServerRcbCommand { kind: 3, value: 1 },
        ];
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_rcb_control(
                    report.memory.as_mut_ptr().cast(),
                    report.length,
                    owner,
                    now,
                    commands.as_ptr(),
                    commands.len(),
                )
            }),
            0
        );
        let mut result = OpenIec61850ArenaBrcbCapture::default();
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_rcb_capture_named_history(
                    report.memory.as_mut_ptr().cast(),
                    report.length,
                    owner,
                    now,
                    self.target.history,
                    OpenIec61850ArenaBrcbCapturePlan {
                        model: runtime.model.as_mut_ptr().cast(),
                        model_length: runtime.model_length,
                        workspace: self.scratch.as_mut_ptr().cast(),
                        workspace_length: self.scratch_length,
                        members: ptr::null(),
                        count: 0,
                        time: [0, 0, 0, u8::try_from(now + 1).unwrap(), 0, 0],
                    },
                    id,
                    &raw mut result,
                )
            }),
            0
        );
        assert_eq!(result.kind, 1);
        let disable = OpenIec61850ArenaServerRcbCommand { kind: 2, value: 0 };
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_rcb_control(
                    report.memory.as_mut_ptr().cast(),
                    report.length,
                    owner,
                    now,
                    &raw const disable,
                    1,
                )
            }),
            0
        );
    }
    pub fn next(
        &mut self,
        report: &mut Report,
        runtime: &mut Runtime,
        id: OpenIec61850ArenaNamedListIdentity,
    ) {
        self.unchanged();
        self.capture(report, runtime, id, 2);
        let first = self.record(0);
        let second = self.record(1);
        assert_eq!(
            (first.model_generation, first.configuration_revision),
            (1, 12)
        );
        assert_eq!(
            (
                second.qualified,
                second.model_generation,
                second.configuration_revision
            ),
            (1, 2, 42)
        );
        assert_eq!(identity(second.data_set), identity(id));
        assert_eq!(
            (first.entry_id, second.entry_id),
            (11u64.to_be_bytes(), 12u64.to_be_bytes())
        );
        assert_eq!(
            (first.time, second.time),
            ([0, 0, 0, 1, 0, 0], [0, 0, 0, 3, 0, 0])
        );
        assert_eq!(inspect(self.target.history).lost, 0);
    }
    pub fn clear(&mut self) {
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_snapshot_reports_deinit(
                    self.scratch.as_mut_ptr().cast(),
                    self.scratch_length,
                )
            }),
            0
        );
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_brcb_history_deinit(self.target.history) }),
            0
        );
    }
    pub fn replay(&mut self, report: &mut Report) {
        use crate::server_arena::rcb_api::brcb_history_api::exchange_history_at;
        use openiec61850_mms::{
            caller_ied::report::{CallerIedReport, ReportClass},
            variable_access::{
                BorrowedAccessResult, decode_write_response_borrowed,
                information_report::decode_information_report_borrowed,
            },
        };
        let mut state = OpenIec61850ArenaServerRcbState::default();
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_rcb_state(
                    report.memory.as_mut_ptr().cast(),
                    report.length,
                    &raw mut state,
                )
            }),
            0
        );
        for index in 0..2 {
            let (mut connection, length) = arena();
            let server = connection.as_mut_ptr().cast();
            let (mut lower, mut upper) = (Storage::new(), Upper::new());
            let mut peer = client(&mut lower, &mut upper, true);
            let mut driver = driver();
            connect_server(server, length, &mut driver, &mut peer, true);
            let owner = OpenIec61850ArenaServerRcbAssociation {
                id: 17,
                generation: 3 + index,
            };
            let now = 4 + index;
            let names = [
                ObjectName::DomainSpecific {
                    domain_id: b"GRID",
                    item_id: b"LLN0$BR$b$ResvTms",
                },
                ObjectName::DomainSpecific {
                    domain_id: b"GRID",
                    item_id: b"LLN0$BR$b$RptEna",
                },
            ];
            let mut packet = [0; 512];
            let size = encode_write_request_into(
                7,
                BorrowedWriteRequest {
                    variables:
                        openiec61850_mms::variable_access::BorrowedVariableAccess::ListOfVariables(
                            BorrowedVariables::from_names(&names),
                        ),
                    values: BorrowedDataValues::from_slice(&[
                        BorrowedData::Integer(60),
                        BorrowedData::Boolean(true),
                    ]),
                },
                &mut packet,
            )
            .unwrap();
            let response = exchange_history_at(
                server,
                length,
                report.memory.as_mut_ptr().cast(),
                report.length,
                self.target.history,
                &mut driver,
                &mut peer,
                &packet[..size],
                owner,
                b"epoch-reader",
                now,
            );
            assert_eq!(
                decode_write_response_borrowed(&response)
                    .unwrap()
                    .1
                    .iter()
                    .collect::<Vec<_>>(),
                vec![openiec61850_mms::variable_access::WriteResult::Success; 2]
            );
            let mut delivered = OpenIec61850ArenaBrcbDelivery::default();
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_server_queue_brcb_history(
                        server,
                        length,
                        now,
                        self.target.history,
                        owner,
                        u16::from_be_bytes(state.options),
                        &raw mut delivered,
                    )
                }),
                0
            );
            assert_eq!(delivered.present, 1);
            assert_eq!(delivered.entry_id, (11 + index).to_be_bytes());
            let mut wire = drain_server_at(server, length, &mut driver, now);
            let BorrowedMmsEvent::Data(bytes) = crate::event(&mut peer, &mut wire) else {
                panic!("retained report")
            };
            let decoded = CallerIedReport::decode(
                decode_information_report_borrowed(bytes, openiec61850_mms::variable_access::information_report::InformationReportLimits::default()).unwrap(),
                ReportClass::Buffered,
                state.members,
            )
            .unwrap();
            assert_eq!(
                decoded.report_id,
                if index == 0 { "buffered" } else { "published" }
            );
            assert_eq!(
                decoded.member_count,
                if index == 0 { 1 } else { state.members }
            );
            assert_eq!(decoded.entry_id, Some((11 + index).to_be_bytes()));
            let values: Vec<_> = decoded.members().map(|m| m.value).collect();
            assert_eq!(
                values[0],
                BorrowedAccessResult::Success(BorrowedData::Boolean(index == 1))
            );
            if index == 1 {
                assert_eq!(
                    values[2],
                    BorrowedAccessResult::Success(BorrowedData::Integer(3))
                );
            }
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_server_rcb_history_disconnect(
                        report.memory.as_mut_ptr().cast(),
                        report.length,
                        self.target.history,
                        span(b"epoch-reader"),
                        owner,
                        now,
                    )
                }),
                0
            );
            assert_eq!(
                no_alloc(|| unsafe { openiec61850_arena_server_deinit(server, length) }),
                0
            );
        }
        assert_eq!(
            (
                inspect(self.target.history).records,
                inspect(self.target.history).lost
            ),
            (2, 0)
        );
    }
}
