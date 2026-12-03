//! Scoped copied C descriptor views; source owners and all event scratch stay original.
use super::*;
pub(super) struct Views {
    member_bytes: [[u8; 1024]; 2],
    streams: [OpenIec61850ArenaEventStream; 4],
    report_bindings: [OpenIec61850ArenaEventBinding; 4],
    log_bindings: [OpenIec61850ArenaEventBinding; 4],
    endpoints: [[OpenIec61850ArenaLcbJournal; 2]; 2],
    inputs: [[[OpenIec61850ArenaLcbDestinationInput; 2]; 2]; 2],
    catalogs: [[OpenIec61850ArenaLcbCatalog; 2]; 2],
    rows: [OpenIec61850ArenaIedLogs; 2],
    original: OpenIec61850ArenaIedSettingLogs,
}
impl Views {
    pub fn new(
        original: OpenIec61850ArenaIedSettingLogs,
        association: OpenIec61850ArenaServerRcbAssociation,
    ) -> Self {
        let streams: [OpenIec61850ArenaEventStream; 4] =
            unsafe { core::slice::from_raw_parts(original.reports.streams, 4) }
                .try_into()
                .unwrap();
        let report_bindings = streams.each_ref().map(|s| unsafe { *s.events.bindings });
        let rows: [OpenIec61850ArenaIedLogs; 2] =
            unsafe { core::slice::from_raw_parts(original.logs, 2) }
                .try_into()
                .unwrap();
        let mut endpoints: [[OpenIec61850ArenaLcbJournal; 2]; 2] = rows.map(|r| {
            unsafe { core::slice::from_raw_parts(r.group.endpoints, 2) }
                .try_into()
                .unwrap()
        });
        let catalogs = rows.map(|r| {
            unsafe { core::slice::from_raw_parts(r.catalogs, 2) }
                .try_into()
                .unwrap()
        });
        let inputs: [[[OpenIec61850ArenaLcbDestinationInput; 2]; 2]; 2] =
            catalogs.map(|row: [OpenIec61850ArenaLcbCatalog; 2]| {
                row.map(|c| {
                    unsafe { core::slice::from_raw_parts(c.inputs, 2) }
                        .try_into()
                        .unwrap()
                })
            });
        let log_bindings =
            core::array::from_fn(|i| unsafe { *inputs[i / 2][i % 2][0].events.bindings });
        for source in &mut endpoints {
            for e in source {
                e.endpoint.policy.association = association;
            }
        }
        Self {
            member_bytes: [[0; 1024]; 2],
            streams,
            report_bindings,
            log_bindings,
            endpoints,
            inputs,
            catalogs,
            rows,
            original,
        }
    }
    /// Build source/member positions through the library's installed SGCB map, not arithmetic.
    pub fn derive(&mut self, settings: OpenIec61850ArenaIedSettings, reversed: bool) {
        let graph = graph(&report::source_xml_with_order(reversed));
        let plan = plan(graph);
        let mut definition = ptr::null_mut();
        assert_eq!(
            unsafe { openiec61850_scl_caller_plan_data_set(plan, 0, &raw mut definition) },
            0
        );
        let mut names: [OpenIec61850ArenaListName; 2] = unsafe { core::mem::zeroed() };
        let mut selections = [span(&[]); 2];
        let mut required_bytes = 999;
        let mut required_members = 999;
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_scl_data_set_plan_members_copy(
                    definition,
                    self.member_bytes.as_mut_ptr().cast(),
                    core::mem::size_of_val(&self.member_bytes),
                    names.as_mut_ptr(),
                    selections.as_mut_ptr(),
                    2,
                    &raw mut required_bytes,
                    &raw mut required_members,
                )
            }),
            0
        );
        assert_eq!(required_members, 2);
        unsafe {
            openiec61850_scl_data_set_plan_destroy(definition);
            openiec61850_scl_caller_plan_destroy(plan);
            openiec61850_scl_engineering_destroy(graph);
        }
        for source in 0..2 {
            let endpoint = unsafe { *settings.endpoints.add(source) };
            let templates = selections.map(|selection| {
                let mut template = self.report_bindings[source * 2];
                template.member.alternate_access = selection;
                template
            });
            let mut output = templates;
            let mut used = 999;
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_scl_setting_event_map(
                        endpoint.arena,
                        endpoint.length,
                        names.as_ptr(),
                        templates.as_ptr(),
                        2,
                        2 * 2 * (source + 3),
                        output.as_mut_ptr(),
                        2,
                        &raw mut used,
                    )
                }),
                0
            );
            assert_eq!(used, 1);
            for destination in 0..2 {
                let i = source * 2 + destination;
                let mut report = output[0];
                report.member.has_reference = self.report_bindings[i].member.has_reference;
                report.member.reference = self.report_bindings[i].member.reference;
                self.report_bindings[i] = report;
                let mut log = output[0];
                log.member.has_reference = self.log_bindings[i].member.has_reference;
                log.member.reference = self.log_bindings[i].member.reference;
                self.log_bindings[i] = log;
            }
        }
    }
    /// Wire self-relative spans only after the complete view has reached its caller-owned slot.
    pub fn publication(&mut self) -> OpenIec61850ArenaIedSettingLogs {
        for (stream, binding) in self.streams.iter_mut().zip(&self.report_bindings) {
            stream.events.bindings = binding;
        }
        for source in 0..2 {
            for producer in 0..2 {
                let binding = &raw const self.log_bindings[source * 2 + producer];
                self.endpoints[source][producer]
                    .endpoint
                    .log
                    .events
                    .bindings = binding;
                for input in &mut self.inputs[source][producer] {
                    input.events.bindings = binding;
                }
                self.catalogs[source][producer].inputs = self.inputs[source][producer].as_ptr();
            }
            self.rows[source].group.endpoints = self.endpoints[source].as_ptr();
            self.rows[source].catalogs = self.catalogs[source].as_ptr();
        }
        OpenIec61850ArenaIedSettingLogs {
            reports: OpenIec61850ArenaIedSettingReports {
                streams: self.streams.as_ptr(),
                ..self.original.reports
            },
            logs: self.rows.as_ptr(),
            ..self.original
        }
    }
}
