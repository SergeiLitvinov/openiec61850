# Rust API reference

The API below is generated from this workspace's Rust documentation comments with
all features enabled, without dependency documentation. Each crate has its own
search, item signatures, trait implementations and a source browser. Use the browser
Back button to return to this handbook.

| Crate | Responsibility |
| --- | --- |
| [openiec61850_ber](../api/openiec61850_ber/index.html) | Bounded ASN.1 BER primitives |
| [openiec61850_osi](../api/openiec61850_osi/index.html) | TPKT, COTP and session |
| [openiec61850_presentation](../api/openiec61850_presentation/index.html) | Presentation negotiation and PDUs |
| [openiec61850_acse](../api/openiec61850_acse/index.html) | Association control |
| [openiec61850_mms](../api/openiec61850_mms/index.html) | MMS codecs, services and owned client |
| [openiec61850_scl](../api/openiec61850_scl/index.html) | SCL parsing, validation and model generation |
| [openiec61850_server](../api/openiec61850_server/index.html) | Server model and runtime |
| [openiec61850_ethernet](../api/openiec61850_ethernet/index.html) | GOOSE and sampled values |
| [openiec61850_platform](../api/openiec61850_platform/index.html) | Platform I/O and clocks |
| [openiec61850_security](../api/openiec61850_security/index.html) | TLS abstraction and backend |
| [openiec61850_sntp](../api/openiec61850_sntp/index.html) | Unicast time-query client, fixed packets and polling |
| [openiec61850_r_session](../api/openiec61850_r_session/index.html) | Caller-memory routed GOOSE/SV sessions, protection and retained UDP output |
| [openiec61850_ffi](../api/openiec61850_ffi/index.html) | C ABI boundary |

## Useful starting points

- [IED client facade](../api/openiec61850_mms/ied/index.html)
- [IED server facade](../api/openiec61850_server/ied/index.html)
- [Original native SCL engineering graph](../api/openiec61850_ffi/fn.openiec61850_scl_engineering_create.html)
- [Report plans from the original graph](../api/openiec61850_ffi/fn.openiec61850_scl_engineering_report_inputs_create.html)
- [GOOSE/SV plans from the original graph](../api/openiec61850_ffi/fn.openiec61850_scl_engineering_multicast_inputs_create.html)
- [Explicit server/client input ownership](../api/openiec61850_scl/engineering/enum.InputOwner.html)
- [Caller-owned periodic deadlines](../api/openiec61850_platform/struct.PeriodicDeadline.html)
- [Caller-clock connection watchdog](../api/openiec61850_platform/struct.ConnectionWatchdog.html)
- [Versioned caller-model publication](../api/openiec61850_mms/server/struct.CallerMmsModel.html#method.publish_drained)
- [Atomic caller model/CO/SGCB publication](../api/openiec61850_mms/server/fn.publish_caller_model_services_drained.html)
- [Atomic model/dataset/RCB/LCB publication](../api/openiec61850_mms/server/fn.publish_caller_model_producers_drained.html)
- [Joint CO/SGCB model rebinding](../api/openiec61850_mms/server/fn.rebind_caller_model_services_drained.html)
- [Lossless caller BRCB history relocation](../api/openiec61850_mms/server/struct.CallerBrcbHistory.html#method.relocate)
- [Native retained BRCB history](../api/openiec61850_ffi/fn.openiec61850_arena_brcb_history_init.html)
- [Native retained-history RCB dispatch](../api/openiec61850_ffi/fn.openiec61850_arena_server_dispatch_rcb_history.html)
- [Original BRCB delivery scheduler](../api/openiec61850_mms/server/struct.CallerBrcbDeliveryScheduler.html)
- [Native atomic BRCB group disconnect](../api/openiec61850_ffi/fn.openiec61850_arena_server_rcb_history_group_disconnect.html)
- [Native grouped BRCB delivery](../api/openiec61850_ffi/fn.openiec61850_arena_brcb_scheduler_step.html)
- [Persistent local BRCB clock](../api/openiec61850_mms/server/struct.CallerMmsReportRuntime.html#method.set_buffering)
- [Prepared atomic BRCB capture](../api/openiec61850_mms/server/struct.CallerMmsPreparedBufferedHistory.html)
- [Atomic BRCB permit groups](../api/openiec61850_mms/server/fn.commit_caller_buffered_history_group.html)
- [Native atomic BRCB capture](../api/openiec61850_ffi/fn.openiec61850_arena_brcb_capture_group.html)
- [Native fair qualified BRCB capture](../api/openiec61850_ffi/fn.openiec61850_arena_publication_scheduler_capture_brcb.html)
- [Native persistent BRCB source](../api/openiec61850_ffi/fn.openiec61850_arena_server_rcb_set_buffering.html)
- [Native disconnected qualified capture](../api/openiec61850_ffi/fn.openiec61850_arena_server_rcb_capture_buffered_named_history.html)
- [Native due-event BRCB capture](../api/openiec61850_ffi/fn.openiec61850_arena_server_rcb_capture_history.html)
- [Qualified report source provenance](../api/openiec61850_mms/server/struct.CallerMmsReportProvenance.html)
- [Native atomic version-qualified event groups](../api/openiec61850_ffi/fn.openiec61850_arena_server_dispatch_named_event_group.html)
- [Qualified MMS Write with original logs](../api/openiec61850_mms/server/struct.CallerMmsLocalDataServices.html#method.handle_service_buffered_named_group_lcbs)
- [Native qualified event groups with LCB/LG](../api/openiec61850_ffi/fn.openiec61850_arena_server_dispatch_named_event_group_lcb.html)
- [Native version-qualified history capture](../api/openiec61850_ffi/fn.openiec61850_arena_server_rcb_capture_named_history.html)
- [Native qualified buffered Write](../api/openiec61850_ffi/fn.openiec61850_arena_server_dispatch_named_buffered_model.html)
- [Typed IEC Quality/UTC scalar interpretation](../api/openiec61850_mms/iec_values/index.html)
- [Native selected MMS Quality](../api/openiec61850_ffi/fn.openiec61850_mms_quality_decode.html)
- [Native selected MMS UTC](../api/openiec61850_ffi/fn.openiec61850_mms_utc_decode.html)
- [Native raw UTC field inspection](../api/openiec61850_ffi/fn.openiec61850_utc_time_inspect.html)
- [C arena model publication](../api/openiec61850_ffi/fn.openiec61850_arena_model_publication_commit.html)

- [Owned MMS client](../api/openiec61850_mms/client/index.html)
- [Online model discovery](../api/openiec61850_mms/client/discovery/index.html)
- [Ordered projection schema export](../api/openiec61850_mms/ied/scl_values/struct.InputValueProjection.html#method.schema)
- [Live projection admission provenance](../api/openiec61850_mms/ied/scl_values/struct.InputProjectionAdmission.html)
- [Native projection metadata](../api/openiec61850_ffi/fn.openiec61850_scl_value_projection_info.html)
- [Native complete column schemas](../api/openiec61850_ffi/fn.openiec61850_scl_value_projection_schema.html)
- [Native projection association check](../api/openiec61850_ffi/fn.openiec61850_scl_value_projection_check_client.html)
- [Typed SCL projection diagnostics](../api/openiec61850_mms/ied/scl_values/struct.ProjectionDiagnostic.html)
- [Native SCL projection diagnostic](../api/openiec61850_ffi/fn.openiec61850_ied_client_scl_projection_diagnostic.html)
- [Explicit live report-binding projection](../api/openiec61850_mms/ied/scl_inputs/struct.SclReportInputs.html#method.begin_report_binding_projection)
- [Native live report-binding projection](../api/openiec61850_ffi/fn.openiec61850_ied_client_begin_scl_report_binding_projection.html)
- [Owned fixed-model server](../api/openiec61850_server/fixed_server/index.html)
- [SCL lexical decoding](../api/openiec61850_scl/lexical/index.html)
- [Typed per-input SCL diagnostics](../api/openiec61850_scl/engineering/enum.InputBindingIssue.html)
- [Native original-graph input inspection](../api/openiec61850_ffi/fn.openiec61850_scl_engineering_inspect_inputs.html)
- [Server model from an engineering graph](../api/openiec61850_server/scl_model/fn.fixed_model_from_engineering.html)
- [Reusable strict model preparation](../api/openiec61850_server/scl_model/struct.PreparedSclModel.html)
- [Native graph model preparation](../api/openiec61850_ffi/fn.openiec61850_scl_engineering_prepare_model.html)
- [Native original-graph server model](../api/openiec61850_ffi/fn.openiec61850_scl_engineering_model_create.html)
- [Native original-graph polling server](../api/openiec61850_ffi/fn.openiec61850_scl_engineering_ied_server_create_transport.html)
- [Native server graph provenance](../api/openiec61850_ffi/fn.openiec61850_ied_server_check_engineering.html)
- [Native same-graph GOOSE/SV publisher](../api/openiec61850_ffi/fn.openiec61850_scl_engineering_l2_publisher_create.html)
- [Native explicit publisher enable](../api/openiec61850_ffi/fn.openiec61850_l2_publisher_set_enabled.html)
- [Caller IED plan from an engineering graph](../api/openiec61850_server/scl_model/fn.caller_ied_plan_from_engineering.html)
- [Caller control plan from an engineering graph](../api/openiec61850_server/scl_model/fn.caller_control_plan_from_engineering.html)
- [Caller DataSet plan from an engineering graph](../api/openiec61850_server/scl_model/fn.caller_data_set_plan_from_engineering.html)
- [Native same-graph static DataSet plan](../api/openiec61850_ffi/fn.openiec61850_scl_engineering_data_set_plan_create.html)
- [Native complete caller IED artifact](../api/openiec61850_ffi/fn.openiec61850_scl_engineering_caller_plan_create.html)
- [Native original CO artifact](../api/openiec61850_ffi/fn.openiec61850_scl_engineering_control_plan_create.html)
- [Copied native process seeds](../api/openiec61850_ffi/fn.openiec61850_scl_caller_plan_seed_info.html)
- [Detached native child CO plans](../api/openiec61850_ffi/fn.openiec61850_scl_caller_plan_control.html)
- [Original-graph hierarchy](../api/openiec61850_ffi/fn.openiec61850_scl_engineering_runtime_create.html)
- [Native process/static-list startup](../api/openiec61850_ffi/fn.openiec61850_arena_model_init_scl_caller_plan.html)
- [Native startup layout/workspace](../api/openiec61850_ffi/struct.OpenIec61850SclCallerStartupWorkspace.html)
- [Live startup provenance checkpoint](../api/openiec61850_ffi/fn.openiec61850_scl_caller_startup_check.html)
- [Native caller-region CO installation](../api/openiec61850_ffi/fn.openiec61850_arena_server_control_init_scl.html)
- [Native CO MMS dispatch](../api/openiec61850_ffi/fn.openiec61850_arena_server_control_handle.html)
- [Native retained CO information admission](../api/openiec61850_ffi/fn.openiec61850_arena_server_control_queue_information.html)
- [Native complete CO group installation](../api/openiec61850_ffi/fn.openiec61850_arena_server_control_group_init_scl.html)
- [Native group command/schema dispatch](../api/openiec61850_ffi/fn.openiec61850_arena_server_control_group_handle.html)
- [Native fair group polling](../api/openiec61850_ffi/fn.openiec61850_arena_server_control_group_poll.html)
- [Native common IED dispatch](../api/openiec61850_ffi/fn.openiec61850_arena_server_ied_handle.html)
- [Native IED retained DATA dispatch](../api/openiec61850_ffi/fn.openiec61850_arena_server_dispatch_ied.html)
- [Native IED workspace capacities](../api/openiec61850_ffi/struct.OpenIec61850ArenaServerIedWorkspaceConfig.html)
- [Original caller report declarations](../api/openiec61850_server/fixed_model/struct.CallerIedReportPlan.html)
- [Copied native report catalog](../api/openiec61850_ffi/fn.openiec61850_scl_caller_plan_report_info.html)
- [Fresh native URCB/BRCB installation](../api/openiec61850_ffi/fn.openiec61850_arena_scl_report_init.html)
- [Native report resource configuration](../api/openiec61850_ffi/struct.OpenIec61850ArenaSclReportConfig.html)
- [Native report source checkpoint](../api/openiec61850_ffi/fn.openiec61850_arena_scl_report_check.html)
- [Common native IED with installed RCBs](../api/openiec61850_ffi/fn.openiec61850_arena_server_ied_handle_reports.html)
- [Source-qualified native report table](../api/openiec61850_ffi/struct.OpenIec61850ArenaIedReports.html)
- [Native report-table workspace](../api/openiec61850_ffi/fn.openiec61850_arena_ied_reports_workspace_layout.html)
- [Retained native IED DATA with reports](../api/openiec61850_ffi/fn.openiec61850_arena_server_dispatch_ied_reports.html)
- [Original caller LCB declarations](../api/openiec61850_server/fixed_model/struct.CallerIedLogPlan.html)
- [Original caller journal declarations](../api/openiec61850_server/fixed_model/struct.CallerIedJournalPlan.html)
- [Copied native logging catalog](../api/openiec61850_ffi/fn.openiec61850_scl_caller_plan_log_info.html)
- [Fresh native journal installation](../api/openiec61850_ffi/fn.openiec61850_arena_scl_journal_init.html)
- [Native journal source checkpoint](../api/openiec61850_ffi/fn.openiec61850_arena_scl_journal_check.html)
- [Fresh native LCB installation](../api/openiec61850_ffi/fn.openiec61850_arena_scl_log_init.html)
- [Tracked native LCB installation](../api/openiec61850_ffi/fn.openiec61850_arena_scl_log_init_tracked.html)
- [Live LCB original owner extents](../api/openiec61850_ffi/struct.OpenIec61850ArenaSclLogInstance.html)
- [LCB/model/journal lineage check](../api/openiec61850_ffi/fn.openiec61850_arena_scl_log_check.html)
- [Managed native LCB source rebinding](../api/openiec61850_ffi/fn.openiec61850_arena_reconfiguration_commit_scl_logs.html)
- [Original/final LCB source owners](../api/openiec61850_ffi/struct.OpenIec61850ArenaSclLogRebind.html)
- [Bounded source-rebind staging](../api/openiec61850_ffi/fn.openiec61850_arena_scl_log_rebind_layout.html)
- [Guarded original native LCB DATA dispatch](../api/openiec61850_ffi/fn.openiec61850_arena_server_dispatch_scl_log.html)

- [Original caller setting declarations](../api/openiec61850_server/fixed_model/struct.CallerIedSettingPlan.html)
- [Copied native setting catalog](../api/openiec61850_ffi/fn.openiec61850_scl_caller_plan_setting_info.html)
- [Queried native setting storage](../api/openiec61850_ffi/fn.openiec61850_arena_scl_setting_layout.html)
- [Original model-bound setting installation](../api/openiec61850_ffi/fn.openiec61850_arena_scl_setting_init.html)
- [Trusted private setting commands](../api/openiec61850_ffi/fn.openiec61850_arena_scl_setting_command.html)
- [Copied committed/private setting values](../api/openiec61850_ffi/fn.openiec61850_arena_scl_setting_value.html)
- [Explicit original native setting activation](../api/openiec61850_ffi/fn.openiec61850_arena_scl_setting_activate.html)
- [Native coordinated SGCB/report/log activation](../api/openiec61850_ffi/fn.openiec61850_arena_scl_setting_activate_publication.html)
- [Scoped original RCB event targets](../api/openiec61850_mms/server/struct.CallerMmsRcbGroupService.html#method.event_targets)
- [Reborrowed original event scratch](../api/openiec61850_mms/server/struct.CallerMmsReportEventStaging.html#method.reborrow)
- [LCB service with an exclusive original journal](../api/openiec61850_mms/server/struct.CallerMmsLcbService.html#method.new_exclusive)
- [Scoped original LCB/journal target](../api/openiec61850_mms/server/struct.CallerMmsLcbService.html#method.event_target)
- [Scoped group of original LCB/journal targets](../api/openiec61850_mms/server/struct.CallerMmsLcbGroupService.html#method.event_targets)
- [Original journal read view](../api/openiec61850_mms/server/struct.CallerMmsLcbService.html#method.journal)
- [Common IED Write with scoped publication](../api/openiec61850_mms/server/struct.CallerMmsLocalDataServices.html#method.handle_ied_data_coordinated)
- [Ready coordinated IED/discovery handler](../api/openiec61850_mms/server/struct.CallerMmsLocalDataServices.html#method.with_ied_discovery_coordinated)
- [Scoped current-member coordinator](../api/openiec61850_mms/server/trait.CallerMmsIedSettingCoordinator.html)
- [Scoped original LCB/catalog/journal source](../api/openiec61850_mms/server/trait.CallerMmsIedLogSource.html)
- [Common IED with scoped log services](../api/openiec61850_mms/server/struct.CallerMmsLocalDataServices.html#method.handle_ied_data_source)
- [Ready discovery with scoped log services](../api/openiec61850_mms/server/struct.CallerMmsLocalDataServices.html#method.with_ied_discovery_source)
- [One-shot original setting Write](../api/openiec61850_mms/server/struct.CallerMmsSettingWrite.html)
- [Explicit current-owner activation publication](../api/openiec61850_mms/server/setting_group/trait.CallerSettingPublication.html)
- [Transient native physical activation callback](../api/openiec61850_ffi/type.OpenIec61850ArenaSettingActivate.html)
- [Runtime-cardinality SGCB activation strategy](../api/openiec61850_mms/server/setting_group/trait.CallerSettingRuntimeActivation.html)
- [Explicit candidate strategy for SGCB MMS](../api/openiec61850_mms/server/setting_group/struct.CallerSettingCandidateActivation.html)
- [Runtime-cardinality heterogeneous SGCB endpoint](../api/openiec61850_mms/server/setting_group/type.CallerSettingRuntimeEndpoint.html)
- [Native coordinated SGCB/RCB IED dispatch](../api/openiec61850_ffi/fn.openiec61850_arena_server_ied_handle_settings_reports.html)
- [Retained DATA with SGCB/report publication](../api/openiec61850_ffi/fn.openiec61850_arena_server_dispatch_ied_settings_reports.html)
- [Source-specific native event stream table](../api/openiec61850_ffi/struct.OpenIec61850ArenaIedSettingReports.html)
- [Native SGCB/report scratch layout](../api/openiec61850_ffi/fn.openiec61850_arena_ied_setting_reports_layout.html)
- [Common native SGCB/report/LCB journal publication](../api/openiec61850_ffi/fn.openiec61850_arena_server_ied_handle_settings_logs.html)
- [Retained DATA with combined setting publication](../api/openiec61850_ffi/fn.openiec61850_arena_server_dispatch_ied_settings_logs.html)
- [Per-SGCB routed log publication table](../api/openiec61850_ffi/struct.OpenIec61850ArenaIedSettingLogs.html)
- [Common native IED with installed LCB/journals](../api/openiec61850_ffi/fn.openiec61850_arena_server_ied_handle_logs.html)
- [Retained native DATA with LCB/journals](../api/openiec61850_ffi/fn.openiec61850_arena_server_dispatch_ied_logs.html)
- [Original LCB/catalog composition table](../api/openiec61850_ffi/struct.OpenIec61850ArenaIedLogs.html)
- [Explicit IED/LCB foreign-region capacity](../api/openiec61850_ffi/fn.openiec61850_arena_lcb_ied_group_layout.html)
- [Native installed settings table](../api/openiec61850_ffi/struct.OpenIec61850ArenaIedSettings.html)
- [Native settings routing resources](../api/openiec61850_ffi/struct.OpenIec61850ArenaIedSettingsWorkspaceConfig.html)
- [Common native IED with installed settings](../api/openiec61850_ffi/fn.openiec61850_arena_server_ied_handle_settings.html)
- [Retained native DATA with installed settings](../api/openiec61850_ffi/fn.openiec61850_arena_server_dispatch_ied_settings.html)

Book search and API search are separate indexes. The crate guides in the sidebar
explain supported scope; rustdoc describes individual code items. Generated API
availability does not imply production readiness or complete standard coverage.

The [typed LCB client lifecycle](USER_GUIDE.md#typed-caller-lcb-client-lifecycle) uses
[`CallerLcbSession`](../api/openiec61850_mms/caller_ied/lcb/struct.CallerLcbSession.html)
and the shared
[`CallerLcbLifecycle`](../api/openiec61850_mms/caller_ied/lcb/struct.CallerLcbLifecycle.html).
Native callers use `openiec61850_arena_client_lcb_begin/next/read_value/accept/command/inspect/end`
from the generated C header on the original client arena; see
[C typed LCB client](USER_GUIDE.md#c-typed-lcb-client).

The [library-owned C client](USER_GUIDE.md#library-owned-c-client) adds an opaque
`OpenIec61850Client` with two creation variants, destroy and typed operations over that same arena
engine: polling, close, Identify, scalar Read/Write, typed LCB, ReadJournal, SGCB/edit snapshots,
CO/discovery, URCB/BRCB/metadata and copied reports, plus
[lists, variable schemas and files](USER_GUIDE.md#managed-lists-model-discovery-and-files).
Query a service layout and use
`client_create_with_layout` for fixed additional workspace. Its aligned memory is allocated once;
transport/context and explicit remote cleanup stay application-owned.
`OpenIec61850Report` provides [source-bound managed report ownership](USER_GUIDE.md#source-bound-managed-reports),
routing, timed partials and retained result copies. Live reports prevent freeing their parent
client, and a private RCB generation prevents revival after session replacement. The original
caller-memory interfaces remain available.
`OpenIec61850ReportQueue` adds a [source-bound FIFO](USER_GUIDE.md#source-bound-report-queues)
over the same router/queue engine. One original RCB supplies its captured identity; independent
completed reports stay queued under finite count/byte budgets, with explicit take/pop and
no eviction. Both managed reports and queues hold parent memory leases. Caller-memory users
initialize the same bound FIFO with `arena_client_rcb_report_router_init` without allocation.
The [RCB owner pool](USER_GUIDE.md#multiple-rcb-owners-on-one-client) retains multiple original
subscriptions on one association while serializing commands. Caller memory uses an explicitly
attached fixed bank; `OpenIec61850RcbPool` owns that bank with one allocation. Park/activate/swap
move original owners with their metadata, engineering context and private generation; report
owners keep their source. No second protocol engine or metadata requery is created.
`OpenIec61850ReportGroup` adds [grouped source-bound queues](USER_GUIDE.md#grouped-source-bound-report-queues)
with RptID dispatch, fair selection, explicit slot replacement and borrowed-owner fences.

Owned LCB workflows attach through
[`IedClient::into_lcb`](../api/openiec61850_mms/ied/struct.IedClient.html#method.into_lcb).
[`LcbSession`](../api/openiec61850_mms/ied/lcb/struct.LcbSession.html) provides explicit polling,
blocking and [`LcbNext`](../api/openiec61850_mms/ied/lcb/struct.LcbNext.html) Future steps over the
same shared lifecycle; see [owned LCB client and Futures](USER_GUIDE.md#owned-lcb-client-and-futures).
The allocation-free [`TransmitObservation`](../api/openiec61850_platform/struct.TransmitObservation.html)
records lower-driver acceptance even when a later receive/stop fails.
