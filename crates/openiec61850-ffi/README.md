# openiec61850-ffi

The additive multicast codec and incremental XML interfaces are described in the
[user guide](../../docs/USER_GUIDE.md#stateless-multicast-codecs-and-incremental-xml).
See the [C example](../../examples/c/multicast_codec.c). These interfaces remain experimental.

Owned semantic SCL hierarchy creation and indexed traversal are also available through
`openiec61850_scl_runtime_create/node/destroy`; input XML is not retained. See the
[ownership and validation contract](../../docs/USER_GUIDE.md#owned-scl-hierarchy-through-c)
and [C example](../../examples/c/scl_runtime.c). The separate
`openiec61850_scl_types_create/node/destroy` API exposes owned type templates,
members, initial values and resolved template indices. See the
[template contract](../../docs/USER_GUIDE.md#owned-scl-templates-through-c).
`openiec61850_scl_types_resolve` resolves bounded explicit component paths, checks
array indices and identifies the DA supplying inherited FC. Runtime/type create
functions also have `_cancellable` variants using the existing shared token; see
[cooperative cancellation](../../docs/USER_GUIDE.md#cooperative-cancellation-of-scl-loading).
The component API does not parse wire reference strings.

Versioned C ABI for selected open-libiec61850 APIs; the application surface is experimental.

The [C RCB subscription](../../docs/USER_GUIDE.md#c-rcb-subscriptions) uses the shared Rust
configuration, command, scalar and lifecycle contracts for URCB/BRCB fresh/purge/resume,
explicit GI and acknowledged disable/release. Immutable inputs are copied into the client
region; original IDs, deadlines and mutation/reservation uncertainty are retained.

Native [caller-memory journal pages](../../docs/USER_GUIDE.md#c-journal-pages) expose
explicit ranges/filter tags, original request IDs, copied entry/event/annotation/value
descriptors and continuation tuples through the existing Rust codecs.
The optional [retained journal session](../../docs/USER_GUIDE.md#c-retained-journal-collection)
adds immutable query capture, whole-query quotas/cycle history, exact original-client
admission and complete-only copied results without allocation.

`openiec61850_arena_client_*` supplies an experimental caller-region client using
the existing borrowed engine: association, Status/Identify, native variable-type discovery,
scoped GetNameList pages, reference/
batch/named Read/Write and named-list Define/GetAttributes/scoped Delete, with explicit
IDs and response backpressure, nested selections, caller Data descriptors, typed access/peer errors, explicit
copied InformationReport/native IEC report segments, packet discard, Conclude, Release
and deinitialization. A separate `openiec61850_arena_report_*` region supplies whole-report
assembly, continuity and explicit RCB metadata/association-epoch binding through the shared
caller stream; client DATA can be routed directly without retiring pending requests.
`openiec61850_arena_report_router_*` adds independent bounded per-RCB FIFOs, mixed class
RptID routing, fair ready selection and whole-association epoch reset. Count/byte pressure
preserves retained deliveries and client DATA for retry. Independent acceptance remains open.
Whole scoped `name_scan_*` queries retain marker/name history in a checked private client
tail, with explicit page/name/byte/comparison budgets and original-client/deadline ownership.
Only final results are copied; independent services can interleave. Configured multi-scope
`discovery_*` continuations retain
resolved schemas, per-scope/whole-observation budgets and complete-only copied native identities/types.
Automatic `discovery_domains_*` enumerates VMD domains before their variables and schemas;
`discovery_scope` copies even empty-domain identities after whole completion.
Independent/device acceptance remains open.
SGCB `read_setting_group`/`command_setting_group`/`take_setting_group` use the shared Rust
field mapping and status validation, explicit IDs/deadlines and original association.
`setting_session_*` adds an exclusive original-client edit continuation: copied SGCB/root
references, startup/readback, retained same-device SG/SE metadata, schema-checked selected
Read/SE Write, explicit Confirm/Release and conservative cancel/abandon recovery.
`setting_session_engineering` binds immutable continuous application lease evidence;
`setting_snapshot_*` retains an immutable SG/SE root roster and complete-only multi-root
schemas in caller memory, with cached root selection. Observed invalidation is latched,
hides schemas and stops transport I/O while preserving explicit recovery ownership.
Independent/device and actual external-quiescence acceptance remain open.
`control_*` adds one immutable original-client four-model control lease using the shared Rust
number/admission/recovery, command payload and enhanced termination engines. Explicit
Select/Operate/Cancel ACKs, early/late termination, scheduled outcome acknowledgement and
local abandonment stay separate. `control_discovery_*` captures model/Oper/SBOw/optional Cancel
on the original association and directly prepares the command from complete-only retained
metadata. `control_engineering` retains one immutable continuous application lease through
capture/handoff/command; observed revocation stops I/O and preserves explicit recovery.
External profiles/normal SBO tokens, actual quiescence and independent/device acceptance
remain application or verification responsibilities.
`file_request`/`take_file` cover Open/Read/Close/Rename/Delete with explicit MMS component
arrays, signed peer handles and copied attributes/chunks with retained capacity retries.
`file_directory`/`take_file_directory` add exact component markers and copied complete pages
with separate entry/component/blob capacity retry. `directory_scan_*` adds original-client
whole-directory retention, copied specification/markers, aggregate quotas/duplicate admission
and complete-only copied output, with explicit cumulative pair-count and full-name-byte quotas.
`download_*` adds copied-name whole-file staging, exact EOF/Close publication and explicit
known-handle cleanup/unknown-Open recovery, with original ID/deadline ownership.
`download_stream_*` uses that same lease/EOF/cleanup engine without whole-file storage:
copy each held block, finish the external sink operation, then explicitly commit it.
Pending sink work retains DATA backpressure; destination publication/rollback is external.
`upload_*` copies source/destination component names and immutable bytes, queues ObtainFile
and serves authorized reverse Open/Read/Close through the shared Rust source state machine.
Saved reverse requests permit transmit draining under pressure without receiving another
packet; progress advances only after reply admission. Completion requires the original final
ACK; cancel/negative/abandon retain destination uncertainty and never imply rollback.
Independent/device/decoding-time and external-destination failure/publication acceptance
remain open. Valid lifecycle
calls allocate nothing and never own/close the application transport. Query exact
size/alignment, zero the stable region and keep it private until deinit. The current
artifact still links std/alloc; remaining IED/server arenas and freestanding/device
acceptance are open. See the [complete contract](../../docs/USER_GUIDE.md#c-caller-region-client)
and [C smoke consumer](tests/arena_client_smoke.c).

Standard baselines: ITU-T X.690 (02/2021), including Erratum 1 (09/2021), ISO 9506-1:2003 and
ISO 9506-2:2003 Edition 2, IEC 61850-6:2009+A1:2018+A2:2024 CSV Edition 2.2,
IEC 61850-8-1:2011+A1:2020 CSV Edition 2.1, and IEEE 802.1Q-2022.
Verification: `OPEN-NORMATIVE` for X.690 and `PROVISIONAL` otherwise.

The ABI uses fixed-width status/tag fields, opaque handles, caller-owned buffers, and explicit
lengths. Rust layouts, allocations, strings, enums, and panics are never exposed. The ABI version
is independent of Cargo package versions.

The initial surface contains the strict bounded BER TLV decoder, stateless MMS Identify/Status
request codecs, stateless bounded Ethernet frame decoding, and stateless core SCL validation with
explicit edition policy and caller-owned `Header/@id` storage. SCL XSD validation remains an
external optional backend and is not invoked by the C ABI. More protocol services will be added
only with ownership, threading, cancellation, and compatibility rules documented first.

The synchronous MMS server handle owns a copy of its immutable policy and capability bits. Mutable
calls require exclusive external synchronization. It starts no threads, retains no callbacks or
caller pointers, performs no I/O, and has no asynchronous cancellation phase; `close` clears the
association state and `destroy` releases the handle. Initiate negotiation is transactional when the
caller output buffer is too small.

See `include/openiec61850.h` and the [FFI review rules](../../docs/DEVELOPMENT.md#code-and-review-rules). Destroying a handle while another thread uses it, using
a handle after destruction, or passing invalid/unreadable pointers violates the C caller contract.

The committed header is generated with `cbindgen 0.29.4`:

```text
cbindgen --config crates/openiec61850-ffi/cbindgen.toml --crate openiec61850-ffi --output crates/openiec61850-ffi/include/openiec61850.h
```

CI regenerates it, rejects any diff, builds the shared library, and compiles, links, and runs
`tests/ffi_smoke.c` as strict C11.

## Experimental application API

The experimental application layer adds live IED client/server and model handles, report
callbacks, file operations, external transport callbacks for application-owned TLS, and
GOOSE/SV subscription and prepare/send/commit publication. These APIs perform I/O or retain
callbacks where explicitly documented; the older codec-only ownership description above
does not apply to them. See [application API](../../docs/USER_GUIDE.md#choose-an-interface) for lifetimes,
threading, timeout and installation contracts. CMake builds and installs both library forms,
the public header, package config and pkg-config metadata. Windows GNU builds, C11 ABI checks
and selected C/Python/.NET/TLS/install consumers pass. Complete lifetime/fuzz/cross-platform
acceptance remains open; the new application ABI is not frozen. See the
[verification record](../../ROADMAP.md).

## Application-owned polling and device transports

The additive start_transport, begin_read/write/close, begin_urcb_read/write,
begin_brcb_read/write, begin_setting_group_read/command, begin_download/upload,
begin_delete_file/begin_rename_file, begin_file_directory, begin_log_by_time/after,
begin_discovery and
poll_event entry points drive the real IED client without hidden waits. The server's
create_transport accepts a callback listener and injected monotonic clock; its existing
poll, model, file and lifecycle APIs remain available. Native TCP constructors are preserved.

See [C polling contracts](../../docs/USER_GUIDE.md#c-application-polling) for ownership,
completion status, cancellation, clocks, typed URCB/BRCB/SGCB fields and anonymous admission.
setting_group_result copies a validated retained status without I/O; edit, confirm,
activation and cancel remain explicit operations, with SE handled by ordinary Read/Write.
begin_download drives bounded FileOpen/Read/Close with a fixed deadline and publishes
raw result bytes only after close succeeds; errors clean up or disconnect without replay.
begin_upload copies up to 16 MiB before returning and drives reverse source services
in at most 512-byte chunks. Operation 6 completes only after source close and ObtainFile
acknowledgement; runtime failure disconnects with potentially uncertain remote outcome.
upload_recovery copies bounded scalar progress/outcome metadata during upload and after
completion/failure; upload_destination borrows the original validated destination name.
Both preserve the original error and perform no I/O. Invalid admission/output calls keep
the snapshot; the next accepted polling begin discards it. Only confirmed final success
clears destination uncertainty. Source payload storage is released at terminal completion.
begin_delete_file and begin_rename_file add single-request mutations with completion
operations 7 and 8. Ordinary rejection preserves the association; deadline/cancellation
is terminal without replay. Successful mutation results are empty.
begin_file_directory adds operation 9 with aggregate page/entry/name quotas and atomic
whole-list publication. directory_count/entry/component/last_modified copy retained
metadata and opaque wire bytes without I/O, including capacity retry and optional time
presence. An empty selector requests the peer root; no local filesystem is accessed.
The supplied server requires an attached file service. Without it, valid file requests
receive a correlated Reject and leave the server association usable. Compound upload
retains its explicit client-side disconnect-on-failure contract.
begin_log_by_time and begin_log_after add operation 10 with one deadline and aggregate
page/entry/encoded-byte quotas. take_log moves a complete detached snapshot once without
I/O; existing log_count/entry/variable accessors remain valid after client destruction.
No partial snapshot is exposed; accepted polling begins discard an untaken snapshot.
Invalid/busy inputs and invalid output pointers preserve it. Completed peer/quota failures
preserve the association; cancellation, malformed wire or transport failures dispose it.
The explicit default journal profile is untagged; independent acceptance remains open.

Polling journal queries expose `openiec61850_ied_client_log_recovery`: a pure scalar
snapshot of original/last page IDs, fixed deadline, requested pages and fully admitted
page/entry/encoded-byte counts. It survives completion, failure and snapshot transfer
until the next accepted polling begin (including close). Invalid calls preserve output
and stored metadata; getters neither perform I/O nor clear the original error. Counts
are progress evidence, never a partial result. This hosted API allocates for traversal;
Rust caller-memory complete journal collection is separately available through
`caller_ied::logs::CallerLogQuery`.

begin_discovery adds operation 11 for bounded domain-specific names and type metadata.
take_discovery detaches a complete snapshot once; domain/variable indexed accessors
return exact names, TypeDescription BER and the MMS deletable flag without I/O.
Views survive client destruction, ending at discovery_destroy. Accepted polling begins
clear untaken snapshots. No CDC/data-set/control inference or atomic peer view is claimed.
GetNameList authorization refusal is a correlated negative reply; discovery can fail
without losing an otherwise valid association. Blocking discovery rejects a busy client.
[One-loop C client/server](../../examples/c/polling_pair.c) and the
[C driver client](../../examples/c/driver_client.c) are runnable examples built with
OPENIEC61850_BUILD_EXAMPLES=ON. No new API claims a heap-free or no_std full IED stack.

## Static process construction

`openiec61850_model_create_static` loads pre-materialized MMS values, resolved types,
shape-matched trigger policies and remote-write flags into the existing model handle.
`openiec61850_ied_server_create_static_transport` uses the same row array with a retained
application listener/clock and explicit admission/authorization policy. No SCL, socket,
worker or implicit accept is used. Model/server storage still allocates.

Rows emitted by the server Rust/C generator use the header's
`OpenIec61850StaticProcessVariable` layout. Configure up to 1024 rows, 256-byte
identifiers and an 8 MiB aggregate descriptor/field/identity budget; individual MMS
fields retain 65536-byte and normal decoder limits. All nested ranges and output
aliases are checked before copying or listener transfer. Inputs are not retained;
creation failures preserve out. This is a provisional process format; service
configuration/session state is not imported by process creation.
`openiec61850_model_apply_static_data_sets` and
`openiec61850_ied_server_apply_static_data_sets` add generated `OpenIec61850Bytes`
definition tables atomically; the server requires configuration before its first poll.
Members and selections must resolve against the existing process store. Limits are
4096 definitions, 65536 bytes each and a 1..8 MiB budget including descriptors.
Invalid pointers/handle aliases, quotas, duplicate names and malformed definitions
preserve the registry; input storage is not retained.

`openiec61850_model_apply_static_reports` and
`openiec61850_ied_server_apply_static_reports` add generated
`OpenIec61850StaticReportControl` rows after data sets. Servers require configuration
before their first poll. The entire batch rolls back on failure, preserving existing
engines; new URCB/BRCB controls are disabled/unowned. Up to 16 controls total and a
1..8 MiB input budget including descriptors and identifiers. `OpenIec61850ReportLimits`
requires explicit nonzero bounds within the documented ceilings; no memory is reserved
implicitly. Class/presence flags, trigger bits, nested extents, handle aliases and model
references are validated before publication. Input storage is copied and not retained.
Runtime/session state remains outside these tables.

`openiec61850_model_apply_static_settings` and
`openiec61850_ied_server_apply_static_settings` load `OpenIec61850StaticSettingGroup`
rows after process construction, before reports/logs and clients. The server rejects
configuration after its first poll. Values are group-major complete MMS Data spans;
SG/SE bindings and all SGCB fields must resolve against compatible typed variables.
Supply one `OpenIec61850SettingActivation` per row. Values are copied, but successful
callbacks/contexts remain borrowed until destruction/replacement. Installation never
calls them; failed batches retain no new contexts and restore SG values/old handlers.
The application owns contexts and must synchronize access, avoid reentry/unwinding,
and leave physical state unchanged on rejected activation. Limits and nested pointer
contracts are in the [guide](../../docs/USER_GUIDE.md#scl-parsing-and-engineering).
`openiec61850_model_apply_static_controls` and
`openiec61850_ied_server_apply_static_controls` load `OpenIec61850StaticControl` rows
after typed process seeds. Policies cover all four modes; the server requires installation
before its first poll. One explicit `OpenIec61850ControlActuation` per row supplies a
borrowed callback/context. Installation never calls it; failed batches preserve existing
state/handlers and retain no new contexts. Limits are 128 controls, identifiers up to
256 bytes and a 1..8 MiB descriptor/field budget. No context ownership is transferred.
Requests expose call-scoped ctlVal MMS Data and origin spans, owner/number, test and checks.
Enhanced acceptance requires `openiec61850_model_complete_control` or
`openiec61850_ied_server_complete_control` after the callback returns and the physical
outcome is known. Owner/number mismatch preserves the pending command. Continue server
polling for delivery; callbacks must never reenter. Full engineering-generator integration
remains open.
See [the C example](../../examples/c/static_process.c).

`openiec61850_model_apply_static_deadbands` and
`openiec61850_ied_server_apply_static_deadbands` atomically install
`OpenIec61850StaticDeadband` absolute numeric scalar thresholds before reports/logs;
the server also requires installation before its first poll. Targets must already
exist and be numeric, thresholds must be finite and nonnegative (zero allowed).
Duplicate/already configured targets and invalid batches preserve existing policies
and values. Limits are 1024 rows, 256-byte identifiers and a 1..8 MiB input budget.
Nested pointer extents and opaque aliases are checked before borrowing the handle.
Installation allocates owned storage, retains no inputs, invokes no callbacks and
does no I/O. Exact Rust/C generation includes policies but excludes event baselines.

`openiec61850_model_apply_static_substitutions` and
`openiec61850_ied_server_apply_static_substitutions` atomically load explicit trusted
`OpenIec61850StaticSubstitution` MMS Data values before reports/logs (and first server
poll). Targets require a compatible declared schema. Physical values and quality remain
separate; the loader infers no normative CDC sub* semantics or remote policy. Failed
batches preserve physical values/old overrides. Limits are 1024 rows, 256-byte identifiers,
65536-byte MMS fields and a 1..8 MiB descriptor/field budget, retaining decoder limits.
Nested aliases/extents are checked before borrowing the handle, storage is copied and
heap-backed, and installation invokes no callbacks, process events or I/O.

`openiec61850_model_apply_static_journals` and
`openiec61850_ied_server_apply_static_journals` atomically install empty
`OpenIec61850StaticJournal` application stores before serving (before first server poll).
Names/tags and `OpenIec61850StaticJournalLimits` are copied; history, IDs, overflow and
cursors are not imported. The wire variable encoding is explicit: 0 untagged, 1 legacy
context-tagged. Limits are 64 total journals, 256 bytes per domain/item/tag and a 1..8 MiB
descriptor/string budget, with the retention/wire/data profile ceilings documented in
the header and guide. Existing histories/counters survive rejection; no inputs retained,
callbacks, process events, XML or I/O. LogControl-owned journal records remain outside
the standalone application-journal profile; use paired journal/LogControl tables to bind them.
Owned model/server storage is heap-backed.

`openiec61850_model_apply_static_log_controls` and
`openiec61850_ied_server_apply_static_log_controls` atomically bind
`OpenIec61850StaticLogControl` rows over existing nine typed LG fields, static data sets
and empty/unbound paired journals, before reports/first server poll. New controls are
disabled with cleared entry metadata and fresh snapshots; rejected batches preserve old
fields/controls/history. Limits: 64 controls, 256-byte field identifiers, 129-byte set/journal
references, 1..8 MiB descriptor/identifier budget. Nested extents/opaque aliases and flags
are checked before borrowing; inputs are not retained and storage is heap-backed.
LG overrides and data-set dependencies on reset metadata are unsupported. No installation
callbacks, events or I/O. Supply valid UTC and enable logging through service calls.

Initial branch policy is available through
`openiec61850_model_apply_static_branch_access_policy` and
`openiec61850_ied_server_apply_static_branch_access_policy`: 0 disabled, 1 experimental
ordered-Structure Read/Write. Install before serving/first poll and reports/logs;
invalid modes or replacement are rejected. Unified generation preserves this explicit
opt-in, without enabling branch report rebinding or claiming normative acceptance.

`openiec61850_model_apply_static_file_service` and
`openiec61850_ied_server_apply_static_file_service` accept explicit
`OpenIec61850StaticFileService` quotas and a memory-files builder. Validate and attach
before serving/first poll; contents transfer only on success. Duplicate installation
preserves the old service and supplied builder. Limits: 1..1024 handles, nonzero
per-association quota no greater than handles, 1..16 MiB per file, snapshot quota
covering a file up to 64 MiB, 1..65500 read payload bytes, 1..4096 directory entries,
1..8 MiB descriptor budget. Handles must be distinct and aligned. Installation does
no storage operations, callbacks or I/O; authorization remains explicit. Storage is
heap-backed and OS-independent. Unified source exports file quotas and requires the
explicit builder in `openiec61850_static_model_create_with_files` before `out`.
For caller storage, use generated `openiec61850_static_model_create_with_file_store`
with `OpenIec61850FileStoreDriver` by value. Both factories retain the complete file
quota profile, including protected directory scanning. Builder contents or driver
ownership transfer last and only on success. Failure never calls driver methods or
destroy. File-free artifacts reject extra storage bindings;
the legacy generated factory rejects file-configured artifacts without a binding.
Contents, storage implementation, handles, cursors and uploads are never embedded.

`openiec61850_model_apply_static_service_tracking` and
`openiec61850_ied_server_apply_static_service_tracking` install an optional empty
tracker from `OpenIec61850StaticServiceTracking` limits before serving/first server
poll. At most one row is allowed; nonzero ceilings are 4096 records, 1024 reference
bytes and 1024 query records, with a 1..8 MiB descriptor budget. Alignment, extent
and opaque-handle aliases are checked before borrowing. Inputs are copied; storage
is heap-backed. Duplicate installation rejects replacement and preserves history,
sequence and failure counters; zero rows preserve configuration. No callbacks,
records or I/O occur during installation. Generated artifacts contain limits only.

`begin_brcb_subscription` / `begin_brcb_release` add explicit compound operations 12/13.
An installed report sink is required; no automatic GI/purge/replay or rollback.
`begin_control_open` adds operation 14 for online ctlModel/Oper lookup without I/O at
start; completion reserves the control session. `begin_control_step` adds operation 15 for
explicit actions 1..4 (Select/Operate/Cancel/enhanced termination), with copied command
parameters and one deadline. `control_result` copies only a complete outcome;
`control_reconcile` performs pure actions 5/6 (application-reconciled normal scheduled
outcome / idle finish). Existing blocking entry points remain compatible.

`begin_brcb_snapshot` adds operation 16 for an explicit bounded GI baseline. Completion
requires both Write ACK and full observed GI; `take_brcb_snapshot` detaches an existing
typed report handle once. Ownership returns to the BRCB session on success; failures
disconnect without purge/replay. `begin_brcb_next_report` adds operation 17 with retained
continuity, bounded GI and one-slot capture in the C polling dispatcher. `take_brcb_report`
adds an explicit resynchronized flag. Pure baseline restore requires an acknowledged
matching EntryID resume. Legacy blocking adapters and idle poll now capture matching
reports before raw callbacks, retaining the same bounded monitor as polling operations.
Independent reconnect acceptance remains open; reconnect/ownership is never inferred automatically.

Named DataSet polling is available through `openiec61850_ied_client_begin_read_data_set`
and `begin_write_data_set` (operations 18/19). `take_data_set_result` detaches ordered
per-member success/access-error outcomes and successful Read Data BER spans. The immutable
result survives client destruction; views expire only when the result is destroyed.
These APIs reuse the hosted IED client and allocate; no heap-free C IED claim is made.
See the user guide's polling contract and optional DataSet argument in `polling_pair.c`.

`openiec61850_ied_client_begin_data_set_attributes` (operation 20) queries named-list
membership and deletion metadata. `take_data_set_attributes` detaches an immutable handle;
info/member/branch/step accessors expose exact MMS scopes/names and all AlternateAccess
steps, including named and unnamed branches. Views expire at attributes_destroy; the
handle survives client destruction. Accepted begins discard untaken snapshots; invalid
admission/output calls preserve them. No CDC/FC inference or allocation-free claim.

`begin_create_data_set` (operation 21) accepts explicit ordered MMS member/branch/step
C tables, preserving complete AlternateAccess. Inputs are validated and encoded during
begin; no caller pointer is retained. `begin_delete_data_set` (operation 22) deletes one
explicit name; `take_data_set_delete_result` exposes exact matched/deleted counters once.
No broad scopes, inferred partial-deletion failure or automatic replay. Definitions are
bounded by documented local member/selection/identifier/encoded-PDU budgets.

`begin_data_set_directory` (operation 23) requests one explicit VMD/domain/association
named-list page with local response limits and an opaque continuation. `take_data_set_directory`
detaches a page; info/identifier views expire at directory_destroy. Applications own whole-scan
budgets, marker progression and deadlines. Input markers are copied; accepted begins discard
untaken pages and invalid calls preserve them. C server set_name_list_page_size configures
1..1024 identifiers before its first poll; item limits do not replace PDU byte limits.

Hosted DataSet name scans use `begin_data_set_name_scan` (operation 24) with explicit
whole-scan page/name/byte limits and one original deadline. Success detaches through
`take_data_set_directory` with no marker; no partial names are exposed. Duplicate names,
cycling pages and quota exhaustion discard the local result. This observes the directory
over time and does not promise an atomic remote snapshot. The caller-memory full IED
runtime remains a separate unfinished profile.

## SNTP driver

The C API includes an owned one-peer unicast SNTPv4 polling client through
`openiec61850_sntp_client_create/begin/poll/cancel/destroy`. Applications supply connected
datagram callbacks and separate monotonic/NTP wall clocks; the library never adjusts
host time. The driver context transfers only on successful create and is released
once on destroy. The Rust protocol engine remains allocation-free; this hosted FFI
uses one handle allocation and is not a freestanding C arena implementation.

See the [user guide](../../docs/USER_GUIDE.md#c-sntp-polling-driver) for callback return
values, finite limits, deadline/cooldown/denial behavior, safe results and caller
obligations. The [C11 consumer](tests/sntp_driver.c) and Rust boundary tests are local
verification; independent server/device acceptance remains open.

C RCB metadata capture and retained original-source report handoff are described in the
[guide](../../docs/USER_GUIDE.md#c-rcb-report-metadata). Capture requires continuous engineering
evidence attached before startup; it does not establish remote snapshot isolation.
