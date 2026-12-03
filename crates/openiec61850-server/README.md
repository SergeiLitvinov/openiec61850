# openiec61850-server

Owned IED server, live SCL model and bounded service behavior.
Baseline: IEC 61850-7-2:2010+A1:2020 and IEC 61850-8-1:2011+A1:2020,
Edition 2.1. Verification: PROVISIONAL.

## Choose a layer

| Module | Responsibility |
|---|---|
| `ied` | IedServer owns listener, model, clients, policy, quotas and shutdown |
| `fixed_server` | Owned fixed-model server with bounded polling/admission |
| `connection_set` | Optional ownership and round-robin scheduling of admitted connections |
| `fixed_connection`, `fixed_model` | Lower-level MMS connection dispatch and shared live storage |
| `scl_model` | Checked SCL materialization and service configuration |
| Reporting/control/logging/settings/files | Service state and application integration |
| `multicast` | SCL-backed GOOSE/SV process-model bindings |

Start with the [server user guide](../../docs/USER_GUIDE.md#server-lifecycle-and-application-model)
and [runnable examples](examples/README.md). The [API reference](../../docs/API.md)
contains precise method, error and lifetime contracts.

## Lower-level ownership contracts

For manually managed peers, keep one shared FixedMmsModel and use association-aware or
authorized pumping with distinct stable association owners. The compatibility pump
uses owner zero and is suitable for a single connection. Model borrowing serializes
dispatch; each peer retains separate protocol state, queues, quotas and authorization.

MmsServerConnections advances one bounded round-robin turn per poll. Its cached
association owner must remain stable; authorization evidence can be refreshed.
Always poll the set against the same model. Explicit disconnect/close cleans up
association-owned data sets. Removing a connection transfers cleanup obligations;
dropping the set cannot clean a model it merely borrows.

The owned fixed server and IedServer compose these lower-level obligations.
Listener and peer failures, admission reservations and orderly shutdown have explicit
events/deadlines. Model updates are trusted application operations between polls;
authorization of remote operations remains separate.

Control handlers own actuation decisions and completion reporting. Attaching a service
or acknowledging an MMS Write is not proof that physical operation completed.
Report selection, triggers, setting edits, files and journals retain their documented
bounded profiles; complete model breadth and normative semantics are not claimed.
Valid requests for a disabled file-service profile now produce a correlated Reject
instead of fatal dispatch. FileOpen/Read/Close, Rename/Delete, Directory and ObtainFile
are covered; malformed PDUs retain protocol-error handling. History records a generic
failure, not success. The PDU dispatcher validates Reject correlation and releases only
the original incoming request; independent/normative acceptance remains provisional.

Application workflows and limitations live in the [guide](../../docs/USER_GUIDE.md).
Evidence is maintained in [verification](../../docs/STANDARDS_AND_VERIFICATION.md);
remaining work is in the [roadmap](../../ROADMAP.md).

## Static process seeds

`FixedMmsModel::generate_static_process_source` emits current physical process values,
resolved types, named-component information, declaration trigger masks and remote-write
flags as bounded Rust or C11/C++17 tables. Numeric byte initializers preserve binary
values; no XML is embedded. Rust tables use `StaticProcessVariable` and can be loaded
by `FixedMmsModel::from_static_process_variables`, which validates and owns the data.
Identity strings and resource limits are supplied by the caller.

This provisional format is process data, not a saved server session. Service configuration,
substitutions, deadbands and runtime/association state are outside its scope; untyped
named-component metadata is rejected. C output includes `openiec61850.h` and directly
uses the ABI row type, accepted by model_create_static and
ied_server_create_static_transport. `generate_static_data_set_source` exports static
data sets as complete MMS DefineNamedVariableList byte tables; `apply_static_data_sets`
imports a batch atomically after process construction. Ordered members and validated
AlternateAccess selections survive the round trip; association-owned sets are excluded.
Invalid references, duplicates and quotas leave the registry unchanged.
Rust `StaticReportControl` rows can then be installed atomically through
`apply_static_report_controls`, with explicit engine limits, triggers and OptFlds.
New URCB/BRCB instances start disabled/unowned; failure preserves existing controls
and histories. Only static data sets are accepted. `generate_static_report_source`
exports current RCB parameters, OptFlds, triggers and engine limits in stable name order,
excluding enabled/owner/cursor/history state. Rust output uses `STATIC_REPORTS`;
C uses ABI rows and a separate count. Load them after process/data-set tables.
C output rejects identifiers or engine limits beyond its bounded ABI profile.
Rust `StaticSettingGroup` rows install through `apply_static_setting_groups` with
one explicit `StaticSettingHandler` per row. Groups contain complete MMS Data values
in SG/SE binding order and are copied into owned storage. Initial selection updates
model values without calling application handlers; later activation calls them.
Failed batches restore SG values and preserve existing controls/handlers. Install
these rows after process construction, before reports/logs and clients.
Rust source generation is available through `generate_static_setting_source`:
`STATIC_SETTINGS` preserves committed groups, active selection, bindings and limits,
excluding working edits and application handlers. `generate_static_setting_c_source`
emits ABI rows with group-major value spans and a separate count, subject to the
documented C identifier/storage ceilings. Supply activation callbacks separately.

`StaticControl` rows load through `apply_static_controls` with one explicit owned
`StaticControlHandler` per row. Existing typed CO fields and matching CF.ctlModel
are required. Fresh controls start idle; installation never actuates. Batch failure
preserves process values and existing control state/handlers. Configure before clients.
`generate_static_control_source` exports deterministic Rust `STATIC_CONTROLS`,
excluding live command/session state and handlers. Export rejects inconsistent
CF.ctlModel and enforces the output quota. Supply actuation handlers when loading.
`generate_static_control_c_source` emits the same policies as C ABI rows plus a count.
Callbacks remain separate; model/polling-server C loaders start idle and enhanced
commands require explicit completion after physical actuation.

`generate_static_model_source` combines identity and all eleven table families into one
Rust/C artifact, with an aggregate output quota and isolated construction helpers.
Rust `build_static_model` takes explicit owned handlers; C
`openiec61850_static_model_create` takes explicit borrowed callbacks and preserves out
on failure. Installation never actuates. Absolute scalar deadbands export exact Rust bits
and C11/C++17 hexadecimal literals; atomic bounded loaders install them before reports/logs
and preserve values/policies on failure. Live comparison baselines are excluded.
`generate_static_substitution_source` exports trusted initial effective values separately
from physical seeds. `apply_static_substitutions` atomically copies schema-compatible MMS
Data onto explicitly typed targets before reports/logs, preserving physical values and old
overrides on failure. Quality is separate; no normative CDC sub* policy is inferred.
`generate_static_journal_source` exports empty application-journal names/tags and
retention/wire/data limits, preserving explicit untagged/context-tagged wire selection.
`apply_static_journals` installs them atomically without history, IDs, overflow or cursors;
existing histories and counters survive rejection. `generate_static_log_journal_source`
exports paired journal seeds, including LogControl stores. `generate_static_log_control_source`
exports bindings over existing typed LG fields/static sets/empty journals;
`apply_static_log_controls` installs them atomically before reports. Controls start disabled,
entry metadata is cleared and history/deadlines are excluded. Process export normalizes
bound LogControl enable/entry metadata. LG overrides and reset-metadata dependencies fail closed.
`StaticFileService` supplies explicit file-service limits with a caller-owned
`Box<dyn FileStore>`. Preflight with `validate_static_file_service`, then transfer
ownership through `apply_static_file_service` before serving. Installation invokes no
store operations; rejected replacement preserves existing handles/uploads. Quotas
have bounded static ceilings. `generate_static_file_service_source` exports quotas
only. Unified `build_static_model_with_files` requires explicit owned storage when
files are configured; the legacy factory rejects a missing binding. File contents,
backend implementation, handles, cursors and uploads are never embedded.

Optional `generate_static_service_tracking_source` exports limits only;
`apply_static_service_tracking` starts an empty tracker and rejects replacement,
preserving existing history and counters. One bounded row is allowed; the unified
constructor installs tracking before optional files without service records or callbacks.
Explicit experimental branch Read/Write policy is preserved in unified source.
`apply_static_branch_access_policy` installs it before reports/logs and rejects
replacement; `branch_access_policy` exposes the selected mode. Report rebinding and
normative/independent acceptance remain open; disabled remains the default.
`scl_model::generate_static_model_from_document` is the offline selected-SCL entry point
with explicit edition/selection/identity/build/output policy. It uses the existing checked
materializer; generated runtime construction requires no XML. Configure application
controls through the model API before export; no actuation policy is inferred from SCL.
Remaining engineering profiles and legacy diagnostics keep R2.4 open.
The [example](examples/static_process_codegen.rs) exports an authored
SCL fixture into Rust/C process, substitution, deadband, journal, LogControl, data-set, report and setting tables, plus four
original typed controls configured explicitly by the example,
without introducing separate lexical conversion rules.
It also emits unified `model.rs`/`model.c` construction artifacts.

Disable default features for no_std + alloc server behavior and model support:
authorization, data sets, controls, reports/checkpoints, journals, SGCB, tracking,
bounded file services, fixed/SCL/static models and source generation. Adopt an
already selected ByteStream through MmsConnection and FixedMmsServerConnection,
or pump caller-owned connections against a shared FixedMmsModel with an explicit
association owner. The application owns admission, association/release decisions,
connection scheduling/removal, monotonic time, cancellation, allocator and panic
policy. No socket or worker is installed. Disconnect each terminated association
to release model-owned resources; use the authorized pump where this layer owns
access policy.

The same minimal profile now includes IedServer/FixedMmsServer, MmsServerConnections
and listener admission over an injected ByteListener. FixedMmsServer::new owns that
listener/model/policy and retains bounded acceptance, authorization, handshake/
lifetime/close deadlines, fair polling, shutdown and permit cleanup. Wrap it with
IedServer::from_fixed for IEC references and model updates. Peer bookkeeping uses
BTreeMap without OS hashing. Supply the responder factory and authenticated identity
policy; unspecified authentication still rejects the peer. Admission uses Arc/atomics
where available, Rc/Cell otherwise. The listener itself must perform bounded work.

Default std preserves TCP binding and run/spawn execution helpers. TCP, worker/thread
execution remain std-only. SCL-bound GOOSE/SV publishers and model bindings work
without std over an injected EthernetPort; owned frame/model buffers still allocate. Owned
model/queue storage still allocates; this profile does not claim allocation-free
or complete device IED operation. FileBytes and BRCB snapshots use Arc when pointer
atomics exist and Rc otherwise. FileStoreConcurrency automatically retains Send
for pointer-atomic targets and permits local stores on threadless targets. Existing
host FileStore implementations keep their Arc signatures. Data-set duplicate
checks use ordered full selectors and preserve declaration/wire order; no
OS-seeded hashing is needed. CI covers M0/M4F compilation and minimal tests,
including fragmented real client/server association, Read, Write and Read-back, plus
full IedServer listener authorization, retained quotas and deadline shutdown cleanup.
Minimal SCL multicast fixtures also check GOOSE state/sequence and multi-ASDU SV count
rollback after acquisition/injection failure and verify the encoded frames.
