# openiec61850-mms

MMS services, composed association state and owned IEC client APIs.
Baseline: ISO 9506-1/-2:2003 Edition 2 and IEC 61850-8-1:2011+A1:2020 Edition 2.1.
Verification: PROVISIONAL for incomplete normative and independent acceptance.

## Memory profiles

Default `std` includes `alloc` and the complete existing API. Use
`default-features = false, features = ["alloc"]` for the complete portable owned
MMS/IED API with an application allocator and injected I/O.
With `default-features = false` alone, the core Initiate, generic Confirmed Request/Response and Identify codecs,
negative/cancel/conclude-error PDUs, fixed-slot correlation and client association
state, Status/GetNameList, Data, Read/Write, named-list management, InformationReport,
resolved type/value checks, file services, ReadJournal and composed
polling with caller-memory typed operation slots are available. `encode_initiate_request_into`
and `encode_initiate_response_into` validate and measure before writing caller
storage, report the exact required capacity and preserve output on error; the
existing decoders borrow capability bytes from the input and retain decode quotas.
The alloc append encoders share this engine. `confirmed::encode_*_into` provides the same output guarantees. Its existing
borrowed decoders retain their profile; optional `*_with_limits` variants bound PDU,
service and Identify string bytes. `BorrowedConfirmedTracker` borrows opaque
`ConfirmedSlot` storage, retains sorted invocation IDs/deadlines and expires them
atomically into caller output. Unknown/duplicate IDs and registration-capacity errors
preserve state; `complete_at` removes expired IDs as the owned tracker does.
Cancellation is local, with no implicit wire Cancel. Storage reclamation does not
resume pending requests. `association::BorrowedClientAssociation` composes Initiate
with caller slots, exact negotiated calling capacity and fixed deadlines. Begin
preflight preserves output/state, and invalid/quota/capacity responses preserve
awaiting state and its original deadline. Expiry cancels to Idle. Explicit local
Conclude suspension/refusal/success transitions perform no PDU validation or I/O;
the caller validates responses and handles queue admission/transport cleanup.
Client state retains no borrowed request/response fields. Remaining typed-service codecs,
remaining typed service adapters and IED/model caller storage remain open in R6.6.
`error_pdu::encode_*_into` covers Confirmed Error, Cancel Error/Request/Response,
Reject and Conclude Error. Error APDUs accept explicit `ErrorPduLimits`; default
owned wrappers keep their existing limits. All semantic/quota/capacity errors
preserve output, and success preserves unused tail. Description/opaque information
views borrow incoming bytes. Confirmed/Cancel Error also expose explicit-limit
decoders. Conclude decoding remains strict and ordered; outbound primitive-tag
compatibility is explicitly selected and never inferred from peer input. Owned
`OwnedServiceError` detachment and Vec encoders still require alloc.
`server::BorrowedServerAssociation` also retains immutable policy by borrowing its
capabilities and uses explicit `BorrowedServerBuffers` for negotiated CBB bytes and
independent incoming/outgoing slots. Whole Initiate preflight preserves every caller
region and output on failure. Success retains input-independent negotiation and
preserves storage tails; capacity is not silently reduced to fit storage. Policy,
bit intersection and full-response invoke-ID validation are shared with owned state.
`dispatch_confirmed_pdu_into` reserves/releases an incoming ID around a
`CallerConfirmedPduHandler` writing explicit scratch. Confirmed Response/Error/Reject
must carry the original invoke ID; no output is published on validation/capacity/
handler failure. Scratch, inactive slots and application side effects can change;
only Result outcomes guarantee reservation cleanup (not panics). No automatic
transport admission, retry or replay is performed. Close/reclamation does not zero
memory or preserve resumable state. Service-only owned handler adapters still allocate.
This preserves the existing provisional profile, without new normative claims.

## Choose a layer

| Module | Responsibility |
|---|---|
| `ied` | Application-facing owned IedClient, configuration, blocking and executor-neutral async adapters |
| `ied::reports`, `brcb`, `control`, `files`, `logs`, `settings` | Typed service workflows |
| `client` | Sequential owned MmsClient and typed completion events |
| `client::tcp` | Lower-level connection/reconnect owner; its IedClient type differs from `ied::IedClient` |
| `connection` | Transport-owning connect, close, Abort and composed connection drivers |
| `runner`, `stack` | Bounded protocol composition and configuration |
| Service/codec modules | MMS PDUs, data, access/type descriptions, data sets, reports, files and journals |

Use the [user guide](../../docs/USER_GUIDE.md) for application workflows.
The [API index](../../docs/API.md) documents detailed types/errors, while
[runnable examples](../openiec61850-server/examples/README.md) contain complete programs.

## Lower-level ownership contracts

A connection-establishment driver owns its stream and runner, advances one bounded
pump per poll and transfers the associated connection once. Failure/cancellation
drops the stream. Runner configuration controls limits, capability negotiation and
authentication; supplying an ordinary stream does not establish a TLS policy.

MmsClient allows one outstanding confirmed operation. Reports preserve its pending
operation and original deadline. Queue rejection preserves the prior decision;
terminal poll/transport failures end ownership without replay. The application must
continue polling and route unsolicited reports explicitly.

IedClient::begin_brcb_read/write queue explicit BR attribute operations without I/O.
They return invoke IDs for ordinary Read/Write polling events; BrcbValue::from_data
checks a successful Read's buffered field type/width. Writability is checked before
queueing. Reservation, purge, enable, resume and GI remain explicit application actions,
with no automatic reconnect or replay.

IedClient::begin_setting_group_read/command provide polling SGCB status and explicit
edit/confirm/activate/cancel writes. Read completions use SettingGroupStatus::from_results
to check exact count, typed widths and group ranges, including optional ResvTms only
when requested. The blocking adapter shares this validation and command mapping.

IedClient::begin_download returns an association-bound DownloadContinuation with
one fixed deadline, explicit byte/chunk limits and no waits or filesystem operations.
Reports are forwarded; complete bytes are published only after FileClose. Failures
close the peer handle when possible or disconnect, discarding partial data. Abandon
unfinished state on its original client before dropping it (or destroy that client);
continuation destruction alone cannot perform protocol cleanup.

IedClient::begin_upload consumes immutable owned bytes and returns UploadContinuation.
Its polling services only the exact supplied source alias, with bounded reverse reads,
one deadline and explicit report forwarding. Complete requires source closure and the
peer's ObtainFile acknowledgement; progress alone does not prove destination commit.
Runtime failure disconnects without replay or a remote rollback guarantee. Abandon
unfinished state on its original client before dropping it, or destroy that client.

IedClient::begin_delete_file/begin_rename_file queue single remote mutations without
I/O and return their invoke IDs. Poll for FileDeleted/FileRenamed or a correlated
negative response. The blocking adapter uses these same methods. Peer rejection
preserves the association; timeout/cancellation can leave an uncertain remote outcome
and never causes replay. Remote paths never select local files.

IedClient::begin_file_directory returns DirectoryContinuation with one deadline and
aggregate page/entry/name limits. It preserves opaque continuation components and
publishes complete FileEntry rows once, rejecting empty continued pages, duplicate
concatenated names and cycles. Reports are forwarded without extending the deadline.
Ordinary negative/quota failures after a response preserve the association; stop or
transport failure discards partial rows and releases the transport. Abandon unfinished
state on its original client before dropping it. The blocking file_directory adapter
uses this same traversal. Returned names remain wire data, never local filesystem paths.

MmsClientClose performs ACSE release, draining, write shutdown and peer EOF under a
fixed deadline. It does not send MMS Conclude. A refused release permits taking the
retained connection once. The separate Conclude workflow and compatibility behavior
are described in the [close contract](../../docs/USER_GUIDE.md#close-conclude-and-abort).

`IedClient::begin_query_log` owns borrowed journal selectors and queues a first page
without I/O. `LogQueryContinuation::poll` forwards reports and emits a complete result
once under one original deadline and whole-query page/entry/byte limits. Signed count
selectors retain direction across pages. Cursor cycles, empty continued pages and count
overruns discard partial entries. Abandon unfinished state before dropping it, or destroy
its original client. The blocking log query adapter uses the same implementation.
The C layer uses this traversal for time/cursor queries and detached snapshots;
independent journal acceptance remains roadmap work.
See the [journal contract](../../docs/USER_GUIDE.md#files-and-journals).

The codecs retain explicit names, functional constraints, type widths and selected
access. Multi-branch ordered-Structure projection is experimental; do not assume
independent acceptance for every use of that representation.
See [selection/data-set behavior](../../docs/USER_GUIDE.md#read-write-discovery-and-data-sets).

Current acceptance and pinned peer differences are maintained only in
[standards and verification](../../docs/STANDARDS_AND_VERIFICATION.md).
Remaining work belongs in the [roadmap](../../ROADMAP.md).

`IedClient::begin_discovery` returns an owned original-association continuation, queues
the first directory request without I/O and shares state with the existing borrowed
`ModelDiscovery`. The blocking IED adapter shares this same mechanism. Original identity,
deadline and whole-scan domain/variable/type/name budgets are retained; no partial model
is published. Abandon unfinished state on its original client before dropping it.
Complete snapshots include empty domains and named-variable schemas, excluding data sets
and inferred CDC/control semantics. The C layer provides polling and indexed detached views.

`IedClient::begin_control_open` polls online ctlModel/Oper metadata under one original
deadline and returns the existing move-only control continuation. The blocking opener
shares this implementation. No command is issued during lookup. The returned session's
`begin_step` polls explicit Select/Operate/Cancel/WaitTermination with owned parameters,
original identity/ID/deadline and early termination correlation. Blocking command methods
share it; finish and reconciled normal scheduled outcome acknowledgement are pure.
No command replay, implicit Cancel or automatic outcome is inferred. BRCB setup/resume/release use the explicit owned lifecycle and the same blocking
adapter; no implicit GI/purge/rollback/replay.

`BrcbSession::begin_snapshot` owns explicit GI/ACK/full-baseline recovery under one
original deadline and bounded attempts, sharing the existing report monitor assembly.
Early full GI never replaces Write ACK. Complete returns session ownership and a detached
ReportUpdate. `begin_next_report` / `BrcbReportContinuation` retains continuity across
waits; `observe_report` captures other-operation reports in one bounded slot. Pure
baseline restore requires a fresh acknowledged matching EntryID resume; transport/
ownership reconciliation and independent acceptance remain explicit/open.

For blocking integration, `BrcbSession::report_handler` validates the original active
client and borrows the session for an inline raw-report handler. Install it only on that
client's blocking adapter; observation performs no I/O and retains the same bounded
monitor/overflow semantics as `observe_report`. Ownership transfer waits until the
handler is dropped.

Disable default features and enable `alloc` for the no_std + alloc MMS engine: codecs, association and
service dispatch, MmsRunner, injected MmsConnection/MmsListener, owned MmsClient,
bounded model discovery, typed RCB/service access and explicit close/Abort remain.
The application supplies ByteStream/ByteListener, OperationContext, allocator and
panic policy. Request tracking uses BTreeMap without OS-seeded hashing; existing
request IDs, outstanding quotas and deadline/cancellation semantics remain.

The no_std + alloc profile also exposes `ied::IedClient`, injected association,
reference-oriented requests, discovery, SGCB, control sessions, BRCB delivery/recovery,
file transfers/directories and journal polling. Executor-neutral futures use core
Future/Waker with caller-owned readiness/timer registration. Shared operation errors
are available as `ied::IedError` and the compatible `ied::blocking::IedError` path.
Client identity uses Arc on targets with pointer atomics and Rc otherwise; threadless
targets retain the same original-client checks without emulated atomics.

Default std preserves the hosted API: blocking adapters, OS files, TCP bootstrap,
built-in timer/wake helpers require std. AdmissionController and
MmsListener::accept_with_admission are available with alloc, preserving reservation,
rollback, mark-established and permit-drop accounting without an OS. Polling file
transfers exchange owned bytes and do not access an OS filesystem. The application
supplies allocator, transport, cancellation, clock, wake registration and admission
policy. This does not establish allocation-free operation or device acceptance.
Both minimal builds compile on Cortex-M0/M4F. Host tests include an actual fragmented
association/Read exchange, busy rejection, fixed deadline, cooperative cancellation
and single transport disposal with only core/alloc transport fixtures. Board execution
and independent peer/device acceptance remain open.

### Raw caller-memory MMS runner

`runner::BorrowedMmsRunner` composes core MMS association and invocation tracking
with `BorrowedAcseRunner` and the complete caller-memory OSI stack. Supply
`MmsBuffers` plus client `ConfirmedSlot` storage or `BorrowedServerBuffers`.
`acse_mut()` exposes injected lower pumping; `process_next(now)` returns borrowed
upper events. Server Initiate is provisional until `respond` admits the ACSE decision.
Generic requests and Identify have explicit correlation/expiry APIs. Conclude and
release/refusal/abort commit upper state after lower queue admission.

`dispatch_received_pdu` calls a full-PDU handler with caller scratch. On lower
admission failure, `prepared_response` retains the validated reply; use
`retry_prepared_response` to queue those bytes without repeating the callback.
Explicit discard does not roll back application side effects. Incoming upper
validation errors retain original bytes through `pending_pdu`; discard does not
undo already committed lower-layer state. Full typed IED/model caller storage and
independent target acceptance remain open; the protocol profile stays PROVISIONAL.

### Core Status and GetNameList

The `services` module is available without alloc. Status and GetNameList request/
response encoders have atomic `*_into` variants; existing Vec APIs reuse that engine.
GetNameList response uses `decode_get_name_list_response_borrowed[_with_limits]`:
`BorrowedNameListResponse` retains a completely validated identifier sequence in the
original input and exposes an exact-size iterator without allocating a list. Owned
response decoding collects the same validated view. Count/identifier-length quotas,
strict BOOLEAN and absent-more-follows=true preserve the existing provisional profile.

`BorrowedMmsRunner::queue_status` / `queue_get_name_list` use caller scratch and shared
admission-safe registration. Their `accept_received_*_response` counterparts validate
all service fields before completion; errors leave an unexpired invocation pending.
The caller selects the expected service and manages page continuation; no typed-operation
registry or automatic pagination is provided. IED/model caller storage remains open.

### Core recursive MMS Data

`data::BorrowedData` covers every existing Data alternative without alloc, including
borrowed OIDs and Array/Structure children. Construct children using
`BorrowedDataValues::from_slice` over application-owned arrays. Decode with
`decode_data_borrowed[_with_limits]`: the whole tree is validated before returning
views, and child iterators borrow immutable wire bytes without a Vec or slot array.
Views compare semantically across application-slice and wire sources.

`encode_data_into[_with_limits]` preflights all semantic/recursive/size/output checks;
errors preserve the whole caller output and success preserves its tail. Existing
owned encoding uses the same writer/validation engine; owned decoding collects
validated container/OID views. Byte-like fields remain borrowed. Explicit conversion
of an application-constructed view to owned Data does not validate it.

`DataLimits` includes complete size, depth, total values and value-octet quotas.
Choose max_depth for the target stack: tree validation/encoding is bounded recursive
code, not an iterative external-stack engine. Existing opaque float/MMSString and
time/BCD subsets remain PROVISIONAL. The original BIT STRING quota counts payload
bytes on encoding and includes its unused-bit prefix on decoding. Full typed tracking
and IED/model caller storage remain open in R6.6.

### Core object names and Read/Write

`variable_access` exposes core `ObjectName`, limits/errors and `WriteResult`.
`encode_object_name_into` / `decode_object_name_borrowed` share the same scope,
domain/item and identifier checks used by existing owned requests.

`BorrowedReadRequest` / `BorrowedWriteRequest` use `BorrowedVariableAccess` with
plain name slices, `BorrowedVariableSpecification` slices or a named list.
`BorrowedAlternateAccess` retains all existing primitive selections, nested paths
and named/unnamed branches without heap storage. Caller-output request encoders
(`encode_read_request_into[_with_limits]`, `encode_write_request_into[_with_limits]`)
and complete borrowed decoders share the owned request engine. Every name, selection
and Write Data is validated before publishing a request or writing output. Write
lists match the value count; named-list resolution remains an application concern.
AlternateAccess traversal is iterative with quadratic length planning and constant
auxiliary storage. Data still uses bounded recursion.

`BorrowedMmsRunner::queue_read` / `queue_write` use caller transmit storage and the
same rollback-safe invocation admission as the raw request helper.

`encode_read_response_into[_with_limits]` accepts `BorrowedAccessResults` over an
application result slice. Incoming `decode_read_response_borrowed[_with_limits]`
validates every success/failure and nested Data before returning the entire page.
`BorrowedReadResponse` additionally retains the optional returned variable-access
specification. `decode_read_response_with_specification_borrowed` validates its names,
AlternateAccess, field order and explicit-list result count; named-list cardinality
still requires application resolution. `encode_read_response_with_specification_into`
preflights the complete response before changing output. Legacy borrowed and owned
decoders validate this optional field and return only results. The protected local server handler honors specification-with-result, returning resolved
explicit members for named lists after the same complete preflight and access checks.
The optional wrapper's wire shape was cross-checked against the public
[Wireshark MMS ASN.1 description](https://github.com/wireshark/wireshark/blob/master/epan/dissectors/asn1/mms/mms.asn).
No external implementation was copied; current normative conformance remains provisional.
`encode_write_response_into[_with_limits]` accepts a `WriteResult` slice, and
`decode_write_response_borrowed[_with_limits]` returns `BorrowedWriteResults`.
Both pages offer exact-size/fused iterators without a Vec. Caller-output encoders
preflight result/Data/size/capacity errors before any writes. Owned response codecs
share these engines; the legacy infallible Vec Write encoder retains its unrestricted
result count, while new caller-output APIs have explicit/default result quotas.

`BorrowedMmsRunner::accept_received_read_response` / `accept_received_write_response`
validate whole pages, explicit limits and optional caller-supplied expected counts
before ID completion. Invalid/count/quota errors preserve correlation; valid elapsed
responses expire it. Raw slots have no typed-operation metadata. Remaining typed
services and IED/model caller storage remain open in R6.6.

### Core named-list management

Define, GetAttributes and Delete request/response codecs operate without alloc.
`BorrowedNamedVariableList` / `BorrowedNamedVariableListAttributes` use the same
variable/AlternateAccess views as Read/Write; Delete uses `BorrowedObjectNames`.
Caller encoders use `*_into` with explicit `VariableAccessLimits` where applicable.
`decode_*_borrowed(input, limits)` validates the complete PDU before exposing views.
Define success is primitive [11] NULL; Delete counters are u32. Existing owned plain
and `with_access` decoder profiles, nonzero deletable BOOLEAN, defaults, field order
and scope/name/domain acceptance are preserved. See the [caller-storage contracts](../../docs/USER_GUIDE.md#platform-and-device-profiles).

The runner provides `queue_define_named_variable_list`,
`queue_get_named_variable_list_attributes`, `queue_delete_named_variable_list`
and their `accept_received_*_response` helpers. Whole-response validation precedes
ID retirement; invalid/quota failures leave it pending, and lower queue failure rolls
registration back. The typed client below supplies operation metadata. Caller-owned
IED/data-set registry storage remains open; this does not establish an allocation-free full IED stack.


### Caller-memory typed client

`runner::BorrowedMmsClient` wraps the existing `BorrowedMmsRunner` and borrows an
application array of `MmsOperationSlot`. It supports Identify, Status, GetNameList,
Read/Write, type discovery, files, ReadJournal and Define/GetAttributes/Delete named
lists through `BorrowedMmsRequest`.
`accept_response(now, MmsResponseLimits)` selects the decoder from saved request
metadata and returns `BorrowedMmsResponse` with the original operation and a borrowed
value. Explicit Read variable counts and all Write value counts are saved automatically;
Read by named list has no known result count. `Raw` checks only envelope/service number.
The registry also saves Read's specification-with-result flag after successful admission.
A positive reply missing a requested specification fails before either registry is retired;
negative replies do not require it. `BorrowedMmsResponse::read_specification` preserves any
validated returned specification, including one the peer supplied without being asked.
It borrows receive storage and retains names, selections and order. Fixed metadata stores
count and presence, not complete request identity; compare returned names/selections with
application-owned request state when required. Raw users can request the same validation
through `accept_received_read_response_with_specification`.

For exact identity, `CallerMmsReadContract::new` detaches the original Read into caller
bytes, preserving scoped names, order and AlternateAccess without fingerprints. It requires
specification-with-result. Explicit requests retain their own members; named requests require
an application-resolved member snapshot, stored separately from the original list name.
The complete request/snapshot and capacity are validated before writing any contract bytes.
Queue with `queue_read_with_contract` and accept with `accept_read_response_with_contract`;
substituted scope, order or selection leaves both client registries pending. Negative replies
use normal correlation. Request arrays may be released after construction; `into_buffer`
returns the entire caller buffer. Use the same contract on the same live association:
this explicit API does not bind client identity/reconnect generation, validate the remote
snapshot's provenance or refresh a changed named list.

Use `bind_read_contract(deadline, &mut contract)` for exclusive live-association ownership.
It queues the exact request and returns `CallerMmsReadSession`, borrowing both client and
contract until drop. `accept_response` applies the exact identity contract before retirement;
`queue_other` / `accept_other_response` / `cancel_other` keep independent service operations
separate and reject the reserved Read ID. Failed binding preserves active operations and
contract bytes. `expire_into` preserves all operations/output on insufficient capacity;
completion, valid late replies, explicit cancellation, successful abort or peer termination
end Read ownership. Drop locally cancels only a still-pending owned Read and leaves independent
operations active; it sends no wire Cancel. Pump through `acse_mut`/`process_next` while preserving
upper invariants; do not reset/reconnect the lower stack while borrowed. After drop, rebinding
is a new operation and named-list snapshots must be revalidated for the chosen association.
For automatic ID fencing, construct the client with `new_with_invoke_history` and
`CallerMmsInvokeHistory::new(&mut ids)`. Sorted caller storage retains every successfully
admitted ID for the association, including completed, cancelled and expired requests.
`ReusedInvokeId` rejects previously admitted IDs; `InvokeHistoryLimit` rejects a full history
before encoding/admission. Failed codec/lower admission consumes no ID. The history capacity
is the total operation budget per association, separate from simultaneous-operation capacity;
use a fresh association on exhaustion. `invoke_history()` exposes its immutable active prefix.
`into_parts_with_history` on the client or attachment error returns all owners; preserve that
same history object when reattaching the same live stack. Legacy `into_parts` discards history.
Reset/create history only for a new association; explicit raw/lower escapes remain caller-controlled.
For constant-memory ID allocation, attach with `new_with_invoke_sequence` and
`CallerMmsInvokeSequence::new(first)`. `queue_next` returns the successfully admitted ID;
failed encoding, metadata reservation or lower admission leaves the cursor unchanged.
Explicit `queue` IDs must be at or above the cursor: admitting a larger ID permanently
reserves all intervening IDs. Completion, cancellation and expiry never rewind it.
`invoke_sequence()` exposes the next ID and successful-admission count. After admitting
`u32::MAX`, `InvokeNamespaceExhausted` requires a new association; the allocator never wraps.
`queue_next` requires this policy and returns `InvokeSequenceRequired` for history/manual clients.
Recover all owners and either policy through `into_parts_with_invoke_policy` on the client
or attachment error, then reattach with `new_with_invoke_policy` after retiring raw pending
operations. Preserve the same policy for the same live association. Legacy `into_parts`
discards either policy, and `into_parts_with_history` discards a sequence policy.
Fresh policy creation and raw/lower escapes remain application-controlled; automatic
association reconnect and named-list snapshot refresh are not installed.
The existing `new` retains its application-managed reuse policy: local cancellation alone does
not fence late replies, so cancelled IDs must not be recycled while old replies can arrive.
`CallerMmsReadScheduler` binds several detached exact Read contracts to one exclusive
client borrow without allocating. `bind_read_scheduler(&mut contracts, &mut states)`
checks association phase, state capacity and duplicate/pre-existing IDs before writing
anything; it initializes only the used `CallerMmsReadState` prefix and preserves its tail.
Binding sends no requests. `queue(index, deadline)` admits one Ready contract and returns
its retained ID; failure preserves its state and every active operation. Each contract is
one-shot: Pending becomes Finished on completion, cancellation, expiry or termination.
Finished contracts cannot be queued again. Queue in increasing ID order when using the
monotonic invoke policy; the scheduler does not select deadlines or retry requests.
`accept_response` routes by the received ID through that contract's exact ordered
specification check before retirement, including out-of-order replies. Negative replies
use the shared correlation path. `queue_other`, `accept_other_response` and `cancel_other`
protect every reserved ID, including unused/finished contracts, while independent services
retain their own deadlines. `state`, `invoke_id`, `contract_index`, `pending_reads` and
`pending_count` expose scheduling and shared-registry state without mutable escapes.
`cancel(index)` finishes an unused contract or locally cancels a pending one; `expire_into`
is atomic on short caller output. Successful abort and peer termination finish the entire
set. Drop cancels pending owned Reads only and preserves independent pending operations.
No wire Cancel or remote rollback is implied. Preserve an invoke policy across detachment
(or manage ID non-reuse explicitly); local cancellation alone does not fence late replies.
Duplicate checks take O(n squared) work and response routing is linear, bounded by the
caller contract slice. No reconnect, named-list snapshot refresh, fair admission policy
or full IED/report/control runtime is installed by this scheduler.
Both `CallerMmsReadSession` and `CallerMmsReadScheduler` expose
`accept_information_report`, `accept_file_request` and `queue_file_response` through the
shared caller client codecs. Reports and peer file requests may interleave with active
Reads without completing them or changing their deadlines. Incoming and outgoing IDs
are separate namespaces, including equal numeric IDs. Report/file validation failures,
reply quota failures and lower backpressure preserve outgoing operation ownership and
invoke policy state. The returned views borrow retained input: finish using them before
receiving another PDU, and explicitly discard invalid or fully handled retained input.
These APIs do not interpret IEC report fields or install incoming correlation, exact-name
authorization, file handles, storage or an upload lifecycle manager. Those remain explicit
application responsibilities; no filesystem access is introduced.
With a `CallerMmsInvokeSequence` policy, `CallerMmsJournalSession::queue_next_fresh(now)`
selects the next unused ID and queues the current bound continuation through the same
validation/admission path as `queue_next(id, now)`. It returns the admitted ID, retains the
original query deadline and never consumes an ID on pending-page, query, codec, metadata
or lower-admission failure. Successful pages use distinct IDs without a growing history.
`queue_other_fresh(deadline, request, limits)` on journal, single Read and multi-contract
Read sessions queues an independent service with its own original deadline. Journal requests
still require the bound continuation path. The Read scheduler rejects a next ID reserved by
any Ready/Pending/Finished contract without skipping or consuming it; admit that Ready
contract in sequence order or explicitly manage subsequent IDs. Manual/history profiles
return `InvokeSequenceRequired`; an exhausted monotonic namespace returns
`InvokeNamespaceExhausted` and requires a new association. No automatic replay, reconnect
or snapshot refresh is introduced.
Bound single Read, multi-contract Read and journal sessions expose `phase`,
`queue_conclude` and `begin_release` through the shared caller client lifecycle. Both
Conclude and bound graceful Release require every outgoing operation to retire first,
including independent services; pending requests reject before lower admission. Complete
or locally cancel them explicitly, or use Abort for immediate termination. The Release
guard belongs to the bound sessions. The general typed client and raw runner retain their
explicit direct-release profile: pending requests remain on refusal and clear on accepted
release, without asserting a successful or rolled-back remote operation.
Lower admission failure preserves phase, scheduling/query state and invoke policy. A
Conclude refusal resumes Associated with Ready Read plans, journal cursor history and
the original deadlines intact; no IDs are reset or operations replayed. Positive Conclude
finishes unused Read plans and cancels a still-active journal traversal while retaining
its accepted cursor/usage history. Completed journal queries remain Complete. ACSE
cleanup is still explicit: `begin_release` supports direct release from Associated or
after Concluded. Release refusal restores that original phase and local plans; accepted
Release is terminal. New-association construction, reconnect and snapshot refresh remain
application-controlled. Lower pumping must preserve the bound stack's upper invariants.
Full IED scheduling/lifecycle, snapshot provenance/refresh and C polling integration remain in R6.6.

Construction requires a client runner without outstanding requests, before or after
negotiation. Failed attachment returns `BorrowedMmsClientAttachError::into_parts()`
for recovery of the untouched runner and storage. Queue metadata commits only after
encoding and lower admission succeed. Malformed, service/count mismatch and quota
errors preserve the invocation; completion, valid late responses, cancellation and
explicit expiration retire both registries. Release refusal and failed abort admission
preserve metadata; accepted release/abort clear it.

The effective operation capacity is bounded by both supplied slots and negotiated
invocations. Request arrays need only survive `queue`; response views borrow the receive
buffer until the next mutable call. `into_parts()` detaches the raw runner and storage;
active raw IDs then require explicit completion/cancellation before reattachment.
The adapter supplies no transport, allocator, clock, replay or pagination policy.
Full caller-owned IED/model/report/control/journal/file storage remains open in R6.6.


### Core unsolicited InformationReport

`variable_access::information_report` works without alloc. `BorrowedInformationReport`
uses the same variable/AlternateAccess and complete access-result views as Read/Write.
`encode_information_report_into(report, limits, output)` preflights the whole report,
including output capacity, before writing. `decode_information_report_borrowed` checks
the complete unconfirmed envelope, explicit variable/result count, identifiers,
selections and nested Data before exposing immutable exact-size/fused result iterators.
Named-list result counts remain unknown. Existing owned encoders/decoders share this
engine; `OwnedInformationReport::as_core()` borrows detached bytes without allocating.

`BorrowedMmsRunner::queue_information_report` uses caller transmit scratch and lower
queue admission without registering a confirmed ID. `accept_received_information_report`
and `BorrowedMmsClient::accept_information_report` decode the latest DATA with explicit
limits without retiring or renewing pending confirmed operations. Receive-buffer views
remain valid until mutation. Report-control-block interpretation, bounded delivery queues
and report runtime storage are separate layers and remain part of R6.6.


### Core resolved type discovery

`variable_access::type_description` provides core `decode_type_borrowed` /
`encode_type_into`, name-based `encode_request_into` / `decode_request` and
`decode_response_borrowed` / `encode_response_into`. `BorrowedType` references caller
`BorrowedTypeDescription` nodes or fully validated immutable wire bytes. Structures use
caller `BorrowedTypeComponent` slices and exact-size/fused component iterators. Array
counts are metadata; an element schema is stored once and is never expanded.

`TypeLimits` bounds PDU/standalone bytes, total nodes, component-name bytes and depth
(root one, hard ceiling 64). Duplicate named components, empty structures, invalid
precisions/float widths and unsupported extensions fail before publication. Encoding
validates and measures before modifying caller output and preserves unused tail.
Canonical output retains the existing BOOLEAN/default profile. Tree sizing avoids
exponential recursive measurement; traversal uses bounded recursive stack, and checking
structure-name uniqueness uses bounded pairwise comparisons. Owned codecs share this
engine and retain their existing signatures. Value conformance also works without alloc.

Raw polling offers `queue_get_variable_access_attributes` and
`accept_received_get_variable_access_attributes_response`. The typed client uses
`BorrowedMmsRequest::GetVariableAccessAttributes { name, limits }` and
`MmsResponseLimits::types`, returning `BorrowedMmsResponseValue::VariableAccessAttributes`.
Whole tree validation precedes ID retirement; quota/malformed failures preserve the
original invocation. Receive views live until the next mutable runner call. The supported
resolved name-based profile remains provisional; address requests, named-type references,
ACL/meaning extensions and packed types remain unsupported. Full caller-owned IED/schema
runtime storage remains open in R6.6.


`BorrowedType::check_value(value, type_limits, data_limits)` validates the entire schema
and Data tree without encoding temporary buffers, then checks type identity, precision,
collection cardinality, bit padding, fixed/max string sizes, UTF-8 scalar counts, float
format and binary-time form. A well-formed type mismatch returns `Ok(false)`; malformed
schemas/Data and quota failures return an error. `accepts_value(value)` uses default
quotas and returns false for both mismatch and validation errors. Application nodes,
validated wire schemas and borrowed Data views use the same rules. BCD precision uses
integer digit counting without allocating text. The existing owned
`TypeDescription::accepts_value(&Data)` delegates to this engine without temporary
allocation; constructing its owned containers still requires alloc. Existing provisional
time/precision acceptance is preserved, without adding normative conformance claims.


### Core file services

`file_service` supports Open/Read/Close, Obtain (without third-party source server),
Rename/Delete and Directory without alloc. `BorrowedFileName::from_slice` references
application component slices; decoded names borrow immutable wire contents and have
exact-size/fused iterators. `BorrowedDirectoryEntries` similarly uses application entry
arrays or fully validated directory pages. `BorrowedFileRequest` /
`BorrowedFileResponse` cover the complete existing supported profile.

Use `encode_file_request_into` / `encode_file_response_into` with `FileLimits` and caller
output. All semantic/quota/capacity failures preserve the output, and success preserves
unused tail. `decode_file_request_borrowed` / `decode_file_response_borrowed` validate
complete content before exposing views. `decode_file_directory_response_borrowed` exposes
a typed whole page. Scalar response decoders remain available in core. Existing owned
wrappers use this engine and retain signatures/wire defaults; the legacy infallible
FileRead encoder retains its unrestricted chunk size, while the new core encoder applies
explicit `max_read_size`. Strict BOOLEAN/default/name/integer profiles are unchanged.
Timestamp contents remain opaque; this is structural validation, not a new normative
GeneralizedTime acceptance claim. File names are protocol components, never local paths.

Raw polling uses `queue_file_request` / `accept_received_file_response`. The raw caller
selects the expected operation. The typed client queues
`BorrowedMmsRequest::File { request, limits }`, saves `MmsOperation::File` and decodes via
`MmsResponseLimits::files`; wrong-service/malformed/quota failures preserve the original
request, and complete valid responses retire its ID. Request names need only survive
queueing. Response names/pages/chunks borrow receive bytes until the next mutable call.
`queue_file_response` on either runner/client admits a reply to an application-approved
incoming/reverse request with negotiated PDU limits, without changing outgoing IDs.
The application owns incoming correlation, exact source-name authorization, handles,
chunks, deadlines and bounded upload/directory continuation policy. No filesystem,
automatic transfer, replay or path conversion is installed. Caller-owned full IED/file
runtime storage and remaining C continuations remain open in R6.6.


### Core ReadJournal

The core `journal` module provides ReadJournal without alloc. `BorrowedJournalQuery`
references caller filters and a `BorrowedJournalCursor` with both TimeOfDay and opaque
entry ID. `encode_read_journal_into` and `encode_read_journal_response_into` validate
fields, nested Data, page progress, quotas and output capacity before writing; errors
preserve all output and success preserves unused tail. Server encoding takes caller
`BorrowedJournalDataEntry` arrays and `BorrowedJournalEncodedVariables::from_slice`;
valid Data encodings are preserved byte-for-byte. The encoder retains the existing
data-form profile with unspecified originating application.

`decode_read_journal_request_borrowed` and `decode_read_journal_borrowed` validate
whole PDUs before exposing filters/pages. Entries and variables have exact-size/fused
iterators over immutable receive bytes. Data, annotation and optional event-condition
forms retain existing support; event states are 0..=2. Originating ApplicationReference
is a bounded complete BER SEQUENCE with opaque contents. `JournalLimits` bounds whole
PDU bytes, entries, variables, IDs, text and each Data tree. Four/six-octet TimeOfDay
requires milliseconds below one day; dates retain the existing opaque interpretation.
Select `JournalVariableEncoding` explicitly; no detection/fallback is performed.
Signed entry counts must be nonzero. More-follows accepts the existing nonzero BOOLEAN
profile, defaults false and cannot accompany an empty page. Owned APIs share this engine.

Raw polling uses `queue_read_journal`, `accept_received_read_journal_response` and
`queue_read_journal_response`. The typed client queues
`BorrowedMmsRequest::ReadJournal { query, limits }`, saves `MmsOperation::ReadJournal`
and decodes with `MmsResponseLimits::journal`, returning a borrowed complete page.
Malformed, wrong-service and quota failures retain the original invocation; complete
valid replies retire it, including a valid expired reply with a deadline error. Server
page admission does not alter outgoing invocation IDs. Request slices need only survive
queueing; response views survive until the next mutable call.

`CallerJournalTraversal` keeps a fixed borrowed query/deadline, remaining signed entry
count, and aggregate page/entry/PDU-byte/cursor-comparison limits without allocation.
Supply independent `CallerJournalCursorSlot::new(bytes)` buffers for every accepted
cursor, plus one for an initial `after` cursor when present. Each buffer must fit time
and opaque identity together. All accepted cursors are retained, so duplicate identities
with the same time are rejected within a page and across pages, including the initial
continuation. No numeric ordering of opaque identities is inferred.
`query(now_ms)` preserves original filters/range and supplies the last retained cursor;
`encode_request` supports admission retries without advancing state. `validate_response`
preflights a complete response without mutation; `accept_response` validates and commits
usage/history. Every Result failure preserves traversal counters/state and cursor bytes.
The cursor comparison budget charges logical scans for accepted pages; preflight/commit
repeat bounded scans and rejected attempts do not consume accepted usage.
A continued page is rejected if it exhausts a whole-query budget before the requested
count is reached. The final page can use the exact budget. Reaching the original signed
count ends traversal even when the peer advertises more. `i32::MIN` counts retain their
direction without overflow. `cancel()` cancels locally; it does not send protocol Cancel
or retire transport operations. `into_slots()` recovers original cursor storage/metadata.

`BorrowedMmsClient::accept_journal_response(id, now, traversal)` checks original typed
operation identity/service and traversal admission before retiring the operation. A
malformed/cyclic/over-budget page preserves both operation registries and traversal for
explicit retry or cancellation. If traversal admission succeeds but the operation's
original deadline has expired, normal valid-late retirement applies without advancing
traversal. Use ordinary `accept_response` for negative replies. Queue each next
`BorrowedMmsRequest::ReadJournal` from `traversal.query(now)` with the original deadline
and page limits. The application must keep the traversal on its original association;
this helper does not yet bind it to the full IED lifecycle or aggregate entry results.
Entries borrow receive bytes, while retained cursors remain independent of receive-buffer
reuse.

`CallerJournalStore` retains one journal in independent `CallerJournalRecordSlot` buffers.
`attach(name, slots, limits)` accepts empty or retained slots and validates all entries,
unique retained opaque IDs, contiguous used slots, key order and aggregate byte/record
quotas without mutation on failure. `append(data_entry, time_key)` validates and encodes a
complete data entry before publishing metadata. `append_response(single_entry_pdu, key)`
retains exact validated BER for data/event/annotation entries, independently of receive
storage. There is no automatic eviction. `remove_oldest(count)` explicitly drops oldest
metadata and rotates slot owners within the used prefix without copying/clearing payloads;
later appends reuse freed buffers. `into_slots()` recovers retained metadata for reattachment.
Short-slot, malformed-value, duplicate-ID and decreasing-key failures preserve every
record byte and metadata field. Successful appends preserve the unused buffer tail.

`encode_read_response_into(id, query, time_key, page_limits, output)` implements an explicit
local policy: inclusive starts, exclusive exact time/identity cursors, forward/reverse
append order and nonzero signed count limits. Filtered pages include only matching records
and requested variables; unfiltered pages preserve complete entry BER. Filtered Data uses
the common canonical writer and retains event/application metadata. Annotation/event-only
records are returned without filters; they have no matching variable tags for filtered
queries. The variable encoding must match the store's explicit profile.
Record keys must be nondecreasing at append time. For time selectors the application maps
TimeOfDay to the same ordered keys; the converter is called once per selector before
encoding. No date/epoch, four-octet day rollover or opaque-ID numeric order is guessed.
Unknown/evicted start/cursor identities or mismatched cursor time fail explicitly.
Page PDU limits trim selected entries with more-follows; output capacity is checked against
the resulting complete page without truncating to fit a short output buffer. Query, clock,
quota and output errors preserve all output/store bytes. Typed server handlers can call
the unrestricted encoder after application authorization, or choose
`encode_read_response_authorized_into` with `CallerJournalAccessPolicy`. Its
`authorize_read` and `authorize_entry` callbacks both default to denial. Complete query,
selection, page quota and output-capacity checks run before callbacks; the aggregate
receives the original query and final page metadata, then selected entries are checked
in response order. Entry views include retained records, clock keys and the original
variable filters for trusted policy inspection. Denial rejects the whole page without
skipping entries or changing pagination; output and retained records stay unchanged.
Empty pages still require query permission. Bind actual authenticated association
context in the policy; clock/policy side effects are not rolled back. Time conversion
runs once per selector, and publication runs without additional callbacks. Denials use
`CallerJournalAccessError` with an optional response-entry index; the server must map
errors to its selected wire profile. No append/eviction/LogControl policy is installed.
End-to-end protected caller client/traversal/server/store polling has local regression coverage.
For association-bound polling, `BorrowedMmsClient::bind_journal_traversal` creates a
`CallerMmsJournalSession` borrowing an idle associated client and a fresh traversal
exclusively. `queue_next` derives the exact continuation, limits and original absolute
deadline from that traversal; only one page ID can be pending. `accept_response` admits
the correlated page before retiring its ID, retaining malformed/unknown/cycling responses
for explicit retry/discard. Confirmed Error/Reject retires the operation and cancels the
query. Terminal association events cancel it; the upper client cannot be reused or
reconnected while exclusively borrowed. Lower pumping through `acse_mut` must preserve
upper protocol state. No session-number allocator or global atomics are used.
`cancel` retires an outstanding local operation then cancels traversal; it sends no wire
Cancel. Dropping an active session cancels traversal but leaves any pending client ID
for explicit recovery/cancellation through the client. This prevents implicit reuse of
accepted cursor history across clients/reconnects. Build a new traversal for a new query;
initial continuations remain an explicit application input. Complete traversals retain
usage/history on drop. This exclusive API handles one outgoing journal query. Incoming unsolicited reports and
reverse file requests can be processed during or between its pages:
`accept_information_report` validates the report without retiring the journal ID;
`accept_file_request` validates the peer request using the shared file decoder, while
`queue_file_response` answers an application-approved request without changing journal
history. Incoming and outgoing invocation namespaces remain independent, even when
numeric IDs match. Report/file validation and response-admission failures preserve the
outgoing journal operation. These APIs install no report interpreter, authorization,
filesystem adapter or incoming file-handle scheduler. The ordinary caller client also
exposes `accept_file_request` with the same ownership rules. Concurrent outgoing services use `queue_other` with their own original deadlines and
caller metadata slots. Typed and raw ReadJournal are rejected there; `queue_next` and
`queue_next_fresh` are the bound continuation paths. `response_invoke_id` validates a confirmed envelope for
explicit routing, without completing any operation. Use `accept_response` for the journal
ID and `accept_other_response` for another ID; either wrong path fails before retirement,
including negative replies. `pending_operation`/`pending_count` expose shared registry
state. `cancel_other` cancels a neighbouring service, while `cancel` cancels only the query.
Independent services remain client-owned after query cancellation/drop.
`expire_into` uses the shared sorted registry and caller ID output. Short output preserves
all IDs, output and query state. An expired neighbouring operation does not alter journal
history; expiry of the page or the query deadline between pages cancels traversal only
after successful expiry preflight. All operations remain explicitly caller scheduled;
no fairness, priority or IED action scheduler is installed. Full IED lifecycle and runtime
log/control/service-scheduler integration remain open in R6.6.
 Remaining runtime log producers/LogControl triggers, full IED lifecycle integration,
wire error mapping and independent normative selection/clock/retention acceptance remain
open in R6.6.
Full caller-owned IED/journal runtime storage and C continuations remain open in R6.6.
The existing standard/profile verification remains PROVISIONAL.


### Core typed server dispatch

`server::CallerMmsServiceAdapter` supplies typed dispatch without alloc over the
existing server association and composed runner. Implement `CallerMmsServiceHandler`
or supply a callback receiving `BorrowedServerRequest` plus explicit response scratch.
Wrap it with `CallerMmsServiceAdapter::new(&mut handler, ServerServiceLimits)` and use
`BorrowedServerAssociation::dispatch_confirmed_pdu_into` or
`BorrowedMmsRunner::dispatch_received_pdu`. The handler receives the original invoke ID
and a completely validated `BorrowedMmsRequest`; the adapter never supplies Raw.
Supported requests are Identify, Status, GetNameList, Read/Write, variable type discovery,
named-list Define/GetAttributes/Delete, the existing seven file operations and ReadJournal.
Unsupported services are explicit errors with no opaque fallback or automatic wire mapping.

`decode_server_request(input, &limits)` exposes the same whole-request decoder separately.
`ServerServiceLimits` bounds complete PDUs, confirmed envelopes/Identify strings, negative
error fields and all existing service payloads; nested Data/selection/schema and file/journal
quotas apply before the application is called. GetNameList domain and continuation names
also obey identifier-length limits. Negotiated server policy adds its independent bounds.
Request views borrow immutable input and must be consumed before receive storage is reused.

After the callback, `validate_server_response(request, bytes, &limits)` checks the original
invoke ID, service tag/construction, complete response payload and quotas. Explicit Read
and every Write must return the request-derived result count; Read by unresolved named
list has no known count. A positive Read must include its specification when requested;
malformed or missing specifications fail before publication. Returned explicit-request
names, order and selections must also match the original request. Correlated Confirmed Error and confirmed-request Reject are
accepted; Reject must carry the original ID. Invalid reported lengths, malformed/wrong
service/count replies and quota failures never publish output. Association dispatch releases
the incoming reservation on every Result outcome and preserves other pending requests.
Scratch and application effects may change on failure and are not rolled back; panics are
outside the Result cleanup contract. Direct dispatch retry can call the handler again.

In the composed runner, a validated response awaiting lower queue admission is retained
by `prepared_response`; retry it with `retry_prepared_response` to avoid repeating the
handler or application effects. An invalid handler response is not a prepared reply.

`CallerMmsLocalDataServices` is a ready protected handler for explicit/named projected
Read, selected Write, DefineNamedVariableList, GetNamedVariableListAttributes and
DeleteNamedVariableList. It borrows the retained model/registry, one fixed visibility
association, a policy implementing both access/management traits, and explicit
`CallerMmsDataServiceBuffers` (candidate buffers and Write-result slots). No request
arrays, result arrays or Data containers are allocated internally. Default policy methods
deny. Bind authenticated evidence in the application policy; association numbers only
select visibility. Wire-defined lists are model-bound and locally deletable; preconfigure
protected/static definitions directly in caller storage when required.
The constructor checks that Read Data output limits fit the paired response profile.
Use `adapter()` to obtain `CallerMmsServiceAdapter` with matching complete-PDU/member/Data
limits. All replies use the existing codecs. Mutation replies are completely measured
and checked against caller output capacity before any publication; Write additionally
validates all candidates and permissions before committing. Result/candidate workspace
and callback effects may change on failure, but retained model/list and output bytes
are preserved. Raw caller dispatch caps handler scratch by final output capacity and
confirmed-PDU policy; typed dispatch also caps it by its PDU profile before callbacks.
This prevents a short output region from failing only after an application mutation.
Use `clear_association_definitions` explicitly after peer teardown to clear only owned
list metadata without scrubbing bytes; the handler does not close transport automatically.
This facade selects the explicit local whole-batch atomic Write policy. It does not
claim normative partial Write semantics or automatically map local failures to wire
errors. Read specification-with-result returns the resolved members and original selections;
its complete response is preflighted before named-list/batch/member access callbacks.
Journal/report/control/file runtime producers,
other services and full IED integration remain outside this handler. Unsupported
requests fail explicitly. Keep negotiated response limits consistent with the server
profile and route other services/error mapping through an application composition.

The adapter installs no model, authorization policy, allocator, clock, side-effect rollback,
negative-error mapping or automatic replay. Full caller-owned IED/model/data-set/report/
control/journal/file storage remains open in R6.6; device acceptance remains open in R6.7.


### Caller-owned model values

`server::CallerMmsValue` retains a complete validated MMS Data value in an application
byte buffer without allocating. `attach(storage, used_length, optional_schema,
data_limits, type_limits)` validates the used prefix, all nested Data and the optional
resolved `BorrowedType` before retaining storage; no bytes are changed. Failed attachment
returns `CallerMmsValueAttachError::into_parts()` with the untouched original buffer and
validation error. Storage and schema remain borrowed for the value's lifetime.

`value()` borrows decoded Data from the retained prefix; `encoded()` borrows its complete
wire bytes. `set(BorrowedData)` validates the whole value/schema, measures capacity and
stores canonical Data only on success. `set_encoded(bytes)` preserves complete accepted
BER bytes exactly after the same validation. Malformed/quota/type/capacity failures leave
all buffer bytes and used length unchanged; successful writes preserve unused tail.
`CallerMmsValueError::TypeMismatch` distinguishes well-formed schema mismatch from
`Codec` failures. `into_storage()` returns the original buffer and current used length
without clearing bytes. The immutable views prevent simultaneous mutation through Rust
borrowing. No allocator, schema copy or temporary owned Data container is needed.

Application `CallerMmsServiceHandler` implementations can read this value into borrowed
Read results and store decoded Write values. Check authorization, request name/selection,
response capacity and side-effect/event policy before changing model state. The value
primitive only guarantees atomic replacement of one value; it does not supply multi-value
transactions, object lookup, data-set registries, report triggers, persistence or complete
IED runtime state. Use CallerMmsModel for named values and explicit local batch policy;
full IED services/runtime remain open in R6.6.


### Caller-owned named model

`server::CallerMmsModel` borrows an application array of `CallerMmsVariable` rows,
each containing an immutable scoped `ObjectName`, a `CallerMmsValue` buffer owner and
a local writable flag. `attach(rows, CallerMmsModelLimits)` validates all name components,
row capacity and uniqueness without sorting, copying or changing any row/value bytes.
Failed attachment returns the original array through
`CallerMmsModelAttachError::into_parts()`. VMD, domain and association scopes remain
distinct. `len`, `name_at`, `get` and `writable` expose registration order and exact-name
lookup; `into_rows()` reclaims the original array for application value/buffer recovery.
Association-specific names require application association ownership; this registry
itself installs no association identity or authorization policy.

`CallerMmsValue::validate(value)` preflights complete Data/schema and byte capacity,
returning canonical length without mutation. `CallerMmsModel::validate_writes` checks
a whole caller `CallerMmsWrite` slice: batch quota, duplicate targets, exact lookup,
local writable flags and every value's schema/Data/storage limits. `write_atomic`
commits only after this complete preflight. Any Result failure preserves all byte buffers,
used lengths and registration metadata; errors identify the failed assignment. Duplicate
whole-value targets are rejected. Success preserves unused tails and registration order.
No callback or event hook runs between validation and deterministic commit. An internal
invariant violation can panic; safe Rust cannot mutate names/schema/input between stages.
Lookup is bounded linear traversal; uniqueness and duplicate checks use bounded pairwise
comparisons. The application supplies all row/value/write storage and chooses finite limits.

`validate_members(variables)` checks complete specifications, the read/member quota and
exact model lookup. `read_into(variables, results)` fills caller result elements in member
order after complete validation and capacity preflight; repeated read targets are allowed.
Returned values borrow only model buffers, and unused result elements remain unchanged.
`write_variables_atomic(variables, values)` accepts decoded member/value views directly,
with count, duplicate-target, writable, schema and byte-capacity checks before mutation.
It needs no temporary assignment array. `max_read_items` and `max_write_items` bound
these operations separately. Read and member binding execute single-result AlternateAccess
Index/Component selections and nested paths directly over retained model bytes. Array
indices are zero-based and checked against the actual element count. Named structure
components require the retained resolved schema; no guessed position/name mapping is used.
Schema may borrow caller nodes or validated type-discovery wire storage. The model's
`max_alternate_access_depth` bounds nested paths through the common codec validator.
`Selection { index, step, reason }` identifies the member, path step and model/schema
failure, including missing schema, absent component, wrong container kind or bad index/range.
Read output remains unchanged even when a later member/path fails. Terminal IndexRange
and AllElements selections return one Array result borrowing the selected immediate
children; a one-element range retains Array shape. Bounds use checked arithmetic and
zero-length ranges are rejected by the shared request codec. Prefix Index/Component
steps can precede a terminal range. `BorrowedDataValues::get_range(start, count)` is the
common zero-copy view helper for slice/wire/owned sources; it retains whole child TLVs
and exact-size fused traversal, returning None for overflow or out-of-bounds ranges.
Unlike MMS IndexRange, this generic view helper permits an empty range at the end.
The element-view `read_into` API rejects range continuations and branch aggregation
because their result needs projected containers. Use the direct response encoder below
for those profiles. The whole-value write API rejects selections; use staged selected writes below.
No parent value is silently returned or overwritten.

`CallerMmsModel::measure_read_response(invoke_id, variables, limits)` preflights the
complete projected response and returns required bytes. `encode_read_response_into`
emits it straight into caller byte storage without temporary result/Data arrays. A path
continuing after IndexRange/AllElements applies its remaining steps to each selected
source element and retains an Array of results. Selection execution shares the existing
model resolver, Data validator/encoder and confirmed Read response envelope.
All Result failures preserve the whole output and model; success preserves the unused tail.

`CallerMmsReadLimits` bounds selected Data size/depth/value/octet quotas per result,
complete response bytes and deterministic path/leaf visits across sizing and emission.
The work budget covers repeated traversal during sizing; it is not a wall-clock deadline.
Repeated branches and synthetic containers count toward output quotas. Each encoder pass
starts an independent work budget over immutable inputs. Request and output depth bound
recursion; choose limits for the target stack. No allocator, application callback or I/O
runs during preflight/encoding.

`allow_branch_structure` defaults to false. Opting in applies the existing provisional
local ordered-Structure interpretation: each branch contributes one field in request
order, labels remain metadata, and duplicate named labels are rejected. This experimental
profile does not establish normative ISO/IEC branch semantics; independent verification
remains open. The ordinary element-view reader continues to reject branch aggregation.

`write_selected_atomic(variables, values, limits, scratch)` supports whole values,
Index/Component/nested paths, ranges/AllElements and per-element range continuations. Supply one independent `CallerMmsWriteBuffer`
per member. It rebuilds complete canonical candidates using the same Data writer, then
checks every candidate against its retained model schema/Data limits and actual model
byte capacity before committing any target. `CallerMmsValue::validate_encoded(bytes)`
provides the same full encoded-value preflight without mutation.

`CallerMmsWriteLimits` bounds incoming proposed Data, complete candidate bytes and
selected path/leaf visits across sizing/emission. Request depth and retained source Data
limits bound reconstruction; choose them for the target stack. Duplicate parent objects
are rejected even for different selected fields.
A range/AllElements write supplies an Array with exactly one replacement per selected
source element. A one-element range still requires Array shape. Remaining path steps
apply to each corresponding element; nested ranges require the correct Array count at
every level. `ReplacementCount { index, step, expected, actual }` identifies the member
and failing range step. Wrong replacement kind reports `ExpectedArrayReplacement`.
The complete source array keeps its size; unselected array elements and structure fields
retain their values. Late inner count/type failures preserve every object in the batch.
Experimental branch writes require `CallerMmsWriteLimits::allow_branch_structure = true`
(default false). The proposed value is a Structure with one child per branch, in request
order; labels are metadata and must be unique when present. Exact, ancestor/descendant,
range and AllElements intersections are rejected against the original model/schema before
branch staging. Disjoint fields under a shared range are allowed. This is a provisional
local interpretation requiring independent normative verification.
Use `CallerMmsWriteBuffer::with_branch_scratch(primary, secondary)` for multiple branches:
each caller buffer must fit a complete intermediate candidate. A single branch needs only
the primary buffer. The second buffer holds the previous candidate while the next overlay
is encoded into the first. Every intermediate candidate validates against retained Data,
schema and capacity limits. The branch work budget covers pairwise intersection checks
and all overlays together. `prepared()` is published only after every branch validates;
`into_buffers()` recovers both buffers and the final validated prefix length.
No allocator, callback or event hook runs between complete staging and deterministic
commit. This is the existing explicit local transaction policy, not normative MMS Write
atomicity or automatic server authorization.

Every Result failure preserves all retained model bytes and lengths. Scratch is working
memory and may change during a failed batch; a slot publishes `prepared()` only after its
complete candidate validates. That prefix is the last validated candidate, not a resumable
commit token. Unused scratch slots and committed model tails remain untouched. Scratch
bytes beyond every intermediate encoded/copied prefix remain untouched; bytes from an
earlier larger candidate can remain after the final prefix. Original primary scratch is
recoverable through `into_storage()`; use `into_buffers()` to recover both buffers.

`write_selected_logged_atomic(variables, values, limits, scratch, journal, record)`
adds one journal snapshot to the same local transaction. `CallerMmsJournalRecord` supplies
an opaque unique entry ID, occurrence time, application time key and exactly one unique
label per original Write member. Whole values, paths, ranges and opt-in disjoint branches
use the existing staging engine. The journal contains complete resulting parent objects,
including untouched siblings, in original member order; it does not log only projected
selected leaves. Names/scopes remain model identities; labels are an explicit application
mapping and must satisfy journal string limits.
Every candidate validates before journal admission. Journal duplicate ID, time/key,
label/Data, quota or buffer failures preserve every model and journal byte/metadata field;
working scratch may change. After complete admission, journal/model publication uses
immutable staged values and the common journal/Data writers without allocation or
callbacks. No temporary variable-pair array is needed. `CallerMmsLoggedWriteError`
distinguishes model, journal, label-count and duplicate-label failures.
Server handlers must authorize first and preflight wire success-response capacity before
calling this API. A prepared reply retry must reuse its response rather than replay the
mutation. This explicit snapshot policy does not install automatic LogControl triggers,
reports, clock conversion, eviction, association authorization or normative MMS Write
transactions. Runtime producer and full IED lifecycle integration remain open.

Protected caller-model variants use `CallerMmsAccessPolicy`: `authorize_batch` and
`authorize_member` both default to false, and both must permit before publication.
`CallerMmsDenyAll` is the explicit deny default. Bind authenticated association/principal
evidence in the application policy; names or successful ACSE/TLS do not establish access.
`CallerMmsAccessBatch` exposes the complete original member order and proposed Write values.
`CallerMmsAccessRequest` exposes the exact scoped name/AlternateAccess, current parent,
original proposed value and fully validated resulting parent. Views last only for the
callback; a policy cannot retain them across mutable publication in safe Rust.

Use `encode_read_response_authorized_into` for projected Read,
`write_selected_authorized_atomic` for selected Write and
`write_selected_logged_authorized_atomic` for combined model/journal publication.
Complete model/request/candidate validation precedes authorization callbacks; Read also
preflights output capacity. Aggregate permission is checked once, followed by members in
request order until denial. `AccessDenied { index: None }` identifies aggregate denial;
`Some(index)` identifies a member. Denial preserves model/journal/output bytes; Write
scratch and external callback effects may change. Journal admission follows permission,
and no policy callback runs during immutable model/journal publication.
For retained lists, `encode_named_read_response_authorized_into` and
`write_named_selected_authorized_atomic` additionally require `authorize_named_list`
(default false) before batch/member permission. The callback receives the retained list
name, owner, exact ordered selections and visibility association ID. That ID is not
proof of authentication. Invisible lists fail before callbacks; invalid model requests
and short Read output also fail before callbacks. List denial reports aggregate
`AccessDenied`. Protected management uses `CallerNamedListManagementPolicy` with default-denying
`authorize_attributes`, `authorize_define`, `authorize_delete` and `authorize_delete_match`. Choose
`define_authorized` for unbound definitions or `define_projected_bound_authorized`
for complete model projection validation. Codec, owner, duplicate, quota and slot-capacity
checks precede policy callbacks; association-specific owners must match the supplied
visibility association. `delete_authorized` validates complete local selection/counters,
then requires aggregate and each unique visible match permission, including protected
(non-deletable) matches counted in the response. Denial rejects the whole local transaction;
it does not skip lists or alter counters. Empty selections still require aggregate permission.
Successful deletion clears only deletable metadata and preserves all buffer bytes.
No callbacks run during publication. Bind trusted association evidence and preflight wire
response capacity in handlers; policy effects are not rolled back. Management denials
use `CallerNamedListError::AccessDenied` with an optional matched-definition index.
`encode_attributes_response_authorized_into` resolves association visibility, validates
all retained member selections against response limits and checks complete output capacity
before `authorize_attributes`. Its trusted view contains the exact definition, owner,
deletion flag and encoded response size. Permission only allows attribute disclosure;
it grants no Read/Write access to referenced values. Denial leaves the whole output
unchanged. Attribute responses use the shared codec and preserve ordered AlternateAccess.
Exact remove, administrative enumeration and association teardown remain separate application
primitives; protected methods do not install a default server policy. Broad Delete
semantics and member constraints remain subject to independent normative verification.
Existing unrestricted methods remain explicit application primitives and do not install
this policy. Server handlers must select the protected APIs, bind their actual association
context, authorize list management/journal/other services separately, preflight responses
and map errors to the chosen wire profile. Full IED authorization/veto and wire mapping
remain open. These core guards do not allocate or depend on OS/security runtime types.

This is an explicit local application transaction API, not normative MMS Write atomicity
or a changed default server policy. Typed service handlers can resolve decoded names,
read borrowed values, preflight responses and apply this batch policy explicitly. Normative selection/projection/branch verification, model-bound IEC data sets, report/control/journal/file
runtime, event delivery, association authorization and full IED storage remain open in R6.6.


### Caller-owned named-list registry

`server::CallerNamedListRegistry` retains MMS named-variable-list definitions in
independent application `CallerNamedListSlot` byte buffers without alloc. It supplies
storage for the data-set layer; it does not replace the full IEC data-set/report runtime.
Slot construction preserves bytes and starts empty. `attach(slots, CallerNamedListLimits)`
validates fresh or explicitly detached retained slots before publication; failed attachment
returns untouched slots through `CallerNamedListAttachError::into_parts()`. Limits bound
active definitions, per-association definitions, total members, complete definition bytes
and the existing name/member/AlternateAccess profile.

`define(definition, owner, deletable)` validates every field and quota before selecting
the first unused slot large enough. It stores a canonical complete definition using the
shared codec; original request bytes/invoke IDs are not retained. Strings, member order
and AlternateAccess then borrow the independent slot rather than receive storage.
Success preserves unused tails; every Result failure preserves all bytes and metadata.
No eviction, compaction, allocator or fragmentation fallback is installed. Names in
association scope require an opaque owner ID; VMD/domain names require None. IDs have
no reserved zero value. Duplicate exact names are rejected within the same owner/scope,
while different associations can retain the same association-specific name.

`get(name, association)` and `visible(association)` expose only global VMD/domain lists
and that association's owned lists. Supply a trusted application association identity;
no authentication or peer object-scope filtering is installed. `definition_at(index)`
is administrative inspection without peer visibility filtering. `CallerNamedList::attributes()`
borrows the common GetNamedVariableListAttributes response directly. `remove` requires
an exact visible name and the local deletable flag. `clear_association` explicitly discards
all of that owner's metadata on teardown, including non-deletable owned lists, while
preserving global/other-owner definitions and all buffer bytes. `into_slots()` retains
metadata for validated reattachment; consuming an individual slot recovers bytes/used
length without standalone metadata resume. Immutable views prevent simultaneous mutation.

The typed server adapter supports application Define/GetAttributes/specific Delete
handlers over this registry. The application preflights response capacity, owns wire
error mapping and selects association/authorization policy. Unbound `define` preserves
AlternateAccess without executing it or establishing IEC member validity.

`define_bound(model, definition, owner, deletable)` additionally resolves every supported
member/selection against the model before retaining the definition. `read_named_into(model, name,
association, results)` resolves a visible list and fills caller results in definition order.
Result views borrow the model independently of registry storage, so the definition can be
removed while read views remain valid. `write_named_atomic(model, name, association,
values)` applies the same explicit local batch policy directly to decoded value views.
Unknown/invisible lists, member errors, count mismatch, read-only targets and late value
failures preserve model bytes; failed reads preserve every caller result element.
Typed polling fixtures cover selected array reads and bound Define/GetAttributes/Read/Write/Read/Delete
through actual association transport with no alloc.

`define_projected_bound(model, definition, owner, deletable, limits)` binds definitions
with range continuations and optional experimental branches using projected validation
with invoke ID zero. `encode_named_read_response_into(model, name, association, invoke_id,
limits, output)` emits a visible list directly; it checks actual response size and policy
again. Binding does not retain the read limits or enable branches for future operations.
The caller supplies the policy on every operation. Definitions remain independent of
receive bytes, and all preflight failures preserve slots and output.

`write_named_selected_atomic(model, name, association, values, limits, scratch)` applies
that staged path/range/opt-in disjoint branch write policy to a visible retained definition. It uses the same
member order and schema/storage preflight. Other owners remain invisible; branch
writes and repeated parent objects are rejected, with model bytes preserved.

`preview_delete(request, association)` validates the complete request and computes
matched/deleted counters before mutation, allowing wire response capacity to be checked.
`delete(request, association)` repeats that preflight and clears only eligible metadata;
all buffer bytes remain unchanged. This explicit local policy supports Specific names,
Association lists owned by the caller, one exact Domain and VMD lists. Specific duplicates
match a retained definition once; absent/invisible names do not match. Protected lists
count as matched and remain retained. Domain requires a domain identifier; broad scopes
reject explicit names, and other scopes reject a domain. Invalid combinations, quotas
and late invalid identifiers preserve all slots. Authentication/authorization and any
application veto remain outside this operation; no callbacks run during commit.
Broad-scope normative conformance remains provisional and requires independent verification.

Normative selection/projection/branch/Delete verification, IEC member constraints, report bindings/
triggers, automatic wire error mapping and complete IED runtime remain open in R6.6.
