# Development and release

The owned SCL report C bridge has a local native Windows GNU consumer/server harness:
after building `openiec61850-ffi` and regenerating its public header, run
`python tests/interop/run-scl-report-test.py`. It compiles an independent C consumer
against our DLL and checks both report classes, metadata refusal and explicit release.
It does not use upstream source/linkage and establishes local ABI/workflow evidence.
For captured-frame SCL multicast binding, `python tests/interop/run-scl-multicast-test.py`
compiles a separate C consumer against the same DLL and exercises six tagged/untagged
GOOSE/SV profiles without opening a capture interface. This is local ABI evidence.
Both consumers also exercise detached typed ExtRef projections and scalar/result-copy
APIs. The report harness additionally observes live schemas, transfers a projection into
the GI/delta state, refuses mismatched metadata/types and tests admitted cancellation.
Set `CC` to a Windows GNU compiler executable if several toolchains coexist;
otherwise the harness resolves the compiler's full path from `PATH` before launching it.

This is the canonical engineering, maintenance and release policy. The
[user guide](USER_GUIDE.md) describes available behavior; the [roadmap](../ROADMAP.md)
contains remaining work. Standards provenance and test evidence belong in
[standards and verification](STANDARDS_AND_VERIFICATION.md).

## Architecture and ownership

The original project mark is maintained in `docs/theme/favicon.svg`: connected
IED nodes and a sampled signal inside an open contour. The same SVG is used in
the handbook, navigation, browser tab and repository overview; it contains no
third-party artwork or IEC/upstream marks. Keep it readable in both handbook themes.

The dependency layers are BER → OSI TPKT/COTP/session → presentation → ACSE → MMS.
SCL provides checked type/instance models; the server maps them to live MMS services.
Ethernet handles GOOSE/SV separately. SNTP is a separate protocol crate over the
platform connected-datagram boundary; it does not alter system time. Platform and security adapters provide transport,
clocks and optional protection. The FFI crate owns the C boundary.

Codecs perform no I/O. State machines do not depend on an async runtime. Ownership,
networking, clocks, storage and randomness enter at explicit boundaries.
The typed client belongs to the MMS crate, the information model to SCL and the
application server to the server crate. Do not create empty crates solely for a diagram.

Rust 2024 and the workspace MSRV apply to library code. Borrowed decoding is preferred;
owned models, queues, TLS and application runtimes may allocate within stated bounds.
Do not generalize an allocation-free codec measurement to the full application runtime.

## Portability boundaries

Device adapters implement stream or Ethernet I/O, monotonic time, cancellation and
shutdown. The original C11 transport driver in `drivers/` uses caller-owned storage
and standard memory-copy primitives; it can be built separately from the Rust package.
No board SDK or RTOS is selected implicitly.

| Layer | Core without allocation | no_std + alloc / hosted boundary |
|---|---|---|
| Platform | I/O/time/cancellation contracts | Admission uses alloc; OS adapters require std |
| BER | Borrowed views and caller-output codecs | Owned containers require alloc |
| OSI | TPKT/COTP/Session codecs, negotiation, reassembly and composed polling | Owned buffers require alloc; TCP requires std |
| Presentation / ACSE | Complete existing codec/state/runner profiles with caller storage | Owned wrappers require alloc |
| MMS | Initiate, generic/negative PDUs, correlation/association, raw runner, Status/GetNameList, Data, ObjectName, Read/Write and named-list management with AlternateAccess, InformationReport, resolved type discovery/value validation, file services, ReadJournal, typed client operation slots, typed server dispatch and caller-buffer named model values/local transactions and association-isolated retained named lists with model-bound Read/whole-value and staged path/range/opt-in disjoint branch Write and selection paths, range projections and opt-in experimental branch Structure output | Remaining typed services and owned client use alloc; hosted I/O requires std |
| IED / server / SCL | Full caller-owned models are pending | Injected IED polling/futures, server models/listeners and semantic SCL processing work with alloc; CLI/filesystem/thread adapters require std |
| SNTP | Fixed 48-byte codec, timestamp arithmetic and one-peer query polling | Standard connected UDP adapter requires std; no clock discipline or authentication |
| Ethernet | Framing, GOOSE/SV codecs/states, borrowed sample layout and runtime | Owned runtime/layout require alloc; device port is injected |

See [platform and device profiles](USER_GUIDE.md#platform-and-device-profiles) for
storage, edition and API limits. Keep complete IED memory work open in R6.6 and
hardware acceptance in R6.7. Core builds establish absence of alloc dependencies in
that profile; they do not establish physical-device operation or real-time bounds.

Run minimal profiles **in isolation**: a hosted workspace build can legitimately
unify std/alloc through another dependent. Check both `--no-default-features` and
`--no-default-features --features alloc`, with their host tests/Clippy and Cortex-M0/M4F
compile targets. Protocol crates' owned wrappers must share validation and wire
engines with their borrowed counterparts; preserve legacy signatures and wire/error
behavior. Check all short outputs, exact capacities, source lifetimes, malformed late
children and admission retry without callback replay or deadline extension.

Caller-output encoders preflight semantics, limits and capacity before publication.
Scratch buffers and inactive slots may change where their contracts explicitly permit
it. Lower-layer transitions are not rolled back by an upper-layer discard. Data recursion
uses `DataLimits.max_depth`; target stack budgets must be measured. Bounded prefix scans
for duplicate checks are not a linear-time or hard-real-time guarantee.

A device port validates pointer width/alignment/calling convention, callback lifetime,
interrupt/thread synchronization, DMA ownership, counter wraparound, backpressure and
network-stack memory. MMS requires stream semantics; use `EthernetPort` separately for
GOOSE/SV. Targets without pointer atomics use Rc/Cell where supported; capable targets
retain Arc/atomic admission. Python/.NET need their runtime and matching native ABI.
Do not list an OS, RTOS or board as accepted without its actual adapter/build/run evidence.

## Code and review rules

Documentation validation caches canonical targets and file checks only within one
static-site pass. Every link fragment and redirect is still validated; new passes
observe file changes, and canonical HTML/index targets must remain inside the site.

The experimental C caller-region client and server store private state and confirmed slots
and protocol buffers in one checked, aligned external region. State is disjoint from
the slices borrowed by the existing engine. Internal static lifetimes are confined
to this private state: the application keeps the region fixed/exclusive until deinit,
and no Rust reference escapes an exported call. State uses an explicit first magic
field; stopped/deinitialized state is checked before constructing a Rust reference.
Every output must be disjoint from the whole region. Callback contexts are borrowed,
not freed, and deinit drops the engine without I/O. Allocation-counted full lifecycle
coverage is in `crates/openiec61850-ffi/tests/arena_client.rs`; a real C consumer is in
`arena_client_smoke.c`. The server connection callback dispatches complete requests.
The separate model arena copies row names, schemas and Data, with disjoint retained
list/candidate/branch/index regions. Its synchronous dispatch borrows both regions
only for the call and reuses the protected Rust model/list/discovery services; saved
connection replies retain no model pointer. Never byte-copy live private Rust state,
including its padding; use exported inspection functions. Full IED/report/event and
freestanding composition remains roadmap work. ABI/unsafe release review
and device acceptance remain required.

The FFI `hosted` feature is enabled by default and owns the complete legacy C surface.
Optional protocol dependencies have defaults disabled and their std features are selected
explicitly by that profile. The `--no-default-features` caller subset reuses the same SNTP
arena code; `caller-mms` adds the original MMS client/service arenas, not owned handles.
`hosted` includes `caller-server` and `caller-r-session`; the server profile includes
`caller-mms`. Shared byte spans live in `bytes_abi.rs` and borrowed stream callbacks in
`stream_abi.rs`, independent of application owners. Keep shared ABI
records/result mapping free of hosted owners and allocator errors.
Only `target_os=none` plus `c-runtime` installs the C-owned non-returning panic hook; native
subset tests use the host panic runtime. Use `tools/check-caller-ffi.py` to audit Cortex-M0/M7
archives, exact public exports and C link probes; do not confuse linking with ARM execution.
The generated header maps cfgs to `OPENIEC61850_HOSTED` and exposes caller-only declarations
when `OPENIEC61850_CALLER_ONLY` is set before inclusion; add `OPENIEC61850_CALLER_MMS`
only when linking the artifact built with `caller-mms`. Default-header ABI checks and hosted
tests must still pass. Integration targets requiring hosted APIs declare that Cargo requirement;
minimal-profile test counts must not be presented as complete hosted API acceptance. See the
[public build-profile contract](USER_GUIDE.md#freestanding-c-build-profile).

Routed-session C isolation selects `caller-r-session`; optional byte spans are in `bytes_abi.rs`,
while read/write stream callbacks stay in `stream_abi.rs`. R-Session uses `abi_support` memory
checks directly and has no SCL dependency. Do not enable caller-mms merely to import a byte
span. The standalone and combined ARM profiles audit their exact dependency/export sets and
all defined/imported allocator/std symbols. Keep the same replay, key borrowing and reserved
nonce semantics in every build; production persistence remains an explicit backend obligation.

Shared C byte spans live in `bytes_abi.rs` and stream callbacks in `stream_abi.rs`; negotiation POD policy
and pure checks live in `server_abi.rs`. `abi_support.rs` owns generic extent/alignment/
separation checks and the hosted panic boundary; server runtime modules must not depend
on `scl_runtime` or `application` just to validate memory. Borrowed CO declarations and
hosted SCL artifacts select the same `control/plans.rs` adapter and original MMS installer.
Preflight every source descriptor/span against all mutable owner regions before taking
Rust references to arena/model storage. Only successful construction publishes the magic
prefix; rollback must leave scratch reusable without retaining caller source pointers.
SGCB source adapters in `model/scl_settings/source.rs` also select borrowed C arrays or the
existing offline artifact; they share layout/seed installation and declaration-bank preparation.
Plain sources retain `None` as graph origin. An active bank may replace that proof only through
explicit checked publication; pending preparation must not grant provenance. For borrowed C plans, charge descriptor-array extents before reading descriptors and
pointed spans before reading payloads or borrowing mutable owners. Never synthesize an `Arc` source identity for a native plan.
Producer seed adapters select the same RCB/journal/LG installers and source checkpoints.
`model/producer_seed.rs` validates borrowed C DataSet arrays and uses the original full-schema
and projected-registry transaction; no pointer table or protocol engine is duplicated. The
shared `definition_from_caller_types` validator checks actual iterator exhaustion as well as
reported length. Plain journal/log/report checkpoints retain no graph proof; namespace and
model/definition checks remain mandatory. SCL reconfiguration publishes a real graph proof
only through the existing checked transaction.
`caller-server` compiles these same runtime modules without hosted SCL/server owners.
`source_identity.rs` owns the provenance boundary: hosted origins use the original Arc;
caller-only origins are uninhabited and therefore can only be absent. Opaque hosted graph/
plan inputs are rejected without dereferencing in the caller-only build. Ordinary native
model/list/producer transactions stay enabled; SCL artifact constructors and source-receipt
reconfiguration are gated as hosted engineering. Keep source rejection separate from live
owner validation; never turn caller declarations into a graph proof. The 459-export ARM
archive audit and original C lifecycle consumer must remain allocator/std-free.

Native CO reengineering uses `control_group/reconfiguration::BindingSource` over the original
SCL map or plain C plan array. Both use the same inactive name banks and core joint commit;
`control/plans.rs` shares its borrowed four-row adapter between fresh install and `bind`.
Validate the complete outer descriptor range against every owner/output before reading rows,
then each nested attribute range against the entire protected set before reading attributes.
A cloned borrowed region iterator avoids an allocating or fixed-size duplicate owner table.
Do not validate nested arrays against one owner at a time: a later owner could contain the
unread descriptors. Only successful core publication flips the bank; scratch on refusal is
inactive and reusable. CO plans grant no SCL graph origin. Joint SGCB declaration publication
retains the existing source-proof and committed/private-value rules.

Prioritize wire correctness, memory safety, bounded resources, testability, API clarity
and measured performance, in that order. Use explicit state enums, checked conversions
and length arithmetic. Only use wrapping counters where the selected protocol requires
them. Network input must not cause a library panic.

Use typed errors with useful offsets and safe context. Describe ownership, threading,
timeouts, cancellation, callback lifetimes and uncertain remote results. Wire formats
must not depend on native struct layout. Compatibility tolerances must be explicit
and named for the behavior; never hide a protected-to-plaintext fallback.

Unsafe code is forbidden by default. The C boundary is the explicit exception:
each unsafe operation needs documented invariants and focused validation. Further
exceptions require a reviewed design recorded here. C callbacks are supported through
explicit signatures; they do not permit Rust unwinding or exceptions across the ABI.
A release build uses panic-abort; this is not a guarantee that invalid caller pointers
or arbitrary foreign exceptions can be caught safely.

Use conservative, pinned/resolved dependencies. Explain new runtime, allocator and
cryptography dependencies. Contributions must be original or compatibly licensed,
with authority to contribute under MIT OR Apache-2.0; no CLA is required.
Follow the [clean-room rules](STANDARDS_AND_VERIFICATION.md#licensing-and-clean-room).

Ordinary code requires one approving review; parser, cryptography, unsafe and public
C ABI changes require two. PRs state the standard edition, verification level, bounds,
compatibility impact and meaningful validation. Keep changes cohesive.

## Resource and trust boundaries

Check declared lengths before slicing, allocation or mutation. Bound nesting,
collections, bytes, queues, deadlines and continuation progress. A rejected operation
must leave output/state unchanged unless its documented contract terminates the
connection. Reserve connection, handshake and aggregate buffer quotas before protocol
work, retaining the admission permit for the peer's lifetime.

| Boundary | Enforced/configured limits and residual responsibility |
|---|---|
| BER / presentation / ACSE | TLV depth/bytes; contexts, PDVs, user information and directory name counts |
| TPKT / COTP / session | Incremental queues, negotiated TPDU segmentation, atomic TSDU/SSDU batches and framing |
| MMS | PDU/data depth, values, service lists, outstanding calls, files and continuation progress |
| SCL / XSD / generation | XML depth/bytes/attributes/text, semantic counts; validator time/output |
| Server | Admission, data sets, report queues/checkpoints, logs, controls, settings and service tracking |
| SNTP | Fixed packet/scratch size, one query, rejection budget, deadline, cooldown and finite offset/delay policy; application evaluates unauthenticated source quality |
| Ethernet | Frame/APDU sizes, names, entries, sample layout, callback acceptance and freshness |
| TLS | Handshake deadline, plaintext/ciphertext call bounds, trust and credential generation |
| FFI | Extents, alignment/overlap rules, result capacity, borrowed lifetimes and owned-handle cleanup |

Specific selected-access and PCAP bounds are in the [user guide](USER_GUIDE.md).
Limit defaults are project safety choices, not claims that IEC mandates those values.

Treat untrusted network packets, SCL documents, timestamps, identity claims and callback
results as distinct trust boundaries. Protect against parser exhaustion, XML external
entities, replay/stale events, unauthorized service dispatch and injected file paths.
Authentication evidence is not authorization; apply policy per operation/member where
required. Plaintext operation must be explicit. Protect secrets and process/topology
data in errors, Debug output, logs, captures and security events.

The OS/application owns listen/capture queues, process/thread quotas, allocator policy,
callback execution deadlines, firewall/rate limits, physical-network access and PKI
operations. Caller-supplied XSD validators/providers are trusted executable code.
Bounded library queues alone cannot prevent physical-network denial of service.

## Validation workflow

Run from the repository root with required native toolchains available:

```sh
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo test --locked --workspace --all-targets --all-features -- --test-threads=1
cargo test --locked --doc --workspace --all-features
python -m unittest discover -s tools/tests -p "test_*.py"
python tools/docs.py build
```

Full platform acceptance additionally runs the workspace all-targets command with default
features and with `--no-default-features`; `--all-targets` does not include doc-tests, so keep
the separate `--doc` command. CI sets `RUST_TEST_THREADS=1` because allocation-counted suites
observe a process-global allocator. Opt-in external/device/profiling tests remain separate profiles.

Run feature profiles and doc-tests sequentially with a consistent Cargo home when sharing a
target directory. Concurrent commands from separate environments can replace dependency
artifacts still needed by rustdoc after compilation; use independent target directories for
parallel acceptance jobs. Do not treat a stale/missing-artifact failure as a protocol defect
or suppress it: repeat the affected stage with isolated/serialized build ownership.

Measure caller-memory ReadJournal page admission separately from transport and publication:

```sh
cargo test --locked --release -p openiec61850-mms --test caller_journal_traversal caller_journal_admission_profile -- --ignored --nocapture --test-threads=1
```

The fixture uses terminal pages of 32, 128 and 256 distinct entries. Each entry contains one
array of 32 Boolean values. `decode_ns` measures full BER validation. `admission_ns` also
includes whole-query budgets, cursor storage checks and duplicate detection with an empty
initial history. Each number is the median of seven batches of 32 turns. Input construction,
cursor commit and network I/O are outside the measurement.

The Windows reverse peer harness can reproduce the pinned client's constructed
ConcludeError limitation after building the `scl_conclude_server` example:

```powershell
pwsh -File tests/interop/run-reverse-peer-test.ps1 -ConcludeRefusal -ExpectStrictPeerTimeout
pwsh -File tests/interop/run-reverse-peer-test.ps1 -ConcludeRefusal -AsyncConclude -ExpectStrictPeerTimeout
```

This diagnostic checks the captured refusal and expected timeout. It preserves the actual
client and server exit codes in the local run evidence. The ordinary strict acceptance
command omits `-ExpectStrictPeerTimeout`.

The owned report preparation profile is opt-in and uses the test-only
`tools/alloc-profile` System allocator wrapper; production dependencies/allocator are unchanged.
Run both build modes, retaining the full output and compiler/host identity:

```sh
cargo test --locked -p openiec61850-server --lib owned_report_prepare_profile -- --ignored --nocapture --test-threads=1
cargo test --locked --release -p openiec61850-server --lib owned_report_prepare_profile -- --ignored --nocapture --test-threads=1
```

`OWNED_PREPARE`, `OWNED_CACHED` and `OWNED_COMMIT` separate candidate work, cached
retry and queue-admission commit. Requested history/pending sizes are asserted against actual
retained state. The SCL constructor and history/event setup are outside the measured turn;
this is not full server/TCP drain or cancellation latency. The allocator helper uses std only
and is a dev-dependency, with its unsafe System forwarding isolated from the server's
unchanged `unsafe_code=forbid` policy.
Serial regression tests also refuse oversized single-member output without advancing replay,
repeat/discard prepared segments before admission, preserve sequence/EntryID/overflow across
segmentation, and append/overflow live events while either frame waits for its owner to
admit it. They cover integrity snapshot admission/overflow/coalescing, canceled preparation,
checkpoint compatibility and disconnect before admission. Allocation guards exercise
history/pending 8/1024/16384 with fixed one-member fresh/replay segments; they bound requested
bytes/calls rather than asserting elapsed time.
Retention happens during `OWNED_COMMIT`, so compare both preparation and commit when
evaluating complete fresh-report cost.

`python tests/interop/run-owned-report-peer-test.py` builds an original public-API consumer
against the clean pinned upstream source and tests the actual owned `StdIedServer` host over
loopback TCP. It verifies 16 initial reports, four resumed by EntryID, GI, original sequence/
timestamp/value/reason/ConfRev and orderly release; the host verifies complete retained history.
This opt-in fixture is also the `owned-report` job in the full peer supervisor (54 jobs).
It is a functional test, not a large-capacity load benchmark. The independent implementation
is linked only into the comparison executable, never into the library or firmware.

The extended load fixture is opt-in and separate from the default full-peer job:

```sh
python tests/interop/run-owned-report-peer-test.py --load --repetitions 3
python tests/interop/run-owned-report-peer-test.py --load --repetitions 3 --release
```

Each mode runs all nine history/pending combinations 8/1024/16384. An independent client
checks the complete burst, reconnect/EntryID suffix, GI and capacity overflow; a second client
issues Reads/schema queries during draining. The host measures actual `StdIedServer::poll`
turns and their emitting subset, plus allocation-free cancellation at a caller boundary.
Snapshots of admission, owner, cursor, sequence, overflow and queue/history counts must survive
cancelled calls unchanged. Samples exclude setup, test harness collection and final EOF cleanup;
emitting allocation totals omit non-emitting polls, whose separate all-poll totals are retained.
The UTC input is an explicitly unsynchronised simulated clock.

Current complete observations and per-case min/median/max summaries are atomically published
to `target/owned-report-load/debug.json` and `release.json`. An incomplete status replaces an
older success before preflight/build; missing/duplicate/unpaired/wrong-mode results refuse
completion. A stable source fingerprint before/after the run covers tracked/untracked project
code, test/tool inputs and Cargo configuration; compiler, host and independent peer hash are
also retained. Compare the same fingerprints between modes. The C consumer's requested hold
does not prove socket queue pressure: inspect `pending_wait_turns` rather than assuming that
backpressure occurred. The measured bounds and remaining acceptance limits are in the guide.

The separate deterministic driver-pressure fixture is available in both modes:

```sh
python tests/interop/run-owned-report-peer-test.py --pressure
python tests/interop/run-owned-report-peer-test.py --pressure --release
```

It keeps the real loopback TCP endpoints and default model/transport quotas, with an original
test `ByteStream` returning `WouldBlock` and accepting at most 31-byte transmit prefixes.
Both replay and fresh pending frames must be observed; 32 host turns preserve their exact
bytes, owner, sequence, pending count and original-owner receive-call count. Cancelled/expired
contexts preserve the held frame. A public `IedServer::update_value` transaction adds a Boolean
event during the hold; independent Read, reports and GI must subsequently expose its value.
After reopening the driver, each case must deliver exactly 17414 reports including reconnect
and GI, with zero pending events and original bounded history. The `partial` counter counts
clipped-prefix attempts, not successful-write byte totals; successful reconstruction is checked
by the independent client. Actual denial and post-reopen prefix attempts are mandatory.

The full supervisor includes this as `owned-report-pressure`. Atomic status/evidence files are
`target/owned-report-load/pressure-debug.json` and `pressure-release.json`; both mode/source
identities are explicit. This establishes the shared owned server's driver-boundary behavior,
not spontaneous kernel-window saturation, cable faults or interruption of a running poll.


The `owned-report-disconnect` supervisor job (or
`python tests/interop/run-owned-report-peer-test.py --disconnect [--release]`)
terminates only its own native test consumer with an actually held fresh/replay frame.
The server must detect real socket loss rather than an association deadline, release both
old connections and clear the pending owner while preserving all retained/queued records.
A replacement independent consumer enables without a saved cursor and expects the server
rewind-on-disconnect policy to supply full history, then checks EntryID
suffix recovery and GI with the updated process value. This is intentional full replay,
not an automatic resume at an unknown last-received cursor. Local queue admissions from
the interrupted connection are counted separately from replacement-client delivery.
Atomic evidence is in `target/owned-report-load/loss-debug.json` and `loss-release.json`;
the interrupted process never counts as a passing consumer.

`python tests/interop/run-publisher-transactions-peer-test.py` is the
`publisher-transactions` supervisor job. It builds an original C public-API consumer
against the clean pinned upstream/mbedTLS comparison builds, then passes actual
Rust-prepared GOOSE/SV Ethernet frames to upstream's public offline receiver functions.
It checks ten callbacks, original values/counters, discard/reprepare and retry after
insufficient output storage. The runner records comparison revisions and the executable
hash. The upstream debug log may precede exactly one final acceptance marker; nonzero
consumer status always fails. No receiver thread, network adapter or raw socket starts.
This fixture does not establish physical transmission, peer timing or overload acceptance.

`python tests/interop/run-multicast-schema-peer-test.py` is the `multicast-schema` job.
It builds an original C model/access observer against the clean pinned upstream public API
and a current Rust test consumer. The comparison build enables MMS GO/MS controls with L2
GOOSE/SV disabled; only loopback TCP opens. Six completed observations cover ordinary and
high-bit revisions, both families and fresh replacement associations. Thirteen refusals
cover identity/revision/DataSet expectations, directory/schema quotas, missing controls
and unsigned-profile refusal of the signed native SV schema. Foreign-client and cancellation
checks run for each family, followed by renewed observation and orderly release.
The same job also builds the server crate's original SCL consumer. Its exact Ed.2.1 source
fixture admits both selected columns for GO/MS, rejects reordered full membership before
column type queries, and rejects wrong source array cardinality/type. Source retirement,
owner destruction, pending retirement/destruction and foreign-client cleanup are exercised
against the same independent native server. Identical replacement sources do not inherit
admission. The independent server denies and counts control/data writes, requiring zero attempts.
An additional local native instance has different GO/MS ConfRev. An explicit source-qualified
probe against it must retire the source and invalidate the prior admission while its original
connection remains Ready. A missing control also retires its source; a local schema quota
failure preserves the source and prior application prerequisites. This is a new-association
comparison, not mutation of the original server between reads. Both native instances must
exit successfully with zero write attempts.
The SCL consumer also injects original GOOSE/SV Ethernet frames after native MMS admission:
GoID mismatch, typed-payload refusal, same-counter retry after callback backpressure, duplicate suppression,
foreign-client refusal, source retirement, pre-work cancellation and replacement association.
Separate owned native children are forcibly terminated to verify actual idle MMS loss refuses
Ethernet-port reads and permanently invalidates application. Their expected nonzero exits are
fault injection, never successful native-peer acceptance. No physical Ethernet opens.
The same job compiles an original C consumer against our generated header and DLL only.
It drives operation 29 for both families, checks exact source identity, historical short-buffer
schema/identity copies, quotas without source retirement, foreign-client refusal, explicit
raw-SV mappings, GoID/type refusal, same-counter backpressure retry and duplicate suppression.
A changed-peer probe invalidates the prior C stream without Ethernet reads. Source destruction
while pending publishes no result; cancellation retains the original token even after client
token replacement. Both normal comparison servers still must exit successfully with zero writes.
The intentionally terminated Rust fault-test children remain separate negative evidence.
The Rust SCL consumer also registers multiple independently observed owned clients/publishers
in one shared Ethernet runtime. Its mixed GOOSE/SV case verifies per-connection report hold/
resume, independent typed delivery, source retirement, aggregate history quotas, slot reuse,
old/foreign handle refusal and explicit ownership return. The report bytes are authored and
injected through a test ByteStream only after real native admission; this is not native
report-generation evidence. Release transfers a refused report without loss. A separately
terminated native child verifies one actual MMS failure leaves the other publisher active.
Zero-active/all-report-paused polling performs no Ethernet read. Expiry callbacks retire the
last source in both single and grouped owned profiles, verifying the next queued frame remains
unread. Owned/caller-memory low-level handler tests separately check the post-expiry gate. The low-level removal regression separately
checks stable neighbour indices/counters and removal of both protocol families.
An additional native C group consumer uses the same authored fixture helpers and our DLL only.
It checks mixed typed GOOSE/SV delivery, transactional client/admission transfer, connection and
retained-history quotas, foreign/stale keys, callback retry/duplicates, original-token versus
global-token cancellation, changed-peer source retirement, historical short-buffer copies and
return of the exact original facades with saved Read results. Ordinary client Read/close resumes
after release. The Rust transport-injection case additionally cancels an original connection
while its refused report is retained: that report survives release and the healthy SV connection
still delivers. This extends original transport evidence, not native report-generation evidence.
A separate authored mutation fixture links the same pinned native MMS engine and uses its
internal model/cache construction declarations only for test administration. No upstream
implementation is copied into this repository; this is not the public IedServer mapping fixture.
For each of eight changes in each GO/signed-MS profile, it first accepts a complete normal
observation. After the next observation receives the first directory/two column replies, the
client pauses before further I/O and requests one stdin administration command. The native model
changes under the fixture semaphore shared with its threadless MMS worker: ConfRev, identifier,
DatSet, ordered members, selected type,
array count, missing named variable or control-root type. The same single MMS association must refuse publication,
retire the original SCL source and revoke its previous admission while preserving history and
Ready state. Responses are generated by upstream; no proxy/transport byte rewriting occurs.
Sixteen multicast and fourteen RP/BR report-binding child servers must exit successfully with
one connection, one administrative mutation and zero client Write attempts. Each baseline
verifies both column-type passes. The report cases cover ConfRev, RptID, DatSet, membership,
column type, array count and missing variable, preserve Ready and reject partial publication; previous report
projections remain historical observations, distinct from the multicast source revocation API.
Four additional RP/BR cases pause after the initial type pass, at the verified stage-18
boundary. With an unchanged original token/clock domain they request cancellation or advance
the original clock beyond the begin deadline while passing a later caller deadline. The
observer must refuse without another adapter receive/transmit, discard its pending association
and preserve historical projection bytes. OS socket cleanup is allowed. The native children
confirm one connection/checkpoint and zero client Writes; checkpoints do not mutate the model.
Fragmented fixtures separately exercise correlated ServiceError/Reject and valid foreign-ID
positive/negative replies during verification. They retain decoded peer category/code for
correlated negatives, preserve Ready only for those completed negatives, and dispose the
association on correlation failure. No partial schema can escape.
Fragmented unit fixtures additionally check a changed outer array with an unchanged inner
cardinality, missing components, and cancellation/original deadline during verification.
Atomic `target/interop/multicast-schema.json` evidence is complete only after both regular
servers, all thirty mutation servers, four stop-checkpoint servers and all consumers pass, with unchanged code/fixture
fingerprint. It records their artifact hashes and explicit acceptance markers.
This does not accept mutable IedServer configuration APIs, other SCL source editions or
physical multicast. The explicit signed SV revision profile retains its actual MMS encoding;
do not promote peer behavior to a normative standard claim.


The native arena integration tests use a process-wide allocation counter: run their
test binary with one test thread, including during workspace checks, so unrelated
test/harness allocations cannot enter a measured interval. On Windows, all-feature
linking also needs the installed Npcap SDK library directory (for GNU, `LIBRARY_PATH`)
and the Npcap DLL directory on `PATH`; use the SDK matching the target architecture.

Also exercise supported default/no-default feature profiles and the declared library
MSRV (Rust 1.88). The patched time 0.3.47 production dependency and pinned rcgen 0.14.8 TLS test
fixtures both require Rust 1.88; the all-features profile requires Rust 1.89 for SQLite. The
MSRV CI job checks locked library targets; complete test/example jobs use stable.
Changes to C APIs require generated-header drift, strict C compilation, installed
static/shared consumers and applicable native wrapper checks. Use the
[binding test instructions](../bindings/README.md) and
[fuzzing guide](../fuzz/README.md) for their prerequisites.

Use independent fixed vectors in addition to round trips. Cover truncation,
noncanonical encoding, maximum limits and saturation. Inject clocks/transports before
live tests. Keep minimized non-sensitive fuzz regressions in the corpus. Linux
ASan/fuzz, Miri where applicable and cross-platform acceptance are separate gates;
a configured CI job is not evidence that the current revision passed.

Record the exact commit or dirty-tree state, features, tools, target, commands and
outcomes. Do not add overlapping test counts or turn skipped/unexecuted cases into passes.
Evidence handling is defined in [verification](STANDARDS_AND_VERIFICATION.md#verification-labels).

### External XSD corpus

The ordinary workspace suite leaves five external entrypoints ignored by design. A complete
validation report must name the separate SGCB, streaming-file and XSD supervisor results;
ignored tests are never passes. The supervisors below cover the four peer entrypoints.

For XSD, provide an external `xmllint` and all four independently obtained schema directories:

```sh
python tests/interop/run-scl-xsd-test.py --xmllint EXE --bundle 1=ED1_DIR --bundle 2.0=ED20_DIR --bundle 2.1=ED21_DIR --bundle 2.2=ED22_DIR
```

The script builds `scl-tool` once, runs the existing semantic/XSD/manifest path over all twenty
original fixtures, requires `xsd_validated=true` for every document and executes the opt-in
Rust Ed.2.2 backend test. For each manifest it checks the edition, document kind,
input digest and every schema-file digest against the selected inputs. It records the
validator and scl-tool binary hashes, input and schema-file hashes;
partial/missing-edition matrices fail. Bundles, their includes and the validator remain external;
no schema code or third-party sample is copied into fixtures or distributed documentation.
Success proves acceptance by those supplied bytes/processor. Official IEC identity, applicable
terms, full CDC semantics and third-party engineering-tool acceptance remain separate gates.

Add `--vendor-export "2.1:scd=C:/local/vendor export.scd"` for each authorized
export to include it in the same validation run. Use the export's actual edition
and document kind. Keep the files outside the repository. The script emits
numbered manifest records with input, schema and generated Rust/C digests for accepted exports.
For each export, it compares Rust and C generation with and without XSD and
checks that exceeding the input limit preserves the existing output.
Record the engineering tool and export provenance with the corresponding digest
when collecting R2.5 evidence.

### Independent SGCB comparison

To exercise the caller-memory Rust server with the independent public upstream C client,
run `python tests/interop/run-caller-settings-peer-test.py` after preparing the pinned Windows
GNU comparison build. The supervisor verifies the clean checkout/build identity and executes
twenty-one profiles for model activation, history, application refusal, full-history pressure,
selected components, association/domain/VMD named lists, five/six-field parent Read/type/commands,
concurrent owners, expiry takeover, generation-qualified reconnection, and mixed ordinary/SGCB
Read/Write in explicit, AA, domain and VMD forms. Four group profiles additionally cover
heterogeneous controllers across domains and three retained-list scopes. Same-spelling command lists use
different typed members in each scope, so an accidental scope fallback cannot pass.
It requires all twenty-one peer PASS markers and two executed successful Rust tests; a zero-test result
cannot satisfy this check. A further executed test repeats the four heterogeneous profiles
with runtime-cardinality endpoints, independently checking the runtime mode marker. The exact
mode also requires its own marker; inherited environment cannot silently change that pass.
The C fixture is authored here and linked only into a separate
comparison executable; no external implementation enters the Rust library. These server
profiles complement, rather than replace, the client tests below.

`python tests/interop/run-setting-declarations-peer-test.py` independently accepts renamed
native SGCBs after three checked publications and destruction of every source plan/graph.
It links a project-authored C client only to the clean pinned upstream build and exercises the
original native common-IED/retained-DATA server ABI over real loopback TCP. Normal and fragmented/
WouldBlock modes each cover three connections, metadata/retired-name checks, private edit,
confirmation/activation, exact retained groups/UTC and disconnect rollback. Both profiles must
report identical successful-check/request counts and exactly six physical activations; the
supervisor also requires the executed ignored Rust test. Its registration in the full peer suite
does not establish independent acceptance of the complete report/log/BRCB graph.

Use the same supervisor with `--graph` for the joint native graph profile. It runs a separately
executed test after two model/CO/SGCB/DataSet/report/LCB/catalog/history publications and source
destruction. Normal and fragmented/WouldBlock modes each require 198 client checks, 114 native
dispatches, six SGCB activations, one enhanced CO completion, two retained BRCB reports across
reconnect and three selected empty-journal reads. A mixed AA list spans all service families.
Use `--live` for the same owners plus a fresh source-qualified URCB, two MMS-written journal
records, time-range/start-after readback and current-model GI reports alongside old BRCB payloads.
Its normal and fragmented modes each require 269 client checks and 146 native dispatches.
It also checks equal-value suppression and refusal of single/multi-parent ordinary Writes when
record metadata is absent, preserving the original model and both existing records.
The exact counters must agree between transport modes; missing either participant's graph
marker, duplicated results or zero executed tests refuse acceptance. Runtime dispatch and
physical/completion/history actions are allocation counted; the external TCP adapter is not.

`python tests/interop/run-setting-events-peer-test.py` checks native source-coordinated SGCB
activation into URCB/BRCB event windows and two LCBs sharing each original journal. Normal and
fragmented/WouldBlock modes require 185 client checks, 34 dispatches, three physical activations,
four report packets and six records across two associations. The client checks full-journal
refusal before activation, switches both catalogs and retries successfully while old history
remains readable. It uses explicit context-tagged ReadJournal variables; frozen BRCB event
delivery is separate from persistent-history capture/resume. Shared native TCP callbacks also
serve the declaration/service-graph profiles. Missing/duplicated results, changed dispatch counts
and an unexecuted Rust comparison test refuse acceptance.

Run the same supervisor with `--history` to add persistent BRCB capture and EntryID recovery to
the original SGCB/report/shared-journal route. Normal/fragmented modes each require 210 client
checks, 36 dispatches, four physical activations, six reports, eight journal records and four
retained BRCB records without loss. Only the first BRCB record is delivered before disconnect;
three follow after EntryID resume. The client checks old payload values against a changed
current model and a restarted wire sequence. This profile uses explicit legacy engineering,
not a manufactured named-source proof. Counted native tests also reject missing local buffering
and URCB class with unchanged output/history. The generated-header C consumer links and checks
the new owner-free capture refusal path against the built DLL.

Use `--qualified` for the same independent recovery through the named native entry point.
It requires original registry/model/installed-RCB source validation and four qualified retained
records with the original model namespace/generation, definition identity and ConfRev. The
client still performs 210 checks and 36 dispatches per transport; the supervisor additionally
requires the native qualified-record marker. Counted native refusal tests cover a late stale/
foreign identity, wrong event-source mapping and identity arrays overlapping mutable owners.
A compile-fail Rust example prevents the original member's registry loan from escaping the call.

For the Windows GNU independent SGCB profile, build the pinned external peers with
`./tests/interop/build-upstream-peer.ps1 -SettingReservationSeconds 1`, then run
`python tests/interop/run-settings-peer-test.py`. The supervisor starts a fresh loopback
process, waits for readiness, runs the opt-in caller-storage or owned async test and requires clean
peer shutdown. Seventeen caller-storage profiles exercise normal Confirm/activation, denied edit
selection, expiry before SE Write or Confirm, and takeover followed by the former owner's
SE Write, Confirm or Release. Takeover uses two simultaneously connected associations
with the same selected group; the new owner must still commit and activate its own value.
Lost-Confirm/Release cases withhold a complete, independently decoded successful peer
reply before injecting EOF. The original session retains uncertainty, performs no further
driver I/O and explicitly fences its pending request. A new application-selected association
observes committed/discarded values and completes another edit; the original socket remains
connected throughout reconciliation. This is replacement-association recovery, not repaired
transport reuse or physical packet-loss acceptance.
Aggregate profiles retain four SG/SE array/structure roots in caller buffers, verify their
types and values, reject incompatible writes locally, write whole roots and individual
index/component selections, and refresh metadata before commit/discard. Separate cases
exercise reservation expiry and lost Confirm/Release replies with explicit reconciliation
of aggregate values on a new association. The independent public-API model uses a
three-element INT32 array and a named INT32/Boolean structure; it is not a CDC catalog.
Resource profiles reject entry/aggregate/per-PDU limits before admission, then exercise
too-small retention regions at the first and intermediate response. Partial schemas must
remain hidden; exact original IDs retire without writes. Explicit recovered-client cleanup,
EditSG readback and activation/SG reads prove the peer values were unchanged.
Fourteen further owned async profiles exercise retained metadata, scalar commit/discard,
expiry, admitted Drop, withheld replies, two-association takeover and six-root aggregate
index/range/component operations. The all-elements Read refusal observed on the pinned
peer is an explicit negative profile, with exact access code and post-disconnect value
reconciliation. Use
`python tests/interop/run-settings-peer-test.py --owned-only` for the owned subset.
It prints the comparison revision and settings executable SHA-256. Successful local
selection checking and a peer's narrower selected-access behavior remain distinct.
The supervisor also builds the current DLL and a C11 consumer with the public header.
Nineteen native arena profiles exercise scalar/aggregate commit/discard, exact original IDs, expiry,
lost replies, engineering invalidation and matching-EditSG takeover with callback-driven
nonblocking TCP and explicit memory. Pure cancellation/teardown must not invoke socket
callbacks. Use `python tests/interop/run-settings-peer-test.py --native-only` for that
subset; `--managed-only` runs the nineteen library-owned C profiles, and the default supervisor
runs sixty-nine profiles. Aggregate cases copy six-root rosters,
refuse partial selection/Confirm and stage whole-array/index/range/component values.
Cached root switching and explicit teardown perform no socket callback I/O. C consumers compile with
warnings as errors. The tested native profile is Windows x86_64 GNU; POSIX callback
adapters in the fixture do not establish acceptance on additional platforms.
The test peer is compiled
with `CONFIG_IEC61850_SG_RESVTMS=1`; this accelerates expiry checks without changing the
library's defaults. Operations share a real monotonic deadline. The Rust test is ignored in
ordinary suites because the external executable is required; an ignored case is not a
pass. Missing executables, wrong pinned revisions, failed exchanges or timeout fail the
explicit runner. Public-API fixture source stays in `tests/interop`; compiled GPL
upstream tools and their license stay under ignored `toolchains/interop`.

### Selected variable workflow comparison

`python tests/interop/run-selected-peer-test.py` builds one current Rust public-client test
and two authored C public-peer executables. The default executes 30 profiles; `--profile`
selects one repair case. Every C peer model is fresh, bound to loopback, and checked directly
after the client exits. The Rust side checks original invoke IDs, ordered successes/errors,
parent readback, selected-list metadata, Write results and orderly release. The public C
short-range probe has its own independent marker and model observation. Missing acceptance
markers, timeouts or either process failing remain failed cases in
`target/interop/selected-summary.json`; the supervisor does not silently replace failed
selections or replay writes. It is registered as the `selected-access` job in the full peer suite.

The `selected_peer` Rust target is explicitly ignored during ordinary workspace runs because
it needs that external supervisor and local TCP access. It is not a default-suite pass.
Pure-memory shape, registry and ID tests run normally, including without default features.
Six live SCL projection modes use the original IED polling client against independently created
public-peer model/DataSet/RCB objects: whole and indexed parent success, source-count mismatch,
member-index mismatch, RptID mismatch and ConfRev mismatch. Success checks the observed output
schema and actual DataSet values; refusals check typed stages/reasons and Ready reuse.
The separate public RCB event callback asserts zero parameter writes, and complete model
cache checks remain mandatory. This is live-peer evidence, not external engineering-tool acceptance.
The selected pin accepts all 30 declared observations, including explicit peer limitations;
this is not acceptance of arbitrary multi-branch or selected named-list writes.

### File resource attribution

`python tests/interop/run-file-resource-peer-test.py` builds an authored public-client probe
and a separate clean pinned server, then compares their behavior with the original owned IED
client. Thirteen profiles cover adjacent resource boundaries, explicit MMS/TPDU alternatives,
complete bytes/Close and timeout without replay or destination loss. It records hashes and
writes `target/interop/file-resource-summary.json`. Expected peer timeouts are explicitly
labelled negative evidence. The public probe uses CR-only TPDU rewriting; the owned client
uses its original connection configuration. The bounded observer forwards half-close/EOF
and does not edit application DATA. It compares TPDU 256/1024/2048; TPDU 128 association and
other peers/builds/platforms are outside this accepted profile.

The general file lifecycle/fault supervisor also accepts explicit connection bounds:
`python tests/interop/run-file-peer-test.py --tpdu-exponent 8 --mms-pdu 64000`.
The example accepts these options before its command, plus `--timeout-ms`; absent options
preserve the library's original defaults. See [the measured peer constraint](STANDARDS_AND_VERIFICATION.md#pinned-peer-resource-limits-and-discrepancies).

### Managed CO/RCB comparison

`python tests/interop/run-managed-services-peer-test.py` builds the current DLL, an
official-header C client and a separately linked public-API server at the selected clean
pin. It checks source/build identity and prints executable/DLL hashes. Its 44 profiles
cover four-model online CO capture, both SBO cancellations, enhanced negative completion,
and URCB/BRCB metadata/GI/readback/refusals, managed report/queue lifetime/revocation and replacement.
The six queue cases additionally check three GI deliveries with a two-slot FIFO, one full
admission retaining DATA, explicit pop and retry without another GI, and fresh continuity
after generation replacement. Public peer counts require exactly 13/12 Reads and 13 Writes
for successful URCB/BRCB pressure cycles; revocation and replacement retain their existing
5/4 Reads + 9 Writes and 18/16 Reads + 22 Writes accounting.
Eight owner-pool profiles add mixed URCB/BRCB subscriptions in both class orders,
independent source revocation, transport stop and one-slot/full-capacity swaps. Both RCB
addresses have independent public read/write counters. Normal/swap cycles require 25 Reads/
24 Writes; isolated source abandonment leaves 17/23; transport-stop recovery leaves 9/20.
No activation/swap may issue metadata reads. The native polling fixture yields only without
positive I/O progress, keeping byte fragmentation independent of Windows sleep granularity.
Ten grouped-queue profiles reuse those original owners: both class orders, isolated source
revocation, transport stop, full-capacity swap and local FIFO pressure. Routing checks exactly
one selected engineering callback per DATA admission. Both queues are ready before fair
selection; a full queue retains DATA while the other queue remains readable. Explicit pop
and retry adds one GI Write (25 Reads/25 Writes), with no replacement network request.
`--profile control-2` selects one repair case.
A disposable public-client probe checks the fixture's explicitly declared SBO token before
acceptance; it never preselects the tested association. Each client uses bounded partial
TCP I/O and one unchanged deadline; peer counters verify no hidden command replay and exact
RCB stages. All processes are bounded and closed by the supervisor. These Windows GNU
software-peer checks do not establish physical, normative or cross-platform acceptance.

Run `python tests/interop/run-discovery-refresh-peer-test.py --managed-only` for the three
managed-client discovery profiles. The same native consumer checks whole refreshes, changing
observations and fault/interleaving recovery; the default invocation retains caller-memory
coverage. Local counted file and batch/list fixtures also run with both public ownership APIs.
Run their Rust target with `--test-threads=1`, as its allocation counter is process-wide.

`python tests/interop/run-full-peer-test.py` runs the complete local peer suite: the 18
specialized upstream matrices, selected-access comparison, file-resource attribution, managed-service/native-file/managed-discovery/native-SCL
extensions, eight baseline clients, eight reverse profiles and two owned-server modes.
Including the clean-peer build prerequisite, both joint service-graph extensions and SGCB event/history/named-source profiles, it executes 49 jobs and records their actual
exit codes/logs under `target/full-peer`. It does not convert discrepancies into PASS or
substitute stale executables after a failed peer build. `--list` shows the exact commands.
The full-suite and selected-access supervisors first require one actual bidirectional
loopback TCP exchange with bounded timeouts. A socket-policy failure (for example Windows
10013) stops before building or starting profiles, leaving `complete: false`, empty actual
results and an explicit `environment_error` in the summary. It is not counted as a protocol
failure or pass. `--list` does not require network access. This prerequisite does not grant
permissions, alter network settings or prove that every later child executable is permitted.
Strict and explicit primitive compatibility Conclude-refusal modes run independently for
both sync and async clients; any nonzero outcome remains a failed job. This local suite
does not flash devices or configure interfaces. Hardware and external normative/XSD inputs
remain separately declared requirements.
The named-report-group runner also accepts `--profile recovery-coarse`: its native fixture
uses a 50 ms clock quantum and waits for the public RCB `wake_at` before integrity capture.
The default runs baseline, recovery and coarse recovery. Sleep duration alone never proves
that the library clock reached a deadline; fair capture turns share one sampled due timestamp.

### Independent Status comparison

Run `python tests/interop/run-status-peer-test.py` (Windows GNU). It checks the clean
pinned upstream checkout, refreshes its separate test library, builds a public-API
upstream client and our C server consumer, and runs 27 bounded loopback profiles.
It prints revision and executable/DLL hashes, requires clean process exits and creates
no evidence archive. The external GPL peer is linked only into its own test executable;
our runtime and native server consumer use no upstream code or linkage. Callback
derivation, unchanged/rejected/invalid output and denied-handler suppression are
included; normative health policy remains separate.

### Portable regression suites

`borrowed_runner/caller_ied/log_queries.rs` exercises fragmented complete journal
collection: positive/negative/empty pages, signed-count completion, detached snapshot
lifetime, storage/cycle/ID rejection and expiry during/between pages. Rejected positive
pages preserve history, retention bytes and pending ownership. Owned
`connection/tests/client/logs.rs` checks whole-page atomicity and detached recovery after
intra-page duplicates or cross-page cycles. Native `test_polling.py` checks the C log
recovery layout/lifetime, invalid/overlapping outputs, quota failure, original error
preservation, snapshot transfer and next-begin/close invalidation.

Run each minimal profile independently. These maintained public fixtures describe
current acceptance invariants, without an accumulating history of suite counts.
`borrowed_runner/caller_ied/setting_metadata/engineering.rs` additionally verifies retained
external engineering evidence across capture, refresh, values and subsequent Confirm/Release,
with pending ownership, uncertainty and absence of implicit I/O after invalidation.
`python tests/interop/run-streaming-peer-test.py` runs thirteen original-association streaming
download profiles against the separate pinned public-API file producer. Build the peer
with `tests/interop/build-upstream-peer.ps1` first. Temporary source files stay under
`target` and are removed; GPL peer implementation/binaries are not shipped. The destination
checks every byte without retaining the complete file. Profiles cover 512/65539 bytes,
repeated sink Pending polls, chunk/publication errors, cancellation and explicit Close
cleanup; the pinned Windows empty-file rejection is recorded as a peer limitation.
Five profiles use the library's `StdFileDownloadSink` with real sibling staging, worker
polling and replacement of existing destinations. They check small/large byte identity,
chunk capacity refusal, publication failure against a nonempty directory and cancellation
with acknowledged FileClose followed by explicit worker abort. `filesystem_sink.rs`
additionally checks empty staging, invalid offsets/lengths, repeat admission, existing
destination preservation and separate concurrent workers. OS/filesystem crash durability
and physical-device behavior are not inferred from these Windows GNU tests.
Additional profiles cancel a download after remote Close while publication remains pending,
and hold two original associations at acknowledged FileOpen before one cancels and the other
completes a large download. Both use original invoke ID 7 and isolated destinations.
Private `caller_ied/files/filesystem/tests.rs` runs the production worker sequencing with
injected partial write, flush/sync/rename errors and worker death before acknowledgement.
A deterministic gate verifies Drop during publication without timing assumptions or rollback.
`runner/tests/deferred.rs` additionally fills the real lower FIFO, refuses deferred final
and accepted Cancel replies without retiring their incoming ID, then admits the same bytes
once. Retained-output tests also verify positive/negative/Reject replies, reverse request
quota, accepted/refused Cancel, repeated refusal, explicit discard and exactly one handler
call. The fixed transport test blocks transmission and checks that retained reverse/final
packets eventually enter the queue without any receive calls while waiting.
URCB/BRCB GI pressure tests additionally preserve the original pending report across
blocked transmission and expired I/O context, then acknowledge it once on admission.
`fixed_connection/portable_tests/transport_loss.rs` drives committed FileDelete/FileRename with
an unsent saved reply through BrokenPipe, invalid driver byte count and association
expiry. It verifies one mutation, no repeated I/O, owner-specific quota cleanup and
readback using another owner's still-live handle. Rename additionally verifies the new
name, exact file bytes and explicit Close before reclaimed quota is reused.
Run `python tests/interop/run-native-files-peer-test.py` for twenty independent native
file profiles, ten each with caller-owned and library-owned memory. `--owner managed`
selects one owner; `--profile baseline-65539` selects one repair case. It checks the clean
comparison pin/build, prints hashes, builds a separate public-API server and compiles the same
C consumer against our generated header/DLL. The server counts actual Open/Obtain/Delete/
directory/completion/denial callbacks. Each case owns a disposable filestore, verifies exact
file bytes/unrelated-file preservation and closes all processes. A separate public-client
probe establishes the empty-Open/delete/association-close behavior without our runtime.
The default suite covers nonempty direct/buffered/streaming reads, paging/quotas, explicit
stream cancellation cleanup and negative Open, plus final-ACK loss and post-commit cancellation/
injected workflow deadline. The fault proxy must observe the actual peer final ACK before
releasing the cancellation/deadline handshake. Retained source and destination uncertainty,
exact original IDs and no-I/O cancellation/destruction are checked; Rename and empty Open
remain explicit peer refusals. The 256-byte TPDU profile never sleeps after positive I/O
progress; unconditional Windows `Sleep(1)` per fragment can exhaust an otherwise valid deadline.

The file peer runner also uses `tests/interop/file_ack_proxy.py` to lose the correlated
final ObtainFile ACK after one reverse Close. Empty/512/65539-byte cases check client
failure, one observed Obtain, exact remote store bytes and fresh-association cleanup.
The proxy forwards unchanged bounded frames and creates no capture/evidence archive.
The same runner builds the current C DLL and uses `tests/interop/native_upload_peer.py`
for six native polling profiles: each source size with and without the final ACK.
Application-owned nonblocking callbacks transfer at most 64 bytes per call; checks cover
original recovery metadata/error preservation, no getter I/O, exact remote bytes,
fresh-association cleanup and one transport destruction. Socket waits belong to the
harness, never to callbacks. Additional profiles withhold the final ACK without closing
TCP and trigger cancellation or injected deadline only after observing actual peer commit.
They verify distinct native error kinds, retained recovery and remote bytes without replay.
No installed-device or physical-network result is implied.
`borrowed_runner/caller_ied/file_mutations.rs` covers caller-memory Delete/Rename original
identity, negative/wrong replies, cancellation/deadline and full lower FIFO admission retry.
The shared caller upload fixture covers retained recovery after source Close and terminal
cancellation/expiry for empty and nonempty sources.
`openiec61850-mms/src/connection/tests/client/upload.rs` checks copied-source recovery
after the test peer observes source Close response but final ACK is missing: timeout, cancellation,
abandonment, completed-state stability, wrong-client refusal and detached snapshot lifetime.
Native `bindings/python/tests/test_polling.py` exercises the C upload recovery/destination
getters against a freshly built DLL: initial/confirmed/cancelled/negative outcomes, exact
correlation and progress, preservation across invalid begins, output overlap refusal,
original error retention, persistence across reads and replacement at the next accepted upload.
`files/upload/tests.rs` checks reverse-name PDU refusal before quota/ID reservation,
codec and size refusal preserving original upload state, and final Close at exhausted
reverse namespace. `fixed_connection/portable_tests.rs` negotiates a 32-byte peer receive
budget and completes a valid ObtainFile after rejecting a long source on that connection.
Transport buffers budget OSI headers separately from the negotiated 1024-byte MMS PDU.

`borrowed_runner/caller_ied/streaming_download.rs` exercises shared buffered/streaming
file validation, bounded destination polling, one-time chunk/publication admission,
destination error preservation and explicit remote/staging recovery without whole-file
destination storage.

| MMS fixture (`crates/openiec61850-mms/tests/`) | Required invariant |
|---|---|
| `borrowed_initiate.rs` | Canonical vectors, all short outputs, late padding, length/integer bounds, quotas and owned equivalence |
| `borrowed_confirmed.rs` | Envelopes/Identify, fixed-slot correlation, expiry order, duplicate/capacity precedence and atomic expiry output |
| `borrowed_error_pdu.rs` | Error/Cancel/Reject/Conclude choices, malformed-field priority, opaque source identity and explicit outbound compatibility |
| `borrowed_association.rs` | Client guards, complete storage preflight, fixed deadlines, retry/reset and source reclamation |
| `borrowed_runner/typed/invoke_history.rs` | Association-lifetime non-reuse, cancelled late positive/negative response isolation, completion/expiry fences, history exhaustion, atomic codec/lower admission and retained history/owner recovery across failed/successful reattachment |
| `borrowed_runner/typed/invoke_sequence.rs` | Constant-memory monotonic IDs, completion/cancellation/expiry and skipped-ID fences, codec/backpressure admission atomicity, non-wrapping namespace exhaustion and complete policy/owner recovery |
| `borrowed_runner/typed/journal_session.rs` (fresh-ID cases) | Two-page continuation identity, original query/independent deadlines, failed admission without ID consumption, manual/history rejection and non-wrapping namespace exhaustion |
| `borrowed_runner/typed/read_scheduler.rs` | Concurrent exact Read contracts, out-of-order/negative/independent reply routing, one-shot state transitions, atomic binding/admission/expiry, peer abort, Drop isolation and monotonic ID fences |
| `openiec61850-ffi/src/application/data_sets.rs` tests / `examples/c/polling_pair.c` | C DataSet Read/Write per-member order/errors, immutable detached views, invalid/aliased output atomicity, strict C11 fragmented polling and snapshot survival after client destruction |
| `borrowed_runner/typed/lifecycle.rs` | Shared single/multi-Read and journal shutdown: owned/independent request guards, atomic backpressure, Conclude refusal/service resumption, direct/post-Conclude Release refusal and terminal cleanup retaining invoke policy/query history |
| `borrowed_runner/typed/read_incoming.rs` | Shared single/multi-contract transport exercise: interleaved InformationReport, malformed input, matching-ID reverse file, decode/reply quotas and lower backpressure preserve outgoing Read ownership and invoke policy |
| `borrowed_runner/typed/read_session.rs` | Exclusive bound Read routing and identity admission, failed binding, Drop/local cancellation, atomic expiry, negative/valid late replies, peer abort and independent-operation preservation |
| `caller_read_contract.rs` | Detached explicit/named Read request snapshots, all short buffers, late invalid snapshot, exact selection retention and caller buffer recovery |
| `borrowed_runner/typed/read_contract.rs` | Exact scope/order/selection mismatch and quota retry through real polling, detached request lifetime, duplicate admission, unrelated response isolation and correlated negatives |
| `caller_data_services.rs` | Ready protected model/list handler, compatible Read/adapter limits, reply preflight before mutation, denied management, unknown members, explicit unsupported forms and local atomic Write; full lifecycle/short-buffer retry over polling in `borrowed_runner/typed.rs`; optional returned Read specifications, all short outputs, late denial and specification quotas before callbacks |
| `caller_logged_write.rs` | Atomic model/journal parent snapshots, aggregate/member access guards, invalid-input/capacity checks before callbacks, late denial/schema/log quota failures, unique labels/entry IDs and untouched bytes; all Write profiles via real polling in `borrowed_runner/typed.rs` |
| `borrowed_runner/typed/journal_session.rs` | Exclusive client/query binding, original deadline, one pending page, negative reply, cancellation/drop ownership, malformed/wrong-ID retry, peer abort, independent outgoing service positive/negative routing and expiry, and interleaved report/same-ID reverse-file replies; two-page store exchange in `borrowed_runner/typed.rs` |
| `caller_journal_store.rs` | Query/entry access guards with denial/output atomicity and preflight-before-policy, retained data/event/annotation records, explicit time mapping, opaque cursor/order, forward/reverse filters, exact page/capacity bounds, eviction/reattachment and atomic append failures; typed server polling in `borrowed_runner/typed.rs` |
| `caller_journal_traversal.rs` | Whole-query bounds, signed counts, initial/duplicate cursors, storage recovery, fixed deadlines/cancellation and late-page atomicity; real polling integration in `borrowed_runner/typed.rs` |
| `caller_branch_write.rs` | Opt-in ordered branch overlays, named lists, semantic intersections, duplicate labels, shape/count/schema/work/storage failures and recovery of both caller buffers |
| `caller_range_write.rs` | Named range/AllElements writes, per-element continuations, nested replacement counts, preserved siblings and late-failure atomicity |
| `caller_selected_write.rs` | Staged Index/Component/path writes, named lists, untouched siblings/tails, late schema/Data/capacity failure atomicity and retry |
| `caller_projected.rs` | Range continuations, opt-in branch Structure results, named projected binding, complete capacity/tail, output/work quotas and late-error atomicity |
| `caller_ranges.rs` | Named terminal ranges/AllElements, preserved Array shape, range overflow/bounds and all-result failure atomicity |
| `caller_selection.rs` | Index/component nested reads, wire schema/definition ownership, missing/unknown components, bounds/depth and late-result atomicity |
| `caller_named_delete.rs` | Explicit local deletion scopes, owner isolation, unique counters, protected lists, late validation failures and preserved slot bytes |
| `caller_named_access.rs` | Bound member resolution/order, independent read-view lifetimes, visibility, output capacity and atomic late Write failures |
| `caller_named_management.rs` | Protected attribute disclosure, Define/projected binding and Delete; owner/model/duplicate/capacity preflight before policy, empty/hidden/duplicate/protected matches, late denial and retained byte preservation |
| `caller_named_lists.rs` | Association/global visibility, deletion/disconnect, independent receive storage, preserved selections, byte/member/owner quotas and atomic reattachment |
| `caller_model.rs` | Name scopes/order, row attachment recovery, duplicates/read-only/unknown targets and late-failure atomic batch transactions |
| `caller_value.rs` | Attachment recovery, schema/value quotas, atomic typed/wire replacements and original buffer/tail ownership |
| `borrowed_server.rs` | Negotiation/intersection, independent incoming/outgoing capacities, full-PDU dispatch/correlation and typed handler request/response quotas/publication |
| `borrowed_journal.rs` | Request ranges/cursors/order, both explicit variable profiles, data/event/annotation pages, whole-page quotas, atomic output, encoded Data preservation and owned wire equivalence |
| `borrowed_files.rs` | All file request/response kinds, high-tag vectors, scalar/default/page/name quotas, retained immutable iterators, atomic output and owned wire equivalence |
| `borrowed_type_values.rs` | Integer/BCD limits, fixed/max/Unicode/bit sizes, float/time/OID kinds, nested collections, wire/owned parity and validation errors versus mismatch |
| `borrowed_type_description.rs` | Caller node/wire/owned equivalence, all supported scalar types, structures/arrays, depth 64, quotas, unsupported fields and atomic output |
| `borrowed_information_report.rs` | Independent report fixture, core/alloc equivalence, nested Data/AlternateAccess, malformed/trailing input, quotas and atomic caller output |
| `borrowed_runner/typed.rs` | Saved request service/count/Read specification-presence contracts, returned selection views, out-of-order routing, attachment recovery, registry capacity, atomic admission/expiry, journal validation/retry/expiry, all-service typed server dispatch, retained model-value Read/Write exchange, prepared-response admission retry, negatives and release/abort cleanup |
| `borrowed_runner.rs` | Fragmented complete stack, lower admission, retained callback replies, release/abort and typed validation before ID retirement |
| `borrowed_services.rs` | Status/GetNameList framing, whole-page validation, names/BOOLEAN quotas and exact iterators |
| `borrowed_data.rs` | Whole recursive tree validation, application/wire views, per-root budgets and preserved primitive/error behavior |
| `borrowed_variable_requests.rs` | Read/Write fixed vectors, all selection forms, input/output quotas, long lengths, whole-request validation and owned append equivalence |
| `borrowed_named_lists.rs` | Define/GetAttributes/Delete fixed vectors, strict/AlternateAccess profiles, whole-PDU validation, name/item/depth quotas, unsigned counters and owned append equivalence |
| `borrowed_variable_results.rs` | ObjectName and complete Read/Write results; optional Read specification fixed vector, field order, nested trailing data, explicit-list count, quotas, all short outputs and legacy decoder compatibility |

Keep shared owned/core engines; do not clone protocols for device profiles. Handler
scratch and application effects are outside output rollback. Preserve Data's existing
BIT STRING quota asymmetry and the infallible owned Write encoder's unrestricted result
count until an explicit compatibility change is reviewed. Raw correlation has no typed
operation registry; callers choose expected services/counts and own pagination.

## Documentation maintenance

| Content | Canonical source |
|---|---|
| Implemented workflows and limitations | `docs/USER_GUIDE.md` |
| API signatures and detailed contracts | Rust `//!` / `///`, generated C header |
| Component setup and executable examples | Crate/binding/example READMEs and source examples |
| Remaining implementation and acceptance | `ROADMAP.md` only |
| Engineering, support and release policy | This document |
| Normative sources, licensing and evidence | `docs/STANDARDS_AND_VERIFICATION.md` |
| Site navigation and old URL redirects | `docs/SUMMARY.md`, `book.toml` |

Update code documentation and the guide with behavior changes. When a roadmap item
passes its exit criterion, move the useful capability description into the guide and
retain only outstanding acceptance work. Do not rebuild a second historical TODO.
Describe current capabilities by topic, with explicit bounds and remaining acceptance.
Do not append per-iteration progress notes or historical test counts to guides or tasks.
Raw dated evidence describes its original run and must not be rewritten to resemble
a later build. Keep one current validation checkpoint in the verification document.

Use module docs for purpose, baseline, verification level and design constraints.
Public items describe input bounds, errors, lifetimes and cancellation. Add Errors,
Panics or Safety sections only where applicable. Prefer intra-doc links.
Executable examples belong in rustdoc or example targets; use `no_run` for examples
that compile but need external resources, not `ignore` to hide failures.

The offline language selector uses exact English phrases in `docs/ru/book.json` and `docs/ru/api.json`. Edited translations in `docs/ru/reviewed.json` take precedence. Keep every numbered inline reference exactly once. Updated or missing phrases stay in English until translated. The build checks references and loads Russian text only on request. No external translation service runs in the browser.

The web site combines mdBook 0.5.4 with all 13 crate APIs. Long chapters receive a
collapsible section navigator generated from rendered heading IDs; headings remain
the single source for that navigation. Python 3.11+ is required.

The original presentation theme lives in `docs/theme/custom.css`; the landing page
is `docs/index.md`. Keep its styles scoped to the handbook: Rust API retains rustdoc
navigation and search. Changes must preserve handbook search, theme switching,
keyboard focus, narrow-screen wrapping, print legibility and existing URL redirects.
Theme assets are maintained within this repository, with no dependency on another
application’s source tree. Rebuild and inspect light/dark desktop and mobile layouts.

```sh
python tools/docs.py install
python tools/docs.py build
python tools/docs.py serve
```

The installer checks pinned official archive hashes and installs locally under
`toolchains/mdbook/0.5.4`. Supported generator binaries cover Windows x64, Linux
x64/ARM64 and macOS x64/ARM64. Other hosts can build that exact version with
`cargo install mdbook --version 0.5.4 --locked --root toolchains/mdbook/0.5.4`,
then move the executable from `bin` one directory up. Building mdBook needs Rust 1.88+;
the documentation toolchain is separate from the library MSRV.

Full builds clear stale API output, deny rustdoc warnings and validate local rendered
links/fragments, including API redirects and source ranges. They do not fetch external
URLs. Every maintained Markdown page must appear in navigation. Licensed
`.standards/` files and the supplied developer pack are not documentation inputs.
Historical raw evidence remains byte-for-byte unchanged.

After a successful full build, Markdown-only edits may use
`python tools/docs.py build --skip-api`; CI and Rust changes require a full build.
`python tools/docs.py check` checks existing output. Preview serves the last build
on loopback port 8000 (or `serve --port 8001`); it does not watch/rebuild.

Generated `target/docs-src`, `target/doc` and `target/site` are disposable.
Relative links support static hosting under a subpath. Rust API links work in the
built site; build it to use them when reading source Markdown on GitHub.
Old page URLs redirect to the consolidated chapters. Handbook and API search remain
separate. CI uploads the complete site as an artifact; it does not publish externally.
Deploy book, API and assets together, adjusting `output.html.site-url` for the host.
Generator upgrades require refreshed official checksums, helper tests and a full build.

## Support and compatibility

Current pre-alpha `0.x` development is best-effort on main, with no production,
backport, response-time or operational-safety SLA. Rust/C APIs may change; a C ABI
break must still increment its explicit major. Do not use these builds to control
production equipment.

The following commitments begin at 1.0.0:

| Line | Support |
|---|---|
| Latest stable minor, current major | Compatible fixes, security fixes and release guidance |
| Previous stable minor, current major | Security fixes for six months after its successor |
| Previous major | Critical/high security fixes for twelve months after the next major |
| Older/prerelease | Unsupported unless explicitly extended |

Each major receives at least 24 months of critical/high security support from its
first stable release; the later applicable deadline wins. Publish exact dates with
each release and here; never shorten a published window. There are no stable windows yet.

Stable Rust follows SemVer. C ABI majors are independent; stable symbols/layouts
remain usable throughout their ABI major. New standard editions and security profiles
require explicit selection, not silent behavioral changes. Supported fixes may require
upgrading to the latest patch in the eligible line; arbitrary commit backports are
not promised.

Support covers reproducible project defects in declared configurations, not plant
design, unsafe application callbacks, OS/PKI operation, third-party firmware or
unshareable licensed material.

## Security reporting and response

Use [GitHub private vulnerability reporting](https://github.com/SergeiLitvinov/openiec61850/security/advisories/new)
when available. Repository availability/settings must be checked before publication.
Authorized collaborators may use an established private project channel. If the
private form is unavailable after publication, open a public issue containing only
`Security contact requested`; do not include exploit details or sensitive data.

Provide affected version/target/features, impact, attacker access, sanitized reproducer,
expected/observed behavior, known exploitation and credit/embargo preferences.
Never send live keys, credentials, unrestricted SCL/captures or process data.

Response targets apply only from supported 1.0.0 releases, beginning at receipt in
the private channel; business days are Monday–Friday and calendar deadlines use UTC:

| Severity | Acknowledgement | Triage | Remediation or mitigation |
|---|---|---|---|
| Critical | 2 business days | 7 calendar days | 14 calendar days |
| High | 3 business days | 7 calendar days | 30 calendar days |
| Medium | 5 business days | 14 calendar days | 90 calendar days |
| Low | 10 business days | 30 calendar days | Next release or documented acceptance |

Targets are not guarantees. If no safe fix is ready, document a bounded mitigation or
its absence. Assess severity using operational consequences, reachable roles,
privileges and mitigations as well as CVSS where useful.

Acknowledge and track privately, reproduce without public sensitive artifacts,
determine affected versions, test the fix and coordinate downstream notification.
The default maximum embargo target is 90 days unless mutually extended or active
exploitation requires earlier disclosure. Publish an advisory with fixed versions,
impact, mitigations and credit; request a CVE when appropriate. Add a sanitized
regression. Do not silently ship supported security fixes without informing users.

In scope: memory/lifetime faults, remote exhaustion, authorization/replay/downgrade
failures, secret/process-data disclosure, unsafe key lifecycle and release substitution.
Pure interpretation disputes without security impact, social engineering and
unauthorized load testing or equipment attacks are outside scope.

The project will not pursue legal action for good-faith research that respects privacy,
avoids disruption, uses owned/authorized systems, reports privately and allows reasonable
remediation time. This grants no access to third-party networks or licensed material.

## Release procedure

GitHub Actions runs the macOS workspace and installed package checks on Apple Silicon for pushes, pull requests and manual CI runs. The macOS 15 job tests L2 recovery. The Python 3.12 matrix job builds the unsigned ARM64 SDK twice, tests relocated clients and bindings, uploads the candidate and downloads it by artifact ID. The downloaded files must match the tested archive, both installation manifests and the audit files. Release verification requires both jobs and their named checks at the release tag and commit. The candidate artifact is retained for seven days.

No production release exists. Before 1.0.0, freeze commit/dependencies, MSRV, target and
feature matrix, C ABI, normative registry, reference DUT and supported profiles.
Require applicable CI, fuzz/sanitizer/Miri, header drift, release builds, licensing
review and independent interoperability gates. Do not imply certification for a
profile whose controlled conformance testing is pending.

Only the v0.0.2 evaluation release may use an unsigned annotated tag. GitHub must report the signature as absent. Invalid signatures block publication. All other versions require a verified signature. The remaining release checks apply to every version.

Every release needs an immutable annotated tag, source archive, libraries/header,
checksums, Rust/native SBOMs, build provenance, compatibility/security/standards notes,
support dates, license notices and redistributable-component provenance.
Generate candidates in recorded CI and publish retained artifacts without rebuilding.

The current release workflow assembles deterministic source/Linux GNU candidates,
pinned-generator SBOMs, metadata and checksums, optional GitHub attestations and
30-day retention. Configuration of signing custody, protected publication and recovery
is still pending.

### First release candidate scope

The first candidate comprises the source archive and the Rust/C SDK targeting
`x86_64-unknown-linux-gnu`. Its comparison baseline is the
[18-family matrix](STANDARDS_AND_VERIFICATION.md#functional-coverage).

The first SDK contract is version 0.0.1, C ABI 1. Rust consumers build the
workspace crates from the matching source archive. C consumers use the
installed headers, shared or static FFI library and static driver library.
The binary target is Linux GNU x86-64. Use the native dependencies recorded
in the SDK linkage manifest, including libpcap for the capture backend.
Rust 1.88 is the minimum for the base libraries. Optional bundled SQLite
and the all-features build require Rust 1.89.

| Supported profile | Scope and limits |
|---|---|
| Hosted IED client and server | MMS over TCP, discovery, typed and selected Read/Write, named DataSets, reports, journals, controls, setting groups and file transfer. Requests must fit the association's negotiated PDU and configured quotas. A lost Write or command acknowledgement requires checking the outcome before retry. |
| SCL engineering | Exact Edition 1, 2007A and 2007B (2.0), 2007B4 (2.1), 2007C5 (2.2). The hosted C model constructor accepts up to 4 MiB of XML. The selected IED and access point must resolve. |
| URCB/BRCB | Select the wire schema separately from XML. Edition 1 omits Owner and ResvTms. Editions 2.0 and 2.1 allow Owner and buffered ResvTms independently. The original constructor uses the compatibility schema. Default Rust report limits include 4,096 members, 1,024 retained entries and 16 MiB of pending data. Replay depends on retained history. |
| Hosted C server | 1–64 clients with an 8 MiB admission budget per client. The static file service caps a file at 16 MiB and snapshots/uploads at 64 MiB. Individual service quotas may be smaller. Serialize access to each handle and keep callbacks alive until destruction. |
| L2 GOOSE and SV | Publisher and subscriber, tagged and untagged Ethernet, revision and counter checks. SV accepts multiple ASDUs within configured limits. Default APDU bounds are 1,492 octets, 256 entries and 1,400 data octets. Tested batch sizes include 1, 2, 6 and 8. Timing depends on the host and interface. |

Windows GNU x64 and macOS ARM64 are validation targets. The first release
claims exclude managed binary packages, embedded timing, industrial UTC
accuracy, independent device conformance and IEC 62351 production assurance.
TLS, R-Session, R-GOOSE/R-SV and SNTP have separate evidence in the coverage
matrix. SCL edition recognition alone does not certify a model or wire mapping.
The original code is available under MIT or Apache-2.0. Dependency licenses
and notices accompany the SDK.

For the hosted C ABI, compare the generated header and actual shared-library
exports and guide examples with `tools/check-hosted-ffi.py --check-baseline --check-guide`. Include the matching
Rust rlib to check C/Rust layouts and constants, and use the export inspection
option for the candidate platform. Record these results for the exact candidate.

Record the candidate commit and run IDs against the platform matrix, installed
consumers, independent peer results and release artifact verification. List
unverified protection profiles, independent SCL/IED conformance and STM32
caller-owned runtime limits as open when the candidate evidence does not cover
them. The full upstream target and the caller-owned embedded acceptance gates
remain in the [roadmap](../ROADMAP.md).

### Candidate verification and publication

Version tags trigger coverage, AddressSanitizer, fuzz smoke, five Miri suites and reproducible GNU SDK builds. Protected publication requires successful CI, documentation and Native SDK runs for the same repository, tag and commit. Both packaged peer tests, the comparison of downloaded kits and the upload of the unsigned SDK review must succeed.

For evaluation release v0.0.2, the repository owner can approve their own run. Use v0.0.2-tooling.3 as the workflow ref and v0.0.2 as the release tag. The tooling revision fixes packaging and verification without moving the source tag. The release environment accepts only tags matching v*. Review the candidate checks before selecting Approve and deploy. Restore independent approval before the next release.

Before enabling `RELEASE_ENVIRONMENT_CONFIGURED=true`, configure the `release`
environment for version tags, independent review, prevention of self-review/admin
bypass where supported, and restricted workflow access. Without independently
enforced approval, keep publication disabled. Enable `ENABLE_GITHUB_ATTESTATIONS`
only when supported and configured; publishing requires both gates.
Enable private vulnerability reporting before public release and protect version tags.

Select and record the maintainer signing fingerprint, custody, rotation and revocation.
Except for v0.0.2, GitHub must verify the tag signature. Never move/reuse a published tag.
The tag object ID is recorded in candidate metadata and checked again after
approval. Keep version-tag protection enabled across verification and publication.
Commit `release-notes/vX.Y.Z.md` before tagging, with support dates and limitations.

1. Rehearse **Release candidate** with empty tag and `publish=false`. Its separate
   download job checks the uploaded artifact by ID, verifies its complete checksum
   list and compares the embedded commit, tag, target, run ID and build attempt.
   Each build attempt uploads a separately named artifact. A verifier retry uses
   the original build attempt recorded by the candidate job. The publication
   job requires that check and downloads the same artifact ID.
   The verification job summary records the commit, both attempt numbers, artifact
   ID, checksum manifest digest and attestation status even with publication disabled.
   When attestations are enabled, the download job verifies the provenance of
   each payload against the release workflow identity and revision. It also
   verifies the binary archive's CycloneDX attestation and matches its signed
   predicate to the downloaded SBOM.
   The independent rebuild checks the Git commit marker in the source archive and
   the SDK member ownership, timestamps, modes and contents before comparing
   archive bytes. It also scans the rebuilt library with the pinned Syft version
   and compares CycloneDX component identities, counts, nesting, declared hashes
   and dependency edges. If the root file component declares SHA-256, the
   verifier checks it against the installed shared library.
2. Independently inspect/download archives, header, native linkage, SBOMs, provenance
   and SHA256SUMS; verify attestations when enabled and run Rust/C smoke consumers.
   The published checksum list covers every accompanying asset, including the
   release notes and attestation bundles. Download `RELEASE_NOTES.md` as an asset
   when checking the complete list.
   The workflow checks the exact asset names and hashes every file. It passes the
   verified SHA-256 of `SHA256SUMS` to publication and verifies that same digest
   against the files served by GitHub Releases.
   The native linkage report records the ELF's direct `DT_NEEDED` entries and the
   dependencies resolved on the build runner without process-specific addresses.
   Missing dependencies fail candidate assembly. Resolved paths, package owners
   and package versions describe that runner. Unresolved ownership is explicit.
   The release runs the `deny.toml` licence and source policy against the locked
   Rust graph for the release target. The separate `rust-licenses.json` asset
   records declared Cargo licence expressions for review alongside the SBOMs.
   The Linux SDK also carries original notice files from the locked `ring` and
   `libsqlite3-sys` packages under `share/licenses/openiec61850/third-party`.
   The release and independent rebuild verify each cached registry archive
   against its `Cargo.lock` SHA-256 and copy the notice bytes directly from it.
   Review the full native and bundled-code notice inventory for each release.
   Before extraction, the source archive is checked for the expected release
   prefix, required project licences, build files and consumer fixture. Local
   standards, developer packs, toolchains and build output are excluded by the
   archive check. It rejects file/directory conflicts, collisions under case folding
   or Unicode normalization, and non-portable paths before extraction. Dependency
   licence and source provenance review are separate.
   The download job rebuilds the source archive from a fresh checkout of the
   recorded commit and compares bytes. The same job independently recompiles and
   installs the Linux SDK and renders its bundled documentation from the candidate
   commit. It compares every archive path, file type, permission and file against
   that installation, including the Rust C ABI, portable C driver, headers,
   package metadata, notices and documentation. Tagged release notes are compared
   byte for byte as a separate asset. The rebuild also repacks the SDK with the same
   sorted paths, commit timestamp and normalized ownership, then compares the gzip
   archive byte for byte. Cross-toolchain reproducibility is a separate check.

   For a local native SDK check on Windows GNU x64 or Linux GNU x64, run
   `python tools/reproduce-release-sdk.py <commit> <new-output-directory>`
   with Python 3.11+, the native Rust GNU target, GCC, CMake, Ninja and the
   libpcap development files available. Windows also requires GNU ranlib and
   GNU dlltool in PATH.
   The check builds two detached checkouts
   with separate Cargo targets and locked dependencies. It retains both ZIP
   (Windows) or tar.gz (Linux) archives and a `comparison.json` with per-file
   and whole-archive SHA-256 values. Use `--offline` with a populated Cargo
   cache. The manual CI workflow runs this check for its selected commit.

   Build metadata records the SHA-256 of the shared library sent to the SBOM scanner.
   Verification checks that digest against both the independent rebuild and the
   library inside the downloaded SDK. When the SBOM declares a file root, its name
   and any declared SHA-256 must agree with the SDK. The archive check runs before
   uploading the draft and again on the assets downloaded after publication.
   Both jobs use Ubuntu 24.04 and compare the recorded Rust, compiler, linker,
   libpcap, archive tools and native package versions before comparing the libraries.
   The binary SDK's README, security policy, developer guide and user guide are
   rendered from Git blobs in the exact candidate commit. A tagged release also
   renders the corresponding release notes.
   Relative documentation links are pinned to paths in that same commit.
   The documentation workflow renders the four SDK documents on Windows and
   checks the downloaded bytes on Linux. To check an existing SDK, run
   `python tools/prepare-release-docs.py COMMIT OWNER/REPO SDK NOTES --check`.
   Add `--tag TAG` to include the release notes at the supplied NOTES path.
   Verification reports the first missing or differing file and leaves it intact.
   The download job exercises the verified source archive with a separate Rust workspace under
   `examples/rust-consumer`. It builds offline, checks that its external
   dependency versions and checksums come from the candidate lockfile and
   that local Cargo manifests resolve inside the extracted workspace, then
   loads the sample SCL into a server model and reads its configured value.
   It also builds the C and C++ SDK consumers from that source archive against
   the downloaded binary SDK. The SNTP C consumer and Python suite run before
   and after moving the installed SDK to a new path.
3. Freeze the reviewed commit, create and push its annotated version tag and verify it.
4. Run for that tag with `publish=false` and review the retained candidate.
5. Run with `publish=true` in the protected environment. The job uploads a draft,
   checks its title, notes, tag, asset sizes and SHA-256 digests against the verified
   candidate, then rechecks the tag object before publishing that release ID.
   A tag with a SemVer prerelease suffix is published as a prerelease. If verification
   fails, review the unpublished draft and preserve its evidence before retrying.
   The workflow retains release identity and available GitHub API responses for 30 days
   in the draft and published evidence artifacts. Use the artifact from the relevant run attempt.
6. Confirm the read-only verification job finds the same release ID and tag object,
   reports an immutable release, and matches the downloaded files against the verified
   manifest. The job verifies provenance for each published subject and compares the
   SDK's signed SBOM with the downloaded CycloneDX file. It retains the verification
   results with the release identity. Verify downloads independently and record run,
   reviewer, hashes and consumers. A failed post-publication check triggers the
   recovery procedure below.

### Downloaded candidate identity

The release asset verifier accepts `--expected-commit` and, for tagged builds,
`--expected-tag-object`. Supply the full object IDs recorded at candidate
selection. It checks the commit marker in the Git source archive and the
commit, ref and annotated tag object in build metadata alongside the existing
checksum and asset-receipt checks. For a snapshot, the label contains the
abbreviated candidate commit and build metadata carries an empty tag object.

Windows GNU and Debian tests create two commits and two distinct annotated
tags targeting the same commit. They exercise tagged releases and snapshots
through the verifier CLI, including mismatched refs, tag objects and source
archives whose checksums have been recomputed. The source archives and build
metadata from the two native `91471aae` snapshot builds also passed the identity
check. Signature verification and live publication use the protected release
environment.

### Release recovery rehearsal

Before 1.0.0 rehearse recovery with a disposable signed prerelease in the protected
release environment. Stop further promotion and preserve the workflow logs, evidence
artifacts, tag object, release ID, checksum manifest and attestations before acting.

- **Draft.** Confirm the release ID and draft status against the saved evidence.
  If a retry requires removing the draft, delete that draft by ID after preserving
  its evidence. Keep the signed tag and rerun the gates for the same candidate
  only if its source and verified assets are still valid.
- **Published immutable release.** Mark the affected version as withdrawn in the
  release notes and remove it from the recommended release position. State which
  versions and checksums are affected and where to obtain the replacement. GitHub
  locks individual assets and the tag while the release exists. If the files must
  stop being served, authorized maintainers can remove the entire release after
  preserving evidence. Retain the signed tag and publish the fix under a new
  signed version. [GitHub immutable releases](https://docs.github.com/en/code-security/concepts/supply-chain-security/immutable-releases)

Revoke compromised credentials and attestations as applicable. Repeat the release
gates for the replacement and independently verify its downloads. Record the
affected and replacement hashes, release IDs, approvers, decisions, timings and
remaining gaps. For a withdrawal rehearsal, verify that the notice is visible and
the affected version is no longer recommended. If the entire release was removed,
verify that its release downloads are unavailable.


## Workspace layout and cleanup

The root contains package/workspace configuration, licensing, project entry points and
the roadmap. Place new code by responsibility:

- crates/package-name/src: Rust implementation; tests and fixtures stay with their package.
  Rust examples remain under their package's examples directory for Cargo discovery.
- crates/openiec61850-ffi/include: the single generated public C header; C ABI
  implementation stays in that crate. Language wrappers belong in bindings.
- examples/c: runnable C API consumers; examples/c-consumer: standalone installed-package
  verification. Use the [examples index](../examples/README.md) to choose an entry point.
- drivers/src, include, tests and cmake: independently buildable portable C transport.
- tests/interop: cross-library peer harnesses and runners; evidence contains original
  dated results. Component tests remain local; [verification index](../tests/README.md)
  lists all suites.
- tools: repository maintenance automation; tools/tests checks that automation.
- docs: maintained guides, the API index and web assets. Release notes retain their
  dedicated directory because the release workflow resolves them by tag.

| Directory | Purpose | Cleanup policy |
|---|---|---|
| `crates/`, `bindings/`, `examples/` | Library, wrapper and runnable consumer source | Keep source, fixtures and component-specific instructions |
| `cmake/`, `tools/`, `fuzz/` | Build integration, maintained scripts and fuzz targets | Keep; generated caches may be removed |
| `lib/windows-x86_64-gnu/` | Local installed native DLL/static/import libraries, header, CMake/pkg-config metadata, examples and licenses | Ignored development artifacts; replace together after rebuilding |
| `lib/python/`, `lib/dotnet/net8.0/` | Local wheel and managed library artifacts | Ignored; use matching native ABI |
| `toolchains/mdbook/0.5.4/` | Downloaded documentation generator | Ignored; restored by the docs installer |
| `toolchains/dotnet/` | Local .NET SDK, including its original licenses | Ignored; independently installed tool, not project code |
| `toolchains/audit/`, `toolchains/rust-msrv/` | Local dependency-audit tools and isolated MSRV compiler | Ignored development tools; not library dependencies |
| `toolchains/bin/` | Local built SCL CLI | Ignored; rebuild after CLI changes |
| `toolchains/interop/windows-x86_64-gnu/` | Pinned GPL peer executables and their license | Ignored external test tools; never include in project library packages |
| `target/` | Disposable compiler outputs, temporary runs and generated documentation | Recreated by builds; deleting it also removes the local web site/API |
| `drivers/` | Portable C transport source, public header, tests and package templates | Keep; independently buildable |
| `tests/interop/` | External peer harnesses and test runners | Keep original harness source separate from external peer code |
| `tests/interop/evidence/` | Original dated manifests, wire vectors and results | Keep: evidence, not build cache |
| `docs/theme/` | Web styling source | Keep: required by the documentation build |
| `.standards/` | External standards and isolated peer/mirror checkouts | Keep separate, ignored and outside publication; possession does not establish usage rights |
| `release-notes/` | Release-note instructions and future version notes | Keep for the release workflow |

Local installed artifacts and tools are working-tree snapshots, not signed release
packages. Generated build outputs and the preview site belong in target/. Do not mix
headers, native libraries and wrappers from different builds.

Example Windows GNU rebuild/install (with GNU tools on PATH):

```powershell
cmake -S . -B target/cmake -G "MinGW Makefiles" -DCMAKE_BUILD_TYPE=Release -DOPENIEC61850_BUILD_EXAMPLES=ON
cmake --build target/cmake
cmake --install target/cmake --prefix "$([IO.Path]::GetFullPath('lib/windows-x86_64-gnu'))"
```

Point installed consumers at that prefix with `CMAKE_PREFIX_PATH`. Put its `bin`
directory and required native dependencies on PATH. A local SDK can be invoked as
`toolchains/dotnet/dotnet.exe`; its generated build output still belongs in `target`.
With Ninja, pkg-config and the platform's C compiler, run
`cmake -Dwork=target/installed-check -P cmake/check-installed-consumers.cmake`
to build C consumers in both CMake link modes and through pkg-config against a
relocated install prefix. Choose a fresh output directory for each run. The
package CI runs all three executables against its local MMS server.
The Linux release workflow installs the already-built candidate libraries with
`OPENIEC61850_PREBUILT_DIR` and archives that install tree. It extracts the
archive into a separate directory and uses `-Dinstalled_prefix=<directory>` to
verify that downstream C clients can build and read from the test MMS server.
The hosted symbol check also uses the header at the pinned ABI-1 baseline in
`tools/check-hosted-ffi.py`. It permits new declarations, rejects removal of a
baseline symbol, compiles the old prototypes against the current declarations
with strict C prototypes,
and compares public typedef definitions, including callback types and record
members, after preprocessing. The native C compiler also measures record sizes,
alignments, field offsets and numeric macro values for both headers. Keep the pin stable across
compatible releases. With `--rust-rlib`, the same probe also measures layouts
and reads constants from the Rust library produced by the candidate build.
It compares every public record and numeric constant in the current C header,
including additions made after the ABI-1 baseline.
The hosted check also compiles the current header as C++11 and verifies C
linkage for every declared API function.
The peer build script writes final harness executables to `toolchains/interop` while
keeping intermediate CMake output in `target/upstream-peer-build`.

The workspace dev profile disables incremental compilation and keeps line tables
for source locations in backtraces. The test profile inherits these settings.
For a local debugger session that needs full symbols, use
`cargo --config profile.dev.debug=2 build`. When switching between feature sets
has accumulated old dev artifacts, run `cargo clean --profile dev`.

`cargo clean` leaves `lib/` and `toolchains/` intact. Stop any active build or
preview before removing its outputs. Do not classify untracked source, lockfiles,
licenses, test fixtures, historical evidence or external normative inputs as trash.

### Generated caller startup check

Run `python tests/embedded/check-startup.py --arm` with Cargo, rustc and the
`thumbv7em-none-eabihf` target installed. It regenerates authored CO, single/multiple SGCB and
report/log fixtures through the public SCL code generator, links the target consumer
against MMS built without default features, executes it on the host and compiles the
same consumer for Cortex-M7. It checks original process bytes, generated cardinalities,
static list installation (including no lists), combined SG/SE storage and fresh
report/LCB/journal installation. Outputs use temporary directories under `target`.
This is compilation/startup evidence, not physical Ethernet or normative acceptance.

### Independent caller RCB group comparison

Run `python tests/interop/run-caller-rcb-peer-test.py` with the pinned Windows GNU comparison
build available. It verifies clean checkout/build identity, compiles the original public-API C
fixture with strict warnings, and requires five explicit PASS markers and one executed Rust
peer test. The profiles cover mixed RP/BR control, full rollback and retry after an original
owner refusal, and AA/domain/VMD lists with different typed member order. Temporary artifacts
stay under `target`; external implementation code stays outside the Rust library. The generated
producer startup check also executes a real typed multi-RCB Write and compiles it for Cortex-M7.

### Caller-memory connection group architecture

Rust fixed and sparse listener groups share `runner/group.rs` row polling and the same
`CallerMmsGroupSchedule`; sparse storage/admission lives in `runner/group/listener.rs`.
The existing `ByteListener` supplies transport ownership. No OS or allocator is introduced
by the group; callbacks and backend buffers remain the deployment's responsibility.

Native client/server connection groups share `arena_poll_group.rs` and its complete known-
region preflight in `arena_poll_group/memory.rs`. Per-role ABI records/adapters remain under
`arena_client/group` and `arena_server/group`; metadata hooks borrow the original state after
preflight, and polling calls the original role entry point. Keep role/event codecs out of
this membership engine. Client-only builds must not gain server/SCL/owned dependencies.
