# Verification entry points

Tests stay with the component they exercise. This directory holds cross-library
interoperability checks and their retained evidence.

| Scope | Location / entry point |
|---|---|
| Rust units and component integration | Inline tests and tests/ under each Cargo package; cargo test --workspace --all-targets --all-features |
| Public C ABI | [C header/link smoke test](../crates/openiec61850-ffi/tests/ffi_smoke.c); FFI Rust tests |
| Native SCL binding/schema versus upstream | `python tests/interop/run-scl-binding-peer-test.py`; 60 pinned URCB/BRCB profiles, actual values/schemas, quotas/deadlines, second-client RCB/DataSet replacement, ServiceError and controlled-request Reject |
| Python, .NET and live C integration | [binding test commands](../bindings/README.md); bindings/python/tests and bindings/dotnet/Smoke |
| Generated no-heap SCL startup | `python tests/embedded/check-startup.py --network --arm`; host execution and Cortex-M7 compilation, including all five IED service families over TCP/MMS and the actual STM32 SCL/policy/service loop (CO, URCB reasons/sequence, private SGCB edit/activation, LCB/ReadJournal, large directory and static dataset attributes) (`--profile stm32_ied` for focused repair) |
| No-heap IP and protected routed sessions | `python tests/embedded/check-ip-session.py --arm`; fixed-array host execution and Cortex-M7 compilation |
| Physical STM32 TCP/MMS | `python tests/interop/run-stm32-ied-test.py explicit-board-IPv4`; separately linked pinned C peer, requires the running [IED lab image](../examples/stm32f746-multicast/README.md#caller-memory-tcpmms-profile) |
| STM32 final ELF/startup/DMA layout | `python examples/stm32f746-multicast/inspect-image.py ELF --profile multicast/ied/ied-flash`; offline structural checks, covered by tools/tests/test_stm32_image.py |
| Portable C driver | [driver build/tests](../drivers/README.md); drivers/tests |
| Documentation tooling | tools/tests; python -m unittest discover -s tools/tests |
| Parser fuzzing | [fuzz targets and corpus policy](../fuzz/README.md) |
| Independent MMS peer tests | interop/ scripts and original public-API harness sources |
| Historical wire vectors, manifests and results | interop/evidence/YYYY-MM-DD; retained byte-for-byte |

## Interoperability checks

These checks use a separately acquired, pinned upstream checkout and separately built
peer binaries. They are not dependencies of the library or normal Cargo/CMake builds.
Harness sources call the peer's public API; upstream implementation code must not be
copied into this library. Peer binaries keep their upstream license and stay in the
ignored toolchains/interop directory. See [standards and verification](../docs/STANDARDS_AND_VERIFICATION.md).

Run from the repository root with the documented Windows GNU toolchain and external
peer checkout available:

~~~powershell
& tests/interop/build-upstream-peer.ps1
& tests/interop/run-peer-test.ps1
& tests/interop/run-reverse-peer-test.ps1
& tests/interop/run-owned-server-test.ps1
python tests/interop/run-report-peer-test.py
python tests/interop/run-file-peer-test.py
python tests/interop/run-r-session-peer-test.py
python tests/interop/run-discovery-refresh-peer-test.py
python tests/interop/run-model-publication-peer-test.py
python tests/interop/run-named-report-group-peer-test.py
python tests/interop/run-iec-values-peer-test.py
python tests/interop/run-binary-time-peer-test.py
python tests/interop/run-scl-binding-peer-test.py
~~~

The IEC-values harness compares 8192 Quality(13) patterns and 5120 UTC vectors across
two separate processes: a pinned public-API upstream producer and the original native
library consumer. Both executables are separately linked; the library never links GPL
peer code. Field/flag/precision and exact integer conversions are checked, while any
nanosecond peer differences are reported separately rather than changing exact arithmetic.
Strict ordered coverage rejects duplicate/missing cases. Native negative/atomic-output
and selected DataTree composition tests remain component tests; wider conformance and
SV raw32-to-SCL13 policy are separate gates.

The named-report-group recovery profile additionally captures two full integrity snapshots
per history with no TCP socket or MMS owner through fair and atomic grouped capture
APIs, then requires replay of all 26 records
per stream (52 callbacks), including the exact offline reason/value/ID/sequence/time.

The named-report-group harness runs an original C arena server and a separately linked
pinned upstream C client. Ordered application phase barriers select endpoints without
a second MMS parser. It checks two differently ordered datasets, qualified atomic Write,
frozen BufTm values, actual definition replacement/refusal, explicit purge/source refresh,
independent history IDs and replay isolation. Five callbacks verify full report metadata
and sparse member position/value/reason. Normal parent RCB reads exercise the native Read
permission path. The default also runs a recovery profile: 24 captured changes per history,
positive output pressure through a WouldBlock driver, actual TCP loss, atomic group
retirement and generation-2 replay of all 52 retained records. It refuses a deliberately
late second-history clock without retiring the first pair, then retries and ignores stale
old-generation callbacks. Select a single profile with `--profile baseline` or
`--profile recovery`. These bounded host profiles do not establish physical network pressure,
the full loss/eviction/interleaving matrix. It also refuses a late second-history encoding
quota atomically, confirms no original append/counter changed, then retries the group at
the original time before reconnect/replay. The supervisor
rejects missing, out-of-order, duplicated, wrong-role and zero-pressure recovery markers;
both processes must succeed.
Both profiles use the combined qualified RCB/LCB Write entry point. Native journal
counts must be two in the baseline and 24 in recovery, including preservation on
the stale-definition refusal; the independent client still verifies original report
metadata/values and all 52 recovery callbacks. Journal-wire decoding is a separate
profile. The supervisor requires the explicit journal-count markers.

The native SCL report harness also compiles/runs `native_scl_engineering.c` against the
official header/DLL. It checks client/server owner IDs, complete FCDA membership,
decoded attributes, original BOM/source spans, atomic index refusal and detached input
storage before the report profiles. The same official-header fixture constructs report
and GOOSE plans from original graph rows, checks their origin against the original and
identical foreign graph, then uses plan metadata after both graphs are destroyed. Rust
native tests add SV/named projections, retained whole/indexed array selection, legacy-plan
origin refusal, bad-row/choice/alias preservation and shared ambiguous-AP refusal. Core
tests cover equal AP names under distinct IEDs, ignored Private declarations and direct
multicast publishers. These are structural/declaration checks, separate from live binding
authority and normative model acceptance.

The engineering fixture also constructs an owned server model from that exact graph,
rejects a foreign graph token and reads the copied model after graph destruction.
Buffered native report profiles create the graph-derived TCP IED server, release the
graph, then exercise report delivery or explicit binding mismatch. Unbuffered profiles
retain the XML constructor. Native Rust tests separately verify callback-listener ownership,
pre-poll inactivity, explicit polling and exactly-once cleanup for graph-derived servers.

The same native fixture constructs a graph-derived static DataSet plan and GOOSE publisher,
checks foreign origin, releases the graph, then reads the definition and prepares a frame.
Explicit publisher enable refuses to discard a pending frame. Rust fixtures also exercise
SV and same-graph foreign-IED control refusal plus complete graph-derived caller IED/CO/DataSet
exports across all four CO modes. Offline construction still allocates; generated caller
runtime installation uses the existing engine and does not inherit source origin as admission.

`native_scl_caller_plan.c` is also compiled/run by the SCL report harness against the official
header and DLL. It reads the original authored CO fixture, exports the complete native caller
artifact, copies process rows/source, detaches a child enhanced-SBO plan, compares a standalone
CO export and uses the original-graph hierarchy after graph destruction. Rust tests extend this
to all four modes, DataSet children, raw-write/source quotas, nested/unused-capacity protection
and report/log/journal/heterogeneous-SGCB source retention. These artifact checks do not replace
independent native target installation or normative acceptance.

The native caller consumer also queries and initializes separate process-model/checkpoint
regions, releases source objects and reads copied target state. `arena_server/scl_startup.rs`
counts allocations across startup/check/cleanup, checks all four CO target profiles, short
reference and late-list rollback/retry, alias/live-region refusal, real named MMS Read/Write
after source destruction and stale checkpoints after model/list publication. Pending service
counts remain explicit; this scope does not install command handlers or report/log/SGCB state.

`arena_server/scl_reports.rs` and its wire fixtures separately install fresh native URCB/BRCB
from the copied report catalog, including indexed instances. Counted operations verify exact
scalars/member order, source release, descriptor cleanup, short-scratch retry, wrong-definition
refusal and checkpoint invalidation after identical definition replacement. Actual MMS attribute
reads preserve source ConfRev/BufTm/IntgPd; runtime enable preserves historical source identity.
The official-header consumer additionally installs both classes from `caller_producers.icd`
and tears down detached checkpoints/RCBs/model. No BRCB history is attached automatically.

`scl_reports/ied.rs` and its native connection fixture cover the source-qualified RCB table
in the common IED router: mixed report/process operations, distinct permissions, late scalar
refusal, short reply retry, poisoned scratch, owner aliases and stale definitions. Retained
named lists resolve virtual RCB fields through the actual runtime and preserve original Define
permission, whole-projection/reply preflight, failed-definition retry and association visibility.
Optional BRCB history and original principal enable extensions/lifecycle without implicit storage;
URCB history is refused. Retained native DATA/backpressure drains one original saved mixed reply.
The official-header C consumer checks independent report-workspace/table ABI and teardown.

`scl_logging.rs` and its wire fixture count native catalog copies, fresh journal/checkpoint
and original LG/control/catalog installation, cleared explicit schema scratch and detached
source metadata. They check foreign original artifacts/graphs, short-scratch retry, live/alias
refusal and fresh use of an identical replacement's current static identity. Actual native MMS
reads source IntgPd/LogEna, enables the installed LG after source release, and logs a model Write
into the original journal; filled history then refuses fresh LG installation without clearing.
The official-header consumer additionally checks all queried independent target regions and teardown.

`scl_logging/source.rs` and its wire fixtures cover tracked LG/model/static-definition/journal
owners: counted startup retry, source release/copies, identical per-owner reinitialization,
identical definition replacement and structural publication. Real guarded catalog DATA checks
enable/read, checkpoint alias refusal, retained journal appends and stale pending Write refusal
before mutation. Native C checks owner-table ABI, detached checks/copies and source retirement.

Reusable model preparation is checked by server engineering tests (source/profile mismatch,
captured limits and independent values) and native graph tests (shared preparation, retained
failure, atomic output and detached model lifetime). The official-header caller consumer also
warms the same graph twice before artifact construction.

`arena_server/control.rs` and `control/queue.rs` exercise native singleton CO endpoints over
the declaration-authored SCL fixture: allocation-counted all-mode commands after source release,
selection, explicit enhanced completion, scheduled polling, clock regression, actuator failure,
alias/output preservation, short-reference rollback/retry and missing-handler refusal. Actual
native runner queue saturation retains information without repeated actuation; draining and
retrying delivers reports, and model publication invalidates the old endpoint. The standalone
official-header caller consumer also installs/deinitializes the CO region after source release.

`arena_server/control/group.rs` and its children cover two declaration-derived controls in all
four modes, reversed batch order, complete-response preflight and preserved earlier successful
members on a later actuator refusal. They count allocations with poisoned backing bytes,
late-target installation rollback/corrected retry, explicit schema permission and mixed-profile
refusal. Multi-owner polling verifies original generations after retained disconnect; native
runner output checks fair per-control identity without repeated actuation. The official-header
C consumer also installs, inspects and deinitializes a source-independent group region.

The native IED tests in `control/group/ied.rs` and its children combine that same group with
the original model/list registry and explicit caller scratch. Counted fixtures cover mixed
command/process Write, named SBO Read with all ordinary permissions before selection, separate
snapshot/schema gates, association scope, preserved atomic ordinary Write and short Read staging.
Synthetic unbound SE rows cannot fall back to cached values. Native connection dispatch drains
a reply with blocked transport without repeated actuation; alias/live/deinit refusals preserve
owners. The official-header C consumer also checks workspace layout/init, composite policy
passing, malformed-request atomic output and independent teardown.

The SCL-binding harness links a native consumer only to our DLL and a separate pinned
upstream dynamic-model server only to the external peer library. It checks complete ordered
schemas and actual DataSet reads for scalar, named nested and indexed array columns,
copies schemas into a manual projection without granting live authority, and checks
foreign-client refusal, cancellation, detached storage and observer write counters.
For both report classes, negative profiles independently refuse ConfRev, DatSet,
RptID, member order/count, selected basic type, missing named component, indexed source
cardinality and peer access denial. Other modes check every RCB read checkpoint,
early/cumulative deadlines, schema byte/node/depth and retained value quotas, and
admission refusal before I/O. A separate public upstream client changes RptID/DatSet/
ConfRev or deletes/recreates a dynamic DataSet with reordered/missing members between
the observer's queries. Observer writes stay zero; exact mutator write/definition counts
are independently recorded. Public directory denials exercise real ServiceError;
one outgoing unsupported-service tag exercises real correlated Reject. Replies stay
untouched. Exact stage/reason/absence of partial output and expected Ready/disconnected
behavior are required. The supervisor checks a clean pinned checkout/build, prints
server/consumer/mutator/library hashes, bounds subprocesses and requires both native
and peer evidence. Live type-schema replacement, wider type/error/correlation/resource
profiles and normative/device acceptance remain separate gates.

The discovery-refresh harness compiles a C arena client against our DLL and a separate
pinned public-API dynamic-model server. It checks two domains/266 schemas with actual
directory paging, configured/automatic observation agreement, repeated refresh, held-DATA
cancellation, independent Identify, aggregate schema-byte refusal and correlated negatives.
All profiles use one TCP association. Its bounded supervisor verifies checkout/build
identity, reports binary hashes, requires every complete observation/profile marker and
cleans up both processes. This does not establish mutable remote snapshots or normative CDCs.

The same harness also runs a changing-directory wire-oracle profile. Association setup is
forwarded unchanged to upstream; catalog and schema replies are authored by a separate bounded
Python BER implementation, not by upstream or our codecs. Five observations on one connection
cover Boolean/Integer/Unsigned changes, variable/domain addition/removal, an empty domain,
an empty VMD catalog and restoration of the original model (23 requests). The oracle requires
fresh IDs and complete original observations before advancing; every directory is explicitly
paged one identifier at a time. This is controlled fault-fixture evidence, not proof of
upstream model hot reload, concurrent remote atomicity or a normative model.

Its fault profile then refuses six observations on one connection: same-page duplicates,
cross-page duplicates, a multi-page cycle, an empty continuing page, zero integer precision
and a malformed Boolean schema after one valid schema was retained. Repeated acceptance of
the same rejected DATA preserves progress and output bytes; no partial catalog is exposed.
Each refusal requires explicit cancellation/discard and a real upstream Identify before
restart. The recovered seventh observation queues an independent Identify concurrently;
the proxy sends its actual upstream reply before the held directory response. Incorrect
discovery acceptance preserves both invocations, then each service accepts its own reply.
The supervisor requires all six refusals, seven independent Identifies and the complete
recovered model (23 discovery requests). General arbitrary interleaving remains outside this
bounded, sequentially controlled profile.

The model-publication harness reverses the roles: a public C arena server linked only to
our DLL publishes three candidates while a separately linked pinned upstream client uses
one connection. Four exact schema/value/domain/variable/named-list observations are required.
Explicit phase barriers coordinate commits without sleeps; stale, skipped and wrong-process
markers fail acceptance. The server opts into bounded extended COTP offer negotiation.
This host profile does not establish general physical drain or dependent-service reengineering.

The routed-session harness also requires separately configured builds in
target/r-session-upstream and target/r-session-mbedtls, using clean pinned sources
under .standards. It verifies the pins/build paths and reports 22 passing directions
and two reproduced combined-profile receiver refusals; those refusals do not count
as interoperability success. Details and supported profiles are in the
[routed-session evidence](../docs/STANDARDS_AND_VERIFICATION.md#routed-session-compatibility).

[The TLS check](interop/run-tls-test.ps1) uses the project's TLS example; it is separate
from the external peer setup. Script parameters and accepted behaviors are documented
in the [Rust examples](../crates/openiec61850-server/examples/README.md).

New temporary outputs belong in target. Retained evidence records describe their original
run, paths and revision; do not rewrite them to match the current checkout. Published
docs/interop evidence URLs remain available through the documentation builder, while the
only maintained source copy is interop/evidence.

## External XSD validation

The independent extended device-service check is
`python tests/interop/run-stm32-services-test.py`. It builds a pinned upstream C client
and exercises the actual SCL-generated STM32 model and no-heap handlers over host TCP,
including whole URCB/CO discovery, controls, settings, reports, journal and release.
Its `--device <IPv4>` mode runs physical CO/SGCB/URCB/LCB acceptance on the explicitly
addressed lab board. Physical button transitions are not synthesized in this mode.
`python tests/interop/run-brcb-history-peer-test.py` independently accepts the original
no-heap BRCB implementation through the pinned upstream high-level C client. Its
`--device <IPv4>` mode checks the same parent/reservation/purge/loss/offline/EntryID/
reconnect/release contract on the STM32 Flash image. The unit suite separately covers
segmentation/retry, evicted IDs, atomic append and late command rollback.

The board example documents explicit Flash programming, full-bank backup/readback,
three SRAM-poison/reset cycles, resource telemetry and mixed MMS/GOOSE/SV timings.
The root test suite never programs or resets hardware implicitly.
`run-stm32-ied-test.py --schema-bench` accepts seven original retained/engineered
schema profiles with root/child-type checks and 16 latency samples each. The mixed
load also rotates through all seven; the harness refuses missing schema coverage.
`SCHEMA_METRICS` separates on-device service-6 dispatch from host API timing.
`run-stm32-ied-test.py --bench` measures 128 serial Reads; the example's `measure-mms.py`
also observes request/response timing using read-only Npcap capture.
The BRCB host peer also checks three 50-byte values per retained logical report
replayed as three MMS segments through a 170-byte producer budget. It verifies
original values, common EntryID/time, logical sequence and per-segment subsequence
across reconnect. The pinned C accessor `ClientReport_hasSubSeqNum` returns false
in all 12 callbacks despite correct actual subsequences/more flags; the diagnostic
records this observation separately instead of using that accessor as the wire oracle.

`python examples/stm32f746-multicast/check-mms-load.py <Npcap-interface> <board-IPv4>
--seconds 20` requires sustained ordinary Read, SGCB Read, Write, discovery, full
BRCB parent, populated ReadJournal and seven schema profiles
throughout the raw Ethernet measurement. It checks capture timestamps, counter
continuity, mean SV rate within 0.5% of 100 Hz and no additional missed periods in
the MCU's independent deadline telemetry. Run after programming/startup and service
acceptance release their MMS connections; the device-services check must populate
the journal first. Timer SV uses one synchronized DMA owner and the original SV codec.
This test does not program hardware.

`python examples/stm32f746-multicast/soak-recovery.py <Npcap-interface> <board-IPv4>
--seconds 600` extends the hardware pass to long active/idle MMS associations,
incomplete/malformed TPKT, an eight-reset burst, repeated BRCB transport-loss
replay and eviction of an offline EntryID. It uses one raw/RTT observation for the
whole run, enforces declared rate/jitter and observation-coverage bounds and fails
on additional missed samples, errors or publication retries. Populate the journal
first; rebuild the current raw peer and pinned C peers as documented in the example.
The soak measures original successful SV DMA admission using STM32 DWT telemetry:
mean 99.5–100.5 Hz, p95 at most 10.5 ms and maximum 15 ms. Every hardware observation
and raw packet is required; there is no fallback to host time. `--device-timing`
preserves host capture stamps, including equal/regressing times and signed intervals,
as separate diagnostics. The Windows selected-GUID policy is recorded read-only;
NIC tuning cannot guarantee monotonic Npcap timestamps. A failed capture stops an
active load rather than continuing an unobservable run. Profile/cleanup/early-failure
and hardware count/rate/p95/max/continuity cases are in
`tools/tests/test_stm32_recovery.py`.
The root suite does not start the soak or touch a device automatically.
Host TCP tests separately drop actual Ethernet frames until keepalive expiry, then
reuse the same socket/buffers. BRCB tests interrupt after either partial segment,
refuse stale receipts and check overflow restart after in-flight eviction. The pinned
segmented C profile additionally receives an interrupted prefix before reconnect,
then accepts all complete original logical reports with reset subsequences.
`python tests/interop/probe-journal-wire.py` separately observes a populated upstream
journal via public APIs; captured bytes remain in ignored target. These peer scripts
do not program hardware.

`crates/openiec61850-ffi/tests/arena_server/scl_settings.rs` checks source-derived native
SGCB tables, heterogeneous group cardinalities, source release, exact private owner/generation,
schema refusal, confirmation without process activation, expiration, late quota rollback/retry,
output alias refusal and structural model publication invalidation. Explicit activation checks
zero calls before admission, physical refusal without any model mutation, complete successful
SG/ActSG/LActTm publication and independent heterogeneous controllers. Runtime calls use the
allocation counter. The official-header `native_scl_caller_plan.c` consumer also installs,
edits, confirms and activates original settings after freeing source handles. Core publication
fixtures exercise the same report/history and routed-journal admission/refusal contracts with
both const-N and runtime-cardinality activation; short scratch/candidate tables fail before the
actuator. This verifies the trusted local profile. The child `scl_settings/ied.rs` also checks
allocation-counted C ABI common-IED routing with two heterogeneous SGCBs, installed reports,
CO/process owners, real mixed-list Define/Read, generation/parent permission refusals,
cross-family aliases, foreign models and reply capacity. Physical refusal preserves earlier
sequential commits; wide caller-declared failure codes fit the original reply preflight. A real
native retained-DATA/backpressure fixture proves saved replies do not replay actuation. Native
coordinated LCB/journal publication and explicit common LCB/journal routing are covered below.
The child `scl_settings/ied/publication.rs` counts allocations through the coordinated C
SGCB/report IED profile with two heterogeneous sources and two original installed URCB/BRCBs.
Independent per-source mappings, late publication refusal/retry, physical refusal, short reply,
complete owner/context/event aliases and original report order are checked. A malformed last
selection verifies teardown of partially prepared views before a valid retry. The official-header
C consumer additionally queries/initializes/retires publication scratch, checks that absent
installed reports cannot silently run model-only activation, and executes a positive coordinated
SGCB Write on source-qualified URCB/BRCB owners after source release. It checks the exact MMS
success response and original pending windows, requiring `settings_ied_publication=1`.
The retained-DATA fixture runs success, physical refusal and late-buffer refusal through the
actual native connection: blocked output and repeated dispatch do not replay callbacks or change
original windows; the exact mixed member outcomes survive. It retires and frees all IED/publication
owners before delivery of the saved response. These are local C ABI/transport checks; pinned-peer
acceptance of this new combined profile remains a separate gate.
The child `scl_settings/ied/logs.rs` covers allocation-counted common IED dispatch with two
LCBs/journals, original RCBs, heterogeneous SGCBs and CO/process owners. Mixed Read/Write,
late cross-family/context/server aliases, generation, insufficient queried region capacity,
independent ReadJournal access, complete IED PDU quotas and actual shared-catalog selection
are checked. The common C logs profile installs the scoped-source handler: current service
views end after each operation while the original model loan stays with the common engine.
Four additional mixed requests switch one catalog twice around original SGCB activation,
retain independent destinations for both producers, and check current LogRef/IntgPd and exact
actuator counts without heap use. Its retained-DATA fixture rejects a server alias before dispatch,
saves the actual response under blocked output and drains it after all IED/LCB owners are retired
and freed.
The official-header C consumer independently checks a tracked source LCB, reads its original
IntgPd through this combined profile after source release and checks exact MMS response bytes;
it requires `ied_logs=1`. These checks cover explicit installation, not automatic source receipt
attachment, managed retained-history refresh or device proof. The separate
`scl_settings/ied/logs/publication.rs` checks ten allocation-counted direct combined-publication
scenarios, eight invalid complete source profiles and three real retained-DATA modes. Two
heterogeneous SGCBs publish through original URCB/BRCB/LCB owners to shared journals; exact
outcomes, physical calls, current catalog selection/NewEntr, full history, short reply, physical
and late buffer refusal/retry, and no-report operation are checked. A catalog switch between
SGCB members routes the next commit to the current store while preserving earlier history.
Retained replies drain after every original owner is retired and freed, with no activation replay.
The C11 consumer separately invokes the combined profile after source release, checks exact
MMS bytes plus a retained journal record and requires `settings_ied_logs_publication=1`.
Due report windows still require an explicit runner step; these checks do not accept a new
pinned-peer/device/normative profile.
The native `native_sgcb_publication` fixtures use the original source-bound SGCB and shared
RCB/LCB/journal frame: two reports, two independent LCB histories, physical refusal, complete
assignment quota, duplicate owners, callback-context overlap and late event-buffer refusal.
They verify unchanged retained participants on refusal and successful retry without heap use.
The C caller-plan consumer also invokes explicit coordinated local activation through the
generated header; it requires the `settings_publication=1` marker and an original pending RCB.
`caller_setting_service::publication::handoff` additionally exercises original Rust MMS
services before and after lending those same URCB/BRCB runtimes to SGCB publication. It
checks complete staging/context admission, partial iterator drop, empty groups, late scratch
and physical refusal/retry, and original class-specific disable/window retention. The API's
compile-fail example checks that a live loan excludes simultaneous service use.
`publication::journal_handoff` alternates the original exclusive LCB services between MMS,
two-journal/two-RCB SGCB publication and independently authorized ReadJournal. It covers late
full history, late report scratch and actuator refusal/retry, disabled full history, exact
record contents, capability/cardinality/context/metadata refusal and partial/empty loans.
A direct low-level append with a mismatched time width blocks MMS disclosure until explicit
metadata correction, preserving history. Its compile-fail example excludes simultaneous
history inspection and an exclusive loan. Legacy immutable LCB tests keep their original path.
`publication::journal_handoff::coordinated` exercises the actual common IED/ready-discovery
handler with explicit and retained named mixed Writes: LCB disable, ActSG, LCB enable, then
an RCB command using the same owners. Sixteen mode/scope combinations cover current-state
publication, whole-reply refusal before coordination, physical/member/setup refusal, skipped
dispatch, swallowed failure, false post-commit failure, default strategy refusal and exact-N
opt-in. The actual dispatch outcome remains authoritative. A compile-fail test prevents replay
of the consumed member token. These are Rust composition checks, not acceptance of a new C profile.
`publication::journal_handoff::coordinated::source` uses the ready scoped-source handler with
original controls/policies, two LCBs sharing one journal, SGCB and actual URCB/BRCB runtimes.
Twenty-four explicit/named mode combinations check release of every readonly service view,
current NewEntr on both LCBs, one/two-record admission, shared-store capacity refusal before
actuation, physical/policy/setup and legacy/exact strategy refusals, current disable/enable
state and authoritative member/factory outcomes. A source error during owner classification
refuses the whole request before commands; a valid retry uses those same owners. The factory
view escape doctest is compile-fail. This is safe Rust integration evidence; it does not install
new native C publication configuration or independently accept shared-catalog history rebind.
Original singleton and heterogeneous Rust MMS fixtures also
execute runtime-cardinality dispatch/endpoints: selected SE writes, complete reply/policy
cutpoints, exact-generation lifecycle, AA/domain/VMD lists, metadata, partial member failures
and common producer/IED composition. The history-capacity test checks the runtime ready typed
handler and custom coordinated activation. The SGCB peer supervisor additionally repeats all
four heterogeneous stepwise/named profiles through runtime-cardinality endpoints; its original
twenty-one exact-cardinality profiles and clean separately linked upstream pin remain required.

The external processor/schema check is an explicitly ignored integration test, so
an unavailable processor or licensed schema cannot count as a passing validation.
Set `OPENIEC61850_XMLLINT`, `OPENIEC61850_XSD_BUNDLE` and
`OPENIEC61850_XSD_DOCUMENT` to the selected executable, bundle directory and document.
Then run:

```sh
cargo test --locked -p openiec61850-scl --test xsd_external -- --ignored
```

The selected bundle must declare Edition 2.2's root version marker. Missing input
variables and rejected validation fail this opt-in run. Source identity and usage
rights still require the [standards checks](../docs/STANDARDS_AND_VERIFICATION.md#iec-code-components).
Do not redistribute external schemas with test fixtures.

The `scl_logging/source/reconfiguration.rs` native fixture extends the original producer
transaction with two scoped source candidates. With one actual retained journal entry/counter,
create and replace both change the DataSet from one to two proven model members. Twelve invalid
source/namespace/owner/output/definition/history profiles plus late deadline overflow preserve
both receipts, all identity outputs and every journal byte. Valid retry publishes current new
receipts, stales original ones, preserves counters/history and survives replacement source release.
The C consumer requires `scl_log_rebind=1` and checks the same public ABI's original-owner lifetime
rotation and period update. These are local single-destination/fixed-model checks; broader catalog,
model-publication, device, peer and normative acceptance remains open.

The typed LCB client is covered by `openiec61850-mms/tests/caller_lcb.rs` and the serialized
native `arena_client/lcb.rs` profile. The latter uses fresh original fragmented associations,
counts allocations in native operations, checks canonical LG requests, complete readback,
partial member ACK, malformed/foreign responses, caller output capacity, optional errors and
source/clock/deadline/cancel/transport/negative recovery. Explicit abandon stops the original
arena before releasing its callback lease. `run-lcb-peer-test.py` additionally requires four legacy plus eleven typed Rust and eleven
official-header C profiles against separately linked upstream. It verifies actual service
counts/no replay, denied core/optional metadata, partial Write ACK, guarded cancellation before
and after transmission, deadline and a bounded TPKT/COTP lost-ACK gate. Successful sessions
finish and explicitly query the fixed authored Boolean/ReasonCode journal on their original
association. This fixture does not claim automatic log production or retention/continuity.

The LCB supervisor exercises the owned polling, blocking and Future APIs, for
65 required profiles overall. It precompiles exact Rust test artifacts before network deadlines,
runs those executables directly and records their hashes alongside the peer, C consumer and DLL.
The owned variants check cancellation-token and source-during-receive stops, Future drop/timer
cleanup, full Write outcomes and immutable snapshots after connection shutdown. Read-only access
refusal explicitly recovers the original Ready connection; failed mutating workflows disconnect.
For post-send cancellation the bounded fault gate withholds the actual ACK until the original
client closes, and peer counters must still show exactly four writes with no replay.
