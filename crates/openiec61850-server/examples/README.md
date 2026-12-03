# SCL-backed loopback client and server

Standard baseline: ISO 9506-1/-2:2003, Edition 2; IEC 61850-6:2009, Edition 2.0;
IEC 61850-8-1:2011+A1:2020 CSV, Edition 2.1. Verification: `PROVISIONAL`.

From the workspace root, start the server in one terminal:

```text
cargo run -p openiec61850-server --example scl_server --offline -- 127.0.0.1:8102
```

Then, within 30 seconds, run the client in another terminal:

```text
cargo run -p openiec61850-server --example scl_client --offline -- 127.0.0.1:8102
```

The client performs Identify, logical-device and logical-node discovery, Read, Write, a validating
second Read, normal ACSE release, and TCP half-close/EOF. Expected output includes:

```text
IDENTIFY open-libiec61850 / scl-loopback-demo
DEVICE DemoIEDLD0
NODE LLN0
READ LLN0$CF$Cfg$setVal = false
WRITE + READ = true
CLIENT COMPLETE: Identify, discovery, Read/Write/Read, release, TCP EOF
```

The server prints `LISTENING <address>` when ready and `SERVER COMPLETE` after orderly shutdown.
Both exit with status zero on success. Use server address `127.0.0.1:0` to select an available port,
then pass the printed address to the client. `--help` prints the address syntax.

## Scope

These are independent processes using the existing socket-owning MMS APIs. They compile the
project-authored `fixtures/demo.icd` into the server executable; no external XML processor,
licensed schema bundle, certificate files, scripts, or crypto backend are needed.

The server parses and checks the fixture through the SCL hierarchy/type/instance model and
materializes it into live MMS storage. Its template value is `true`, but its DAI override is
`false`; the first client Read verifies that override precedence survives the complete network
path. `Cfg` is a synthetic SPG demonstration object, not a complete normative LLN0 definition.
The client only accepts this fixed one-page model and changes its in-memory boolean configuration
value. Restarting the server restores the SCL initial value.

Only loopback addresses are accepted. Transport is explicitly unsecured, without authentication.
The server accepts one client, closes its listener, and exits after release. Each process has a
30-second overall monotonic deadline, bounded protocol buffers, and 1 ms idle polling. Premature
EOF, unexpected events, invalid arguments, or mismatched results produce nonzero exit status.
Queued release bytes are drained before write shutdown and both sides observe peer EOF.

These examples demonstrate a narrow plaintext profile. For the implemented owned
IED client/server APIs, see the [user guide](../../../docs/USER_GUIDE.md).
Loopback success is not independent interoperability or IEC conformance evidence.
Reusable stack configuration now lives in the public `mms::stack::MmsStackConfig`; the examples
only select resource bounds and service capabilities, and propagate construction errors.
High-level facades, lifecycle configuration and bounded report/control services are
implemented. Remaining implementation and acceptance work is in the
[roadmap](../../../ROADMAP.md). A bounded temporary data-set client is available below.

## Two clients sharing one SCL model

Build the examples first so compilation does not consume the demonstration deadline:

```text
cargo build -p openiec61850-server --examples --offline
```

In three terminals, run these commands in order. Wait for `LISTENING` before starting the observer,
then for `OBSERVING false` before starting the writer. Start both clients within 30 seconds of the
server startup:

```text
cargo run -p openiec61850-server --example scl_multi_server --offline -- 127.0.0.1:8102
cargo run -p openiec61850-server --example scl_observer --offline -- 127.0.0.1:8102
cargo run -p openiec61850-server --example scl_client --offline -- 127.0.0.1:8102
```

The observer initially reads `false`, then polls every 20 ms (one outstanding Read at a time).
The writer runs the original Identify/discovery/Read/Write/Read sequence. The observer must print
`OBSERVED true`, proving that another connection's Write reached the same live SCL model. It issues
no Write requests; this describes its behavior, not an enforced read-only authorization role.
Both clients release and observe TCP EOF. The server prints `MULTI SERVER COMPLETE` only after two
clean releases and zero remaining connection/handshake/buffer reservations.

`scl_multi_server` uses `StdFixedMmsServer::bind`, one shared model, a two-connection and
two-handshake admission limit, and a caller-declared 8 MiB buffer reservation per connection (not a
measured heap-footprint claim). Each handshake has at most 5 seconds, capped by the overall 30-second
deadline. After two total accepts the listener closes and cooperative shutdown permits at most
5 more seconds, also capped by the overall deadline. Its I/O context allows 1 extra second for
terminal cleanup. A peer failure is logged and removed without discarding the other peer's model;
timeouts or fewer than two clean releases produce nonzero exit status. The observer also fails if
started after the value has already changed. No TLS, scripts, external XML backend or extra fixtures
are required. Both servers share `common/model.rs` and the owned lifecycle setup in `common/owned_server.rs`; both clients share `common/values.rs`.

Local checks cover the three-process success path, the original two-process example, and a silent
TCP peer alongside the writer: the writer finishes, the silent peer expires, and the server reports
failure rather than claiming two successful clients. This remains a fixed demonstration profile,
not a general production server or independent interoperability evidence.

## Load an external SCL file

Both server examples retain their built-in defaults, but also accept explicit external model
selection. For example, load the existing fixture from disk instead of embedding it:

```text
cargo run -p openiec61850-server --example scl_server --offline -- 127.0.0.1:8102 --scl crates/openiec61850-server/examples/fixtures/demo.icd --kind icd --edition 2.0 --ied DemoIED --ap AP1
```

The same options work with `scl_multi_server`. Quote paths containing spaces; paths remain native
OS strings. All five model options are required together. `--kind` accepts `icd`, `cid`, `scd`,
`iid`, or `sed`; no role is inferred from the filename. `--edition` accepts `1`, `2.0`, `2.1`, or
`2.2` and applies an exact edition policy, not a permissive fallback. Their IEC 61850-6 publication
baselines are respectively 2004, 2009, 2009+A1:2018, and 2009+A1:2018+A2:2024. Edition recognition
does not imply complete schema or model conformance; materialization remains `PROVISIONAL`.

Only regular files up to 8 MiB are accepted. The byte limit is checked both against metadata and
during reading; existing XML, hierarchy, type, instance and fixed-model limits also apply. The
selected IED and AccessPoint must exist, and unsupported mappings remain errors. File loading and
validation finish before the server binds its port. Missing files, mismatched editions, unknown
selections, unknown/duplicate/missing options fail without silently using the demo model.

These are still loopback-only, unsecured, fixed-duration examples, with one/two total accepted
clients and demo MMS identity strings. The writer and observer still expect `DemoIEDLD0`, `LLN0`
and the demo boolean item: use a suitable client for other external models. External selection
does not turn the clients into generic browsers or add support for unmapped SCL data types.

## Read a selected MMS variable

`mms_read` accepts an explicit loopback endpoint, MMS domain and item name. It performs one Read,
prints the decoded owned value with its MMS type, then releases the association and observes TCP EOF.
Unlike the writer/observer scenario, it does not assume a particular IED, object name or BOOLEAN value.
It never issues Write requests. Example using the external non-boolean fixture:

```text
cargo run -p openiec61850-server --example scl_server --offline -- 127.0.0.1:8102 --scl crates/openiec61850-server/examples/fixtures/read_values.icd --kind icd --edition 2.0 --ied ReaderIED --ap AP1
```

In another terminal, within 30 seconds:

```text
cargo run -p openiec61850-server --example mms_read --offline -- 127.0.0.1:8102 ReaderIEDLD1 'LLN0$CF$Cfg$setVal'
```

Expected value: `Integer(42)`. Restart the one-client server and read `'LLN0$CF$Cfg$pair'` for
`Structure([Integer(1), Integer(2)])`. Single-quote MMS item names in PowerShell and GNU shells so
`$` is not expanded. `read_values.icd` is a project-authored value-shape fixture, not a complete
normative CDC/LLN0 model; its baseline is IEC 61850-6:2009 Ed.2.0, `PROVISIONAL`.

The client validates nonempty printable MMS identifiers (maximum 256 bytes), argument count and a
nonzero loopback port before connecting. Existing MMS/data decoder limits apply; one Read result is
allowed. Scalars and containers use diagnostic Rust-style output; encoded float/time/string contents
are not converted into engineering units or a stable machine-readable format. IEC reference translation is available through the explicit form below. Alternate access, model
browsing, authentication and automatic retry remain outside this example.

A per-item MMS access error is returned with nonzero exit status **after** normal association release;
malformed or transport-level failures may terminate abruptly. Local process checks cover integer and
structure reads, plus error 10 for a missing object while the server still completes normal release.
The existing writer and observer remain unchanged, and the 30-second client deadline still applies.

## Read using an IEC data reference

`mms_read` also accepts an explicit data reference and a separate functional constraint (FC):

```text
cargo run -p openiec61850-server --example mms_read --offline -- 127.0.0.1:8102 --reference ReaderIEDLD1/LLN0.Cfg.setVal CF
```

With a fresh server loaded from `read_values.icd`, this returns `Integer(42)`. Replace the reference
with `ReaderIEDLD1/LLN0.Cfg.pair` for `Structure([Integer(1), Integer(2)])`; restart the one-client
server between calls. The existing `ADDRESS DOMAIN ITEM` form remains supported. `--reference`
is reserved as the first argument after ADDRESS.

The client uses the public `DataReference` mapper: `LD/LN.DO[.component...]` becomes domain `LD`
and item `LN$FC$DO[$component...]`. LD must already be the exact MMS domain; the client does not
infer or prepend the IED name. Components use ASCII letters/digits/underscore and cannot begin
with a digit. Each resulting MMS identifier is limited to 256 bytes, including the inserted FC.
The case-sensitive data-FC subset is `ST MX CO SP SG SE SV CF DC EX SR BL OR`.

Malformed references, unsupported FCs, array selectors and oversized names fail before connecting.
This maps scalar/structured data paths only; it does not discover types, resolve array elements
or control blocks, or check model existence/FC applicability locally. A syntactically valid missing
object or inapplicable FC yields a server access error, followed by normal release/EOF and a nonzero
client exit. The operation sends only Read, including when FC is `CO`; it does not execute controls.

Verification remains PROVISIONAL against IEC 61850-7-2/8-1 Edition 2.1. Request equivalence tests
compare IEC input with explicit MMS names. Five separate-process cases cover integer and structure
reads, missing object, inapplicable FC, and legacy MMS syntax; all completed server release/EOF.
## Browse domains and complete variable names

`mms_browse` lists MMS domains when called with only an endpoint; an additional domain selects its
named-variable directory. With the server loaded from `read_values.icd` as above:

```text
cargo run -p openiec61850-server --example mms_browse --offline -- 127.0.0.1:8102
cargo run -p openiec61850-server --example mms_browse --offline -- 127.0.0.1:8102 ReaderIEDLD1
```

Restart the one-client server between commands. Expected results include `DOMAIN ReaderIEDLD1`,
then `VARIABLE LLN0$CF$Cfg$setVal` and `VARIABLE LLN0$CF$Cfg$pair`. These full names can be passed
to `mms_read`; the client does not truncate names at `$` or require an IEC-style name.

The browser follows opaque continuation markers unchanged, rejects repeated markers and bounds the
whole enumeration to 64 pages and 4096 names. Each response permits at most 256 names of at most
256 bytes. There is one outstanding request, no automatic retry, no writes and a 30-second deadline.
It prints the collected directory only after normal release/EOF, never a partial listing labelled
complete. Protocol, pagination or resource failures may close abruptly and return nonzero status.

Live TCP checks cover domain and variable directories against the file-backed server. Multi-page
behavior is additionally exercised through the fragmented composed-stack test and injected page
tests; the current fixed server still returns its small directory in a single page. This is name
discovery, not complete online type/model discovery, FC-aware reference resolution or interoperability
certification. Standard baseline remains ISO 9506-1/-2:2003 Ed.2 and IEC 61850-8-1 Ed.2.1, PROVISIONAL.

## Temporary data-set lifecycle client

Build the examples, then start a fresh `scl_server` and run the client within its 30-second deadline:

```text
cargo build -p openiec61850-server --examples --locked
cargo run -p openiec61850-server --example scl_server --offline -- 127.0.0.1:8102
cargo run -p openiec61850-server --example mms_dataset --offline -- 127.0.0.1:8102 temporary DemoIEDLD0 'LLN0$CF$Cfg$setVal'
```

`mms_dataset ADDRESS DATA_SET DOMAIN ITEM [INDEX]` creates an association-specific one-member
named variable list, verifies its attributes and optional zero-based array index, reads it,
deletes exactly that list, releases ACSE and waits for TCP EOF. The data-set name and member are
explicit; no demo IED/object names are embedded in the client. All names and argument bounds are
validated before connecting. It uses the same loopback-only, unsecured, 30-second overall profile.
This changes temporary data-set configuration; it sends no process-value Write requests.

For indexed Read, use the new project-authored array fixture in a fresh server:

```text
cargo run -p openiec61850-server --example scl_server --offline -- 127.0.0.1:8102 --scl crates/openiec61850-server/examples/fixtures/data_set_values.icd --kind icd --edition 2.0 --ied DataSetIED --ap AP1
cargo run -p openiec61850-server --example mms_dataset --offline -- 127.0.0.1:8102 temporary DataSetIEDLD0 'LLN0$CF$Cfg$values' 1
```

The SCL template initializes three elements to 7; an indexed DAI override makes element 1 equal
to 9. Omitting INDEX returns `Array([Integer(7), Integer(9), Integer(7)])`; INDEX 1 returns
`Integer(9)`. Successful output includes `ATTRIBUTES VERIFIED`, `DELETED temporary` and
`DATA SET COMPLETE`.

A missing object or out-of-range index produces a nonzero client exit, but the acknowledged
temporary set is still deleted and normal release/EOF is attempted. Attribute/read errors also
trigger both cleanup attempts within the original deadline; their errors are retained in the
exit diagnostic. A failed or uncertain Define is never followed by deletion of a possibly
pre-existing list, and mutations are never replayed automatically.

Local separate-process checks cover BOOLEAN, whole-array and indexed reads, missing objects and
out-of-range indices. Both negative cases confirmed Delete and a successful server release/EOF.
CLI tests cover addresses, empty/invalid/oversized names, argument counts and u32 index bounds.
The shared example capability vector now advertises Define/GetAttributes/Delete along with the
existing services. This remains local project-authored evidence, not independent interoperability.

For multiple members, use `--member` before **every** member (the single-member positional form
above remains supported):

```text
cargo run -p openiec61850-server --example mms_dataset --offline -- 127.0.0.1:8102 temporary --member DataSetIEDLD0 'LLN0$CF$Cfg$values' 1 --member DataSetIEDLD0 'LLN0$CF$Cfg$values'
```

This returns member 1 as `Integer(9)` and member 2 as the complete array, in definition order.
Each member has its own domain, item and optional index. Sets are limited to 64 members; exact
member/selection duplicates (including equivalent decimal indices such as `01` and `1`) are
rejected before connecting. The same variable with different selections is allowed. Do not mix
positional and marked member syntax. Existing name, encoded-PDU and server registry limits apply;
the server may reject a definition below the CLI count limit.

Output identifies each successful result by its one-based member number. A failed member produces
an indexed diagnostic and nonzero exit status, while other successful results are still printed.
Delete and release are attempted before reporting results, including partial read failures; only
an entirely successful lifecycle prints `DATA SET COMPLETE`. Local separate-process verification
covers selected-plus-whole-array reads, a missing first member with a successful second member,
and the legacy positional form. All three confirmed deletion and normal server release/EOF.

To select the **data-set name scope**, put one optional scope prefix immediately after DATA_SET,
before the positional member or first `--member`:

```text
mms_dataset ADDRESS DATA_SET --scope association DOMAIN ITEM [INDEX]
mms_dataset ADDRESS DATA_SET --scope vmd DOMAIN ITEM [INDEX]
mms_dataset ADDRESS DATA_SET --scope domain SET_DOMAIN --member DOMAIN ITEM [INDEX] [--member DOMAIN ITEM [INDEX]]...
```

Association scope remains the default. For the array fixture above, a domain-scoped invocation is:

```text
cargo run -p openiec61850-server --example mms_dataset --offline -- 127.0.0.1:8102 temporary --scope domain DataSetIEDLD0 --member DataSetIEDLD0 'LLN0$CF$Cfg$values' 1 --member DataSetIEDLD0 'LLN0$CF$Cfg$values'
```

Restart the single-client server for each invocation. `SET_DOMAIN` identifies the set's domain;
each member retains its separately supplied MMS domain. All lifecycle requests use the same scoped
set name. Unknown, repeated, misplaced or incomplete scope options fail before connecting, as do
empty/invalid/oversized scope domains. Domain and item arguments beginning with `--` are reserved
for options in this example.

These are MMS name scopes, not a persistence setting. The current fixed server keeps dynamically
created sets owned by the creating association in all three wire scopes; selecting domain or VMD
does not make them shared or persistent. The client still deletes only its acknowledged creation
and attempts normal release, including after partial Read failure. Six local process scenarios
cover successful and partial-error multi-member reads in all three scopes, each with confirmed
Delete and server release/EOF. This remains provisional local evidence.

The pinned upstream 1.6.2 server also passes this lifecycle for association, domain and VMD
names and a two-member association set; [captures and reproduction commands](../../../docs/STANDARDS_AND_VERIFICATION.md#historical-evidence)
record the tested subset and retained failures. Selected array members and named-list Write
still lack independent-peer evidence.

## Upstream client against the SCL server

`scl_server` now explicitly acknowledges positive MMS Conclude before the subsequent ACSE release.
The [reverse-role harness](../../../docs/STANDARDS_AND_VERIFICATION.md#historical-evidence) runs the pinned upstream
client against the built-in demo: Identify, domain discovery, Read false, Write true, Read true,
missing-object error, Conclude and release/EOF. Both processes must exit zero. This fixture-only
test changes an in-memory value and uses loopback; it does not exercise `scl_multi_server`.


`mms_read` now delegates normal release and transport shutdown to the public `MmsClientClose`
driver. It waits for peer EOF and preserves the Read result until close completes. Both successful
Read and a missing-object access error pass against pinned upstream; see
[the close follow-up](../../../docs/STANDARDS_AND_VERIFICATION.md#historical-evidence). A release refusal is an
explicit example error; library callers can recover the refused connection to resume work.


`mms_read` also uses `StdMmsClientConnect` to own COTP/ACSE/MMS establishment and obtain the
associated connection and negotiated parameters. Configuration is checked before opening TCP;
association polls handle rejection, cancellation and the fixed deadline. The
[connect follow-up](../../../docs/STANDARDS_AND_VERIFICATION.md#historical-evidence) records positive/negative
upstream Read runs using both public lifecycle drivers.


`mms_read` now uses the unified `StdMmsClient`: the facade owns establishment, assigns invoke IDs,
decodes and correlates Read results, then closes the connection. The example no longer extracts
a low-level connection or handles response PDUs. Successful and missing-object Read runs pass
against pinned upstream; [facade evidence](../../../docs/STANDARDS_AND_VERIFICATION.md#historical-evidence) records
the tested subset. Identify and Write are available in the facade with local regression coverage.

The mms_browse example now uses StdMmsClient for owned directory outcomes and normal release after correlated negative replies. Mandatory-TLS client/server modes are provided by the separate security crate example; see [its instructions](../../openiec61850-security/README.md) and [P0/P1 evidence](../../../docs/STANDARDS_AND_VERIFICATION.md#historical-evidence).

## Owned server lifecycle

Both SCL servers now use the public FixedMmsServer/StdFixedMmsServer facade. The library
owns listener closure, handshake acceptance, stable association identities, authorized fixed-model
dispatch, Conclude, ACSE release and bounded drain/EOF cleanup. The example policy explicitly
permits unsecured loopback access; the library authentication default rejects peers.
[API scope and shutdown semantics](../../../docs/USER_GUIDE.md#server-lifecycle-and-application-model) describe the remaining limits.

After building the examples, Windows users can reproduce the shared-model and silent-peer checks:

~~~powershell
./tests/interop/run-owned-server-test.ps1
./tests/interop/run-owned-server-test.ps1 -SilentPeer
~~~

The scripts retain process logs and executable hashes under target/peer-tests. The first expects
three successful processes. The second expects a successful writer and a server failure after the
silent peer expires; it must not report two clean releases. Independent upstream-client evidence
for the same owned server is recorded [here](../../../docs/STANDARDS_AND_VERIFICATION.md#historical-evidence).
## Explicit client Abort

mms_abort ADDRESS associates, performs read-only Identify and uses the owned client Abort path.
The terminal deadline is 5 seconds, capped by the overall 30-second deadline. Success includes
transport-close draining and peer EOF, without an ACSE acknowledgement. Only explicit loopback
addresses are accepted. [API semantics](../../../docs/USER_GUIDE.md#close-conclude-and-abort) distinguish this operation
from normal release and immediate disconnect of a pending operation.

~~~text
cargo run -p openiec61850-server --example mms_abort --offline -- 127.0.0.1:8102
~~~

## Online variable types

mms_types ADDRESS DOMAIN ITEM queries a resolved scalar/array/structure type and preserves
component names and precision. The target must be loopback; the total deadline is 30 seconds.
Success and correlated service failures are followed by normal release and EOF.

~~~powershell
cargo run -p openiec61850-server --example mms_types --offline -- 127.0.0.1:8102 simpleIOGenericIO 'GGIO1$ST$SPCSO1'
~~~

[Type-query API and explicit server declarations](../../../docs/USER_GUIDE.md#read-write-discovery-and-data-sets)
include limits. The supported SCL subset now receives automatic declarations; full IED mapping remains open.

SCL servers now generate and serve type metadata automatically for supported DA/BDA declarations.
[Mapping, write bounds and remaining scope](../../../docs/USER_GUIDE.md#scl-parsing-and-engineering) describe the
precision/array/string behavior. For a synthetic nested type fixture, use:

~~~powershell
cargo run -p openiec61850-server --example scl_server --offline -- 127.0.0.1:8102 --scl crates/openiec61850-server/examples/fixtures/type_metadata.icd --kind icd --edition 2.0 --ied TypesIED --ap AP1
~~~

In another terminal query TypesIEDLD0 / LLN0$CF$Cfg$samples with mms_types.
The pinned upstream client can verify this profile with
tests/interop/run-reverse-peer-test.ps1 -Types after the example and peer harness are built.

## Complete bounded named-variable scan

mms_discover ADDRESS [REFERENCE FC] collects every domain and advertised variable type,
then optionally resolves a supported IEC data reference against the owned snapshot.

~~~powershell
cargo run -p openiec61850-server --example mms_discover --offline -- 127.0.0.1:8102 simpleIOGenericIO/GGIO1.SPCSO1.stVal ST
~~~

The endpoint is loopback only; the 30-second budget includes connect, scan and release.
The example configures 65,000-byte MMS PDUs and 1024 identifiers per page. Total quotas,
failure/drop behavior and the narrower reference semantics are documented in
[online model discovery](../../../docs/USER_GUIDE.md#read-write-discovery-and-data-sets).

## SCL floating-point fixture

The SCL bridge now supports finite FLOAT32/FLOAT64 initial values, zero defaults, instance
overrides and nested float structures/arrays. Start the explicit synthetic fixture with:

~~~powershell
cargo run -p openiec61850-server --example scl_server --offline -- 127.0.0.1:8102 --scl crates/openiec61850-server/examples/fixtures/float_values.icd --kind icd --edition 2.0 --ied TypesIED --ap AP1
~~~

Query TypesIEDLD0 / LLN0$CF$Cfg$single or LLN0$CF$Cfg$double using mms_read or mms_types.
The external public-API harness supports run-reverse-peer-test.ps1 -Floats.
[Representation, write rules and limitations](../../../docs/USER_GUIDE.md#scl-parsing-and-engineering).

## SCL binary-string fixture

Octet64 values support bounded Base64 input, empty/default values, instance overrides
and nested arrays/structures. To run the synthetic fixture:

~~~powershell
cargo run -p openiec61850-server --example scl_server --offline -- 127.0.0.1:8102 --scl crates/openiec61850-server/examples/fixtures/octet_values.icd --kind icd --edition 2.0 --ied TypesIED --ap AP1
~~~

Query TypesIEDLD0 / LLN0$CF$Cfg$blob using mms_read or mms_types. The independent harness
supports run-reverse-peer-test.ps1 -Octets. Only one of -Types, -Floats and -Octets can
be selected. [Binary value scope](../../../docs/USER_GUIDE.md#scl-parsing-and-engineering).


## Explicit MMS Conclude before release

Append `--conclude` to `mms_read ADDRESS DOMAIN ITEM` or its `--reference` form to
require a positive MMS Conclude before ACSE release and TCP EOF. Without the flag,
the established direct-release behavior is preserved. This also performs Conclude
cleanup after a per-item Read access error; that error still produces exit status 1.
The [client close contract](../../../docs/USER_GUIDE.md#close-conclude-and-abort) records limits and failure
semantics. No writes or automatic fallback are issued.

## Refused Conclude and asynchronous peer recovery

`scl_conclude_server` refuses the first Conclude using standard BER, then permits shutdown.
`scl_conclude_compat_server` explicitly uses the non-standard primitive tag required by the
pinned upstream peer. Both retain the model for a Read between refusal and later Conclude;
both use the owned server and the same loopback bounds. Ordinary server examples accept Conclude.

```powershell
cargo build -p openiec61850-server --examples
& tests/interop/build-upstream-peer.ps1
& tests/interop/run-reverse-peer-test.ps1 -ConcludeRefusal -PrimitiveConcludeError -AsyncConclude
```

The upstream asynchronous test requires one rejection callback, a successful Read, one success
callback for the second Conclude, ACSE release and EOF. Remove `-AsyncConclude` to check the
synchronous API. Remove `-PrimitiveConcludeError` to reproduce the standard-AD timeout in this
pinned upstream version: that negative control deliberately exits 1 and remains a failed case.
These options require `-ConcludeRefusal` and cannot combine with type/float/octet scenarios.
The relay records bytes without rewriting them. [Results and protocol scope](../../../docs/STANDARDS_AND_VERIFICATION.md#historical-evidence).

## Independent report during Conclude

`mms_report_close` is a bounded loopback diagnostic for the pinned upstream fixture. It reads
all eleven supported attributes using the typed URCB API, then writes six settings of
`simpleIOGenericIO/LLN0$RP$EventsIndexed01` and verifies each by reading it back. This enables
an integrity report every 100 ms, then starts Conclude. It checks the RPT envelope, Events2 identity, option/inclusion bits,
four false Boolean values, Closing state and retained report data after release/EOF. This example
changes fixture RCB configuration and does not expose a general RCB subscription API.

```powershell
cargo build -p openiec61850-server --example mms_report_close
& tests/interop/build-upstream-peer.ps1
python tests/interop/run-report-peer-test.py
```

Use Python 3.11+ in the configured Windows GNU environment. The script starts fresh loopback
processes and delays the original client Conclude until an upstream report is forwarded. It checks
received and forwarded bytes for equality, with fixed deadlines and capture limits. Run through
this harness: an immediate ungated Conclude can close before any report is emitted. Reports in
this fixture must fit one COTP DT. [Original case 76](../../../docs/STANDARDS_AND_VERIFICATION.md#historical-evidence)
and [typed access case 77](../../../docs/STANDARDS_AND_VERIFICATION.md#historical-evidence) retain separate evidence.

## Owned IED connection example

`ied_client` uses nonblocking TCP and the owned IedClient lifecycle against `scl_server`,
with Identify/discovery/Read/Write/Read/Conclude/release/EOF. Start `scl_server` and then
`ied_client` in separate terminals using the same loopback address. The TLS example
uses the same demo.icd fixture.

## Application client examples

`ied_application ADDRESS COMMAND ...` uses the application IedClient facade for identity,
discovery, reference Read/Write, a data-set lifecycle, managed URCB/BRCB GI delivery, control,
log queries and download/upload/directory/rename/delete. Use `--help` for explicit arguments;
mutation commands must be selected explicitly. Report/control/log/file commands require a peer
supporting and configuring those services. The small scl_server fixture does not configure
every implemented server service; use a model and application handlers for the chosen workflow.

`ied_async ADDRESS` connects, identifies and closes using executor-neutral Futures and the
explicit standard timer adapter. It demonstrates wake/park integration without an async dependency.
Both examples restrict unsecured addresses to loopback. The 2026-09-20 Windows GNU run
passed async lifecycle, Identify/IEC Read/data sets, managed URCB GI and bounded file transfer
against the pinned peer. BRCB/control/journal profiles still need independent acceptance.
Reproduce file checks with tests/interop/run-file-peer-test.py after building the examples
and upstream harness. The existing run-peer-test.ps1 also accepts ied_async/ied_application.
Empty-file download and FileRename remain recorded limits of the pinned Windows peer.

## Caller-memory IED source generation

`caller_ied_codegen` exports selected SCL process initial values, full schemas, static datasets
and CO/RCB/bound-LCB/fresh-journal declarations to one Rust artifact using only the
no-default-features MMS runtime:

```text
cargo run --locked -p openiec61850-server --example caller_ied_codegen -- INPUT.icd icd 2.0 IED_NAME AP_NAME OUTPUT.rs
```

The example uses exact edition selection, a 16 MiB input cap and read-only raw process gates.
The generated constants feed the original caller model/list/control installers; application
memory, authority, time and actuator policies remain explicit. Valid detached LCBs and
setting-group counts identify remaining separate installation work. See [caller startup](../../../docs/USER_GUIDE.md#scl-startup-in-caller-memory).
