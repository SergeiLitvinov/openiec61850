# Experimental language bindings

These wrappers have selected Windows GNU consumer evidence and remain experimental. They require the generated
C application library from the same checkout; ABI version 1 alone does not guarantee an older
library exports these new functions. No native library or third-party/IEC artifacts are bundled.
Both wrappers use the repository MIT OR Apache-2.0 licence.

## Python

The standard-library ctypes module loads an explicit absolute library path. Install the local
package from a local wheel, or add bindings/python to PYTHONPATH.

~~~python
from openiec61850 import Library, Client, Cancellation
library = Library("/absolute/path/to/libopeniec61850_ffi.so")
with Cancellation(library) as cancel:
    with Client(library, "127.0.0.1:8102", cancellation=cancel) as client:
        value_ber = client.read("IEDLD1/MMXU1.TotW.mag.f", "MX")
        client.close()
~~~

A separate thread may call cancel.request while a native operation runs. Request cancellation,
join the operation, then destroy the client/token. Context exit performs abrupt destruction,
not a hidden protocol operation. Use explicit close for orderly release.
Implemented convenience surface: unsecured connection, read/write, bounded file operations,
SGCB read/commands and cancellation. Values are complete MMS Data BER; no type is guessed.
Error.detail retains native errors; local argument errors may leave earlier details unchanged.

`openiec61850_sv.SampleLayout` accepts an explicit list of `SampleType` values and
encodes or decodes complete raw SV samples through the native codec. Signed fields
use Python integers. Floats, Quality and UTC use raw integer bit patterns.

## .NET

The net8.0 project uses P/Invoke and SafeHandle; no NuGet dependencies or native fallback.
Load the explicit native path once using OpenIec61850.Runtime.Load. Then create Cancellation
and Client. Read/Write, bounded file operations, SGCB commands and Close are synchronous.
Request cancellation from another thread, join the operation, then Dispose.
SafeHandle retains client and token handles across active P/Invoke calls. Dispose disconnects
without protocol writes; call Close explicitly. The native module has process lifetime.

These are initial owned-client subsets, not full Rust/C parity. Higher-level typed values,
server/control/report conveniences and asynchronous managed adapters are future binding
extensions after native ABI acceptance.

`SvSampleLayout` exposes the same raw SV codec in .NET. It accepts `SvSampleType`
field codes and one `ulong` per field. Signed fields use sign-extended words.
`dotnet/SvSampleSmoke` checks the codec against the native library without network I/O.
The package smoke job exercises SV, R-Session and SNTP. It runs the Python tests from
a wheel installed in an isolated environment and restores the .NET tests against a
freshly built NuGet package. Both bindings load the native library built by the same job.
The installed IED clients also connect to a local MMS server to exercise requests,
file transfers and cancellation.

## Callback-driven SNTP

Python `openiec61850_sntp.SntpClient` and .NET `SntpClient` expose the existing native
SNTP driver through explicit begin/poll/cancel and close/disposal. Optional
start_schedule/poll_schedule/stop_schedule (StartSchedule/PollSchedule/StopSchedule in
.NET) use the common native RecurringClient policy; they never add a second scheduler.
Manual begin/poll is rejected while scheduling runs, and cancel stops the schedule. Receive consumes
one fixed-peer packet and returns bytes or would-block; consumed truncation is explicit.
Transmit sends one whole packet atomically. Callers supply monotonic milliseconds and
NTP 32.32 wall timestamps from stable clocks. No sockets, scheduling threads, automatic
retries, DNS or host clock changes are installed by these wrappers.

Callbacks are retained until native destruction returns. Managed exceptions cannot cross
the C boundary: the wrapper retires any admitted query and raises a callback exception
with the failing call's copied native outcome. Native KoD/cooldown/permanent denial survives
cancellation. Concurrent calls and callback reentry are rejected. Measurement outcomes own
their bytes and remain valid after destruction. Python uses a context manager plus a
callback-retaining finalizer; .NET uses a SafeHandle retaining its delegate state.

Python scenarios in `tests/test_sntp.py` and the .NET `SntpSmoke` consumer are original
in-memory vectors. Installed-wheel scenarios and the .NET SntpSmoke consumer pass against the current native library. Full finalizer/reentry/thread matrices, cross-platform packaging and independent servers remain open.

## Local verification and remaining acceptance

### Routed session ownership

Python `openiec61850_r_session` and .NET `RSessionSender`/`RSessionReceiver` wrap the
original version-2 native caller-storage state machines. They own aligned initialized
arenas, packet storage and immutable native key copies. `prepare`/`Prepare`,
`flush`/`Flush`, `discard`/`Discard`, `info`/`Info` and `rekey`/`Rekey` expose the
same native sequence, pending output, explicit key epoch and replay rules. The receiver
takes a complete datagram, an externally admitted source scope and a whole-message bool
consumer. No UDP socket, key lookup, nonce generation or wire fallback is introduced.
The receiver also exposes `poll` / `Poll` with a nonblocking reader that receives
the buffer capacity and returns a complete datagram or `None` / `null` when empty.
The result is `None` / `null` for an empty queue, false for consumer refusal and
true after commit. The reader must reject truncated input before returning bytes.
Polling requires a native library that exports `openiec61850_r_session_receiver_poll`.

Would-block retains the exact pending datagram. Consumer refusal or callback exception
does not commit replay. Callback exceptions are raised after returning from C; concurrent
calls, callback reentry and disposal during callbacks are rejected. Historical messages
own their header/APDU copies. Keys are hidden from ordinary object representations;
native key/packet/workspace copies are cleared after borrows end. Original managed key
objects and application copies remain the caller's responsibility; this is not a claim
that a managed runtime erases every secret copy. .NET security descriptors are disposable.

These wrappers allocate host memory and do not change the native no-heap profile.
The native library from this checkout must export all routed-session symbols. The
original deterministic consumers are `python/tests/test_r_session.py` and
`dotnet/RSessionSmoke`; their 48-profile vectors in each language are local binding
evidence. `python tests/interop/run-r-session-peer-test.py --managed` additionally
checks installed Python and .NET `RSessionPeer` consumers in both UDP directions
against the separately built pinned upstream peer: 44 positive rows plus four explicitly
known combined-protection refusals. The harness requires a local .NET 8 SDK (default
`toolchains/dotnet/dotnet.exe`, override `OPENIEC61850_DOTNET`) and an offline-capable
Python wheel toolchain. It generates original GOOSE/SV APDUs through the C frame API;
no peer implementation, native DLL or captured fixture is bundled in the wheel/package.
This is local loopback interoperability, not physical-network or standards acceptance.
`--trace` remains a separate diagnostic run. See the [managed API guide](../docs/USER_GUIDE.md#managed-routed-session-lifecycle).

The current native DLL passes 130 Python tests, including 109 polling scenarios
and eight routed-session tests (one includes 12 configured upstream publisher profiles);
five optional downstream integrations are unconfigured in that run. Independent
upstream file profiles also exercise normal/lost-final-ACK uploads through the C
polling ABI. Selected C consumer, TLS, replay, installed-consumer and .NET checks
have separate local evidence; they are not included in that Python count. See the
[current verification checkpoint](../docs/STANDARDS_AND_VERIFICATION.md#local-regression-checkpoint)
for scope and remaining acceptance.

Python wheel build and isolated installation pass; the final suite imports the installed wheel.
.NET library and Smoke consumer build with warnings as errors (zero warnings/errors), then
execute the actual native library. No packages have been published.

The suite is `bindings/python/tests` (native, polling, SNTP and routed sessions); .NET
consumer sources are `bindings/dotnet/Smoke`, `bindings/dotnet/SntpSmoke` and
`bindings/dotnet/RSessionSmoke`. All servers use loopback and temporary original test credentials.
Set OPENIEC61850_LIBRARY to an absolute native library path and set PYTHONPATH to the wrapper
or isolated installation. Run:

~~~text
python -m unittest discover -s bindings/python/tests -v
~~~

Optional executable scenarios are skipped unless explicitly configured. For the complete
Windows run set these environment variables to freshly built artifacts:

| Variable | Value |
| --- | --- |
| OPENIEC61850_C_EXAMPLES | CMake example executable directory |
| OPENIEC61850_INSTALLED_CONSUMERS | Semicolon-separated shared/static/relocated consumer.exe paths |
| OPENIEC61850_TLS_EXAMPLE | Rust tls_mms.exe path |
| OPENIEC61850_REPLAY | Rust multicast_replay.exe path |
| OPENIEC61850_DOTNET | dotnet.exe path |
| OPENIEC61850_DOTNET_SMOKE | Built Smoke.dll path |
| OPENIEC61850_RSESSION_PEER | Separately built pinned upstream_r_session_peer executable; run the R-Session harness with --build-only first |

PATH must resolve the selected native DLL, GNU runtime, Npcap (all-feature examples) and
OpenSSL runtime libraries. Build the managed smoke project with:

~~~text
dotnet build bindings/dotnet/Smoke/Smoke.csproj -c Release --artifacts-path target/dotnet-artifacts -p:TreatWarningsAsErrors=true
~~~

Installed package consumers passed on Windows GNU. On Debian x86_64 under WSL,
the installed Python wheel passed the full local suite and the Windows-built
NuGet consumers passed on the Linux .NET runtime in invariant globalization mode.
Remaining acceptance includes Linux NuGet build/restore, macOS and other architectures,
full GC/finalizer/disposal-race,
symbol/layout/version, maximum-buffer/uncertain-write and distribution matrices; binding ABI
freeze. The selected tests are not full Rust/C API parity or exhaustive lifetime verification.

The installed-package CI matrix targets CPython 3.12 and .NET 8 on Linux x64,
Windows x64 with the GNU-built native SDK, and macOS ARM64. A Linux x64 row also
tests CPython 3.10, the minimum version declared by the package. Each job checks the
actual Python and .NET process architecture before running the native smoke tests.
A green job on the candidate commit is required before recording that profile as
verified. macOS Intel, Linux ARM64, Windows ARM64 and 32-bit host processes
are outside this matrix.

Local retained artifacts live under `lib/python/` and `lib/dotnet/net8.0/`.
The Windows native installation prefix is `lib/windows-x86_64-gnu/`. These are
ignored development builds, not published packages. The optional local .NET SDK is
`toolchains/dotnet/dotnet.exe`; use it in place of `dotnet` above when needed.

## Device and architecture boundaries

Python/.NET are host bindings and require a compatible runtime and a native library
built for the same OS/CPU/process architecture. No MCU or RTOS runtime is bundled.
For C/C++ firmware integration use the independently buildable
[portable C driver](../drivers/README.md) and implement its device callbacks.
The full IED C API remains std/heap dependent; the driver bridge does not remove this.
Set OPENIEC61850_DRIVER_CLIENT to the driver_client executable to enable the live
caller-buffer transport integration test alongside the existing native tests.

The native C API now has an application-driven polling subset and callback server
listener; Python/.NET convenience classes remain synchronous. The direct ctypes
integration in tests/test_polling.py exercises the actual C ABI through an in-memory
duplex transport and synthetic clock. It does not introduce an asyncio/.NET async
wrapper or claim that Python can run on a bare-metal target.
