# Portable C communication driver

Original MIT OR Apache-2.0 code. No IEC or upstream implementation source is used.
This is a connected byte-stream pump with explicit storage, not a complete IEC stack.

Build independently of Rust, sockets, threads and any board SDK:

~~~sh
cmake -S drivers -B target/driver -DOPENIEC61850_DRIVER_TESTS=ON -DCMAKE_BUILD_TYPE=Debug
cmake --build target/driver --config Debug
ctest --test-dir target/driver -C Debug --output-on-failure
cmake --install target/driver --prefix lib/driver
~~~

CI exercises Debug and Release on Linux, macOS and Windows. To reproduce the
optimized check locally, use `Release` for the build type and configuration and
a separate build directory.

Consumers use find_package(OpenIEC61850Driver CONFIG REQUIRED) and link
OpenIEC61850::Driver. The root build also includes this target. A freestanding
toolchain can compile src/openiec61850_driver.c directly with include/ on its path;
provide the standard memcpy/memmove primitives. No allocator is required.
Supply a CMake toolchain file for cross-compilation; no compiler/CPU is hardcoded.

## Device binding contract

The application owns an OpenIec61850Driver, two disjoint buffers, a connected backend
and an OpenIec61850DriverIo callback table. Initialize the driver once, queue outgoing
bytes, repeatedly call poll, read/consume received bytes, then request close and keep
polling to drain TX and half-close. Close the backend yourself when finished or stopped.
Every return code must be checked. The header defines exact callback/error conventions.

- Memory: sizeof(OpenIec61850Driver) plus the two supplied buffers; no hidden queue
  or allocation. Capacity failures preserve queued bytes. RX fullness stops reads.
  Backend/TLS/network-stack memory is separate and must be budgeted by the application.
- Scheduling: at most one write, one shutdown and one read callback per poll.
  Each callback must return promptly. Buffer compaction/copy is linear in capacity;
  this is bounded work, not a hard real-time or zero-copy DMA guarantee.
- Time: one absolute session deadline, never renewed by activity. Clock regression,
  cancellation, expired deadline, fatal backend errors and invalid returned byte
  counts stop the instance permanently. Extend wrapping hardware counters to u64
  milliseconds before returning them. Never reinitialize over a live backend.
- Progress: bytes accepted by a callback stay committed even when the next deadline
  check fails. Do not replay a stopped TX tail on a replacement connection.
- Recovery: `openiec61850_driver_status` copies the original deadline, last sampled
  time, retained RX/TX lengths, half-close flags and original terminal reason without
  callbacks. Invalid or overlapping output leaves storage intact. Pending bytes do
  not prove remote non-execution. Orderly `CLOSED` is permanent: later poll/close
  calls preserve it without sampling cancellation or clocks or calling the backend.
- Ownership: serialize all calls; no re-entry, concurrent ISR access, exceptions,
  retained callback pointers to buffers, or direct field mutation. Use a separate
  ISR/DMA ring and copy/commit within the callbacks. Cancellation shared with an ISR
  or another thread requires platform-specific synchronization in that callback.
- Stream semantics: EOF closes only receiving; queued TX may still drain. A reliable
  connected stream is required for MMS. UART/USB alone is not interoperable IEC 61850.
  GOOSE/SV use separate frame-oriented EthernetPort contracts, not this byte stream.
- TLS: the application establishes and verifies the protected session first.
  Map decrypted input, accepted plaintext output and close-notify/drain into callbacks.
  No TLS or secure fallback is implemented by this driver.

## Binding to the existing C IED client

The four transport bridge functions in the header match OpenIec61850Transport.
Use the driver as context, keep all storage/backend alive until IED client destruction,
then close the backend. Bridge destroy intentionally does nothing: ownership remains
with the application. The bridge advances poll inside receive/write/shutdown calls.

The [driver_client example](../examples/c/driver_client.c) uses
256-byte RX/TX buffers, Windows/POSIX socket adapters, actual association, Read and
orderly close. It connects only to numeric loopback for demonstration:

~~~text
cmake -S . -B target/native -DOPENIEC61850_BUILD_EXAMPLES=ON
cmake --build target/native --config Debug
iec_driver_client 8102 TestIEDLD0/LLN0.Mod.stVal ST
~~~

The driver is independently usable on RTOS/bare-metal systems with a C11 toolchain.
The full Rust/C IED client still needs std and heap. The C start_transport/begin/poll_event
API now drives association, Read/Write, URCB and close without internal waits; the example
uses it. Existing synchronous convenience functions remain available. The bridge does
not make the full IED stack allocation-free. Rust callers can also drive
IedClient::from_stream and poll themselves. The C server accepts an application listener
and clock through create_transport; see the [C polling guide](../docs/USER_GUIDE.md#c-application-polling).

## Verification boundaries

Windows GNU strict C11 tests cover partial I/O without replay, RX/TX pressure,
compaction, EOF/half-close, delayed shutdown, deadlines before/after progress,
cancellation, clock regression, callback contract errors and the C transport bridge.
A freestanding object imports only memcpy/memmove. The live bridge integration is
bindings/python/tests/test_native.py::NativeTests.test_c_poll_driver_bridge; configure
OPENIEC61850_DRIVER_CLIENT with the freshly built executable.
CI also configures Linux, macOS, MSVC and Linux ASan/UBSan; configuration is not evidence
of a completed run. Hardware, RTOS network stacks and DMA adapters remain unverified.
