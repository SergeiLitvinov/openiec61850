# openiec61850-platform

Runtime-independent platform boundaries for open-libiec61850.

The byte-stream boundary provides non-blocking partial receive/transmit, explicit end-of-stream,
peer metadata, idempotent orderly shutdown, injected monotonic clocks, deadlines, and cooperative
cancellation. The safe standard-library TCP adapter provides non-blocking established streams and
listeners; its client bootstrap derives its timeout from the injected clock and observes
cooperative cancellation before and after an explicitly bounded-blocking system call because
portable `std` has no event-loop-native connect primitive.

The current API provides a non-blocking, allocation-free raw Ethernet capture/injection trait.
The optional `pcap-backend` feature provides a non-blocking Linux libpcap/AF_PACKET adapter and a
Windows Npcap adapter through the same safe API. Linux builds require libpcap development files;
Windows builds require the Npcap runtime and SDK import library.

`AdmissionController` is a runtime-independent, thread-safe gate for active connections,
incomplete handshakes, and aggregate caller-owned network buffer reservations. Its RAII permits
make quota release automatic on every close/error path.

For a poll-driven TCP bootstrap use `tcp::StdTcpConnect`, which owns a nonblocking
connect attempt. It is separate from the bounded-blocking convenience path described
above. The application still owns polling, clock/deadline and cancellation policy.

## Without an operating system

Use default-features = false for no_std contracts without heap, sockets, time APIs
or threads. ByteStream, ByteListener, EthernetPort, MonotonicClock, Cancellation and
OperationContext remain available. Add alloc for AdmissionController and retained
connection permits. Pointer-atomic targets use Arc/atomic counters; targets without
pointer atomics use Rc/Cell confined to one event loop. Reservations check overflow,
roll back all acquired quotas on rejection and release them on permit drop;
mark_established is idempotent. Allocator/panic policy belong to the application.
This budget records declared connection buffers, not measured heap usage.
SystemMonotonicClock and TCP require std. pcap-backend implies std.

CancellationToken requires target_has_atomic = "8". For targets without atomics,
implement Cancellation using the application's synchronization policy or NeverCancel.
The portable contracts compile for thumbv6m-none-eabi (Cortex-M0) and
thumbv7em-none-eabihf (Cortex-M4F); this is compile evidence, not a board execution test.
Cargo feature unification means an application must also exclude other dependencies
that enable platform/std. MMS/server minimal profiles request alloc without std;
their default hosted profiles enable std.

For a C11 driver with caller-owned memory and polling, see
[portable driver and bindings](../../drivers/README.md).
