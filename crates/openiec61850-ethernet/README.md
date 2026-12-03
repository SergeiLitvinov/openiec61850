# openiec61850-ethernet

Allocation-free Ethernet framing for GOOSE and Sampled Values.

Standard baseline: IEC 61850-8-1:2011+A1:2020 CSV and IEC 61850-9-2:2011+A1:2020 CSV,
Edition 2.1; IEEE 802.1Q-2022 for VLAN tags. Verification: `PROVISIONAL` because the final IEC
normative texts are unavailable to the project.

The GOOSE core provides injected-clock publisher retransmission scheduling and subscriber
freshness/order tracking, including `stNum`/`sqNum` serial rollover, TTL expiry, duplicate and
out-of-order classification, configuration revision, simulation, and commissioning policy.

The Sampled Values core acquires into caller-owned buffers on an injected nanosecond schedule,
advances deadlines without drift, rolls `smpCnt` at a configured modulus, and classifies loss,
duplicates, out-of-order samples, synchronization, configuration revision, and resource bounds
without retaining or allocating sample data.

The APDU layer strictly decodes borrowed GOOSE and multi-ASDU SV structures, validates field order,
canonical unsigned values, counts, strings, and resource bounds, and encodes GOOSE or bounded multi-ASDU SV
directly into caller-owned output. Conversion helpers connect publisher/subscriber metadata without
copying `allData` or sample bytes.

The owned EthernetRuntime and typed sample layouts connect these cores to application
callbacks and injected ports. Live integration may allocate; framing properties do not
imply a hard-real-time application guarantee. See the
[GOOSE/SV guide](../../docs/USER_GUIDE.md#goose-and-sampled-values).

Disable default features for the core-only profile: Ethernet/application framing,
borrowed GOOSE/SV APDU codecs and caller-buffer encoders, injected-clock publisher/
subscriber state machines, BorrowedSampleLayout and BorrowedEthernetRuntime. No allocator or OS dependency
is required. The application owns input/output/sample/layout storage, clock and
transport policy. BorrowedEthernetRuntime adopts a port and borrows mutable
BorrowedSubscription slots, a receive buffer, identities and sample schemas. It
allocates nothing internally, returns typed port errors and shares frame admission/
freshness/TTL processing with the owned runtime. into_port releases the working
storage; a new runtime clears old slots after validating capacities. Adapter and
callback allocations are application policy. Layout field widths are explicit; float, quality and UTC bits
are preserved. Validation/write failures leave sample output unchanged.

Add alloc for the existing owned SampleLayout and EthernetRuntime subscriptions/
receive buffer, without std. Owned layout methods share the borrowed implementation.
Default std preserves hosted integration; pcap-backend, offline replay and timing
examples use std. Both core/alloc profiles compile for Cortex-M0/M4F; local tests
cover core codecs/states/layout, borrowed live/replay admission, refusal/retry, TTL,
SV rollover, capacity, typed I/O failure and storage reuse; alloc additionally checks
the existing owned runtime. Physical
Ethernet/device/real-time and independent IEC acceptance remain open.
