# openiec61850-osi

TPKT and COTP primitives required by MMS over TCP.

Standard baseline: ITU-T X.224 (11/1995) with Amendment 1 (08/1997); RFC 1006 (May
1987), updated by RFC 2126 (March 1997).
Verification: `OPEN-NORMATIVE`.

The current pre-alpha implementation provides strict TPKT framing, COTP connection/data handling,
X.225 Session CONNECT/ACCEPT/DATA framing, CN/AC negotiation state machines, and bounded DATA
TRANSFER segmentation/reassembly. `TpktStream` incrementally frames arbitrary non-blocking stream
fragments, preserves adjacent packets, bounds receive/transmit memory, and exposes backpressure.
`CotpRunner` composes that framing with class-0 CR/CC negotiation and atomic bounded Data TPDU
segmentation/reassembly without depending on a socket or asynchronous runtime.
`SessionRunner` further composes X.225 CONNECT/ACCEPT and DATA TRANSFER segmentation, exposing only
negotiated session events and complete bounded SSDUs to presentation-layer adapters.

Default `std` preserves the full existing API. Disable default features for core-only
TPKT/COTP and X.225 framing/semantic decoders plus caller-buffer TPKT/Data packet
encoding and `BorrowedTpktStream` incremental polling over caller-owned receive/
transmit buffers. It shares the complete receive/transmit state machine with owned
`TpktStream`, retains partial I/O, exposes typed stops/errors and returns working
storage through `into_buffers`. Buffer capacity is checked before adoption; queues
start empty without clearing the supplied bytes. Adapter allocation/wait policy is
separate. Core also provides `BorrowedCotpRunner`, `BorrowedSessionReassembler`,
CONNECT/ACCEPT negotiation and the complete `BorrowedSessionRunner`. Explicit `alloc`
adds owned encoders, stream/reassembly storage and TPKT/COTP/session polling aliases without OS/socket/
thread/clock implementations. The application supplies ByteStream and OperationContext.
An alloc build still needs an allocator and panic policy in the final application;
caller-driven runners are not allocation-free or hard-real-time guarantees.

`encode_tpkt_into` and `encode_data_packet_into` validate input and exact capacity
before any writes. Failure preserves the whole output; `BufferTooSmall { required }`
permits capacity retry. Success returns bytes written and preserves trailing capacity.
Input errors retain the existing EncodeError through SliceEncodeError::Invalid.
TPKT/COTP lengths stay within the 16-bit frame limit; no segmentation is implicit.

Batch queue admission preflights all payloads/capacity before changing bytes or
indices. Previously sent prefixes are reclaimed before appending accepted batches,
so partial transmission cannot hide available capacity. No temporary batch vector
is needed.

`InitiatorHandshake`/`ResponderHandshake` also work in the core profile. Use
`encode_request_into`/`accept_request_into` with caller storage; capacity errors report
an exact complete-packet size through `HandshakeSliceError`, while validation retains
`HandshakeError`. Neither state nor output advances on failed validation/capacity.
`encode_connection_tpdu_into` and `encode_connection_packet_into` share validation
and wire writes with owned CR/CC encoders, preserving trailing capacity. The current
bounded connection profile accepts at most 128 TPDU bytes (132 with TPKT).
When queuing can fail, stage a copied handshake and commit it only after queue admission;
encoding alone does not prove that the request/confirmation was queued or transmitted.
`BorrowedCotpRunner` now composes the same COTP negotiation, segmentation and
reassembly logic over `CotpBuffers`: receive-frame, transmit-frame and receive-TSDU
slices. Configuration checks each bound before touching storage. `begin` and responder
acceptance commit handshake state only after complete queue admission. `queue_tsdus`
preflights the entire segmented batch and writes directly into TPKT storage, including
empty TSDUs, without temporary packet collections. Failed data validation leaves the
current frame and incomplete TSDU prefix retained. `process_next` returns a
`BorrowedCotpEvent::Data` slice; its bytes are valid until the next mutable runner call,
and the completed TSDU storage is reset at the next process call. `into_buffers` returns
all original storage. Existing CotpRunner events still own Vec data; both profiles
share the protocol engine. Upper session/presentation/ACSE/MMS storage still uses alloc.

Both core-only and alloc-only profiles compile for Cortex-M0/M4F. Fifteen core tests
include fragmented/coalesced receive, partial-send backpressure, oversize/truncated
close, unchanged rejected batches, reused buffers and stopped/invalid transport I/O.
CR/CC tests cover original wire vectors, exact-capacity retry, references/class/size
rejection, negotiation/default size, and connection limits.
The alloc profile passes 58 tests, retaining existing transport/session coverage. Host alloc tests
exercise the existing fragmentation, backpressure, handshake, session release/abort,
quota and reassembly scenarios. These are compile/local evidence, not board execution
or complete bare-metal MMS/IED support.

Six public caller-runner integration cases (2026-10-04) exercise fragmented CR/CC,
actual multi-frame segmentation, empty/back-to-back TSDUs, borrowed storage identity,
partial-send/batch refusal/retry, preserved TSDU prefixes and unconsumed malformed/
oversize frames, connection-admission rollback, storage validation/reuse and explicit
bounded extended-offer compatibility. Core passes 15 unit + 6 integration cases;
alloc retains 58 unit + 6 integration cases. Three public API doctests cover storage
reuse and handshake/runner construction. Physical-device acceptance remains separate.

Borrowed buffer/container Debug reports sizes only, including retained/unused
storage; it does not dump packet/TSDU bytes. The core regression checks this boundary.
Explicit Data event contents and existing owned Debug remain separate audit work.

Session DATA primitives also have a core profile (2026-10-04):
`encode_parameter_unit_into`, `encode_spdu_into` and `encode_session_data_into`
preflight canonical LI, exact complete size and capacity before any writes. Failed
calls preserve the whole output; successful writes preserve trailing capacity.
`SegmentedSsdu` is a cloneable exact-size/fused borrowed plan, including one complete
empty segment; it neither copies source bytes nor allocates segment collections.
`BorrowedSessionReassembler` borrows SSDU storage and shares order/size validation
with the owned reassembler. Complete data is borrowed until another mutable call.
Failures preserve the incomplete prefix or previously completed bytes; successful
next input resets completed state. Reset/into_buffer permit explicit reuse without
zeroization. Plan and borrowed storage Debug show metadata only.
CN/AC and Session handshake also run in core:
`encode_session_connection_into`, `InitiatorSession::encode_connect_into` and
`ResponderSession::accept_connect_into` write directly into caller storage, with
validation/capacity preflight and state commit only after encoding succeeds.
The initiator retains calling-selector reflection in fixed 16-byte storage; its
source options need not outlive the call. Both versions 1/2 and their common mask
retain the existing negotiation rules. Owned encoders/methods share planning and
negotiation, preserving append behavior.
`BorrowedSessionRunner` composes these states through `SessionBuffers`, sharing its
core engine with owned `SessionRunner`. Frame/TSDU buffers follow `CotpBuffers` limits;
SSDU storage must cover maximum_ssdu_len, and connection/transmit_session buffers
must each cover maximum_tsdu_len. The initiator validates/retains CONNECT at construction
before any transport I/O. Source options can then be released. Segmentation writes
inline Session headers and borrowed data directly into the bounded COTP queue after
preflighting the whole batch; owned Data events transfer their completed Vec.
CN/AC queue failures preserve negotiation for retry. A failing complete Session TSDU
stays pending until retry or explicit `discard_pending_tsdu`; the latter preserves any
valid SSDU prefix. `into_buffers` releases all original storage without zeroization.
The existing provisional GT/DT, release and user-abort profiles keep their limitations.
These APIs do not claim a complete bare-metal IED: upper presentation/ACSE/MMS/model
caller storage and physical/independent acceptance remain open.
Seven public core/alloc runner cases cover fragmented negotiation/data, nested segments,
pointer identity, constructor failure/reuse, queue retries and actual partial-send bytes,
malformed input retention, unsolicited ACCEPT, release refusal/resume/close and abort.
Four core integration cases cover short/extended LI boundaries through 65535,
capacity/error atomicity, wire enclosure flags, borrowed source/reassembly pointer
identity, ordering/size rollback, empty/zero limits and reuse. A fifth alloc case
compares owned wire/output append/reassembly behavior. Core: 15 unit + 6 COTP + 4
Session DATA + 4 negotiation cases; alloc: 58 unit + 6 COTP + 5 Session DATA + 5
negotiation cases, plus 5 API doctests. Negotiation cases cover original wire vectors,
optional-empty fields, LI boundaries/aggregate 65535 limit, capacity retries, selector
reflection after source modification and owned append/wire equivalence.
