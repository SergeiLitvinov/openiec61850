# openiec61850-presentation

OSI Presentation protocol primitives required by MMS associations.

Standard baseline: ITU-T X.226 (07/1994), Amendments 1-2 (1997), and Corrigendum 1
(07/2015); formal ASN.1 module `ISO8823-PRESENTATION`.
Verification: `OPEN-NORMATIVE`.

The current pre-alpha implementation encodes and decodes the normal-mode CP and CPA subsets,
presentation context negotiation, selectors, fully encoded single-ASN.1-type user data, and
runtime-independent initiator/responder negotiation state machines. Normal-mode user/provider
abort PDUs are also supported, along with multi-PDV, octet-aligned, and arbitrary-bit data.
Simply encoded data is available, and ambiguous duplicate fields and context identifiers are
rejected.

All public decoders have configurable size, context, transfer-syntax, and PDV limits. Connection
state machines use the same limits and provide bounded defaults.

`runner::PresentationRunner` composes the presentation negotiation and DATA path with the bounded
TPKT/COTP/X.225 stack. CP/CPA upper-layer payloads remain explicit two-step application decisions,
and delivered ACSE payloads are owned rather than borrowing internal network buffers.

Default `std` preserves the complete existing API. With defaults disabled, core-only
DATA, simply encoded DATA, CP/CPA and user/provider-abort codecs use borrowed BER primitives.
Enable `alloc` explicitly for the existing owned codecs, owned negotiation state
machines and owned composed polling API on no_std + alloc. `std` includes alloc; existing internal
ACSE/MMS/server dependencies select alloc explicitly, preserving their portable profiles.
A consumer that previously disabled defaults for the complete API must now select alloc.
Core BER/OSI dependencies do not enable alloc or std. No socket, clock, thread or executor
implementation is installed; the application supplies its ByteStream/OperationContext.

`encode_presentation_data_into`, `encode_simply_encoded_data_into`,
`encode_fully_encoded_data_into` and `encode_provider_abort_into` return the written length.
Semantic/size/capacity preflight occurs before writes; errors preserve the entire output,
and successful calls preserve trailing capacity. `BorrowedPresentationDataValue` borrows
values and an optional `ObjectIdentifierRef`; numeric and encoded OID sources share validation.
`BorrowedPresentationValues::new(input, limits)` validates the entire PDV list before returning
an exact-size/fused cloneable iterator. Values and explicit OID contents borrow source bytes;
late invalid padding/OID/context, empty/trailing input and PDU/PDV quotas cannot publish a
partial list. The existing owned DATA/PDV/provider-abort encoders and PDV decoder share this
implementation. Four core/five alloc integration cases cover original vectors, length/capacity
boundaries, all value choices, OIDs, pointer identity, limits, late malformed input and append
compatibility. Iterator/container Debug shows metadata; delivered values still expose their
intentional application payloads.

Core and alloc builds compile for Cortex-M0/M4F, and the owned 21-test host suite still runs
with std disabled. These are compile/local protocol evidence, not board execution or full
embedded IED support. Upper ACSE/MMS/model caller storage remains open. CI checks standalone core
and combined Presentation/ACSE alloc profiles to avoid accidental feature unification.

`encode_connect_request_into`, `encode_connect_accept_into` and `encode_user_abort_into`
share the same atomic output guarantees. Their borrowed decoders validate the complete
PDU and all context/result/mapping lists before publishing views. `BorrowedContexts`,
`BorrowedTransferSyntaxes`, `BorrowedContextResults` and `BorrowedContextMappings`
provide cloneable exact-size/fused iteration and semantic equality across caller and
wire sources. OIDs, selectors and user data borrow their input; owned wrappers share
this implementation. Four core/five alloc CP/CPA and three core/four alloc ARU tests
cover original vectors, capacity/length boundaries, duplicate IDs/syntaxes/fields,
quotas, late malformed entries and owned append compatibility.

Wire context uniqueness uses bounded prefix rescans without allocation or OS randomness.
Caller/wire order remains unchanged. Large lists can require quadratic comparisons;
configured context/syntax quotas bound decoder work. This is not a timing guarantee.

`connection::BorrowedInitiator` and `BorrowedResponder` use explicit proposal storage
and `DecodeLimits`. `send_request_into`/`receive_request` validate both wire and retained
metadata before committing AwaitingAccept; only context metadata is saved as canonical
CP, allowing immediate source/output reuse. `proposed_contexts` borrows that storage.
`receive_accept`/`send_accept_into` share count/offered-syntax/accepted-user-data checks
with the owned API. Both roles support user/provider abort send/receive. Encoding errors
leave state/output unchanged, and CP failure also preserves proposal bytes. Returned
payloads borrow input; process them before reusing it. `into_storage` returns original
bytes without zeroizing them. `StorageTooSmall` reports the exact metadata requirement;
one current fixture with a single context needs 29 bytes regardless of its 64-KiB
user data or selectors. This is a fixture size, not a universal storage limit. Seven
core/alloc tests cover lifecycle, both capacities, quotas, malformed input and retry.

`runner::BorrowedPresentationRunner` composes the full supported Presentation profile
with `BorrowedSessionRunner`. `PresentationBuffers` supplies lower Session buffers,
canonical proposal bytes and separate PPDU receive/transmit storage. Receive capacity
must cover `max(maximum_tsdu_len, session_config.maximum_ssdu_len)` so even invalid
PPDUs can be retained before upper validation. Constructor errors preserve all buffers.
`begin` starts COTP, `session_mut().cotp_mut().framing_mut()` pumps injected I/O,
and `process_next` returns CP/CPA/DATA/release/ARU views borrowing PPDU receive storage.
The application decides CPA through `accept_connect`. `queue_data`, `queue_release`
and `queue_abort` reuse transmit scratch, preflight the entire lower batch and commit
state after queue admission. Scratch may change on lower rejection; accepted queue
bytes and states do not. Both owned/caller runners enforce DATA/release PPDU quotas.
Incoming invalid PPDUs remain accessible through `pending_ppdu` and block later
processing until `discard_pending_ppdu`. This does not undo lower Session CONNECT,
release or abort transitions; invalid negotiation/control input can require closing
the association. `into_buffers` returns all original bytes without zeroizing them.
Supported release remains the existing provisional MMS profile; runner provider-abort
and context renegotiation are still unsupported. Ten core/eleven alloc end-to-end tests
cover fragmentation/segmentation, view/storage identity, constructor rollback,
backpressure/retry, exact CPA scratch capacity, quotas, retained malformed input and an owned server peer.

BorrowedPresentationRunner::preflight_initiator now validates every initiator layer
and buffer without modifying bytes, even on success, and reports complete CP size.
The actual constructor shares this path. Upper protocols can preflight an opaque
payload of the intended length before writing their own APDU; payload interpretation
remains outside Presentation. ACSE integration tests cover successful non-destructive
preflight and rollback across all configured lower/upper constructor failures.
