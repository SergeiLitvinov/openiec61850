# openiec61850-acse

Connection-oriented Association Control Service Element primitives used by MMS.

Standard baseline: ITU-T X.227 (04/1995), Amendments 1-2 (1996-1997).
Verification: `OPEN-NORMATIVE`.

The current pre-alpha subset provides strict AARQ/AARE, RLRQ/RLRE, and ABRT codecs;
single-ASN.1-type association information encoded with ASN.1 `EXTERNAL`; and runtime-independent
initiator/responder state machines.

Form-2 AP/AE identities, invocation identifiers, and mechanism-qualified GraphicString
authentication are supported. The crate also provides bounded, zero-copy codecs for X.501
(11/1993) form-1 Directory Name/RDN values and wires them into the X.227 AP-title and AE-qualifier
choices. All four X.227 authentication-value alternatives are supported with mechanism consistency
validation. Bounded application-context negotiation and implementation information are also
supported.

`runner::AcseRunner` composes AARQ/AARE and associated data with the bounded presentation stack.
ACSE and subsequent MMS presentation-context identifiers are explicit and may differ. Responder
acceptance remains a two-step application decision; events own bounded APDU and EXTERNAL payloads.
RLRQ/RLRE and ABRT lifecycle APDUs use the ACSE presentation context; state changes are committed
only after successful bounded lower-layer queueing.

Default `std` preserves the complete existing API and includes `alloc`. With defaults
disabled, core exposes borrowed X.501 Name/RDN/attribute and EXTERNAL/RLRQ/RLRE/ABRT
and complete existing AARQ/AARE codecs over caller storage. Select `features = ["alloc"]` explicitly for the complete
owned AARQ/AARE/authentication, state-machine and AcseRunner API on no_std + alloc.
A consumer previously disabling defaults for that complete API must now select alloc.
Internal MMS/server dependencies do so explicitly. Core BER/OSI/Presentation dependencies
enable neither alloc nor std. The application supplies I/O/panic policy, plus an allocator
for owned profiles; no socket, clock, thread or executor implementation is installed.

Both minimal builds compile locally for Cortex-M0/M4F, and the existing host tests
run with std disabled. These are compile/local protocol evidence, not board execution
or complete bare-metal MMS/IED support. CI includes the minimal host and target checks.

`directory::BorrowedDirectoryName`, `BorrowedRdns`, `BorrowedRelativeDistinguishedName`
and `BorrowedAttributes` borrow caller descriptors or completely validated wire lists.
`decode_name_borrowed` / `decode_relative_distinguished_name_borrowed` take explicit
`DirectoryLimits`; every nested attribute and open value TLV is validated before views
are exposed. Empty root Name is valid; every RDN remains non-empty. BER order is preserved
without DER sorting. OID equality is numeric across arc/wire representations. Values
borrow complete input TLVs. `encode_name_into` and `encode_relative_distinguished_name_into`
validate quotas and exact size/capacity before writing, preserving the whole output on
error and trailing capacity on success. The owned directory APIs share this engine.

`BorrowedExternal` borrows optional direct-reference OIDs and application payloads;
`BorrowedExternals::new` validates complete non-empty USER-INFORMATION contents and
quotas before exact-size/fused cloneable iteration. List Debug displays metadata.
`encode_external_into`, `encode_release_request_into`, `encode_release_response_into`
and `encode_abort_into` provide atomic caller output. Matching borrowed decoders take
explicit `DecodeLimits`; absent information is an empty view, present-empty remains
invalid. Typed release/source/diagnostic values and existing EXTERNAL alternatives are
unchanged. Owned lifecycle and association/authentication EXTERNAL handling share these
primitives. Three/four core/alloc directory tests and four/five lifecycle tests cover
original vectors, payload/BER length transitions through 65536 bytes, scalar extremes,
capacity rollback/tails, source identity, late malformed entries, quotas and owned wire
append/decode equivalence, plus two core API doctests. Core/alloc builds compile for
Cortex-M0/M4F; this does not prove device/independent IEC acceptance.

BorrowedAssociateRequest/Response and matching encode_associate_*_into /
decode_associate_*_borrowed APIs cover the complete existing AARQ/AARE profile:
form-1/form-2 titles and qualifiers, invocation identifiers, all four authentication
choices, context negotiation, implementation information and EXTERNAL information.
Encoder inputs are passed by reference to limit copying. Variable data and decoded
OID/name/list views borrow caller or wire storage. BorrowedContextNames validates the
entire list before publication, provides exact-size/fused clonable iteration, and
retains duplicate-name and present-empty-list semantics of the existing decoder.
Encoding an empty list omits its field/requirements bit, as in the owned encoder.
Authentication Other validates exactly one open TLV and numeric mechanism equality;
bit-string padding and matching identity forms are checked before writes.
Decoders retain explicit DecodeLimits and duplicate/incomplete-field error priority.
All owned association codecs now use this same engine, allocating only final output
or materialized decoded metadata. Ten public core/alloc association cases cover both
APDUs, golden vectors, all identities/authentication choices, every short capacity
for complete messages, tails, late errors, nested quotas and owned equivalence.
Three core API doctests pass.

connection::BorrowedInitiator and BorrowedResponder now retain association state
without alloc. Supply mutable context bytes and DecodeLimits; constructors do not
write memory. Only canonical requested application-context OID contents are retained
(no TLV header), independently of outgoing descriptors or received APDU lifetime.
requested_context exposes a borrowed validated OID; into_storage returns the full
caller buffer. Exact StorageTooSmall reports required bytes, without fixed arc-count
assumptions. AARQ/AARE acceptance/rejection, RLRQ/RLRE including NotFinished resumption,
and ABRT in every active phase match the owned state profile. Incoming fields borrow
input storage; response/authentication policy remains explicit. Every failed operation
preserves phase, retained bytes and caller output; output and context tails survive.
Owned/core APIs share state guards, context comparison and result/release transitions.
Nine core/ten alloc cases cover all invalid-state operations, short storage/output,
late malformed input and quotas, context-source lifetime independence, rejection
mismatch, refusal/retry, both abort directions and owned-peer interoperability.
A core state-machine doctest is included.

runner::BorrowedAcseRunner now composes the complete existing supported ACSE profile
over the core Presentation/Session/COTP/TPKT stack. AcseBuffers supplies all lower
buffers, requested context bytes and separate APDU receive/transmit scratch. Receive
must cover max(Session SSDU bound, COTP TSDU bound), so every complete upper payload,
including malformed APDUs, can be retained. Initiator constructor preflights all
layers and capacities before writing any buffer; responder creation is non-destructive.
The shared Presentation preflight uses opaque payload length before ACSE encoding.
Pump presentation_mut().session_mut().cotp_mut().framing_mut() with injected I/O,
then process_next returns complete borrowed AARQ/AARE identity/authentication views,
EXTERNALs, DATA, release/refusal/resume or ABRT. Application CPA/AARE policy remains
explicit. respond, queue_data, begin_release, respond_release and abort preflight
complete lower admission and commit ACSE phase/state afterward. Transmit scratch may
change after a lower failure; accepted queue bytes and states are preserved for retry.
pending_apdu / discard_pending_apdu retain or explicitly skip failed upper validation;
lower Presentation/Session transitions are not rolled back, and invalid negotiation/
terminal carriers may require closing the connection. Lower failures use their own
pending/discard APIs. into_buffers reclaims all original working memory.
Shared core/owned dispatch fixes legacy release routing when ACSE/DATA context IDs
coincide; lifecycle tags on the ACSE context are recognized before ordinary DATA.
Modern MMS release/ARU carrier requirements and unsupported lower provider-abort/
context-renegotiation scope are unchanged. Session MMS-profile SSDU send bounds apply;
caller receive capacity does not imply an equal allowed outbound MMS payload size.
Eleven core/twelve alloc composed cases exercise both profiles, one-byte I/O
fragmentation and supported segmentation, EXTERNAL/view storage identity, all-buffer
constructor rollback, queue byte/state rollback and retry, retained invalid/quota/
carrier input, exact APDU scratch errors, and complete owned interoperation in both
directions (including shared-context legacy release). A core constructor doctest passes.

The delivered core boundary now reaches complete supported ACSE composition.
MMS/IED/model caller storage and physical-device acceptance remain open in R6.6.
No normative profile or complete bare-metal IED acceptance is broadened here.
