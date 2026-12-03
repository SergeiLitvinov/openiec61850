# openiec61850-ber

Allocation-conscious ASN.1 Basic Encoding Rules primitives with strict-by-default and explicitly
configurable permissive definite-length framing.

Standard baseline: ITU-T X.690 (02/2021), including Erratum 1 (09/2021).
Verification: `OPEN-NORMATIVE`.

The current pre-alpha decoder supports definite-length TLVs plus BOOLEAN, signed
INTEGER/ENUMERATED contents, BIT STRING, raw OCTET STRING TLVs, NULL, and OBJECT IDENTIFIER
primitives required by the current stack. The opt-in bounded decoder validates nested constructed
values and supports constructed indefinite lengths with configurable depth and value size limits.
`TlvStream` decodes consecutive values without copying or taking ownership of the caller's receive
buffer.

Deterministic generated-value properties run with the normal test suite. Coverage-guided targets
for TLV framing and primitive codecs live in the workspace-level [`fuzz`](../../fuzz/README.md)
package.

The default `std` feature preserves the existing owned API. With `default-features =
false`, framing/primitive decoders, `TlvStream` and caller-buffer encoders use only
`core`, with no allocator, clock or OS dependencies. Enable `alloc` explicitly for
`ObjectIdentifier` and the existing Vec encoders without enabling std. The rest of
the MMS/IED stack still requires hosted/allocating components.

`encode_identifier_into`, `encode_length_into` and `encode_tlv_into` return bytes
written. A short buffer returns `SliceEncodeError::BufferTooSmall { required }`
without changing any output; successful calls preserve trailing capacity.
`encoded_tlv_len` computes the exact total and rejects usize overflow. Slice and
Vec encoders share the same minimal identifier/length implementation.

`ObjectIdentifierRef::from_arcs` and `from_ber_contents` validate borrowed OIDs without
allocation. Both retain the existing u32 arc and combined-first-arcs bound. `arcs()` is
cloneable, exact-size and fused; equality compares arcs across source representations.
`encoded_contents_len` and `encode_ber_contents_into` give exact capacity and preserve
output on error/trailing bytes on success. Owned construction/decoding and base-128
writing share validation/encoding; `as_borrowed`/`to_owned` bridge the two profiles.
`encoded_i64_len`/`encode_i64_into` share the owned INTEGER minimal-content implementation.
Three core/four alloc OID/INTEGER integration cases cover original vectors, u32/i64
limits, invalid/nonminimal/truncated input, capacity retry, iterator behavior and owned
wire/append equivalence. No larger-arc ASN.1 profile is implied.

```toml
[dependencies]
openiec61850-ber = { path = "../open-libiec61850/crates/openiec61850-ber", default-features = false }
```

Core-only and alloc-only profiles compile for Cortex-M0/M4F targets; this is compile
and host-vector evidence, not execution on a physical board. The CI portable Rust
job covers both feature profiles and both targets.
