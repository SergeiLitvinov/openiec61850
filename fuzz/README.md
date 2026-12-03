# BER fuzzing

Standard baselines: ITU-T X.690 (02/2021) with Erratum 1 (09/2021), X.224 (11/1995)
with Amendment 1 (08/1997), X.226 (07/1994) with Amendments 1-2 and Corrigendum 1
(07/2015), X.227 (04/1995) with Amendments 1-2, RFC 1006 and RFC 2126, ISO 9506-1/-2:2003
Edition 2, IEC 61850-6:2009+A1:2018+A2:2024 Edition 2.2, IEC 61850-8-1:2011+A1:2020
Edition 2.1, IEC 61850-9-2:2011+A1:2020 Edition 2.1, and IEEE 802.1Q-2022.
Verification: `OPEN-NORMATIVE` for the ITU-T/RFC material and `PROVISIONAL` otherwise.

This standalone cargo-fuzz package is excluded from the release workspace so `libfuzzer-sys`
never becomes a library or application dependency. Its bounded targets cover BER primitives and
TLV traversal, RFC 1006/COTP/session framing, presentation/ACSE/MMS decoders, and Ethernet,
GOOSE, and Sampled Values framing/APDUs, plus the bounded SCL XML reader.
The application target also covers borrowed MMS file codecs and both ReadJournal variable
encodings. Generated journal pages exercise cursor admission even before the corpus contains
valid BER. Rejected pages must preserve caller-owned bytes, history and query accounting.

On a supported Linux host with nightly Rust and `cargo-fuzz`:

```text
cargo +nightly fuzz run ber_tlv
cargo +nightly fuzz run ber_primitives
cargo +nightly fuzz run osi_transport
cargo +nightly fuzz run application_protocols
cargo +nightly fuzz run ethernet_protocols
cargo +nightly fuzz run scl_xml
```

`libfuzzer-sys` cannot currently build its Windows support with the GNU target, and Rust's Address
Sanitizer is also unavailable for `x86_64-pc-windows-gnu`. The repository therefore configures the
coverage-guided smoke targets with AddressSanitizer on Linux CI; Windows remains GNU-only for the
normal test matrix.

Corpus and crash artifacts are local generated data and must be reviewed before anything is
committed.
