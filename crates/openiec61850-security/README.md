# openiec61850-security

Optional provider-neutral security boundaries for open-libiec61850.

Standard baseline: IEC 62351-3:2023, Edition 2.0, and IEC 62351-9:2023, Edition 2.0.
Verification: `PROVISIONAL` because the normative texts are unavailable to the project.

Protocol crates do not depend on this crate. Applications explicitly select either `Unsecured` or
`TlsRequired`; there is no automatic opportunistic downgrade. The default feature set contains no
cryptographic implementation and never accepts private-key bytes. The optional `rustls-ring`
feature provides a software TLS adapter around application-built `rustls 0.23.42` configurations.
It is not enabled by protocol crates and is not, by itself, an IEC 62351 conformance claim. HSM and
platform backends remain separate opt-in providers.

See [TLS and authorization](../../docs/USER_GUIDE.md#tls-and-authorization) for the security boundary and remaining
deployment-profile decisions.

The crate also defines a bounded structured security-event sink. Its public event shape has no raw
payload, credential, key, or certificate field; applications provide only sanitized non-secret
identifiers and object references.

## Required byte-stream composition

Enable `stream` to use `stream::TlsRequiredStream` with a provider; add `rustls-ring` for the
bundled software provider. Start it over an already connected ByteStream and pass the resulting
stream to MmsClientConnect or MmsConnection. A shared monotonic clock drives the TLS handshake.
No plaintext application bytes are accepted before validation. Peer certificate authentication
is mandatory; the default non-stream security API still supports other explicit policies.

Use `poll_shutdown_write` to drain buffered TLS records and close-notify. The MMS connection
facade now does this automatically. The older immediate shutdown method returns ClosePending
when more polling is required. Raw EOF without peer close-notify is a terminal truncation error.
Channel metadata stays attached to the stream; applications bind it to their authorization subject.

The runnable loopback example has separate client/server modes:

```powershell
cargo build -p openiec61850-security --example tls_mms --features rustls-ring,stream --locked --offline
./tests/interop/run-tls-test.ps1
```

For manual use: `tls_mms init DIR`, then `tls_mms server 127.0.0.1:8102 DIR` and
`tls_mms client 127.0.0.1:8102 DIR` in separate terminals. Initialization refuses to overwrite
credentials. The fixture uses separate test keys, BestEffort revocation (unchecked) and no
resumption. It verifies Identify, devices/nodes, Read/Write/Read and normal protected close.
See [the evidence and remaining scope](../../docs/STANDARDS_AND_VERIFICATION.md#historical-evidence).
