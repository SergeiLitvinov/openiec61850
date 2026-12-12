# Roadmap to upstream parity and release

Open work only. See the [user guide](docs/USER_GUIDE.md#implemented-capabilities) for supported
APIs and limits, and [standards and verification](docs/STANDARDS_AND_VERIFICATION.md) for
licensing, peer differences and evidence. The full upstream target includes R-Session,
R-GOOSE/R-SV and SNTP, against `mz-automation/libiec61850` at
`664aa00b447292afdf86330745df1b25328aa98f`. Review the
[coverage matrix](docs/STANDARDS_AND_VERIFICATION.md#functional-coverage) before changing
the pin. Track upstream parity, strict no-heap support and release readiness separately.

Milestone 1 covers the 0.0.2 evaluation release. Standards review and physical IED acceptance follow publication. Source-dependent extensions remain open. Exclude unverified profiles and full parity from release claims.

## 1. Release a reproducible GNU SDK

- [ ] R7.5 · At the release commit, review the editions, claims and exclusions in both languages against the unsigned cross-platform SDK review record. Confirm the final CI identity and signing decision.

- [ ] **R7.2 · Release** At the final release SHA, repeat [SDK reproduction](docs/STANDARDS_AND_VERIFICATION.md#native-sdk-package-reproducibility), [installed consumers](docs/STANDARDS_AND_VERIFICATION.md#installed-native-sdk-consumers), [license and dependency inventory](docs/STANDARDS_AND_VERIFICATION.md#native-sdk-license-and-dependency-inventory) and [generated artifact reproduction](docs/STANDARDS_AND_VERIFICATION.md#generated-release-artifacts) in Windows and Linux CI. Verify the tagged release notes, CI identity, published checksums and signed attestations against that candidate.
- [ ] **R7.3–R7.4 · Release** Establish signing custody and protected tags, attestations and private vulnerability reporting. Rehearse publication, download and withdrawal/recovery in the protected release environment. Confirm the live immutable tag, release and asset IDs and served bytes against the candidate receipts. [Local download identity verification](docs/DEVELOPMENT.md#downloaded-candidate-identity).

Finish when the protected release serves the exact verified artifacts. Fix CI failures before tagging and repeat acceptance if the source changes.

## 2. Package the macOS ARM64 SDK

- [ ] R6.2–R6.3 · Run ARM64 candidate acceptance on GitHub Actions after quota recovery. Require identical release archives, system-only dynamic dependencies and successful relocation, ABI and Rust/C/Python/.NET checks. Review the deployment target, license inventory and signing before distribution.

<a id="r2--complete-the-information-model-and-scl-toolchain"></a>

<a id="4-post-release-independent-acceptance"></a>

## 3. Post-release independent acceptance

These checks require external evidence. Record the source or peer revision, configuration, expected and observed results. Reopen implementation only for a demonstrated gap.

- [ ] R5.5–R5.8 · Verify L2 wire encoding with independent supplier vectors and qualify clock trust, storage rollback protection and receive timing on the target system. See [hosted L2 recovery](docs/USER_GUIDE.md#hosted-l2-receiver-and-restart-recovery).

### Primary sources and licensing

- [ ] **R0.1–R0.2 · Source** Obtain lawful IEC texts for claimed editions and protection profiles. Verify official XSD/NSD/SNSD/AppNS identity, hashes, terms and redistribution rights before using derived material.
- [ ] **R0.5 · Source / Verify** Review clauses, corrections, wire/model mappings and claims against primary sources as a separate library-wide gate. Include MMS Status derivation (R4.7). Record discrepancies and licensing decisions.
- [ ] **R2.1 · Source** Verify edition-specific scalar Val syntax for implicit PhyComAddr.

- [ ] R2.1–R2.2 · Resolve 2007/A Dbpos and other lexical forms, meanings beyond STO, duplicate dI2OpVal in PDHF/PPHC, MOoperTm and TimerActivatedControl, SGEdit/ConfSG scope and reservation flags, MONamPlt and namespaces. Verify CDC/LN and FC catalogs.

- [ ] R5.1–R5.3, R6.1 · Confirm multicast annotations, timing and validity limits by edition. R7.1 · Finalize PICS/MICS/PIXIT/TICS against the reviewed clauses and device results.

- [ ] **R5.4 · Source** Review the 16-byte-IV GMAC profiles and the [management and tunnel wire layouts](docs/STANDARDS_AND_VERIFICATION.md#authenticated-v2-management-and-ethernet-tunnel) against the target edition.
- [ ] **R5.10 · Source** Map cases to documented IEC publisher editions and verify their acceptance and rejection criteria against [IEC PAS 61850-90-28](https://webstore.iec.ch/en/publication/105892).
- [ ] **R5.11 · Source** Verify the [SCL-derived routed membership profile](docs/USER_GUIDE.md#fixed-capacity-group-key-provider) and its key lifecycle against the target editions of SCL and IEC 62351-9. [IEC 62351-9](https://webstore.iec.ch/en/publication/66864).
- [ ] **R5.12 · Source** Review the [SCL object role profile](docs/USER_GUIDE.md#scl-object-roles-for-mms-reads-and-writes) against IEC PAS 61850-90-19:2026 and IEC 62351-8. [IEC PAS 61850-90-19](https://webstore.iec.ch/en/publication/90330).

- [ ] R2.1-R2.2 · Record edition-specific SCL differences for special values, CDC/LN, FC, service conditions and derived statistics. Open implementation work for reproducible discrepancies.

- [ ] R5.1-R5.3 · Compare edition-specific control attributes and sample layouts with the supported explicit profiles. Record any missing mappings with independent publisher and subscriber examples.

### Independent software and deployment

- [ ] **R1.3 · External software verification** Run the [writable-peer acceptance probe](docs/STANDARDS_AND_VERIFICATION.md#selected-write-shape-evidence) on one independent MMS server. Require a successful Write by DataSet name to two branches of one member, ordered readback and an unchanged sibling. Record server revision and results on Windows and Linux.

- [ ] R2.5 · Test authentic vendor exports in two independent engineering tools with authorized schemas. Include 2007C5, chained ExtRef and array selection, vendor extensions, malformed inputs and quota boundaries.

- [ ] **R2.6 · Source / Verify** The [paired OpenSCD station and Meinberg IID exchange](docs/STANDARDS_AND_VERIFICATION.md#paired-openscd-and-meinberg-station-exchange) covers both originating plugins reopening the merged station for the authored profile. Repeat with independent vendor SCT/ICT lineages and authentic station data. Apply the remaining [authored exchange acceptance cases](crates/openiec61850-scl/tests/engineering_exchange.rs) to independent SCT/ICT outputs under R2.5. Evaluate edition selection and diagnostics with an authorized versioned OCL rule bundle. [Engineering test report](https://www.digitalsubstation.com/es/article/ochnyj-etap-ispytanij-mek-61850-scd-iid?lang=ru) · [IEC TS 61850-6-3](https://webstore.iec.ch/en/publication/79695).
- [ ] **R5.4 · Independent software** Execute [both GSE directory commands](docs/STANDARDS_AND_VERIFICATION.md#gse-directory-command-exchange) on another supplier's responding publisher. Record its version, configured directory and correlated replies for member offsets, references and refusals.
- [ ] **R5.4 · Deployment** Qualify production trust-anchor distribution, fleet recovery and vault key custody. Verify independent revision durability and writer fencing on two independent hosts during replacement of both ledger files on shared storage, including already-open handles. Qualify deployment-specific nonce backends and their resource limits. See [hosted CA replacement](docs/STANDARDS_AND_VERIFICATION.md#pairwise-root-replacement-and-fleet-re-enrollment), [dual-ledger restore](docs/USER_GUIDE.md#recovery-of-both-group-key-ledgers) and [PostgreSQL failover](docs/STANDARDS_AND_VERIFICATION.md#hosted-nonce-storage).

<a id="caller-owned-runtime"></a>

### Physical IEDs and target hardware

- [ ] R1.4, R7.1 · Repeat the IED server profiles on independent devices, including association shutdown, Abort, EOF, report delivery and cancellation.

- [ ] **R4.5 · Device** Repeat the [SGCB software acceptance cases](docs/STANDARDS_AND_VERIFICATION.md#sgcb-software-acceptance) on independent physical IEDs. Record edition, ownership and expiry, SE rollback, selected access and readback after lost Confirm/Activate replies.
- [ ] **R6.6.7–R6.6.8 · Device** Verify the four control models, CF/CO metadata, command value, origin, time, check bits and diagnostics across independent physical IEDs. Verify that device-side work has drained before replacing the model. See [versioned SG/SE metadata snapshots](docs/USER_GUIDE.md#multi-value-sgse-metadata-snapshots) for the client capture and refresh profile.
- [ ] **R6.6.9 · Device** Accept reverse-file recovery and final ACK/cancel ordering with independent physical peers. Test storage recovery after reset or power loss for the supported deployment profiles. See [hosted download publication](docs/STANDARDS_AND_VERIFICATION.md#hosted-download-publication).

- [ ] R6.6.12 · Verify certificate rollover, routing, durable rollback protection, clock continuity and checkpoint recovery. Require positive filtered EntryID and dense journal recovery with an independent IED.

- [ ] **R5.1–R5.3 · Device** Measure both L2 directions with physical IEDs, VLAN and NIC offload across sample profiles under load. Compare against the [software timing and loss cases](docs/STANDARDS_AND_VERIFICATION.md#goose-and-sv-software-timing-and-loss).
- [ ] **R6.1, R6.1.1, R6.1.4 · Verify · P0** Measure physical SV transmit and receive timing under mixed MMS load. [Hosted SV identity, counters and revision checks](docs/STANDARDS_AND_VERIFICATION.md#sv-identity-and-counters-under-mms-load).

- [ ] R6.1.2–R6.1.3, R6.1.7 · P0 · Capture source ownership and value/Quality/time across reconfiguration on independent devices. Exclude implicit writes and replay.

- [ ] **R5.4 · Device** Measure physical NOR endurance and worst-case latency across device variants at the supported key limit. See [64-key journal recovery](docs/STANDARDS_AND_VERIFICATION.md#full-capacity-journal-recovery).
- [ ] **R5.9 · Device accuracy** Qualify absolute clock accuracy against independent industrial time servers and a calibrated UTC reference. [Physical STM32 and pinned loopback results](docs/STANDARDS_AND_VERIFICATION.md#sntp-public-peer-comparison) cover v3/v4, controlled endpoint loss, delay and recovery.
- [ ] **R6.4 · Physical IED** Measure target memory and worst-case service and recovery latency under mixed load, link saturation and physical disconnects.
- [ ] **R6.7 · Verify** Beyond [desktop TCP pressure and recovery](docs/STANDARDS_AND_VERIFICATION.md#local-regression-checkpoint), qualify OS/RTOS/device adapters under DMA, interrupt, clock, memory and pressure limits. Inject reset with unacknowledged IED TCP data on hardware and declare supported targets.

### Software evidence for external checks

- [local lifecycle and peer evidence](docs/STANDARDS_AND_VERIFICATION.md#mms-association-and-shutdown-evidence)
- [ACT/ACD coverage](docs/STANDARDS_AND_VERIFICATION.md#corporate-protection-signal-projection)
- [service facts](docs/USER_GUIDE.md#nsd-service-facts)
- [typed SV sample exchange](docs/STANDARDS_AND_VERIFICATION.md#sv-typed-sample-exchange-and-integer-scaling)
- [control lifecycle evidence](docs/STANDARDS_AND_VERIFICATION.md#shared-callerowned-control-lifecycle-evidence)
- [model and DataSet dependency migration](docs/STANDARDS_AND_VERIFICATION.md#model-and-dataset-dependency-migration-r33)
- [hosted RCB schemas and C edition selection](docs/STANDARDS_AND_VERIFICATION.md#hosted-rcb-schema-comparison)
- [process Quality and UTC](docs/STANDARDS_AND_VERIFICATION.md#process-quality-and-utc-time-after-model-publication)
- [native report replay](docs/STANDARDS_AND_VERIFICATION.md#native-buffered-reports-across-two-model-revisions)
- [TLS-bound journal adapter](docs/USER_GUIDE.md#tls-bound-journal-evidence)
- [IED server software baseline](docs/STANDARDS_AND_VERIFICATION.md#ied-server-software-acceptance)
- [pinned MHAI array publisher](docs/STANDARDS_AND_VERIFICATION.md#indexed-mhai-publisher-columns)
- [vendor extension reimport](docs/STANDARDS_AND_VERIFICATION.md#vendor-extensions-across-browser-exports)
- [recorded for both plugins](docs/STANDARDS_AND_VERIFICATION.md#browser-import-boundaries)
- [generated Rust and C consumers](docs/STANDARDS_AND_VERIFICATION.md#exchange-with-external-cid-exports)

## Research outside release and parity criteria

- [ ] **Source / Verify** Track the [IEC TC 57 draft listed by BSI](https://standardsdevelopment.bsigroup.com/projects/2026-02608). Study a separate direct mapping of IEC 61850-7-2 ACSI client/server services to ASN.1 Direct Message Specification (DMS) over WebSocket using JER. BSI's public scope also lists DER. Verify its role and requirements against a lawfully obtained Committee Draft and confirm schema provenance and reuse rights before prototyping. Preserve compatibility with the existing IEC 61850-8-1 MMS mapping. Keep this research outside the current upstream parity and release criteria.
- [ ] **Verify** Evaluate Read, DataSet services and reporting, including Quality (`q`), timestamps (`t`) and integer range and precision. Verify authorization and reconnect behavior for associations, subscriptions and in-flight operations. Compare latency, throughput, bytes on the wire, CPU and memory with MMS under equivalent workloads. Derive the wire schema from the draft's ASN.1 definitions and keep application engineering configuration separate.
- [ ] **Source / Verify** Track the IEC 61850-7-4 Ed. 3 modular model work and related 7-xxx drafts. Compare the [authored module composition profile](docs/STANDARDS_AND_VERIFICATION.md#independently-versioned-nsd-modules) with official modular LN and CDC namespaces once the relevant editions, artifacts and reuse rights are confirmed. [Digital Substation overview](https://www.digitalsubstation.com/ru/article/iec-61850-7-xxx-cdv-modular-model-documents-2026-en) · [BSI 7-40 project](https://standardsdevelopment.bsigroup.com/projects/2025-02875).
