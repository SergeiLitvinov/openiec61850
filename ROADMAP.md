# Roadmap to upstream parity and release

Open work only. See the [user guide](docs/USER_GUIDE.md#implemented-capabilities) for supported
APIs and limits, and [standards and verification](docs/STANDARDS_AND_VERIFICATION.md) for
licensing, peer differences and evidence. The full upstream target includes R-Session,
R-GOOSE/R-SV and SNTP, against `mz-automation/libiec61850` at
`664aa00b447292afdf86330745df1b25328aa98f`. Review the
[coverage matrix](docs/STANDARDS_AND_VERIFICATION.md#functional-coverage) before changing
the pin. Track upstream parity, strict no-heap support and release readiness separately.

Work in milestone order where dependencies apply. Batch related code changes and run one
combined verification pass. **Code** extends behavior, **Verify** requires acceptance
evidence, **Source** requires lawful authoritative material, and **Release** covers
distribution. Keep local, independent-peer and physical-device results distinct.

Use R1–R3 for transport, engineering and server work, R4–R6 for independent peer,
device and SDK acceptance, and R7 for publication. R0 tracks source and claim review
across all milestones.

## R0 — Scope and sources

- [ ] **R0.1–R0.2 · Source** Obtain lawful IEC texts for claimed editions and protection profiles. Verify official XSD/NSD/SNSD/AppNS identity, hashes, terms and redistribution rights before using derived material.
- [ ] **R0.4 · Release** Review the [first candidate scope](docs/DEVELOPMENT.md#first-release-candidate-scope) and [18-family comparison baseline](docs/STANDARDS_AND_VERIFICATION.md#functional-coverage) against exact-commit evidence. Record the candidate SHA, platform run IDs, tested editions and limits, and exclusions in the release notes.
- [ ] **R0.5 · Source / Verify** Review clauses, corrections, wire/model mappings and claims against primary sources as a separate library-wide gate. Record discrepancies and licensing decisions.

## R1 — Transport and platform baseline

- [ ] **R1.1 · Verify** Run locked default/all/minimal, all-target, doc-test and Rust 1.88 base / 1.89 SQLite library profiles on the exact candidate across Windows GNU, Linux GNU and macOS ARM64 CI. Record run, SHA and architecture. See [local verification evidence](docs/STANDARDS_AND_VERIFICATION.md#local-caller-only-c-abi-verification).
- [ ] **R1.2 · Verify** Review Linux fuzzing, sanitizers, Miri and source coverage for malformed input, resource limits, native aliases and partial I/O on the candidate. Record findings and unresolved checks alongside the [local verification evidence](docs/STANDARDS_AND_VERIFICATION.md#local-caller-only-c-abi-verification).
- [ ] **R1.4 · Verify** Defer association, report delivery, cancellation, Abort and EOF with independent physical IEDs to the final device campaign. Constructed ConcludeError reception, same-association Read and successful Conclude retry have independent software-peer evidence on Windows and Linux. See [local lifecycle and peer evidence](docs/STANDARDS_AND_VERIFICATION.md#mms-association-and-shutdown-evidence).

## R2 — Complete the information model and SCL toolchain

- [ ] **R2.1 · Source** Verify edition-specific scalar Val syntax for implicit PhyComAddr.
- [ ] **R2.1–R2.2 · Code / Source** Confirm normative 2007/A symbolic syntax for special basic types, including the [documented Dbpos static-generator discrepancy](docs/USER_GUIDE.md#implemented-capabilities), separately from model-defined Enum literals. Verify remaining special lexical forms. Confirm additional built-in domain meanings outside the registered STO profiles against authoritative catalogs before assigning them to values. See the [implemented SCL projections](docs/USER_GUIDE.md#implemented-capabilities) and [ACT/ACD coverage](docs/STANDARDS_AND_VERIFICATION.md#corporate-protection-signal-projection). Resolve the repeated dI2OpVal name for two different descriptions in the PDHF/PPHC tables against an authoritative correction. Identify further edition-specific service conditions beyond the hosted MOoperTm check against TimerActivatedControl in the selected Services scope. Confirm the official SGEdit and ConfSG condition identifiers and scope selection for each edition. The SGCB owner context supports explicit catalog mappings for both operations and their reservation flags. Identify remaining derived-statistics facts beyond owner hierarchy, namespaces and explicit MONamPlt differences. Application-supplied [service facts](docs/USER_GUIDE.md#nsd-service-facts) cover named conditions and explicit condition IDs. Normative verification of CDC/LN rules and FC catalogs remains separate. The [typed SV sample exchange](docs/STANDARDS_AND_VERIFICATION.md#sv-typed-sample-exchange-and-integer-scaling) covers all 14 Rust sample-layout types, all seven pinned publisher field constructors, and explicit integer scaling. Edition-specific mappings remain under R5.3.

<a id="server-model-work"></a>

## R3 — Server behavior and live engineering

R3.1–R3.2 software acceptance on Windows and Linux is recorded in the
[control lifecycle evidence](docs/STANDARDS_AND_VERIFICATION.md#shared-callerowned-control-lifecycle-evidence).

R3.3 software acceptance covers [model and DataSet dependency migration](docs/STANDARDS_AND_VERIFICATION.md#model-and-dataset-dependency-migration-r33),
including retained BRCB records, journal identity and atomic refusal.

## R4 — Independent IED workflows

- [ ] **R4.5 · Device** Repeat the [SGCB software acceptance cases](docs/STANDARDS_AND_VERIFICATION.md#sgcb-software-acceptance) on independent physical IEDs. Record edition, ownership and expiry, SE rollback, selected access and readback after lost Confirm/Activate replies.
- [ ] **R4.7 · Verify / Source** Review normative Status derivation under R0.5. The [installed Windows and Linux Status matrix](docs/STANDARDS_AND_VERIFICATION.md#installed-mms-status-peer-matrix) verifies the localDetail wire bytes and unused bits across handler replacement, refusal, rollback and removal.

## R5 — Multicast, routed sessions, protection and time

- [ ] **R5.1–R5.3 · Device** Measure both L2 directions with physical IEDs, VLAN and NIC offload across sample profiles under load. Compare against the [software timing and loss cases](docs/STANDARDS_AND_VERIFICATION.md#goose-and-sv-software-timing-and-loss).
- [ ] **R5.1–R5.3 · Source** Verify edition-specific timing and validity boundaries. Extend specialized control, sample and Quality attributes once their source mappings are confirmed.
- [ ] **R5.4 · Source** Review the 16-byte-IV GMAC profiles and the [management and tunnel wire layouts](docs/STANDARDS_AND_VERIFICATION.md#authenticated-v2-management-and-ethernet-tunnel) against the target edition.
- [ ] **R5.5–R5.8 · Code / Source / Verify** Select production IEC 62351 profiles from lawful sources and implement selected Part 6 protection with independent vectors. For the reviewed engineering exports, captures, application logging and protocol diagnostics see [diagnostic formatting](docs/STANDARDS_AND_VERIFICATION.md#diagnostic-formatting).
- [ ] **R5.9 · Device accuracy** Qualify absolute clock accuracy against independent industrial time servers and a calibrated UTC reference. [Physical STM32 and pinned loopback results](docs/STANDARDS_AND_VERIFICATION.md#sntp-public-peer-comparison) cover v3/v4, controlled endpoint loss, delay and recovery.
- [ ] **R5.10 · Source** Map cases to documented IEC publisher editions and verify their acceptance and rejection criteria against [IEC PAS 61850-90-28](https://webstore.iec.ch/en/publication/105892).
- [ ] **R5.11 · Source** Verify the [SCL-derived routed membership profile](docs/USER_GUIDE.md#fixed-capacity-group-key-provider) and its key lifecycle against the target editions of SCL and IEC 62351-9. [IEC 62351-9](https://webstore.iec.ch/en/publication/66864).
- [ ] **R5.12 · Source** Review the [SCL object role profile](docs/USER_GUIDE.md#scl-object-roles-for-mms-reads-and-writes) against IEC PAS 61850-90-19:2026 and IEC 62351-8. [IEC PAS 61850-90-19](https://webstore.iec.ch/en/publication/90330).

## R6 — Public interfaces, caller memory and resource budgets

- [ ] **R6.1, R6.1.1, R6.1.4 · Verify · P0** Measure physical SV transmit and receive timing under mixed MMS load. [Hosted SV identity, counters and revision checks](docs/STANDARDS_AND_VERIFICATION.md#sv-identity-and-counters-under-mms-load).
- [ ] **R6.1.2–R6.1.3, R6.1.7 · Source / Verify · P0** Confirm edition-specific multicast annotations and mappings under R0.5. Verify physical source ownership and value/Quality/time across reconfiguration with independent devices and captures, including absence of implicit writes or replay. For tested profiles see the [hosted RCB schemas and C edition selection](docs/STANDARDS_AND_VERIFICATION.md#hosted-rcb-schema-comparison), [process Quality and UTC](docs/STANDARDS_AND_VERIFICATION.md#process-quality-and-utc-time-after-model-publication), [native report replay](docs/STANDARDS_AND_VERIFICATION.md#native-buffered-reports-across-two-model-revisions) and [multicast comparisons](docs/STANDARDS_AND_VERIFICATION.md#functional-coverage).
- [ ] **R6.2–R6.3 · macOS** Qualify a distributable ARM64 SDK. CI tests installed bindings and relocation. The first binary distribution targets Linux x64 only.
- [ ] **R6.4 · Physical IED** Measure target memory and worst-case service and recovery latency under mixed load, link saturation and physical disconnects.

<a id="caller-owned-runtime"></a>

### Caller-owned runtime (R6.6)

- [ ] **R6.6.7–R6.6.8 · Device** Verify the four control models, CF/CO metadata, command value, origin, time, check bits and diagnostics across independent physical IEDs. Verify that device-side work has drained before replacing the model. See [versioned SG/SE metadata snapshots](docs/USER_GUIDE.md#multi-value-sgse-metadata-snapshots) for the client capture and refresh profile.
- [ ] **R6.6.9 · Device** Accept reverse-file recovery and final ACK/cancel ordering with independent physical peers. Test storage recovery after reset or power loss for the supported deployment profiles. See [hosted download publication](docs/STANDARDS_AND_VERIFICATION.md#hosted-download-publication).
- [ ] **R6.6.12 · Source adapter / Device** Verify deployed certificate rollover and routing, independent durability of the deployed guard and continuity of the clock supplied by the target runtime. The supervised hosted client clock checks its domain and time floor across process restarts and preserves the absolute deadline. The guarded SQLite profile rejects a rolled-back local checkpoint and ticket database, including replay during a later handoff of the same epoch. Planned hosted restarts support a single-use SQLite handoff after loading the retained entries and their original IDs from a bounded checkpoint file. The mounted-journal profile invalidates checkpoints on reinstallation using a fresh OS-generated epoch. Hosted reconnect tests cover refusal after source/epoch changes, regressing store positions and clock rollback following a stale admission attempt. The hosted server adapter binds each request to the live MMS owner and receiving TLS stream and checks the current journal epoch and access policy on every lookup. See the [TLS-bound journal adapter](docs/USER_GUIDE.md#tls-bound-journal-evidence). Verify positive filtered EntryID and dense recovery with an independent evidence-capable IED, and checkpoint persistence and recovery on the target device. Normative review remains in R0.5.
- [ ] **R6.7 · Verify** Accept OS/RTOS/device adapters under DMA, interrupt, clock, memory and pressure limits. Inject reset with unacknowledged IED TCP data on hardware and declare supported targets.

## R7 — Conformance and release

- [ ] **R7.1 · Verify** Freeze DUT/PICS/MICS/PIXIT/TICS and accept claimed profiles with two independent lineages and applicable physical IEDs.
- [ ] **R7.2 · Release** At the final release SHA, repeat [SDK reproduction](docs/STANDARDS_AND_VERIFICATION.md#native-sdk-package-reproducibility), [installed consumers](docs/STANDARDS_AND_VERIFICATION.md#installed-native-sdk-consumers), [license and dependency inventory](docs/STANDARDS_AND_VERIFICATION.md#native-sdk-license-and-dependency-inventory) and [generated artifact reproduction](docs/STANDARDS_AND_VERIFICATION.md#generated-release-artifacts) in Windows and Linux CI. Verify the tagged release notes, CI identity, published checksums and signed attestations against that candidate.
- [ ] **R7.3–R7.4 · Release** Establish signing custody and protected tags, attestations and private vulnerability reporting. Rehearse publication, download and withdrawal/recovery in the protected release environment. Confirm the live immutable tag, release and asset IDs and served bytes against the candidate receipts. [Local download identity verification](docs/DEVELOPMENT.md#downloaded-candidate-identity).
- [ ] **R7.5 · Verify** Review final claims, exclusions, docs and dependencies at the exact candidate revision using the [release procedure](docs/DEVELOPMENT.md#release-procedure).

## Research — IEC 61850 extensions

- [ ] **Source / Verify** Track the [IEC TC 57 draft listed by BSI](https://standardsdevelopment.bsigroup.com/projects/2026-02608). Study a separate direct mapping of IEC 61850-7-2 ACSI client/server services to ASN.1 Direct Message Specification (DMS) over WebSocket using JER. BSI's public scope also lists DER. Verify its role and requirements against a lawfully obtained Committee Draft and confirm schema provenance and reuse rights before prototyping. Preserve compatibility with the existing IEC 61850-8-1 MMS mapping. Keep this research outside the current upstream parity and release criteria.
- [ ] **Verify** Evaluate Read, DataSet services and reporting, including Quality (`q`), timestamps (`t`) and integer range and precision. Verify authorization and reconnect behavior for associations, subscriptions and in-flight operations. Compare latency, throughput, bytes on the wire, CPU and memory with MMS under equivalent workloads. Derive the wire schema from the draft's ASN.1 definitions and keep application engineering configuration separate.
- [ ] **Source / Verify** Track the IEC 61850-7-4 Ed. 3 modular model work and related 7-xxx drafts. Compare the [authored module composition profile](docs/STANDARDS_AND_VERIFICATION.md#independently-versioned-nsd-modules) with official modular LN and CDC namespaces once the relevant editions, artifacts and reuse rights are confirmed. [Digital Substation overview](https://www.digitalsubstation.com/ru/article/iec-61850-7-xxx-cdv-modular-model-documents-2026-en) · [BSI 7-40 project](https://standardsdevelopment.bsigroup.com/projects/2025-02875).

## Deferred external acceptance

- [ ] **R1.3 · External software verification** Run the [writable-peer acceptance probe](docs/STANDARDS_AND_VERIFICATION.md#selected-write-shape-evidence) on one independent MMS server. Require a successful Write by DataSet name to two branches of one member, ordered readback and an unchanged sibling. Record server revision and results on Windows and Linux.
- [ ] **R2.5 · Verify / Source** Use authorized schemas and authentic vendor exports with two independent engineering tools. Obtain a 2007C5 vendor export and verify chained ExtRef/array selection from an independently configured station. The [pinned MHAI array publisher](docs/STANDARDS_AND_VERIFICATION.md#indexed-mhai-publisher-columns) covers all five upstream columns with an authored subscriber, live MMS directory admission and a Read by DataSet name. The [vendor extension reimport](docs/STANDARDS_AND_VERIFICATION.md#vendor-extensions-across-browser-exports) covers OpenSCD and Meinberg for all 18 accepted ABB CIDs. Verify the remaining independent vendor-tool profiles. Local edit preservation and refusal diagnostics cover the complete pinned ABB directory across Edition 1, 2007B and 2007B4. Browser import/export behavior on malformed and quota-boundary inputs is [recorded for both plugins](docs/STANDARDS_AND_VERIFICATION.md#browser-import-boundaries). Local import, edit and Rust/C generation now cover exact byte quotas and refusal on the two CID exports. The [generated Rust and C consumers](docs/STANDARDS_AND_VERIFICATION.md#exchange-with-external-cid-exports) cover the ABB REF630 and FUHUA deadband CID exports on Windows and Linux.
- [ ] **R2.6 · Source / Verify** The [paired OpenSCD station and Meinberg IID exchange](docs/STANDARDS_AND_VERIFICATION.md#paired-openscd-and-meinberg-station-exchange) covers both originating plugins reopening the merged station for the authored profile. Repeat with independent vendor SCT/ICT lineages and authentic station data. Apply the remaining [authored exchange acceptance cases](crates/openiec61850-scl/tests/engineering_exchange.rs) to independent SCT/ICT outputs under R2.5. Evaluate edition selection and diagnostics with an authorized versioned OCL rule bundle. [Engineering test report](https://www.digitalsubstation.com/es/article/ochnyj-etap-ispytanij-mek-61850-scd-iid?lang=ru) · [IEC TS 61850-6-3](https://webstore.iec.ch/en/publication/79695).
- [ ] **R5.4 · Independent software** Execute [both GSE directory commands](docs/STANDARDS_AND_VERIFICATION.md#gse-directory-command-exchange) on another supplier's responding publisher. Record its version, configured directory and correlated replies for member offsets, references and refusals.
- [ ] **R5.4 · Device** Measure physical NOR endurance and worst-case latency across device variants at the supported key limit. See [64-key journal recovery](docs/STANDARDS_AND_VERIFICATION.md#full-capacity-journal-recovery).
- [ ] **R5.4 · Deployment** Qualify production trust-anchor distribution, fleet recovery and vault key custody. Verify independent revision durability and writer fencing on two independent hosts during replacement of both ledger files on shared storage, including already-open handles. Qualify deployment-specific nonce backends and their resource limits. See [hosted CA replacement](docs/STANDARDS_AND_VERIFICATION.md#pairwise-root-replacement-and-fleet-re-enrollment), [dual-ledger restore](docs/USER_GUIDE.md#recovery-of-both-group-key-ledgers) and [PostgreSQL failover](docs/STANDARDS_AND_VERIFICATION.md#hosted-nonce-storage).
