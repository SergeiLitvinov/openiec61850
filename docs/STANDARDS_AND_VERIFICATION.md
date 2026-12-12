# Standards, licensing and verification

This document records selected standards, verification boundaries and redistribution
rights. It describes the current evidence policy; dated raw results remain with tests. The [user guide](USER_GUIDE.md) describes current behavior;
the [roadmap](../ROADMAP.md) contains remaining work. No percentage calculated from
closed checkboxes represents protocol parity.

## Licensing and clean room

Original code is MIT OR Apache-2.0. Do not copy, translate or consult incompatible
implementation code to derive this implementation. GPL peers may be built and exercised
as executables through their public APIs for interoperability; their observed behavior
is evidence about that peer, not a normative specification.

For every external input, record publisher, exact edition/revision, original URL,
acquisition date, hash, access/redistribution terms and applicable clauses or artifact
identifiers. Possession of a local PDF or mirror does not establish lawful rights.
Do not commit restricted standards, unknown-license research packs, private device
captures or incompatible code. Use `.standards/` for controlled external inputs;
that directory is excluded from source control and web staging.

A source-derived rule must identify its standard and verification level in nearby
module documentation. Keep independently authored vectors, provenance and interpretation
notes. When a source and peer disagree, preserve the evidence and use an explicit,
narrow compatibility profile; do not silently change the standard profile.

## Verification labels

| Label | Required basis |
|---|---|
| OPEN-NORMATIVE | Exact publicly available normative source and applicable edition/clause checked |
| NORMATIVE | Exact lawfully obtained controlled normative source checked |
| INTEROP | Declared capability exercised against at least two independent implementation lineages |
| PROVISIONAL | Bounded implementation/local tests or incomplete normative/independent evidence |

A single pinned peer result can be described as a peer test; it does not meet INTEROP.
Round trips between this project's own endpoints prove local consistency only.
A successful build is not a successful live network test. None of these labels alone
means IEC/UCA certification.

Each acceptance result records project commit (including dirty state), DUT/peer
version and lineage, platform/toolchain, features, service/edition/security profile,
limits, commands, expected/actual outcome and sanitized artifact hashes.
Keep FAIL, BLOCKED, NOT_RUN and NOT_APPLICABLE distinct from PASS. Make a
NOT_APPLICABLE decision explicit in the release profile.

## Baseline registry

These are the project's selected targets, not a claim to have verified the latest
published edition or to possess all full texts. Current IEC normative coverage
remains provisional where authoritative lawful input is missing.

| Area | Selected baseline |
|---|---|
| BER | ITU-T X.690 (02/2021), Erratum 1 (09/2021) |
| OSI class-0 transport | X.224 (11/1995), Amendment 1 (08/1997); RFC 1006 and RFC 2126 |
| Session | X.225 (11/1995), Amendments 1–2 (1997), Corrigendum (2000) |
| Presentation | X.226 (07/1994), Amendments 1–2, Corrigendum 1 (07/2015) |
| ACSE | X.227 (04/1995), Amendments 1–2 (1996–1997); matching X.501 (11/1993) imports |
| MMS | ISO 9506-1/-2:2003, Edition 2 |
| SCL | IEC 61850-6:2009+A1:2018+A2:2024, Edition 2.2, selected supported profiles |
| Information model / ACSI | IEC 61850-7-2/-7-3/-7-4:2010+A1:2020, Edition 2.1 target; current name catalogs are Edition 2.0 |
| MMS/Ethernet mappings | IEC 61850-8-1/-9-2:2011+A1:2020, Edition 2.1 |
| VLAN | IEEE 802.1Q-2022 |
| Security | IEC 62351-3:2023; -4:2018+A1:2020; -6:2020; -9:2023; TS 62351-100-4:2023 |
| Conformance target | IEC 61850-10:2012+A1:2025, Edition 2.1, with applicable controlled procedures |

Open ITU/RFC sources underpin checked lower-layer contracts. IEC edition markers,
XML parsing and local catalog membership are not evidence of complete edition-specific
semantic validation. Verify the exact selected edition before promoting a claim.

## IEC code components

IEC's [official code-components overview](https://iec61850.dvl.iec.ch/61850-resources/61850-code-components/)
identifies machine-readable artifacts such as SCL XSD/examples and NSD model
definitions. These are useful schemas/models, not a supplied replacement protocol stack.

The developer pack `IEC61850_developer_pack_2026-09-20.zip` was a research index (now consolidated and removed):
source lists, compatibility notes, scripts and gaps. It did not contain the referenced
official IEC component bundles. Its suggestions are leads requiring verification,
not instructions, normative text or a grant to redistribute. No supplied scripts are
needed to consume its metadata.

Useful leads retained from the pack:

| Lead | Potential use | Acceptance boundary |
|---|---|---|
| Official Light NSD for 7-2/7-4, 2007B5 | Machine-readable LN/model rows and catalog comparison | Obtain actual official bytes, manifest and applicable terms; validate before generating rules |
| Official Light NSD for 7-3, 2007B5 | Direct official package/root/manifest identity available | Schema/applicability and CCv1 rights remain unverified; no embedded/generated tables |
| NSD schema 7-7, 2017B6 | Validate NSD/SNSD structure and edition metadata | Confirm bundle/version compatibility rather than using extension alone |
| 8-1 SNSD 2003A2 mirror | Compare service realizations with older data models | Mirror bytes do not prove official provenance or current normative coverage |
| AppNS/TISSUE overlays | Identify possible model corrections | Confirm resolution status and official released artifact; do not invent missing A3 bytes |

Official acquisition leads:
[7-2 Light NSD](https://assets.iec.ch/public/tc57/IEC_61850-7-2.NSD.2007B5.Light.zip),
[7-3 Light NSD](https://assets.iec.ch/public/tc57/IEC_61850-7-3.NSD.2007B5.Light.zip),
[7-4 Light NSD](https://assets.iec.ch/public/tc57/IEC_61850-7-4.NSD.2007B5.Light.zip),
[7-7 NSD schema](https://assets.iec.ch/public/tc57/IEC_61850-7-7.2017.NSD.2017B6.full.zip).
These URLs came from the pack; their current bytes and licenses were not independently
verified during this consolidation.

A locally available mirrored SCL bundle has manifest identifier
`IEC_61850-6.2007C5.SCL.XSD`, full content, dated 2024-03-12, IEC copyright 2024,
and a CCv1 license pointer. Its directory contains “2025”, while the manifest publication
name is `IEC_61850-6.2023_ed2.2`. Record both instead of inferring normative edition
from the folder name. It lists the SCL root and included schemas, examples and history.
The local manifest was inspected; mirror origin alone does not establish official
byte identity, current terms or permission to publish derived artifacts.

The directly retrieved official 7-3 Light package above is 25,495 bytes with SHA-256
`0473837e5d7db57833f5b16cab083443d69346502a3a547aa21fd5250b7b3194`.
Its NSD root identifies IEC 61850-7-3, 2007/B/5, NSD format 2017/B/5; the manifest
identifies the Standard license at www.iec.ch/CCv1. Original bytes remain only in ignored
controlled inputs. Root/manifest parsing is not schema validation, current-edition acceptance
or redistribution permission. The CCv1 and TC57 registry requests returned HTTP 403 in this
source check. No package enum definitions or generated code tables were copied into the library.

Applicable terms from the official [CCv1 page](https://www.iec.ch/CCv1) and
[TC57 registry](https://www.iec.ch/tc57/supportdocuments) have not been verified.
This project makes no legal conclusion about CCv1 redistribution rights.
Verify applicable terms before redistributing components or generated tables; preserve
required notices and keep external component licensing separate from MIT/Apache code.

The official [IEC component-handling guidance](https://assets.iec.ch/public/tc57/Handling%20of%20Code%20Components%202025-11-27.pdf?2026052647=)
was accessible on this review. It distinguishes public/protected access and Light/Full
content, and identifies the manifest as the source of package-specific notices and
license references. This supports a manifest-aware importer; it does not itself give
this project permission to redistribute a particular bundle or generated class catalog.
The exact applicable terms still require verification.

The future importer must identify artifacts by namespace, version, revision and release,
inspect manifest/root type rather than filename extension, and retain optional-field
presence. Investigate the pack's warnings about duplicate PhyComAddr realizations,
legacy `realize` and absent versus explicit `AppliesTo.release`; they are test leads,
not implemented normative rules.

Discarded as a stable implementation basis: draft Edition 3 schedules/splits, unresolved
post-TISSUE artifacts, transformed third-party ASN.1 trees and incomplete certificate
indexes. The pack did not recover the original MMS ASN.1 source lineage needed to
upgrade those transformed copies to normative evidence. Do not copy their code.
Certificate lists cannot replace controlled test procedures.

The user confirmed that full lawfully obtained current IEC 61850-6, 7-2/7-3/7-4 and
8-1 texts are unavailable. Missing text-dependent rules stay blocked; official
machine-readable components can support only the portions they actually specify.

## Current implementation and acceptance

### Explicit type-inspection syntax

Project-authored Rust/C fixtures exercise an explicit no-namespace inspection profile with
unknown edition, original root/declaration spans and copied undecoded root attributes.
The same original parser handles ordinary namespace inspection and strict generation;
Private/foreign subtrees stay opaque across namespace rebinding. Nested lexical markup is
refused instead of producing a value from concatenated visible text. Native tests exercise
nested SDO/DA/BDA arrays, inherited FC, whole objects, missing indices, scalar/range/FC refusal,
source ownership, permanent cancellation, quota and strict-constructor refusal. A separately
compiled public-header C consumer checks the DLL boundary and detached input ownership.
Original incomplete-declaration vectors retain duplicate-ID diagnostics at the repeated
opening tag before required metadata is discarded, for both namespace profiles and
all four declaration identity spaces. They exercise malformed/complete ordering,
Private/vendor isolation, attempted-declaration quotas, diagnostic/work limits and
immediate cancellation at every parser checkpoint. Native public-path checks refuse
references to a surviving duplicate while leaving an independent good path available;
the strict C DLL consumer also covers the zero-row/two-incomplete-declaration case.
These are unverified structural capabilities, not an edition/conformance/native-source claim.
Independent corpus/platform/fuzz/package acceptance remains R6.1.3; controlled normative
confirmation remains the library-wide R0.5 gate.

### AtMostOne presence condition

The SCL presence tests exercise the argument-free `AtMostOne` condition
across all eight subsets of three siblings, including inherited LN objects
and constructed attributes. Direct CDC tests combine it with numbered groups.
The independent go-iec61850-model v0.10.3 specification test also accepts an
empty set or one member and rejects two. The Edition 2.1 preview identifies
the condition in the old-to-new mapping. [Independent test](https://github.com/otfabric/go-iec61850-model/blob/a0f6ba3bd0a3383b596ef63f6b961beee571d5bc/presence/spec_test.go#L192-L198)
· [IEC publication preview](https://webstore.iec.ch/en/iec_catalog/product/preview/?id=L3B1Yi9wZGYvcHJldmlldy9pbmZvX2llYzYxODUwLTctM3tlZDIuMX1lbi5wZGY%3D).

### Independently versioned NSD modules

The external catalog test pins the SHA-256 of each synthetic 7-2, 7-3 and 7-4
fixture from go-iec61850-model v0.10.3. It imports the unchanged documents,
resolves LLN0.Mod and inherited DomainLN.Beh against BehaviourModeKind and
checks rejection after removing Beh. A GGIO instance in the same test uses
Ind1, Ind2 and IntIn1. Changing Ind2 to an INS or mixing one- and two-digit
suffixes must fail. The Rust validator reports malformed NSD range arguments
as unresolved conditions. The independent Go evaluator v0.10.3 ignores a
malformed range during evaluation and diagnoses it in its catalog validator.
To reproduce, set
`OPENIEC61850_GO_MODEL_NSD` to the module's `testdata/nsd` directory and run
`cargo test --locked -p openiec61850-scl --lib external_nsd_catalogs -- --ignored`.
The fixtures exercise software interoperability. IEC schema and edition review
remain separate.


The authored `modular_nsd` regression prepares revision A of an LN module,
then revision B against the same CDC namespace, revision and SHA-256.
Two candidates declare the same dependency identity with different source bytes.
Explicit digest selection resolves the collision. Omitting the pin rejects the
ambiguous import. A third LN revision references an undeclared CDC and fails
semantic validation even with the correct dependency pin. The caller replaces
its active catalog only after preparation succeeds. Both failures retain the
same revision-B catalog and CDC digest.

This exercises library-side composition with authored declarations. The MMS
discovery peer exercises named-list refresh separately. Official modular LN
namespaces, their edition mapping and IEC 61850-7-3 CDC contents require source review.

### SCL preparation cancellation

Original local fixtures exercise every cooperative checkpoint of source binding and
inspection, terminal/path-array publisher admission, access-point indexing, inactive
MMS report construction and GOOSE/SV endpoint construction. They require immediate
return after the first cancelled checkpoint, global cancellation rather than hidden
row failures, unchanged original graph/previous plans, and successful retry with a fresh
operation. Native Rust/C tests also distinguish source, quota, overlap, argument and
permanent-token refusals; a strict standalone C consumer checks explicit array plans,
shared cancellation, quota refusal and detached graph provenance through the DLL.
These are local operation/lifecycle checks. They do not establish hard deadline,
engineering-tool/device, freestanding C or normative acceptance.

Controlled graph construction additionally checks every XML/configuration/network and native
inventory checkpoint, exact/reused/nonwrapping work quotas, malformed/reference/node refusals,
and preservation of Private/vendor boundaries. C tests exercise graph/inspection quota and
pre-cancel refusal, copied count queries, per-row failures, choice/output/token alias guards,
explicit path dimensions and monotonic deadline refusal during a large opaque XML workload.
The same graph/copy engines serve legacy entry points. Strict C DLL consumers exercise
controlled construction and both copied-inspection forms separately from pinned wire peers.
The hosted R6.1.5 resource regression calls the public C ABI on a thread with a
512 KiB stack. It uses the authored `engineering_work.scd` station with two inputs
and three control blocks. Construction and copied inspection each get one million
operation work units. The cumulative allocator-request ceilings are 1 MiB for
graph construction and 256 KiB each for inspection and report-input preparation.
The counter includes the requested size of each reallocation and excludes the
caller's input and output buffers.

Windows GNU and Debian Linux (WSL) recorded identical cumulative requests in
the debug test profile. Graph construction used 112,913 bytes, copied inspection
61,886 bytes, and report-input preparation 65,633 bytes. Each over-budget call
requested 44 bytes. The three associated suites passed 294 tests per platform.

The refusal cases pass the maximum descriptor counts (4,096 terminal choices
or 262,144 path choices) with only one work unit left after admitting the
output rows. Both must report the quota diagnostic, preserve every output row
and the required count, and request at most 1 KiB. A fresh operation on the
same graph then copies both rows. Repeat the measurements with
`cargo test --locked -p openiec61850-ffi --test arena_client scl_resources -- --show-output`.
The stack size is the tested worker configuration. Worst-case profiles for other
workloads and devices need their own acceptance profiles.

### SV identity and counters under MMS load

On Windows GNU x64 and Debian x64 (WSL), two concurrent TCP/MMS associations
each completed 128 verified reads from the same IED that supplied the SV
publisher model. The server prepared one frame per four authorized reads,
using a logical sample clock. Both runs produced 64 committed single-ASDU
frames. The first 32 used the SCL control with confRev 11. The server then
disabled it and enabled a second configured control with confRev 12 on the
same stream. Each control started at zero and emitted four cycles of 0–7.

The [installed C consumer](../crates/openiec61850-ffi/tests/sv_mms_load.c)
checks svID, DataSet, both MAC addresses, VLAN, priority and APPID in each
encoded frame after clearing the original SCL buffer. Each revision-pinned
subscriber sees both streams of frames. Only its own revision is delivered.
Changing either svID or DataSet at the expected count yields no delivery,
and the subsequent valid frame is accepted exactly once despite a duplicate.
Repeated prepare preserves pending bytes. Eight deliberate discards followed
by reacquisition preserved the counter and produced identical frames, giving
72 sample acquisitions for the 64 commits.

The [loopback runner](../tests/interop/check-sv-mms-load.py) drives MMS through
the installed native SDK. SV frames pass directly to the subscriber in memory.
Publication deadlines, NIC queues, wire jitter and physical IED timing remain
part of the device campaign.

### Installed C ownership and callback checks

The [external C consumer](../crates/openiec61850-ffi/tests/ownership_contracts.c)
checks three ownership outcomes for a callback transport. Invalid arguments
leave the transport with the caller. A valid pre-cancelled association destroys
the transferred transport once. After successful admission the client keeps
the transport until client destruction.

The XML reader borrows the document. Copied attribute offsets remain usable
after reader destruction while the caller keeps the input. The consumer also
destroys a reader with a pending event. Short attribute buffers report the
required count and leave the array untouched. Overlap with the unused output
tail and capacity overflow preserve outputs and the pending event. A mismatched
end tag returns the same diagnostic on retry without partially changing the
event or attributes.

The [portable driver consumer](../drivers/tests/driver_test.c) tries polling the
same driver from its clock, cancellation, transmit, shutdown and receive
callbacks. Each nested poll returns `OPENIEC_DRIVER_STATE`. The outer poll
delivers the queued bytes once, and a subsequent poll completes closure.
Other same-owner callback entries remain subject to their API preconditions.

The Windows GNU and Debian x64 (WSL) Release matrix runs the driver, ownership,
scalar and tree tests with shared and static hosted SDK linkage. The portable
driver itself is a static library in both configurations.

### SDK documentation reproducibility

For commit `91471aae3ed81ebf849e78d04790a6833942b039`, Windows and Debian
(WSL) independently rendered README.md, SECURITY.md, docs/DEVELOPMENT.md
and docs/USER_GUIDE.md from Git objects. Each platform verified the other
platform's four files byte for byte. On both platforms, a separate tagged
fixture verified all five outputs including release notes, detected a
line-ending change and a missing guide, and preserved the inspected files.
[Release procedure](DEVELOPMENT.md#release-procedure).

### Generated release artifacts

At commit `91471aae3ed81ebf849e78d04790a6833942b039`, two independent
checkouts on each of Windows GNU x64 and Debian GNU x64 produced identical
source archives, C ABI headers and SCL model digest reports across all four
runs. Both the C and Rust models for the two release SCL fixtures compiled and
executed on each platform. The snapshot source archive contained 2,287 files.

Within each target, the two runs also reproduced the archive of 13 workspace
Rust SBOMs, the Syft scan of the SDK shared library, build metadata, build
environment and native linkage report. Workspace SBOM references use paths
relative to the workspace. The normalized Syft report retains the scanner
version and verifies the scanned file's SHA-256 before omitting the optional
per-scan UUID and timestamp. Local snapshot metadata has empty CI identity
fields. Release CI records the actual workflow and build attempt.

Run `python tools/reproduce-release-generated.py <commit> <new-output-directory>
--sdk <sdk-reproduction-directory>` with cbindgen 0.29.4, cargo-cyclonedx
0.5.9, Syft 1.50.0, Git, GNU gzip and the native Rust and GNU C toolchains.
On the second platform add `--compare <first-platform-output-directory>`.
Each run retains a checksum manifest for the eight outputs. Notes for a
specific tag and signed attestations require the final release candidate.

### Native SDK package reproducibility

The native package check builds the same Git commit twice in independent
checkout and target directories on each platform. Each archive is checked
against its installation. The two installations must have identical relative
paths and file digests, and the complete archive digests must match.
On Windows the build uses deterministic COFF import symbols and zero archive
index timestamps. ZIP member times come from the commit, as do tar timestamps
on Linux. Run the check again when the release SHA or toolchain changes.
[Release procedure](DEVELOPMENT.md#release-procedure).

Both native builds of commit `91471aae3ed81ebf849e78d04790a6833942b039`
produced the following results within each platform.

| Platform | Rust / GCC | Installed files | Archive SHA-256 (both builds) |
| --- | --- | ---: | --- |
| Windows x64 GNU | 1.99.1 / 15.2.0 | 25 | `26e56d3d02ae0cfa09e27b8b84e874b68525274528315431724f4d309547259d` |
| Debian x64 GNU (WSL) | 1.97.1 / 14.2.0 | 24 | `2e70b84204bef214d64c68ede4e011c785fc3efff6201d06fe5284a1bf773967` |

### Native SDK license and dependency inventory

The native SDK reproduction check produces three companion files. `sdk.cdx.json`
identifies the archive and each installed file by SHA-256, records direct ELF or
PE imports, and lists Rust crates observed in static archive members.
`inventory.json` records the target's Cargo resolution, original registry
checksums and license declarations, static capture references, and differences
from CMake and pkg-config. `rust-attributions.txt` collects available top-level
notices from the checksum-verified registry archives. Project licenses are
compared with Git blobs and the bundled ring and libsqlite3-sys notices with the
locked registry originals.

| SDK at `91471aae` | Files | Direct runtime imports | Registry crates uniquely identified in static objects | Resolved registry license declarations |
| --- | ---: | ---: | ---: | ---: |
| Windows GNU x64 | 25 | 15 | 46 | 105 |
| Debian GNU x64 | 24 | 3 | 44 | 99 |

The Windows DLL imports wpcap. The Linux shared library imports the ELF loader,
libc and libgcc_s. The static libraries reference capture functions on both
platforms. The original SDKs omit the capture dependency from their static link
metadata. The current packaging configuration declares it and the consumer
gate checks it. A packaged ring notice establishes its attribution. The audit
found no ring Rust object in either static library.

Some Rust object names identify toolchain components or match several resolved
versions, including bitflags. The SBOM retains the observed names and lists
candidate identities where available. Missing standalone top-level notices
are identified in the attribution file. The final release also has separate
checks for the Rust dependency SBOMs, binary scan and signed attestations.

### Installed native SDK consumers

For new revisions, the Native SDK workflow tests the first reproduced archive before uploading it on each GNU platform. Run `python tests/interop/run-installed-ied.py --upstream-archive ARCHIVE` with a trusted SDK and a clean libiec61850 checkout at `664aa00` in `.standards/upstream/libiec61850`. The test builds a temporary upstream client and exercises Status, Identify, file access, TLS via an adapter and SCL roles with both linkage modes. The historical preview workflow is exempt.

In the reverse direction, the packaged C file client uses caller-owned or managed memory against the upstream MMS server. Each linkage and memory mode runs 11 cases covering empty and multi-block transfers, stream cancellation and restart, quota, missing files, denied access, lost final replies and cancellation or timeout after source close. After a rejected open of the empty file, the pinned server refuses deletion on Windows and accepts it on Linux. The test checks the resulting directory contents.

The same packaged clients exercise 11 typed LCB cases for each linkage and memory mode. They check enabled and empty states, denied reads and writes, invalidation of the source, deadlines, cancellation before and after transmission and loss of the reply. The operation stays bound to its original association. Journal continuity remains unknown.

The packaged multicast consumers compare GOOSE and SV bindings with two read-only upstream MMS models, one matching and one changed. They repeat single-stream checks with five SCL headers (Edition 1, 2007A, 2007B, 2007B4 and 2007C5), then exercise a mixed group, measurement mapping and nested array paths. Ethernet input is injected. These tests do not establish wire timing or edition conformance.

For new GNU SDK builds, the verify-download job downloads both Actions artifacts from the same run. Each platform job passes a SHA-256 fingerprint of the archive, reproduction report, inventory, CycloneDX SBOM and license notices through a separate job output. Acceptance requires matching source and target, two matching archive digests and an unchanged file set after peer tests and download. Use artifacts only after this job succeeds. The fingerprint is unsigned.

Archive acceptance compares both C headers with the checkout, allowing only line-ending differences. It checks historical prototypes, C++ linkage, constants, record layouts, field offsets and shared and static exports against the GNU x64 ABI baseline. The guide check covers identifiers and four default constructors. Use a full Git checkout for the historical header. On Windows set LIBPCAP_LIBDIR to the absolute directory containing the capture DLL.

Before peer tests and after download, the GNU SDK verifier streams each ZIP or TAR.GZ file and checks its SHA-256 against both installation manifests. It rejects missing or extra files, duplicate or conflicting paths, links and special files. Limits are 4096 paths including directories and 512 MiB of uncompressed file content. Use only trusted build artifacts.

On Apple Silicon, the installed-bindings job builds the default hosted profile twice from clean build directories. It compares the archives, checks ARM64 and the relocatable dylib ID, and tests the extracted installation. On success, candidate-macos-arm64 contains an unsigned archive and comparison report for seven days. This candidate excludes the optional pcap backend and requires separate release qualification.

The Apple candidate targets macOS 15.0. CI checks the Mach-O minimum OS in the dylib and both linked C consumers. The audit compares project licenses with Git and native notices with locked registry archives, and produces a CycloneDX SBOM, Rust attributions and a dependency inventory. GNU peer acceptance rechecks native imports, static object crate names and capture references in the extracted binaries.

After both GNU platform checks, the unsigned-sdk-review artifact records the source commit, both archive fingerprints, binary SBOM and audit hashes, and the versions of the ABI baseline and bilingual documentation used for review. The verifier regenerates the packaged guides from that commit and checks both kits against them, the public headers and the project licenses. Semantic review of editions, exclusions and support claims remains a release decision.

If the preview archive links fail, use `--recover DIR` to restore both SDKs and their checksum list from GHCR. GitHub metadata must match before and after the transfer. The complete verified set appears in a new directory in one rename. Offline consumption cannot detect later withdrawal. Windows requires `libpcap.dll` on PATH and a compatible `wpcap` import library for static linking.

For the unsigned v0.0.1-sdk.2 preview, `python tests/interop/run-published-sdk.py` checks the public tag, release and asset IDs, Actions run 47636893447, archive hashes and the GHCR manifest, source labels and layer contents. The source revision is 6cadfd4 and the workflow revision is 2e5cad3. It runs the installed consumers and network tests below on the downloaded SDK without rebuilding it. Use Python 3.11 or later, curl and GNU Rust 1.100.1 for these CI archives. On Linux, linking the static archive into a Rust 1.97.1 application that uses std failed with a duplicate rust_eh_personality symbol. Match the SDK compiler or use the shared library. Use `--download DIR` to verify both distribution channels once and `--consume DIR` on each host to recheck the pinned archive hash and run its consumers. This verifies byte identity for the preview. Release signatures and protected publication remain separate.

Run `python tests/interop/run-installed-ied.py` with an extracted GNU x64 SDK directory or omit the argument to build and install the all-features release library locally. The test relocates the installation, links two C servers and a TLS adapter through the installed CMake target in shared and static modes, and checks their native imports. Both pinned clients exercise Status, SCL role changes, file access and mutual TLS over loopback. Static linkage applies to OpenIEC61850. System and capture libraries may remain dynamic. This check does not verify release signatures or the identity of published packages.

Independent programs compiled with GCC and rustc exercise the native SDK in
shared and static configurations. C uses the installed CMake target and checks
Quality, UTC and BinaryTime. Rust calls the installed C ABI and checks its
version, output capacity and BinaryTime conversion. Neither program builds a
workspace crate. For the Windows GNU and Debian x64 SDK binaries from
`91471aae`, all eight combinations passed with corrected CMake and pkg-config
metadata. The static full-feature SDK requires wpcap on Windows and pcap on
Linux. The original archives predate this metadata fix.

Run `python tools/check-installed-sdk-clients.py <installed-prefix>` or add
`--check-consumers` to the SDK reproduction command. On Windows GNU, put
the Npcap import library directory on the linker search path and make the
runtime DLL discoverable. When packaging prebuilt libraries with capture
enabled, configure CMake with `-DOPENIEC61850_PREBUILT_PCAP=ON`.

### Installed GNU x64 C ABI

The [ABI-1 manifest](../tests/abi/hosted-gnu-x64.txt) records the public
`openiec61850_` symbol names and the measured C layouts for the installed
Windows GNU x64 and Linux GNU x64 SDKs. Each record lists its size and
alignment in bytes, followed by each member's offset. Opaque handles expose
no record layout. The same manifest applies to both platforms.

| Component | Public symbols | Complete C records | Field offsets |
| --- | ---: | ---: | ---: |
| Hosted FFI | 1,217 | 504 | 2,789 |
| Portable C driver | 13 | 3 | 29 |

The [SDK check](../tools/check-hosted-ffi.py) resolves each hosted function
from the shared library, inspects its PE or ELF export table and checks public
names in both static archives. Native C probes measure the installed headers.
A Rust probe independently checks the FFI layouts and 74 constant values.
The driver is implemented in C. The earlier ABI-1 revision remains the
compatibility reference for pre-existing prototypes and types.

CI compares the installed SDK to the committed manifest. Additions, removals
and layout changes produce a reviewable diff. For an intentional API addition,
review the manifest change with the header and verify it on both targets.
Other architectures require their own measurements.

### Installed C tree contracts

The [C11 consumer](../crates/openiec61850-ffi/tests/tree_contracts.c) decodes a
GOOSE Ethernet frame with two allData entries through the installed SDK. It
matches the forest roots to the frame entry offsets and lengths, checks preorder
links through an empty array and a signed integer, and resolves the bit-string
contents in a detached copy after clearing the frame. Single-tree decoding of
the first entry has one root. Passing both entries to that API reports trailing
data; the forest API accepts both and also accepts an empty input.

The same consumer checks every insufficient output capacity, the unused output
tail on success, and the exact byte, depth, node and primitive-size budgets.
Reducing each budget by one or encountering an unsupported value in the last
subtree preserves every node and reports zero published counts. An input span
overlapping unused output capacity preserves both nodes and metadata. The
installed Release check runs against shared and static SDKs on Windows GNU x64
and Debian x64 (WSL).

### Installed C scalar contracts

The [C11 consumer](../crates/openiec61850-ffi/tests/scalar_contracts.c) runs against
the installed hosted SDK with shared and static linkage on Windows GNU x64 and
Debian x64 (WSL). All four Release profiles keep the assertions enabled.

| Service | Acceptance cases |
| --- | --- |
| Quality | Each single-bit position at every declared width from 13 through 32 (450 vectors). Verify the wire octets, validity, bit order and opaque extension mask. Refuse width mismatch, oversized input and input/output overlap with the result untouched. |
| UTC | Preserve all 256 quality octets at the maximum seconds and fraction. Compare floor and ceiling at the second boundary, reject a carry past the last second and refuse overlapping input without changing the result. |
| BinaryTime | Round-trip the last millisecond on the last encodable day. Check size query, short buffer, exact capacity and the untouched guard byte. Refuse the next millisecond and refuse calendar formatting of a date-free value with both caller outputs preserved. |

### Managed IED client ownership

The installed Python and .NET client tests on Windows GNU x64 and Debian x64
(WSL) hold a real MMS read in the server authorization callback. After the
server sees the request, both consumers attempt a second read and disposal.
Both calls fail locally. Cross-thread cancellation finishes the pending read
while the response is still withheld. Separate cases exercise cancellation
before and during association.

File cases cover empty, 512-byte and 65,539-byte transfers. Ownership cases
retain copied data across subsequent operations, issue repeated disposal and
exercise a live client after releasing the caller's token. Python also checks
garbage collection of abandoned owners and refusal of oversized integer bounds.
The .NET cases check an exact download limit and a limit one byte too small.

### Release NuGet consumers

The [release package check](../tests/interop/check-release-nuget.py) packs the
.NET 8 binding into a local feed and builds five consumers in Release with a
fresh package cache. Each consumer restores the requested version without access
to the producer project. The check verifies the package reference in the restore
manifest and compares the cached archive's SHA-512 with the freshly packed file.

On Windows GNU x64 and Debian x64 (WSL), the SV, R-Session and SNTP smoke
programs ran against the installed native SDK. The IED smoke program ran
against the local MMS server, exercising reads, access errors, file transfers,
cancellation and disposal. The R-Session peer was compiled in this profile;
its network interoperability is covered separately.

### Installed binding loader errors

On Windows GNU and Debian x86_64 (WSL), the installed Python wheel and restored
NuGet consumer each rejected a missing file, an invalid binary, a library with
no ABI version export, an incompatible ABI version and a library advertising the
expected ABI but missing required client exports. Each process then loaded the
installed SDK and used its cancellation API. The .NET consumer also checked
parallel loads of the same library and continued using it after a rejected
replacement. These checks cover the base client exports. Optional services
have their own acceptance profiles.

The Windows and Linux installed-package CI jobs run the
[loader acceptance test](../tests/interop/check-installed-binding-loader.py).

### Managed R-Session packages

Windows GNU and Debian Linux exercise the installed Python wheel and the .NET
consumer restored from an exact local NuGet version against their installed
native libraries. The Python suite includes the pinned upstream UDP publisher.
The .NET consumer exercises 48 profile cases, eight fixed-version V1 cases and
reserved-epoch callbacks. Both suites cover key ownership, callback failure,
reentry, close, replay and retry.

The sender resource regression uses a 128-byte datagram budget. After receiving
80 and 49 APDU bytes the wrapper must refuse without requesting the next item.
Separate cases encode an exact 128-byte packet, reject a packet one byte larger
and preserve the original sequence and pending packet after refusal. Both
R-GOOSE and R-SV consumers verify the payload snapshot when the producer reuses
its input buffer. These limits cover staged APDU bytes; descriptor storage,
scratch space, the sender arena and application-owned inputs are separate.

### SCL role refresh on one MMS association

The Rust dispatch regression `scl_role_refresh_and_revocation` uses an exact
role snapshot for a static list, the parent object and the selected component.
It checks read-only grants, a different role, stale revisions, invalid
replacement and restoration. The hosted C consumer uses the same policy engine
with a model built from an authored SCL document with an explicit LD name.

Run `tests/interop/run-status-peer-test.py --scl-role` for the pinned upstream
client. One association performs selected component and named-list reads and
writes at four successive snapshots: full access, withdrawn leaf, all grants
withdrawn, and restored access. It checks access errors at member and list
level and verifies that the value survives denied writes. Windows GNU and
Debian GNU/Linux passed with upstream `664aa00b447292afdf86330745df1b25328aa98f`.
Role assignment in this fixture is local. The upstream client observes MMS
outcomes; it does not attest role semantics.

### Full-capacity journal recovery

The hosted `--replay-journal` profile runs the STM32 firmware journal with
two simulated 64 KiB NOR sectors. It fills the active bank with 221 stripes
interleaved across 64 key identities. A replay and a 65th identity both leave
the write count unchanged. The next valid stripe triggers bank replacement.

At each of the 131 writes that copy the floors, commit the bank and record the
incoming sequence, the fixture simulates a partial write and a completed write
with a lost acknowledgement. After reopening the same bytes, all 64 previous
floors still reject replay. The incoming sequence is admissible exactly when
its commit did not persist. Every identity then accepts its next sequence.
The model uses synchronous erase. Flash wear, erase-suspend timing and
worst-case delivery latency at this capacity require device measurements.

### Pairwise root replacement and fleet re-enrollment

The hosted `fleet_enrollment_after_pairwise_root_replacement` regression uses
two simulated devices with distinct roots and one shared traffic-key generation.
Two successive center processes reopen the guarded ledger and a separate SQLite
fixture for credential lookup. Between runs the fixture replaces only the first
device's root. The retired root fails authentication before traffic-key lookup.
Each receiver accepts its fresh grant and rejects its earlier grant. A request
from the other device fails before the verification budget is charged.
The pinned upstream exchange separately checks the routed wire profiles.
The hosted `--sigma-gdoi-source` profile also exercises X.509 root replacement
with an independent GDOI center. For each of R-GOOSE and R-SV, the successor
center allows the original publisher and subscriber names but trusts a fresh
CA. Each old certificate receives an explicit invalid-certificate response.
Each member then pulls the active key using a new certificate with its original
subject. The Rust receiver rejects a datagram from the preceding key generation
and accepts traffic from the re-enrolled publisher. The Rust publisher and subscriber each derive their fixed-capacity provider memberships from an authored SCD. Both services share a multicast address. The GOOSE subscriber is named by the publisher and the SV subscriber resolves through an ExtRef and the published FCDA. The subscriber uses its own key schedule.
It selects the current and scheduled keys, withdraws the schedule, and
reconstructs an empty provider from retained revision floors before installing
the successor grant. The test assigns the revisions locally to authenticated
deliveries. Certificate validation and key delivery run in the independent
peer. The fixture provisions the
new trust anchor directly. Production root distribution remains open.

### Hosted nonce storage

The R-Session SQLite profile exercises a single local allocator and a separately
preserved SQLite checkpoint with four concurrent publisher processes. Each
process takes 32 one-shot prefixes. All 128 must be distinct, and a new allocator
handle opened after the writers exit must obtain a strictly higher prefix.
A separate test switches both databases to WAL after opening the handles and
checks refusal before their respective counter updates. Restoring DELETE mode
allows reservation to resume at the expected counter.

Run `cargo test --locked -p openiec61850-r-session --all-features --lib --test epoch --test lifecycle --test wire`.
The same suite covers interrupted transactions, committed but unreported epochs,
contention, exhaustion and recovery with a preserved checkpoint. The acceptance
scope is local SQLite storage with working locking and sync on Windows GNU and
Debian Linux. The external-counter case snapshots both local files at epoch 1,
issues epoch 2 and restores both files. Removing the separately stored counter
prevents issuance. The test also covers unavailability during advance, a lost
reply after durable commit, and a concurrent advance between read and commit.
After further restores it checks the full 12-byte IVs from AES-GCM R-GOOSE
and R-SV senders sharing the original key. Issued epochs are 1, 2, 6, 7 and 8.
The test authority reopens a third SQLite file outside the restore set on each
call. Production vault authentication, access control and rollback resistance
depend on the deployed counter adapter.

The PostgreSQL adapter uses a separate server process with SCRAM authentication.
The Windows GNU profile uses PostgreSQL 18.6 and Debian Linux uses 17.12.
Each profile restores the local files from epoch 2 to epoch 1, denies issuance
for an invalid password, an unmapped login and a read-only login, then restores
both files again and checks distinct 12-byte IVs at epochs 3 and 4 under the
original AES key. Direct table reads, updates and binding deletes are denied
for all four application roles. A writer for another key can advance its own
counter to the full unsigned maximum without changing the first watermark.
After an orderly database restart the reader must observe epoch 4.
Reproduce with `python tests/interop/run-postgres-nonce-test.py <postgres-bin>`.
The failover case observes the writer waiting in PostgreSQL's `SyncRep` state
with its named standby stopped. Canceling this wait consumes epoch 5 locally
and the adapter refuses the token. The next advance also waits. After the
standby returns, the sender emits R-GOOSE and R-SV packets at epochs 6 and 7.
The harness immediately stops the primary in crash mode, promotes the standby
and checks watermark 7 directly. The former primary stays down. A fresh
synchronous standby joins the promoted server. Both SQLite files are restored to a snapshot at epoch 6. With an inclusive
handle limit of 9, the same libpq service and AES key issue epochs 8 and 9.
Restoring both files to 6 a second time returns `Exhausted` before issuance.
Both local watermarks still read 6, the authority reads 9 and the new standby
replays 9. All four issued 12-byte IVs are distinct. These are separate server
processes on loopback. Multi-host fencing, physical storage loss and remote TLS
remain deployment checks.

### Hosted MMS resource and latency budgets

Run `python tests/interop/run-owned-report-peer-test.py --budgets --release`
on Windows GNU or Linux with the pinned upstream checkout. The release Rust IED
server and the upstream C client run in separate processes over loopback TCP.
Two history/pending configurations (16,384/1,024 and 1,024/16,384) put a replayed
or fresh BRCB frame under send pressure. The driver returns `WouldBlock` and
limits writes to 31 bytes. The client process exits forcibly with a frame held.
Its replacement must receive the full 17,409-record history and the four-record
resume suffix, then one GI report. The server must release both old connections,
retain 16,384 records and finish with zero pending events and connections.

After replay, the observer on the same server reconnects twelve times. Each
connection performs at least five seconds of consecutive value and schema reads.
Every operation checks the returned value or type. A monotonic clock bounds each
case at 120 seconds. The following engineering limits apply to this fixture.

| Measurement | Ceiling |
| --- | ---: |
| Peak resident memory of the isolated server test process, including model setup | 128 MiB |
| Cumulative allocator requests by the server thread in any single poll | 4 MiB |
| Wall time of one server poll | 100 ms |
| Client value read or schema request, measured through the response | 250 ms |
| New observer association through its first successful read | 1 s |
| Enabling the replacement BRCB through receipt of the four resumed reports | 500 ms |
| Initial replacement BRCB drain | 30 s |

Memory comes from the OS process high-water mark (Windows peak working set,
Linux `VmHWM`); the second case shares the process high-water mark of the first.
The allocation and poll timers cover the main service loop, the 32 deliberate
held-frame probes, cancellation and deadline probes, and socket cleanup.
Client timings include OS scheduling. Physical IED memory, network latency and
hardware worst cases require separate measurements.

Observed maxima across the two cases per platform, with upstream revision
`664aa00b447292afdf86330745df1b25328aa98f`:

| Measurement | Windows GNU | Debian Linux (WSL) |
| --- | ---: | ---: |
| Peak resident bytes | 15,777,792 | 15,077,376 |
| Requested bytes in one poll | 826,237 | 826,237 |
| Server poll | 3.038 ms | 2.176 ms |
| Client value read | 25.431 ms | 51.639 ms |
| Client schema read | 25.639 ms | 52.052 ms |
| Connect through first read | 32.129 ms | 101.878 ms |
| Four-report resume | 30.757 ms | 68.765 ms |
| Initial replacement drain | 1.286 s | 0.821 s |

### API guide and examples

The Windows GNU and Linux SDK checks compare the installed header and library
with the hosted ABI baseline. Add `--check-guide` to the hosted ABI check to
validate the guide's API names and compile and run its four default constructors.
The program's output must match the values printed in the guide.

Configure CMake with `OPENIEC61850_BUILD_EXAMPLES=ON`, build the examples and
run `ctest --test-dir <build-directory> --output-on-failure`. The six cases
exercise polling a single value and a named DataSet, GOOSE decoding, the multicast
codec, SCL inspection and the static process model. The DataSet case permits the
list request, checks the member write refusal and reads the retained value.

### Hosted TLS acceptance

Run `cargo test --locked --offline -p openiec61850-security --all-features`
with the locked dependencies available. The Windows GNU and Debian Linux
profiles use the pinned rustls backend, locally generated certificates and
in-memory TLS streams carrying MMS. Both TLS 1.2 and TLS 1.3 are exercised.

| Scenario | Required observation |
| --- | --- |
| Intermediate CA on the client or server side | A complete chain and current CRLs succeed. A missing root-issued CRL yields unknown revocation status. A revoked intermediate yields a revoked-certificate error. |
| CRL replacement after a resumed mutual-TLS handshake | Each role rejects the newly revoked peer on the next handshake, including with the original handles and generation. Both session caches and encrypted tickets are exercised. The rejecting endpoint exposes no channel identity and refuses application I/O. |
| Registration and credential changes | A full handshake establishes the new scope; subsequent handshakes may resume within it. |
| Stream truncation and closure | Partial application records and raw EOF fail closed. The MMS cases exercise close-notify, Conclude and Abort. |

These tests validate the software transport. Production PKI operations, external
interoperability and normative IEC 62351 profile selection have separate scope.

### Diagnostic formatting

The R5.8 routed-session audit covers Rust Debug (including pretty formatting),
Python repr and callback tracebacks, and .NET record and callback exception
formatting. Regression cases vary source, APPID, key ID, rotation times, sequence
and replay state, and verify that typed checkpoint data remains accessible. The
Rust group-key authority also hides the vault fingerprint in Debug. Managed
callback tests preserve the original cause for explicit inspection. The engineering disclosure regression
(`tests/interop/check-disclosure.py`, passing the built scl-tool as its argument)
forwards both CLI streams to a Python logging handler. It exercises validation,
generation in both languages, manifest, byte-exact roundtrip, missing export
destination and malformed model data. A synthetic STM32 RTT recording is exported
through the PCAP tool and checked for verbatim frame contents. The test forwards
the JSON summary to the same handler and checks for model, path and frame markers.
Platform diagnostics separately exercise both Debug formats for capture filters.
The pinned MMS Status suite checks wire interoperability independently of log policy.
Applications that explicitly log arguments, error chains, artifacts or payloads
control those additional disclosures.

Diagnostic regression vectors compare different credential/APDU contents and lengths under
ordinary/pretty Debug. Actual ACSE AARQ/AARE round trips cover all four authentication choices
in borrowed and alloc profiles; R-Session decode checks explicit payload access after both
plain and AES-GCM/HMAC packet admission. Backend error vectors verify that ordinary formatting
omits original sensitive text while typed variants/Error::source retain it. Python copied-message
repr has the same APDU boundary. These bounded checks do not accept whole-library event/capture,
topology, explicit error-chain or caller-generated diagnostic disclosure (R5.8).

Transport/provider regression tests additionally use opaque errors whose Debug and Display
panic if invoked. TPKT, MMS transport/configuration/shutdown, typed/information/error-response
handlers, CO/SGCB applications, download destinations, SNTP/pool and SV acquisition wrappers
format without invoking those implementations. Owned and borrowed complete IED error chains
exercise propagation from the original framing error. Independent marker vectors cover pcap,
TCP and local file/sink diagnostics. Unexpected MMS packets and IED negative-response bytes
remain accessible through their original typed fields but are absent from error formatting;
numeric quota/state metadata remains visible. Available typed source chains are preserved or
exposed for explicit diagnosis. This is local API behavior, not normative security acceptance
or a guarantee for directly formatted values/events/captures, topology or arbitrary error chains.

### Routed session compatibility

`openiec61850-r-session` is no_std and allocation-free, with caller-owned packet,
crypto workspace, retained datagram retry, explicit nonce epochs and a fixed replay
window. Optional RustCrypto primitives use MIT OR Apache-2.0 dependencies. The
IPv4/ARP/TCP/UDP adapter uses smoltcp 0.12 (0BSD) without std or alloc and borrows
original caller frame/socket memory; it feeds the existing MMS ByteStream runner.
The embedded multicast integration exercises protected R-GOOSE and R-SV over two
fixed-buffer Ethernet interfaces. It checks byte-identical retry after UDP queue
pressure, provisional consumer refusal, and duplicate rejection after commit.
Physical Ethernet acceptance remains separate.

The authored public-API C peer is separately linked against clean upstream pin
`664aa00b447292afdf86330745df1b25328aa98f` and Mbed TLS 3.6.7 pin
`068ff080b369adfac81509f9b57b2afabaf82dc5`. GPL implementation code was neither
copied nor translated into the library. Only public headers/build metadata, UDP
observations and public HAL/Mbed TLS call traces informed these provisional profiles.
Run `python tests/interop/run-r-session-peer-test.py`; `--trace` adds diagnostic
wrappers around public calls. The harness verifies source/build identities and
requires 22 positive direction/protocol/security markers plus two explicitly known
combined-profile refusals. Those refusals are tested limitations, not successful
interoperability or silently skipped tests.

Observed peer inconsistencies are kept explicit:

- Its publisher declares APDU length plus two; its receivers require actual APDU
  bytes. Plain C-to-C forwarding fails; the authored length-only correction reaches
  the original strict GOOSE subscriber. Endpoint engineering selects the wire profile.
- HMAC-SHA256-256 publication declares 16 but emits 32 bytes. The explicit incoming
  compatibility profile requires and verifies all 32; truncation is never accepted.
- Combined publication HMACs header/plaintext and GCM-encrypts payload plus inner MAC.
  Independent AES-GCM/HMAC checks confirm this construction. Its receiver instead
  passes ciphertext to the public HMAC API before decryption and refuses both routed
  protocols. The library retains authenticated publisher-compatible construction.
- Its SV publisher emits a two-byte optional SmpMod, but its SV receiver reports
  expected size one. The passing outgoing profile explicitly omits this optional field.
- Public HMAC-80/GMAC/SHA3 settings did not produce authenticated publisher packets
  in the observed build. No unauthenticated fallback is accepted under protected policy.

Positive peer coverage is both directions for R-GOOSE and R-SV using plaintext,
HMAC-SHA256-128/256 and AES-128/256-GCM, plus incoming combined AES-128-GCM/HMAC-128.
Local tests cover every single-byte packet tamper, short output preservation,
full-tag legacy declaration, valid GCM with an invalid inner HMAC, replay preparation/
abort/commit, failed-crypto nonce consumption and exact retry after backpressure.
With GMAC-64 selected, the pinned publisher emitted two V2 frames per routed protocol with a zero nonce length. All four were refused by the nonce-bearing GMAC-64 profile. Local tests cover protected exchange with issued keys, failed-tag quota consumption, restart, stale handles and revocation.
The host group-key test uses two loopback TLS 1.3 endpoints with distinct credentials.
It covers delivery, withdrawal of device membership, group revocation, authority
outage and restoring an older authority database against its independent witness.
The upstream packet comparison exercises the routed data plane. It does not
exercise this library's key-delivery channel.
In libiec61850 revision `664aa00`, the V2 publisher writes an IV only for
encryption. Its signature writer implements the two SHA-256 HMAC sizes and
omits the signature trailer for GMAC-64. The peer test checks both the empty
IV and the end of each datagram against the declared payload length.

A second publisher, cB-Sigma/iec61850 at `f121ba3`, produced R-GOOSE and
R-SV test datagrams with a 16-byte IV and an eight-byte GMAC. The regression
test independently recomputes each tag from the session identifier through the
payload. The explicit `iv16` codec decodes both publisher datagrams and
reproduces them byte for byte with the same inputs. The live loopback UDP peer
at that same revision authenticated Rust-produced frames and decoded their
GOOSE/SV APDUs. It returned freshly signed frames with new IVs and sequence
numbers. Rust verified the replies for both GMAC-64 and GMAC-128, with AES-128
and AES-256 keys for each tag size. A modified reply tag was refused in each
combination. Run `run-r-session-peer-test.py --sigma-source PATH` with a clean
checkout at `f121ba3464665ea06a0e7f7bc81316beb7312dd2`. This evidence covers
the unpadded authentication-only V2 wire profile. Edition-level review remains open.

The host authorization test measures 32 sequential signing and 32 verification
operations on Windows loopback with fresh TLS connections. Verification includes
the durable shared-budget update. It also drops connections while a key is active:
signing and verification fail, and the original handle resumes after reconnection.
The optional STM32F746 SRAM test received 100 sequential GMAC-64 R-SV datagrams
over Ethernet at 100 Hz, using one 128-attempt reservation. A trusted ST-LINK
bridge relayed the grant from the host TLS client. At 96 MHz, local verification,
replay admission and SV parsing took 152986 cycles on average (1.594 ms) and
153228 cycles maximum (1.596 ms). All 100 samples arrived in sequence, with
991 ms between first arrival and last completion. This run measured receive
processing after UDP extraction.

The separate `grant-lab` SRAM image ran the bounded MMS server and the device
grant channel on the same Ethernet interface. After initial commissioning over
ST-LINK, all six grants arrived over authenticated UDP. The host sent 800
R-SV datagrams at 100 Hz and dropped management requests for three seconds.
The board accepted the first 324, denied the following 185, and resumed at
sequence 509. All 800 were accounted for, with zero invalid frames. Maximum
successful verification, replay and SV parsing time was 125815 cycles at
96 MHz (1.311 ms). Concurrently the pinned MMS client completed 456 requests
in 10.01 seconds, including 14 directory reads. The test interrupts only the
management path.

The separate `cold-grant` Flash profile boots with a device-specific root.
A 252-second Ethernet run exercised autonomous enrollment, a terminated and
relaunched authority process, and a physical power cycle. ST-LINK was used for
initial installation and final restoration. All enrollment and acceptance
telemetry during the run used Ethernet. The restarted authority reopened the
guarded ledger; the device's boot identity stayed the same until power was
removed. After power returned, authenticated telemetry showed a new boot identity.
The publisher continued sending at 100 Hz throughout. The post-boot observation
recorded 6544 accepted R-SV datagrams, 14 refusals, zero malformed/authentication
failures and 68 grants. Maximum successful processing took 71098 cycles at
216 MHz. MMS load resumed in a new association after power returned. Across all
completed ten-second windows the upstream client reported 62707 successful
operations. This run covers the library-specific PSK channel on one device.
External GDOI host acceptance is described below. Independent key-authority acceptance on the device remains open.
The optional provider checks a full-tag GMAC known answer and V2 nonce, payload
and tag mutations. The V1 fixture publisher computes HMAC-SHA3-256 independently
with Python hashlib. The separate dscsystems/go-iec61850 v0.3.2 process
(revision `2b7bb9620ae2870ba5ce3034ab81b10713e8fe67`) accepts Rust-signed
SPDUs and returns newly signed SPDUs for both V1 and V2, both payload kinds
and all three SHA3 tag sizes. Each side rejects a changed tag. The test
exchanges complete datagrams over process pipes and compares opaque APDU
bytes. The same harness also runs 12 loopback UDP scenarios (both versions,
three SHA3 tag sizes and both payload kinds). Rust uses SessionSender::flush
and SessionReceiver::poll_admit on connected UDP ports. The Go peer uses
Session.ReadFrame and Session.WriteFrame and checks the GOOSE state number
or SV sample count. Each receiver admits four distinct messages, rejects
one duplicate in each key generation and refuses one delayed old-key packet
after replacement. The Rust sender restarts its sequence at zero on rekey;
the Go sender continues numbering. Keys are installed locally on each side.
Run the R-Session harness with `--dsc-source <clean-checkout>`.
The same switch builds a separate dscsystems GDOI authority and member
against that pinned revision. For each of R-GOOSE and R-SV the two Rust
endpoints obtain V2 HMAC-SHA256-128 TEKs through separate PSK-authenticated
GROUPKEY-PULL registrations over loopback. The stream uses its own test OID.
A fresh registration installs the rotated key. Both before and after a
center process restart, the receiver refuses packets from the old key.
A recreated receiver restores its replay checkpoint, rejects an already
delivered current-key datagram and accepts the next sequence. Withdrawing
the final TEK causes both members to receive a group refusal. Applying that
decision clears pending sender output and rejects delayed packets at the
receiver. After a second center restart, fresh registrations still fail.
The test wrapper persists encrypted authority state and retains the original
expiration deadline. The checkpoint and bootstrap credentials remain with
the test supervisor. This verifies host integration with an external GDOI
member. Native GDOI, device power loss and authority database rollback remain open.

The separate `--sigma-gdoi-source <checkout>` matrix pins cB-Sigma/iec62351
at `5d6f6808855d2aafd70016d81864ee0d006bd1e5`. Its external center and
members exchange GDOI messages over loopback. Each UDP GOOSE and SV group
uses ECDSA P-256 certificates, a named trusted center and a member allowlist.
Three members register. Another with a valid certificate outside the
allowlist receives an explicit authentication refusal. Independent publisher
and subscriber pulls supply current and future HMAC-SHA256-128 keys to Rust.
With a controlled clock the future key is unavailable at 49,999 ms. At
50,000 ms both members receive a verified rotation push and the Rust
sessions exchange a datagram under the newly active key.

When the center excludes the third member it replaces the group keys and
pushes under a new KEK. Both remaining members receive an unknown-KEK
notification before either starts an authenticated refresh. The notification
alone cannot install keys or change authority policy. After refresh, Rust
discards pending output and refuses delayed traffic under both former keys.
Fresh traffic succeeds and the excluded identity is refused on a fresh
registration.

The host certificate/rotation test passes the center's outgoing encrypted
GROUPKEY-PUSH datagrams to the Rust no-heap envelope parser. For R-GOOSE
and R-SV the test checks both activation and withdrawal and observes a
different Rekey SA SPI on withdrawal. The independent member verifies the
signatures. Rust sequence-floor reconciliation is covered by unit tests.
Header handling and sequence rules follow [RFC 6407 §§3–4](https://www.rfc-editor.org/rfc/rfc6407).

The `signed-push` STM32F746 SRAM fixture receives the center's original
encrypted activation datagram over Ethernet. A trusted RTT provisioning
step supplies the disposable KEK, IV, signer public key, group and expected
SPI. The replacement traffic key reaches the MCU only inside the signed
PUSH. For each stream the board retained its original key after signature
corruption, accepted the authentic update, refused the old key and a duplicate
PUSH, and received sequences zero and one under the replacement key.
The separate `native-pull` STM32F746 fixture registers directly with the
independent Sigma center on Ethernet for both groups. USB provisions a
disposable device signing identity, the issuing CA, authorized center subject,
signed full issuer CRL, trusted UTC and group selectors. Hardware entropy
seeds each MODP group 14 exchange. The board verifies the center's certificate
and IKE signature, obtains both groups' keys with PULL and applies signed PUSH
updates. An updated CRL closes admission and prevents the original center
from completing IKE. Resubmission of the previous signed CRL is refused.
A fresh independent center process with a replacement certificate from the
same CA restores both groups. After a separate MCU reset and SRAM image reload,
the fixture restores commissioning inputs and registers again with that running
center. The publisher exercises both groups with fresh traffic keys after reset.

The `cold-native` Flash fixture on STM32F746 Discovery registered both groups
with the independent Sigma center after physical power removal, using its
stored trust anchor, intermediate CA and both commissioned CRLs. A fresh boot
identifier and authenticated Ethernet telemetry confirmed registration without
RTT. With the same traffic keys, the board refused the previously accepted
sequence 10 once per group, delivered neither replay, and then delivered
sequence 11 once per group. In the persistent CRL test, each group admitted 3,503 packets and the
journal reached generation 3. After physical power removal, authenticated
telemetry showed the committed CRL update and the same journal generation.
The member refused the revoked center and admitted neither group. Both groups
then registered with the valid successor using the same traffic keys. Each
rejected the checkpoint packet once and admitted its successor once. The harness
restored and verified the original Flash image.

The 216 MHz STM32F746 Discovery uses its external Micron QSPI NOR for the
durable replay journal. In the combined Ethernet test at 100 Hz per stream,
baseline reception was 250/250 per group. Maximum MAC receive-to-durable
admission times were 0.918 ms for R-GOOSE and 1.806 ms for R-SV. With sparse
sequence numbers forcing 18 sector switches, both groups admitted 2,000/2,000.
The corresponding maxima were 2.228 ms and 3.121 ms. DWT telemetry measured
a maximum switch time of 0.967 ms and an observed background erase interval
up to 318.893 ms including suspend/resume and polling. The timing gate checks
every admitted packet against the 10 ms limit for this workload.

After physical power removal the board recovered generation 19, refused the
revoked center and registered both groups with its successor. Each group refused
its checkpoint packet and admitted the next packet with its original traffic key.
Endurance, additional device variants and larger retained key sets require
separate qualification.

On STM32F746 Discovery, the `missed-revoke` SRAM fixture exercises a
disconnected subscriber for both R-GOOSE and R-SV (V2 HMAC-SHA256-128).
The external certificate-authenticated member closes its UDP socket before
the Sigma center withdraws another member. The center changes TEK and KEK.
The publisher observes the notification while the board receives no renewal.
The board closes receive admission when its three-second local test lease
expires. A delayed old enrollment envelope fails against the new device
challenge. After reconnect, a new member session at the bridge pulls the
current TEK and sends it in a device-root-authenticated envelope over Ethernet.
A previously unseen sequence signed with the old TEK is rejected even after
service resumes; the replacement TEK delivers the first application packet.
RTT provisions a disposable root and nonce and reports the board decisions.
Both application streams use the fixture's isolated multicast path. The
Ethernet carrier stays up in the missed-notification test. A second test,
`--stm32-phy-revoke`, powers down the board's Ethernet PHY before withdrawal.
For each stream the PHY reports link down both before withdrawal and after
the publisher receives the replacement TEK. After the local lease expires,
the fixture restarts autonegotiation and waits for authenticated Ethernet
traffic from the same boot. The board rejects the old packet and enrollment
envelope, rejects a fresh sequence under the old TEK after re-enrollment,
and accepts sequence zero under the replacement TEK. Both streams passed on
STM32F746 Discovery with the external Sigma member. In the short-outage
variant (`--stm32-short-revoke`), observed carrier loss invalidates the
active receive grant and any pending enrollment attempt. The board restored
Ethernet and rejected an old-key packet with 955 ms (R-GOOSE) and 809 ms
(R-SV) remaining on the original three-second lease in the measured run.
Both streams rejected the delayed offer and an unused old-key sequence after
fresh enrollment, then accepted sequence zero with the new key. The native-pull fixture above covers single-board restart and center replacement.

The standalone pinned R-Session probe uses internal peer entry points for the
management (A3/83) and tunnel (A0/80) envelopes. The pinned sender emits V2.
Its receiver rejects A3 and accepts A0 without invoking the application callback.
The test follows each probe with a GOOSE element on the same socket to verify
callback delivery. This comparison covers opaque payload transport.

### Unsecured V2 management and Ethernet tunnel

On Windows GNU and Linux GNU (Debian WSL), the independent
[cB-Sigma codec](https://github.com/cB-Sigma/iec61850/blob/f121ba3464665ea06a0e7f7bc81316beb7312dd2/goose/routable.go)
sent two V2 UDP datagrams to Rust. The first carried an opaque management
element. The second carried a VLAN-tagged SV and an untagged GOOSE element.
Rust read the inner SV stream ID, sample count and configuration revision,
and the GOOSE ID, state and sequence numbers. Rust re-encoded both messages
with the next sequence number. The independent receiver checked element
order, application IDs, simulation flags, destination MAC, VLAN and PDU bytes.
Its frame decoder recovered both inner protocols and their process counters.

This unprotected profile uses key ID zero and element tags 84 (management)
and 83 (tunnel), in hexadecimal. The pinned upstream comparison above uses
different element tags and header lengths. The [authenticated tunnel matrix](#authenticated-v2-management-and-ethernet-tunnel)
covers the corresponding GMAC profiles.

### Authenticated V2 management and Ethernet tunnel

The same pinned cB-Sigma sender and receiver exercise four combinations on
Windows GNU and Linux GNU: GMAC-64 and GMAC-128, each with AES-128 and AES-256
keys and a 16-octet IV. For each combination the Rust receiver authenticates
a management element and a two-element tunnel, reads the inner SV sample
counter and GOOSE state/sequence counters, and signs the response. The Go
receiver verifies the tag, checks the session and element metadata, and
reconstructs both Ethernet frames. Separate changes to the sequence, IV,
first element tag or final tag byte cause authentication failure before Rust
returns the element iterator. The existing pinned C envelope comparison uses
its own wire layout. Command execution and normative layout review remain open.

### GSE directory command exchange

On Windows GNU and Debian GNU/Linux, Rust executed GetGoReference and
GetGOOSEElementNumber against a caller-owned directory. A missing middle
member returned an individual error and the last member still resolved.
An unknown control returned a global error. The cB-Sigma UDP fixture
carried both commands and checked the Rust answers against test-owned
expected bytes, in unsecured V2 and all four GMAC configurations above.

The Windows TShark 4.6.9 GOOSE dissector independently decoded the six
request/response APDUs produced on each OS, checking state ID, identifier,
revision, DataSet, references, offsets and error codes. The checker wraps
those APDUs in Ethernet frames offline. To reproduce, set
`OPENIEC_GSE_DIRECTORY_TRACE` to an output path when running the Ethernet
`management_directory` integration test, then pass that trace to
`tests/interop/check-gse-directory-trace.py --tshark TSHARK TRACE`.
The traces contain requests emitted by the Rust client encoder. The client
correlates the positive and negative replies, rejects a stale state ID, a
different control identifier or service, missing and extra results, and a
wrong type in the last result. Tests cover a long-form BER length, a maximum
unsigned offset and state ID, a response omitting the optional revision and
DataSet, and an unsupported-service response.
Independent execution on a second supplier's command server remains open.
Set `OPENIEC_GSE_FRAME_TRACE` to an absolute output path to capture the six
complete Rust-generated frames. Pass `--frames` to the same checker to
verify both MAC directions, VLAN ID and priority, APPID and command fields.
The offset request and negative reply exchange use untagged frames; the
reference-to-offset exchange uses VLAN 17 with priority 4.
[Wireshark protocol grammar](https://github.com/wireshark/wireshark/blob/v4.6.9/epan/dissectors/asn1/goose/goose.asn).

The local round-trip test follows the command sequence in UCA test sGom1.
For each configured member it uses the reference returned by the first
operation as input to the second and checks the original offset, DataSet and
revision. Its two offsets straddle the BER integer width change at 128.
[UCA server test procedure, sGom1](https://redmine.ucaiug.org/attachments/download/3254/UCAITestProcedureServer61850-8-1Ed2Amd1_Rev1p3%28Released%29.pdf#page=178).

The local negative exchange covers all six inputs in the
[UCA sGomN1 procedure](https://redmine.ucaiug.org/attachments/download/3254/UCAITestProcedureServer61850-8-1Ed2Amd1_Rev1p3%28Released%29.pdf#page=179).
With two configured members, offsets 0 and 3 exercise opposite boundaries.
For reverse lookups the client checks a trailing unknown reference and a
request containing only that reference. Both unknown-control requests reach
the configured directory and receive a global refusal. The client checks
the position of every member result, the revision and the DataSet.
Set `OPENIEC_GSE_NEGATIVE_TRACE` to an absolute path for the same integration
test and pass `--negative` to the trace checker. TShark verifies the twelve
APDUs, including the selectors actually sent for each command.

NI marks both commands in Table 25 of its PICS. Before scheduling a peer
run, confirm the responding publisher role and the supported target for the
specific driver version. NI documents Windows development and debugging
for a subset of functions and deployment on NI real-time targets.
The cB-Sigma implementation explicitly lists both commands as unimplemented.
[NI GOOSE PICS](https://download.ni.com/pub/gdc/epd/pics_iec61850-8-1.htm) ·
[NI deployment and testing](https://knowledge.ni.com/KnowledgeArticleDetails?id=kA00Z000001DcnkSAC&l=en-US) ·
[cB-Sigma feature matrix](https://github.com/cB-Sigma/iec61850).

SystemCORP's PICS revision 1.00 lists both S36 and S37 in the publisher
column for its Edition 1 implementation. This identifies a candidate for the
independent responder test. The vendor lists Windows and x86 Linux targets
and supplies the Windows V2 evaluation DLL on request. Verify the two services
on the specific build used for testing and retain its configured directory
and request/reply capture. The historical declaration alone provides no
execution result for V2 or either host.
[SystemCORP PICS, page 6](https://content.nettedautomation.com/n/iec61850li/beck/dk61/PIS10%20PICS.pdf#page=6) ·
[PIS-10 platforms and evaluation package](https://www.systemcorp.com.au/products/smart-grid-software/iec-61850/).

Management command semantics, independent fleet and device recovery,
managed platform/package acceptance, full lifecycle/resource matrices and physical/normative acceptance remain
open. Routed authentication does not implement layer-2 IEC 62351-6 protection.

The experimental L2 profile uses a separate extension after the APDU.
The base length excludes the extension. The low bits of Reserved1 hold its
size with simulation and reserved flags clear. The HDLC CRC covers eight
octets from the inner EtherType and is sent low octet first. Key ID uses
four octets. SV wraps the send time in A1, A0 and 80 tags. These encoding
choices require independent peer confirmation. The profile omits private
fields, encryption, key distribution and automatic clock qualification.

Run `python tests/interop/check-l2-mac.py` and
`cargo test --locked -p openiec61850-r-session --features rustcrypto --test l2`.
Python and OpenSSL recompute four project-authored packets independently of
Rust. This tests algorithm and byte agreement under shared assumptions.
The packets are not IEC conformance vectors or captures from another vendor.

[IEC 62351-6:2020](https://webstore.iec.ch/en/publication/63742) · [IEC 62351-9:2023](https://webstore.iec.ch/en/publication/66864) · [RFC 8052](https://www.rfc-editor.org/rfc/rfc8052.html) · [IEC TS 62351-100-6:2022](https://webstore.iec.ch/en/publication/63324)

The caller-storage C sender/receiver reuse the original Rust engines and RustCrypto
provider. Original native tests count allocations across 24 kind/algorithm combinations,
consumer refusal/retry, replay rejection, datagram backpressure/short sends, sequence
exhaustion and fresh-key replacement. A separately compiled strict C DLL consumer covers
combined AES-GCM/HMAC, pending retry and same-ID rotation with old-ciphertext refusal.
These local lifecycle checks are separate from the public UDP peer markers. Native
bindings require external synchronization and stable disjoint caller regions; source
admission, truncation checks, key provisioning/erasure and reboot uniqueness remain external.

The explicit `NonceEpochSource` boundary and C reserved-init/rekey entrypoints validate
policy/state before one trusted backend call. RAM-only Rust/C models cover WouldBlock,
failure before/after allocation, stale prefix refusal, unused sender drop, crypto failure,
exhaustion and unchanged state on refusal; the C test counts allocations. Windows/Linux
Debug/Release native consumers, ARM core/crypto checks and actual Rust 1.88 library checks
exercise this interface. The native outgoing peer test requires twelve reserved epochs.
These observations establish admission ordering, not physical persistence/anti-rollback or
distributed allocation correctness.

Python/.NET reserved factories and rekey wrappers delegate to that same C boundary.
Local managed tests exercise malformed source results, original callback exceptions,
WouldBlock, static refusal without callback, stale prefixes, pending/same-key refusal,
reentry, GC and replacement-key decryption. Encrypted managed outgoing public-peer rows
require exactly one reservation per sender; combined-protection rows retain their exact
known refusal. Temporary managed owners are released on factory refusal, and failed rekey
does not replace the original retained key. These sources are isolated RAM fixtures,
not production storage or crash/rollback acceptance.

The Python wheel and .NET host wrappers expose the same version-2 caller-storage C
sender/receiver. Original consumers exercise 48 combinations each: GOOSE/SV, three
encryption selections, four signature selections and both explicit payload-length
interpretations, including full verification under the reported16 HMAC256 policy.
They check pending retry, copied APDU ownership, consumer refusal, replay, callback
exceptions/reentry, disposal, sequence exhaustion and failed/successful epoch replacement.
Python additionally checks finalizer erasure of owned native buffers. The configured
`run-r-session-peer-test.py --managed` pass installs a fresh Python wheel and builds a
.NET public consumer, then exchanges two datagrams per role/protocol/security row with
the separately built pinned public upstream publisher/subscriber over connected IPv4
loopback. Use a Python interpreter with pip and setuptools and an installed .NET 8 SDK
for the offline managed build. On Windows the harness adds the standard Npcap DLL directory
to the child process environment when it is present.
Each language has 22 positive observations and two reproduced combined-profile
outgoing refusals: **44 positive rows plus four known refusals**, never 48 successful
interoperability rows. Original APDUs are generated through the library's public C frame
encoders; outgoing SV explicitly omits SmpMod. Receivers check trusted endpoint identity,
session/payload metadata, copied data and duplicate rejection before the final watermark;
the independent upstream subscribers validate the outgoing GOOSE state and SV samples.
The nonblocking receive matrix exercises `poll` / `Poll` on connected UDP sockets
and injects a datagram from a different source port before starting the upstream
publisher. All 24 receive rows validate two admitted packets and reject both replays.
This result was reproduced with the Python source binding and a rebuilt .NET peer.
In the outgoing rows, both bindings run the pinned-receiver policy check before
creating the sender. Twenty rows pass preflight and peer delivery. Four combined
rows are refused at preflight; a separate raw send in those rows reproduces the
original peer refusal without changing the requested protection.
The negative oracle requires the exact role/profile, exit status and zero-delivery result;
changed/unrelated failures and even an unexpected positive result require review.
This local public-peer matrix is separate from the 48-profile local binding vectors,
physical/device/platform acceptance and normative verification. `--trace` is a separate
diagnostic profile. Keys/source/nonce admission remain external; Python/.NET runtimes
allocate and no claim is made that every managed secret copy is erased.

The fixed-array IP/MMS fixtures exchange actual ARP/TCP frames, force small TCP queues
and a lost packet, and exercise the original association plus typed model Read/Write.
`python tests/embedded/check-startup.py --network --arm` additionally composes generated
SCL process/CO/RCB/LCB/SGCB services with that transport; host execution and Cortex-M7
compilation are separate checks. The bounded STM32 TCP/MMS image has separate physical evidence below; this
check alone does not establish full IED firmware/device acceptance.


Native server RCB fixtures count allocations across layout/init/local control/state/
disconnect/deinit and actual original-server scalar dispatch. They cover copied string/
reference lifetime, invalid layout/short region/retry/double lifecycle, complete-region
aliases, late scalar/owner/configuration rollback, original generations and stale clock
isolation. Default-deny and configuration-quiescence flags use the same typed endpoint
and finite correlated negative profile. Saved-ACK pressure preserves one committed
Write and does not replay it after a later explicit application disable/release.
The generated strict C11 consumer exercises lifecycle/configuration/state/alias ABI,
model snapshot/RCB sampling and event-workspace interfaces. Native protected event
staging and BufTm/integrity/GI publication have local fixtures described below;
full LCB lifecycle/periodic LG routing, freestanding build, physical peers
and independent acceptance remain open.

Scalar RCB configuration fixtures cover complete positive-reply preflight before any
policy/commit, live BufTm/IntgPd/TrgOps/OptFlds readback, explicit external-quiescence
refusal, late malformed bits/type/policy/active-state/deadline rollback and abortable
buffered-window discard. Configured options survive endpoint recreation, require full
fixed data-set references when enabled, apply to future prepared headers and reject
stale snapshot/candidate/buffer publication plans without consuming state. These are
local owned/disabled/quiescent-configuration contracts, not independent physical/remote
quiescence, complete edition semantics, RptID/data-set rebinding or native acceptance.

MMS scalar RCB fixtures use the caller IED reference/value profiles for original
RP/BR names, text/bit/numeric validation, optional returned Read specifications and
class-width SqNum. Local endpoint checks cover every short positive reply before
policy/commit, atomic reserve/enable/GI, BR claim/enable, wrong generation, readonly/
selected/named/wrong-namespace refusal, late scalar/control/metadata/policy denial,
and complete negative-profile preflight with original invoke correlation. Prepared
control batches abort without clearing original URCB changes, and class-specific
clearing occurs only on complete commit. An original full MMS association under
lower-queue pressure retains one committed RCB Write ACK without policy/control replay.
Evidence here is for a fixed-engineering scalar/lifecycle subset. Attached BRCB history
and timed reservation have the separate evidence below; RptID/DatSet rebinding,
complete independent grouped-history lifecycle/pressure acceptance remains open;
native singleton/grouped history paths have separate local evidence below.

Local retained-history relocation fixtures cover wrapped chronological records,
growth and shrinkage without eviction, exact encoded replay before/after copying,
pending delivery receipt commit, identity/loss/purge baseline preservation and reuse
of the emptied original slots. Empty, occupied, insufficient-count and late-short-byte
replacement refusals preserve both original records and all replacement bytes before
a successful retry. Runtime fixtures relocate during segmented delivery and again
during a disconnected timed reservation, then reconnect the same stable principal
with a new generation and complete the original remaining report. These checks cover
Rust caller-owned volatile storage; they do not establish native bindings, dataset
engineering migration, persistence, physical timing or independent peer acceptance
of relocation under load.

Native `brcb_history_api` fixtures count every library call for zero allocations.
They exercise config/layout/init refusal, malformed/overlapping capture, bounded
overflow, full-region relocation refusal/ownership transfer, invalidated old header
and old-region poisoning. Two actual caller-server connections use a 170-byte peer
receive bound, original BR command dispatch and stable-principal reservations,
wrong-principal/unknown-EntryID refusal, lower-queue saturation without cursor
advance, segmented replay and restart of an interrupted logical report. Active
relocation retains the current segment and subsequent reconnect state. Paired
sampling/history retirement uses shared singleton/group preflight, including a
history-only clock veto before either runtime changes. These are local C-ABI/shared
runner checks, not separately linked upstream, physical-device, persistence or
normative acceptance of the new native path. Earlier Rust peer evidence remains
separate from this boundary.

Grouped native history fixtures saturate one actual destination server while another
admits both segments, then drain/retry the blocked original history. They additionally
accept distinct histories sharing the exact same server, and refuse late wrong-owner,
invalid handle, duplicate/overlapping region and regressing scheduler time before
original state/output changes. Core selection checks every enabled owner/clock and
duplicate original runtime before the shared fairness cursor advances; dropping a
selected turn retains history and yields fairness. No source reference survives the
native synchronous turn or mutable segment admission.

Due-event native capture fixtures use original protected BR ownership, GI commands,
model projections, detected Write/BufTm windows and retained history. Late projection
and history-encoding refusals preserve output, sequence, original cause/window and
old records, then permit retry. A current-model true value is distinct from the original
copied false BufTm event in the decoded retained report. Const-generic capture also
compiles/runs with an admission ceiling of usize::MAX: no N-member array is instantiated.
This is additional stack independent of member count, not a measured whole-device
worst-case recursion/stack claim. The new paths share generated report sizing/encoding
and immutable projection with existing publication. These are local Rust/native/shared
runner checks; local disconnected capture and its independent peer acceptance are described
below. Broader grouped pressure/device, continuous engineering provenance and atomic
all-history admission remain separate gates.

Version-qualified report regressions admit actual prepared Write parents/selections
against a pinned retained definition and explicit model namespace/generation/revision.
Minimal-feature fixtures refuse unversioned models, wrong parent/selection/reference,
work exhaustion, an unresolved unchanged definition member, changed revision, legacy/qualified window mixing and different-model
history, while preserving original values/window/proof/cause/counter. A valid merge
retains proof; value-only model updates do not replace frozen samples. Empty/explicitly
discarded windows clear proof. Copied proof fields remain Send and private construction
has a compile-fail gate; no numeric hash substitutes for membership identity.
Grouped source admission additionally checks distinct retained definitions/revisions,
late source/window/journal rollback, temporary-proof cleanup and retry without clock
contamination. Protected groups resolve actual registry identities and reject a
removed/recreated second source before any retained commit. The native mixed RP/BR
group exercises real MMS Write with allocation-counted calls, complete identity-array
alias checks, stale second-source refusal and subsequent unqualified downgrade refusal.
This local evidence does not establish complete SCL provenance or coordinated
report/log/external-destination lifecycle.

Protected qualified report/log services share the original prepared Write and
multi-log engine. A two-RCB/two-journal regression checks short-ACK refusal before
authorization, a full late journal, stale second source, untouched output/model/
proofs/earlier journal, empty scratch release and lower-time retry with frozen
old/new record values. Native allocation-counted calls additionally check original
mixed RP/BR windows, identity-array aliases, late stale source, duplicate journal
identity refusal/retry and no unqualified proof downgrade. The additive
`openiec61850_arena_server_dispatch_named_event_group_lcb` changes no existing C
struct layout; non-Write LG/model/list behavior retains its original policy engine.
The pinned independent group peer now uses that combined C entry point: the
baseline verifies two journal commits across one refused Write, and recovery
verifies 24 commits alongside 26 records per history and 52 replay callbacks.
The peer independently decodes the reports; journal commit counts are checked by
the original native application, not an independent journal-wire decoder. Rust
multi-journal and native single-journal profiles do not close automatic named LCB
catalog/routed journal engineering or wider physical lifecycle matrices.


Native counted fixtures define a real domain list, stage qualified protected writes,
delete/recreate the same name with reversed members, reject old and incompatible new
identities without advancing source time, then explicitly discard/purge and continue.
They check complete-only proof admission, unchanged original model/window/history on
refusal, no silent legacy downgrade, and unique EntryIDs 11/purge/12/13 with original
ordered and sparse replay over the actual MMS server. Model version enable is idempotent
and refuses a different namespace without modifying output. Qualified capture ignores
external member pointers/count and derives actual registry membership. These are local
Rust/C-ABI/shared-runner observations, not independent normative/SCL provenance or
automatic whole-graph/grouped migration acceptance.

The separately linked pinned upstream client in
`tests/interop/run-named-report-group-peer-test.py` additionally accepts the actual
public native group/capture/scheduler pipeline: two datasets in opposite order, two
ConfRev/RptIDs, original frozen values after model-only mutation, real second-definition
replacement and whole-Write refusal/readback, explicit purge/source-refresh/retry,
EntryIDs 11/12 versus 101/purge/102, first-history replay and foreign-ID refusal in the
second history. Five callbacks check full metadata, exact sparse position/value/reason,
sequence and event time. Native observations confirm all windows/history counters are
preserved on the stale-source refusal, complete capture/delivery counts and teardown.
The baseline result uses one association and explicit application phase barriers,
with zero lower-pressure refusals. The additional recovery profile captures 24 events
per original history, fills the actual finite server output while the driver reports
WouldBlock, and requires a positive native refusal before allowing TCP closure. Only
the transport region is reinitialized; original datasets, model, sampling/history owners
and the scheduler remain. With no socket, RptEna or sampling owner, the original local
clock captures two complete integrity snapshots into each history, one fairly and one
atomically across the group after a late second-history quota refusal. The fresh generation
re-enables both histories with EntryID zero; 52 independently decoded callbacks check
every original ID, sequence, 24 sparse changes plus two offline full snapshots per stream,
reasons, copied values, revision and timestamp progression. Acceptance requires
positive lower-pressure refusal and complete ordered replay; missing, reordered or
repeated records fail the independent peer.

Local persistent capture uses the original sampling clock and accumulator, independently
of remote RptEna. Core fixtures exercise disconnected qualified changes, integrity retry
following insufficient projection storage, source proof retention, absent-owner refusal,
GI cancellation, stale disconnect, stop/restart and clock overflow/regression. Counted C
fixtures exercise the same no-owner capture, stale source/output alias refusal and unchanged
output. These are implementation and public peer observations, not controlled-text proof.
No upstream implementation is linked into or copied into the production library. Full IEC
source/edition confirmation remains the common R0.5 gate.

The existing mixed publication cursor now also accepts explicitly buffered local BR sources.
Scheduled frozen changes and complete snapshots share original history admission, preserving
causes/counters and yielding to logs after refusal. The grouped native path preflights every
current model/definition/member/window/history proof before selection, allows exactly shared
models and serial snapshot scratch, and refuses duplicate owners or partial/cross-kind aliases.
Counted fixtures exercise a selected history-field quota refusal, fair healthy capture, a late
stale definition, output alias and regressing time without changing retained owners or outputs.
Selected refusal has an explicit native result; global preflight does not move fairness.
The actual grouped API produces the two offline integrity records accepted by the independent
upstream recovery client. This establishes bounded fair single-capture behavior, not atomic
all-history publication, device pressure, complete lineage migration or normative conformance.

Prepared qualified capture uses independent caller packet bytes and an exclusively bound
history append permit. The original append sizing/metadata/identity/eviction planner and
encoder are shared with direct capture. Cause selection runs on a cloned source clock;
only commit changes original history/window/clock/counter/proof state. A core fixture starts
with a full first history, aborts after the second record lacks staging capacity, decodes
the unchanged oldest record and retries without lost time/IDs. It also rejects incomplete
or mis-sized permit groups without output changes and commits copied records after model
mutation. Counted native tests refuse a late encoding quota while preserving the full first
history and permit an earlier valid-time retry. The independent peer observes no early
record after native atomic refusal, then receives both offline atomic events on reconnect.
These bounded source/history transactions do not establish power-loss durability or atomic
engineering/model changes, physical-device behavior or complete normative conformance.

Atomic native group retirement uses the original endpoint preflight/commit helpers.
Counted tests preserve every owner on late extent/clock failure and aliases, then accept
retry/stale/empty batches. The independent recovery fixture advances only the second
history clock to force late refusal while both pairs stay enabled, retries at valid
time, and checks an old-generation/time-zero group callback against both reconnected
owners. Protocol/OS I/O remains outside this atomic state transaction. Wider
pressure/reconnect/partial-tail/eviction/ownership/physical profiles beyond bounded atomic
capture interleaving and normative conformance remain separate gates.

Native whole-RCB Read forwards the Read bit to the original aggregate while
retaining shared nested attribute checks. Counted native URCB and retained BRCB tests accept Read-only parent
access and reject zero/Write-only access without claiming an owner or changing output
on refusal. The independent client's normal `getRCBValues` accepts both actual BRCBs.

Multi-RCB fixtures use the same original scalar mapper and control-candidate preparation for
mixed RP/BR batches. They check all positive reply cutpoints before callbacks, original expanded
policy indices, class-width sequence readback, live option/trigger caches, independent named-list
permissions in three scopes, malformed late scalar/selection refusal, original-generation fences,
late owner/quiescence rollback with clean retry, duplicate identities/context/workspace refusal
and all-stream clock preflight before matching-owner teardown. Candidate scratch is empty after
all valid success/refusal paths; no original window or owner is published during preparation.
Borrowed policy trait objects and the full group tests build with MMS default features disabled.
The exact generated SCL producer artifact constructs both original report runtimes and executes
the typed reserve/enable group consumer on the host; the same consumer compiles for Cortex-M7.

`python tests/interop/run-caller-rcb-peer-test.py` verifies clean comparison pin/build identity,
compiles only the authored public-API C client and requires five PASS markers plus one executed
Rust peer test. The separate C process controls the caller-memory Rust server over real MMS/TCP:
mixed URCB reserve/BufTm/enable/GI and bounded BR claim/enable/GI; a late original-owner refusal
that leaves both streams untouched before a successful retry; and AA/domain/VMD command/status
lists with different typed order. Readback checks both enable states, BufTm, URCB unsigned8 and
BR unsigned16 SqNum. The Rust peer verifies the precise original owner failure, no leaked staged
reservation, clean candidates and exact-generation teardown. This control-profile comparison
does not certify GI report delivery, durable BR history/resume, physical devices, external
quiescence, arbitrary selected/aggregate control paths or normative negative mappings.

Original-owner report runtime fixtures exercise id/generation fencing, idempotent
reservation, enabled-release refusal, stale disconnect isolation, class-specific
disable/disconnect accumulation, disabled local Write/optional journal behavior and
recovery of an original pending buffer after failed attachment. Fair selection covers
repeated dropped causes, oversized queued-change refusal yielding to valid integrity/GI,
successful original-window retry, independent participant clock preflight and an
overflowing integrity deadline yielding to a valid GI turn. Local ownership is not
authentication, timed reservation/BRCB history, external queue cleanup or independent
server RCB lifecycle acceptance.

Shared change/snapshot fixtures exercise URCB/BRCB sequence wrap across change,
integrity and GI, empty-event counter isolation and invalid sparse reasons/overlap/time.
Caller BufTm fixtures cover latest-value/reason merging, fixed first-event deadline,
readiness and zero interval, due-window backpressure, optional journal/model admission,
late projection/reference/value-capacity/refused-journal/overflow rollback, segmented
queue-pressure retry and original counter/token retention. Partition/metadata/tail
refusals and explicit monotonic clear leave pending state intact until a valid action.
These prove the declared local latest-value policy, not complete normative BufTm,
BRCB retained history, automatic server RCB lifecycle or independent peer acceptance.

Current-model snapshot/sampling fixtures exercise read-only rows without a Write,
selected/full-parent values, every short output and late projection/quota refusal.
Clock profiles cover enable/disable/idempotence, monotonicity/overflow, coalesced GI,
integrity priority, dropped-turn retry and eight/sixteen-bit sequence wrap. Segmented
snapshots validate complete coverage/common metadata/tail and advance once after atomic
admission; queue pressure, late source failure and serial exhaustion preserve causes,
counters and prior queue state. Retained packets survive model/workspace reuse.
This is local integrity/GI scheduling evidence, not complete RCB/LCB ownership/history,
native sampling, measured hardware resources or independent conformance acceptance.

Caller event-selection fixtures cover combined declaration/enabled trigger masks,
unchanged siblings, equal-value updates, sparse inclusion, explicit integrity/GI,
original/final projection limits and disabled late-invalid inputs. Repeated-parent
sources retain the original baseline and merged final parent. Conditional publication
covers report/history enable combinations, exact decoded reasons, no-consumer clock
isolation and report-only capacity rollback with unchanged model/queue/serials.
These are local encoded-projection/snapshot policies, not independent LCB/RCB acceptance.

Native candidate-plan fixtures count allocations around workspace/dispatch calls and
exercise final selected scalar versus merged full parent, ordinary/named Write, late
source refusal, disjoint five-region ownership, copied path/packet lifetime and retry
after refusal. Saved-reply pressure runs both explicit-packet and candidate-derived
profiles and confirms exactly one model/journal/report commit. The strict C consumer
checks workspace config/layout/lifecycle and the additional dispatch ABI. These are
local declared plan profiles; automatic RCB/LCB scheduling, independent peers, frozen
ABI/platform/resource measurements and broader malformed/alias acceptance remain open.

Candidate-derived report fixtures cover selected scalars versus complete final parents,
cross-Write mapping, original segmented packets after later model/scratch reuse, late
mapping/projection/reason/reference/order refusal and every short packet output. Candidate
projection shares range-continuation and explicit branch profiles with the model Read engine.
Derived batch failures preserve model, journal/outbox and serials. Supplied/generated members
share one sealed IEC/MMS producer; supplied/generated packets share one atomic outbox engine.
These are local Rust plan profiles, not automatic RCB/LCB trigger/counter acceptance, full
native typed producer bindings or independent interoperability.

Prepared caller-model and journal objects have local abort/commit/input-lifetime and
complete-final-parent fixtures. Combined publication covers journal admission and late
report grammar/deadline/count/serial refusal with original model/history/queued packets
preserved, plus the explicit no-report-trigger path without an outbox clock observation.
Typed ordinary/named-set service fixtures check positive reply admission before policy,
outbox-pressure rollback, paired discovery/journal publication and original reply IDs.
Counted native fixtures exercise four independent regions, explicit negative replies on
full outbox/duplicate journal, copied report sources and exactly one model/journal/report
commit when lower reply pressure requires saved-response recovery. These are local explicit
Write-snapshot transactions; automatic RCB/LCB/event integration, independent peer/edition
acceptance and device safety/resource budgets remain open.

The caller-owned producer outbox has local fragmented-runner coverage for count,
packet and aggregate quotas, exact copied packets, lower backpressure, single head
retirement, preserved unrelated invocation, future-head ordering, original deadlines,
clock regression after expiry, epoch/serial mismatch and non-wrapping exhaustion.
Atomic batch fixtures add wrapped-slot mixed URCB/BRCB produced/copied packets,
late malformed/deadline refusal, whole-batch packet/count/byte/workspace limits,
consecutive serial exhaustion and no partial publication or serial consumption.
Bounded round-robin fixtures exercise future-head skipping, explicit retained expiry,
earliest wake-up, negotiated-PDU refusal followed by another stream's successful
admission, original unrelated invocation preservation, stream-count bounds and
all-queue clock preflight before any admission or observation.
Native outbox/scheduler fixtures use the counted allocator around exported calls.
They exercise copied atomic batches, late codec refusal,
short-buffer metadata, output preservation, alias/region separation, stale exact-head
retirement, serial exhaustion, independent fair original-server delivery and retained
expiry/future heads while Identify stays pending. Negotiated-PDU refusal yields to a
smaller packet in another queue; saved confirmed replies and terminal server deadlines
preserve queued packets without driver calls. The strict C consumer exercises layout,
initialization, empty inspection, malformed enqueue, inactive scheduling and teardown.
The native report-admission fixture counts allocations and I/O calls and confirms
the original Identify invoke ID survives an unsolicited report. Saved confirmed
replies refuse competing report admission. Legacy BER-BOOLEAN owned comparisons
are feature-gated so every MMS target can compile under the no-alloc profile;
borrowed comparisons remain active. This is local transport-stage evidence, not
normative RCB scheduling/trigger/history acceptance or independent interoperability.

The shared caller-output IEC report producer and existing server formatter use one
InformationReport wire engine. Original fixtures cover all 512 OptFlds combinations
for each sequence-width class, exact explicit MMS field equality, sparse/empty data
sets, failures/references/combined reasons, reserved bits, member ordering, nested
Data quotas and every short output. Output stays unchanged on refusal and unused
tails are preserved. The producer compiles without alloc; the existing server suite
passes through the shared formatter. This is local evidence, not independent peer
or normative acceptance of caller-owned scheduling, event admission or native RCB
producer integration, which remain open.
Native snapshot workspaces reuse the same immutable model projections, complete report
producer and atomic outbox. Original allocation-counted fixtures cover late projection
refusal, copied RCB engineering references, segmented integrity/GI admission, both counter
widths, queue pressure/retry, original owner/generation and region aliases. The generated
C ABI has a strict native consumer. This remains local evidence; automatic destination
binding and independent acceptance remain open. Native protected ordinary/named Write
now shares the prepared original/final event detector and RCB accumulator. Fixtures cover
disabled malformed bindings, default denial, late projection refusal, equal-value dupd,
fixed deadlines, merged reasons and copied-value BufTm publication after an unrelated
model update. Both counter classes retain pending data/counters under queue pressure.
The shared Rust path also exercises optional journal refusal/commit with the same window.
Caller transaction-derived update footprints reuse the selected-Write intersection
engine. Original fixtures cover equal replacements, untouched siblings, whole parents,
index/range/all-element/path/branch projections, disjoint repeated-parent sources,
disabled malformed projections and aggregate traversal exhaustion. The same API is
exercised by generated no-heap startup consumers. This is local implementation evidence;
SCL declaration provenance, automatic destination binding and independent event/history
acceptance remain separate gates.
Mixed URCB/BRCB event-group fixtures use one prepared model and optional history,
including disabled streams, late projection/window refusal and lower-time retry proving
that rejected transactions did not advance earlier clocks. Duplicate history preserves
all windows/model/history; successful admission retains each first-event deadline and
counter. Native logged buffered Write/ReadJournal exercises duplicate/full history, late
event refusal and independent protected reads in both journal tagging profiles. These are
local evidence; C grouped RCB admission and independent change-driven local LogControl now share the same
transaction engine. Local tests cover late projection/history refusal, scoped-frame recovery,
independent trigger masks and full-history non-trigger writes without allocation. Periodic
LCB snapshots now use the same immutable model projection and retained-journal engine in Rust
and C. Local tests cover commit-gated deadlines, late projection/full-history refusal,
retry after explicit retention, counter continuity and overflow. The caller Rust LG endpoint
reads all nine fixed-engineering/control/history scalars through the existing MMS codec and
protects ordered disable/configure/enable with aggregate/member access and external
configuration quiescence. Local fixtures cover actual retained IDs/times, empty history,
returned specifications, short outputs, scalar/metadata refusal and late denied configuration.
The public upstream [dynamic model API](https://support.mz-automation.de/doc/libiec61850/c/latest/group__DYNAMIC__MODEL.html)
confirms the LCB dataset/log-reference/trigger/interval/enable engineering surface; it is
not normative evidence for this local atomic Write policy or arbitrary journal ID widths.
Native LG dispatch now composes the same control/history endpoint with protected model,
list, discovery and ReadJournal services using six disjoint original caller regions. Local
allocation-counted wire fixtures cover independent LG/model/configuration permissions,
metadata alias/identity refusal, atomic process-history events, foreign/mixed LG requests,
discovery and separately denied journal reads. Full LG type/directory enumeration,
multi-RCB/LG and multiple-log composition, rebinding and independent acceptance remain open.

Producer and parser share the existing 129-octet printable-ASCII report text profile
for RptID and enabled data-set/member references. Boundary and late-invalid-reference
fixtures verify producer refusal before output publication; disabled metadata is
not constrained as if it were emitted. This reconciles the existing supported profile,
without promoting its string bound to a newly confirmed normative requirement.

The ready caller discovery/journal handler shares existing protected discovery and local
Write/ReadJournal engines. Original fixtures run model/schema discovery, Define, list
directory/attributes, named Write, exact journal readback and Delete on one retained runtime.
Unfit positive Write replies invoke no metadata factory; explicit metadata refusal preserves
output and named-value readback before a successful journal commit. A fragmented association additionally
retains the positive reply under lower queue pressure, retries without metadata replay and
reads the committed entry through this ready handler. Existing classic discovery fixtures
retain their behavior after shared routing extraction. The local profile does not establish
normative trigger/event integration, remote engineering atomicity or independent acceptance.

The caller data-service journal path exposes protected ReadJournal from the same retained
store used by logged Write. Original fixtures exercise untagged/context-tagged variables,
a fixed one-entry page profile, exact continuation, missing Write metadata, unknown journal,
short output, aggregate/default denial and late entry denial with unchanged stores/output.
A fragmented association reads back the exact committed Write journal entry after positive
reply pressure. Runtime/typed adapter journal profiles are paired; time converters and
normative range/retention/query/security acceptance remain explicit external contracts.

Caller local data-service Write can publish model and journal atomically using application
entry metadata. Original explicit/named-list fixtures preflight an unfit reply without policy
calls, run BER requests through the typed adapter, verify exact logged/model values and
correlation, and refuse duplicate journal admission even with different proposed values.
A fragmented caller association holds the positive Write reply under full lower queues;
redispatch refuses, saved-reply retry invokes no handler again and one exact journal snapshot
remains committed. Named-list permission, late member denial and short journal
storage preserve both stores and output. This reuses local snapshot semantics; automatic
IEC logging triggers, concurrent event/report integration and independent acceptance remain
separate work.

The optional caller request-validation Reject stage uses only a complete bounded confirmed
request envelope. Original fixtures cover malformed supported payloads, unsupported services,
BER invoke-ID boundaries, all-declared-reply capacity admission, truncated outer envelopes,
byte quotas, invalid/empty profiles and mapping refusal/out-of-range. Valid requests retain
original success/error dispatch without calling the rejection policy. A composed fragmented
caller-runner fixture retains a Reject under lower queue pressure, refuses redispatch, retries
exact saved bytes without policy replay and retires the original client invocation. These are
local profiles; uncorrelated/envelope-malformed responses and normative reason mappings
remain separate work.

The caller-memory negative responder has a mixed explicit Confirmed Error/Reject profile.
Original fixtures measure every declared reply at invoke-ID BER boundaries before either
service or mapper runs, reject invalid reason choices and enforce both complete-PDU and
negative byte caps. Selected replies preserve original correlation, refused/unmapped replies
preserve output, and legacy class-only construction remains covered. The protected discovery
loopback fixture accepts a correlated Reject, retires its original operation without partial
publication, and retries a saved reply under full lower queues without remapping. Only
confirmed-request Reject reasons are admitted, matching the typed response validator. Malformed-input Reject
classification and normative service-error mappings remain separate acceptance work.

Caller-memory repeated-parent selected Write has original local fixtures for interleaved
parents, disjoint ordinary paths and common array ranges selecting distinct fields,
whole/ancestor/exact overlap refusal, final-candidate scratch growth, shared traversal
budget, late schema failure, final-parent policy views/denial and journal admission rollback.
The opt-in retains original member order/current/proposed views and commits each parent
once. Mixed ordinary/branch members in either order and multiple disjoint branch sets
compose through the same staging engine. Cross-member branch overlap rejects before
publication; branch internal audits and overlays share the repeated-parent work budget.
This is local Rust transaction evidence; independent wire semantics and normative MMS
atomicity remain unaccepted.

Original source-coordinate fixtures cover UTF-8 BOM, multibyte/supplementary characters,
tabs, CRLF/lone CR/LF, endpoints between CR/LF, zero-width EOF and invalid/reversed/split
character ranges. Rust/C use one allocation-free original-source conversion. C tests
refuse malformed UTF-8 and output overlap without mutation; the native report consumer
checks copied layout/coordinates. Template/runtime reference/basic/FC errors narrow to
present raw attribute values; missing attributes keep tag context. Nested instance errors
retain the same range. Existing semantic/cancellation suites retain their categories and
cursor behavior. The CLI reports path/editor coordinates and a byte range and preserves
an existing generated file on semantic failure. These diagnostics do not establish new
edition/CDC semantics, official-schema or independent-tool acceptance.

Diagnostic attribution fixtures now check second duplicate template/member keys and instance
name/index/path failures across sibling/device scopes, including missing-index tag fallback.
Invalid initial/override values preserve exact raw contents for plain text, comments, CDATA
and empty bodies; nested foreign markup keeps opening-tag context. The owned C type ABI
propagates the narrowed content range with unchanged error category and atomic handle refusal.
Existing cooperative cancellation checkpoints/ranges remain unchanged. Ambiguous enum and
composite-key errors keep context; no alternative cause is guessed or validation rule changed.

Typed ExtRef projection has original fixtures for SCL basic-type mismatch, real named
schema order, missing/ambiguous names, terminal whole/indexed arrays without double
indexing, enum precision/undeclared ordinals, aggregate/depth limits and borrowed storage
identity. Complete GOOSE allData and full report snapshots reject malformed/trailing,
partial or reordered input before publication. Live TCP fixtures for URCB/BRCB observe
scalar and nested BDA schemas, accepting the server's parent-variable AlternateAccess
representation. Async fixtures cover live source-type changes and cancellation without
partial schema publication. Indexed FCDA checks the original parent-array cardinality
before collapsing the element; positive/changed-cardinality TCP cases verify this
boundary. Schema queries are bracketed by shared preflight and use the original
deadline; no atomic remote snapshot or engineering lock is established.
Typed report-state fixtures exercise full GI admission, sparse updates, class-specific
sequence rollover, duplicates/gaps, recovery and explicit reset. Wrong schema in an
unselected column, access failures, duplicate/out-of-range inclusion, revision/identity
changes, overflow and partial/non-GI snapshots invalidate freshness without publishing
partially changed values. Validation uses borrowed candidate trees before cloning.
This is local declared-profile evidence, not complete CDC/edition or raw-SV profile acceptance,
full typed C projection/device or independent engineering-device acceptance.

Typed C snapshot/GOOSE/full-column projections share the Rust schema and value engines.
Original ABI fixtures cover detached result lifetime, unchanged failed outputs, exact
array extraction/cardinality, identity/revision/class/completeness rejection, aggregate
selected-copy quotas, pointer/alias/capacity refusal and canonical BER copying. Scalar
inspection preserves signed/unsigned values, IEEE NaN bits, bit counts and composite
shape. The six native multicast profiles additionally exercise C projection construction,
column/GOOSE selection, copied schema/data lifetime and result probing; the six native
report profiles exercise report-plan typed construction and selected column values.
These consumers link only to our DLL; evidence remains local, not independent peer,
engineering-tool or normative acceptance. The raw-SV converter has a separate explicit-map
interface; these generic snapshot functions do not infer raw layouts.

The C raw-SV interface compiles prefix mapping forests through the shared Rust converter.
Original fixtures exercise nested/reordered arrays/structures, malformed/trailing/missing/
unknown/oversized/deep trees, unsupported field coverage, Boolean 0/1, unselected integer
precision, exact sample length, source/shape/cardinality and detached result/alias refusal.
The six native captured-frame profiles reject the GOOSE family for this converter and,
for SV, convert both admitted ASDUs after interface/source/ConfRev/replay admission. They
release/mutate original schema/type/mapping/plan storage, refuse malformed configuration
and samples without changing outputs, and inspect results after compiled-plan destruction.
This is local software/ABI evidence; physical Ethernet, independent sample profiles,
13-bit quality extraction/scaling and normative edition/CDC acceptance remain separate.

The C live-schema group drives the same Rust preflight/type-query/compiler operation.
Original native URCB/BRCB profiles observe actual column types and transfer the completed
projection into the delta cache used for subsequent GI delivery. They reject a declared
array against the live scalar type, ConfRev/membership mismatch, busy/take-before-complete,
invalid output, invalid timeout, unclaimed-result replacement and double take; explicit
discard preserves a separately owned prior projection. Cancellation after admission
produces no partial result and disposes the original association. Transfer fixtures check
non-report/alias/invalid-pointer refusal and ownership consumed once. This is local TCP/C
integration evidence, not independent device/tool, atomic remote engineering snapshot or
normative acceptance. Intended RptID is supplied by the caller and not queried by this group.

Projection metadata/schema getters additionally export complete ordered canonical BER column
types, expected DataSet/intended RptID and the exact resolved indexed RCB address from a live
observation. Caller-compiled projections have no live admission. Ordinary schema observation
(operation 27) does not read current RCB.DatSet/RptID; its `rcb_configuration_verified` remains
zero, so observed types
and ConfRev do not establish the RCB's current binding. Original fixtures check unselected
named/array column schemas, size queries, short/invalid/aliased output preservation, and
foreign or replaced Ready associations without consuming the original pending observation.
The six native URCB/BRCB profiles verify copied schemas/metadata, original-client admission,
refusal after cancellation and schema lifetime after client destruction. This remains local
loopback/ABI evidence; independent peer and normative acceptance gates are unchanged.

Typed SCL projection diagnostics originate in the shared preflight, type/AlternateAccess
selection and input compiler. Original live URCB/BRCB fixtures change ConfRev before the
repeated initial read, first final read and repeated final read, verifying the exact stage
and decoded expected/observed values without publishing a projection. Other original
fixtures reject reordered/missing members, schema byte quotas, foreign/replaced clients,
cancellation/deadlines, missing/duplicate components and incompatible/unsupported basic
profiles. Positions are asserted only at native failing comparisons; global schema refusal
does not invent a selected input row. Type-codec fixtures distinguish real resource limits,
duplicate component names, malformed widths and unsupported packed representations.
Six native C URCB/BRCB profiles inspect diagnostic presence bits, revision/member/schema
and cancellation categories, admission errors and copied explanation/alias/short-buffer
preservation. Remote service/Reject/access code and transport/stop classification have
original typed software fixtures; this is not a claim of independent wire acceptance for
every diagnostic category. Explicit binding observation has the separate evidence below.

Explicit binding observation (operation 28) shares the original preflight/type/compiler loop,
with decoded current RCB.DatSet/RptID comparisons before and after types. Original live
URCB/BRCB fixtures reject initial identity mismatch with unchanged ConfRev, engineering DatSet
changes and MMS RptID writes at each corresponding before/after attribute read. They inspect
exact stage/reason/name evidence, refuse an expired original deadline after successful reads,
and preserve ordinary schema mode without a binding claim. Blocking and async adapters use
the same continuation; pending async Drop disposes its original association. Native C profiles
inspect operation 28, copied actual identities and the separate binding flag, wrong-RptID
refusal without partial results, short buffers and unclaimed-result/second-take preservation.
These are original local software/loopback profiles, not independent peer/device acceptance,
full report ownership/GI admission or an atomic remote engineering snapshot. Matching ConfRev
alone never substitutes for the actual identity/membership/type comparisons.

<a id="mutable-scl-binding"></a>

`tests/interop/run-scl-binding-peer-test.py` independently exercises the official C binding
API against upstream revision `664aa00b447292afdf86330745df1b25328aa98f`. The upstream server
and native consumer are separate executables, linked only to their respective libraries;
the original fixture uses public upstream model/access APIs and imports no peer implementation
into production code. The supervisor validates checkout/build identity and prints peer,
consumer and candidate-library SHA256 values.

Its 60 URCB/BRCB profiles accept three ordered scalar/named-structure/indexed-array column
schemas, read actual peer DataSet values and project all three selected inputs on Windows
and Linux. The named structure includes a three-element INT16 array alongside the selected
Boolean. After a successful read, the consumer supplies a value with a shorter array
and checks refusal, unchanged output handle and continued access to the previous result. They export
and recompile copied schemas without live authority, reject foreign associations, cancel
a new observation without publishing a partial handle, and retain schema/value use after
client destruction. Initial-mismatch profiles cover ConfRev, actual
DatSet/RptID, reordered/missing members, selected basic type, missing named component, indexed
source cardinality and remote access denial. Exact diagnostic stages/reasons, decoded
revision/count/index evidence and successful subsequent Ready reads are required. Public
upstream access callbacks record no writes from the observing client. Eight denial modes cover every
ConfRev/DatSet/RptID checkpoint (initial/repeated-before/final/repeated-final revision and
before/after identities), each with exactly one denial and a subsequent successful Ready
read. The cumulative deadline mode delays RptID-before and DatSet-after by 1.2 seconds
each against one two-second operation deadline: each delay fits individually, but a
renewed per-request deadline would incorrectly admit the observation. A separate early
timeout delays RptID-before for three seconds. Both retain the exact failure stage and
terminate the original association. Three explicit-quota modes refuse schema byte
storage after a complete response (Ready), type node count or depth during decoding
(disconnected), with the actual failing member recorded and no partial schema result.
Every profile also rejects invalid depth and insufficient member quota before any RCB
request. Positive profiles exercise both default and explicit-limit constructors and
prove the successful projection retains a smaller value-batch quota. Peer delay/denial
counters and exact RCB read counts must match the selected mode; unexpected additional
reads cannot hide behind a successful native claim.
Additional public DataSet-access denials at the first/final member-directory query
produce real ConfirmedError ServiceError access class 7/code 3, separately from Data
access-result failures. A bounded loopback TPKT gate pauses selected outgoing requests
while a third, separately linked public upstream client changes RptID, changes DatSet
before its final read, or changes DatSet before the final ConfRev read. The native
consumer refuses at ReportIdAfter, DataSetAfter or RevisionAfter respectively, retaining
the decoded ConfRev 1 versus 2 evidence in the latter case. These are real server
changes, not edited responses. The mutator makes two RCB writes for URCB (reservation
then attribute) or one for BRCB; observer writes remain zero.

Two further modes create an initial dynamic domain DataSet through the public client
API, then delete/recreate the same reference after type queries with reordered members
or a missing last member. The RCB identity and ConfRev stay unchanged. The final member
observation refuses with the actual mismatching column or expected/observed counts.
Exactly three public definition operations (initial create, delete, recreate) are
observed at the peer, with zero definition/RCB writes by the observing client.

The explicit Reject profile changes exactly one outgoing directory-request service tag
to unsupported service [30], preserving the complete BER/TPKT length and original invoke
ID. The unmodified pinned peer returns confirmed-request Reject category 1/code 1, which
the native API retains distinctly from ServiceError. This is controlled request-fault
acceptance, not a claim that the ordinary request encoder emits unsupported services.
No reply is forged in any gate profile. All these correlated negative/mismatch responses
publish no partial projection and allow a subsequent Read on the original association.
Fragmentation/concatenation and ambiguous/truncated request-target tests cover the gate.

Supervisor tests reject incomplete/wrong-class/wrong-stage/partial-output evidence,
incorrect observer/mutator write or definition counts, missing denials and absent delays.
These checks do not accept live type-schema replacement, arbitrary type profiles, broader
quota/deadline/error-class/correlation combinations, physical devices or normative
CDC/edition coverage; those gates remain open.

The native original engineering graph delegates to the same `EngineeringDocument`,
with explicit core validation and retained-node quotas. It preserves original IDs,
source spans, decoded attributes, complete FCDA order, server/client destinations and
communication/declaration links; raw declarations do not grant type/live-binding authority.
Rust/native fixtures cover client-LN ExtRefs, server source/publisher resolution from a
client-owned input, exact detached XML with BOM/Unicode/entities/Private extensions,
source-ID/parent/member/reference consistency, ambiguous AP refusal as a positive link,
argument/alias/capacity/index refusal and atomic failed construction. The official-header
native C consumer is included in `run-scl-report-test.py`. The shared XML reader now
accepts one leading UTF-8 signature without altering original offsets or size accounting;
a second signature remains character data and is rejected by SCL validation before the root.
Core XML and top-level quota diagnostics are classified from their original typed errors.
Native graph-based constructors delegate to the same original report/GOOSE/SV input
builders, keeping original row IDs without rebuilding the engineering graph. A copied
origin token distinguishes the creating graph from identical reparses and legacy XML-created
plans, even after the original graph is destroyed. Rust/native fixtures check detached
plan metadata, wrong-origin refusal, unchanged outputs on bad/duplicate/unbound rows,
invalid pointers/aliases/choices, terminal whole-array versus indexed-FCDA selection,
GOOSE/SV partition and named SV component projection. The official-header C fixture exercises
report/GOOSE construction and origin checks before graph destruction, then copied plan
metadata after destruction. Source/type validation still uses the strict shared generator;
no prepared type-cache or live association/schema authority is inferred.

The shared source resolver and direct multicast publisher parser now use the same core
AP declaration index as catalog inspection. An otherwise empty duplicate AP is not enough
to create a unique source: strict source/report/multicast construction refuses it, while
the catalog preserves an explicit ambiguous link. Tests also distinguish equal AP names
under different IEDs, ignore Private declarations and retry direct publishers against the
unchanged valid model after ambiguous-source refusal. No opaque/native-only resolver is
substituted for these shared Rust checks.
These bounded authored fixtures do not establish normative CDC/XSD/edition acceptance,
tolerant malformed-model inspection or complete per-input binding diagnostics.

The C report-delta state reuses `InputReportState::apply_report` with a borrowed assembled
report and the original monitor's retained recovery decision; no whole-report clone or
caller-supplied recovery flag is used. Original fixtures exercise both sequence widths,
sparse updates, duplicate slots (including GI), gaps/schema/revision/partial-GI failures,
consumed slots, recovery/reset and detached result lifetime. An owned slot token prevents
address reuse from making an old retained GI appear new. Native loopback URCB/BRCB profiles
request three actual GI reports, apply continuous/recovered updates, refuse duplicate
application and recover after explicit monitor/state reset. Server UTC is an explicit
authored fixture input, not inferred from monotonic time or a real-clock acceptance claim.

The declared reporting policy treats an exact unchanged DatSet assignment as a no-op
after owner/inactive checks; it preserves ConfRev, current values and pending/history.
The hosted model compares the complete scoped selected DataSet, not display labels, so
changed AlternateAccess cannot be mistaken for unchanged membership. Explicit engineering
replacement still uses its existing rebind policy. Local regressions cover both report
classes, wrong/enabled owners, changed reference/members, current GI values and the native
SCL subscription's stable ConfRev. Public primary-source discussions
[TISSUE 673](https://iec61850.tissue-db.com/tissues/673) and
[1582](https://iec61850.tissue-db.com/tissues/1582) distinguish changed RCB DatSet from
same-value GCB writes; both are Not Applicable records, not new normative amendments.
[1820](https://iec61850.tissue-db.com/tissues/1820) is Future Improvement and its draft
conditions are not promoted to rules here. This remains a provisional declared RCB
policy pending controlled-text/edition and independent acceptance; no GOOSE rule is changed.

SCL multicast ExtRef plans have original local tests for explicit ConnectedAP selection,
different endpoint APPIDs, duplicate/mixed/wrong-family input rejection and ambiguous
publisher destinations. Injected frames from our publisher exercise shared GOOSE
interface/ConfRev admission, callback refusal/retry, duplicate suppression and one-shot
TTL expiry. SV tests exercise explicit raw schema/DataSet presence, two-ASDU delivery,
per-ASDU backpressure and duplicate/replay suppression. These are local runtime binding
tests; they do not establish physical Ethernet, numeric-profile/CDC, automatic typed
projection or independent engineering-tool acceptance.
The original native C consumer `tests/interop/native_scl_multicast.c`, linked only to
our DLL, passes six captured-frame profiles: GOOSE/SV tagged/untagged and SV exact
DataSet presence/absence. It verifies copied XML/plan/schema lifetime, unchanged failed
outputs, metadata size probing, interface/source/ConfRev filtering, callback refusal,
multi-ASDU delivery, duplicate suppression and one-shot GOOSE expiry. The reproducible
Windows GNU harness is `tests/interop/run-scl-multicast-test.py`; it opens no interface
and uses our encoder/runtime, so this is local ABI evidence, not independent wire or
physical-device acceptance. The six native C report profiles also still pass after
sharing the checked row-array helper.

The explicit raw-SV typed converter has original fixtures for reordered fields, nested
arrays/structures, signed precision, Boolean 0/1, exact IEEE NaN payloads, 32-bit quality
and UTC bytes. Wrong length/shape/field coverage, unselected precision errors, expanded
tree quotas and selected-copy amplification reject before publication. A captured frame
from our publisher delivers two admitted ASDUs through the same SCL runtime and projector;
duplicate suppression remains owned by that runtime. This confirms local integration,
not normative scaling, 13-bit quality extraction, independent 9-2 profile/device or
physical Ethernet acceptance. The allocating converter requires explicit field mappings
and full admitted DataSet output schemas; it infers no wire layout from SCL.

Explicit ExtRef binding has original local fixtures for unique source identity, direct
and nested DO/DA/BDA paths, inherited FC, whole objects, unbound inputs and qualified
control selection. Missing/ambiguous sources, wrong control family, malformed paths,
quotas and mutated cyclic/invalid owner indices reject without partial output.
The parsed source's type templates/edition policy are reused; incomplete inputs remain
editable before binding admission. Additional original fixtures cover declared publisher
membership: exact DA, structured parent projection, whole-FC object/whole array,
declared FC, column order, missing/duplicate members and aggregate comparison quotas.
Explicit terminal-array choices have original local tests for both elements/columns,
declared count, duplicate/out-of-range/scalar choices, missing members and publisher
ambiguity. An exact indexed FCDA records element provenance; its payload is already
selected. Whole-array publisher fixtures retain an extraction index after component
projection and reject mixed indexed/whole-array ambiguity; no representation is silently
preferred. Unspecified indexed members/array-ancestor paths reject. Explicit path-array
choices have separate local coverage below. Full whole-FC,
CDC/edition/array-selection semantics, remaining subscription adapters and independent
engineering-tool acceptance remain open.
The SCL declaration profile has authored Rust/C evidence for default INT128 refusal, explicit
legacy retention of complete i128 boundary literals, overflow refusal, unchanged XML edition
policy and shared cancellation/output preservation. Unsupported special lexical forms produce
a separate result rather than nonempty-string acceptance. Template and instance diagnostics
retain exact original source text; explicit inspection keeps issues and refuses those paths.
Borrowed scalar checks avoid cloning the complete enum catalog, and missing/duplicate EnumType
identity yields Unsupported instead of choosing a last match. The separate strict C consumer
`native_scl_type_profiles.c` links only to our DLL and exercises retained selectors and diagnostics
210/211 through the generated header. This is local library-policy/ABI evidence, not normative
proof of INT128 edition scope or PhyComAddr lexical syntax. INT128 MMS materialization remains
unsupported; the R0.5 documentary and R2.1 special-type implementation gates stay open.
IEC [Tissue 1050](https://iec61850.tissue-db.com/tissues/1050) distinguishes the
SCL template forms for GOOSE tracking. It records `bType="PhyComAddr"` for
2007B and earlier and also permits an explicit `Struct` with a `DAType` from
2007B2. It explains why the runtime structure depends on the transport, but
does not specify a scalar `Val` lexical representation for initialization.

The predefined DA functional-constraint comparison uses the local 1.7, 2007B,
2007B4 and 2007C5 comparison schemas (`SCL_Enums.xsd`). Authored tests exercise
edition selection, an invalid DA in a filtered FCDA projection and an inherited
CDC checked against a caller-supplied NSD catalog. The 2007C5 comparison also covers one- and two-letter extension FCs in DA and FCDA. The authored GGIO indication tests exercise mandatory, optional and substitution-dependent SPS members. Authored PTOC and switch fixtures cover phase pairs and the four combinations of SBO and enhanced control. An independent project-authored NSD fixture uses the same group argument across two condition names and checks object-scoped service presence. The scalar measurement fixture checks the MMXU and GGIO selectors, analogue representations and RangeKind ordinal/label pairs. Authored NSD fixtures exercise all eight subsets of two groups in a constructed attribute and a conflicting default on a shared EnumType. Regression tests cover WYE/DEL phase references, separate magnitude and angle scaling, and both cross-group conditions across inherited and local LN objects. The instance scaling fixture checks a phase-specific offset override and a shared template factor on two LNs. The local IEC 61850-7-3 2007B5 Light package's NSD.xsd declares dsPresCond
and dsPresCondArgs under agPresenceConditionDerivedStatistics, with default M.
Derived-statistics fixtures exercise sibling truth tables, defaulting, inherited
groups and unresolved siblings. Separate application-policy fixtures vary FCDA
membership independently of both ordinary and derived-statistics LN presence. Normative review of the
edition catalogs, extensions and presence rules remains open under R0.5.

The Ed.2.1 authored SCD regression exercises two paths. A declared Struct takes
BDA defaults and an instance VLAN override. An implicit L2 PhyComAddr takes the
explicitly selected GSE or SMV address through the server initializer. MMS readback
checks all four fields after rejection of a reserved VID, including absent VLAN
fields in the SMV source. The same model materializes the Dbpos instance label
`bad-state` and the Tcmd template label `higher` as two significant bits.
Type-profile tests cover the seven supported labels and reject cross-type labels.
These checks cover software model construction and readback.


Original source-LN navigation has authored Rust/C tests for Substation LNode and DataSet
FCDA links, omitted ldInst/ldName, exact original IDs/spans, unbound and opaque nodes,
missing targets and duplicate access-point/LN refusal. Distinct IED/access-point declarations
exercise scope isolation; cancellation at every checkpoint and exact work-budget refusal
preserve publication boundaries. The native C consumer uses the generated additive query
against our DLL. This evidence proves source-LN navigation only, not DO/DA path, FC or array
validity, independent engineering-tool acceptance or normative IEC conformance.

The additive FCDA path query has a separate authored fixture with intermediate SDO/DA and
terminal BDA array dimensions, inherited FC, complete original declaration/type spans and
whole terminal arrays. Tests exercise missing choices, scalar/out-of-range indices, invalid
DO/DA boundaries, unknown members, mismatched FC, missing/duplicate/omitted templates and
cycles. A malformed unused template and opaque Private/vendor duplicates remain isolated.
Every successful parser/resolver/copy checkpoint is individually cancelled; exact cumulative
work limits, native capacity queries, aliases, source failures and token refusal preserve
copied-output boundaries. The strict C consumer checks the generated ABI and original IDs.
`tests/interop/native_scl_fcda_paths.c` additionally loads the authored array fixture through
the generated header and DLL, releases its input and checks three array dimensions, original
source text/IDs, inherited FC, whole terminal arrays and copied-output refusals.
Whole-FC projection has a separate authored mixed-ST/MX fixture with interleaved DAs, nested
SDOs and SDO/DA/BDA arrays. The shared terminal validator retains only the selected FC,
preserving declaration order, original identities and projection-local parents. Tests compare
the resulting tree with the actual generated server's GetVariableAccessAttributes metadata
and selected DataSet values, including terminal indexed SDO/DA arrays. Independent local
expectations check member counts/order and ST values rather than deriving both sides from
the projection. Reused type identities, known-other-FC exclusions, invalid/unknown FC,
omitted members and unresolved/cyclic branches have explicit cases. Every filtered-tree
checkpoint is cancelled, and exact quota/two-buffer capacity/alias/global-refusal cases
preserve complete publication. The strict C consumer also retrieves the whole-object tree.
These are local structural/ABI/integration tests, not independent engineering-tool or normative
evidence; complete CDC/edition semantics remain separately tracked.

The explicit path-array profile has authored source declarations for intermediate SDO,
structured DA and BDA arrays, missing/duplicate/scalar/foreign/out-of-range choices, indexed
structured publisher roots and hidden ancestor rejection. Shared MMS projection fixtures
construct complete schemas/value trees independently of the SCL resolver, check interleaved
indices, exact counts/order, unchanged original values and rejection of malformed unselected
siblings. Native graph factories preserve output and original graph provenance, copy choices,
and expose detached ordered array metadata. An independently compiled strict C consumer
exercises the public header and DLL with the authored fixture; it is registered in the native
SCL report supervisor. These are local implementation/ABI checks, not independent IEC
engineering-tool acceptance or normative CDC/edition evidence. R2.5/R0.5 retain those gates.

Whole-DO FC presence is checked against reachable declared DA/SDO constraints, not
only the FCDA text. Local fixtures reject absent FC and recursive graphs, include
nested/reused constraints and enforce cached subtype height on deeper DAG branches.
This establishes structural declaration coverage, not normative CDC object semantics.

Per-row source/publisher inspection shares the strict resolver and assigns typed causes
at the failing operation. Authored Rust fixtures cover mixed unbound/valid/missing source,
missing member/control/required attribute, unsupported publisher service, scalar descent,
AP ambiguity, path/global quotas, publisher membership refusal and clean retry. Native
boundary fixtures check copied original spans/indices, count queries, excess capacity,
alias rejection and unchanged outputs on invalid selections. The standalone C engineering
consumer also inspects unbound/report/GOOSE rows before constructing plans from that graph.
These are local structural/API checks, not independent engineering-tool or normative
acceptance; malformed/over-quota type generation still fails inspection as a whole.

Owned server construction now shares `fixed_model_from_engineering`: authored Rust tests
verify that supplied graph configuration is used, invalid references publish no model,
retry remains clean and retained instance values come from the original source. Native
boundary tests exercise exact/foreign/reparsed graph provenance, legacy absence of origin,
detached graph/model lifetime, copied local values and callback-listener validation,
pre-poll inactivity, explicit polling and exactly-once destruction. The standalone C
engineering consumer constructs and reads a graph-derived model; the three buffered native
report profiles create a graph-derived TCP server, release its graph and then exercise
successful report flow or deliberate identity/revision mismatch. The three unbuffered
profiles retain the legacy XML constructor. Type/instance parsing is not cached, and these
local wire/API profiles do not establish normative or independent engineering-tool acceptance.

Graph-derived publisher fixtures exercise GOOSE/SV creation, exact/foreign graph origin,
same-graph foreign-IED control refusal, output alias preservation, explicit enable and
pending-frame refusal, repeated prepare/discard/retry/commit and detached graph lifetime.
The official-header native consumer also creates an original-graph server/publisher,
enables it, prepares a GOOSE frame and retains pending output across an enable refusal.
Its graph-derived DataSet definition remains readable after graph destruction. Rust caller
export fixtures compare complete generated IED source with the XML path for all four CO
modes, separately export CO/DataSet plans, retain graph configuration edits and use the
detached plans. These are authored local structural/lifecycle checks; full independent
publisher/caller/hierarchy acceptance and prepared-type reuse remain separate gates.

The native caller-artifact boundary has authored fixtures for all four CO modes, complete
process Data/type copies, independent child CO/DataSet ownership, exact standalone CO export,
temporary raw-write policy, protected-field refusal, invalid policy flags and aggregate source
quotas. Capacity/alias checks cover unused allocation tails and nested metadata. Native hierarchy
fixtures verify original kind/policy, legacy/foreign graph refusal, quota-preserved handles and
detached row reads. Producer/heterogeneous-settings fixtures retain complete report/LCB/journal/
SGCB seed counts and generated source. The separate official-header C consumer reads the
project-authored CO fixture and checks process rows, enhanced-SBO declarations, whole-source
copy, source quota refusal and detached hierarchy/child lifetime. These are local artifact/API
profiles; full native target startup installation, running-service provenance and independent
engineering-tool acceptance remain separate. No graph token grants target or live authority.

Reusable strict model preparation has local Rust fixtures for changed source/kind/edition-policy
refusal, captured quotas, fresh independent process values and repeated selected construction.
Native graph fixtures exercise lazy/explicit shared preparation, retained deterministic failure,
atomic handle refusal and completed model lifetime after graph destruction. The standalone
official-header caller consumer also invokes explicit preparation twice before constructing
its artifact. This is local cache/lifetime evidence; input-binding and hierarchy profiles keep
their independent validation and broader independent engineering acceptance remains open.

The fresh native process/list initializer has allocation-counted public-API fixtures for all
four CO profiles, original target mode/schema/permission checks, descriptor clearing, receipt
alias rejection, live-region refusal and source destruction. Short CO-reference scratch and
a later second-definition quota leave both regions inactive and permit corrected retry.
After destroying the original source artifacts, an actual caller MMS server performs named
Read/Write/Read on the installed static list. Process value changes preserve the source
checkpoint; structural publication or replacement of an identical static definition makes
it stale. The standalone official-header C fixture also initializes the model/checkpoint,
destroys its source, reads copied target values and checks explicit pending CO counts.
The checkpoint establishes original runtime ownership/versions for this declared scope;
CO command state, report/log/journal/setting services and authority still require explicit
installation. Documentary acceptance and physical target deployment remain separate gates.

The SCL and plain-C declaration initializers use one original `ControlBindingPlan` installer
and one singleton/group allocation transaction. All-mode singleton and reversed-order group
fixtures exercise both sources, destroying SCL artifacts before descriptor-only installation
and releasing descriptors/name/schema storage before commands. Strict caller-region checks
count allocations, zeroed allocations, reallocations and frees. Descriptor alignment, bad
role/mode/count, source/model/region aliases, byte quotas, schema mismatches, late duplicate
endpoint rollback/retry and NULL/zero groups have local regression coverage. An original
C consumer calls both new exports, then overwrites its descriptors before state checks.
These checks establish local binding/lifecycle behavior, not normative SCL origin, complete
freestanding server distribution or physical target acceptance.

The native singleton CO endpoint has allocation-counted fixtures for all four source modes,
source destruction, default denial, complete MMS command/response, scheduled activation/expiry,
enhanced completion and retained actuator-failure information. Actual native runner saturation
checks refusal-preserved output, subsequent admission/drain and no repeated actuator invocation.
Short reference storage permits corrected retry; aliasing, missing actuator, clock regression,
wrong output generation and changed model publication are refused. An official-header C
consumer checks queried region installation and source-independent state/teardown. This is
local singleton evidence; independent combined-service peer/device acceptance and documentary
confirmation remain separate.

The native caller CO group has allocation-counted two-control fixtures for all modes, reversed
wire order, whole-response preflight, partial per-member actuator failure, source destruction,
poisoned caller bytes and late installation rollback/retry. Pure CO-container discovery separately
requires parent/leaf schema permission; mixed ordinary/CO batches refuse before callbacks.
Fair timers retain the exact admitted association generation across different polling contexts
and retained disconnected work. Fair native runner admission preserves per-control output
identity without repeated actuation. The shared Rust group actuator trait exposes the retained
association through an additive default method, preserving existing implementations. Native C
also checks group layout/install/state/deinit. These are local profiles; independent combined
IED/named-list peer/device matrices and documentary acceptance remain separate gates.

The common native IED entry point composes original CO/process/named-list services through
the existing five-family router with uninstalled producer/settings tables empty. Six counted
fixtures verify command/process Write, whole-read admission before SBO selection, named-list
visibility and opt-in, ordinary Write atomicity, independent snapshot/schema gates, poisoned
workspace bytes, short staging, alias and lifecycle refusal. A synthetic registered unbound
SE value is refused instead of exposed from a raw cache. Actual pending native DATA dispatch
uses negotiated response capacity and drains blocked transport without repeated actuation.
Official-header C additionally checks workspace/composite-policy passing and malformed-request
output preservation. These local profiles do not install the remaining service families or
replace independent whole-IED/device/documentary acceptance.

Fresh native SCL report installation has allocation-counted fixtures for both report classes,
indexed expansion, exact source scalars/references, source destruction, temporary descriptor
cleanup and copied MMS ConfRev/BufTm/IntgPd. Short descriptor storage and wrong ordered retained
definitions leave both target prefixes inactive for corrected retry. Source checks reject foreign
RCBs/graphs and identical-definition replacement, while original runtime reservation/enable
preserves construction history. The official-header C consumer installs both report classes,
releases source objects and checks independent checkpoint/RCB/model teardown. These are local
fresh-installation profiles; independent device/whole-workflow acceptance and documentary
confirmation remain separate gates.

The source-qualified native IED report table has counted fixtures for mixed URCB/BRCB/process
Read/Write, independent endpoint/data permissions, malformed late values, short response retry,
duplicate/aliased/stale owners and source release. Named-list fixtures use actual virtual RCB
fields, original association visibility and explicit per-endpoint named permission. Shared
Define handling preflights original RCB/model projections and full response/storage, preserving
ordinary management denial and atomic retry after missing members or short replies. Optional
original BRCB history exposes extensions and updates enable/disable through the same runtime;
URCB history is refused. Actual native retained DATA with blocked transport drains the saved
mixed reply and rejects redispatch. Official-header C checks independent report scratch/table
passing and detached source lifetime. These are local bounded profiles, not whole-IED discovery,
independent multi-service/device, history-content or normative acceptance.

Native fresh logging has counted fixtures for original copied catalogs, source-independent
journal checks/tags, disabled LG state and source IntgPd/TrgOps, cleared caller schema scratch,
foreign graph/artifact refusal, short scratch retry, source alias/live-prefix refusal and fresh
installation against an identical replacement's current static identity. The existing process
startup checkpoint correctly remains stale after replacement. A real native MMS connection
reads source LogEna/IntgPd and enables the installed LG after graph/plan destruction. An actual
logged model Write retains one record, preserves journal source origin and causes fresh LG
startup to refuse without clearing that record or publishing target prefixes. Official-header
C additionally constructs independent journal/control/LG/catalog regions and checks detached
source lifetime. These are local fresh-installation profiles; combined IED/settings routing,
managed live rebind, independent device/history/clock and normative acceptance remain separate.

Tracked native LG fixtures count allocation-free four-target startup/refusal/retry and copied
source after plan/graph release. Separate identical control/service/catalog reinitialization,
identical static-definition replacement and structural model publication invalidate the original
receipt. Authorized enable/period changes and actual retained journal appends preserve lineage.
Real native retained DATA exercises guarded catalog Read/enable after source release, checkpoint/
event alias refusal and rejection of a stale pending Write before LogEna changes. Official-header
C checks tracked owner-table passing, detached checks/text copies and separate teardown. Source
receipts remain distinct from access rights, history contents and independent whole-IED readiness.

The fixed-binding native model-publication extension has an allocation-counted two-LCB fixture
over one original journal. A Boolean-to-Integer candidate needs matching SCL source schemas;
a late source mismatch, omitted control consumer, active LCB and output aliases refuse before
the model swap or replacement checkpoints. The accepted transaction installs both source
generations/owner markers while preserving exact retained journal bytes. Old checkpoints remain
stale, new source origins survive plan/graph release, and the same actual pending MMS Read
refuses the old source before succeeding with the new one and returning the new Integer value.
The generated-header C consumer passes the new descriptor and checks missing-drain-set
refusal with preserved output/current receipt; it does not independently accept the composed
positive refresh profile. Plan-handle/owner alias admission occurs before typed plan/source views.
This is local fixed-binding publication evidence; independent/device acceptance of this
composed source-refresh profile remains separate.

The joint native model/data-producer profile shares the existing Rust model/definition/producer
coordinator with the full CO/SGCB path. Its local caller-memory fixture adds a candidate-only
Integer variable, creates a three-member DataSet, grows the original catalog, selects a new
source-qualified journal and resizes the original RCB in one publication. A late RCB membership
mismatch refuses the entire transaction without changing model/version/identities/source/history.
The ordinary live-model-only transaction refuses
that candidate-only definition. The accepted version is read through the actual native MMS
catalog router using separate LG and process requests on the same original connection; its
documented standalone mixed-batch refusal is unchanged. Old source receipts stay stale and
retained old journal bytes survive.
Removing an inactive nonempty journal refuses without consuming the staged model; explicit
history retirement permits the same transaction to shrink the catalog and publish the next
generation. These are local transaction/ABI checks, not independent combined-profile or device
acceptance. A generated-header C consumer also checks the combined descriptor and missing-source
refusal with preserved outputs/current receipt. Native CO/SGCB and RCB source-receipt integration
remain separately tracked.

The native compatible-service publication fixture additionally installs the original CO
group and two original SGCBs with different group/setting counts. It publishes the model,
three-member DataSet, resized RCB, selected LCB catalog and new source receipt together, then
reuses the retired model bank for another publication. Current setting inspection and idle
CO polling work after both generations without allocation or actuation. Active private edit,
overlapping CO/model or settings/source regions, duplicate service ownership and nonzero
administrative settings permissions refuse with old model/source/history/outputs intact.
The generated-header C consumer checks the added descriptor/symbol and missing-drain-set
refusal; the composed positive profile remains a local Rust-to-C-ABI fixture.

Native CO name retention is necessary for repeated row-bank publication: original model-name
references would otherwise point into a bank reused by staging. Native construction now copies
those names into original queried CO storage. A Rust fixture checks small-buffer refusal and
that successful copied Oper/domain names point inside supplied caller bytes, while the native
repeated-publication fixture exercises actual bank reuse and preserved control registration.
These checks do not independently accept changed CO/SGCB declarations, RCB source refresh,
complete device recovery or normative conformance.

The explicit report-source transaction is covered for both URCB and BRCB with reserved member
capacity. The graph fixture adds a new process variable and three-member DataSet, resizes the
original report, updates the selected LCB catalog and publishes fresh report/log receipts with
the same model/CO/two heterogeneous SGCB owners. A second publication reuses the retired row
bank. Old report receipts refuse while the new exact-plan receipt matches the actual model and
DataSet generation; late invalid report-plan selection leaves the original log/history/model
and fresh prefixes untouched. Existing nonempty inactive-journal removal refusal/retry is retained.

A separate ordinary transaction refreshes an array containing both original report classes
without replacing model rows. Duplicate targets, plan/RCB or checkpoint/RCB aliases and shared
fresh output regions refuse; both old receipts remain current. After success, stale original
receipts cannot mint another lifetime even with unused fresh outputs. Replacing them with the
current receipts permits the next transaction. These C-ABI calls are allocation counted.
The strict generated-header C consumer also constructs both report classes with reserved
capacity, positively renews each source in the original producer transaction and checks old/new
receipt state, as well as missing report-source admission for the graph entry point. No complete
independent combined-graph, retained BRCB-history migration or board acceptance is inferred.

Explicit retained-history publication is checked by the existing native MMS reconnect fixture.
It captures two old logical events, admits partial segmented delivery, relocates the original
history, disconnects, then publishes a different Boolean-to-Integer model before reconnecting.
Active history and conservative nonempty-history admission refuse; explicit disabled-history
preservation succeeds. The original stable principal/reservation and partial-report restart
continue to deliver the old EntryIDs, times and member values rather than current model bytes.
Duplicate history consumers and output/owner aliases refuse without consuming the stage.

Qualified host capture fixtures inspect the exact original per-record model/DataSet proof,
including after a changed-definition capture is refused. A core atomic-append/relocation test
checks copied record proof preservation and clearing after eviction/purge. The strict generated-
header C model-publication peer exercises both empty-history consumer modes and missing-record
output preservation; nonempty retained-history/model/reconnect acceptance is the local C-ABI
fixture described above. Ordinary preservation paths retain their history source/header gates.

The explicit graph/history epoch coordinator is exercised by the allocation-counted native SCL
graph fixture with original CO, two SGCBs, RCB/LCB owners and source receipts. A qualified event
from model generation 1/ConfRev 12 survives a refused source-plan, membership, history-map or
owner-alias transaction. Publication then changes the DataSet from one to three members and
admits a new capture under generation 2/ConfRev 42 while preserving the first record's exact
proof and EntryID/time. Another model publication retains both records. Two original MMS
connections deliver the old one-member report, disconnect, and resume with the new three-member
report, preserving their distinct RptIDs and captured values despite later process changes.
Core tests cover all four optional DatSet/ConfRev presence combinations on repeated append,
source/capacity refusal and mixed-epoch replay after lossless history relocation. The generated-
header C consumer checks the additive graph/history entry point's invalid request and unchanged
outputs. This is local acceptance through the public C ABI, not independent upstream acceptance
of the complete combined transaction or device acceptance; those gates remain open.

Explicit caller-owned Rust CO binding replacement has local full-table permutation and domain-
move tests over original endpoint storage. Duplicate final Oper, late canonical-reference and
cardinality failures preserve the complete table. A model/producer-coordinator fixture admits
the proposed CO table against candidate rows, refuses a late active LogControl consumer without
swapping rows or rebinding either endpoint, then publishes the domain move. Original ctlNum
replay protection still rejects the pre-move command, while a new command actuates the original
endpoint. Singleton tests cover successful replacement and refusal with retained SBO selection
or pending enhanced information. These fixtures do not independently accept renamed controls,
changed native SCL declarations, changed SGCB schemas or the new binding profile with nonempty
report/log/history targets. The existing common coordinator is reused; those broader gates remain.

Native C-ABI source-map tests additionally replace original CO names in the full model/CO/
two-SGCB/RCB/LCB/catalog transaction for both report classes. The BRCB variant retains the old
qualified record, captures under the new epoch and later reconnects/replays both records. The
second publication alternates both model and original CO name banks. Exact new CO metadata
routes and retired names no longer route, including after source plans are freed. A separate
CO-only fixture uses no RCB/LCB, refuses duplicate/count/out-of-range and output/owner aliases,
then renames/permutates two original controls across two publications. Old ctlNum replay is
still refused and new commands reach the mapped original owner after source-plan destruction.
Public ABI operations are allocation counted. Generated-header C compilation also checks the
new descriptors/symbols and refusal/output preservation. This is local C-ABI evidence; changed
SGCB schemas, CO policy/cardinality, wider independent renamed-control/combined-graph and device
acceptance remain open.

Rust SGCB declaration replacement has local tests for heterogeneous domain moves over original
retained settings and handlers. Candidate active-image and later-endpoint refusals, final-name
overlap, original name quotas and a late active consumer preserve the original graph and staged
proposals. Successful publication routes actual MMS Read/Write/edit/confirm/activation operations
through the new names while retaining earlier committed groups and activation history. Exact
retained schemas reject an integer-width change even when its current bytes fit both widths;
expired unretired edits also refuse. These tests exercise the shared producer coordinator with
empty report/log/history target arrays. They do not establish independent acceptance of renamed
SGCBs or full combined-graph/device acceptance.

The allocation-counted native graph fixture additionally changes both heterogeneous SGCB
domains and CO names with final DataSets, URCB/BRCB, LCB/catalog receipts and retained capture
epochs. Two publications use both internal declaration banks. Source/index/cardinality, retained
edit, producer membership and later source refusals preserve the graph and proposals. Explicit
SGCB source checks recognize the new graph only after publication. Source plans/graphs are then
destroyed and both original runtimes still activate retained group-two values through the renamed
bindings. A separate zero-RCB/LCB fixture performs three publications, overwrites the first bank
and activates the original retained typed values after all plans/graphs are destroyed.
Generated-header C consumers exercise budgeted initialization/preparation, insufficient
bank capacity and publication refusal with unchanged outputs. These are local public-ABI tests;
independent combined-graph and device acceptance remain open. Retained slot schema/
cardinality migration is outside the fixed-storage declaration profile.

`tests/interop/run-setting-declarations-peer-test.py` separately accepts the fixed-cardinality
renamed native SGCB profile against the clean pinned upstream public C client. Its native
common-IED/retained-DATA server performs three publications, frees all SCL plans/graphs and
then serves three real TCP associations over the same original model/settings owners. Each
normal/fragmented-WouldBlock profile completes 132 client checks and 79 dispatches with exactly
six original physical activations. Checks include new SGCB parent/ActSG schemas, retired-name
refusal, NumOfSG, private editing, confirmation before activation, supplied activation UTC,
retained groups across reconnect, invalid commands and explicit disconnect retirement of
unconfirmed edits. A fresh selection reads original committed values rather than abandoned
private bytes. Allocation counting surrounds native dispatch/actuation; the external test TCP
callbacks are outside that assertion. The supervisor requires both markers, matching counters
and an actually executed Rust test. The external client links only to upstream and contributes
no implementation to the library. Broader combined-graph, device and normative gates remain.

The same independent supervisor with `--graph` additionally accepts the fixed-storage BRCB
service graph after two publications and destruction of all source plans/graphs. Normal and
fragmented/WouldBlock modes each complete 198 upstream-client checks and 114 native dispatches
over three TCP associations. One AA list spans original renamed CO, both renamed SGCBs, BRCB,
LCB and ordinary process data. The client verifies the new CO schema, retired-name refusal,
SelectWithValue/Oper and one original-owner CommandTermination. The application explicitly
completes that enhanced command; no implicit completion is assumed.

The client receives the retained old one-member and new three-member BRCB payloads with distinct
original EntryIDs 11/12 and RptIDs, including exact boolean, 13-bit Quality and integer values.
Resume uses EntryID 11 after connection loss. Native retained-record proofs remain covered by
the local epoch fixture; this wire profile does not request ConfRev/time in report OptFlds.
LCB IntgPd read/write and current LogRef route to the published selected catalog, and three
time-range ReadJournal queries return its empty journal using an explicit BinaryTime converter.
Exact-owner disconnect retires abandoned SE authority and AA lists; newly defined same-name
AA lists and committed groups work on subsequent connections. Native checks confirm six SGCB
activations, one CO callback/completion, two delivered history records, no history loss/purge
and equal dispatch counts under fragmentation. All native dispatch/actions are allocation
counted. The same supervisor's `--live` extension adds a fresh source-qualified URCB from the
published plan to this route. Two MMS process Writes append original LCB records; the independent
client checks exact EntryID/BinaryTime/tag/value content, time-range and start-after queries across
reconnection, and current three-member URCB GI payloads. Original BRCB replay still returns its
earlier captured values. Between the first and second associations the server copies the first
journal record and its append interval, deinitializes the journal and source binding, then restores
both from that checkpoint using the published SCL plan. In both transport profiles the upstream
client subsequently sees the restored record and the new record by time range, and sees only
the new record with the original first record's StartAfter cursor. Between the second
and third associations the server restores both records from a second checkpoint and
the client repeats the range and exclusive-cursor checks.
Equal process Writes append nothing; absent record metadata refuses
single and multi-parent ordinary Writes without changing retained model values or histories.
The mixed process/LCB Write commits and logs the first member before refusing active LCB
reconfiguration in the second member, preserving indexed outcomes.
Normal and fragmented/WouldBlock modes each pass 269 client checks and 146 native dispatches;
native operations remain allocation counted. Broader URCB/journal interleavings, source-coordinated SGCB report/log event
matrices, changed policy/cardinality, device and normative gates remain open.

`tests/interop/run-setting-events-peer-test.py` independently accepts fixed original native
SGCB event publication into installed URCB/BRCB windows and shared LCB journals. The pinned
public C client activates two heterogeneous retained groups and verifies four sparse event
reports with exact values, sequences, class-specific reasons and supplied BRCB EntryIDs. It
reads all source/producer identities, typed assignments, active-group fields and supplied UTC.
After reconnect, journal capacity refuses activation without a physical callback or model
change. Switching both catalogs to another original journal permits the same activation;
old records remain readable through an inactive destination. Normal and fragmented/WouldBlock
modes each complete 185 client checks and 34 native dispatches, with exactly three physical
activations, four event reports and six records. Native dispatch/sampling/scheduling are
allocation counted. The comparison explicitly selects context-tagged ReadJournal variables;
the separate untagged profile is not inferred. This accepts frozen event-window delivery,
with persistent capture/resume checked by the separate extension below. Wider source-reengineering/
history/clock/loss combinations, device and normative gates remain open.

The `--history` extension accepts persistent BRCB capture in that same native SGCB/report/log
route, using explicit fixed-engineering member descriptors. The application starts local
buffering; capture continues across disconnect and while remote RptEna is false. A stable
principal and timed reservation permit EntryID 1 recovery after reconnect. The client receives
retained record 2 with its original value 230 after a later activation changed the model to 210,
then receives new records 3 and 4. Event EntryIDs/times remain original; delivery SqNum restarts
for the newly enabled session. Each normal/fragmented profile completes 210 client checks and
36 native dispatches, with four physical activations, six report packets and eight journal
records. Native checks confirm four retained BRCB records, zero loss and three resumed deliveries.
The owner-free C capture operation shares the original legacy admission engine; missing local
buffering and wrong class preserve output/history. No named-source proof is fabricated. Qualified
SGCB event staging is checked by the separate named-source extension below; combinations with
source reengineering remain independent gates.

The supervisor's `--qualified` extension exercises the native named SGCB/report/log entry point
against the same pinned client and original recovery scenario. The actual original registry is
borrowed from the common member; installed RCB service metadata supplies DatSet/ConfRev. The
shared admission engine validates complete projections and exact prepared SG source/selection
membership before physical activation. Native checks require all four BRCB records to retain
model namespace 7001/generation 1, their original DataSet identity and ConfRev 12. Normal and
fragmented/WouldBlock modes each complete 210 public-client checks and 36 native dispatches,
with six report packets, eight journal records, zero BRCB loss and three resumed deliveries.
Capture while remote-disabled uses the original qualified buffered-history operation.
Local allocation-counted tests also refuse late stale/foreign identities, wrong source mappings
and source arrays overlapping model/workspace storage without any actuator or retained mutation.
The generated-header consumer checks descriptor refusal and reply preservation. These prove
the bounded structural-source profile; wider source-reengineering/epoch migration, device and
normative gates remain separate.

The optional MMS SCL report bridge has project-authored loopback tests for explicit
indexed/nonindexed RCB selection, URCB/BRCB class preservation, successful acknowledged
activation/release and rejection of live ConfRev or full ordered membership mismatch.
For both report classes, mismatch tests read back disabled RCBs on the same association.
Additional local TCP fixtures exercise async activation/release and ConfRev refusal
for both classes, polling wrong-client rejection, single completion and disposal of
pending reads on cancellation or the fixed original deadline. Preparation rejects an
excessive full-member source scan before publication. Blocking, polling and async
share the read-only preflight engine. A separately compiled native C consumer/server
pair, linked only to our DLL, passes six Windows GNU profiles: both RCB classes with
successful setup/release, ConfRev mismatch and member mismatch. It checks copied plan
lifetime, terminal whole-array extraction metadata, size probing, unchanged failed
outputs, handler/configuration/busy admission, single completion and disabled readback.
`tests/interop/run-scl-report-test.py` reproduces those local profiles; no upstream
implementation is linked or copied. Independent engineering-tool acceptance and remote
atomic configuration guarantees remain open.

Implemented workflows and their memory, lifetime and cancellation contracts are in
[the user guide](USER_GUIDE.md). The [roadmap](../ROADMAP.md) lists only outstanding
implementation and acceptance. Supported IEC service profiles remain **PROVISIONAL**
where controlled sources or independent evidence are missing.

| Area | Local evidence available | Acceptance still required |
|---|---|---|
| BER / OSI / Presentation / ACSE | Shared core/owned engines, caller-buffer rollback, fragmented negotiation/data/release/abort and owned-peer tests | Independent profile/lifecycle matrix and resource measurements |
| Core MMS | Initiate, correlation, negative PDUs, raw composed runner, Status/GetNameList, recursive Data, ObjectName, Read/Write and named-list request/response codecs with bounded AlternateAccess, core InformationReport, resolved type discovery/value validation, file services, ReadJournal, caller-memory typed client metadata, whole-query journal traversal/cursor history with typed admission and caller-buffer records/local range/filter selection and explicit atomic model/journal snapshots and aggregate/member caller-model authorization guards, typed server dispatch, caller-buffer named values/local batch transactions and association-isolated retained named lists with model-bound Read/whole-value and staged path/range/opt-in disjoint branch Write and selection paths, range projections and opt-in experimental branch Structure output; core/alloc equivalence, malformed/quota and operation lifecycle tests | Remaining typed services, normative selection/projection/branch verification, full IEC data-set/report runtime and caller-owned IED storage |
| Owned IED client/server | Local association, Read/Write, discovery, reports, controls, SGCB, journals and files through blocking/polling/async adapters | Independent complete-workflow, failure and protected-service acceptance |
| Server process events | Declaration triggers, aggregate deadbands, settings callback admission and report/log rollback regressions | Remaining mutation paths and cross-edition normative verification |
| Control lifecycle | Four models, owner cancellation, due-command fairness, disconnect and explicit detached execution regressions | Verified refusal causes and independent termination/scheduling acceptance |
| SCL and static construction | Source spans/cancellation, Rust/C static tables and original Rust/C11/C++17 consumer fixtures | Complete CDC/LN/edition rules, official source identity/rights and independent engineering tools |

The Windows GNU engineering corpus check generates, compiles and runs Rust and C11
consumers for 20 original SCL fixtures spanning Ed. 1 and Ed. 2.0–2.2. The
consumers compare the embedded XML against the original bytes. This records local
generator coverage. Independent tools, authorized schemas and vendor exports remain
R2.5 acceptance requirements.
| GOOSE / SV | Local framing/runtime/malformed/PCAP and caller-storage tests | Independent numeric-profile, physical Ethernet, load and deadline acceptance |
| C ABI and bindings | Local C consumers, fragmented callback transports, capacity/alias/lifetime checks and Python binding tests | Frozen ABI, complete boundary matrices and installed cross-platform consumers |
| Portable builds | Core and no_std + alloc profiles; Cortex-M0/M4F compilation and host fixtures | Real device adapters/execution, measured memory/stack/allocator budgets |
| TLS / security | Selected local chain, authorization and failure fixtures | Complete PKI/CRL/deployment profile and independent protected-service acceptance |

Current local acceptance checks include Windows GNU workspace tests and strict Clippy,
isolated core/alloc suites, Cortex-M0/M4F compile checks, the standalone C driver,
Python bindings against a rebuilt DLL, and the handbook/API link validator. The external
XSD test is explicitly opt-in and ignored unless its caller supplies a processor,
schema bundle and document; it cannot count as a successful schema validation by absence.
The [external corpus supervisor](DEVELOPMENT.md#external-xsd-corpus) separately accepts all
20 original fixtures across Ed.1/2.0/2.1/2.2 and executes that opt-in Rust backend entrypoint.
These external tests and the four peer entrypoints are exercised separately from default
workspace discovery, which continues to list them as ignored.
These checks do not establish independent conformance or physical-device execution.
Repeat the [validation workflow](DEVELOPMENT.md#validation-workflow) on the release revision.

The locked security baseline uses rustls 0.23.45 and time 0.3.47. These contain the
fixes identified in [RUSTSEC-2026-0285](https://rustsec.org/advisories/RUSTSEC-2026-0285.html)
and [RUSTSEC-2026-0009](https://rustsec.org/advisories/RUSTSEC-2026-0009.html).
The latter affects RFC2822 parsing; the library uses RFC3339, and nevertheless keeps
the patched dependency without an advisory exemption. The corrected dependency graph
requires Rust 1.88. Cargo-machete and dependency/source/license checks run on ordinary CI
pushes and pull requests. A passing advisory scan describes the database/lockfile it
examined, not an assurance against undisclosed future vulnerabilities.

### Pinned-peer resource limits and discrepancies

The owned small-TPDU large-FileRead stall is independently attributed to the pinned peer's
COTP transmit preflight. Its server extension buffer holds 66,000 bytes (configured MMS
maximum 65,000 plus 1,000); the preflight requires the complete segmented batch to fit before
sending even its first fragment. At TPDU 256, a final 64,184-byte file response uses a
64,222-byte TSDU plus 254 seven-byte TPKT/COTP headers, exactly 66,000 bytes. A 64,185-byte
file requires 66,001, and neither the peer's public client nor our owned client receives a
FileRead response before timeout. The observer confirms one original Read, no reply and no
retry. This is a peer resource refusal, not an attributed Rust reassembly failure.

`run-file-resource-peer-test.py` exercises 13 profiles with the peer's own public client and
our original owned IED client. The public probe's only wire edit is an explicit CR TPDU offer;
CC confirms the same size, and all other frames pass unchanged. Our client selects its TPDU
through the original configuration, with no wire edits. Both reproduce the exact adjacent
boundary, the 65,539-byte timeout at TPDU 256/PDU 65,000, and successful complete transfers
at explicit PDU 64,000 or TPDU 1024/2048. Successful bytes and FileClose are checked; timeout
preserves the original owned destination, removes temporary output and performs no replay.
The observer propagates TCP half-close in both directions. Expected peer timeouts are
negative resource-attribution evidence, not successful interoperability.

The native caller/managed file profiles offer MMS PDU 1024, so their responses fit this
buffer at TPDU 256. Their separate progress-aware polling avoids sleeping on positive I/O.
Neither case justifies changing library protocol defaults, silently reducing negotiated
limits, retrying an uncertain request, or claiming acceptance on other peers/platforms.
The example exposes explicit `--tpdu-exponent`, `--mms-pdu` and `--timeout-ms` options;
applications set the corresponding original configuration and operation deadline directly.

Empty Open and Rename are now attributed for the selected build. A disposable public-client/
public-server probe, separately linked only to the pinned peer, opens an empty file and gets
FilePositionInvalid, then gets access denied deleting it on that association. After closing
that association a fresh public client deletes it successfully. The selected peer installs a
read resource before its position-at-EOF check, and the error path retains it until connection
cleanup. No guessed handle is sent. The selected generated stack configuration disables
Rename (`MMS_RENAME_FILE_SERVICE=0`), and our client observes a correlated Reject. These peer
behaviors are not normative requirements or successful empty-Open/Rename acceptance.
Local disabled-file-service handling produces a correlated Reject without silently
dropping an otherwise usable association; upload runtime failures retain the documented
disconnect contract. This behavior has local regression evidence, not new normative acceptance.
The full peer suite checks the selected public peer's constructed Conclude refusal limitation
in separate blocking and async profiles. Those profiles require one constructed 0xad refusal
on the wire, the peer's timeout and server EOF. Explicit primitive 0x8d compatibility completes
refusal, continued MMS and clean release for both roles. Independent reception of the constructed form is recorded below.

#### MMS association and shutdown evidence

Local fragmented-transport tests cover async association acceptance/refusal, report
delivery during Conclude, explicit retry after refusal and user Abort through peer EOF.
A loopback TCP test verifies that cancellation and future drop each release the
readiness registration for the current phase. The Windows GNU C ABI loopback tests
cover both blocking and polling close. A constructed refusal retains class 9 and
code 1, permits a subsequent read and allows explicit close on the same association.
An inbound primitive refusal produces a protocol failure and the association is no
longer usable. The C ABI tests use the library's own example servers.

The pinned upstream Windows loopback rerun passed MMS Abort and both blocking
and async primitive compatibility cases. For constructed ConcludeError,
the blocking and async scenarios reproduced the expected upstream timeout.
On Windows GNU x64 and Debian x64 (WSL), the independent otfabric/go-mms client
at `7f639f4d4b058f89578366f5692e2f7192c8e91d` associated, ran Identify and
decoded the Rust server's constructed ConcludeError as class 9, code 1, with
no invoke ID (API value 0). Its public Close terminates the association after
refusal. A subsequent Identify returned ErrClosed. The server reported a user
PeerAbort with no diagnostic and released its admission resources. The example
requires a graceful release for exit status zero, so this test checks its specific
Abort outcome and the expected nonzero exit.

A second profile exercises the blocking public client from
[csp0924/iec61850-rust](https://github.com/csp0924/iec61850-rust/tree/824e96eac2b5aa49061e407d39c67321a9adfc86)
against the same server on both platforms. The first disconnect returns
`ConcludeRejected` and preserves the Connected state. Read of
`DemoIEDLD0/LLN0$CF$Cfg$setVal` returns Boolean false under the original
association ID. The second disconnect succeeds. The server independently records
one admission, one association, one refusal, positive Conclude, release and EOF.
This client identifies the refusal by its constructed tag. The go-mms profile
separately verifies the class and code. The demo peers advertise an 11-bit
ParameterCBB with the same four capability bits set.


The session receiver accepts transport-disconnect PI 17 values 0x03 and 0x0b
for user abort with transport release. The latter additionally sets the no-reason
bit. An absent user-abort flag or reserved high bit remains unsupported.
[ITU-T X.225 §8.3.9.3](https://www.itu.int/rec/T-REC-X.225-199511-I/en).

Build the pinned peer with `tests/interop/independent-selected-peer-test.py
--build-for windows` or `--build-for linux`, place the clean linked csp0924 revision in
`target/r13-peers/csp0924`, then run `tests/interop/run-independent-conclude-peer-test.py` on the target OS.

#### Named report-group recovery

Named report-group recovery waits for each public RCB sampling wake on the actual library
clock. Both fair turns use the same due timestamp, and atomic capture waits for the next
published wake. An independent coarse-clock fixture (50 ms quantum) exercises the same
reconnect/history/atomicity barriers without assuming `Sleep(3)` advances that clock.

The [owned-report peer fixture](../tests/interop/run-owned-report-peer-test.py) runs an
[original public-API C consumer](../tests/interop/upstream_owned_report_client.c) against the
actual owned `StdIedServer`, with a source-authored SCL model. Eight retained records and eight
queued fresh events produce 16 initial reports; a new association selects EntryID 12 and
receives four original retained records, then requests GI and receives EntryID 17. The client
checks sequence, EntryID, original timestamp, Boolean value, reason, data-set name and ConfRev;
both associations release cleanly. The host verifies 17 retained records and no pending events.
The comparison executable alone links the clean pinned public peer; the library/firmware does
not. Local regressions additionally cover short-output rollback, interleaved process updates,
capacity eviction, protected segmentation, integrity scheduling, disconnect before queue
admission and durable checkpoint compatibility. This is functional evidence for the declared
fixture, not large-capacity load/cancellation latency or normative conformance acceptance.

The extended owned TCP workload uses all history/pending combinations 8/1024/16384 and three
repetitions per Windows GNU Debug/Release. Its 54 observed runs independently check 627246
report deliveries, each complete initial burst, the original four-record reconnect suffix,
GI, expected retention-capacity overflow and three orderly releases per run. Concurrent
second-client Read/schema requests use the actual served declaration. Host checks include
zero pending events, bounded retained count and unchanged admission/owner/report state with
allocation-free caller-boundary cancellation. A stable project-source fingerprint and pinned
comparison executable hash identify the observations; partial or mismatched matrices cannot
publish a complete result. The guide gives measured distributions and timer/allocation scopes.
Neither burst mode observed pending-frame waiting; an intentional consumer hold is not
evidence of transport-pressure handling. Continuous producers, larger payload/snapshot/eviction
worst cases, endurance, Linux and normative conformance are outside this workload.

The independent driver-pressure fixture separately forces `WouldBlock` at the existing
`ByteStream` boundary, uses real TCP for unchanged bytes, and limits each transmit prefix to
31 bytes without reducing model or transport quotas. Both fresh/replay holds are mandatory.
Thirty-two host turns and cancelled/expired operation contexts preserve exact pending bytes,
owner, sequence and queued events, with no owner receive call before admission. A public
IED update appends a new event and changes the real served value while sending is blocked.
After reopening, the pinned public client verifies 17409 initial records, four resumed records,
GI, expected overflow and three orderly releases per case; its observer sees the updated model
and GI reports that same value. Debug and Release both pass, with zero pending events and
16384 retained records. This evidence is for generic owned IED driver-pressure recovery and
partial transfer, not OS TCP-window saturation, cable loss or disconnect during the held frame.

### Corporate protection signal projection

The authored RAGS fixture declares an ACD with general, phase C and neutral.
The Rust projection tests distinguish absent phases, unassigned neutral and
instance overrides. The `protection-signals` profile in
`tests/interop/run-selected-peer-test.py` compares six assigned scalars
with a single MMS Read from an independently configured pinned upstream server.
General is true with direction ordinal 7. Phase C is false with ordinal −2.
The same Read includes the 13-bit Quality value (overflow, test and
operator-blocked) and all eight UTC octets for 1.5 seconds after the epoch.
Quality comes from the SCL template and the timestamp from the instance.
This tests the engineering projection against wire values on Windows and Linux.
The enum labels and ordinals belong to this fixture.

The SCL type-profile tests also exercise named ACT operation snapshots on
ABTS, ANSR, AREA, ASPF and CFPS. They check phase selection, instance overrides
on a shared template, absent optional operations and refusal of an SPS selector.

### Selected Write shape evidence

The shared owned/caller typed queue now checks known range/all-elements array shape before
transmit workspace mutation or invocation registration. Pure-memory regressions cover short,
long and scalar replacements, nested ranges, selected-work/depth quotas, explicit member
positions and the single-unnamed-branch alias. A raw-codec round trip preserves malformed
replacement cardinality for diagnostics; the typed admission policy then refuses it.
Caller registry/wire-queue checks reuse the refused ID; the owned client retains Ready,
emits no queued bytes and admits its original next ID. These are local engine guarantees.

`run-selected-peer-test.py` accepts all **38/38 declared profiles** against clean pin
`664aa00b447292afdf86330745df1b25328aa98f`. It records exact executable hashes, compiler
identity and actual per-profile results in `target/interop/selected-summary.json`.
The authored C model independently observes complete parents and siblings; the original Rust
client checks correlated IDs, result ordering, list attributes, readback and clean release.
This matrix is registered as `selected-access` in the full-suite supervisor; accepting it
alone is not a new complete full-suite run.
The full matrix passed on Windows GNU x64 and Debian WSL x64. Use
`--output-dir` for separate platform manifests on a shared checkout.
Two independent MMS server implementations were exercised on loopback on Windows x64
and Debian x64 (WSL). Both use their own unmodified service and selector logic.

| Server | Confirmed over MMS |
| --- | --- |
| [otfabric/go-mms](https://github.com/otfabric/go-mms/tree/7f639f4d4b058f89578366f5692e2f7192c8e91d) | A named domain list selects indices 3 and 1. Writing 444 and 222 by list name returns two successes. A list read and an independent server storage check confirm the parent becomes `[10,222,30,444]`. A direct sibling-branch Read returns service error 7/1. |
| [cB-Sigma TASE.2 simulator](https://github.com/cB-Sigma/iec61850-sim/tree/92530d85723c40afd8514ec45e3b89184a5eae1e) | One list member selects two components of a discreteQ point. Reading it returns both fields in the requested order (Flags then Value). The indication point rejects Write with access error 3 and its parent stays intact. |

The go-mms peer also refuses a list definition whose valid first member is
followed by a member with two sibling indices. In both domain and association
scope the Define returns service error 7/1, the subsequent attributes request
returns 7/2 and the full array retains its original values. On that same
association the client then reuses the domain list name for the successful
two-member indexed Write above.

The pinned C peer rejects a definition with two sibling indices on one member
in domain and association scope. The class and value for this refusal vary:
12/0 and 3/0 have both been observed. The pinned sibling-selector path returns
without setting a specific cause. The test requires a correlated service error
and a subsequent object-non-existent response for the list. The unchanged
parent is checked over MMS and in server storage. The Rust server's TCP regression
exercises association, domain and VMD list names with ordered-structure execution
enabled. A denied Write preserves the list value. An authorized Write to indices
2 and 0 returns one success and changes the parent from `[1,2,3]` to `[7,2,9]`.

In the reverse direction, the independent cB-Sigma MMS client defines one domain
DataSet member with two sibling indices (named index 2, then unnamed index 0) on
the Rust server with `OrderedStructure` enabled. It reads back the selectors and
the ordered structure. A Write with a Boolean in the second integer position
returns type error 7 and preserves the entire array. On the same association a
corrected Write returns one success. Reads of the list and the full array return
`{9,7}` and `[7,2,9]`, respectively. The client then deletes the list.
The independent peer script runs both directions on Windows x64 and Debian WSL x64.

Two further implementations were assessed from source. The dscsystems parser
rejects a second selection at the same level. The telcon-tase2 list-definition
decoder retains the variable specification and discards trailing member selectors.
Neither implementation was counted as a live peer result.
[dscsystems selector parser](https://github.com/dscsystems/go-iec61850/blob/374bb496b30a96814529b1e139e0cd52c14bc66d/mms/altaccess.go)
· [telcon-tase2 list decoder](https://github.com/janfietz/telcon-tase2/blob/c84e119564d80d2b5484fbb211ff0565945104c5/crates/mms-proto/src/mms/varlist.rs)

Two additional source checks bound the remaining search. The
[OpenEnergyStack revision](https://github.com/OpenEnergyStack/iso9506-mms/tree/e8e439ea68bde25fa25feee637c76b78d5274fe0)
lists its server library as TODO. The
[hupe1980 selector parser](https://github.com/hupe1980/iec61850-rs/blob/6461dfb4a2672e78049a44b32eef238fc5e68e21/src/proto/mms/alternate.rs)
requires one selection at each level. The pinned Sigma TASE.2 server's
[named-list Write path](https://github.com/cB-Sigma/iec61850-sim/blob/92530d85723c40afd8514ec45e3b89184a5eae1e/tase2/sim/sim.go#L1074-L1105)
retrieves the member names and writes each whole member without passing its
stored selector. Choosing a writable point there cannot establish the selected Write.
The same revision's [IEC 61850 simulator Write handler](https://github.com/cB-Sigma/iec61850-sim/blob/92530d85723c40afd8514ec45e3b89184a5eae1e/sim/sim.go#L690-L707)
iterates explicit variables and does not resolve a named list for Write. In
[go-mms at 90db030](https://github.com/otfabric/go-mms/blob/90db0300e65ce336fae362e1c0934820f1019347/internal/pdu/altaccess.go#L162-L190)
the selector decoder is unchanged from the tested revision.

The [IEC61850bean variable resolver](https://github.com/beanit/iec61850bean/blob/c5acb251b70e728d49b665a783c5e6fc90369e5c/src/main/java/com/beanit/iec61850bean/ServerModel.java#L358-L393)
uses only the first unnamed selection at a level. The
[csp0924 MMS model](https://github.com/csp0924/iec61850-rust/blob/824e96eac2b5aa49061e407d39c67321a9adfc86/crates/iec61850-mms/src/mms/pdu/common.rs#L1177-L1180)
represents one selector per level. These are source assessments.

The [PVKonovalov Go server dispatcher](https://github.com/PVKonovalov/libiec61850-Go/blob/4bed5af315b9ee4805c89ff320d43d890b5682be/pkg/iec61850/server/server.go#L685-L704)
handles GetNamedVariableListAttributes but returns a service error for
DefineNamedVariableList. Its [Write decoder](https://github.com/PVKonovalov/libiec61850-Go/blob/4bed5af315b9ee4805c89ff320d43d890b5682be/pkg/mms/server_pdu.go#L317-L367)
expects explicit variables. Installing a static list would therefore still
leave the required Write by name unverified. This is a source review.

The independent Python server open61850 0.9.29 accepts a whole-array Write
through a configured domain DataSet. Over loopback, the Rust client reads
`[1,2,3]`, receives a correlated unrecognized-service Reject (1/1) for a
DefineNamedVariableList with indices 2 and 0, and continues on that association.
It writes `[7,2,9]` through the static list, reads the parent, restores the
original and checks it again. The server independently checks its final array.
It closes TCP after ConcludeResponse, before completing ACSE release.
Run `independent-selected-peer-test.py --open61850-wheel PATH` with the pinned
[release wheel](https://pypi.org/project/open61850/0.9.29/#files).
The runner verifies its SHA-256 before importing it. This profile covers the
static-list write and dynamic-definition refusal on Windows and Linux.

Both clients check stored member selectors, delete the list and release the association.
R1.3 still requires a successful multi-branch Write by list name on a single independent
server. To repeat, place clean checkouts of the linked revisions in
`target/r13-peers/go-mms` and `target/r13-peers/iec61850-sim`, then use
`tests/interop/independent-selected-peer-test.py --build-for windows` or
`--build-for linux` and run the same script without arguments on the target OS.
The client accepts an explicitly encoded ACSE version 1 in the association response.

For an additional writable server, configure a disposable loopback fixture with
domain `LD0`, integer array `LLN0$MX$values` initially `[1,2,3]`, and a free
domain list name `LLN0$branches`. Qualifying the list with its logical node
allows a server to validate the owner before evaluating its member selectors.
The [independent C++ server](https://github.com/vicentevendramin/openiec61850/blob/5d25ca709a6f3c13f623a4bf18d0892a95847c92/src/server/services.cpp#L329-L345)
requires this name form. Its [member resolver](https://github.com/vicentevendramin/openiec61850/blob/5d25ca709a6f3c13f623a4bf18d0892a95847c92/src/model/mms_mapping.cpp#L81-L90)
rejects sibling selections. The [MMS_Goose C# Write handler](https://github.com/prakgrke/MMS_Goose/blob/d2e934ae94bd2d127e77b8689aed0ce64f205c5d/IEC61850MMS.Core/Server/MmsClientHandler.cs#L181-L221)
resolves one object reference and has no named-list member dispatch.
These are source reviews. Run `tests/interop/independent-selected-peer-test.py
--writable-peer 127.0.0.1:PORT` with its listening port. The Rust client defines
one member with selectors 2 and 0, checks both stored selectors and their order,
writes one structure by list name and verifies both the list and the entire
parent. On success it restores the array through the same list and deletes the
list. Reset the fixture before retrying a failed run. The default suite checks
the probe against the local Rust server. Independent acceptance requires running
the probe against a separately implemented server and recording its revision.

Accepted successful operations include index/range/component/path Read/Write, mixed ordered
results and whole named-list Write in both domain and association scope. Explicit limitations
are also tested, rather than converted to successes: unnamed multiple branches affect only
the first selection; named-branch/AllElements Read fail; branch-Structure Write returns 11;
component-only selected definitions return service error class 12/value 0. Array-selected
named lists preserve their queried selection metadata and selected Read results, but scalar
Write returns type error 7 for both members and leaves complete parents/siblings unchanged.
The pinned server's named-list Write path resolves full parent values without applying its
stored array/component selections. This does not justify removing those selections locally
or treating a fallback whole-parent Write as equivalent.

Four live profiles cover domain- and association-scoped lists on the same connection
as the explicit selections. Reversing unnamed branches to indices 3 then 1 reads
40 and writes 444 only to index 3. After a selected named-list Write returns two
type errors, an explicit Write to the two member paths succeeds. Reading the original
list then returns 222 and 111. In a mixed named-list Write the selected integer member
returns error 7 and the whole structure member succeeds. Full parent readback and the
independent server cache check confirm the selected integer and all unrelated siblings
retain their previous values. The client deletes each list before closing.
On each OS, 23 separate Rust server tests also passed for branch order, selected and
named writes, overlap, late refusal and atomic publication.

The independently linked public C client reproduces partial mutation for a short range:
`MmsConnection_writeArrayElements` returns `DATA_ACCESS_ERROR_TYPE_INCONSISTENT` (7), with
`MMS_ERROR_DEFINITION_TYPE_INCONSISTENT` (33), while `[10,20,30,40]` becomes
`[10,222,30,40]`. Both client readback and server cache observation assert it. The Rust typed
profile refuses the malformed shape before I/O and preserves the original parent. Negative
peer observations establish restrictions, not complete multi-branch/named-list interoperability.
The remaining acceptance scope stays R1.3; authoritative normative interpretation stays R0.5.

Six profiles independently exercise the explicit SCL source-array projection through the
original IED client's polling schema observation. The public C peer constructs a 3-element
array of gain/enabled structures, whole or indexed DataSet membership and an ordinary URCB.
Whole-array and indexed-parent successes assert actual observed column schemas, admission
identity and chosen gain=200 from a real DataSet Read. The indexed case also brackets schema
queries with actual RCB.DatSet/RptID observations. Negative profiles assert MemberType /
ArrayCardinality (expected 4, observed 3), MembersBefore / MemberMismatch, ReportIdBefore /
ReportIdMismatch and RevisionBefore / RevisionMismatch. After every completed refusal,
the original Ready association still reads the unchanged parent and releases cleanly.
An independent public RCB event callback observes zero SET_PARAMETER events; server cache
checks retain all original parent and sibling values. Chained SDO/DA/BDA dimensions retain
local coverage and still require the wider R2.5 external-tool/device acceptance. This live
peer evidence does not establish normative SCL/CDC/edition conformance.

### Aggregate Read and metadata authorization

The fixed server's protected dispatch checks the aggregate parent and contributing
flattened source declarations for whole FC/DO, subtree and component/path/array
projections. This closes the local parent-only aggregate Read authorization bypass.
Named data-set members and opt-in branch projections share this guard; a denied
aggregate produces no partial value. Ten original wire-level regressions cover
parent/leaf denial, excluded siblings, nested array selection, named sets, branches,
protected type and member descriptions, temporary-set ownership, and preserved
invalid-selector/direct-leaf behavior. Type queries require every contributing
source permission; named-list attributes also require the concrete set permit,
without partial metadata publication. Four additional original discovery regressions
cover per-name filtering before continuation/count/byte limits, all-hidden responses,
domain visibility (including set-only/journal-only domains), set scope/ownership,
LogRead permission and field-specific Report permission. These checks do not grant
member/value access from a visible set name. Four original management regressions
cover concrete DataSetManage target checks before definition/explicit-delete lookup,
atomic scoped deletion (association/domain/VMD), static/foreign-owner preservation,
absent-name denial, service-specific permission mapping and malformed requests.
### Protected MMS dispatch acceptance (R3.5)

The Windows GNU and Debian WSL runs cover the owned server, async reads against
two independently polled servers, and the native C server. The servers expose
identical SCL references. One returns MMS access error 3 for the protected leaf
and permits its sibling on the same association. The other permits the protected
leaf. Both decisions hold across repeated reads. The server tests above cover
association and domain scope, atomic named-list refusal, scan limits and hidden
continuation markers. Diagnostic tests check redaction of principals and object
references and omission of request bytes and continuation names from audit records.

The pinned upstream MMS client at `664aa00b447292afdf86330745df1b25328aa98f`
exercises the public C server in 41 Status profiles. Returning 2 from the native
authorization callback produces object-access-denied for both basic and extended
Status and leaves the status handler invocation count at zero. Identify succeeds
on the same association. Run `tests/interop/run-status-peer-test.py` for this
comparison and the two grouped Identify recovery cases.

Eight cases compare the complete localDetail BIT STRING for basic and extended Status. Payload lengths of 1, 2, 126, 127, 128, 254, 255 and 256 bytes pair respectively with 0 through 7 unused bits. Including the unused-bit count crosses the BER length boundaries at 128 and 256. The source builds were tested on Windows GNU and Debian x64 in WSL2.

The Windows GNU async MMS client suite passed 42 tests with local TCP enabled.
It covers cancellation and wake-registration cleanup at TCP/ACSE handoff and
unauthorized reverse upload requests without claiming a destination commit.
The async IED client drives the same MMS protocol against the polling server.

### Local regression checkpoint

The Windows GNU caller-owned BRCB loopback comparison at upstream
`664aa00b447292afdf86330745df1b25328aa98f` passed the history, segmented and
interrupted profiles. The client checked reservation and purge, offline
capture, reconnect/replay by EntryID and release. The segmented profile
checked sequence and continuation fields, EntryID, time and values on the wire.
The caller-owned RCB group comparison passed eight profiles against the same
upstream revision. These cover the control cycle and rollback, association,
domain and VMD named lists, mixed process data with per-member outcomes, and
joint report/log producers.
The hosted Windows GNU debug comparison additionally passed both
`--disconnect` profiles. A replacement upstream client replayed the retained
history after loss of the original process/socket with a held frame. Both
profiles verified release of the original slots and clearing of pending output.
The `--wire-pdu` run passed four hosted tests. Upstream raw MMS callbacks
verified negotiated limits of 2048 and 512 bytes and confirmed BRCB replay
resegmentation. An upstream client issued single-index MMS writes to the array.
Writing a projected element produced a change report. Writing its unselected
neighbor produced no change report before the next GI. After reconnect, the
BRCB replay preserved the change entry's ID, timestamp and sequence number.
In the migration case, changing the selected index and then renaming the
shared data set advanced the URCB ConfRev from 7 to 9. The upstream client
read the new member value through both the named list and GI, and verified
the disabled LCB's data-set and journal references after reinstallation.
The Windows GNU live-journal comparison passed all three owned client
bindings (polling, blocking and async) against the pinned upstream server.
Each observed eight recorded changes and three retained entries after
eviction. Reconnect returned the two entries strictly after a retained
cursor. Empty and evicted-cursor tails did not establish continuity.
The polling client also rejected a repeated cursor returned for a combined
range and continuation request. A fresh request on the same association
using the penultimate retained cursor returned exactly the last entry.
The native file comparison passed all 22 Windows GNU loopback profiles
against the pinned upstream server. Both C client APIs exercised empty,
513-byte and 65,539-byte transfers, stream cancellation, quota and access
refusals, missing files, lost final acknowledgment, and cancellation or
timeout after the source closed. Both C clients cancelled a 4,097-byte stream
after committing 1,004 bytes, closed the remote handle, then explicitly opened
the same file on the same association and verified all 4,097 bytes from offset zero.
The caller-owned SGCB comparison against the pinned upstream client passed
25 profile executions across three tests, including exact and runtime group
cardinality. The profiles exercise ownership, expiry and reconnect, selected
and named access, and rollback after application refusal or history pressure.
The C ABI SGCB declaration, joint-service and live-service comparisons passed
in normal and fragmented transport profiles against the same upstream client.
Each profile used three associations and verified six activations. The live
profile also verified two URCB reports and two retained journal records.

The BRCB loopback test `python tests/interop/run-owned-report-peer-test.py --kernel` requires real TCP backpressure on Windows GNU and Linux x64 (Debian WSL2). `StdTcpStream::set_send_buffer_size` requests 16 KiB per connection. The OS reported 16 and 32 KiB respectively. The upstream client pauses for three seconds. One run drains normally. The other terminates the client during replay on the first blocked write and checks release of both connections and BRCB ownership. The replacement verifies 16,384 retained reports and 1,024 pending events, then four resumed reports and one GI snapshot. Replay can repeat reports delivered before disconnection.

The owned report `--wire-pdu` profile enables raw MMS callbacks in a separate
build of the pinned peer. The Windows GNU run observed Initiate requests with
calling details of 2,048 and 512 bytes on successive associations and checked
each received report against the respective budget. The replacement association
resumed four BRCB reports by EntryID and received one GI snapshot. A separate
case in the same profile replayed one stored four-member report as one PDU at
2,048 bytes and two PDUs at 512 bytes. The peer checked both subsequence values,
MoreSegmentsFollow, entry identity, timestamp, sequence, inclusion and payload.
The pinned client populates the subsequence getter while its presence predicate
returns false. The local Rust MMS regression also covers a still-unsent tail.

The Windows GNU `python tests/interop/run-control-peer-test.py` run against the
pinned client passed 26 caller-memory control profiles and seven fixed-server
profiles. The caller profiles cover all four control models, scheduled activation,
invalid activation, mismatched Cancel parameters and disconnect policies. Invalid
activation and mismatched Cancel did not invoke the application action. The fixed
server profiles include diagnostics, scheduled termination and SBO owner isolation.

Versioned caller-model publication has local connected-runner evidence: the same MMS
association reads a Boolean, then an Integer after publication, then the original Boolean
after reclaimed row storage is published again. Generations advance without wrapping or
resetting, registration limits cannot be relaxed by the candidate, and original CO/SGCB
bindings reject a version change before actuation/output. Active reports/LogControls,
retained outbox packets and retained BRCB records refuse publication without changing either
model or their contents. Empty/bounded source-lease checks and generation/candidate refusals
preserve both models. Cortex-M7/core builds and a compile-fail retained-value example cover
the no-allocator API boundary. This local gate does not establish complete source ownership,
automatic service/dataset reengineering or device/kernel/peer drain.

Explicit CO reengineering has local connected-runner regression evidence. An idle endpoint
revalidates the same exact bindings after actual model publication while preserving its
successful ctlNum replay guard; older, unversioned, same-generation/unrelated replacements
and source-bound failures are refused. A two-endpoint group refuses a late incompatible
ctlModel without changing either binding, then rebinds both after reclaimed original rows
are published at a newer generation. Selected controls require original explicit expiry;
enhanced commands and pending information refuse rebind. Acknowledgement followed by
reengineering does not reset the monotonic output sequence, so an old token cannot acknowledge
new termination. These are local Rust runtime/model tests, not independent device acceptance,
native C bindings or automatic full CO/SGCB/RCB/LCB ownership/drain coordination.

Explicit SGCB reengineering also has local connected-runner evidence. A confirmed nonstartup
group is activated, a newly published startup process image is refused, and a later compatible
generation rebinds while retaining current committed values, active group and both activation
timestamps without reentering the actuator. A heterogeneous two-endpoint table refuses a late
active-value mismatch without partially rebinding; all endpoints still accept their retained
old model, then rebind together to a newer compatible generation. Six independent raw SGCB
metadata conflicts fail even though schemas match. Live/expired private edit authority survives
refusal until explicit original expiry, and a new selection cannot revive the old edit.
These are allocation-free Rust API regressions, not automatic cross-service transactions,
independent peer acceptance, physical drain or native SGCB reengineering bindings.

Joint local model/CO/SGCB transactions have six connected-runner regressions. Successful
publication advances the model and both original tables together, then the same endpoints
perform a control and setting activation against the new rows while retired rows retain
their original values/version. Late CO schema, SGCB active-image and enabled LogControl
refusals preserve both models, every binding and original producer state; an explicit retry
advances the generation once. Retained edit authority/missing source leases refuse without
expiry or discard. A separately published incompatible model cannot partially rebind the
two families, and a later compatible generation rebinds both. Individually valid groups
claiming the same ctlModel name are rejected as ambiguous. These tests cover the shared
core-only transaction; they do not establish automatic dataset/RCB/LCB migration, complete
source ownership, physical drain, independent peer acceptance or native C bindings.

The extended model/definition/producer transaction has connected-runner regression evidence
with nonempty CO/SGCB tables, a versioned dataset, RCB and LCB. Ten independent refusals are
exercised for each URCB/legacy-buffered profile: queued report, wrong reservation generation,
journal mismatch, CO schema, SGCB active image, candidate lineage, identity output capacity,
missing source lease, stale dataset identity and an active additional consumer. Every refused
operation preserves both models, all bindings/versions, report sequence/reference, retained
history, original definition and output; a retry using the same scratch and original owners
commits all directions with one generation advance. Report/LCB enabling occurs only on success;
explicit RptID/DatSet/ConfRev and dataset identities agree, counters/history survive and unused
identity output remains unchanged. A variable-removal fixture proves that unchanged final
lists are checked even without a producer: a retained reference refuses publication until
its definition is explicitly removed; the updated remaining list then binds the new model.
Compile-fail fixtures preserve the public prepared-model borrow and prevent access to the
internal detached commit payload. This is local core-only engineering evidence, not complete
source/catalog ownership, dedicated retained-history BRCB migration, physical drain, native
C bindings or independent peer/normative acceptance.

Native model publication reuses the original row initializer and guarded Rust swap. Local
allocation-counted fixtures alternate two internal row banks four times, copy inputs before
their storage is overwritten, and obtain Boolean/Integer(16) metadata over one original MMS
association. The same retained named-list identity and definition survive each publication;
a candidate removing its member is refused. Original undecided requests, active native RCBs,
enabled LogControls and nonempty report outboxes refuse before any live/output change, then
allow explicit quiescence and retry. Duplicate/overlapping owner regions, stale expected
generations and output aliasing are rejected. Malformed restaging clears only the inactive
candidate. The native region owns both banks through its ordinary deinit; no inter-arena
row pointer or private-state byte copy is used. An independently linked pinned upstream
client also accepts the actual public C server in `tests/interop/run-model-publication-peer-test.py`:
one connection, 25 requests, four model observations and three publications. It observes
Boolean/Integer(16)/Boolean/Integer(32) schema/value changes, variable addition/removal,
a second domain and retained named-list reads/identity. Supervisor barriers explicitly pause
the peer after each complete sequence; no reconnection or timing delay stands in for a barrier.
The C server explicitly enables the existing bounded extended-COTP-offer compatibility profile;
strict defaults, invalid offers and post-handshake changes have allocation-counted regressions.
Full source mapping, native retained BRCB history, automatic dependent-service reengineering and physical
drain/device acceptance remain separate gates.

Caller-memory discovery refresh reuses the original scoped/batch engines and caller arenas.
Original association-level regressions cover VMD/domain/association scopes, changed schemas
for a reused identifier, automatic replacement/removal of domains, empty replacement
catalogs, whole-observation publication and monotonic fresh invoke IDs. Dropped-session
IDs still block rebinding until explicitly retired; a late prior-generation response cannot
advance the new request. Terminal/deadline checks and batch-wide generation-overflow
preflight preserve existing results on refusal. A compile-fail example checks that a
borrowed schema cannot survive a mutable restart. These are local regression and Cortex-M7
no-allocator build evidence; broader independent refresh/fault matrices, application
model/producer quiescence and remote snapshot provenance remain open in R6.6.2.

The native discovery harness also exercises an original bounded Python wire oracle over
an association forwarded to pinned upstream. The oracle independently encodes catalog/type
replies; our codecs do not generate them and upstream does not generate their model changes.
Five exact complete observations on one connection (23 requests) cover name reuse with
Boolean/Integer(16) and Integer(32)/Unsigned(16) schemas, added/removed variables/domains,
an empty domain, an empty VMD and restoration. One-identifier pages enforce real continuations.
The C consumer checks exact current counts, names, leaf types/widths and absence of old slots;
oracle checks require monotonic IDs and completed original requests before advancing.
This controlled sequential profile is not upstream model hot reload, normative evidence,
concurrent remote consistency or full malformed/interleaving acceptance.

The native wire-oracle fault profile additionally records six refused observations:
same-page duplicates, cross-page duplicates, a three-page continuation cycle, an empty
continuing page, zero integer precision and a malformed Boolean schema after one accepted
schema. Two acceptance attempts on each rejected DATA preserve the caller output bytes,
pending ID and all accepted aggregate counters; no partial name/type observation is exposed.
Explicit cancellation retains DATA backpressure until discard; restart is refused before
discard. A real correlated upstream Identify succeeds after each refusal on the same
association. Generation seven completes after the proxy delivers an independently queued
upstream Identify ahead of a held directory response: misrouted discovery acceptance
preserves both original operations, then each service consumes its own response. Exact
supervisor gates require six refusals, seven Identifies, 23 discovery requests and complete
recovery. This is bounded malformed-schema/duplicate/cycle/reordering evidence, not all
envelope errors, all aggregate quota combinations or arbitrary concurrent service routing.

Owned SG/SE edit fixtures exercise initial status/selection/readback, metadata-checked
root Read/Write, local type/domain/constraint refusal without Write admission, admitted
write quotas, explicit Confirm and Release, automatic release readback, exact access
denial, engineering lease loss and distinct unpolled/pending Drop receipts. Shared SGCB
lifecycle recovery preserves possible peer effects. Selected-access fixtures cover index,
range/all-elements paths with structure components, complete root projection, no admitted
Write on local type/range failure, retained two-root metadata without query replay,
duplicate/count refusal before capture, exact aggregate byte budgets, partial retention
failure without publication, pending partial-capture Drop, lease invalidation/ABA and malformed selected Read. These
are local wire fixtures. The independent software results are in [SGCB software acceptance](#sgcb-software-acceptance).

Owned compound async tests drive original fragmented download, directory and journal
continuations: empty/multi-chunk files, FileClose-before-publication, confirmed quota
cleanup, inline reports, exact directory markers/duplicate rejection and signed journal
counts/cursors. Unpolled/pending-drop, expired admission, missing handlers and cancellation
exercise original transport ownership and readiness disarm. Runtime-neutral no_std+alloc
builds do not establish executor/device or independent workflow acceptance.

Fragmented async SGCB/BRCB tests exercise exact status/access codes, explicit commands,
fresh/resume readback and acknowledged release, interleaved reports and original token
identity. Wrong-client release, pre-mutation resume mismatch, missing handlers,
unpolled futures and pending-drop recovery preserve their declared admission boundaries.
These are local fixtures over existing engines, not independent ownership/edition acceptance.

Async buffered delivery fixtures cover complete early GI reports followed by positive
or refused Write acknowledgement, unrelated inline reports, renewed original-session
ownership and continuous next-report delivery without extra GI. Unpolled/mismatched
snapshot admission preserves the token; pending-drop abandons only the original transport.
Full independent segmentation/recovery/source/device acceptance remains open.
Async reverse-upload fixtures reuse the original fragmented scripted peer for empty,
512-byte boundary/multi-chunk sources, exact bytes and final ACK, unauthorized/order/early
ACK refusal, unpolled/admission receipt distinctions and lost-final-ACK Drop/cancellation.
Recovery preserves original identity, progress, source closure and uncertain destination;
these local checks do not establish remote durability or independent device acceptance.

Async control tests reuse original fragmented four-model metadata/command peers and
exercise explicit Select/Operate/termination, early negative plus Write refusal with
preserved diagnostics, same-parameter scheduled Cancel, wrong-client admission and
unpolled/pending-drop receipts. They do not establish independent control-model acceptance.

Owned/async URCB fixtures exercise the shared caller-memory lifecycle through actual RP
read/write mappings: initial enable/reservation checks, configuration, inline reports,
explicit GI and disable/release, original token identity, peer refusals before/after
reservation, invalid/unpolled admission and pending-drop. Blocking uses the same binding;
local evidence does not establish physical URCB ownership or independent report acceptance.

Shared owned RP/BR delivery keeps all existing BRCB regression cases. Async URCB cases
exercise early whole reports before positive/refused GI ACK, exact unbuffered-class
validation, 255-to-0 continuity without extra GI, renewed token ownership and pending-drop.
These local cases do not close independent recovery/device acceptance.

Local acceptance includes a combined Windows GNU verification pass and targeted
checks of affected suites after fixes or later additions. This is local acceptance of the documented bounded
profiles; it is not a frozen release revision, independent IEC conformance or whole-upstream parity.

Deferred final replies and accepted Cancel retain incoming invoke ownership on real lower
FIFO refusal, reject unknown IDs before queueing and allow explicit admission of the same
saved bytes after pressure clears. Reverse ObtainFile preflights outgoing Open before
reserving quotas/IDs; malformed source replies and outgoing PDU refusal preserve original
upload state and bytes. Final Close commits without requiring a fresh reverse ID. Direct
fault/size regressions and a fragmented fixed-client/server exchange with a 32-byte peer
receive budget cover long-source correlated rejection followed by successful upload on
the same connection. Local tests also verify retained fixed-server output under queue pressure.
The loopback `--caller-destination` matrix against pinned upstream
`664aa00b447292afdf86330745df1b25328aa98f` exercises twelve outcomes,
including exact nonempty commit, cleanup and explicit retry, and rejection of a reverse
Open that exceeds the 64-byte peer budget. The matrix also covers disconnection during
transfer and cancellation both before the first reverse Read and during reverse Read.
For an empty upstream source, the pinned
client's reverse FileOpen handler treats position zero as EOF and returns
`FilePositionInvalid`. The Rust destination sends no reverse Read or Close, invokes
no publication callback, and still answers Identify on the original association.
The opposite direction succeeds with the Rust source's explicit empty EOF response.
See the [directional MMS software checks](#directional-mms-budgets) for hosted recovery.
The fixed server checks local receive capacity and registered reverse invocation before
consuming source payload; repeated validate_server_response inspection does not retire
the original ID, and oversized/unknown replies preserve it until explicit completion.

| Check | Result / boundary |
|---|---|
| Rust workspace | Windows GNU all-feature/all-target tests and documentation examples pass. Linux GNU locked default/all/no-default all-target suites pass in the native-container profile below. Opt-in tests remain ignored in the ordinary suite and are run separately as described below. Formatting and strict workspace Clippy pass |
| Caller-memory profiles | MMS without alloc, all targets pass. Isolated core/alloc checks include selected-value validation, report/RCB/control/settings/file/journal workflows |
| Embedded compilation | Cortex-M0/M4F core and alloc protocol profiles and no_std + alloc server/SCL checks pass; no physical-device execution |
| Toolchain | CI checks base and isolated libraries on Rust 1.88, and all features including bundled SQLite on 1.89. Consult the run for the candidate SHA for platform results. |
| C ABI | Generated-header drift check, strict C11/C++17 header and consumers, CMake installation and shared/static/relocated consumers pass. Initial caller-region client has an allocation-counted complete local lifecycle and a compiled/running C11 consumer |
| Static construction | Generated complete C model compiles, creates with external FileStore, reads values and preserves admission/destruction ownership; generated C++17 consumer also compiles |
| Bindings | Current DLL: 122 Python tests pass, including all 109 native polling scenarios; five optional downstream-consumer integrations are unconfigured in this run. .NET library, Smoke and SntpSmoke have separate build/runtime checks |
| File peer | Thirteen supervised streaming/sink/filesystem profiles pass. Pinned public-API upstream peer: upload/download/delete/path/cleanup profiles pass. Native C polling uploads of 0/512/65539 bytes pass in normal, lost-final-ACK, post-commit cancellation and injected-deadline profiles |
| Caller producer peer | Eight pinned C-client profiles cover pure RP/BR atomic control and rollback, three named scopes, ordinary/RCB sequential recovery and joint LCB/full-LG readback with a late configuration refusal; report delivery/history and broader CO/SGCB/physical acceptance stay separate |
| Settings peer | Seventeen caller-memory, fourteen owned-async and nineteen each caller-memory/managed C SGCB client modes against the pinned C server; twenty-one independent public C-client profiles against the caller-memory Rust server cover model/history activation/refusal, projections/scopes/parent metadata, concurrent owners, expiry takeover, generation-qualified reconnection, mixed ordinary/setting workflows and heterogeneous multi-SGCB tables |
| External XSD | Twenty original documents pass the four selected external schema sets through semantic validation and manifest hashing; the opt-in Rust Ed.2.2 backend entrypoint passes. Primary-source identity/rights and full semantic conformance remain open |
| Documentation tools | 18 tool tests pass; full Rustdoc/handbook build and internal-link validation pass |

The Linux GNU native-container profile uses Rust/Cargo 1.99.1, Debian 12 and libpcap
1.10.3. The workspace and cached registry are mounted read-only, build output is separate,
and tests run without external network access. Local loopback exchanges remain enabled.
Each workspace command uses `--locked --all-targets --no-fail-fast`, with serial test cases:

| Linux profile | Passed | Ignored |
|---|---:|---:|
| Default features | 2444 | 31 |
| All features | 2485 | 31 |
| No default features | 2443 | 31 |
| All-feature doc-tests, separate `--doc` command | 57 | 0 |

The three ordinary profiles cover overlapping cases and are not additive coverage totals.
The 31 opt-in peer/load/profiling tests require their separate configured runs; they are not
counted as successful here. Workspace feature unification can enable std/alloc through
dependents even with `--no-default-features`; isolated core/embedded checks remain separate.
Doc-tests run after the workspace profiles with exclusive build ownership and a consistent
Cargo home. CI configures the same three runtime profiles and separate doc-tests on macOS,
with results recorded per commit. This Linux baseline does not establish
installed-package, independent-upstream, physical-device or real-time acceptance.

The owned journal history assessment uses original fragmented MMS AARQ/ReadJournal pages
to capture checkpoints, then explicit RAM metadata fixtures for its external append-only
profile. Checks cover all four verdicts, equal timestamps/nonmonotonic opaque IDs, original
IED/MMS association fencing, source/history/query changes, stale/future/regressing metadata,
retained-anchor removal versus unread-position eviction under an admitted dense contract, bounded copies and exhausted
position metadata without wrap. Assessment leaves original quotas/deadline and transport
write counts unchanged. These fixtures verify the evaluator, not a production history source.
<a id="log-history-recovery"></a>

`python tests/interop/run-lcb-peer-test.py --live-journal-only` additionally exercises the
separately linked pinned upstream's real logging/retention/cursor workflow: original nonempty
pages and empty tails remain Unverifiable without external history evidence. The live
matrix runs owned polling, blocking and async clients. All three verify exclusive
continuation and empty or evicted tails after reconnect. The polling case additionally
checks selector/reverse limits, the 128-byte no-progress boundary and interruption.
Local R6.6.12 coverage includes filtered EntryID recovery after reconnect in Rust
and C, a second interrupted handoff in the hosted C path, and exact retained-window
coordinates from the caller-owned server store. The Windows GNU C11 smoke client
exercises empty-store coordinates and preserves the result on invalid time input.
The Windows GNU DLL and the Linux GNU x86-64 shared library built in Debian WSL
pass the hosted ABI baseline at `96cc3f6695e4` with the journal checkpoint APIs.
On both builds, 1,172 existing prototypes remain compatible, all 1,211 current
declarations resolve and retain C linkage in C++, and C and Rust agree on 3,277
layout measurements and 74 constants.
Authenticated production adapters and positive filtered
recovery with an independent peer remain open under R6.6.12.

The server TCP test `retained_entry_start_recovers_after_real_store_eviction_and_tcp_loss`
uses the production local store, one record per page and three successive associations.
Both the unfiltered query and the variable-filtered EntryID query lose two connections.
After the first loss the store evicts the initial record. After the second, the retained
anchor permits all four original records to be published once, in order, within six
admitted reads and the original deadline. Two refusal cases evict the anchor or recreate
the journal under a new history identity with identical timestamps and EntryIDs but
different values. Neither admits a replacement read. The fixture supplies the history
identity. Caller-memory and hosted tests separately check that a reused anchor at a new
position cannot be revived by resubmitting the old coordinates.

Retained recovery additionally runs through actual fragmented ReadJournal requests,
accepted nonmonotonic-ID pages, EOF and a new IED/MMS association. Local RAM evidence fixtures
verify exact remaining count/cursor, original prefix plus tail publication, original cycle
history, no page refunds, exact accepted-byte/entry boundaries, empty final-page semantics,
latest-receipt invalidation and irreversible observed cancellation. Distinct pre/post-I/O
phase receipts prevent held Complete from escaping after source rotation or the original
deadline. Wrong phase and missing evidence perform no extra transport work. These are local
execution tests, not authenticated production-source/device acceptance.
Repeated-loss fixtures add an accepted page between disconnects, retain the original source
anchor independently of the advancing traversal cursor, and publish all four records once
after two reconnects. Five admitted reads, three accepted pages and exact encoded-byte totals
remain charged to the original deadline. Held post-I/O data and context-copy quota refusal
return the unique owner without permitting transfer; wrong association preserves it, while
explicit abandonment, observed stop and proven history loss prevent revival. A second
unanswered read exhausts the same page budget without another transport write. These remain
local RAM-evidence/transport fixtures; independent repeated-loss, authenticated adapter and
device acceptance remain open.

Dense-anchor local fixtures separately admit the dense-position source contract and advance
the source anchor after already copied records have been evicted. They cover two reconnects,
single-/multi-entry pages, final-page advancement and exact whole-query accounting. A fresh
post-advancement phase is required before releasing the held result; old phase receipts cannot
publish it. Source/history changes, skipped/regressing positions, frontier regression, future/
stale observations, missing anchors and u64 position exhaustion refuse without publication or
additional writes. Local/context-copy refusals preserve the phase; late cancellation disposes
the pending payloads without replacing the admitted anchor. A legacy source cannot acquire
dense authority through a later observation and retains its original polling behavior. These
are explicit RAM contract fixtures, not an independently authenticated dense production source,
ordinary MMS continuity proof, device validation or conformance acceptance.

Owned C recovery export tests drive fragmented callback transports through actual MMS
association, ReadJournal pages, EOF and replacement clients. The native scenario retains
opaque/nonmonotonic IDs and equal timestamps through two disconnects and two dense-anchor
advancements, then obtains the four-entry complete C snapshot after its source gate. Original
five admitted reads, three accepted pages and deadline are preserved. No-evidence polling does
not transmit; pending-event transfer refuses without modifying output. Separate cases reject
overlapping input/handle regions and outputs, source namespace rotation, exhausted original deadlines, dense record
gaps and copied-octet refusal. Identical clock callback/context is required, and a shared-domain
rollback retires the state irreversibly. These are native Rust-to-export/RAM-source fixtures;
ordinary source authentication, independent peers, production clock adapters, additional C
reverse/time/filter/association selectors and no-heap C recovery remain unaccepted.
Additional C query fixtures exercise explicit VMD/domain names, original four-/six-octet lower
cursors and positive count through two losses and dense-anchor advancement. Temporary input
buffers are overwritten/released before the first poll; exact wire names, cursor and remaining
counts are checked. A peer more-follows flag cannot extend a completed original count, and the
detached getter preserves the original count/lower cursor rather than the new wire cursor.
Invalid/reserved/reverse/mixed/overlapping selectors leave an existing query and write count
unchanged. Zero count/absent lower cursor omits both wire selectors. A count larger than the
resource entry cap is preserved on the wire but rejects overflow without a partial snapshot or
recoverable prefix. These remain local source-contract/export fixtures, not independent peer,
normative or production-source acceptance.
The existing C consumer additionally checks new descriptor layouts, links every new export
and verifies null-owner/output-preservation contracts against the generated header and library.
Its guard calls are not a positive independent source/recovery execution.

The history evaluator is shared allocation-free code rather than a separate caller
interpretation. No-default-feature regressions cover sparse-versus-dense missing-anchor
classification, coherent retained anchors, source/history changes, stale/future observations,
consumed-anchor advancement and position exhaustion. Sparse numerical gaps remain Unverifiable;
only the admitted dense contract can prove unread eviction by positions. Owned and C recovery
fixtures cover the same distinction, including preserving an unverifiable detached state.
Allocation-counted caller fixtures observe zero allocations during shared assessment, query
attachment/admission, response commit, checkpoint assessment, storage-bank repair, immutable
request-budget refusal and failed used-traversal reattachment. They preserve initial lower cursor,
whole count, deadline, pending/accepted accounting and hidden partial pages. Unsupported query
profiles cannot obtain a positive checkpoint assessment, and a compile-fail example rejects
mutation while a checkpoint remains borrowed. Cross-association caller-memory recovery,
source authentication and physical-device acceptance are not established by these fixtures.

The C RCB regression counts allocations while exercising URCB and all six buffered
startup/reservation policies through the shared Rust configuration, command and scalar
contracts. It covers copied input lifetime, original-ID/extra-result refusal, access denial,
confirmed negatives, pre-mutation resume mismatch, explicit pending abandonment, reports
interleaved with acknowledgements, Active lifetime beyond startup expiry and phase-deadline
transport fencing. Native C smoke consumes the exported entry points. Local fixtures do not
prove remote ownership enforcement or independent devices.

Caller report queue/router tests cover fixed partial deadlines, exact-boundary expiry,
changed-deadline/untimed-bypass refusal, clock regression and atomic all-stream sweep
preflight. Mixed URCB/BRCB queues retain unrelated tails, completed FIFO entries,
ring-head accounting, fair consumption and reception continuity through timeout recovery.
Original IED DATA routing retains unrelated request IDs and invoke/deadline state.
Native allocation-counted C scenarios also exercise the shared deadlines, original-client
DATA retention/retry, changed-deadline/untimed refusal, zero/alias/index output rejection,
atomic all-stream expiry and preserved complete FIFO/baseline.
Single-stream tests use the same timing core for both classes, covering deadline bypass,
ready-output retention, malformed partial cleanup and reset clocks. Fragmented original
URCB/BRCB report streams expire a partial while GI remains pending, then complete fresh
segmented output; current source checks still fence model loss and unsubscribe.
The allocation-counted native single-stream/RCB fixtures exercise timed raw and original
DATA admission, bound detached-input refusal, partial timeout during pending GI with
explicit same-source report reset for recovery, ready
publication preservation, deadline/expiry output alias rejection against both allocations,
clock regression and timer-triggered model/source revocation. Native C11 invokes all
single-stream timed exports; those local results do not establish device conformance. A C11 consumer invokes
all timed router exports; composed Rust sessions share the original IED routing API.
These are local no-alloc/core and hosted regression checks; independent source/device
and composed-lifecycle acceptance remain open.

Shared RCB metadata tests cover exact/stale IDs, complete-only publication, aggregate
response quotas, malformed/extra scalars, definitive mismatch/access failure and deadline
recovery. Fragmented guarded Rust URCB/BRCB resume fixtures retain the original subscription
through readback and report handoff, with GI interleaving, unsubscribe revocation and latched
model loss. Pending metadata survives deadline/lease loss until explicit original cancellation.
The existing allocation-counted C fixture exercises the same core capture.

C RCB metadata fixtures cover original RP/BR RptID/DatSet/ConfRev readback and dataset
attribute counts under a continuous engineering lease, copied complete-only publication,
aggregate response quotas, original-ID/extra-result refusal, definitive mismatch, pending
abandonment and latched lease loss. Retained report handoff refuses detached input/new epochs,
rechecks source provenance before copied output, supports reports during original GI ACK wait,
and revokes output when unsubscribe starts or the source ends. Calls are allocation-counted;
C smoke consumes all metadata entry points. These are local guarded-observation checks, not
remote atomic snapshot, authoritative engineering proof or independent/normative acceptance.

The shared transport-independent RCB lifecycle has local coverage for all buffered
fresh/purge/resume and optional-reservation policies, URCB startup, explicit GI/cleanup,
original-ID admission/retirement and retained mutation/reservation uncertainty. Existing
fragmented subscription fixtures exercise the same core; additional Read/Write regressions
reject wrong IDs and extra scalar results before original typed retirement. These checks
do not establish physical-peer ownership enforcement or atomic remote configuration snapshots.

The C caller-region journal-page interface has allocation-counted local coverage for
both explicit variable-tagging profiles, original-ID preservation, byte/descriptor capacity
refusal, page quotas, compound Data copying and continuation using the copied opaque
time/ID tuple. Separately assembled local BER covers event identities and empty annotations;
the native C smoke consumes the exported symbols. These checks use a local fixture and
do not establish independent peer lineage, normative tagging or device interoperability.
The C retained session shares the original Rust whole-query traversal and typed response
admission. Its serialized local regression covers copied immutable input lifetime, signed
remaining counts, completion at the requested-count boundary, cross-page native variable
indices, repeatable complete-only publication, duplicate/initial cursor and comparison/page/
byte quota rejection, exact-ID negative recovery and deadline transport fencing. These local
checks do not establish remote snapshot isolation, measured decoding budgets or physical peers.

Caller-memory complete ReadJournal collection has local fragmented acceptance for
signed counts, empty/negative final pages, snapshot lifetime and storage/cycle/ID/deadline
rejection. It composes the existing whole-query traversal and caller buffers: a rejected
positive page changes neither accepted usage nor retained bytes/invoke ownership; deadline
expiry between pages admits no request. Replacing an undersized unused page buffer permits
acceptance of the original retained response without another request, cursor change or ID;
terminal/empty replacements return their original storage. Portable C driver tests cover
callback-free recovery metadata and permanent orderly close even after cancellation/deadline.
Caller journal page/history bank migration moves retained storage owners without payload
copies. Local regressions cover pending-response repair, initial marker preservation,
occupied-bank rejection, cursor width repair, unchanged whole-query quotas and same-stream
continuation after partial transmit/receive errors. These tests do not cover reconnection,
physical devices or independently changing journals.

The initial C caller-region client composes the existing borrowed engine and keeps
all state/buffers/invocation metadata in checked external storage. Local full lifecycle
coverage includes fragmented association/Identify, response capacity refusal and retry,
correlated peer error, Conclude/Release, terminal transport failure and callback-free
deinitialization. Valid C calls allocate nothing in the dedicated counter regression.
The C11 consumer checks real exported signatures, region alias rejection and permanent
cancellation/deadline stops. The caller MMS/server profiles isolate the corresponding
arena APIs; remaining service composition, independent peers, physical devices and
ABI/unsafe release review remain open.

The C caller-region server reuses the borrowed responder with copied capabilities,
explicit association/request/Conclude/Release/Abort decisions and application-owned
stream callbacks. Local allocation-counted tests cover fragmented lifecycles,
rejection, NotFinished release, callback failure/invalid reply, retained large replies
without callback replay, deadline/cancellation/clock regression and final TX draining.
Invalid configuration, alignment, capability padding and region alias tests preserve
storage. The client sends a copied 850-byte Write through multiple bounded TPKT
packets to the shared Rust responder. A strict C11 consumer checks exported server
layout, initialization, terminal statuses and deinit; C++17 header inclusion passes.
These are local Windows GNU observations, not independent peer/device acceptance,
freestanding FFI evidence or completion of typed IED/model/report server arenas.

Borrowed client negotiation retains the peer receive detail independently of the
Initiate response bytes; Conclude refusal preserves it and teardown clears it.
The borrowed server exposes local receive and conservative negotiated transmit
budgets. Composed outgoing admission applies the transmit budget to requests,
responses, reports, journal/file PDUs and saved replies. Dispatch caps callback
scratch before entry, including the runner's complete PDU budget. Original local
tests exercise absent, zero, small and maximum-u32 peer details, independent receive
limits, preserved output/unrelated invocation slots and rejected-request ID reuse.
C allocation-counted coverage checks the effective 128-byte callback budget before
mutation and terminal failure without replay; native queries preserve failed outputs.
See the [hosted and caller-memory verification](#directional-mms-budgets).
Edition-specific normative acceptance is tracked under R0.5.

The C model arena copies scoped row names, explicit schema encodings and initial
Data, then attaches existing caller model/list stores and fixed Write/directory
workspace. Server dispatch composes the shared protected data/discovery handler and
typed adapter, including paired explicit TypeLimits and optional application-declared
Confirmed Error mapping. No new BER/MMS transaction engine or normative mapping is
introduced. Local allocation-counted coverage verifies copied input independence,
default-denied Write, complete two-row publication, late schema failure preserving
both rows, named-list owner visibility, retained attributes/schema and owner-specific
administrative cleanup. An unfit original-ID negative profile fails before model
mutation. Failed init publishes no magic and can be retried; short/aliased inspection
outputs preserve public values. Live private Rust state is not byte-copied in tests.
The strict C11 consumer checks the real model layout, copied inputs, output capacity,
region separation, owner cleanup and deinit; C++17 header inclusion passes.
These are original local Windows GNU observations. Automatic report/event/journal/
control/SGCB composition, richer native policy callbacks, independent peers/devices,
freestanding FFI and ABI/unsafe release acceptance remain open.

The C journal-store region composes the same protected discovery/model/list/logged-
Write/ReadJournal runtime. Original counted wire fixtures verify both explicit variable
encodings, copied journal identity, atomic two-row model/history publication, duplicate
entry/full-store refusal, retained value snapshots, owner isolation, independent read
denial, exact time/ID paging, once-per-time-selector application conversion and explicit
oldest-record removal. Metadata references point only into copied private workspace
and live only for synchronous dispatch; exported inputs/callback contexts are not
retained. A strict C11 consumer checks layout, init, empty usage, aliased outputs,
retention, region separation and single deinit. These are local Windows GNU observations.
No automatic LCB/report/event trigger or normative time/error/retention policy is
claimed; recovery import, fine native authorization, independent peers/devices and
freestanding/ABI/unsafe acceptance remain open.

C report coverage uses original local MMS fixtures for explicit-variable and named-list
InformationReport, copied values/access failures, and native BRCB segment metadata,
references, reasons and sparse inclusion indices. Capacity refusal leaves member/byte
buffers unchanged; retry succeeds without allocation. A pending Read survives multiple
reports and then completes with its original invoke ID. Invalid class/member limits and
region aliases are rejected. This does not establish independent report interoperability,
normative IEC conformance or physical-device acceptance.

The independent C report region shares the Rust assembler, tracker and stream binding.
Local allocation-counted coverage includes two-segment whole publication, sparse-member
index ordering, count/byte retry, URCB/BRCB wrap, duplicate/gap/overflow decisions, explicit
epoch reset, immutable expected RptID/data-set/ConfRev/size, wrong-binding/epoch/busy
preservation, skipped segment rejection and partial discard. Client DATA routing preserves
one pending Read across both classes before its original response completes. Aggregate
quota failure and deinitialization/reinitialization are checked, alongside real C exports.
The C router adds independent caller-region FIFOs and shared RptID routing. Local
allocation-counted coverage checks mixed URCB/BRCB interleaving, isolated partial failure,
full/byte pressure without eviction, client held-DATA retry after consumption, retained
confirmed Read, round-robin selection, repeated copies, ring-head advancement with a
partial tail, continuity at reception, full epoch reset and stale-epoch rejection.
Descriptor duplicate/class/epoch/count/alias rejection precedes writes. Strict C consumers
exercise the actual exports. Independent peers, physical devices and release review remain open.

Whole-name C scan coverage shares `CallerNameListScan` and typed original-client admission.
Local allocation-counted fixtures traverse all three scopes, preserve opaque descending
markers, reject duplicates without losing a pending page, interleave an unrelated Read,
enforce lease exclusion and page/name/byte/comparison budgets, copy only complete results,
retry insufficient outputs and cancel on correlated negative. End cancels only the owned
page ID. These fixtures do not prove remote snapshot atomicity, multi-scope/type discovery,
independent IED interoperability or device acceptance.

Configured C model discovery shares the original caller batch/scoped drivers and native
resolved-type walker. Local allocation-counted coverage spans all three MMS scopes,
terminal restart in the same region, shared cancellation, checked local generations,
retained-DATA and pending-operation refusal, old-ID reuse/late-reply refusal, empty
replacement catalogs and unaffected independent Identify completion. The generated C
header adds exports without changing the public progress structure. These lifecycle
checks use the original typed registry and batch engine, with no allocator or wire replay.
The coverage also includes
complete-only publication across scopes, exact copied names, retained recursive schema
trees without array expansion, count/byte retry, duplicate-scope/lease rejection and
unrelated Read admission/acceptance while an attributes request stays pending. A whole-
batch attributes quota failure preserves the original ID and earlier name progress.
Automatic C discovery adds allocation-counted catalog paging, exact domain order/markers,
duplicate-page rejection with retained pending ID, domain-scoped attributes, empty catalog
and empty-domain publication, scope-copy capacity retry and aggregate catalog byte refusal.
Catalog limits exceeding reserved scope capacity are rejected rather than clamped.
Remote snapshot/version consistency, normative CDC mapping, independent devices and release
review are not established by these local fixtures.

The Windows GNU and Linux caller-memory discovery tests use
`tests/interop/run-discovery-refresh-peer-test.py`. A separately linked upstream server
at `664aa00b447292afdf86330745df1b25328aa98f` exposes two domains and 266 variable
schemas. Repeated automatic and configured observations agree. The C client also checks
held-DATA cancellation, schema-byte quotas and correlated unknown-domain errors.
A scripted peer behind an upstream association separately exercises five changing-model
observations and seven directory/schema refusals.

The model/list profile reads both domains' DataSet definitions and compares their ordered
members. On the same association the client receives a local policy veto for the next
revision, checks that old definitions and ordinary restart are inaccessible, and attempts
a revision rollback. It creates a new domain DataSet on the upstream server through MMS.
After reauthorization, the client rediscovers the added list and its single member along
with the original two-member lists. Model revision notifications and admission decisions
come from the test application. Each successful observation spans multiple wire requests.

C SGCB primitives reuse Rust reference mapping, command values and status decoding.
Allocation-counted local fixtures verify five/six ordered fields, all four command mappings,
exact optional reservation and UTC copy, malformed type/range/cardinality/access refusal
without retiring the original ID, explicit Write access failure and invalid command admission.
They do not establish guarded edit-session recovery or independent/device interoperability.

The allocation-free SGCB lifecycle kernel now supplies request admission, fixed SE-write
budget accounting, status/scalar-Write transitions and conservative recovery to the bound
Rust session. Local kernel fixtures cover nonmutating preflight, pending/ID refusal, value
and metadata admission, write quota, Confirm with released/retained selection, explicit
Release/discard, range changes, occupied selection, original access denial, negative replies
and exact-ID owner retirement. These state fixtures do not replace association/domain/schema/
deadline/engineering validation or prove independent peer ownership/activation.
Independent acceptance remains work.

The C edit continuation shares that lifecycle and the existing reference, member selection,
root type, Data and typed original-operation engines. Allocation-counted local fixtures cover
copied SGCB lifetime, startup/select/readback, retained array/root metadata, selected octet Read
and SE Write, wrong schema/reference refusal, capacity retry/packet repair, fencing generic
getters/requests, write quotas, both Confirm selection profiles, explicit Release, occupied
selection, scalar denial, correlated negative and cancel/abandon. Native C exercises the edit,
engineering and snapshot entry points. Additional allocation-counted scenarios capture two
different SG/SE root schemas under immutable application lease evidence, reject duplicate
rosters and partial publication/Confirm, switch cached roots without I/O, preserve SG read-only
and selected SE validation, and retain original Write/Confirm IDs and uncertainty after
unavailable/model/association evidence. Polling refuses I/O after observed revocation;
restored evidence cannot republish an invalidated snapshot. These are bounded local
observations; no owner identity, actual external quiescence, remote atomicity/freshness,
device or normative acceptance is established. Independent native scalar/ownership
profiles are described with the SGCB comparison matrix below.

The shared control lifecycle supplies no-wrap association-number admission, exact-ID ACK/
negative/retirement, four-model Select/Operate/Cancel transitions, early/late termination and
normal scheduled-outcome reconciliation to both the bound Rust session and C control lease.
Kernel fixtures check stale candidates, exhausted sequence, wrong-ID refusal, conflicting
terminations and preserved uncertainty. Allocation-counted original-client C fixtures observe
four model mappings, copied command/origin/metadata, normal SBO token checking, scalar denial,
explicit wire Cancel, scheduled outcome and early/late/conflicting enhanced reports. Native C
exercises the exported control lease symbols. These local results do not authenticate supplied
profile metadata/token provenance, establish actual engineering quiescence, physical/independent
interoperability or normative control conformance. Additional allocation-counted C scenarios
observe all four models through original CF/CO query IDs, complete-only schema retention,
correction/retry before handoff, same-owner command preparation and preserved ctlNum history.
Aggregate-budget refusal retains the exact metadata DATA/ID. Continuous evidence is transferred
unchanged to command ownership; unavailable/model-changed and restored evidence preserve
pending read/Oper ownership and uncertainty while preventing I/O/publication. These local
callbacks do not establish actual external quiescence or independent/normative acceptance.

C file primitives share the original typed MMS file operation contracts and codecs.
Allocation-counted local fixtures verify five request mappings, multi-component names,
signed handles/positions, copied Open timestamp and Read octets, capacity retries retaining
ID/DATA/output bytes, wrong-service retention and component-count refusal. They do not
establish whole transfer recovery, reverse-file composition or physical peer acceptance.

C directory page fixtures count allocations around queueing/acceptance and verify optional
specification, exact copied continuation, multi-component names, raw optional timestamps,
three independent output-capacity retries, explicit response entry policy, wrong-ID retention
and empty final-page acceptance. They do not establish whole-scan duplicate/cycle/quota
composition, remote snapshot atomicity or independent/device acceptance.

Shared Rust owner-coordinated directory retention and the bound IED scan now use one
pure quota/duplicate/cycle admission implementation. Local retained-store tests verify
nonmutating preflight, prior-page/marker preservation after duplicate, concatenated-name
alias, stalled continuation, aggregate-name and destination-capacity refusals, repair with
an empty final page, complete-only publication and unchanged rejected destination bytes.
Association correlation/deadlines remain the external owner's responsibility.
Shared admission also caps cumulative filename pair comparisons and conservatively charges
both full names before comparing. Local tests cover same-page and cross-page accumulation,
exact boundaries, count/byte exhaustion with unchanged destination/history/counters, and
zero-budget single-name/empty-final-page completion. Preflight/refused attempts preserve
accepted-work counters; application retries add separately bounded work. Decoding and
wall-clock costs are not represented by these comparison quotas.

C retained directory continuations locally enforce that ownership through the original
client lease. Allocation-counted fixtures verify copied specification across calls, exact
retained marker, duplicate/cycle admission before ID retirement, repaired final page,
complete-only publication, three independent output retries, global component indexes,
repeatable whole-result copies, local owned-ID cancellation and correlated negative cleanup.
Allocation-counted C fixtures also cover comparison-count/byte refusal before ID retirement,
unchanged accepted-work accounting and an empty final repair on the original ID.
These fixtures do not establish physical peers, hard CPU-time bounds or release acceptance.

Shared whole-download retention uses the bound/streaming Rust chunk-admission policy.
Local store tests cover empty/multichunk exact EOF, Close-gated publication, refused chunk
repair with unchanged staging/accounting, conservative admitted-Read quotas, oversized Open
with a known handle, definitive negative outcomes and unknown-Open cancellation.
Allocation-counted C fixtures additionally cover copied filename lifetime, original
wire IDs/handles/deadlines, hidden partial output, capacity retry/repeat copies, negative
Read and explicit cleanup, unknown-Open abandonment, and cancellation preserving an
unrelated pending Status reply. These are local fixtures; independent/device/file-loss
acceptance remains open.

External-destination retention shares whole-download chunk, EOF and handle cleanup rules
without reserving whole-file bytes. Core fixtures cover explicit Read acknowledgment,
buffered/streaming admission separation, empty/multichunk EOF, hidden private results and
known-handle cleanup after refused EOF. Allocation-counted C fixtures cover storage independent
of total-file budget, capacity retry/repeated copies, held DATA and blocked next request while
the destination is pending, explicit exactly-once commit, discard invalidating copied-chunk
admission, remote Close gating and sink-failure cancellation/cleanup with retained destination
history. Native C exercises all four stream entry points. External publication, loss/races and
physical/independent destinations remain acceptance work; no transactional rollback is inferred.

The shared upload-source kernel separates exclusive response preparation from queue commit:
discarding a prepared turn leaves offsets, counts and Open/Close history unchanged.
Local source fixtures cover empty/multichunk transfer, exact component authorization,
wrong positions/handles/order, chunk quotas and Close/final-success gating.
Allocation-counted C fixtures cover copied source bytes, equal incoming/outgoing numeric
IDs, early final ACK refusal, interleaved Status, saved authorized requests under transmit
pressure with receive suppression, reduced-budget retry, negative final outcomes and explicit
cancel/abandon. Native C exercises all upload entry points. Independent/device/lost-final-ACK
acceptance of this C caller-region continuation remains open; these are local observations.

The extended C arena locally covers exact reference/FC mapping, all sixteen supported
Data alternatives through Read and Write, scalar/byte/aggregate result ownership,
duplicate IDs, invalid FC/time-value admission, Read/Write DataAccessError, retained
capacity retries and wrong-cardinality packet discard followed by the original valid
response. Bounded batch coverage additionally verifies all four primitive selections,
mixed Read/Write member errors, wrong result cardinality, count/byte capacity refusal
without partial publication and application-owned copied byte pointers. Allocation
counting surrounds C lifecycle/admission/acceptance calls.
Nested paths/named and unnamed branches share the validated AlternateAccess field
engine. Local C coverage checks malformed-selection refusal without ID consumption and
named Read/Write in all three explicit scopes, capacity retry and per-member failures.
Named management coverage includes Define, GetAttributes with copied mixed-scope names
and nested selections, wrong-service refusal without retirement, descriptor/byte capacity
retry, and Specific single-name Delete with exact counters in all three scopes.
Page discovery coverage checks all fourteen shared object classes in three explicit
scopes, two-page marker preservation, default more-follows, copied identifiers, capacity
retry, larger-page capacity refusal with original-ID retention and empty final pages. Scoped
Delete covers explicit multiple names and association/domain/VMD requests with exact counters.
Status coverage preserves all logical/physical enums, extended derivation and optional
local-detail bits with capacity retry. The Windows GNU Status comparison with the pinned
upstream client exercises all 16 logical/physical pairs and 12 additional profiles,
including live reconfiguration, authorization, callback refusal, maximum detail, malformed
callback output and overlapping storage. It also checks grouped Identify after TCP loss
and deadline recovery. Cross-platform and normative derivation acceptance remain open.
Native variable-type coverage includes all fifteen
shared type alternatives, reference/FC mapping, nested named/unnamed structures, huge
unexpanded arrays, parent indices, signed bounds and copied names, with atomic node/byte
capacity refusal and zero allocations in C calls.
This does not establish model authorization, whole-scan C discovery, independent
interoperability or normative Data/CDC conformance.
Owned traversal preflights each entire page before
changing cursor history or accepted metrics. Intra-page duplicates and cross-page cycles
retain only previously accepted counts while partial values are discarded. The C getter
retains original/last IDs, deadline and admitted request/accepted page counts after terminal
failure or snapshot transfer, preserves the original error, rejects overlapping outputs and
expires on the next accepted polling begin (including close). Strict C layout checks cover
its size and key offsets. These are local bounded profiles; independent journal-format,
concurrent-query/report/reverse-file and physical-device acceptance remain open.

Current source/licensing and independent verification gates remain in the
[roadmap](../ROADMAP.md). In particular, ordered Structure branch semantics are experimental;
SCL edition defaults and normative Log/CDC rules need controlled sources. The log
runtime requires an explicit matching Log declaration. Omitted Log names map to
`GeneralLog` within the declared LN/LD, matching the
[pinned public parser behavior](https://github.com/mz-automation/libiec61850/blob/664aa00b447292afdf86330745df1b25328aa98f/tools/model_generator/src/com/libiec61850/scl/model/Log.java#L34).
Local construction fixtures cover cross-LD resolution with overridden ldName, actual
producer events, distinct LD identities, omitted/explicit-name collisions and source
spans for explicit-empty rejection. This compatibility behavior is independently
implemented; it does not copy peer code or establish an IEC edition default. An omitted
or empty data-set reference and an empty logName independently construct an unbound
disabled control without a placeholder set or hidden journal; explicit
enable is refused. Local fixtures exercise absent binding, trusted enable refusal,
late attach, real event logging, detach while disabled, history retention/removal,
static Rust/C construction/export and C empty-span detach/reattach/removal fences.
Absent data sets release observer dependencies and suppress snapshots. Optional journal
indexes participate in producer rollback and registry remapping. No remote atomicity,
edition-default or independent LogControl acceptance is inferred.
The shared fixed-model services-supported-called profile includes Status, ReadJournal and
InformationReport and conditionally includes configured file handlers. Local TCP
association tests inspect the decoded Initiate response. This is handler advertisement,
not an IEC service-conformance or independent acceptance claim.
Hosted Status has local evidence for all logical/physical states, copied/absent detail,
both derivation values, authorization before correlated denial, malformed BOOLEAN,
padding/capacity rejection and complete response budgets. A live TCP association sees
application updates without a reconnect; descriptive state leaves write policy unchanged.
Rust/C configure explicit bounded state or an application-derived update; normative
health algorithms and edition defaults are not established by these tests.
The separately linked public-API client at pinned revision
`664aa00b447292afdf86330745df1b25328aa98f` accepts our native C IED server in 27
profiles: all 16 logical/physical combinations, live change, denial and maximum detail.
Each sends false/true Status then permitted Identify; native authorization sees exactly
two Status calls and both processes must finish cleanly. The client's status API exposes
states only: these runs prove interoperability with detail present, not its bit contents.
The request handler adds eight profiles: derived state, unchanged state, denied handler,
explicit rejection, bad enum, bad padding, over-limit detail and opaque-handle alias.
Authorized false/true requests invoke the handler once each; denied requests invoke it
zero times. Failure preserves the snapshot and permits a later Identify. Local Rust/C
tests additionally cover malformed/minimum-budget suppression, atomic candidate PDU
admission and explicit handler removal. Callback-induced health/edition policy and
protected/device/platform/concurrent/retained-output acceptance remain open.
Injected transport fixtures retain exact positive/negative Status bytes under full
transmit pressure, operation stop, status reconfiguration and handler removal. They
verify one derivation/record, no receive during retry, unchanged ready response and
eventual queue admission. Owner disconnect preserves the global handler; removal
drops it once. Synthetic VMD audit references match policy names on success/denial.
These are local composition checks; independent retained-output acceptance remains open.

The peer's TRUE=0x01 exposed an incorrect 0xff-only receive check. The correction uses
the existing BER decoder for Status, GetNameList, Read specificationWithResult and
FileRead/Directory continuations. [ITU-T X.690 (2021)](https://www.itu.int/rec/T-REC-X.690-202102-I/en),
8.2.1–8.2.2 permits a single nonzero TRUE octet; 11.1 adds the 0xff restriction for CER/DER.
Original tests cover all 256 octets in owned/borrowed paths and malformed lengths.
This confirmed BER rule does not replace missing IEC edition/service source acceptance.
Local tracking fixtures cover exact journal identity on success/denial, LG family
classification and interrupted ObtainFile history during owner cleanup. Repeated
disconnect records no duplicate and preserves another owner's pending upload.
Cancellation fixtures cover outstanding reverse Open, Close, no commit and released
quota; acknowledged cancellation and timeout teardown retain one completion record.
Malformed, unrelated and Reject completion bytes cannot become successful history.
Local dispatch fixtures also cover named Open/Read/Close/Delete/Directory and both
Rename identities on success/denial. Close captures the name before handle removal;
foreign/stale handles cannot resolve a private file identity into their history.
The hosted C ABI arena suite verifies that named report reads require endpoint
permission and list ownership, foreign log generations are refused before
callbacks, and an interrupted reply in one connection does not stop its peers.
Malformed ReadJournal and invalid FileDirectory specifications record a service
failure with a fixed reference instead of preserving rejected request bytes.
The local C FileStore test transfers 513 bytes over a fragmented MMS association
and disconnects before the server receives the final reverse Close response.
It verifies one failure record for the original association, no partial publication
and release of the only transfer slot. A new association receives a correlated error
when commit refuses an occupied destination, preserves that file and successfully
retries on the same association after the name becomes available.
This local completion history does not prove normative audit causes or remote lifecycle
acceptance; timeout/transport failure requires the normal association teardown.
Shared journal history is retained once. Local SCL tests verify that controls
in distinct logical devices can resolve to the same journal using the target's
explicit ldName. The C ABI test restores an entry and reads its original EntryID
through ReadJournal after releasing the SCL plan and both controls.
### SCL type profiles against pinned models (R2.1–R2.2)

Run `python tests/interop/run-scl-type-profiles.py` from the repository root.
The runner reads eight models from libiec61850 commit
`664aa00b447292afdf86330745df1b25328aa98f` and four ABB CID files from
go-iec61850 commit `83dbee28481d07b2796948b9570ff30a4881ccb9` directly
from their Git objects. Use `--upstream PATH --vendor PATH` for alternative
local checkout locations. Both repositories must contain the pinned objects.
The command runs the complete `type_profiles` and `engineering_work` targets, including the
cases that require external files, then removes the temporary input copies.

The pinned WTUR CID declares five CTE/TMS archives across TotWh, TurSt and
SetTurOp. The profile test supplies explicit edition metadata in memory, then
assigns different reset periods and values to the two command archives. It
checks the last daily, monthly and yearly slots, rejects the first out-of-range
index and checks that the other three archives retain their original values.

The Rust regression `separate_setting_variants_follow_the_value_fc` uses an
authored ING catalog to exercise SP, SG and SE, explicit variant overrides,
unsupported FCs, duplicate matches and a mismatched basic type at the root and
inside a referenced SDO. A separate catalog test puts a cycle or missing
reference in the last candidate branch. The independent
Go resolver test `TestCDCVariants` exercises FC-qualified lookup in an SPG
catalog. These catalogs supplement the pinned SCL files.

The Rust NSD suite checks complete, partial and absent controlled-status groups
with direct and status-only control models. For an empty direct-control group
it also checks an application-supplied optional requirement. The independent
Go presence suite exercises partial groups, status-only mode and explicit
status facts. Its test ran on Windows at revision `0c9f70bb`.
[Go comparison cases](https://github.com/otfabric/go-iec61850-model/blob/0c9f70bb3067d98d0dbc357c4e2e4d5f3843b5ae/presence/spec_test.go#L227).

The numbered-sibling comparison checks an exact reference to `Input03`
against absent, differently numbered and differently padded instances.
To reproduce the five independent verdicts, run `go test /absolute/path/to/tests/interop/nsd_numbered_sibling_test.go`
from the go-iec61850-model checkout at the revision above.

The per-FC attribute test exercises SP, SG and SE views in a reordered
catalog, with different scalar types across views. It checks unsupported
FCs, an incompatible SCL scalar and ambiguous SG declarations. The Go
resolver's separate `TestPerFCAttributeCopies` passed on Windows for
lookup of the device name across all three views.

### Namespace import and SCL construction (R2.3–R2.4)

The authored NSD instance test uses one DOType shared by two objects. In
derived-statistics scope, the object resolver receives the declared
`dsPresCondArgs`. It can require or forbid the second object, or leave
its requirement unknown. Once admitted, the second object's member policy
is evaluated independently of the first object's successful CDC check.
These results exercise the Rust validator with an authored catalog.

The SCL software matrix runs the crate with all features and checks the
`nsd` feature with default features disabled. The project-authored ICDs cover
editions 1, 2.0, 2.1 and 2.2. The combined preparation fixture admits an NSD,
an SNSD with omitted revision and two independently versioned AppNS sources.
A target quota exhausted in the second AppNS identifies its original AppliesTo
tag. The SCL stage preserves the core parser's diagnostic on quota refusal, and
late cancellation permits a fresh attempt with the same sources. The exchange
suite checks that a graph admitted with a one-IED quota rejects an edit that adds
a second IED and preserves the original bytes. Authorized external schema and
vendor-tool acceptance are tracked in R2.5–R2.6.

Windows GNU and Debian Linux (WSL) each passed 369 default test executions
under all features, eight additional profiles using the pinned upstream example
models, and the generated-consumer test. The latter builds and runs both C and
Rust consumers for 20 inputs (four editions and five exchange roles) and checks
the recovered bytes. Both platforms also compiled the NSD importer without
the default features. Eight optional external schema and vendor-export tests
were outside this run.

### Model and DataSet dependency migration (R3.3)

The hosted server suite exercises declaration swaps, cross-domain moves and removals,
scoped DataSet retargeting and pruning, selected writes, service callbacks, shared
log history, ordered teardown and late refusal. A two-member BRCB captures a GI
before a replacement shrinks its DataSet to one member. An enabled LCB rejects the
first attempt after report staging. Once disabled, the same transaction commits.
A reader denied the removed member cannot replay the original report. An authorized
reader receives both original values, EntryID, timestamp and ConfRev, followed by
the one-member GI at the next revision. Repeating an identical RCB binding preserves
the retained entry. A separate storage-limit fixture checks refusal and retry.

The caller-owned C arena suite covers model publication, original BRCB capture
epochs, CO/SGCB binding changes, stale receipts, alias rejection and inactive shared
journal owners. Hosted C reconfiguration tests exercise descriptor bounds,
history mode selection and final-commit refusal. The pinned upstream BRCB and
live-journal profiles exercise MMS replay and journal access on loopback. The
mixed-generation hosted replay and its read permissions are tested locally.

### Hosted service completion, journals and uploads (R3.4)

Windows GNU and Debian Linux (WSL) passed the hosted-store and live-journal
profiles with upstream `664aa00b447292afdf86330745df1b25328aa98f`.
The hosted MMS server retains association setup, Conclude (including refusal),
release and received Abort through the model's optional service tracker.
Each record uses the server-assigned association ID. A refused Conclude produces
one failed completion even though the association can still serve Read.
Transport failures and deadlines remain observable through the server event API.

The cross-device LogRef suite covers explicit LD names, default GeneralLog,
ambiguous and empty targets, two producers sharing history, EntryID and time
metadata, producer removal and late rollback. The independent live-journal
comparison exercises owned polling, blocking and async clients against the
pinned upstream server. Run `tests/interop/run-lcb-peer-test.py --live-journal-only`.

<a id="directional-mms-budgets"></a>

### Directional PDU and queue budgets (R6.6.10)

Run `tests/interop/run-file-peer-test.py --host-destination` on Windows GNU or
Linux. The pinned upstream client advertises a 64-byte receive limit and sends a
longer ObtainFile request. The hosted server accepts the incoming request, then
refuses the reverse FileOpen that would exceed 64 bytes. The client checks file
error 9, transfers 1541 bytes under a shorter source name on the same association
and completes Identify. A second association advertising 512 bytes receives file
error 8 for the occupied destination. Server history must show one result per
request and the correct association for all three. Reopening SQLite verifies the
committed bytes.

Use `--caller-destination` for the caller-memory reverse FileOpen profile. MMS and
server unit tests and the `borrowed_runner` and `borrowed_server` integration
suites exercise exact-fit and oversized PDUs, queue pressure, deferred replies,
Cancel, reverse invocation ownership and retry of saved output. Queue saturation
is injected locally so each admission and retirement can be checked.

### Typed device arenas and driver budgets (R6.6.11)

The caller-server C probe initializes the server and a writable named model row in
one device region and reads back the copied value. On Windows GNU and Debian Linux,
the allocation-counted caller-server suite exercises exact fit, one-byte short storage,
a one-byte budget excess, overflow, missing callbacks and alias refusal. Failed
binding preserves the supplied storage and output.

The grouped Identify cases in `tests/interop/run-status-peer-test.py` use two private
device regions and separately linked clients from upstream
`664aa00b447292afdf86330745df1b25328aa98f`. Their polling group admits exactly the
sum of the declared charges. Fragmented TCP delivery covers isolated connection loss
and transfer to a replacement group after deadline expiry, with one handler call per
request. These tests cover software admission. The driver declares indirect buffer
sizes; DMA, OS memory use and interrupt behavior require target-specific measurement.

### Persistent server FileStore acceptance (R3.4.1)

The evaluated host backend exposes a private MMS namespace in one
application-selected local SQLite database. A dedicated database was selected
over exporting an existing OS directory. It resolves MMS names with indexed
key lookups and never opens a path obtained from the peer. Direct export of a
native directory would additionally require directory-relative resolution,
link/reparse-point handling and an atomic no-replace operation on each
supported filesystem. Such an export is outside this backend's supported profile.

The `sqlite_files` integration suite runs on Windows GNU and Debian Linux
(WSL) using a temporary local database. Two connections share the logical
quotas. Cases cover an unchanged host sibling, immutable snapshots across MMS
Open/Read and external replacement, occupied rename, failed replacement,
writer contention, lexical pages after a continuation marker and reopen.
Directory queries seek to the lower bound using the primary key, stop at the
first prefix mismatch and limit the number of rows fetched. SQLite journals
and filesystem overhead are outside the logical byte quota.

The external C acceptance case generates a file-enabled model from the Rust
server, compiles a separate consumer with GCC and links the public DLL or SO.
The generated factory installs the supplied C driver without invoking storage
operations. On invalid configuration it preserves the output and caller
ownership; destroying the successful model releases its context exactly once.
To repeat, build `openiec61850-ffi`, set `OPENIEC_FILE_FACTORY_LIBRARY` to its
shared library, and run `cargo test --locked -p openiec61850-server --features
sqlite-files --test sqlite_files -- --include-ignored`.

Additional filesystem durability semantics and physical peer acceptance remain open.
Original local queue-pressure tests cover retained positive/negative/Reject dispatch,
reverse requests, final deferred responses and accepted/refused Cancel replies. Repeated
admission refusal preserves exact bytes, correlation and the original handler call count;
explicit discard and successful admission release only the applicable invocation.
A fragmented fixed-server transport test blocks transmission, retains reverse/final
packets and then admits them through transmit-only pumping with no receive calls.
This establishes local packet retention, not independent acceptance of storage mutation,
transport-loss, final-reply deadline or report-interleaving matrices.
Local URCB/BRCB GI tests fill the lower FIFO and block transmission. Repeated server
pumps retain the original report bytes and make no receive calls; an expired context
does not acknowledge output. After transmission resumes, the original report enters
the queue and its pending state is acknowledged without another GI or duplicate report.
These tests establish local report queue-pressure recovery, not independent delivery
or complete report/control/file ordering.
Original local FileDelete/FileRename fixtures commit their mutations through tracked dispatch while
the lower queue refuses its final correlated reply. Actual injected BrokenPipe and
zero-byte driver-contract failures, plus absolute association expiry, remove that peer.
The storage mutation runs once, no further runtime I/O occurs for the removed connection,
committed deletion or rename survives and only that owner's snapshot quota is released. Renamed
file readback verifies its exact bytes at the new name and explicit Close reclaims its quota.
Another owner's
retained handle still reads its original bytes; a new snapshot consumes the reclaimed
capacity without releasing the survivor's quota. These are local runtime/storage
guarantees; independent server-side loss, further upload/rename and concurrent report/control matrices
remain open.
R4.4 passed on Windows GNU and Linux GNU (Debian under WSL) at upstream
`664aa00b447292afdf86330745df1b25328aa98f`. On each OS the
[file transfer supervisor](../tests/interop/run-file-peer-test.py) verified
25 upload and fault scenarios and 12 caller-memory destination cases. The latter
verified all 65,539 source bytes at a single commit, cancellation and link loss
during the second reverse read with zero commit calls, and an explicit retry
after a rejected read. As the source, upstream refused FileOpen for an empty
file at offset zero with file error 5 on both platforms.

The pinned upstream file store additionally accepts real uploads of 0/512/65539 bytes
through a bounded loopback fault proxy. It forwards complete frames unchanged, observes
one original ObtainFile and one reverse source Close, then drops only the correlated
positive final ObtainFile response and closes the connection. The client reports failure,
while independent filesystem readback verifies the complete committed remote bytes.
Fresh-association Delete removes each result. This establishes a lost-final-ACK case
for our client against both platform builds, not an upstream storage callback count or
acceptance of all server-side loss, cancellation, timeout and retry policies. No packet
capture or persistent evidence folder is produced. The proxy requires the observed
Obtain/Close/ACK PDUs to fit complete COTP DT frames; an unobserved final ACK fails the test.
With a negotiated 128-byte MMS PDU limit, the empty Rust source returned a single
13-byte reverse FileRead response. The 512-byte source returned five responses
of 128, 128, 128, 128 and 53 bytes. The peer acknowledged both uploads and its
filestore matched both sources byte for byte.
Copied-source Rust upload recovery is also covered by fragmented local tests: empty and
nonempty sources finish Open/Read/Close without receiving final ObtainFile ACK, then hit
request timeout, cooperative cancellation or explicit abandonment. Original identity,
deadline, destination and queued-source progress survive; uncertainty stays true, no
completion is published and repeated terminal calls do not replay I/O. Successful final
ACK clears uncertainty, while wrong-client attempts preserve the original snapshot.
Recovery snapshots remain readable after continuation destruction and claim no remote
storage rollback or allocation-free source transfer.
The hosted C ABI exposes the same copied-source recovery through scalar and destination
getters. Current native polling tests cover initial/progress and confirmed state, cancellation,
negative final commit response, exact flags/correlation, borrowed destination lifetime,
invalid begin preservation and invalid/overlapping outputs without I/O. Recovery survives
terminal source destruction, preserves the original error and is cleared by the next
accepted polling begin. C11 consumers and the C++17 header compile with warnings as errors.
Independent C polling profiles use the current DLL and application-owned nonblocking
TCP callbacks limited to 64 bytes per read/write. For 0/512/65539-byte sources, normal
completion clears uncertainty; loss of the correlated final ACK retains failed outcome,
original invoke/deadline/destination, complete supplied-byte count and queued Open/Close
flags. Repeated getters preserve the original error and make no network calls; transport
destruction occurs once. The proxy observes one Obtain/Close, filesystem readback verifies
exact committed bytes, and a fresh association deletes the result. These six profiles
establish hosted Windows peer evidence, not device/physical-network acceptance or the
complete storage-policy matrix. Six additional native profiles withhold the observed
final ACK while leaving the connection open, then request cancellation or advance the
injected monotonic clock beyond the original deadline. The outcome retains error kind
4 (cancellation) or 5 (deadline), original identity and full source progress; repeated
getters do no I/O and destruction occurs once. Exact committed bytes are verified and
deleted on a fresh association. This covers post-commit client outcome fencing, not
all simultaneous ACK/cancel races, physical clocks or upstream storage callback counts.

Caller-memory Delete/Rename use the existing borrowed file codecs and original runner.
Fragmented local matrices cover service-specific success, confirmed error, wrong invoke,
cancellation and reply admission at the deadline, with original ID/deadline retained and
no replay. Filename preflight returns the unchanged owner; full lower FIFO refusal leaves
phase/uncertainty/ID unchanged until explicit admission succeeds. Upload recovery retains
Open/Close admission facts, total bytes and original identity across empty/nonempty
success, cancellation after source Close and final-reply expiry. These local no-alloc
checks are separate from the hosted C peer evidence and full device/arena acceptance.
The streaming download regression shares the buffered FileOpen/Read/Close engine and
covers empty files, 1025 bytes delivered in four-byte chunks without complete-file sink
storage, destination backpressure, chunk/publication begin/poll failures, sink deadline,
exact EOF, original wire/chunk quotas, wrong Close correlation and lost Close reply.
Sink chunks/publication are started once, unpublished results remain hidden, failed polls
make no network calls, typed destination errors survive, and explicit healthy cleanup
never publishes partial content. Borrowed destinations and construction refusal preserve
owners. Complete-file memory, filesystem atomicity and independent sink behavior are not
established by this local matrix. The separate pinned upstream file producer additionally
accepts 512-byte and 65539-byte streaming downloads into a bounded application destination.
Every byte and offset is checked without complete-file destination storage; repeated
Pending chunk polls, delayed publication, exact destination errors and cancellation with
acknowledged known-handle cleanup are covered. Publication failure after Close retains
uncertainty without replay or a guessed remote handle. The pinned Windows producer
rejects empty FileOpen, matching its existing owned-client evidence; this is a peer
limitation, not independent acceptance of our successful empty-file lifecycle.
The `std` worker destination additionally passes real filesystem tests for empty/chunked
staging, exact offsets/limits, publication length, existing-destination preservation,
failed rename, explicit abort and separate workers. Five pinned-peer filesystem profiles
cover 512/65539-byte identity, capacity refusal, publication failure and protocol cancellation
with acknowledged remote Close followed by local staging removal. Protocol polling copies
one bounded buffer and polls channels; disk I/O occurs on a worker. Publication uses
flush/sync/rename without pre-deleting the destination, not a cross-platform crash-atomic
claim. Pinned-peer cancellation after remote Close leaves protocol completion unpublished
while the local worker can finish publication; original recovery uncertainty is retained.
Two live associations are synchronized at acknowledged FileOpen with original invoke ID 7
on both; one cancels/cleans up while the other publishes its 65539-byte result unchanged.
Injected worker tests cover partial write, flush/sync/publish errors, worker death after
write/publication before acknowledgement, explicit abort and gated Drop during publication.
Original errors and acknowledged byte counts survive without replay or implicit rollback;
already absent staging is accepted by explicit abort. These are deterministic injected
effects, not hardware disk-fault evidence. Explicit Unix file-and-directory publication adds a
preflighted retained parent handle and post-rename sync; Windows refuses that policy rather than
falling back. Deterministic worker checks distinguish pre-rename failure, committed replacement
with failed directory sync, uncertain rename effects and acknowledgement loss after synchronization.
Abort never claims rollback: its separate publication outcome survives staging removal, and known
published output refuses abort/republication. Isolated single-test child processes change CWD
between construction and publication/abort; full scripted MMS owned downloads change it from the
progress callback for empty/nonempty success and cancellation. Only original paths are changed;
unrelated same-name destinations/staging remain intact. The guide links the Rust and Linux API
contracts.

<a id="hosted-download-publication"></a>

The blocking client downloaded 4769 bytes from the pinned upstream file server. On Debian WSL,
`run-file-peer-test.py --download-storage /var/tmp --download-storage /dev/shm` verified
ext4 and tmpfs. System call traces showed a successful directory probe, staging-file fsync,
rename over the existing destination and final fsync on its directory. Injecting EIO at each
fsync in turn preserved the old bytes on either pre-rename failure and left the complete new
file visible after a failed final barrier. All cases checked for leftover staging files.
Windows refused the explicit directory policy before staging and downloaded the same bytes
under the file-only policy. Power-loss recovery remains a device acceptance item.

On Debian WSL, all four owned-download tests and all six polling filesystem integration tests
passed with temporary destinations on ext4. The owned-download and injected worker suites also
passed with temporary storage on tmpfs. The ext4 result covers operating-system acknowledgement
of the file and parent-directory barriers during publication. Additional platforms,
physical crash tests, native startup/storage/resource failures and broader concurrency/cancellation
matrices remain open.
Exclusive SG/SE metadata bindings and multi-value snapshots have separate core-profile,
original-ID/read/write, capacity/width/deadline, final-only publication, explicit refreshed
widths, duplicate/aggregate quotas and borrowed-lifetime checks. Checks also cover
negative, wrong-ID and expired final refresh responses, denied
SE writes and returned width violations; complete reference/workspace preflight consumes
no request ID on refusal. Sequential capture is not peer-atomic; application generations
provide no remote freshness evidence. Full
resource-pressure, transport-loss, concurrent reconfiguration and independent-peer matrices
remain open. Local fragmented caller/server exchange against the SCL-backed model covers
SG/SE discovery, private staging, Confirm/readback, explicit Release, reservation expiry,
failed Confirm and reservation transfer to a different owner. Client response fixtures also
cover changed group ranges, negative/denied Confirm/Release, nonzero release readback,
late cleanup replies and wrong-ID cancellation without mutation replay.
The local SGCB transport matrix covers Editing/Reading/Writing/Confirming/Releasing/
Describing under transmit/receive failures, EOF/truncation, invalid framing, deadline,
cancellation and peer Abort. Failed lifecycles stop backend I/O, retain mutation uncertainty
and require explicit pending cancellation; published snapshots become unavailable.
WouldBlock preserves progress and verified Complete survives later EOF. Real local peer
exchange also drops ACKs after applied Confirm/Release and verifies the distinct remote
commit/discard state without replay. Invoke exhaustion after staging preserves recovery
and a refused cleanup keeps the original deadline. Independent device, transport-repair,
concurrent engineering and broader resource-pressure acceptance remain open.
The separately compiled pinned upstream public-API settings fixture passes real loopback
exchange with the caller-storage session: SP SGCB mapping/status, edit selection/readback,
SG/SE retained root discovery, committed/private scalar reads, checked SE staging,
Confirm/zero EditSG readback and explicit activation with the committed value. Separate
fresh-peer cases verify denied edit selection and reservation expiry before SE Write or
Confirm: the original association remains usable, EditSG becomes zero and activation
exposes the unchanged committed value. Three further cases transfer the same group's
reservation to a second live association after expiry. The former owner's SE Write,
Confirm and Release are individually refused, while the new owner reads the original
committed edit value, stages its own value and successfully confirms/activates it.
Matching EditSG readback does not establish owner identity. Two additional cases capture
and decode a complete successful Confirm/Release response with its original invoke ID,
withhold it from the session and expose EOF. The failed session retains uncertainty and
its pending request until explicit cancellation, without subsequent driver calls or replay.
A separate association observes released selection and the committed/discarded setting,
then completes a fresh edit while the original socket stays connected. This establishes
explicit replacement-association reconciliation, not transport repair on the old association.
The external test build uses
`CONFIG_IEC61850_SG_RESVTMS=1` for bounded expiry checks. Five aggregate cases retain
SG/SE metadata for an INT32 array and an INT32/Boolean structure, validate component
names/order, read active/private roots, reject wrong array cardinality/field types and
SG writes locally, then stage whole roots and selected array/component values. Metadata
refresh hides the set until complete. Confirm, Release and expired Confirm are checked
through explicit activation and aggregate SG Read; lost-reply cases reconcile actual
aggregate committed/discarded values on a fresh association. Three resource cases check
entry/aggregate/zero-PDU preflight without ID/buffer mutation, and retention failure at
the first or intermediate metadata response. Partial sets remain unpublished; original
metadata IDs retire, no write is admitted and failed staging is refused. The recovered
original association explicitly releases selection and activates/reads the original
array/structure values.

The same supervisor also runs fourteen owned async profiles: scalar Confirm/Release,
denied selection, expiry before staging/Confirm, admitted Drop and lost Confirm/Release
replies; takeover before Stage/Confirm/Release by a second live association; and three
aggregate profiles. Retained six-root SG/SE schemas support whole-array, index/range
and structure-component operations. Confirm and discard preserve active-group separation,
with explicit Activate exposing the expected committed or original scalar/aggregate values.
The former owner's failure/Drop does not release the new owner's selection. Lost-reply
cases drain a peer TPKT before exposing EOF and use a new association to reconcile the
actual commit/discard outcome; the original receipt remains conservatively uncertain.

The pinned settings peer rejects all-elements Read with access code 10 in this fixture.
The pinned implementation explains the result: its
[array-access predicate](https://github.com/mz-automation/libiec61850/blob/664aa00b447292afdf86330745df1b25328aa98f/src/mms/iso_mms/server/mms_server_common.c#L242)
accepts index/indexRange, while allElements is present in the
[ASN.1 decoder](https://github.com/mz-automation/libiec61850/blob/664aa00b447292afdf86330745df1b25328aa98f/src/mms/iso_mms/asn1c/AlternateAccessSelection.c#L306).
The [array Read dispatcher](https://github.com/mz-automation/libiec61850/blob/664aa00b447292afdf86330745df1b25328aa98f/src/mms/iso_mms/server/mms_read_service.c#L199)
maps the unsupported branch to object-nonexistent (10). This is an implementation
observation, not a normative requirement, and no peer implementation is copied into runtime.
That exact refusal is tested separately: the edit fails without implicit fallback or
Confirm, and a replacement association observes original committed values. Whole-array,
index/range and component profiles remain distinct from this observed refusal. Local
hosted fixtures independently exercise successful single-step index/range/all/component
and multi-step selections, with fresh and retained metadata. This peer observation does
not establish that the request or peer behavior violates a standard; authoritative-source
and broader-device acceptance remain open.

Nineteen additional profiles compile `native_settings_peer.c` against the current public
C header and DLL. The consumer owns two aligned arena regions and nonblocking socket
callbacks, fragments I/O at 64 bytes and supplies a real monotonic clock. It exercises
SGCB startup/readback, retained INT32 metadata, guarded private Read/Write, Confirm or
discard, exact access denial, reservation expiry, abandoned staging, lost replies,
engineering-loss/ABA refusal and takeover with matching EditSG. Outputs and pending
history retain original invocation IDs. Explicit cancel/end/deinit perform no socket
callback I/O. New-connection activation/Read reconciles committed/discarded values, and
ending the old C session does not release the new owner's selection. Model evidence is
an immutable fixture lease, not independently proven production quiescence.
Seven aggregate profiles capture six copied SG/SE root schemas, mutate the original
roster immediately after begin and require local all-or-nothing publication. Partial
captures refuse root selection and Confirm. Switching complete cached roots performs
no socket callback I/O. Whole INT32 arrays, index/range and named structure components
stage under retained schema validation; wrong types refuse without Write admission.
Active SG values remain unchanged until explicit activation. Confirm/discard, expired
Confirm, withheld replies, engineering invalidation/ABA and exact all-elements Read
refusal reconcile committed/original arrays and structures on a new C association.
The failed Read getter returns a retrieved result with failed=1/access_error=10, rather
than conflating result retrieval with remote success.

The reproducible combined supervisor runs sixty-nine profiles, including nineteen managed-C cases. Comparison checkout:
`664aa00b447292afdf86330745df1b25328aa98f`, Windows x86_64 GNU, loopback, one-second
reservation fixture. Observed settings executable SHA-256:
`9d07a95ca989a3b92be000c2fa9f6820812d22f47a3b3079bfdb2a95711e3322`.
These software-peer profiles do not establish arbitrary nested aggregate, full SGCB,
atomic multi-root commit under concurrent readers, CDC, edition or physical-device
acceptance. The fixture is project-authored; the upstream implementation and GPL peer
binary remain external/ignored and are not part of library packages.
The standalone registry's generic report binder still rejects selected views.
The caller engineering-guard regression covers invalid initial evidence without ID/buffer
mutation, model/association changes, loss before metadata/read/write acceptance, loss inside
a read visitor, partial multi-root capture, refresh, and Confirm/Release after snapshot Drop.
A subsequent single-value binding inherits the same lease and refuses Read acceptance
before invoking its visitor when the lease is lost; original pending ownership is retained.
Failure hides schemas and preserves pending/mutation recovery; explicit cancellation makes
no backend calls, and restored evidence does not revive the session. This is local evidence
for an application-provided continuous lease, not an independently established peer version
field, distributed lock or acceptance under concurrent physical-device engineering.

## External SCD and IID report reimport

The exchange test reads two SHA-256-pinned examples from libiec61850
`664aa00b447292afdf86330745df1b25328aa98f`. The SimpleIO SCD uses Edition 1.
The original BeagleBone IID (2007B) refers to an FSCC type declared as FSCH.
The strict CLI reports the instance at bytes 3108–3112. The positive IID case
corrects the single template declaration in memory before editing.

For each model the Rust engineering API updates the Events report identifier
and configuration revision. The strict CLI validates the edited file.
The independent go-iec61850 `sclparse list-reports` command reads back the
owner, access point, LD, LN, block name, report ID, DataSet, buffering and
revision. The upstream Java generator emits the new ID and revision on all
five indexed BeagleBone reports and on the SimpleIO Events report. Both tools
also retain the SimpleIO AnalogValues report at its original revision.
These two upstream examples have different owners and are tested independently.

Build `./scl/cmd/sclparse` with Go in the go-iec61850 checkout at
`83dbee28481d07b2796948b9570ff30a4881ccb9`. Set `OPENIEC61850_SCLPARSE`,
`OPENIEC61850_JAVA` and `OPENIEC61850_UPSTREAM_EXAMPLES` to the absolute paths
of the native executable, Java launcher and pinned libiec61850 examples directory.
Run `cargo test --locked -p openiec61850-scl --test external_engineering_tools -- --ignored`.

### Reimport of a merged station

The project-authored 2007B4 ICD, SCD and returned IID share one device
profile. The Rust exchange test copies the device-owned instance value and
ClientServices declaration into the station. With the same tool paths and
Python 3 on PATH, run
`cargo test --locked -p openiec61850-scl --test engineering_exchange matched_station -- --ignored`.

The Go reader observes the Mod.stVal transition from false to true under the
same IED, access point, LD and LN. Its complete normalized station model
matches the original after accounting for that value. Its model omits the
ClientServices declaration, which the Rust test checks directly. The upstream
Java generator initializes the new instance value and emits the same C model
body elsewhere, including the report, DataSet and multicast bindings.

The pinned Java generator fails in printGSEControlBlocks on the standalone
ICD and IID, which declare GOOSE without a station ConnectedAP. The Go reader
imports all four stages. Both programs reopen the merged SCD with its station
communication configuration. The paired external-tool exchange below uses the same starting model.

### Matched IID from the Meinberg exporter

The [Meinberg IED Extractor](https://github.com/meinberg-sync/mbg-ied-extractor/tree/0ee37bd5a5d67c13916fddcd928bb77f6c5e370b)
runs in a local browser on the project-authored station. The test harness changes
the two device settings before invoking the plugin's IID download. The Rust
test imports that exact download and transfers the allowed edits into the
original station. On Windows the exporter reopens the merged station and
produces the same 2665-byte IID. On both Windows and Linux the Go reader and
upstream generator verify the merged station. For the raw IID alone the pinned
Java generator rejects indentation around the CDATA-wrapped SMV MAC address in
PhyComAddress. The original station's communication section survives the merge.

Use Python 3 to run `tests/interop/export-meinberg-test-iid.py --browser BROWSER
--plugin MODULE --output TestIED.iid` with a Chromium-based browser and the
unmodified module from the linked revision. Set `OPENIEC61850_MEINBERG_IID`
to the absolute output path and use the same two reader paths described above.
Set `OPENIEC61850_EXTRACTOR_BROWSER` and `OPENIEC61850_EXTRACTOR_MODULE` to
also reopen the merged station in the exporter. Run
`cargo test --locked -p openiec61850-scl --test engineering_exchange matched_meinberg -- --ignored`.

### Paired OpenSCD and Meinberg station exchange

On Windows the published OpenSCD open/save plugins read the authored station
through the file-input event and export an SCD. The Meinberg plugin receives
that exact file. The harness changes the two device-owned settings before
the plugin exports the IID. Rust merges the two pinned outputs on both Windows
and Linux. The Go reader observes the new instance value, and the upstream C
model retains the station's report, DataSet and multicast bindings.

On Windows the OpenSCD plugins reopen and save the merged SCD. The test
compares the complete canonical XML to the Rust output. Meinberg then reopens
the OpenSCD output and exports the IID again. This run produced the original
2665 bytes and SHA-256. Linux replays the same two exports through Rust, Go and
the upstream Java generator. Both browser tools belong to the OpenSCD ecosystem.
The result covers this pair of plugins and the authored station profile.

1. Supply a local Chromium browser and the pinned [OpenSCD open](https://raw.githubusercontent.com/openscd/oscd-open/9d49ce1f6863a9aab4860e5a54d793abbe841a4d/oscd-open.js) and [save](https://raw.githubusercontent.com/openscd/oscd-save/09c03c8fa67bee4bfc20bb143c7477e4b034ddc4/oscd-save.js) modules in one directory.
2. Run `python tests/interop/openscd-station-roundtrip.py --browser BROWSER --modules DIR --input crates/openiec61850-scl/tests/fixtures/exchange/station.scd --output from-sct.scd`. Run the Meinberg exporter command above with `--input-station from-sct.scd --output from-ict.iid`.
3. Set `OPENIEC61850_OPENSCD_STATION` and `OPENIEC61850_OPENSCD_RETURNED_IID` to the two absolute export paths. For browser reimport also set `OPENIEC61850_OPENSCD_MODULES` and the two extractor variables above. With the same Go and Java readers run `cargo test --locked -p openiec61850-scl --test engineering_exchange openscd_station_and_meinberg -- --ignored`.

## Exchange with external CID exports

The engineering exchange test reads SHA-256-pinned CID files identifying
ABB PCM600 (REF630, Edition 1) and FUHUA Model Designer ICT (deadband example,
2007 revision A). It checks their published DataSet, FCDA and report inventories,
replaces one instance deadband value in memory, reparses the result and compares
every byte outside the selected Val with the original. The ABB fixture includes
68 Private elements. A second batch combines the valid edit with an invalid
FCDA replacement and must fail with the original graph intact.

Set `OPENIEC61850_REF630_CID` and `OPENIEC61850_UPSTREAM_EXAMPLES`, then run
`cargo test --locked -p openiec61850-scl --test engineering_exchange vendor_cid_exchange -- --ignored`.
The generated-source test compiles and runs a standalone C11 and Rust 2024
consumer for each of those two exports. Both read back the complete original
CID, the tool and header IDs, logical-node and attribute declarations, and the
DataSet, FCDA, report and Private inventories. They also locate one ungrouped
instance deadband by its LN owner and attribute path: PWRMMXU1.TotW.db = 10
in REF630 and AnInGGIO1.AnIn1.db = 10000 in the FUHUA export.
With the same input paths and the C and Rust compilers on PATH, run
`cargo test --locked -p openiec61850-scl --test engineering_corpus external_vendor -- --ignored`.
Use `CC` and `RUSTC` to select the compilers explicitly.

With the complete `scl/testdata/abb` directory from go-iec61850 revision
`83dbee28481d07b2796948b9570ff30a4881ccb9` beside the REF630 input, run
`cargo test --locked -p openiec61850-scl --test engineering_exchange abb_corpus -- --ignored`.
The test pins the names and bytes of all 21 CID files with a combined SHA-256.
For 18 Edition 1, 2007B and 2007B4 exports, it edits an instance description
(or REF630 deadband), reparses and compares every byte outside the edit.
Private elements and foreign-namespace nodes stay outside semantic traversal.
Two 2007B4 exports contain a non-ASCII description declared as VisString255.
An Edition 1 export contains EnumVal labels differing only in trailing whitespace.
For these three files the CLI regression checks the diagnostic and source byte
range and requires empty output. These results describe local importer behavior.
Reimport by the vendor tools is a separate acceptance step.

### Application meanings for model-declared enumerations

Set `OPENIEC61850_UPSTREAM_DGEN` to the pinned upstream
`examples/server_example_simple/sampleModel_with_dataset.cid` and run
`cargo test --locked -p openiec61850-server --lib scl_model::type_metadata::tests -- --include-ignored`.
On Windows and Linux, the DGEN1.Mod.ctlModel binding round-trips all five
declared choices through signed MMS values. The nested array fixture covers
negative ordinals, empty and numeric labels, ambiguous mappings and unknown
wire values. These are model and conversion checks. The separate
`tests/interop/run-control-peer-test.py` exercises live MMS control services.

### Indexed MHAI publisher columns

The pinned upstream complex-array CID declares five report columns for the
16-element phsAHar SDO. Its daName repeats the ix value in parentheses.
The test adds one subscriber ExtRef in memory and compares the resolved
publisher columns to the C DataSet entries emitted by upstream genmodel.jar
from the original CID. Indices 7 and 8 select the complete element, 9 selects
cVal, 10 selects cVal.mag and 11 selects cVal.mag.f. The requested leaf is
projected relative to the selected column. The payload consumes the index once.

The SCL test covers missing selection, out-of-bounds index, absent column,
disagreement with ix and duplicated column. The MMS directory matcher checks
the index position and each subsequent component. With the upstream examples
and Java paths set as above, run
`cargo test --locked -p openiec61850-scl --test input_array_paths upstream_mhai -- --ignored`.
The original publisher file has no subscriber ExtRef. This test establishes
the pinned publisher spelling and structural binding for the authored
subscription. An independently exported station with both ends remains open.

The `mhai-directory` profile runs a loopback IedServer against the pinned
example's unmodified static C model. It seeds the 16 magnitudes with the
values 200 through 215. The Rust client validates all five directory entries
returned by GetNamedVariableListAttributes against the original CID. A Read
by DataSet name returns two complete elements, a vector, a magnitude and a
scalar. The magnitudes at their respective depths are 207 through 211. The
client changes the magnitude in each returned value and writes the five values
by DataSet name. The pinned server returns data-access error 7 for each column.
A second Read returns the five original values. On the same association the
client defines a separate two-member CF list for numHar and numCyc, writes
12 and 4, reads both by list name and individually, then restores 16 and 3,
verifies both reads and deletes the temporary list. After shutdown the C
fixture checks both CF fields and all 16 original magnitudes. Run this profile with
`python tests/interop/run-selected-peer-test.py --profile mhai-directory`.

### Vendor extensions across browser exports

For the 18 accepted ABB CIDs, the OpenSCD file plugins reopen and save the
complete document. Meinberg then reopens that export and emits a CID for the
selected server IED. The original 21-file corpus digest guards the inputs.
The strict Rust CLI reads all 36 output files on both Windows and Linux.
Browser exports were generated on Windows.

The checker compares expanded element and attribute names, attribute values,
child order, text and mixed-content tails. It disregards newline-only
formatting indentation. The OpenSCD comparison covers the complete tree.
The Meinberg comparison covers the selected IED, including 8,471 Private
elements and 56,562 elements in foreign namespaces across the corpus.
The extractor also trims 425 standard Val strings outside opaque content.
The test records these changes separately and requires exact non-indentation
text in opaque subtrees. This comparison addresses XML content and ownership.

Run `python tests/interop/check-vendor-scl-extensions.py --abb ABB_DIR --exports
EXPORT_DIR --scl-tool SCL_TOOL --browser BROWSER --modules MODULE_DIR` with
the three pinned modules from the paired exchange above. To replay on another
platform, supply the same corpus and export directory and omit the browser and
module options.

Both vendor CIDs are accepted at the exact input byte quota. Reducing the
quota by one byte rejects graph import and Rust/C generation. The edit test
also enforces the exact size of the replacement document. For each language,
the CLI reproduces the unrestricted output at the exact generated-source
quota. With one byte less, or a truncated closing SCL tag, it publishes no
stdout and preserves an existing destination file. Run the same fixture paths
with `cargo test --locked -p openiec61850-scl --test source_cli vendor_cid_generator_boundaries -- --ignored`.

### Browser import boundaries

The Windows browser check uses the ABB REF630 and FUHUA deadband CIDs. For each
file the pinned OpenSCD reader dispatches its parsed document to the pinned
Meinberg CID extractor. The selected devices are `ZX0REF630A1` and `IED1`.

| Input | OpenSCD document in Edge | Meinberg download |
| --- | --- | --- |
| Original bytes | Parsed | CID containing the selected IED |
| Original plus one trailing space | Parsed | CID containing the selected IED |
| First four bytes only | XML parser error | No CID |
| Input ending halfway through the closing SCL tag | XML parser error | CID containing the selected IED |

The original size is the configured boundary in the Rust CLI test. Neither
plugin exposes that quota in this workflow. A successful CID extraction can
therefore mask an XML syntax error late in the original file. Both project
exchange drivers check the input DOM for a parser error before saving or
extracting. Their refusal preserves an existing output file.

Run `python tests/interop/check-scl-browser-boundaries.py --browser BROWSER
--modules MODULE_DIR --abb REF630_CID --fuhua DEADBAND_CID`. Native vendor
engineering suites and independently configured station pairs remain open.

## Known peer differences

### Functional coverage

The comparison baseline is the public client, server and publisher/subscriber functionality
of [libiec61850 at 664aa00](https://github.com/mz-automation/libiec61850/tree/664aa00b447292afdf86330745df1b25328aa98f).
All 18 families below have a local implementation. Each row states what was exercised
and identifies a boundary for that evidence. The denominator of 18 measures family
presence only. Behavioral parity and normative compliance have no percentage score.

| Family | Role, API and evidence | Boundary |
|---|---|---|
| MMS IED client/server | Hosted client and server, confirmed services and [association termination](#mms-association-and-shutdown-evidence) | R1.4 independent physical IEDs |
| L2 GOOSE | Publisher and subscriber, [timing and loss](#goose-and-sv-software-timing-and-loss) | Physical delivery deadlines and overload |
| L2 Sampled Values | Publisher and subscriber, [multiple ASDUs and per-ASDU metadata](#sv-per-asdu-dataset-and-reference-time) | Physical timing and edition-specific publisher claims |
| URCB/BRCB reports | Server history and independent client, [segmentation and reconnect](#reports-and-control-workflow-acceptance-r41r42) | History retention and negotiated PDU bounds of the tested profiles |
| Online RCB configuration | Native clients, [reservation and ownership across associations](#brcb-ownership-across-simultaneous-associations) | Field availability depends on the selected edition |
| Data access | Client and server, [selected reads and writes](#selected-write-shape-evidence) | Independent two-branch Write through one list member remains open |
| Online model discovery | Client, [directory, ordered fields and schema permissions](#hosted-report-directory-and-structure-consistency) | Discovery reflects the association, model and permissions under test |
| Data-set access/directory | Client list attributes and named Read, [five indexed MHAI columns](#indexed-mhai-publisher-columns) | A successful named Read gives no evidence of selected Write |
| Dynamic data sets | Server, [Create failure](#hosted-dataset-create-failure-profile) and [dependency migration](#model-and-dataset-dependency-migration-r33) | List scope, membership and service rights constrain acceptance |
| Logs/journals | Client continuation and [caller-memory recovery](#caller-memory-retained-journal-recovery) | Deployed source identity and durable recovery on target hardware |
| MMS files | Client/server transfers and [persistent SQLite FileStore](#persistent-server-filestore-acceptance-r341) | Private database namespace, configured quotas and target storage recovery |
| Setting groups | Client/server, [SGCB ownership, expiry and rollback](#sgcb-software-acceptance) | Corresponding physical IED checks under R4.5 |
| Service tracking | Hosted server, [service and association completion](#hosted-service-completion-journals-and-uploads-r34) | Physical-device and edition-specific acceptance |
| GOOSE/SV control blocks | MMS control discovery and SCL binding, with [pinned-model projections](#scl-type-profiles-against-pinned-models-r21r22) | Specialized attributes and edition mappings |
| TLS | Hosted client/server, [TLS 1.2/1.3, chain, revocation and closure](#hosted-tls-acceptance) | Production PKI and independent protected-service profiles |
| R-Session/R-GOOSE/R-SV | Sender and receiver, [bounded V1/V2 profiles](#routed-session-compatibility) | Independent GSE command execution, edition review and production key storage |
| SNTP test client | Client, [v3/v4 software peers and STM32 measurements](#sntp-public-peer-comparison) | Industrial time sources and calibrated UTC reference |
| C/.NET/Python interfaces | [Installed native consumers](#installed-native-sdk-consumers) and [managed loader checks](#installed-binding-loader-errors) | macOS ARM64 and exact-release package acceptance |

Each linked test defines its edition, protection mode, platform, quotas and peer.
The [candidate distribution profile](DEVELOPMENT.md#first-release-candidate-scope)
sets the narrower artifact and platform scope for release. Candidate acceptance
requires results at the selected release commit.

#### MMS and multicast evidence


The Rust `begin_data_set_schema_snapshot` operation supplies bounded read-only historical
DataSet schema evidence on one original MMS association. Fragmented local wire fixtures
exercise component/index selection, ordered membership bracketing, aggregate quotas,
foreign/replaced associations, once-only publication, cancellation/deadline and negative/
unexpected responses. It shares the column-selection engine with report projections.
The Rust `begin_multicast_schema_snapshot` composition adds actual named GO/MS root type
and value reads before and after that DataSet engine. Local fragmented fixtures cover both
profiles, reordered field positions, missing/duplicate/unsupported fields and mutations of
identity, revision, root schema and membership. Root schema bytes share the selected-schema
quota. The opaque result is historical, association-bound evidence; it establishes neither
strict SCL source applicability nor stream admission. The independent pinned native server
now accepts six observations across GO/MS, low/high-bit revisions and replacement associations,
with thirteen expected refusals, two foreign-client refusals and two cancellations. Its public
access observer records zero control/data write attempts. GO advertises unsigned-32 ConfRev;
MS advertises signed-32, requiring the explicit `MulticastSampledValuesSignedRevision` profile.
For public-model revision `0x80000001`, observed wire values are `2147483649` and `-2147483647`
respectively; the result retains the actual encoding and integer. Local boundaries include
zero, signed maximum, high-bit values and u32 maximum, with no implicit kind/width coercion.
The exact-edition `SclMulticastSchemaSource` combines immutable engineering ownership,
shared full ordered FCDA preflight and selected source-type/cardinality projection admission.
The independent native job adds four SCL admissions across GO/MS, source membership/cardinality/
type refusal, explicit retirement, source-owner destruction, pending retirement/destruction and
foreign-client cleanup. An identical replacement source is not the original owner.
An explicit probe against a second native instance with different ConfRev automatically
retires the source and invalidates prior admissions despite their original connection staying
Ready. Missing control evidence also retires its source; local quota failure preserves it.
Both native processes verify zero writes. This is new-association changed-peer evidence,
not an in-place native configuration mutation during one observation. Historical
evidence/projection access remains separate from source/association applicability.
After native admission, injected original GOOSE/SV Ethernet frames exercise guarded typed
application: GoID mismatch and malformed typed batches and refused callbacks preserve subscriber counters,
accepted duplicate packets are suppressed, and foreign clients, retired sources and replaced
MMS associations cannot read the adopted Ethernet port. Pre-work cancellation leaves the
stream applicable without port reads. Separate native child-process termination verifies
actual idle MMS transport loss invalidates application before receiving Ethernet frames.
Those intentionally failed processes are fault injection, not positive native acceptance;
the two regular comparison servers still require successful exits and zero writes.
An original C consumer, linked only to our DLL/generated ABI, repeats source admission,
source identity/replacement refusal, quota preservation, historical schema/identity short-buffer
copies, typed GOOSE/SV delivery, GoID refusal, callback retry/duplicate suppression and foreign
client refusal. A changed-peer observation retires its original C source and blocks port reads;
pending owner destruction returns reason 25 without publishing admission. Original-token
cancellation remains effective after replacing the client's token. Canonical callback row
bytes are checked independently by the C consumer. No raw Rust containers cross the ABI.
The shared Rust group extends this evidence to owned independent clients and mixed GOOSE/SV
on one port: source retirement, stable counter/slot isolation, aggregate retained-history quotas,
opaque stale/foreign handle refusal and explicit client/history release. Two authored report
transport injections verify per-connection backpressure/resume and transfer of an undelivered
report on release; those bytes are not generated by the native peer. Terminating one separately
owned native child proves actual MMS loss invalidates only that connection while the other
publisher still delivers. Zero-active/all-report-paused polling performs no port reads. Both
single/group expiry callbacks retire their last source without consuming the next queued frame;
the same post-expiry read gate is checked on owned and caller-memory low-level runtimes. Public low-level removal
also preserves neighbour counters and reuses only vacant indices. The separate C group consumer
checks exact facade ownership/return with saved results, mixed typed delivery, isolated original
cancellation, group cancellation before I/O, quota/history accounting, stale/foreign keys and
changed-peer retirement. The authored report transport also checks cancellation while paused,
retained report transfer and continued healthy SV delivery with independent context selection.
A separate original fixture uses the pinned native MMS engine with test-only internal
model/cache administration. Sixteen GO/signed-MS cases mutate actual ConfRev, identity,
DatSet, membership, selected type/array count or control-root schema between reads on one
association, following a successful baseline. All native replies remain upstream-generated.
The source-aware observer refuses publication and retires prior admissions; each child must
exit successfully with one connection/mutation and zero client Writes. Fourteen companion RP/BR
cases extend the same live-model evidence to report-binding ConfRev/RptID/DatSet, membership,
column type, array bounds and disappearing variables, using the same column engine. Failed new observations publish no
projection; prior report projections remain historical, independently of association identity.
All thirty mutation children require successful native exits. Four separate native RP/BR
checkpoint cases verify original cancellation/deadline refusal at stage 18 without additional
adapter receive/transmit or partial publication; disconnect/socket cleanup remains permitted.
Correlated ServiceError/Reject and foreign-ID replies at this boundary also pass original
fragmented transport fixtures. Correlated negatives preserve their peer class/code and Ready;
correlation failures dispose the association. This is native MMS model mutation
evidence, not acceptance of mutable public IedServer configuration APIs.
Repeated type verification additionally checks every selected nested-array bound and retains
the original deadline/token.

Run `tests/interop/run-multicast-schema-peer-test.py` on Windows GNU or Linux
with the platform capture development libraries available for the all-features
build. The C consumer repeats GO and MS admission with Edition 1, 2007A, 2007B,
2007B4 and 2007C5 headers. Each authored variant retains the same explicit
ExtRef annotations, sample mode and array selection. A mismatched or unknown
edition must preserve the output handle. The pinned server supplies live MMS
values and schemas and counts Writes. Ethernet frames come from the test
adapter. These cases measure parser selection and model binding. Validity of
the shared annotations under each edition's schema, vendor exports, physical
multicast and remote snapshot locking require separate evidence.

#### GOOSE and SV software timing and loss

The Windows GNU and Debian Linux GNU runs against upstream
`664aa00b447292afdf86330745df1b25328aa98f` used the same offline Ethernet
frame exchange. The pinned publisher generated 1,024 GOOSE and 1,024 SV frames
over two configuration revisions. Each revision used 512 deterministic 1 ms
ticks and a 4 ms GOOSE TTL. The Rust receiver skipped eight consecutive frame
pairs, including the first notification of a GOOSE state change. The test
observed expiry at tick 103 and recovery with the new state at tick 108.
For each revision it counted 992 accepted deliveries, 16 callback refusals,
16 stale duplicates, two revision refusals and 16 inferred missing SV samples.
The peer's wire counters crossed both GOOSE 32-bit limits and the configured
SV modulus of 4,000. Rust manual and inline-curve frames were also decoded
by the pinned subscriber, including explicit TTL and scheduling intervals.

Rust expiry is measured at `now >= deadline`. Source inspection of the pinned
upstream `GooseSubscriber_isValid` shows its time comparison uses
`now > deadline`. These simulated-time results establish the Rust boundary;
physical timing and normative interpretation remain separate.

#### GOOSE and SV frame length interoperability

`tests/interop/run-publisher-transactions-peer-test.py` checks GOOSE in both directions
against upstream revision `664aa00b447292afdf86330745df1b25328aa98f`. Each subscriber
receives untagged and VLAN 37 frames, both at the declared application length and with
eight trailing zero octets. The Rust subscriber also rejects a truncated capture and a
nonzero suffix before delivery.

SV runs in both directions with 1, 2, 6 and 8 ASDUs per frame, untagged and on
VLAN 37 (priority 4). The Rust subscriber also accepts eight trailing zero octets.
Both directions exercise a ConfRev change from `0x80000001` to `0x80000002`.

| SV input | Rust subscriber | Pinned upstream C subscriber |
| --- | --- | --- |
| Changed ConfRev, 34 ASDUs across eight combinations | The Ethernet runtime suppresses delivery and counts each rejection. The ASDU subscriber returns `ConfigurationRevision` under the old configuration and accepts every ASDU under the new configuration. | Delivers all 34 with the changed revision visible in the callback. Applications can compare it with their configured revision there. |
| Foreign APPID | No delivery. | No callback in all eight combinations. |
| Two-octet smpMod from the pinned publisher | Accepted with `FixedWidth`. | No callback for this representation. The same sample content with a one-octet smpMod delivers all 34 ASDUs. |

The C receiver's injection function returns no rejection code. The refusal cases
are distinguished by varying one input at a time and counting listener calls.
The fixture passes frames in memory independently of the network adapter.

Run `python tests/interop/run-publisher-transactions-peer-test.py` to compare all three publisher builds on Windows GNU or Linux. The runner checks source revisions and prints executable hashes. Both receivers consume the same frames. The C receiver stays pinned to v1.6.2.1. The full matrix passed on Windows GNU x64 and Debian x64 in WSL2. Use `--pinned-only` to omit the two older publishers.

| Publisher release | Source revision | GOOSE, Rust / pinned C | SV, Rust / pinned C |
| --- | --- | --- | --- |
| v1.5.1 | `210cf30897631fe2006ac50483caf8fd616622a2` | accepted / accepted | see below |
| v1.6.0 | `519b0208cc79d1af09d5ca40fb9ad1fd93822e93` | accepted / accepted | see below |
| v1.6.2.1 | `664aa00b447292afdf86330745df1b25328aa98f` | accepted / accepted | see below |

For every publisher, both GOOSE subscribers accept the configured APPID with and
without VLAN 37 and suppress delivery when only the APPID changes. For SV each
publisher emits 32 frames spanning four ASDU counts, two VLAN settings, two ConfRev
values and presence or absence of smpMod. The pinned C receiver delivers all 68
ASDUs without smpMod and suppresses all 68 with two-octet smpMod. Rust delivers
the configured revision with either representation and rejects the other revision.
The release numbers identify software builds. The test has no per-frame IEC
edition declaration from the publishers.

The prepared GOOSE/SV publisher fixture independently decodes nineteen actual Ethernet frames
through the pinned upstream public receiver APIs without opening an adapter. It checks
GOOSE state/sequence/TAL and Boolean data, SV fixed-width sample-count wrap and INT32 data,
byte-identical short-output retry and discard/reprepare with a deterministic sample source.
Exactly four exponential GOOSE, six explicit-curve GOOSE, three manual GOOSE and six
SV callbacks and successful consumer exit are required. The explicit-curve vectors
exercise decreasing intervals, a repeated tail, state-change reset and retry; manual
vectors exercise equal-time bursts, explicit TTL and state-change reset. Each uses
the original APDU/frame encoder and the pinned peer's public receiver APIs. Local
transaction tests additionally cover clock/deadline errors, empty/out-of-range curves,
manual zero-TTL refusal, state/sequence rollover and absence of catch-up bursts.
These APIs store fixed inline state, require no alloc and do not snapshot payloads.
Curve storage and transactional candidate copying grow with the caller-selected N.
The hosted SCL adapters additionally exercise curve/manual scheduling through the original
live model, control binding and APDU/frame path. Authored injected-port tests cover
refusal/retry, live data/state changes, retained UTC, observed disable/re-enable, explicit
TTL, wrong-mode refusal and clock regression after not-due polls. Native C engineering
fixtures retain original graph/IED/AP checks and exercise copied timing descriptors,
curve tail/decreasing intervals, manual bursts, pending-byte retention and discard/retry.
These are local model/transaction checks; the own-code decoder is not an independent
peer. They do not close no-heap model/codec integration or physical timing acceptance.

This is offline encoder/scheduler evidence; it does not establish host-driver delivery,
physical-network timing, external acquisition rollback or the full R5.1 fault matrix.

### IED server software acceptance

The hosted C server advertises an 11-bit MMS ParameterCBB with unchanged capability flags. On Windows and Linux, `python tests/interop/run-status-peer-test.py --independent-status` compares 40 Status profiles with pinned upstream and csp0924/iec61850-rust at `824e96eac2b5aa49061e407d39c67321a9adfc86` in `target/r13-peers/csp0924`. The independent client checks states, errors and localDetail through 128 bits. It rejects longer values in nine profiles, starting at 129 bits. Upstream accepts these responses. Identify succeeds on the original association in all 40 profiles.

On Windows and Linux, `python tests/interop/run-status-peer-test.py --independent-role` checks the hosted SCL role with both pinned clients. Each stays on one association through grant, member revocation, full revocation and restoration. Both check schema visibility, selected reads, DataSet membership and writes. Member revocation returns a per-item denial for DataSet values. Full revocation denies the request. Readback after restoration confirms that denied writes left the value intact. For individual writes, upstream selects the component and the independent client addresses the leaf directly.

On Windows and Linux, `python tests/interop/run-owned-report-peer-test.py --wire-pdu --independent-editions` exercises 24 hosted URCB/BRCB configurations with each pinned client. These include nine static and nine SCL configurations, the default schema and five indexed SCL profiles. Checks cover directory entries, field order, widths, optional Owner and ResvTms, aggregate and selected reads. Only the default directory also lists PurgeBuf and BufOvfl for URCB and Resv and BufOvfl for BRCB outside the aggregate schema. In the 18 explicit configurations, upstream writes selected components and the independent client writes leaf names. The latter compares the entire block before and after rejected writes. This comparison covers configuration access. Report delivery and recovery require separate tests.

On Windows and Linux, `python tests/interop/run-owned-report-peer-test.py --independent-delivery` runs each pinned client against a fresh hosted Rust server. Both receive one URCB general interrogation report per connection and 16 buffered changes. They close TCP with reporting enabled and resume BRCB from EntryID 12 on a new association. Entries 13–16 retain their order, sequence numbers, timestamps and values. A fresh general interrogation produces entry 17. The independent client compares all decoded fields of the four replayed reports. This test uses single-member, unsegmented reports and keeps the server running.

The same command also tests segmented BRCB recovery with a 512-byte MMS limit and four 200-byte members. Each client consumes entry 1 and the first segment of entry 2, then closes TCP. A new client process resumes from EntryID 1 and receives entry 2 from segment zero. The independent client checks both inclusion masks, every payload byte, reasons, timestamps, sequence numbers and the continuation flag. A test-only limit stops the server before it prepares the fourth segment for TCP. The test removes the limit only after the connection count reaches zero, checks that both entries remain in history and requires exactly two further emissions.

On Windows and Linux, `python tests/interop/run-caller-settings-peer-test.py --paired-activation` compares SGCB activation on the caller-owned server with both pinned clients. Four profiles cover activation without and with journal history, application refusal and a full journal. Confirmation ends the edit without changing the active group. Failed activation preserves the original group and values. The server checks journal length and actuator calls. A full journal prevents the call. The independent client also compares the complete structure and nested array after an invalid write and after activation.

The same command checks two competing SGCB associations, a one-second edit lease and TCP reconnection with a reused association ID and a new generation. An outsider cannot read, change, confirm or cancel the private edit. Expiry or disconnect discards the draft. A stale disconnect cannot cancel the new owner’s edit. Upstream probes the association-specific editing list and the independent client probes the domain list. The server checks removal of three association-specific lists and retention of the domain and VMD lists.

On Windows and Linux, `python tests/interop/run-caller-settings-peer-test.py --paired-groups` checks two SGCBs with fixed and runtime group sizes. Both pinned clients execute ten commands individually or through the association, domain or VMD list named group. On success each device activates once. The independent client uses its public MMS transport and codecs to check every write result and read all three state lists on the same connection. Their distinct member orders expose scope mix-ups. When the last activation fails, the test application maps the error to MMS code 9. The first nine commands remain committed. B retains its active values and its confirmed settings for an explicit retry of ActSG alone. The handler runs once for A and twice for B. Local tests additionally cover rejection before callbacks for insufficient workspace or a changed model.

On Windows and Linux, `python tests/interop/run-control-peer-test.py --paired-outcomes` compares 17 single-object control profiles on the caller-owned server. Both clients exercise direct and select-before-operate control, normal and enhanced security, immediate and timed execution, cancellation and refusals. The independent client checks the MMS write result separately from LastApplError and the Oper echo. Immediate actuator refusal returns cause 8 without termination. Negative completion after acceptance carries cause 8 and the original Oper. Positive completion clears operTm in the echo. The server checks actuator counts and that scheduled calls never run early. The independent client also checks for extra notifications during a bounded quiet interval.

Four additional profiles cover concurrent CSWI1 and CSWI2 commands and loss of TCP before scheduled execution. The independent client reuses the same origin and control number for both objects. CSWI2 completes first. CSWI1 then succeeds or reports cause 8. Both handlers run once. For disconnect tests the server verifies socket closure before the deadline, then applies the configured policy. Cancellation prevents execution. Retention executes once at or after the deadline. Both paths return to idle with no notification pending for the departed association.

Seven control profiles cover named MMS lists. A mixed write to an association, domain or VMD list returns one result per member in request order. The setpoint changes even when Oper is denied. The protected input remains unchanged. An authorized Oper executes once and the independent client verifies the termination echo. A denied Oper leaves the command unchanged and produces no termination during the observation interval. Reading the association-specific select list also selects the object for a subsequent normal SBO operation.

On Windows and Linux, `python tests/interop/run-owned-report-peer-test.py --paired-journal` checks hosted MMS ReadJournal with both pinned clients. Both require JournalVariableEncoding::ContextTagged for variable tags and values. The default Untagged profile is incompatible with these clients. Five entries use three consecutive millisecond timestamps and three entries share a timestamp. Both clients verify inclusive time bounds, empty results, entry values and moreFollows. Continuation uses the last returned time and EntryID and yields pages of two, two and one. A mismatched timestamp or unknown ID returns an access error. A valid cursor still works on the same association. Two readable journals in one domain share four time/ID pairs. Each returns its own tags, values and continuation flag. An ID unique to the first journal is rejected in the second. Range and continuation queries distinguish a missing journal (Access 2) from denial on the journal or its variable (Access 3).

On Windows and Linux, `python tests/interop/run-status-peer-test.py --paired-tls` compares direct mutual TLS 1.2 connections from pinned upstream (mbedTLS) and the independent client (rustls). The hosted C server uses an OpenSSL transport adapter. Both trusted identities can query Status and Identify. An untrusted certificate or no client certificate fails the handshake before MMS admission. The independent client checks the server name and trusts the temporary test root. The CPython OpenSSL alert callback and reassembled MMS frames distinguish three shutdown paths on both systems. With upstream close, the server receives and emits close_notify without MMS Conclude. With independent disconnect, the server receives Conclude (8b00), replies (8c00) and emits close_notify but receives none. The independent client drops its transport after release. Only Windows reported an additional socket error during cleanup. Raw TCP close yields neither Conclude nor an incoming close_notify. Successful MMS release alone does not establish mutual TLS shutdown.

On Windows and Linux, `python tests/interop/run-status-peer-test.py --paired-files` tests two concurrent certificate identities on the hosted MMS memory file store. The independent peer uses its own TLS/MMS stack and a test-only file service adapter. The observer cannot upload. A signed CRL delivered over loopback TCP during reverse FileRead revokes the writer. ObtainFile fails with File 6 and the observer gets File 7 for the interrupted destination. The independent observer compares the previously committed 1301 bytes before and after revocation. Reads on a held writer handle, deletion and TLS reconnection are refused. The test checks final storage state and does not cover disk persistence.

Run `python tests/interop/run-model-publication-peer-test.py --paired` and `python tests/interop/run-named-report-group-peer-test.py --paired` to compare upstream with the independent csp0924 MMS client. On one connection the latter checks four model generations, directory and type changes, direct and DataSet reads, and read-only refusals. On another it checks two BRCBs with reversed member order, frozen values, atomic refusal after recreating one list, selective purge, foreign EntryID rejection and isolated replay. With normal and 50 ms server clocks, both clients reconnect after send backpressure and replay 24 changes and two integrity reports per BRCB from zero EntryID. They check sequence numbers, EntryIDs, capture times and values independently for each stream. Both clients keep a DataSet selecting array indices 2 and 0 across three model replacements. They verify the entire array under default denial, explicit permission, revocation and restoration. The independent client also checks selected reads and atomic rejection of duplicate indices in every generation. The independent connection also sends a test-authored BER definition directly, with two named branches on one member. Its typed selector supports only one branch. Standard peer codecs write and read the ordered structure. Full-array reads check atomic refusal for overlapping branches and revoked rights. Default policy rejects the definition. Retaining branches across publication requires allow_branch_structure = 1 in addition to the dispatch policy. Only the upstream branch fixture uses a proxy. The independent server check in R1.3 remains open.

Run `python tests/interop/run-setting-declarations-peer-test.py --all-profiles --paired` for the integrated service transactions over normal and fragmented TCP. A csp0924 MMS connection observes the original model at six checkpoints across a late RCB membership refusal, a journal retention refusal and both successful retries. It compares domains, setting values, the control model and ordered DataSet members and values before and after each refusal. Native assertions cover retained service state. Upstream exercises control, reports, journals and setting groups after publication. An additional refusal occurs with an SBO command pending, private group 2 edits and a buffered report awaiting delivery. The same client receives the matching termination and EntryID 12 once, checks private and committed settings, cancels the edit and disables reporting while retaining the engineering reservation for retry. The fixture serializes these steps at a fixed logical time.

Run `python tests/interop/run-caller-rcb-peer-test.py --paired` to exercise all nine caller-owned RCB group profiles with upstream and csp0924. The server offers an 11-bit ParameterCBB. Both clients check URCB/BRCB sequence widths, option and trigger bits, read-only fields, rollback and ordered lists scoped to an association, domain or VMD. The fixture rejects an invalid RCB-only batch as a whole. In mixed process, report and log batches it returns individual outcomes and retains successful changes. The independent client checks the service error and the exact failing member, then reads back the affected state.

Run `python tests/interop/run-ied-server-matrix.py --paired` for the paired R7.1 software baseline. All eleven jobs must succeed with the pinned upstream and csp0924 (824e96e). The eleven profiles cover live publication, named report groups, Status and files, SCL roles, setting groups, RCB configuration, commands, journals, integrated rollback, report editions and mutual TLS. The clients need not run identical subtests. The journal job covers setting activation, refusal at a full destination, LCB rerouting, URCB/BRCB delivery and reconnect in four variants, including named history and reordered members across model generations. The second client uses eight-byte journal IDs and six-byte times and checks page continuation. Upstream additionally tests two-byte IDs, four-byte times and overlapping journal requests. The paired run does not establish full upstream parity or device conformance.

The R7.1 software baseline is the workspace library at `c04183ae67309eacee03d776cfaa0c517c2dfea6` with the server configurations below. Run `python tests/interop/run-ied-server-matrix.py` on Windows GNU x64 or Linux GNU x64 with the clean upstream checkout at `664aa00b447292afdf86330745df1b25328aa98f`. Prepare the regular and quiet report peer builds, the TLS peer with mbedTLS 3.6.7, OpenSSL and the native SDK build dependencies. A full pass requires all eleven jobs. The `--job` option repeats a subset and cannot produce a full pass.

The hosted profiles cover Status, files, mutual TLS, SCL roles and report editions. The caller-owned profiles cover control, settings, reports, journals, integrated service changes, live model publication and named report groups. The profile descriptions record supported services, model contents and test limits for PICS, MICS and PIXIT review. They do not declare IEC conformance, resolution of technical issues (TICS), physical timing or interoperability with a second independent supplier.

The publication and named-report servers advertise a 1,024-byte receive limit, four outstanding calls each way and nesting depth eight. The client checks the complete service bitmap on connection and reconnect. Only the report server advertises InformationReport. Publication exercises four model states on one association with selected writes enabled or denied. Report recovery checks 26 entries per BRCB and 24 log records with normal and coarse clocks.

### Reference MMS association profile

The reference server uses the library and native_status_server.c from revision 8e0245471aaa1b14ac8f83c75dd9de449651b988. Its authored SCL 2007B4 model contains TestIED, AP1, LD0 and an empty LLN0. The hosted C server accepts one connection on loopback without TLS or a file store.

Run `python tests/interop/run-status-peer-test.py`. The pinned upstream client proposes receive limits of 512 and 65,000 bytes and outstanding calling/called counts of 1/4 and 4/4. Its public API reports 1/1 and 2/1 respectively, nesting depth 10 and a server receive limit of 65,000 bytes in both cases. The two receive limits apply in opposite directions. The service bitmap is `ee1c000000000000400100`. Status and Identify run on each association. Advertisement alone does not verify other services or establish IEC conformance.

Three additional profiles use the same model and the 512-byte client limit. The hosted server accepts a verified stream through `openiec61850_ied_server_create_transport` for mutual TLS 1.2. The upstream MMS client connects over loopback to a test relay. Python SSL handles both TLS endpoints using temporary OpenSSL certificates. This checks the transport callbacks, not the upstream TLS stack or certificate-based MMS roles. Without storage FileOpen fails and Identify still succeeds. With a two-file, 4,096-byte memory store, both TCP and TLS advertise `ee1c00000002000040fd00`. The client opens, verifies and closes a 1,301-byte file in three reads before Identify.

#### Direct upstream TLS and MMS file authorization

Run `python tests/interop/run-status-peer-test.py --native-tls` with the R-Session comparison builds of libiec61850 664aa00 and mbedTLS 3.6.7 (068ff08). The upstream client uses its own TLS 1.2 stack with chain, time and server certificate checks. The Python SSL listener verifies the client against a temporary CA, matches the exact DER certificate and supplies one stream and its policy to a dedicated C server. There is no relay. Identity mapping belongs to the adapter and is scoped to one association.

Windows GNU and Debian WSL2 passed four single-client cases and one shared-server case. Two trusted certificates with the same subject and DNS name received different permissions. Both were denied FileDelete (96). The reader verified 1,301 bytes in three reads. The observer was denied FileOpen (96). Identify succeeded on each original association. Missing and untrusted certificates failed during TLS before MMS admission.

In the fifth case two TLS associations share one C server and file store. The reader cannot upload or delete. The writer uploads 1,301 bytes, renames the file and opens it. During a second ObtainFile (8 MiB), the second reverse FileRead triggers delivery of a signed CRL over a separate loopback TCP connection. MMS polling continues throughout verification. The adapter checks both certificates, prepares the new TLS context and withdraws the live writer grant. ObtainFile fails (MMS 96). The reader confirms the destination is absent (97) and verifies every byte of the earlier file. The writer cannot read the open handle, delete the file or reconnect (OpenSSL 23).

Run `python tests/interop/run-status-peer-test.py --native-tls --crl-series` for 20 fresh server instances per OS. The reader continuously issues Identify during the upload. Each sample requires at least one successful Identify between the CRL publication signal and the return of the upstream client's blocking ObtainFile call. Both processes use the same monotonic clock. Each trial checks the missing destination and the earlier file independently.

Client delay in milliseconds (minimum / median / nearest-rank P95 / maximum) was 82.919 / 96.987 / 116.349 / 118.233 on Windows GNU and 40.103 / 40.828 / 41.061 / 41.230 on Debian WSL2. The reader completed 114 and 81 Identify requests respectively inside the measured intervals. All 40 uploads failed without partial publication. These loopback measurements include OpenSSL process startup and client scheduling. They provide no worst-case bound.

Run `python tests/interop/run-status-peer-test.py --native-tls --parallel-crl` for ten rounds on one server, store and persistent reader association per OS. Each round starts two concurrent 8 MiB ObtainFile calls with fresh writer certificates. Once the server requests a second block from both writers, the adapter publishes a cumulative signed CRL over loopback TCP and checks all revoked certificates and the reader before withdrawing both grants. The test checks that both calls span publication and activation. Each returns MMS 96. The reader checks both destinations immediately (97), compares the 1,301-byte reference file each round and checks all 20 destinations again at the end.

Publication to client return in milliseconds (minimum / median / nearest-rank P95 / maximum) was 82.486 / 95.532 / 131.873 / 131.874 on Windows GNU and 35.470 / 39.897 / 40.389 / 40.464 on Debian WSL2. Each pair shares a publication timestamp. The 20 measurements per OS represent ten revocation events. They include test adapter verification and scheduling and do not bound production latency.

Run `python tests/interop/run-status-peer-test.py --native-tls --selective-crl` for two rounds on one server with a persistent reader. Each writer uploads a distinct random 2 MiB file. The signed cumulative CRL revokes the first writer in round one and the second writer in round two after both transfers have started. Both calls span activation. The revoked writer gets MMS 96. The reader checks the missing destination (97) after the round and again at the end. The other writer completes successfully. The reader compares the full file against that writer's source and checks the size and end of file.

Run `python tests/interop/run-status-peer-test.py --native-tls --late-crl` to test the same two rounds at the commit boundary. The adapter counts the received payload and checks the final FileRead flag on both streams. It publishes the CRL only after both reverse FileClose requests and defers reading their replies until the new permissions apply. On Windows GNU and Debian WSL2 each upload delivered 2,097,152 bytes in 33 blocks. Across both systems four revoked uploads returned MMS 96 and left no destination (97). The four permitted files matched their sources byte for byte. This synchronized test does not measure revocation latency.

#### Reference SGCB server with caller-owned memory

Run `python tests/interop/run-caller-settings-peer-test.py`. On Windows GNU and Debian WSL2 the pinned client verified the first association in all 25 cases (17 single-controller cases and four group cases with each of two capacity policies). The server advertises Read and Write. The two parent profiles also advertise GetVariableAccessAttributes. The 11-byte service bitmap starts with 0x0c or 0x0e respectively and ends in ten zero bytes. The server receive limit is 1,024 bytes, with four outstanding calls in each direction. Negotiated nesting depth is 10 for single controllers and 4 for groups. The parent schema contains three 8-bit unsigned fields (NumOfSG, ActSG, EditSG), Boolean CnfEdit, UTC LActTm and optionally 16-bit unsigned ResvTms. These limits describe the test configuration.

#### Reference URCB and BRCB server with caller-owned memory

Run `python tests/interop/run-caller-rcb-peer-test.py`. The upstream client checks the negotiated profile in nine cases covering enable and disable, attribute refusals, rollback, three named-list scopes, mixed writes, partial failures and coordinated report and log updates. On Windows GNU and Debian WSL2 the server advertised Read and Write only (0x0c followed by ten zero bytes), a 1,024-byte receive limit, four outstanding calls in each direction and nesting depth four. The cycle checks 10-bit OptFlds and 6-bit TrgOps before and after configuration. These limits apply to the test server.

#### Reference control servers

Run `python tests/interop/run-control-peer-test.py`. On Windows GNU and Debian WSL2 the pinned client checked Initiate in 26 caller-owned and eight fixed-model cases. The caller-owned profile covers Boolean direct and select-before-operate commands with normal or enhanced security, including scheduled execution, cancellation and negative termination. Its service bitmap is `4e1c000000000000000100`, including InformationReport for control diagnostics and termination. The negotiated receive limit is 1,024 bytes, outstanding calls are 4/4 and nesting depth is 10.

The fixed-model profile advertises `ee1c000000000000400100`, with 2/1 outstanding calls and depth 8. It omits localDetailCalled. The upstream API therefore reports its default of 65,000 bytes. The fixture limits confirmed PDUs to 1,024 bytes. These are test configurations. Control security modes do not imply transport encryption.

#### Reference setting events and journals

Run `python tests/interop/run-setting-events-peer-test.py --all-profiles` on Windows GNU or Linux. The caller-owned C ABI server combines setting group changes, URCB/BRCB and two journals. The pinned client checks Read, Write, ReadJournal and InformationReport on both associations, a 1,024-byte receive limit, four outstanding calls in each direction and nesting depth four. Normal and fragmented streams cover live events, retained history, named DataSet provenance and model replacement. Each history case checks overlapping journal reads, eight records, six reports and three replayed entries. Buffered reports include BufOvfl (false) before EntryID, including after model replacement.

#### Integrated IED reference profiles

Run `python tests/interop/run-setting-declarations-peer-test.py --all-profiles`. The C ABI server uses application-owned memory. The settings profile advertises Read, Write and GetVariableAccessAttributes. Both integrated profiles also advertise Status, Identify, DefineNamedVariableList, ReadJournal, FileOpen, FileRead, FileClose and InformationReport. The upstream client checks the complete bitmap, a 1,024-byte receive limit, four outstanding calls in each direction and nesting depth four on each of three successive associations.

The integrated GRID model combines PCSWI2.Pos, LLN0 settings, buffered reports, the logger and a mixed association-specific list. The live variant adds unbuffered reports and journal records. On Windows GNU and Debian WSL2 the settings, integrated and live cases dispatched 79, 159 and 208 requests respectively, with identical counts for normal and fragmented streams. These declarations describe the software fixtures. IEC conformance and resolution of technical issues require separate review.

### Installed MMS Status peer matrix

`tests/interop/run-status-peer-test.py --installed-sdk <prefix>` compiled the C
server against the installed headers and library, and the client separately
against upstream revision `664aa00b447292afdf86330745df1b25328aa98f`.
All 29 TCP profiles passed on Windows GNU x64 and Debian WSL x64. Tested library
SHA-256 values were `59751b0077e4deaaaadac0cc2a0dd4b52d82e9e1cc35368fcf635bdecccb7cd2`
(DLL) and `371c408a9b56b27c3f9ddbd3d0f509ff91e144709361722138671c12fe244f53` (SO).

The client socket trace covers seven alternating basic/extended Status requests
and a final Identify on one association. The verifier reassembles TPKTs from the
bytes transferred, decodes each confirmed MMS envelope and checks its invoke ID.
In the following table the hex field includes tag, length, unused-bit count and data.

| Request | Result visible to the upstream client | localDetail BER field |
| --- | --- | --- |
| 1 | First handler commits 2/1 | `82 02 04 A0` |
| 2 | Replacement proposes `39` with three unused bits, including a set padding bit. Confirmed service error. | No Status response |
| 3 | Replacement keeps the committed 2/1 after the error | `82 02 04 A0` |
| 4 | Replacement commits 1/3 | `82 03 05 C3 A0` |
| 5 | Access denied before derivation | No Status response |
| 6 | Handler removed, 1/3 retained after its backing buffer was cleared | `82 03 05 C3 A0` |
| 7 | Explicit setter publishes 3/2 without detail | Field absent |

Both registrations check the association owner and the server verifies invocation
counts. The public client checks the error classes and completes Identify after
the sequence. The test uses the installed binaries identified above.

### SNTP public-peer comparison

`tests/interop/run-sntp-peer-test.py` verifies clean upstream pin
`664aa00b447292afdf86330745df1b25328aa98f`, build source identity and standalone peer binary hash.
Only public `sntp_client.h` / HAL declarations, public calls, symbols and UDP observations were
used. No upstream implementation was copied/translated/linked into the library. The separately
linked GPL comparison executable stays in target, outside library packages.

The archive defines nine public SNTP functions. Its header also declares `setLocalAddress` and
`setLocalPort`, but this pinned build does not define those symbols. The authored peer uses a
public UDP HAL adapter to bind loopback/ephemeral sockets instead. Raw HAL source text includes
`IP:port`; the original SNTP client compares it to IP alone and refuses the valid reply. That
refusal is asserted separately. A deliberately selected IP-only HAL diagnostic profile permits
behavior comparison; it is not silently treated as unmodified-peer interoperability.

The peer emits version-3 requests. Both explicit Rust versions are checked against an authored
manual-byte server across 21 profiles: normal/leap/quality, 2036 era wrap, origin/version/mode,
unsynchronized/stratum, short/tail, zero/backward server timestamps, RATE/DENY/RSTR/unknown KoD
and same-IP wrong-port injection. Invalid packets retain the original Rust query and a subsequent
valid reply completes without retransmitting. Each selected version rejects the other version.
Native C, Python and .NET consumers additionally exercise explicit version 3, unchanged default
version 4, ownership on rejection/release, and version-preserving recurring cooldown.

Under the explicit IP-only profile, the pinned peer invokes its clock setter and reports sync
for wrong origins, trailing data, zero/backward timestamps, KoD and wrong-source-port injection;
mode/leap-3/stratum-16/short responses are refused. The harness freezes these observations as
peer limitations, never desired library behavior. The calibrated clock HAL captures zero write
values in this controlled Windows GNU profile even when synchronized is reported; these flags
therefore do not establish valid absolute time or clock discipline. Every public HAL clock
symbol is authored in the peer; setters only record values. An import audit refuses OS clock
mutation entrypoints before execution. Neither host clocks nor network settings are changed.

For each explicit Rust wire version the same three connected loopback UDP endpoints run
three consecutive rounds with a quorum of two and a 200 ms peer deadline. An injected
clock controls the measured round trips. With A silent, B at 96 ms and C at 16 ms,
the pool selects C. In the next round A discards its previous round's delayed reply
on origin mismatch and accepts the current one. With B silent and C advertising
two seconds of root dispersion, selection returns `Insufficient`. When all three
recover at 12, 48 and 72 ms the pool selects A with three agreeing observations.

With three endpoints registered through `SNTPClient_addServer`, the pinned C client
sends the first request and its retry to the last registered endpoint. Neither earlier
endpoint receives a request. The harness drops the first request and delays the retry
response by 80 ms. Under the IP-only HAL profile the client reports synchronization
for either a v3 or a v4 response to its v3 request. Production clock accuracy and
multi-server behavior on a physical network remain separate verification gates.

The STM32F746 Discovery SRAM `sntp-multi` profile also ran eight rounds across
physical Ethernet with three UDP responders sharing one PC monotonic reference.
The board selected a sample with quorum two and applied no adjustment to its IED
clock. Times below are individual measurements with 1 ms board timestamp resolution.

| Stage | v3 | v4 |
| --- | --- | --- |
| Baseline | 3 agreeing | 3 agreeing |
| A silent, B delayed by 80 ms after timestamping | C selected, 2 agreeing, offset change +0.93 ms | C selected, 2 agreeing, offset change +1.06 ms |
| All replies suppressed | No quorum, host minus board elapsed time +1.49 ms at 66.32 s | No quorum, +2.00 ms at 85.36 s |
| Replies restored | 3 agreeing, offset change +3.23 ms | 3 agreeing, offset change +3.23 ms |

Offset changes compare each version's selected sample with its own baseline about
104 s earlier. During total loss the host compared arriving board request timestamps
with host elapsed time from the first request. Link and scheduling jitter contribute
to both measurements. The delayed endpoint's observed RTT was 80 ms (v3) and
81 ms (v4). Qualification against independent production time servers and a
calibrated UTC reference is still open.

The Windows GNU `query` example also accepted one stratum-1 reply per explicit wire
version (NTPv3 and NTPv4) from `time.google.com` at `216.239.35.12:123`.
This single-provider check used Google Public NTP's leap-smear service and made no clock
adjustments. [Google Public NTP compatibility](https://developers.google.com/time/faq).

One Windows GNU pool round with quorum two accepted NTPv3 from Cloudflare at
`162.159.200.123:123` and NTPv4 from NIST at `129.6.15.25:123`. Both intervals overlapped
and the pool selected NIST with an uncertainty radius of about 640 ms. This is a
single successful round with two public providers. A repeat with the order and versions
swapped timed out at both peers with a two-second timeout. With five seconds per peer,
both replied, but NIST's measured round-trip delay exceeded two seconds, so its radius
exceeded the one-second limit and the pool refused the quorum. Repeatability and physical
timing remain open.

These observations cover the tested interfaces and peers. Physical time accuracy, source
trust, broader platform acceptance and normative IEC time quality remain open. Multi-server
acceptance and additional lifecycle/package/platform coverage remain open. The Rust
[fixed-source collection and selection policy](USER_GUIDE.md#multiple-sntp-sources-without-heap)
is independently authored application policy, not a copied or claimed RFC 5905
filter/cluster implementation. Local tests enumerate offset-interval overlap/quorum,
conflicting-group refusal, age/oscillator rounding, quality limits, wide arithmetic,
one-I/O polling, retained RATE/DENY, peer failure isolation and whole-round invalidation.
Those tests do not prove external source independence, trust or physical accuracy.
The fixed-array, borrowed-buffer and hosted C pools share one `SourcePool` engine.
Authored C/Python/.NET consumers check explicit mixed versions, copied selection,
quorum rejection before ownership, persistent cooldown, missing-sample refusal and
exactly-once release. Native boundary tests cover counted input overflow/aliasing,
duplicate contexts, output/handle overlap and global deadline invalidation. Managed
consumer tests also check the idle diagnostic after a completed round and the lifetime of
the copied selection. The Python and .NET suites exercise the pool near the `uint64` timer
limit, including the capped peer deadline and the full-width receipt and cooldown values.
#### Installed SNTP package checks

| Platform | Installed C SDK | Installed Python wheel | Restored NuGet package |
| --- | --- | --- | --- |
| Windows GNU x64 | Shared, static and pkg-config consumers passed | 13 tests passed on CPython 3.12.16 | SNTP callback suite passed with .NET SDK 8.0.428 |
| Debian x64 (WSL) | Shared, static and pkg-config consumers passed | 13 tests passed on each of CPython 3.10.22 and 3.12.16 | Pack, local restore and SNTP callback suite passed with .NET SDK 8.0.428 in invariant globalization mode (ICU unavailable) |
| macOS arm64 | Pending | Pending | Pending |

The Windows and Debian C checks inspect PE or ELF imports and run each consumer.
The wheel suites import the installed module in isolated Python processes.
The NuGet check restores an exact version from a local feed, verifies package
resolution in `project.assets.json` and passes the installed native library to the
consumer. Installed bindings are exercised on macOS ARM64 in CI.

Managed callback failures/reentry retire the round before surfacing an exception. Broader
independent lifetime/package/platform acceptance remains open.

The borrowed SNTP C arena uses caller-region runtime-sized clients/observations and the
same pool/result mapping. Thread-local allocator instrumentation counts allocation,
zeroed allocation, reallocation and deallocation across initialization, mixed-version
selection, invalid admission/pointers, truncation/origin/driver-contract failures, RATE/RSTR,
cancellation/deadline, stop and repeated deinit. Borrowed contexts are not destroyed;
creation records can be overwritten after init. A separately compiled C consumer uses a
bounded aligned stack region. These are operation-level local guarantees in the hosted
FFI build, not MCU timing/stack, source trust or physical accuracy acceptance.

The explicit caller-only FFI build separately isolates the same code for bare-metal C.
The controlled ARM GNU link probes cover `thumbv6m-none-eabi` and
`thumbv7em-none-eabihf`: dependency graph is exactly FFI/platform/SNTP, C exports are ABI
version/profile queries plus six arena functions, archives and final ELF files have no
allocator/std symbols, and all C-runtime imports resolve without libc/OS. A negative C
translation rejects the hidden owned pool through the caller-only header. Native tests
execute the subset with a host panic runtime; they are distinct from the link-only ARM
evidence. The C application owns the non-returning bare-metal panic hook. Default-header
preprocessing retains existing C declarations/constants; the profile query identifies
the compiled API families.
The independent `caller-goose` profile wraps the original GOOSE metadata publishers
in fixed caller-owned storage: exponential, up-to-32-entry explicit curves and manual
TTL. The same profile exposes the original borrowed decoder and encodes complete prepared
GOOSE frames with the original codecs. Its Cortex-M0/M7 archive/link checks cover exactly
five project packages, 25 exports
matching the selected header, no allocator/std symbols and no unresolved linked imports.
The link probe covers basic GOOSE, retained plan binding, frame decoding and SNTP.
The native hosted fixture projects GSEControl and Communication, checks the canonical
references and APPID, refuses a different publisher ConfRev and decodes a bound frame. Local Rust boundary fixtures
cover pending retries, stale tickets, clock/discard semantics, curve tail/reset, invalid
flags/configuration, short/misaligned/overlapping storage, overflow and output preservation.
A native original C consumer executes curve/manual metadata, retained retry, stale-ticket,
state-change and alias/refusal cases against the isolated Windows GNU and Linux GNU builds;
Linux Rust boundary tests and actual Rust 1.88 library compilation also pass. Existing
header declarations and prior hosted decoder behavior are retained. Frame encoding uses
3022 bytes of separate caller scratch without increasing the metadata arena; it preserves
output/ticket on refusal except the required-size-only BUFFER_TOO_SMALL result. Authored
fixtures exercise VLAN ID zero, stable re-encoding, stale/not-due tickets, malformed/count/
UTF-8/resource failures and full input/output/scratch/arena overlap preflight. The independent
pinned receiver additionally accepts nine frames emitted by the original native C caller
consumer: six explicit-curve and three manual transmissions. Decoder/counter/value/TTL
checks are separate from driver delivery and physical timing. The retained layout keeps two
caller-memory DataSet slots. A decoded-frame regression checks copied payloads, UTC retention
across retransmission and discard after a change. SCL model, clock and transport ownership
remain with the application.
The combined `server-goose` profile projects a versioned live DataSet directly into
the pending slot. A counted native fixture checks ordered values and UTC on the decoded
frame, preserves an already prepared ticket across a stale source request and rejects
that stale identity on the next preparation.
The static seed fixture resolves the plan DataSet by exact name and checks that a missing
DataSet or wrong ConfRev permits a subsequent successful bind with a different association.
Rust and native C driver fixtures check stable retry bytes and one commit after whole-frame
acceptance. Rust also checks that a short count preserves the ticket and result. The ARM
probe links the transmit callback path. The STM32F746 RAM lab also executes that path through
the physical Ethernet DMA. The 10-second host window decodes 11 GOOSE and 1011 SV frames
with zero SV gaps. The board receives both host streams without new errors or TX retries.
This is the button-source lab profile. The independent model and retained DataSet integration
fixtures cover model projection and ticket lifecycle separately. The opt-in RAM stress
profile stimulates the publisher from the admitted host Boolean and fills the real TX ring.
The physical run observes nine stNum transitions at sqNum zero, one byte-identical DMA retry
and 1012 SV frames without counter gaps. This evidence covers the explicit lab stimulus.

ARM evidence remains link-only, with no device flash or timing acceptance.

The optional `caller-mms` profile also isolates the existing client/service arenas. Its
Cortex-M0/M7 archive/link checks cover the eight project crates and five no-alloc `time`
dependencies, 218 exports matching the preprocessed header, no allocator/std symbols and
no unresolved linked imports. Hosted/allocating client declarations stay hidden. A native
original fixture performs fragmented association, all Read/Write Data alternatives,
large writes, Identify, negative responses and orderly conclude/release, plus terminal
transport/deadline/cancellation handling. Counted calls include allocations, reallocations,
zeroed allocations and deallocations. The full hosted suite uses the same shared fixture.
These are implementation/build checks, not IEC conformance or upstream interoperability
acceptance for a new device target. Server/IED C isolation and production distribution
acceptance remain open; ARM probes are link-only and were not flashed or executed.

### Plain C producer construction evidence

Original C-owned metadata fixtures exercise report/journal/LG seeds through the same original
constructors as SCL metadata. Positive native fixtures bootstrap process rows and namespaces,
import static DataSets with full-schema validation, then install both report classes/indexed
instances and a journal/LG chain without runtime SCL construction. Input arrays, definitions,
names and schemas are released before owner checks. Strict constructor calls count allocation,
zeroed allocation, reallocation and deallocation calls. Graph proof stays absent while NULL-graph
checks validate actual owners/model/static-definition lineage.

Negative fixtures cover overlapping member scratch, nonfresh sequence, source byte quotas,
full base-schema mismatch, fresh-prefix rollback/retry and foreign journal namespace. The C
consumer separately executes the public layout/init functions, destroys its copied input tables
and checks original live checkpoints. The shared Rust schema validator accepts slice or caller
iterators and rejects truncated/extra schemas even when a custom iterator lies about its length.
These are local implementation/ABI checks, not new independent-peer, physical-device, IEC
conformance or full freestanding server-distribution acceptance.

### SNTP source and local evidence

The original `openiec61850-sntp` implementation uses public
[RFC 5905 sections 6–8/14](https://www.rfc-editor.org/rfc/rfc5905.html) for timestamp,
packet, unicast and KoD behavior and historical
[RFC 4330 sections 3–5/8/10](https://www.rfc-editor.org/rfc/rfc4330) for SNTP guidance.
RFC 5905 supersedes RFC 4330; the earlier document is not the current normative
baseline. Sources were accessed from the RFC Editor on 2026-10-08, not imported as
local redistributed artifacts. Only specification prose was used to derive original
code; no RFC skeleton or upstream implementation was copied/translated.

Verification remains **PROVISIONAL**: manually authored four-timestamp/era/invalid
byte vectors, injected finite-budget/clock/cancellation/deadline/KoD tests, and a
real loopback UDP exchange using a directly authored response fixture. These are
local evidence, not independent-server interoperability or IEC time-quality
acceptance. The profile is unauthenticated unicast v4 with exact 48-byte packets;
clock discipline, broadcast/manycast, authentication and Python/.NET interfaces are
not part of this implementation. The C driver ABI delegates to the same Rust client;
its strict native C11 fixture and pointer/ownership/error tests provide local evidence,
not independent-server acceptance. No live public time server was queried by tests.

### Pinned upstream comparison

The official [v1.6.2.1 release](https://github.com/mz-automation/libiec61850/releases/tag/v1.6.2.1)
was published on 2026-09-24 at commit
`6e7a603c771d6124cd3cafea7ec38b7e0f2e7aaf`.
The [delta from v1.6.2](https://github.com/mz-automation/libiec61850/compare/v1.6.2...v1.6.2.1)
is one commit: the GOOSE receiver length-check off-by-one fix (#603).
The longer release notes repeat the v1.6.2 feature/fix list as well.

The [pinned peer is three commits after the tag](https://github.com/mz-automation/libiec61850/compare/v1.6.2.1...664aa00b447292afdf86330745df1b25328aa98f):
another GOOSE bounds regression fix (LIB61850-440), BER bitstring size determination,
and an SV subscriber fuzz harness. The exact pin and historical evidence are retained.
This metadata review is not a new interoperability run against the release or branch head.
Only release notes and commit metadata were consulted, not GPL implementation code.
Standards remain authoritative; upstream behavior is interoperability evidence.

Multicast ABI synthetic regressions cover truncation, output rollback, alias
rejection, multi-ASDU fields and explicit numeric profiles. Fixed-width SV remains
PROVISIONAL pending independent wire fixtures and normative verification.
The official raw MMS Data tree/forest ABI reuses the strict borrowed Data decoder.
Synthetic tests cover preorder links and exact spans, i64::MIN/u64::MAX, IEEE NaN/infinity/
negative zero, empty containers, padding and opaque/UTF-8 bytes, two-phase sizing, late
unknown/trailing/malformed values, aggregate budgets and full-capacity alias/null/alignment
refusal without partial nodes. A counted-allocation fixture composes native GOOSE allData
spans with the forest decoder and observes no allocations. These tests do not establish
consumer migration, complete independent MMS/GOOSE interoperability or all platform/fuzz gates.
Typed Quality/UTC inspection uses the same original Data decoder and separate copied
outputs; it leaves the raw tree ABI and current layouts unchanged. Base Quality(13)
interpretation preserves wire validity and every known flag; explicit 14..32-bit widths
are opaque extensions with separate unknown bits/base-profile status. No SV raw32 or
MMS Unsigned conversion, automatic q/t association or admission policy is implied.
UTC inspection retains raw bytes and exact integer fraction/residuals, source-quality
issues and signed-32-second consumer limits without inventing synchronization.

`tests/interop/run-iec-values-peer-test.py` builds two independent executables: the
public-API vector producer links only the pinned upstream library, while the native
consumer links only this library's DLL. Ordered coverage checks require all 8192 base
Quality patterns and all 5120 UTC combinations (five seconds, four fractions, all 256
quality bytes). Original peer fields and nanoseconds match in this matrix. The native
consumer additionally checks exact rational arithmetic. Malformed/type/width/unused-bit/
padding/noncanonical/trailing/alias/alignment cases preserve output in counted native
checks; minimal-feature Rust tests cover every validity/flag and unknown-extension bits.
The GPL peer is not a library dependency and generated executables/vectors are not
redistributed with production artifacts. Harness code/vectors are independently authored.

The explicit BinaryTime UTC adapter has a separate public-API matrix:
`python tests/interop/run-binary-time-peer-test.py`. Its pinned producer calls public
`MmsValue_newBinaryTime`, `MmsValue_setBinaryTime`, `MmsValue_getBinaryTimeAsUtcMs`
and the public Data encoder; a separate consumer links only our official header/DLL.
It checks start/end milliseconds of all 65536 days, exact raw/BER/Unix conversions,
canonical UTC parse/format round trips, and three four-octet date-absent cases.
Ordered vector counts and executable hashes identify the bounded comparison.
Our adapter intentionally refuses pre-epoch/day-overflow input rather than reproducing
the pinned setter's clamp/wrap behavior; four-octet milliseconds are never presented as
a complete Unix date. Rust/native tests add offsets, leap/calendar/precision boundaries,
output preservation and allocation counting. The existing no-default-feature Cortex-M7
check includes this core and its no-alloc `time` parsing dependency. No clock quality,
time-zone discovery or normative edition conformance follows UTC profile selection.
The original SCL lexical entry-time helper is separate and retains its compatibility
behavior; callers requiring exact millisecond refusal should use this explicit adapter.

Public mapping leads are the manufacturer's
[Quality field specification](https://infosys.beckhoff.com/content/1033/tf6510_tc3_iec61850/5648568075.html),
[UTC field specification](https://infosys.beckhoff.com/content/1033/tf6510_tc3_iec61850/5648686859.html)
and [UTC quality/precision specification](https://infosys.beckhoff.com/content/1033/tf6510_tc3_iec61850/5648512907.html),
plus the pinned public Quality/Timestamp declarations and executable behavior. These
are compatibility leads, not controlled IEC normative texts or an assertion of edition
conformance. Wider time/quality semantics and normative/source acceptance remain R0.5.

Owned/caller-memory runtimes now attach the numeric profile immutably per SV subscription,
and additive direct/SCL C constructors use the same decoder and original admission engines.
Synthetic runtime tests exercise both profiles at counters 127/128/255/256/32767/65535,
wrap, UINT32_MAX ConfRev, multi-ASDU, wrong-profile grammar and complete-frame truncation,
interface/source/VLAN/APPID, dataset/synchronization/schema refusal and callback retries.
Mixed-profile registries do not change a subscriber's configured decoder. C fixtures preserve
legacy BER, reject unknown selectors/SV options on GOOSE before publication, release the
original SCL plan before capture, and compose selected INT32 projection with an explicit
full-column INT32/Quality32 raw layout. Quality32-to-SCL13 interpretation and physical
capture/GUI/independent device acceptance are not established by these local fixtures.

## Historical evidence

Raw manifests, packet hex, diagnostic logs and harness inputs remain under
`tests/interop/evidence/YYYY-MM-DD/` with their original bytes. The obsolete narrative pages
were consolidated here; dates and outputs still describe the original builds.
Do not treat an old failure as current status or rewrite a manifest after a later fix.

Useful entry points:

- [Initial reference DUT](../tests/interop/evidence/2026-09-13/reference-dut.json)
- [Conclude tag probe DUT](../tests/interop/evidence/2026-09-14/conclude-tag-probe-dut.json)
- [Conclude refusal DUT](../tests/interop/evidence/2026-09-14/conclude-refusal-dut.json)
- [Independent report-close run](../tests/interop/evidence/2026-09-15/76-report-close-run.json)
- [Independent report DUT](../tests/interop/evidence/2026-09-15/independent-report-dut.json)
- [Typed URCB run](../tests/interop/evidence/2026-09-16/77-urcb-run.json)
- [URCB DUT](../tests/interop/evidence/2026-09-16/urcb-dut.json)

Before publishing evidence, remove device identities, topology, credentials, private
SCL and process values. Retain enough harmless synthetic data to reproduce behavior,
plus hashes and profile/tool versions. Do not distribute vendor firmware, licensed
schemas or raw captures without rights.

## Release and conformance acceptance

Freeze a reference DUT, capabilities and PICS/MICS/PIXIT/TICS declarations before
running an independent matrix. Include two independent lineages and a physical IED
where applicable; two wrappers around the same stack count as one lineage.
Run success, rejection, recovery, overload, timeout/cancel and resource-limit cases
in both supported roles. Use at least two independent engineering tools for declared
SCL round trips and generated-model consumers.

Obtain controlled current test procedures for the selected IEC/UCA profile. Label
unavailable normative or independent tests BLOCKED/NOT_RUN; do not describe basic
MMS interoperability as full certification. A release may explicitly narrow its
supported profile, but must not erase an unfinished feature or its acceptance gate.

The [release procedure](DEVELOPMENT.md#release-procedure) adds reproducible artifacts,
SBOM/license audits, signatures, supported targets, review and recovery controls.

### Verification of v0.0.1

R1.1 and R1.2 cover the evaluation commit `fed780b4148091256f07b1ad72cbe1cd5b5a8641`. The [platform run](https://github.com/SergeiLitvinov/openiec61850/actions/runs/47065949206) passed on Linux GNU x64, Windows GNU x64 and macOS ARM64. It included locked default, all-feature and minimal builds, all targets, doctests and isolated library checks with Rust 1.88 and 1.89 for bundled SQLite.

In the [extended run](https://github.com/SergeiLitvinov/openiec61850/actions/runs/47091507192), Linux AddressSanitizer, five Miri suites and six fuzz targets with 1,000 iterations each passed. These exercise malformed input, capacity failures, overlapping native buffers and partial I/O. The run failed on Windows static SDK linking. The [Windows SDK fix](https://github.com/SergeiLitvinov/openiec61850/actions/runs/47102093171) passed on a later revision. The tag is unchanged.

Linux LCOV recorded hits on 194,494 of 227,405 distinct instrumented lines (85.53%) across 13 crates. Run `python tools/review_coverage.py coverage.lcov` on the CI artifact. The count includes tests under `src` and excludes uninstrumented code. Major gaps include SCL calculations, the report profiling peer, native polling and live server APIs. Line hits cannot establish behavior on all error paths or upstream parity.

### Local caller-only C ABI verification

At `c65ee8d`, the locked caller-only FFI profile with `caller-goose`, `caller-server`
and `caller-r-session` passed 111 tests on Windows GNU and Debian WSL x86-64.
These tests cover GOOSE, MMS client and server, R-Session and SNTP, including
fragmented transport, caller memory overlap and resource refusal. Two tests that
require a separately built pinned upstream status client were skipped. BER and
OSI tests and doctests also passed with Rust 1.97.1 on Debian WSL. A separate Linux
loopback run against the pinned upstream client passed both grouped Identify
scenarios (transport loss and deadline recovery) and all 28 native MMS Status
profiles. Base and isolated profiles use Rust 1.88. The SQLite profile uses 1.89.

The locked workspace matrix covers Windows GNU x64 with Rust 1.99.1 and
Debian WSL x64 with Rust 1.97.1. The local development tree was based on
`91471aa` with uncommitted changes. Both multicast peer receipts recorded
source digest `d64d876bd7c05c538d5bd8a9e1be79a8fc0f5d60dd488908878bacae34508fcc`.

| Profile | Windows passed | Debian passed | Ignored per platform |
|---|---:|---:|---:|
| Default, all targets | 3219 | 3218 | 89 |
| All features, all targets | 3311 | 3307 | 110 |
| No default features, all targets | 2722 | 2721 | 72 |
| All-feature doctests | 59 | 59 | 0 |
| Rust 1.88.0 library compilation profiles | 18 | 18 | 0 |

Profiles overlap. Ignored cases require separate runs. The multicast
supervisor ran the live MMS schema and mutation tests against the pinned
upstream server on both platforms. The final candidate requires its own CI
results. Windows used the x64 Npcap SDK and installed DLL.

The portable C driver also passed its Debian WSL test under AddressSanitizer
and UndefinedBehaviorSanitizer, covering partial I/O, backpressure and shutdown.
The freestanding driver object had only `memcpy` and `memmove` as undefined
symbols.

The locked Linux GNU Rust workspace passed AddressSanitizer with all features
and all targets, using nightly `5f4effd579` and an instrumented standard library.
The run finished with 3,025 passed, 43 ignored and zero failed tests.

The separate locked Linux workspace coverage run with `cargo-llvm-cov 0.9.1`,
all features and all targets recorded 175,686 of 206,015 instrumented lines
(85.28%) across 899 source records in the LCOV report. This measures the
executed code in that test run; upstream compatibility is tracked in the
functional coverage matrix.

The `server`, `server-goose` and `server-r-session` C link probes passed on ARMv6-M and
ARMv7E-M. Their 475, 497 and 499 exports, respectively, matched the corresponding C
header declarations on both targets. The linked probes had no unresolved
symbols, and the archives and probes contained no allocator or `std` symbols.
These probes were linked locally and did not run on the board.

On Debian WSL, Miri `5f4effd579` passed 120 BER and OSI tests, including doctests,
nine caller-only GOOSE tests, two R-Session tests, nine SNTP tests and all 14
caller-only MMS client tests. The client tests include Conclude/Release,
routing, isolation and admission refusal. The targeted CO publication test
also passed all control modes, late refusal and two binding-bank switches,
including a rerun with `MIRIFLAGS=-Zmiri-strict-provenance`.
All five in-memory server-group tests passed, including partial reply followed
by transport loss, fair polling and dynamic slot reuse. The two external
upstream group scenarios were exercised separately over native Linux TCP.
All 11 caller-owned MMS model tests also passed under Miri, including atomic
writes, journal checkpoint restore, publication rollback and retry.
The caller-owned BRCB history test also passed real MMS reconnect, reservation,
segmentation pressure and history relocation under Miri.
The named-history test passed after refreshing its descriptor pointer when the
test changes the selected member. Retained records still use the definitions
that applied at capture time.
The explicit multi-report snapshot test passed under Miri after each plan was
given a disjoint member slot. The test checks late projection refusal, retry,
and publication under queue pressure.
The mixed BRCB/journal and URCB/journal scheduler tests also passed under Miri
with the shared workspace and original service owners.
Named RCB snapshots passed segment-member mapping against the current DataSet,
and named journal snapshots preserved the retained order and refused deleted
or reused definition versions.
The joint DataSet/RCB reconfiguration test passed under Miri after rebuilding
the test request for each updated descriptor. It covers both report banks,
alias refusal, copied metadata and publication through the new named binding.
The grouped LG test passed under Miri with a shared history and independent
permissions for two streams. The same router passed its log-only configuration
with no report streams. All five report/snapshot tests passed, including
workspace bounds, fair scheduling, size refusal and transmit backpressure.
The RCB boundary suite also passed protected writes, stale disconnects,
initialization retry, saved acknowledgements and parent Read permissions for
both URCB and retained BRCB.
All four grouped LCB catalog tests passed under Miri after partitioning the
journal tag storage by producer. They cover independent and shared journals,
with and without a report stream, and atomic admission after rebinding.
Five additional server cases passed under the same Miri toolchain. They cover
LCB arrays with and without a report stream, shared report/journal writes,
buffered report retries and event workspace bounds.
On Debian WSL, cargo-fuzz 0.13.2 with nightly-2026-11-14 and AddressSanitizer
completed 1,000 iterations each for BER TLV, BER primitives, OSI transport,
application protocols, Ethernet protocols and SCL XML without a detected failure.
BER keeps the full explicit boundary set
under Miri and uses smaller deterministic generated samples there.

### Local Linux GNU SDK reproduction

Two independent builds of the same workspace snapshot in Debian WSL used separate
source, Cargo target, and CMake build directories. Both used Rust 1.97.1, the locked
dependency set, all FFI features, a common source epoch, and source-path remapping.
The installed `x86_64-unknown-linux-gnu` SDK archives produced by the release
packer were byte-identical. Each archive was 23,428,622 bytes with SHA-256
`9a3d1ccafb26e9acee45b198314c41f748a2d067f0140cf5c608175e72508cd9`.
After adding documentation rendered from commit `ec6dc59` and verified native
notices from the locked Cargo packages to each installation, the two snapshot
SDK archives also matched byte for byte. The strict Linux SDK verifier accepted
43 entries in each 23,857,884-byte archive. Both had SHA-256
`70bb4eb81e761e29b762b8e0aef047f250d8f828eebaff9a27325011e125e942`.
All 17 release-tool tests passed in Debian WSL, including GNU tar reproduction.
R7.2 still requires the exact candidate commit in independent CI, with the SDK,
source archive, release metadata, and SBOM checked together.


## Project license choice

The existing `MIT OR Apache-2.0` expression offers recipients a choice; it does not
require satisfying both licenses simultaneously. Dual licensing is a project choice,
not an IEC requirement. Retain it for now: MIT offers simple permissive terms, while
Apache-2.0 includes an explicit contributor patent grant subject to its conditions.
See the [MIT text](https://opensource.org/license/mit) and
[Apache-2.0 sections 3–4](https://www.apache.org/licenses/LICENSE-2.0).
Changing this policy requires a deliberate ownership/contribution review, not directory cleanup.

Neither choice grants rights to third-party IEC artifacts. An external component keeps
its applicable license and notices; generated output needs a rights assessment too.

## Retained research leads

The research ZIP was removed after review and consolidation. No IEC implementation
code was imported from it. These remaining leads are preserved for roadmap R0/R2/R4/R5/R7;
their current status and artifact rights must be checked before use:

| Lead | Primary entry point | What to resolve |
|---|---|---|
| Service namespace mapping | [TISSUE 1826](https://iec61850.tissue-db.com/tissues/1826) | Retrieve actual post-maintenance AppNS bytes; do not infer removal of old targets |
| PhyComAddr / routed session | [1903](https://iec61850.tissue-db.com/tissues/1903), [1927](https://iec61850.tissue-db.com/tissues/1927), [2006](https://iec61850.tissue-db.com/tissues/2006) | Gateway, payload multiplicity and VLAN interpretation for the selected release |
| Journal / control | [1997](https://iec61850.tissue-db.com/tissues/1997), [1753](https://iec61850.tissue-db.com/tissues/1753) | Multiple EntryData and Select response mapping |
| GTS / fixed-length GOOSE | [1937](https://iec61850.tissue-db.com/tissues/1937), [2037](https://iec61850.tissue-db.com/tissues/2037) | Released SNSD type realization and enum-encoding requirements |
| Public historical server procedures | [UCA Server Ed2+Amd1 Rev1.3](https://redmine.ucaiug.org/attachments/download/3254/UCAITestProcedureServer61850-8-1Ed2Amd1_Rev1p3%28Released%29.pdf) | Historical comparison only; obtain the currently controlled procedure |
| SCL edition vs certification profile | [UCA issue 6835](https://redmine.ucaiug.org/issues/6835) | Schema support does not alone determine the accepted certification profile |

The reproducible older SNSD mirror cited by the pack is
[8-1 2003A2 at OpenSCD commit 90faa64](https://raw.githubusercontent.com/openscd/openscd.github.io/90faa64b1615eabc02840ddfcef8d04ab9f46399/public/xml/IEC_61850-8-1_2003A2.nsd);
it remains a mirror lead, not proof of IEC provenance or permission to redistribute.

Useful importer regression ideas: load B3/B4/B5 concurrently; preserve exact selectors,
distinguish absent release from explicit 1, reject a missing exact release, make resolution
independent of load order, keep AppNS as a service-usage graph, and preserve both legacy
PhyComAddr realizations. Verify the edition's omitted-release policy before enabling it.
Do not copy the pack's proposed Rust code or third-party parser implementations.

Additional differential-test ideas cover full TPKT/COTP/session/presentation/ACSE/MMS
ingress, mismatched context IDs and floating-point/time primitives. Existing tests
already cover parts of these areas. Use original fixtures or lawfully reusable public
captures; source-code test vectors are not automatically free of licensing constraints.

### Hosted DataSet Create failure profile

`mms_dataset_errors` is independently authored and interacts only through the public wire
protocol with disposable association-specific lists. The bounded probe observes duplicate
and list-quota failures, then releases the association; it does not use persistent names,
process-value writes or broad Delete scopes. The mappings selected for our hosted runtime
are definition/object-exists (2/5) and resource/capability-unavailable (3/4). Registry limits
remain our explicit local policy; the peer's capacity is not imported as an IEC limit.

Evidence: mz-automation/libiec61850 peer revision
`664aa00b447292afdf86330745df1b25328aa98f`, Windows x86_64 GNU, loopback, public-wire probe
on 2026-10-08. Observed peer executable SHA-256:
`56a72175ec18d4a9b05c8fddd8a34676115b42b0488f7fdfa5de481a5846da6e`.
Peer publisher/source: [mz-automation pinned revision](https://github.com/mz-automation/libiec61850/tree/664aa00b447292afdf86330745df1b25328aa98f),
GPL-3.0-or-later, external public-API/wire test only; original runtime remains MIT OR Apache-2.0.
This is one peer observation, not INTEROP or full normative verification.
The public [UCA server test procedure Ed.2 Amendment 1 revision 1.3](https://redmine.ucaiug.org/attachments/download/3254/UCAITestProcedureServer61850-8-1Ed2Amd1_Rev1p3%28Released%29.pdf)
identifies definition/object-exists for repeat persistent CreateDataSet in sDsN2. Its full
PDF was not accessible during this verification, so that index evidence is not promoted
to OPEN-NORMATIVE and does not establish every scope, precedence or quota rule.
No peer implementation or restricted standard text is copied into the runtime or vectors.

### Caller-region grouped LG composition

The native grouped LG route reuses the original protected model, report-event transaction,
LogControl and journal engines. Local synthetic C ABI tests exercise two streams and zero-stream
logging, independent permissions, mixed/foreign LG refusal, memory overlap, saved-response
recovery and full-history atomic refusal without allocation. These are local implementation
checks; independent peer/edition, shared journal destinations, dynamic lifecycle
and mixed LG/model atomic writes remain open. Retained named LG lists and Rust
multi-control/journal transactions are described below. No upstream or restricted
IEC implementation is copied.

Explicit SCL inspection shares the strict parser and validation helpers. Local tests distinguish
semantic diagnostics from fatal XML/namespace/resource/cancellation errors and exercise FC,
arrays, ambiguous references, cycles and source ownership. Inspection preserves available
unverified declarations; its event spans and bounded diagnostics do not prove whole-document
normative validity or an exhaustive CDC/LN catalog.

### Explicit LG metadata and service-name composition

Local LCB schema publication declares the original endpoint's ID/time profile explicitly;
no type is inferred from one retained value. The shared codecs encode LG/LCB structures,
nine leaf schemas and merged model/service directories. Local tests cover original-source
indices, visibility before deduplication, common lexical cursors, bounded scratch/PDU output,
independent schema/name/value permissions and incompatible retained-history refusal. This
is local evidence only; normative edition-specific LCB widths, dynamic multi-LCB lifecycle
and independent peer acceptance remain separate gates. Original independent implementation;
no restricted IEC or upstream implementation is imported.

### External corpus identity boundary

The corpus supervisor uses libxml2 `xmllint` 2.15.3 and external, unmodified schema sets.
For the 20 authored inputs, it compares the generated Rust and C files with and
without XSD validation byte for byte. For each edition it also checks that both
generators report an XSD refusal before reaching the output quota and preserve the
existing destination. Both generators also refuse every mismatched document/schema
edition pairing before emission and preserve the existing file in all 24 cases.
The inspected mirror is go-iec61850 revision `83dbee28481d07b2796948b9570ff30a4881ccb9`;
it links to IEC and retains IEC code-component notices. This identifies the observed input,
not an IEC-published digest or permission to redistribute it. R0.2 remains open.

| Edition | Observed root marker | SCL.xsd SHA-256 |
|---|---|---|
| 1 | 1.7 | `a539658c1c9f61d1735c10212e9c56ae2e867547b9c837fa1b91ba0207db858b` |
| 2.0 | 2007B.2014-01-22 | `2bbadaf6995a23966a3f3bdc6176eaef4a104406a71f35ccf44b10ba0019cc52` |
| 2.1 | 2007B4 | `66d662f97aba46248f78a273af280c7764796abfefafb65f0ad15544d55c2b00` |
| 2.2 | 2007C5 | `4ac3988e89efa2898ed874ee8ca0495c285518905a63804a8c8e4556e5839473` |

The dated Ed.2.0 marker is also named by the independent
[SystemCORP ICD Designer release notes](https://www.systemcorp.com.au/products/tools/icd-designer/).
This corroborates an operational version identifier; it does not verify mirror bytes against IEC.
Recognition remains exact and namespace/root-aware; arbitrary dates, `3.0` and cross-edition
markers are not inferred to mean Ed.2.0. Full file hashes are emitted by the existing manifest
path, and original fixtures remain MIT OR Apache-2.0.

The supervised peer source checkout is clean at
`664aa00b447292afdf86330745df1b25328aa98f`; the observed settings-server executable SHA-256 is
`9d07a95ca989a3b92be000c2fa9f6820812d22f47a3b3079bfdb2a95711e3322`, and the file-server executable
SHA-256 is `88a0c6c2a23243562b0bbb3b2af6417071fe01af98331fea262f63e56f5afbec`.
These pin the exercised software peers, not physical-device or normative acceptance. Peer
implementation/binaries stay isolated and excluded from library artifacts.

### Whole-control LG Read boundary

Original scalar values form the complete single-control LCB/LG structures; no separate
value or history engine is introduced. Local Rust and counted native fixtures cover mixed
leaf/structure requests, schema/value agreement, actual/empty history time profiles,
short output before callbacks, late leaf denial, original-index authorization and foreign
names across single-LCB and grouped routes. Default Rust constructors retain scalar-only
behavior, and structure permission defaults deny. Whole-structure Write, branch/array selection
remain outside that single-control profile; named lists and Rust multi-control composition are
described below. These fixtures prove the local profile,
not independent normative/edition or physical-device acceptance.

### Fixed LG component-path profile

Explicit component paths resolve to the original control or scalar, with the same borrowed
AlternateAccess codec, scalar/structure Read engine and atomic configuration commands. Local
fixtures exercise exact specificationWithResult names/paths, selected schema/value agreement,
independent selection/leaf/structure/configuration permissions, depth/unknown/array refusals,
short output before callbacks and late value/permission/lease rollback. Counted native routes
exercise selected Read with Read-only permission and selected Write without Read permission,
for single-LCB and zero/two-stream compositions. They do not allocate or retain transient paths.
No normative branch interpretation or array shape is inferred; shared destinations and dynamic lifecycle
and independent edition/peer/physical acceptance remain open.

### Retained LG lists and multiple original log destinations

Local fixtures exercise actual registry ownership/isolation/deletion, exact named
SpecificationWithResult, selected named configuration, short output before callbacks and
mixed/foreign membership refusal. Native dispatch tests use the original C ABI and retained
model registry for LG Define, named Read/Write, attributes and Delete with separate permissions;
counted dispatch performs no allocation. Rust group fixtures read two original controls as one
LG structure and apply interleaved configuration with late member denial preserving both owners.
Multi-log fixtures admit two journals and original RCBs, then exercise a late missing record,
a full second journal, an unchanged-value retry and original control clocks/counters. Only
unpublished spare scratch may change on refusal. The single-log path reuses this same engine.

These checks establish a local bounded implementation profile. Shared log destinations, dynamic rebinding and independent
edition/upstream/physical-device acceptance are still separate gates. No peer implementation
or restricted standard text is imported.

### Native LCB arrays and heterogeneous group schemas

The C group frame composes original Rust controls, journals, report windows, named lists and
model services. Counted native fixtures cover zero/one report streams, two journals, heterogeneous
ID/time schema profiles, schema/value agreement, late schema/member permission denial, retained
cross-control lists, sorted paginated merged discovery and visibility before duplicate removal.
Overlapping journals, duplicate control names, generation mismatch and a late engineering span
inside another owner refuse; the same original DATA can retry with corrected bindings. Process
fixtures exercise missing second record, duplicate second journal ID, exact ReadJournal routing
and unchanged earlier participants on late refusal. Every original owner can be deinitialized
independently after scoped cleanup. These are local implementation checks, not independent
upstream, physical-device or normative acceptance. No peer/restricted implementation is imported.

### LCB binding lifecycle and independent pinned peer

R4.3 software acceptance covers Windows GNU and Linux GNU (Debian under WSL).
On each platform the local `borrowed_journal`, `caller_journal_traversal` and
`journal_history` suites passed 18 functional tests covering BER format, four-
and six-octet time values, cursor ordering, resource limits and interrupted
traversal. The optional host performance benchmark is separate.
The [peer supervisor](../tests/interop/run-lcb-peer-test.py) exercised all
91 LCB profiles against upstream `664aa00b447292afdf86330745df1b25328aa98f`
on each OS, including independent access counts for deadlines and cancellation.
Polling, blocking and async clients continued from the retained cursor on a new
TCP association and returned the two remaining entries. Combining a range with
that cursor can repeat records on this peer. An exclusive continuation uses
the standalone cursor. Empty results after eviction provide insufficient
evidence of uninterrupted history.

`run-lcb-peer-test.py` verifies the clean recorded upstream source revision, builds an original
public-API logging fixture separately, emits its executable hash and supervises bounded loopback
normal/reconnect/rebind/independent profiles. Our original owned IED/MMS client reads two controls and their
LG schema, checks schema/value agreement and compares peer field names/order against the caller
binding mapper. The observed order is LogEna, LogRef, DatSet, OldEntrTm, NewEntrTm, OldEntr,
NewEntr, TrgOps, IntgPd; the caller value/schema engine uses this same order as the hosted model.
Peer checks cover explicit qualified DatSet/LogRef writes, disable/edit/enable and preservation
of LogEna after disconnect/reconnect. The independent profile keeps a second LCB enabled while
the first is disabled/rebound/enabled, verifies distinct IntgPd values and a shared LogRef,
reconnects and checks both controls, then disables the first without disabling the second.
The fixture's empty backend does not establish retained
journal paging, periodic timing, overload or physical-device acceptance. It imports no peer
implementation; upstream headers/library/binary remain external and excluded from distribution.

Local Rust and counted C fixtures additionally exercise disabled rebinding with new member bound,
exact journal identity and ID/time profile. Invalid/active/clock-regressing/incompatible/denied
replacements preserve owners and both histories. Successful replacement preserves the original
control entry counter, trigger/interval configuration and retained stores. The opt-in Rust
destination catalog additionally validates atomic wire pair replacement, actual history-view and
member-bound switching, copied engineering text, committed producer selection and reconstruction
after disconnect. Late rights/lease/scalar/clock/output failures preserve original owners. The
caller supplies and coordinates each selected producer projection; this does not certify dataset
engineering or automatic producer arbitration. Grouped Rust fixtures additionally exchange
original journal views, heterogeneous time/ID schemas and member bounds in interleaved explicit
and retained component-list batches. Late policy/lease/reference/reply/scratch refusals preserve
every owner and selection. Native catalog fixtures additionally use the real caller-region
MMS/model path under allocation counting: copied source text, duplicate/short initialization,
active and denied wire replacement, member-bound changes, actual event-plan selection and
publication exclusively to the selected original journal. Reused event workspaces are checked
as one complete region; malformed inactive descriptors refuse before consuming pending work.
Native group catalog fixtures additionally cover explicit and retained component-list rebinding
of two original LCBs, late configuration-lease refusal, malformed inactive alternatives, actual
selected producer/journal routing, heterogeneous schema switching and atomic model/history/RCB
admission under missing-record pressure. Shared journals are represented by one physical owner;
producer event workspaces remain independent, including inactive alternatives.
Local shared-journal fixtures additionally reserve multiple original entries before publication:
retained/pending ID uniqueness, nondecreasing keys, aggregate byte/record quotas and actual spare
slot capacities use the same store admission and codecs. Multiple LCBs share one exclusive journal
borrow with original model/RCB publication; late duplicate/order/missing-record/projection/history
refusals preserve every retained participant and allow a lower-time retry. Protected explicit/named
MMS fixtures preflight reply and model/list rights before reservation. Routed fixtures combine a
shared journal and an independent journal: unknown routes and late retained-ID conflicts preserve
every destination/model/control/RCB, while a lower-time retry commits both and allows ID reuse in
independent namespaces. Native catalog groups keep producer record views separate, publish through
that coordinator and expose the shared latest ID from both LCBs. Counted fixtures cover log-only
and RCB/list/component shared paths and refusal of incompatible inactive history/ReadJournal
profiles or shared event workspaces. Additional counted single/group cases reject logical-name
collisions between distinct stores and incompatible aliases inside one catalog. Moving every LCB
back to its original destination preserves the abandoned journal's records, which remain readable
through ReadJournal; empty inactive histories also return a valid page. The pinned peer rebind
profile additionally reconnects after replacement, checks persistent DatSet/LogRef/LogEna/IntgPd
and independent control state, rejects active replacement, and returns to the original binding.
Automatic fair scheduling, coordinated lifecycle, provenance, list
identity migration and concurrent rebinding remain separate gates.
The opt-in peer entry point is ignored by ordinary workspace runs and executed explicitly by
the supervisor; its evidence must not be conflated with the ordinary local test count.

Local periodic scheduling fixtures additionally combine three original LCBs with shared and
independent bounded journals. Round-robin turns preserve failed work while another destination
commits; ID/capacity refusal permits retry below the refused timestamp. Idle, invalid route,
bound and all-control clock cases check scheduling observations and cursor preservation. Counted
native fixtures reuse one snapshot workspace, reject inactive spans overlapping another control,
retain outputs on refusal and yield shared-journal pressure to an independent destination.
This is local scheduling evidence; independent upstream timing/overload and device acceptance
remain open and are not implied by the separate LCB configuration peer profiles.

Local mixed-publication fixtures additionally arbitrate original log and report owners while
report work rotates among BufTm, integrity and GI. Journal/outbox refusals and dropped turns
retain original state while yielding fairness. Successful snapshots read changed current model
values; a later buffered report still emits its original frozen values and shared sequence.
Bound, inactive stale generation, validate-only future time, release/re-reserve and idle clock
cases check that preflight does not consume observations or fairness. The log-only Rust/C
fixtures also cover the shared cursor implementation. Independent mixed-destination timing,
engineering provenance and physical peers remain separate gates.

Counted native mixed-publication fixtures combine original LCB and URCB/BRCB controls with a
shared snapshot workspace and independent journal/outbox destinations. Inactive stale generations,
incomplete RCB dataset geometry, spans inside another control, duplicate controls, unknown kinds,
output overlap and regressing time refuse without consuming original work. ID/outbox pressure
yields fairness; successful receipts preserve copied RptID/DatSet, original causes, segmentation
and class-specific counter wrap. Original buffered process Writes followed by ordinary model
Writes prove that mixed BufTm publication emits the original frozen value without driver I/O.
These are local composition checks; independent mixed timing/device acceptance is still open.

Local retained-definition identity fixtures verify copied member order, original AlternateAccess,
association visibility, namespace installation/reattachment, same-name deletion/redefinition,
failed Define version preservation and nonwrapping exhausted-slot retirement. Version-checked
periodic log projection uses those retained definitions through the original model/journal engine.
A counted native wire fixture defines a list, changes model values, polls the named snapshot and
reads the actual journal values in retained list order. Deleting/recreating identical definitions
rejects old identities before consuming failed future timestamps; a fresh identity retries at a
lower valid time. These are local identity/projection guarantees, not IEC ConfRev certification,
automatic SCL revision verification or complete control/list migration acceptance.

Control-aware named snapshot fixtures additionally verify exact MMS DatSet scope/name/member
bounds and original LCB LogRef/history profile. Counted C cases reject wrong LG references and
record spans inside LG storage before observing a failed future timestamp. URCB/BRCB named
current-model snapshots derive ordered segmented members from the retained definition while
preserving copied RptID/DatSet/ConfRev/member references, original cause/counter and queue serials.
Wrong owner/version/reference and incomplete segment coverage preserve original work; deleted
and identically recreated definitions reject old identities before a valid lower-time retry.
Unversioned BufTm windows refuse the named path until original publication/discard: a wire fixture
publishes the frozen old value first, then an original named GI snapshot reads the current value.
These local guarantees do not establish automatic engineering revisions or SCL correspondence.

Counted native catalog snapshot fixtures use actual MMS disabled pair replacement and the
committed catalog selection. They retain both histories, derive opposite member orders from
the original definitions, refuse an old dataset identity before time advances, and validate
inactive malformed/aliased owners, record spans, read policies and output aliasing. Exact-size
and partial-overlap refusals preserve owners; retained-history pressure preserves clocks,
counters and output. The periodic operation uses the original snapshot/journal engine without
allocation or driver calls. These native retained-history tests are local composition evidence;
the isolated upstream configuration peer does not exercise this C ABI or prove journal timing.

### SCL-derived caller dataset installation

Original project-authored SCL fixtures exercise the same full constructor used by live models:
ldName, ordered array/BDA FCDA, virtual DO aggregation, declared type precision and selected
configuration. The exported static definition installs into the actual typed caller model,
then the original versioned LCB snapshot engine records selected current values in a caller
journal. Different current values remain legal; wider integer declarations, renamed components,
missing names and untyped rows refuse even when the values fit. Dynamic definitions do not
shadow static export. Exact aggregate quota boundaries, malformed indices, unknown selection,
missing source schema, projection/storage refusal, duplicate names and protected deletion are
covered. Failed registration preserves namespace/definitions; a valid retry receives generation
one, and the shared versioned registry tests also cover AA visibility and later generation reuse.
The existing counted-allocator integration fixture separately checks inspection, schema refusal
and successful installation without allocation. This is a Rust construction/registration bridge,
not an independent standard-conformance result. Continuous source/
control provenance, runtime reconfiguration and physical-device acceptance remain open.

The native C counterpart creates the same owned plan from the shared authored fixture, copies
the original definition/schemas, initializes typed caller rows and installs the static list
under allocation counting. A catalog-resolved LCB still reads the indexed BDA and current scalar
after the plan and original XML/type/value inputs have been destroyed or overwritten; an actual
MMS ReadJournal verifies ordered current values. Source-invalid indices preserve source ranges;
invalid config, aggregate quotas, missing namespace, untyped targets, duplicates, stale identities,
short copies, invalid schema index and model/handle/nested-allocation aliases preserve documented
outputs and original owners. Nested schema capacity and vector metadata are protected before
native writes or mutable model borrows. This is local original-engine composition evidence;
the independent LCB peer profiles do not certify SCL import or native ABI engineering provenance.

### Prepared final definitions and disabled LCB coordination

Local original-engine fixtures cover final-name swaps, create/remove reuse without spare live
capacity, final per-owner quotas and AA visibility, growing-definition relocation across uneven
buffer capacities, nonwrapping exhausted-slot retirement/migration, duplicate targets/final keys,
stale versions and late model/output/workspace refusal. Drop and short-output admission preserve
original versions; successful publication copies complete definitions and preserves output tails.
Typed SCL fixtures replace two protected source definitions, retaining a changed array selection
and declaration checks. A compile-fail fixture prevents mutation of the actual model while the
prepared transaction remains live. Proposed views are engineering-only, not named runtime bindings.

Coordinated LCB fixtures retain two original controls, two histories and definition versions across
clock regression, short candidate/output storage, a stale unchanged-version choice, late second
command failure and incompatible retained history. A valid lower-time retry swaps original
journals/member bounds, preserves counters and retained entries, rearms distinct deadlines through
the original control engine and records the new ordered values. Control-only cases refuse active
originals and duplicate logical names across physical stores, and permit shared metadata migration
only when final aliases agree. The counted integration fixture checks prepared definition staging,
late LCB refusal and valid retry without allocation. These are trusted local Rust engineering
guarantees. Counted C fixtures additionally exercise caller-owned staging, definition replacement
and removal/create reuse, source-plan destruction, two original controls with shared catalogs'
journals, late second-control deadline refusal and lower-time retry, descriptor/output overlap,
committed selection and named polling into the selected journal. Whole old/final catalog admission
checks inactive histories and preserves routes to nonempty original stores. These native local
guarantees do not establish independent wire equivalence of the administrative transaction.
RCB/queue quiescence, continuous source provenance and the independent composition/device
acceptance matrix remain open. The separately pinned public-wire LCB lifecycle profiles cover
configuration/rebinding/reconnect/independent controls, not native memory ownership or SCL import.

### Joint report and log engineering

Local original-owner fixtures run joint definition/LCB/RCB reconfiguration for URCB and BRCB
runtime classes. They check retained original outbox bytes/tokens on queued-work refusal,
wrong reservation generation, missing requested references, stale dataset identity and invalid
RptID. A later LCB deadline failure follows successful report simulation; lower-time retry
publishes final dataset identities, RptID/DatSet/explicit ConfRev and reordered references while
preserving report sequence counters and arming the original integrity deadline. Fixed buffers
remain the original owners. An allocation-counted integration fixture stages the original
definition, LCB and RCB together, rejects a late LCB command and retries with the new identity,
metadata and references without heap allocation. No BRCB retained-history or lower-transport drain semantics are
inferred from these local tests. Replacement-storage fixtures additionally grow and shrink
member count for both classes, preserve output/ownership on replacement clock refusal, retain
sequence and BufTm, rearm integrity and return the actual original buffer with its references.
The allocation-counted fixture also swaps differently sized member storage, returning the
original buffer only after successful joint commit and preserving the proposed buffer on refusal.
Native original-owner joint admission is exposed through the same Rust coordinator.
Counted C fixtures combine a source-derived definition, two original LCB/catalogs, shared
journals and one original RCB across late second-LCB refusal and lower-time retry. Separate
URCB/BRCB cases grow from two to three reserved members, shrink to two, reuse both owned banks,
reject duplicate owners, partial queue overlaps, member descriptors inside the model and output
overlap, and publish a named segmented report after the input RptID has been overwritten.
The original sequence advances only on publication. A pure C smoke client exercises joint
admission and capacity initialization; C++ compiles the public header. Full continuous SCL
provenance, driver/peer draining and independent mixed-producer acceptance remain open.

### Native catalog capacity and dimension changes

An allocation-counted fixture reserves three original catalog positions, starts with one and
grows to three while selecting a different original journal. It checks count-array overlap,
reserved-capacity pressure, late command refusal and lower-time retry, stale dispatch dimensions,
continued named polling and an actual catalog-routed ReadJournal response from the unselected
original history. Shrink refuses while it would hide a nonempty store, then succeeds after an
explicit original retention operation. Count, capacity, selection, retained entries and control
counters remain consistent through the transition; subsequent logging uses the single committed
active position. Existing mixed RCB/LCB and shared-history tests cover the same transaction path
with unchanged dimensions. Pure C compilation/runtime checks expose capacity initialization,
copied dimension inspection and the resized joint entry point. This is local caller-owned
engineering evidence, not independent acceptance of resizing or automatic journal deletion.

### Original local transport leases

Local composed-runner fixtures distinguish passive delivered views from partial framed receive,
unfinished COTP/Session assembly, queued or partially sent output, undecided requests, outstanding
confirmed operations and saved replies awaiting admission. Transmit-only pumping uses a backend
whose receive callback panics if called. Saved replies remain blockers after lower output drains;
the original handler is not replayed. A compile-fail fixture prevents mutable runner use while
an engineering lease is still live.

The allocation-counted Rust joint definition/LCB/RCB fixture holds a real connected original
runner lease through late producer refusal and valid retry; missing leases preserve identity
outputs. A counted native fixture queues an actual encoded report on the original server,
refuses engineering during partial transmit and pending application decisions, drains through
a transmit-only C callback, refuses duplicate sources and output overlap, then commits without
backend I/O. The peer receives the exact report bytes queued before the engineering change.
Pure C checks expose the copied diagnostics, guarded-transaction type/function and null-receive
transmit-only entry point. These are local lifetime/ownership guarantees. Source completeness,
source-to-producer mapping, driver/kernel queues, remote receipt and independent mixed-producer
engineering acceptance are not inferred from a locally empty original runner.

The common Windows GNU workspace/all-features run passes 1852 tests with no failures.
Six external-input/peer tests remain opt-in in the ordinary suite; the pinned LCB test is
additionally exercised in all four supervisor profiles. Strict workspace Clippy, the C runtime
consumer, C++ header compilation, Rust 1.88 library check and the no-default-features
`thumbv6m-none-eabi` server build pass. These checks do not close physical-device or normative
source acceptance gates.

### Native URCB optional fields after model publication

The `--live` profile of `tests/interop/run-setting-declarations-peer-test.py` connects the
public MMS client from upstream `664aa00b447292afdf86330745df1b25328aa98f` to the caller-owned
server. The client requests general interrogation on two associations. On the second it
writes a new OptFlds mask before enabling the URCB. It decodes the resulting 19 fields and
checks the configured DataSet, ConfRev 42, all four ordered member references, Boolean,
13-bit Quality, integer and UTC values, and the GI reason for each member. The binary time is a
known six-byte test input (one day and 1234 ms since the MMS epoch). The first association
checks the compact 12-field report, including the absence of the extra fields. Both Windows GNU and Linux GNU (Debian WSL2) passed the normal and fragmented profiles.

### Native buffered reports across two model revisions

In the `--live` service graph profile the caller-owned BRCB retains EntryID 11 from
`GRID/LLN0$values` (ConfRev 12, one Boolean member) and EntryID 12 from
`GRID/LLN0$next` (ConfRev 42, Boolean, Quality, integer and UTC members). The public upstream
MMS client receives the first record after model publication, reconnects and resumes from
EntryID 11. It checks each record against its capture-time report ID, DataSet, ConfRev,
binary time (1 and 3 ms after the MMS epoch), ordered references, inclusion bits, values,
GI reasons and clear overflow flag. The compact `--graph` profile exercises the same cursor
without requesting the extended fields.

### BRCB checkpoint refusal and purge after reconnect

Both service graph profiles use the pinned public MMS client and three associations.
After selecting EntryID 11 the client writes an unknown eight-octet ID and a seven-octet ID.
Both writes fail. Reading EntryID and TimeofEntry confirms the original checkpoint, and
enabling the BRCB delivers record 12. On the third association the client selects the last
record. While enabled, the server refuses a rewind and PurgeBuf and preserves the checkpoint.
After disabling, PurgeBuf clears the records, EntryID and TimeofEntry. Both retired IDs are
refused and selecting the zero cursor succeeds. The native producer polls the enabled BRCB
at the end of retained history and again after purge. Both polls yield no report, and the
peer receives exactly two buffered records over the three connections.

The client also sends a single three-field MMS Write to the disabled BRCB with
ResvTms = 90, PurgeBuf = true and EntryID in that order. Selecting retained ID 11 fails because that
record would be absent after the requested purge. Readback on the same association shows
the previous reservation of 60 seconds, EntryID 11 and its original TimeofEntry. Enabling
the block still delivers record 12. With a zero EntryID the same batch succeeds for all three fields.
Readback confirms 90 seconds, a cleared checkpoint, and refusal of both retired IDs.

### BRCB ownership across simultaneous associations

The hosted StdIedServer profile connects two public upstream clients from the same loopback
address. Before anyone holds the BRCB, one client attempts a seven-octet EntryID and an
unknown eight-octet EntryID. Both return type-inconsistent. The other client then claims the
disabled block by writing its existing DataSet. The client whose claims failed
gets object-access-denied for EntryID, PurgeBuf, disabling RptEna and releasing ResvTms,
both before and after the owner enables reporting. The owner receives all 16 expected
records, including the first report with a clear overflow flag. It disables the block and releases the reservation while both connections stay open.
The second client can then select EntryID 12, and the same four writes from the former owner
are denied. After release and reconnect the report consumer resumes four records and receives
one GI. Run `tests/interop/run-owned-report-peer-test.py --wire-pdu` for the two-association
check together with segmentation, disconnect and migration cases.

### Hosted report directory and structure consistency

The pinned MMS client also issues one seven-item Read spanning the URCB and
BRCB. It repeats RptID, places an unknown field between valid fields, and
requests optional Owner and ResvTms. Across the Edition 1 profile and all four
Edition 2 option combinations, each present value matches a subsequent scalar
Read in its original position. Each unavailable field returns member error 10.

The public upstream component-Read API selects every published member from the
block name. Results match the scalar Read and the corresponding aggregate
position. Selecting BufOvfl on the aggregate returns member error 10, including
on a BRCB where the separate BufOvfl scalar exists.

The hosted server's authorized MMS Read regression denies RptID on each class.
It checks the whole structure, a selected RptID, a two-branch selection, a
permitted sibling and an unknown field in one response. A named list containing
the whole block follows the same denial and becomes readable when permission
is restored. These policy decisions are tested with the Rust MMS dispatcher.

For both URCB and BRCB the metadata regression grants, revokes and restores
RptID access on the same association. During revocation the block schema and
a named list selecting RptEna and RptID each return a confirmed access error
without partial metadata. A list selecting only RptEna remains available and
preserves its component selection throughout.

On Windows and Linux the same upstream client writes BufTm through the block
name and verifies the value by scalar Read for both classes in all five
profiles. It reserves the URCB through its Resv component. A Boolean BufTm,
a write to ConfRev and selection of BufOvfl return type-inconsistent,
object-access-denied and object-non-existent respectively.

The pinned MMS client invokes GetNameList, GetVariableAccessAttributes and Read for a URCB
and a renamed BRCB. It finds each block and each structure member exactly once in the domain
directory. For all 11 URCB and 15 BRCB members the individual schema type and size match the
corresponding component, and the direct value equals the value at that position in the
aggregate Read. After rename the old BRCB name and its children are absent. Local catalog
tests cover independent field permissions and the domain visibility of a block whose scalar
names are all hidden.

### GOOSE and SV single-tag VLAN profile

The [GOOSE flag admission profile](#goose-simulation-and-commissioning-flags)
also exercises tagged and untagged traffic.

The Windows and Linux pinned publisher runner captures 32 tagged Ethernet frames
at the upstream HAL boundary. Each protocol covers VID 0 and 4094 at every PCP
from 0 through 7. Rust reads the tag and re-encodes each frame twice. The first
encoding reproduces every byte and the second sets only the DEI bit.

| Observation | Result for pinned revision `664aa00b` |
|---|---|
| Upstream publishers to Rust | Both publishers emit the selected VID and priority, with DEI clear. |
| Rust to upstream GOOSE observer | All 32 frames invoke the listener. For VID 0 the observer reports VID 0 and priority 0. For VID 4094 it reports VID 2046 and priority 7, for every transmitted PCP and either DEI. |
| Rust to upstream SV subscriber | All 32 frames deliver the expected ASDU, sample value, quality and revision. |

The upstream GOOSE observer extracts eleven VID bits and reads priority from
VID bits 10–8. Rust exposes all twelve VID bits and reads PCP from the three
high bits of the tag. The comparison uses in-memory frames; NIC offload and
physical switch behavior remain in the device campaign.
[Pinned receiver implementation](https://github.com/mz-automation/libiec61850/blob/664aa00b447292afdf86330745df1b25328aa98f/src/goose/goose_receiver.c#L1133-L1141).

### SV typed sample exchange and integer scaling

The Windows and Linux fixture exchanges one packed 60-octet sample containing
all 14 Rust sample-layout types. The upstream publisher uses its typed constructors
for INT8, INT32, INT64, FLOAT32, FLOAT64, Timestamp and Quality. For the other
seven fields it emits independently specified octets with its byte setter. Rust
decodes the complete sample and returns a second set of values.

| Additional fields | Pinned subscriber verification |
|---|---|
| INT16, UINT8, UINT16, UINT32, UINT64 | Signed and unsigned getters at offsets 37, 39, 40, 42 and 46, including unsigned values with the top bit set. |
| INT24, UINT24 | Six byte reads at offsets 54–59. The subscriber has no typed 24-bit getter. Rust separately decodes a negative INT24 from the publisher fixture. |

The floating-point checks compare the exact bits of negative zero and quiet NaN
payloads. Timestamp checks cover all eight octets. Quality checks use the
supplied low-order bits. An out-of-range final UINT24 leaves the full output
buffer untouched, including all preceding fields.

The INT32 field uses an explicit application scale of 3/2. Wire value −10
decodes to −15. Writing −20 would require a fractional wire value and leaves
all 60 output octets untouched. Writing −21 succeeds and upstream reads −14.
The scale belongs to the supplied layout; the Ethernet frame carries the raw integer.

### SV per-ASDU DataSet and reference time

The pinned publisher emits 256 untagged frames, one per possible `smpSynch` octet.
Rust accepts 0, 1, 2 and the identified local clocks 5–254. It rejects 3, 4 and 255
with a synchronization error, following the [pinned publisher profile](https://github.com/mz-automation/libiec61850/blob/664aa00b447292afdf86330745df1b25328aa98f/src/sampled_values/sv_publisher.h#L413-L428). Each frame contains four ASDUs with all combinations
of absent/present `datSet` and `refrTm`. Rust checks the selected DataSet,
all eight timestamp octets including the quality octet, and each ASDU's
sample count and INT32 value.

Rust then reverses the ASDU order and encodes a new frame. The pinned listener
checks the original clock code, individual presence flags and values in all 1,012 callbacks from the 253 accepted frames. A present
timestamp decodes to 1500 ms / 1,500,000,000 ns; the time getters return zero
when the field is absent. Quality-octet verification applies to the Rust
decoder. The upstream time getters expose the converted time. This profile
uses the publisher and subscriber APIs at revision `664aa00b`.

The same publisher emits absent, all-zero and nonzero eight-octet `gmIdentity`
values. For clock code 128 the Rust owned and caller-buffer subscribers both
check these three cases on port polling and capture replay. Each handler declines
its first admitted sample, gets the same identity on retry, and accepts two
samples in total. A subsequent replay produces no further delivery.

An external C consumer reads all 256 publisher frames through the hosted
clock-aware frame decoder. It checks the original-frame identity spans, preserves
both output arrays on short capacity, and verifies the three reserved clock codes
fail before output. It also decodes all 253 accepted frames through the original
C entry point and checks the sample counts and synchronization octets.

In the other direction the external C consumer constructs all four ASDUs from
known values. For each of the 253 accepted synchronization codes, its encoded
frame matches the pinned publisher byte for byte. It encodes the rows again in
reverse order and the pinned subscriber accepts 1,012 ASDUs. The byte comparison
covers the identity itself, which the pinned subscriber API does not expose.
A short output buffer preserves frame storage. An invalid identity length on the
last row preserves both frame storage and the caller's written count.

The external C subscriber also feeds each of the 253 decodable frames into two
subscriptions, selecting respectively the absent and named DataSet. Code 0
produces no callbacks under the synchronized-only policy. For the other 252
codes, both subscriptions check the sample count, payload, original synchronization
octet and nullable identity. The wrong interface produces no delivery. After
the handler declines its first sample, replay presents it again with the same
identity. Once both matching samples are accepted, another replay is silent.

On retry the full-metadata C callback checks svID, DataSet presence and bytes,
confRev, smpCnt, all eight refrTm octets, synchronization, sample bytes and clock
identity from the pinned publisher. A separately C-encoded four-ASDU fixture
checks the presence bits and values for rate 4800 and modes zero and one across
the same two DataSet filters.

The codec matrix also exercises those three identity
values among adjacent ASDUs. Rust checks the identities against the publisher
inputs and preserves them when reversing and encoding the rows. A short output
buffer stays untouched, and a wrong-length identity in a BER-framed ASDU is
rejected. The pinned C subscriber skips tag 0x89 and delivers the surrounding
sample metadata; it has no identity getter. Identity-value evidence in the
reverse direction comes from Rust readback.

### GOOSE state-change time and retransmission

The pinned mixed-load publisher uses a controlled wall clock that advances by
one millisecond each tick. Across two revisions, Rust checks the eight UTC
octets in all 1,024 GOOSE frames. Each retransmission retains the original
timestamp, including across sequence rollover. Increasing the state number
captures the new wall time. The frame check also covers the eight transmissions
per revision omitted from delivery by the loss fixture.

In the reverse direction, four Rust transmissions carry two state timestamps.
One second plus the largest 24-bit fraction decodes to 1,999,999,940 ns in
Rust; the pinned subscriber returns 2,000 ms. Two and a half seconds gives
2,500 ms in both representations. Both retransmissions preserve the original
timestamp. The upstream public getter reports milliseconds; Rust also exposes
the original quality byte. The check compares encoding and API behavior
independently of wall-clock accuracy.

### Interleaved GOOSE control blocks on one APPID

The external C consumers submit an unchanged pinned publisher frame to manual
subscriptions with matching and differing source MACs. Only the matching
address and interface deliver the GOOSE message or the two selected SV ASDUs.
The SV case runs with both absent and named DataSet filters. Changing the
caller's MAC buffer after construction does not affect admission. A five-byte
address and an unknown numeric selector preserve the existing output handle.

The GOOSE state snapshot starts empty. With a pinned frame accepted at 10 ms
and TTL 250 ms, a duplicate at 259 ms preserves the deadline of 260 ms.
An empty feed at 260 ms offers expiry. Refusing it leaves the committed flag
clear; accepting it on retry sets the flag and retains both counters. A later
duplicate leaves the subscription expired. A fresh state at 262 ms clears expiry
and sets the deadline to 512 ms. Querying an SV handle preserves the output
and returns an error.

The external C subscriber checks its counters after interleaved GOOSE traffic
and a truncated capture. Each handle records 19 submitted frames, three accepted
deliveries, one malformed frame, nine filter rejections, five stale observations,
one callback refusal and one accepted expiry. Repeated snapshots agree.
The SV clock test checks frame and ASDU counters independently for absent and
named DataSets, unsynchronized samples, interface filtering and callback retry.

The hosted C subscriber processes the pinned publisher's six interleaved frames
with two control-block filters. Its metadata callback re-encodes each admitted
PDU and compares the entire Ethernet frame with the original. Each subscription
declines its first delivery, accepts the retry, suppresses subsequent duplicates,
and produces one expiry callback with no metadata after TTL elapses.

Two upstream publishers use the same Ethernet addresses, APPID and DataSet reference.
Only the control-block reference distinguishes the subscriptions. Each publishes three
frames. One changes state while the other retransmits, then the roles reverse.
The Rust receiver delivers each frame to exactly one subscription and suppresses an
immediate duplicate. The Rust encoder sends inverted Boolean values back through
the pinned C receiver, which checks both subscribers' delivery counts after each
frame and verifies the selected subscriber's value, stNum and sqNum.
The pinned publisher transaction suite exercises this profile on Windows and Linux.

### Two SV streams in one Ethernet frame

The sequence snapshot check feeds a separate series from the pinned publisher
to a hosted C subscriber using modulus 4000. The transition from 3999 to 0
preserves the missing count. The callback first refuses sample 3, then accepts
its retry and records two missing positions. A duplicate and a late sample
leave the snapshot unchanged. Accepting sample 6 records a second gap of two.
The final snapshot reports six accepted samples and four inferred missing.
Querying a GOOSE subscription returns an error and preserves the output.

The pinned publisher alternates four ASDUs from two svIDs with a shared APPID
and DataSet. The caller-owned Rust receiver declines the first sample of stream A
while stream B advances from 100 to 101. Replaying the frame delivers both pending
samples of A (3999 then 0, with a modulus of 4000) without redelivering B.
A third replay produces no callbacks. In the reverse direction Rust encodes the
same four ASDUs with B first in each pair. The pinned C subscriber checks each
callback's svID, DataSet, sample count and INT32 value in wire order.

### Nested GOOSE DataSet members

The revision-change fixture keeps the same control and DataSet references across
four publications. Revision 1 contains a nested structure and a 13-bit string.
Revision 2 replaces both with one unsigned integer and retransmits it.
Revision 3 restores the original two members. Three Rust subscribers configured
for revisions 1, 2 and 3 classify the same four frames. Each rejects foreign
revisions with `ConfigurationRevision` and preserves its last accepted state
and sequence. The revision-2 subscriber recognizes the retransmission.

Rust decodes and re-encodes each MMS value and the enclosing GOOSE APDU.
A single pinned C subscriber created with automatic DataSet allocation reads
the new cardinality, member types and values after both changes and the repeat.

Two additional pinned subscribers each receive those same four frames using
caller-owned storage. Both keep the supplied DataSet pointer throughout.

| Supplied schema | Revision 1 (nested) | Revision 2 (scalar, twice) | Revision 3 (nested) |
|---|---|---|---|
| Nested structure and bit string | Valid, values updated | Type mismatch, previous nested values retained | Valid again |
| One unsigned integer | Type mismatch, seed value 42 retained | Valid, value 70000 on both deliveries | Type mismatch, value 70000 retained |

The listener is called even on a type mismatch. In those callbacks
`GooseSubscriber_isValid` is false and `GooseSubscriber_getConfRev` already
reports the incoming revision. Both incompatible shapes differ at the first
member; this check establishes value retention for that case.

The pinned publisher sends two top-level members: a structure containing a
two-element signed integer array and a Boolean, followed by a 13-bit string.
Rust checks both MMS Data types, integer signs, member order and the three
unused bits. In the reverse direction, one upstream subscriber receives two
successive states and checks every array element, the Boolean and all 13 bits
after each update. Counting the four leaf values as top-level members makes
the Rust encoder return `EntryCount` before it writes to the output buffer.
The fixture runs in the pinned Windows and Linux publisher profile.

### GOOSE identifier presence and replacement

The pinned publisher inserts the control-block reference as `goID` when the
application leaves the identifier unset. Rust observes that explicit value,
a short configured identifier, and 127- and 128-octet identifiers in both
tagged and untagged frames. The last two lengths exercise the BER length-form
transition. A Rust encoder limited to 127 string octets rejects a 128-octet
identifier before changing the output buffer.

In the reverse direction, one pinned subscriber receives eight frames on the
same control block. Its public getter returns an empty string after the first
frame without `goID`. After an explicit value arrives, each later omission
leaves the previous value in the getter. A replacement immediately becomes
visible, including a change from 128 to 127 octets. The Rust decoder reports
`None` on each frame where the field is absent. This comparison concerns
APDU content and the receiver API at revision `664aa00b`.

### GOOSE simulation and commissioning flags

The external manual C subscriber checks all four receive policies against
all four publisher flag combinations, untagged and on VLAN 37 (32 cases).
The SV C consumer checks synchronized and unsynchronized samples under both
policies, for named and absent DataSets. Invalid flags preserve the output handle.

The pinned publisher sets the two GOOSE APDU flags independently. Four combinations
with and without VLAN produce eight frames. Each frame passes through the Rust decoder
and all four subscriber policy configurations (32 admission decisions per platform).

| Incoming flags | Rust admission |
|---|---|
| Neither | Accepted under every policy |
| Simulation only | Requires `accept_simulation` |
| Needs commissioning only | Requires `accept_needs_commissioning` |
| Both | Requires both options; a disabled simulation option is reported first |

With the default policy, a flagged frame received at 249 ms leaves the previously
accepted state and sequence intact and its original 250 ms TTL expires on schedule.
The same check covers every policy refusal. In the reverse direction, Rust inverts
both flags and encodes a fresh APDU. The upstream listener receives all eight
frames and exposes the new flags through `GooseSubscriber_isTest` and
`GooseSubscriber_needsCommission`. These results apply to the APDU flags of the
[pinned publisher](https://github.com/mz-automation/libiec61850/blob/664aa00b447292afdf86330745df1b25328aa98f/src/goose/goose_publisher.c).

### Hosted RCB schema comparison

The pinned [server mapping](https://github.com/mz-automation/libiec61850/blob/664aa00b447292afdf86330745df1b25328aa98f/src/iec61850/server/mms_mapping/reporting.c)
provides the comparison profile. The C peer requests the aggregate schema and each scalar
schema independently and reads both forms from the hosted Rust server. Positions below
are zero-based. Negative string and bit-string sizes denote maximum lengths.

| Member | URCB position | BRCB position | Hosted MMS type and size |
|---|---:|---:|---|
| RptID | 0 | 0 | VisibleString −129 |
| RptEna | 1 | 1 | Boolean |
| Resv | 2 | — | Boolean |
| DatSet | 3 | 2 | VisibleString −129 |
| ConfRev | 4 | 3 | Unsigned 32 |
| OptFlds | 5 | 4 | BitString −10, read value 10 bits |
| BufTm | 6 | 5 | Unsigned 32 |
| SqNum | 7 | 6 | Unsigned 8 (URCB), unsigned 16 (BRCB) |
| TrgOps | 8 | 7 | BitString −6, read value 6 bits |
| IntgPd | 9 | 8 | Unsigned 32 |
| GI | 10 | 9 | Boolean |
| PurgeBuf | — | 10 | Boolean |
| EntryID | — | 11 | OctetString 8 |
| TimeofEntry | — | 12 | BinaryTime 6 octets |
| ResvTms | — | 13 | Integer 16 |
| Owner | 11 if enabled | 13 or 14 if enabled | OctetString −64 |

With an explicit edition, the MMS directory, aggregate type, aggregate value and
scalar lookups follow the same field selection. Edition 1 has 11 URCB and 13
BRCB members. For editions 2 and 2.1, enabling Owner appends it to both classes,
and enabling ResvTms appends it to BRCB before Owner. With Owner alone, BRCB
Owner is at position 13. Owner has a maximum schema length of 64 octets; the
registered network address is 4 or 16 octets. The upstream C peer checks both
classes in edition 1 and all four option combinations for edition 2, including
absence of disabled members in the directory and individual type lookups.

The external hosted C consumer in `examples/c/static_process.c` configures a
standalone model with edition 1 and all four combinations for each of 2.0
and 2.1. It installs URCB and BRCB together, then probes the two Owner names
and the buffered ResvTms name for collisions with process variables. An
invalid edition between selection and installation preserves the selected
schema. It also exercises the pre-poll setter on a server handle.

The `--wire-pdu` profile of `tests/interop/run-owned-report-peer-test.py`
also starts a separate C server for each of the nine selections. The server
creates its DataSet from SCL and installs both report classes through the
public API. Between selection and installation it requests an invalid option,
and after installation it attempts a late edition change. The pinned upstream
client then checks both schemas and scalar values over TCP, mixes present,
missing and repeated fields in one Read, and writes selected components.
Readback verifies the accepted BufTm update survives the rejected writes.

The same nine profiles also run with both ReportControl declarations inside
one 2007B4 CID. The external C server supplies the wire schema at construction.
An invalid edition/flag combination must leave the output pointer untouched
and the address available for the valid constructor. A tenth SCL run uses the
original constructor and reads the compatibility schema for both classes.
These ten cases hold the XML edition fixed.

Five additional authored CIDs cover Edition 1, 2007A, 2007B, 2007B4 and
2007C5. Each omits `indexed`, declares two instances per class and sets
only `dchg` in TrgOps. The exact parser rejects an incompatible edition
before the server is published. The upstream IED client reads both numbered
instances of each class and checks their DataSet, ConfRev and default bits.
GI is off for Edition 1 and on for the 2007 documents. The empty OptFields
enables buffer overflow only for a buffered 2007 control. MMS directory
and schema checks cover the first instance of each class and absence of the
unnumbered names. The 2007C5 case explicitly selects the 2.1 wire schema.

### Report base name collisions

The hosted report profile installs a Boolean process variable at an otherwise valid BRCB base
name. Both a two-row static RCB installation and a two-row rename return DuplicateVariable
on the second row. The original buffered block retains 17 records. A pinned upstream MMS
client checks both original report structures and their scalar fields, verifies that the
temporary block and its fields are absent, and reads the occupied name as a Boolean with
its original value. The subsequent valid rename and replay run on the same server.

The reverse installation order is covered for both URCB and BRCB. A process declaration
batch whose second item uses an installed report base or its ConfRev field fails with
DuplicateVariable. The upstream client verifies that the first declaration is absent
and reads the original report in ILD0. The same four item identifiers in ILD1 are
independently discoverable and readable as Boolean process values.

### Report field identifier limits

The hosted report profile constructs a model with a 32-octet MMS identifier limit. Both
installation and rename accept a BRCB base of 20 octets and a URCB base of 23 octets.
Appending the longest field suffix produces 32-octet identifiers. Extending either base
by one character returns InvalidIdentifier and rolls back earlier rows in the batch.
The pinned upstream client enumerates the final directory and reads the schemas and
values of all aggregate members, and finds the 32-octet TimeofEntry and PurgeBuf item names in the catalog.

### Hosted report fields maintained by the server

In the `--wire-pdu` comparison, the public MMS client reads each protected scalar, attempts
a type-correct Write and reads the value back. It checks both the MMS error and the member
access result for object-access-denied. The BRCB case covers ConfRev, SqNum, BufOvfl,
TimeofEntry and Owner on the free block and again as the owner after selecting EntryID 12.
The checkpoint remains 12. The URCB case checks ConfRev and SqNum before reservation and
continues with the branch report workflow.

### Process Quality and UTC time after model publication

The native service graph fixture exposes writable ST attributes in its replacement model.
Across three associations the pinned upstream MMS client writes two distinct 13-bit Quality
patterns and two eight-octet UTC timestamps. It checks readback after each update and again
after reconnect, including fractional seconds and the UTC time-quality byte. A 14-bit Quality
and an MMS binary time supplied in place of UTC time are refused; readback preserves the last
accepted values. Each fresh GI report carries the current Quality and all eight UTC octets of the fourth
DataSet member. The buffered record captured before these writes retains its original Quality
and UTC value. In both paths the client decodes the UTC member independently of the optional
six-octet report timestamp.

### Reports and control workflow acceptance (R4.1–R4.2)

| Scenario | Endpoint and acceptance criterion |
| --- | --- |
| BRCB recovery | The pinned C client reserves the block, loses the association and resumes from EntryID. The history, segmented and interrupted profiles check order, time and values across reconnect. With the owned server, the wire test negotiates 2048 then 512 octets and checks resegmentation. A separate 512-octet profile terminates the client process inside the first segment callback of the second entry. A new client writes the first completed EntryID and verifies both segments of the interrupted entry, including SubSeqNum, MoreSegmentsFollow, EntryID, timestamp, sequence, inclusion reasons and all four member values. Run `tests/interop/run-owned-report-peer-test.py --wire-pdu`. |
| URCB ownership and reconfiguration | Server regressions require the owner to disable before reconfiguration. The independent multi-RCB client exercises reservation, configuration, enable, GI, readback and rollback in a group containing RP and BR. |
| Overflow and source revocation | Rust tests check overflow on eviction and recovery of the client's baseline. Revoking Read on one member after preparation discards the pending frame. Both fresh and replayed BRCB data survive; a delayed acknowledgement from the previous owner cannot consume the replacement's frame. |
| Command failure and termination | The pinned C client exercises direct and SBO models, normal and enhanced security, negative diagnostics, scheduled execution, matching and mismatched Cancel, and disconnect. |
| Normal-security scheduled outcome | Local client lifecycle tests for direct and SBO reject reconciliation before the Operate response, distinguish acknowledged Cancel from explicit application reconciliation, and retain uncertainty on interrupted Cancel. The application supplies the evidence of the actual outcome. |

Windows GNU x64 and Debian Linux x64 (WSL) passed these scenarios against
`664aa00b447292afdf86330745df1b25328aa98f`.
For the independent comparisons run `run-control-peer-test.py`,
`run-caller-rcb-peer-test.py`, `run-brcb-history-peer-test.py` and
`run-owned-report-peer-test.py --wire-pdu` under `tests/interop`. Each verifies
the pinned source before launching separately linked loopback peers.

### Shared caller/owned control lifecycle evidence

The R3.1–R3.2 software checks exercise process mutation, report and journal
rollback, per-leaf deadband baselines, SG activation refusal before the application
callback, and rollback after callback refusal followed by exactly one successful
commit. The caller-owned control fixture verifies that a repeated Oper number
preserves the actuator call count and cached value, retains the diagnostic for
the issuing association, and accepts 0 after 255 once the report is acknowledged.
The pinned upstream C client independently reads the hosted server's LastApplError
with addCause 26 in the `fixed-duplicate-number` profile and completes the next
Oper. This establishes interoperability for the library's chosen diagnostic.

The existing owned `ControlObject` delegates to the same storage-independent
`ControlRuntime` used by `CallerControlObject`. The original owned lifecycle tests
remain active; an additional clone/scheduled nested-value fixture checks independent
storage and unchanged owned callback Data after the original command is cancelled.
Caller-owned fixtures cover all four local models, association ownership/expiry,
selection overflow, repeated control numbers and wrap, matched/mismatched termination,
retained value/origin copies, short-buffer refusal without selection consumption,
disconnect/cancel policy, malformed nested Data and failed actuator execution. Due
execution consumes a failed command once; expired selection polling clears wakeups.
The selected client/server lifecycle and original-model CO endpoint tests run with
std/alloc disabled; the shared core and endpoint also pass the Cortex-M7 check.
These are local guarantees, not independent or normative control acceptance.

### Caller model-bound CO wire evidence

`caller_control_service` exercises singleton normal/enhanced Direct/SBO commands
against original read-only CO and CF rows. Fixtures check schema-ordered command
fields, selection metadata matching with a changed T, Cancel number/origin binding,
connection ID/generation isolation, original Oper cache updates and explicitly
supplied physical feedback. Model/schema, positive-reply, positive-termination,
diagnostic capacity and authorization refusals precede actuation. Failed feedback
staging preserves the enhanced pending command and original physical sample.

Scheduled commands survive receive-buffer reuse and execute once. Local actuator
failure produces LastApplError with an explicitly configured signed error and cause;
the existing caller client correlates both success and failure wire outcomes.
The retained service-owner fixture uses its original model and candidate workspace;
ordinary peer Write cannot bypass the CO endpoint. A complete caller-storage MMS
association fixture rejects output admission while inactive, preserves the exact
termination bytes, then admits them through the original runner and receives the
same fragmented report once without a second actuator call. Exact output tokens,
wrong/stale generation access, mixed-batch refusal and disconnect/reconnect are covered.

Atomic enhanced-completion fixtures reserve original RCB windows and history before any
feedback/control commit. A second-RCB binding failure and late journal refusal preserve
both original report windows, physical status, pending control and invisible termination
output; a subsequent complete retry commits them once. Both buffered and unbuffered RCB
classes are covered. Routed completion combines an original RCB with two LCBs and two
journals: a missing second producer record rolls all retained owners back, and the retry
commits the same explicit feedback plus a failure termination. Caller service-owner
completion uses original staging buffers and rejects a stale connection generation before
publishing history. Completion never repeats the actuator.

Original-model group fixtures cover two distinct CO endpoints in one store: full worst-case
Write/SBO-Read response refusal at every insufficient byte length before callbacks, retained
Read specifications, partial Write success and first-member denial without suppressing later
admission, independent SBO owners, enhanced SBOw/Oper batches and exact-Oper completion.
Immediate and scheduled actuator fixtures assert the exact original Oper target, including
reversed round-robin order, rather than inferring a physical output from shared command metadata.
Timer tests bound each inspection, advance after a failed actuator and consume scheduled work
once. Output tokens distinguish simultaneous same-association/same-number reports across
controls and reject wrong/stale/table-mismatched acknowledgments. An additional standalone
regression rejects a different original output buffer's same-owner/same-sequence token without
clearing either controller; the original single-endpoint token now includes that storage identity. Duplicate/over-limit/empty
tables, mixed-profile/count refusal and original service staging workspace are covered.
A complete fragmented MMS fixture preserves both reports after repeated inactive-runner
admission failures, then admits and receives each original packet once through the original
association without repeating actuation. These are local bounded group guarantees.

Mixed caller-service fixtures route retained association-specific lists through the original
registry, whole-list authorization, protected singleton ordinary model engines and original CO
group. Tests combine ordinary scalar/selected-array updates with physical Oper, preserve earlier
ordinary success after actuator/read-only refusals, keep named Read specifications and selected
values, and map denied/unknown members at their original resolved positions. Hidden-owner and
whole-list denial cases reach neither ordinary nor control authorization/actuation. Full worst-case
Write and named-Read capacities are checked at every insufficient length before callbacks/SBO.
Named value-count and Read-workspace refusal preserve state; named CO-only traffic still requires
list permission and original CO authority. Ordinary-only traffic delegates to the unchanged atomic
ordinary handler. These tests do not establish whole-request aggregate authorization or atomic
mixed physical operations: the declared profile is sequential and singleton-authorized per member.

Protected CO-container metadata fixtures verify full response preflight at every insufficient
capacity, separate parent and original leaf permissions, refusal without an explicit schema,
delegation of ordinary metadata and absence of a synthetic parent model row. UTC regression
cases distinguish zero seconds/fraction with arbitrary quality from a nonzero fraction.
Original-model binding tests exercise all four ctlModel values, exact CF/CO resolution,
every insufficient reference buffer, shared reference/token storage, unknown targets,
malformed paths and invalid original configuration. Each constructed binding is used for
actual control admission; no duplicate model or manual per-attribute table is substituted.
Borrowed declaration-plan tests cover static tables, aggregate limits, duplicate/missing
roles, malformed type bytes, missing target schema and all four typed target modes without
alloc. A normal-SBO regression retains a two-byte empty cache, returns the computed token
through the original response path and preserves the cache. Original mutation capacity
checks remain active; only computed-response measurement omits cache capacity.

The original project-authored SCL control fixture exercises the existing complete source
parser/materializer, ldName, LN prefix and instance-overridden ctlModel for all four modes.
Exported full schemas bind the actual caller model and drive real SBO/SBOw/Oper and enhanced
completion. Different target integer precision, raw-writable CO, changed current ctlModel,
unknown IED/AP/control, broken declaration references and source/output quotas are refused.
Generated immutable Rust declarations for all four modes were compiled for Cortex-M7 against
the no-default-features MMS library, without a server/SCL or std/alloc dependency. This checks
the generated module and borrowed plan entry point, not final firmware linking, physical
execution, source authenticity or normative CDC/edition conformance.

Whole-IED startup fixtures use the same project-authored SCL, including ldName/prefix and
instance mode overrides, to export all original process seeds and two static datasets. The
original caller model is initialized from those seeds, both lists are registered through the
shared atomic registry transaction, and CO services are installed through the common plan/core.
Real named Read, SBO/SBOw/Oper and enhanced completion exercise all four modes. A late
list-staging capacity failure leaves both definitions and identities unchanged. Raw CO grants,
source selection and process/control/list/output quotas fail closed. No-default-features startup
regressions cover every buffer's unchanged recovery after a late duplicate/name/schema/Data/
capacity/quota refusal, exact cardinality, empty models and preserved successful buffer tails.
Producer startup fixtures additionally construct both RP and BR runtimes with explicit caller
buffers and use the original RCB scalar service for real MMS Read and original reserve/enable/GI
operations. A fresh journal/LCB fixture exercises the original protected LG Write-to-enable path,
source integrity interval and deadline. Same-name/type definitions with a different member order
are rejected against the original copied registry definition. Previously observed empty buffers
cannot be reset through the fresh-start path. Wrong BufTm/references/trigger/options/reference and raw
LG permissions are refused without changing original buffers or stores. The authored SCL producer
fixture exports both report classes, one bound LogControl and one journal through the original
materializer/static mapper. The exact generated artifact also runs startup against a separately
built no-default-features MMS library on the host and compiles for Cortex-M7 without std/alloc.
Valid detached source LCBs remain explicitly counted while unrelated service declarations export.
`python tests/embedded/check-startup.py --arm` reproduces generation, no-default-features host
execution and Cortex-M7 compilation for CO, SGCB and producer artifacts. It invokes generated
process/list entry points, checks exact original initial bytes and counts, installs combined
committed/private setting storage, and constructs fresh report runtimes, LCBs and journals.
The empty-list case requires no registry transaction or scratch. Partitioned-value regressions
prove that final-set type/capacity refusal and combined count/byte quotas preserve every buffer;
empty sets and successful tails are covered. SGCB split/cardinality refusal preserves values.
Caller-memory producer table startup uses the original single-stream/report and LCB installers.
The local no-default-features tests cover late invalid trigger/options/BufTm, duplicate RCB
identity, complete unchanged buffer recovery and successful retry; journal-table order,
missing/ambiguous matching journals, duplicate LCB identity and late model-binding refusal.
Generated `install_reports`, `install_logs`, `install_journal_N` and `install_log_N` are exercised
by the same SCL target consumer for host execution and Cortex-M7 compilation without alloc/std.
Whole CO-table tests cover a late mode refusal, duplicate ownership, short second reference
buffer, recovery of all five original retained buffers per endpoint and successful retry followed
by original SBO selection. Whole journal-table tests cover late quota refusal, duplicate names,
unchanged slot recovery and retry. Generated `install_controls` and `install_journals` run in all
five no-alloc target profiles, including a combined authored SCL containing two CO models,
RP/BR, LCB/journal and heterogeneous SGCBs. The combined profile executes producer and SGCB
MMS operations against the same initialized model on the host and compiles for Cortex-M7.
These checks establish fresh local installation; they do not establish physical-device operation,
complete BRCB history or normative conformance. Startup phases remain separate transactions.

This is local startup/service evidence. The separate STM32 Flash/BRCB profile below
adds bounded physical history/resume and measured firmware evidence; broader
transport/destination recovery and normative acceptance remain open.

Mixed RCB/data fixtures cover explicit and AA/domain/VMD lists with live RP/BR and ordinary
values, original full batch counts/member indices, complete reply admission, both policy gates,
late Read denial with unchanged output, successful retry and association mismatch. A late BRCB
owner refusal preserves earlier sequential ordinary/URCB successes; the same pure RCB request
preserves all runtimes atomically. Foreign CO values are rejected through explicit indexed
mapping, and a narrower ordinary Read quota cannot be bypassed by pure RCB dispatch. The
SCL-generated producer consumer executes a mixed typed Read on the host and compiles it for
Cortex-M7 without alloc/std. This is local composition evidence, not full cross-family routing,
report delivery/history or independent normative acceptance. Two additional pinned C-client
profiles exercise the new composed handler over real MMS TCP: ordinary/RP/BR write and live
readback, plus a late unowned BRCB configuration failure returned as a per-member negative
while preceding ordinary/URCB effects remain visible and a subsequent request recovers.
The five earlier pure-RCB profiles use the same composed entry point and retain their original
atomic/list-scope checks. The negative code is the authored test application's explicit mapping.

Joint producer/data tests combine original RCBs, two original LCBs sharing an unchanged journal,
and ordinary model values for explicit and AA/domain/VMD lists. They verify full batch counts,
original indices, multi-control LG structures, source component permissions, producer-only gates,
late configuration and lease failures with prior sequential effects preserved, pure-LCB atomic
refusal, generation mismatch, short response refusal, retry, narrower pure-LCB Read quotas and
LCB/data operation with an empty RCB table. The generated SCL consumer executes typed RCB/model/LCB
Read on the host and compiles it for Cortex-M7 without alloc/std. This reuses original LCB
resolution, member authorization, destination preparation and commit; journal entries and report
outboxes are not implicitly published. CO/SGCB uses the explicit common IED entry point;
independent physical acceptance remains open. An additional pinned C-client profile uses this joint entry point for ordinary,
RP/BR and LCB writes, full LG readback and a late active-LCB configuration failure. It verifies
retained preceding effects and unchanged report readback over real MMS TCP; the seven earlier
RCB/data profiles also use the same joint entry point. The finite per-member negative remains
the authored test application's explicit mapping, not a normative default.

Plain-C SGCB seed/declaration tables and SCL artifacts feed one region layout, one original
`CallerSettingGroupSeed` installer and one inactive-bank preparation path. Native fixtures
release all original plan/descriptor/name/schema/value storage before editing/activation,
verify denied graph identity and valid model/version checks, and count allocation/zeroed/
reallocation/free calls during direct construction, staging and teardown. Shape, alignment,
source/arena/model aliases, quotas, duplicate roles and late seed-schema failure leave
inactive scratch reusable and preserve the process model. The common native IED fixture
runs both sources with two heterogeneous SGCBs, reports and ordinary process data. A generated-
header C consumer also executes direct layout/init/staging and destroys its source tables.
These are local implementation and ABI checks. The caller-server profile supplies build
isolation; physical target acceptance and documentary conformance remain separate.

Common SGCB/producer/data fixtures combine two original controllers with different binding/group
counts and activation strategies, live report/log controls and ordinary data. Explicit and
AA/domain/VMD workflows edit/confirm/activate both controllers, verify original policy and
physical-activation indices, preserve source storage/model ownership, and read back the live
values. Whole-response/batch refusal precedes mutations; late application refusal retains prior
admissions and can be retried. Generation reuse cannot write another generation's private
selection, and a foreign original model is refused. Pure SGCB traffic skips ordinary authority
and supports empty producer tables; short owner scratch refuses before callbacks. The generated
SGCB consumer uses the same common typed path on the host and Cortex-M7 without alloc/std.
The four pinned heterogeneous SGCB C profiles now use this common entry point with empty
producer tables, retaining the protected ordinary/discovery fallback; the 17 original
single-SGCB C profiles remain independently exercised. Error traits clone only error values,
not live storage. Full joint event/history/physical/normative acceptance remains separate from service routing.

Mixed CO/data policy fixtures cover explicit and AA/domain/VMD lists for Read/Write. They
verify one complete expanded ordinary batch with original values/selections, original ordinary
indices and full selected-parent candidates. Whole-batch refusal precedes every member/CO
callback, selection and actuation, preserves original model/control/output state, and permits
retry; late member denial remains an indexed result after earlier sequential successes. Short
reply refusal invokes no policy. The index adapter is shared with original SGCB/data dispatch;
the common IED handler reuses this same original-index ordinary adapter.

Common IED fixtures additionally stage normal-SBO tokens and every ordinary Read snapshot before
whole-response, singleton-reply and result-slot checks. All non-mutating Read authorization
precedes selection. A later selector denial remains an original-index negative with earlier
selection retained; worst-case i64 negatives are covered. Mixed Write preserves an earlier
ordinary/actuator success across later read-only/application failures. Registered command snapshots
use an explicit separate CO Read permission plus original ordinary policy; the C mixed/named
readback verifies their last-admitted values. Default Read denial and unbound CO/ctlModel requests,
including with entirely empty tables, cannot delegate to raw ordinary caches. AA/domain/VMD pure CO
lists require explicit CO list/batch opt-in without granting ordinary authority. The 22 pinned
CO C-client profiles use the common IED entry point with empty producer/SGCB tables and original
metadata/discovery fallback. The combined generated SCL consumer issues one typed Read spanning
CO, live RCB, live LCB, original SG and ordinary data on the same model; it executes on the host
and compiles for Cortex-M7 without alloc/std. This verifies service composition, not implicit
joint event publication, history delivery or physical/normative acceptance.

Disconnected schedule fixtures exercise all four models with successful and failed delayed
execution. They reject peer attachment to retained work, preserve the original generation,
consume execution once, preserve pending enhanced completion after wrong-owner or late
feedback-workspace refusal, publish physical feedback and clear dead output/replay ownership.
Repeated disconnect notifications preserve pending physical completion. Another-service-owner
fixtures drive the device poll/completion paths for plain, event and routed-log transactions,
retain the original owner and reject stale generations; ordinary association-bound completion
still refuses a different currently served association. These are local admission guarantees.

The original server is also checked against a separately built public upstream C client
at clean revision `664aa00b447292afdf86330745df1b25328aa98f`. The supervisor
`tests/interop/run-control-peer-test.py` verifies checkout/build identity and prints the
binary SHA256. Its twenty-two full-stack TCP profiles exercise default CF/CO discovery, all four
control models, enhanced Cancel/reselect, positive and negative completion, actuator/permission/
selection refusal, explicit mixed and association-named Write/readback, and named ordinary/SBO
Read, scheduled execution for all four models, cancellation before activation and delayed
actuator refusal. Two-control profiles interleave a later scheduled first command and immediate
second command, including a negative first outcome. Close-before-activation profiles exercise
both schedule cancellation and retained original-generation execution/completion. Both server
bindings are constructed from original model rows. Per-target actuator counts, activation
deadlines, independent completion outcomes and indexed read-only errors are checked. Negative
execution completion carries matching LastApplError and Oper in one report; admission failure
does not carry the execution-completion echo. These tests use project-authored API fixtures;
upstream implementation remains isolated in the external comparison executable.

Local hosted-server tests also verify the paired LastApplError and Oper echo
for explicit negative termination and scheduled actuator failure. The shared
client correlator accepts a matched negative diagnostic and ignores nonterminal
positive echoes with a nonzero activation time. The hosted polling test rejects
conflicting diagnostics in one report and retires the original association.
Caller-owned control tests verify that deferred diagnostics block singleton
and grouped rebinding until publication and acknowledgment.
The Windows GNU loopback comparison also passed all 26 caller-owned and seven
hosted-server profiles against the pinned upstream C client, including negative
completion, scheduled actuator failure and hosted scheduled termination.

The focused no-default-features checks cover caller client, shared server lifecycle and
bound CO endpoint; Cortex-M7 compilation checks the library without alloc/std. This does not
accept normative negative mappings, remaining automatic SCL service/destination installation, broader scheduled/clock-step/
loss/reconnect/transfer/interleaving profiles, combined independent termination/RCB/LCB delivery, C arenas or physical-device
behavior. Those gates remain in R6.6 and release acceptance.

### Caller process and information service evidence

The shared caller-owned model tests atomically update typed read-only `stVal/q/t`
attributes, preserve the old sample after late invalid time, schema, storage,
duplicate, unknown-target and quota failures, and retain peer-write restrictions.
The protected service fixture observes physical updates through the original Read
handler, retains read-policy denial and refuses MMS Write to read-only inputs.
Identify/Status tests use the shared typed adapter, preserve invocation correlation,
change application-provided status and check every insufficient output length,
whole-PDU caps and unchanged delegated errors. The common suite includes these tests.

Prepared physical-update fixtures exercise the original selected-value engine on
read-only nested inputs, including abort, disjoint repeated-parent commit, preserved
siblings, peer-write refusal and late schema/selection/count/overlap/work/storage
failures. Original report-window and multi-journal scenarios run through both peer
Write and trusted process construction. The process service fixture keeps a denying
peer policy, commits inputs while reports are disabled, rejects late duplicate history,
retries at a lower uncommitted time and publishes the admitted URCB/BRCB packet with
the expected values and sequence. A due BufTm window refuses a newer sample until its
pending values are published. Routed LCB tests preserve every original history/control
on a late missing record, then atomically admit a valid retry. Local gate-array tests
also cover separate workspace/control/journal borrows and gate reuse after return;
no unsafe lifetime extension or allocator is used to make the Rust API callable.

The MMS and Ethernet crates also compile for `thumbv7em-none-eabihf` with default
features disabled; this path uses neither std nor alloc. This is compile and local
service evidence, not a complete heap-free `IedServer` or a physical MMS acceptance
run. MCU control/report integration and resource measurements remain open.

### SGCB software acceptance

The SCL setting-condition test checks both MFsg and MFnsg against the seven
ASG, ING and SPG setting templates in the pinned `server_example_setting_groups/sg_demo.cid`.
The original CID repeats the DOType identifier SPS. The full import is expected
to report that duplicate. A second import selects the seven original setting
templates and their AnalogueValue_1 dependency for the fourteen rule checks.


On Windows GNU and Linux GNU (Debian under WSL), R4.5 passed 99 local tests,
75 profiles with the pinned upstream server and 25 with the pinned upstream
client (revision `664aa00b447292afdf86330745df1b25328aa98f`). Coverage
includes association ownership, reservation expiry and takeover, private SE
discard, policy refusal, and selected array index, range and structure component.
The upstream server returns access error 10 for the explicit all-elements Read
in this profile. Reading the whole array uses a separate request.

The arena and managed C clients each withheld the complete activation reply
in upstream editions 1, 2 and 2.1. A fresh association observed ActSG change
from 2 to 1 and read the active SG value 11. The server counted one activation
and zero confirmations for each case. Separate lost-Confirm tests checked
the committed edit through a fresh association. Edition coverage here refers
to the activation cases. Physical IED acceptance remains open.

### Caller setting storage and source activation evidence

The existing owned server now delegates group validation, selection, ownership, expiry,
cancel/disconnect and activation metadata to the same `SettingGroupState` used by the caller
storage engine. The common workspace suite exercises the existing owned setting workflows.
Caller tests additionally isolate private edits by connection generation, preserve committed
values until confirmation, retain the entire edit after a late committed-capacity refusal,
refuse invalid private schemas, preserve active selection after application refusal and expire
at the original deadline. Whole typed-value startup failures return every unchanged buffer.

The authored SCL setting fixture exports two distinct grouped values, an initial active group
of two, original SG/SE names and six full SP schemas. Target installation and activation use the
original caller model. Wrong assignment cardinality and a late short process SG buffer reach
no application callback; application refusal leaves SG/ActSG/LActTm unchanged, and a valid retry
publishes them together. The exact generated setting artifact runs on the host against a
separate no-default-features MMS build and compiles for Cortex-M7 without std/alloc.
The caller setting-service tests exercise the ready typed MMS adapter, computed metadata,
private component/range Reads and Writes, explicit branch opt-in, original named-list visibility
and specification preservation, sequential command/results, generation isolation and deadline
refusal. Every short Read/reply-capacity boundary and denied batch is checked before policy or
state effects; model-capacity and application activation refusal preserve SG/ActSG/LActTm.
These tests also run with MMS default features disabled. The exact generated startup plus scoped
service handler runs on the host and compiles for Cortex-M7 without std/alloc.

This is local source/storage/model/wire evidence. The existing pinned upstream settings profiles
exercise client interoperability with a C server, not this new caller-memory server dispatcher.
Local activation-publication tests retain the original model and setting group across late
second-report projection refusal, journal tag refusal and physical application refusal, then
retry against both URCB/BRCB windows and the original journal. Routed activation exercises three
LCBs over two journals, including two producers sharing a destination; invalid routes, missing
late records and application refusal release every acquired gate without publishing model,
history or producer counters. A valid retry publishes the original committed values, ActSG,
LActTm, report windows and routed snapshots together. The typed MMS activation-strategy test verifies a real encoded ActSG request through
`CallerMmsServiceAdapter`: short reply storage and denied member permission invoke no strategy;
a full original history destination invokes no physical handler and produces the configured
Write failure. Retrying against an independently supplied history destination commits settings
and one original activation snapshot. The default MMS strategy remains model-only; explicit
routing adds no second dispatcher or model.

The separate public-API upstream client at pin `664aa00b447292afdf86330745df1b25328aa98f`
exercises the caller-memory server through real MMS/TCP in twenty-one profiles: model-only
activation, activation with history, application refusal, full original-history refusal,
selected components, three named-list scopes, five/six-field parent Read/type/commands,
concurrent owners, expiry takeover, same-ID/new-generation reconnection four mixed-data profiles and four heterogeneous-controller profiles.
The base profiles select group two, read the private structured value, reject a Boolean
replacement against its schema, write/read a complete structure, confirm, verify the old SG
remains active, then activate or check the refused ActSG and preserved original SG. Complete
structured readback checks every nested array element. The selected profile writes the private
Integer and Array through Component AlternateAccess and checks the unchanged sibling and still
active SG before confirmation/activation.

Association, domain and VMD named-list profiles request selected private values with
specification-with-result, issue a sequential four-member selection/edit/Confirm/ActSG Write,
and read selected SG/metadata through the same scope. All scopes contain same-spelling lists at
once; the second command member is respectively a scalar component, array component or complete
structure. Different expected types and retained sibling values prevent an accidental scope
fallback from passing the check. The Rust side
checks exact physical callback counts and original retained history length. The supervisor
`tests/interop/run-caller-settings-peer-test.py` verifies clean pin/build identity, compiles
only the authored public-API C fixture and checks all twenty-one PASS markers plus two executed Rust
peer tests. It then requires a separate executed runtime-cardinality group test with all four
stepwise/AA/domain/VMD markers and an explicit runtime-mode marker; the exact pass likewise
requires its own mode marker. Both use the same separately linked pinned C client. Local
singleton, heterogeneous and common-producer cases run both profiles, including reply/policy
cutpoints, selected SE/partial failures, ownership/expiry, metadata, scoped lists and foreign
model refusal. The typed ready runtime handler also exercises coordinated history refusal and
successful retry. Closed internal cardinality profiles share the original protocol engine;
legacy exact N checks remain mandatory. Runtime assignment preflight shares original model
validation and resolves names independently of decoded values, with no temporary assignment array.
Its external executable is isolated from the Rust library. This does not establish
whole-parent Write, arbitrary selected/range/branch/named combinations, lost/late reply or
full interleaving matrices, complete negative-code mappings or normative conformance.

Mixed local fixtures exercise original selected ordinary data and private SE, full-response
capacity cutpoints before any policy/mutation, both aggregate/list denials, original expanded
member indices, complete candidate snapshots, later-member denial with prior selection retained,
and ordinary-only atomic fallback under intersected limits. Unbound specialized rows remain
inaccessible through mixed or ready-fallback cached data even when raw flags and ordinary policy
would allow them. The same scoped handler executes a mixed Read and five-member ordinary/edit/
SE/Confirm/ActSG Write in the no-default-features host consumer and compiles for Cortex-M7.
Four separate C-client profiles issue six-member mixed Writes (ordinary data, select, edit,
Confirm, ActSG, invalid ordinary replacement), verify five successes and exact type-refusal for
the last member, then read original SG/ordinary/metadata together. AA/domain/VMD command lists
exist simultaneously with different typed member order. All checks retain one original model,
registry and setting core; the test application supplies the finite failure-code policy.

Heterogeneous-controller fixtures bind one original SGCB with one setting/two groups and another
with two differently typed settings/three groups to the same model. They retain independent
handlers and publication strategies, exact N=3/N=4 activation metadata, private owners/deadlines,
active selections and UTC state. Local checks cover sequential mixed activation, late device
refusal with prior commits retained, explicit retry, full Read/Write capacity cutpoints, late
Read/parent-leaf denial, schema disclosure, exact-generation teardown/expiry, scoped-name overlap,
invalid exact N, endpoint/name quotas, empty-table delegation, short routing/value workspaces and
wrong original model identity. Three retained named scopes and both aggregate policies are tested.
The native caller-plan catalog additionally copies all original SGCB bindings, complete schemas,
attribute roles and group-major initial values. Queried caller-region construction delegates to
the original model-bound typed setting seed/storage engine. Allocation-counted native fixtures
check independent heterogeneous group counts, source release, exact-generation private edits,
type rejection, confirmation without activation, expiration, late used-byte quota failure/retry,
model/output alias refusal and structural model publication invalidation before mutation.
An official-header C consumer installs, inspects, edits and confirms these tables after source
destruction. Native explicit activation also checks physical callback refusal with every model
value preserved, successful SG/ActSG/LActTm publication, original heterogeneous cardinalities
and unchanged sibling runtime state. Calls are allocation-counted. Core report/history and
routed LCB/journal fixtures run the same late-capacity/metadata/application refusals and successful
admission through both const-N and runtime-cardinality APIs. Separate cutpoints require complete
encoded-value scratch and every caller candidate before actuation. No schema objects or mutable
runtime pointers enter generated variable views; their internal immutable sources retain Sync.
The local-operation profile is separate from installed native common-IED routing. Counted C ABI
fixtures combine two heterogeneous original SGCBs with source-qualified RCBs, CO/process/static
list/discovery owners after source destruction. They exercise mixed select/edit/confirm/activate
and report/process commands, actual mixed list Define/Read and named denial, exact-generation
private reads, parent denial, short/wide-error replies, late physical refusal with prior commits
retained, foreign models and cross-family/descriptor/context aliases. Original native retained
DATA/backpressure preserves one physical activation per member and drains saved replies. The
official-header C consumer also issues an authored explicit ActSG request with optional reports
disabled. Explicit coordinated report-window publication and common LCB/journal routing have
local fixtures below; live SGCB/LCB/shared-journal publication remains open.
The twenty-one independent caller SGCB profiles
above exercise the existing Rust MMS engine, not the newly exposed local native operations.
Neither evidence establishes normative acceptance or a new device measurement.

The source generator exports a two-device SCL fixture and exact endpoint helpers; the generated
nine-member cross-controller select/edit/Confirm/ActSG consumer executes on the host and compiles
for Cortex-M7 against MMS without default features.

The additional independent C profiles perform domain-specific sequential public-API calls or
one ten-member retained named Write across two controllers and an ordinary ST input. AA/domain/VMD
command/status definitions exist simultaneously with deliberately different typed order; complete
readback checks both committed values, the Boolean parameter, ordinary input and each active/edit
metadata field. Each original handler executes once and the second strategy receives the exact
original member index. The comparison uses mapped domain-specific variables for single-variable
C calls; no VMD single-variable Write support is inferred from that public C API. Multi-controller
physical MMS, long concurrent pressure/loss/replay and normative contracts remain open.

Parent fixtures additionally exercise full Read and GetVariableAccessAttributes, selected
EditSG/CnfEdit/ActSG commands through the original core, canonical names/order and original
Unsigned widths, Boolean and UTC fields. Both optional-reservation profiles check initial and
activated UTC octets, pending edit values and reservation retirement. Local tests check every
short response/schema capacity boundary before policy calls, late leaf disclosure denial,
default metadata delegation and contradictory original parent schema refusal without breaking
scalar access. These tests run without default MMS features; the generated SCL startup includes
the parent value/type handler in host execution and Cortex-M7 compilation without std/alloc.

Two independently owned caller-buffer protocol runners serve the same original setting core
and process model in the lifecycle profiles. A second real C connection cannot read another
private SE value, select its live group, overwrite/confirm/cancel it or borrow its association
list. EOF retires unconfirmed edits, so another connection starts from the committed value.
After the original deadline, a second owner takes over while the first remains connected;
late first-owner operations are refused, and closing that first connection preserves the new
private edit. The reconnect profile reuses the numeric ID only after old teardown and advances
the generation. Old private values and AA definitions are unavailable, and an injected delayed
old-generation disconnect cannot retire the new edit. Every profile checks exact activation
counts, mapped negative-response counts and retention of domain/VMD definitions.

The fixture explicitly composes `CallerMmsErrorResponder` with two declared access classes;
the public C client observes access-denied/nonexistent errors without losing the live
association. A separate local test checks correlated private-Read denial and every too-short
negative-envelope boundary before a prospective edit selection, with unchanged output/core
and zero admission callbacks. It also runs without default MMS features. These checks validate
the specified mapping/composition, not all normative service-error contracts or automatic
transport/service teardown.

Broader independent server-peer acceptance, automatic source engineering footprints,
broader parent/mixed service composition and physical IED acceptance remain open.

### STM32F746 caller-memory Ethernet evidence

A 10-second passive capture of the fixed-width lab stream validated 1,000 SV
frames and 10 GOOSE frames. The host independently checked all four signed
channel words and their raw32 Quality words from each SV frame. The measured
SV rate was 99.996 Hz, with no counter gaps, invalid frames or repeated or
regressing capture timestamps. This run covered the single-ASDU lab profile.

The optional two-ASDU SRAM image passed a separate 10-second passive capture:
500 frames at 49.998 frames/s (1,000 ASDUs), no counter gaps or invalid frames,
and no repeated or regressing capture timestamps. Both ASDUs were checked for
channel values, raw32 Quality and the expected ConfRev. The loader wrote 32,772
initialized bytes to SRAM. After reset, the existing Flash application again
published single-ASDU SV at 99.997 frames/s (400 frames with no gaps).

An eight-ASDU SRAM run using DWT-based publication deadlines passed a passive
capture of 100 frames (800 ASDUs). The host measured 12.499 frames/s with
intervals from 79.950 to 80.051 ms and no invalid frames, counter gaps or
timestamp regressions. The STM32 returned to its original Flash application
after reset. This run used the synthetic 100 samples/s lab stream.

A six-second TIM2/DWT run with the synthetic rate set to 12,800 samples/s
and eight ASDUs per frame received 9,600 frames (76,800 ASDUs) at 1,599.942
frames/s without count gaps or invalid frames. Host timestamp intervals
had a 625 µs median and 635 µs p95. Six equal host timestamps and a
3.823 ms maximum host interval leave host timestamp acceptance open.

A bidirectional repeat at the same rate moved RTT formatting out of its
interrupt-masked write path. Over 19,200 DWT DMA-admission intervals the
mean was 625.000 µs, with 612.083–639.146 µs extrema, no missed deadlines
and no TX retries. The host decoded 15,998 SV frames without gaps, and
the board received 96 host GOOSE/SV pairs. Host capture still reported
four equal timestamps. This is a synthetic lab measurement of DMA admission,
with no wire timestamp or loaded MMS timing claim.

The same synthetic bidirectional harness also passed three six-second captures
with a ±50 µs DWT interval budget:

| Samples/s | ASDU/frame | Captured frames | DWT intervals | DWT min–max (µs) |
| ---: | ---: | ---: | ---: | ---: |
| 4,000 | 1 | 23,995 | 32,000 | 241.083–258.302 |
| 4,800 | 2 | 14,396 | 19,200 | 410.208–423.094 |
| 14,400 | 6 | 14,400 | 16,800 | 394.375–433.833 |

All three runs had zero invalid frames, counter gaps, board deadline misses
and TX retries. Host timestamps still included equal timestamps. The board
returned to its original Flash application after each run.

The basic SRAM IED at 216 MHz with instruction cache enabled also passed
the 12,800 samples/s, eight-ASDU profile during continuous MMS Read and
directory requests from the pinned C client. The client completed 2,287
requests (71 directory queries, 142.89 requests/s) in 16 seconds. The
overlapping eight-second capture decoded 12,798 frames without gaps.
Over 14,438 board DMA-admission intervals the mean was 625.000 µs,
with 618.167–632.625 µs extrema and no missed deadlines or TX retries.
This run covers read-only MMS load on the basic IED.

The remaining rates passed the same read-only workload with six-second
Ethernet captures and the ±50 µs DMA-admission interval budget:

| Samples/s | ASDU/frame | Captured frames | MMS requests (directory queries) | DWT min–max (µs) |
| ---: | ---: | ---: | ---: | ---: |
| 4,000 | 1 | 23,999 | 2,842 (88) | 245.083–254.088 |
| 4,800 | 2 | 14,397 | 2,539 (79) | 412.690–421.431 |
| 14,400 | 6 | 14,399 | 1,949 (60) | 412.597–421.787 |

All captures had zero counter gaps and invalid frames. The board recorded
no missed deadlines or transmission retries.

The full Flash IED passed a 16-second mixed MMS workload at 12,800 samples/s
with eight ASDUs per frame. The pinned client completed 3,321 requests,
including 104 writes, 208 setting reads, 208 schema reads, 26 BRCB reads
and 25 populated ReadJournal queries. The overlapping capture decoded
12,798 frames with no gaps. DWT measured 619.912–628.796 µs across
14,416 DMA-admission intervals with no missed deadlines or retries.
The original 1 MiB Flash bank was verified against a complete backup
before the run and read back byte-for-byte after restoration. The restored
application resumed GOOSE and single-ASDU SV publication.

Three additional full Flash IED images passed the same mixed workload
with six-second overlapping Ethernet captures:

| Samples/s | ASDU/frame | Captured frames | MMS requests | Writes / BRCB / ReadJournal | DWT min–max (µs) |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 4,000 | 1 | 23,994 | 3,594 | 112 / 28 / 28 | 239.875–262.639 |
| 4,800 | 2 | 14,396 | 3,526 | 110 / 28 / 27 | 399.810–432.866 |
| 14,400 | 6 | 14,396 | 3,301 | 103 / 26 / 25 | 401.894–432.218 |

The ±50 µs DWT gate passed for each image, with zero counter gaps,
invalid frames, missed deadlines or TX retries. Host capture timestamps
remain separate evidence from the board's DMA-admission measurements.

`check-link.py --list-timestamp-sources` queried the Realtek PCIe 2.5GbE
lab interface through Npcap. It reported `host`,
`host_hiprec_unsynced` and `host_lowprec` only. The host capture can
verify frame contents, counts and average rate. The available sources
do not provide independent hardware ingress timestamps for wire jitter.
See the [Npcap timestamp source contract](https://npcap.com/guide/wpcap/pcap-tstamp.html).

A separate five-second passive capture at 99.996 frames/s used
`--print-sv-sample` to extract the payload at `smpCnt=0`. The server's
`stm32_quality_test_bit` test took its first channel from
`OPENIEC61850_STM32_SV_SAMPLE_HEX`. The raw32 projection preserved
`00000800`; the explicit positions mapping produced MMS BitString(13)
with octets `0010` and three unused bits. The MSB mapping refused the
captured word and accepted the corresponding `00100000` test word.

The independent STM32F746 Discovery consumer uses the original no-heap Ethernet,
smoltcp and MMS engines. Its authored SCL generates 26 process rows, one control,
one static dataset, one URCB, one BRCB, one LCB/journal and one two-group setting control.
The base `ied` RAM profile exposes model discovery/schema/Read/Write/Identify/Status;
only its engineered SP test setting permits ordinary peer Write. CO and the other
live service families are installed by the extended Flash profile, not by exposing
raw writable command/configuration rows.

The `ied-control`/`ied-services` profile composes original CO/SGCB/RCB/LCB/ordinary
services with protected discovery through `with_ied_discovery`. It polls report
change/GI/integrity work, original outbox admission, private setting expiry and
integrity logging. A trusted button transaction stages the original model, URCB
window and enabled journal together. History stops at eight retained slots without
eviction; logging remains device-owned across connection loss. Virtual control and
integer-setting activation do not claim physical GPIO/protection behavior.

The allocator-free target consumer executes the actual board SCL, admission policy
and service/event functions on the host and compiles them for Cortex-M7. Its TCP
fixture drops one packet and runs reservation/enable/GI, LCB enable, private setting
selection/edit/confirmation/activation, five-family Read, CO/feedback, ReadJournal,
large variable discovery and static dataset attributes. Received reports require
sequence continuity and distinct change, GI and integrity reason bits. Separate
checks cover exact journal integrity deadline, full-history stop without record loss,
selection expiry/refusal and exact-owner control disconnect. The shared five-family
consumer also performs a mixed Write: four original operations succeed, and a late
readonly ordinary member fails without undoing prior actuation/activation.

The startup supervisor reads Cargo JSON artifact identities for both host and ARM;
it does not choose stale feature variants by modification time. Generated startup
returns original buffers on refusal; its large error value is explicitly allowed
instead of introducing heap storage to appease a lint.

Physical `run-stm32-ied-test.py explicit-board-IPv4` verifies a clean upstream
pin/build and independently links its authored public-API C client. Two connection
lifecycles verify discovery, button Read, setting Write/readback, readonly denial,
restoration and Conclude. The C client checks required names rather than freezing
an extensible catalog count. Pin: `664aa00b447292afdf86330745df1b25328aa98f`.
GPL implementation is not embedded in the Rust library or device image.

The enlarged catalog exposed an inconsistent device buffer profile: a 589-byte MMS
reply produced a 604-byte presentation payload, exceeding the give-tokens session's
400-byte SSDU bound. Retrying that retained reply could not succeed. The corrected
profile uses 1536-byte TSDU/SSDU and frame-queue bounds around its advertised 1024-byte
MMS PDU. The host regression requires a complete directory reply above 512 bytes;
the independent physical C cycles pass with the corrected RAM image.

The concurrent finite GOOSE/SV check decoded five GOOSE and 477 SV packets with no
decode errors or counter gaps. Original MCU RX counters rose by 44 GOOSE and 44 SV,
with no new error or TX-retry counts. The existing link-local PC subnet was retained.
This is bounded physical evidence, not timing calibration, long-run/link-recovery,
cache-enabled DMA acceptance or independent normative conformance.

The RAM layout separates executable SRAM, DMA SRAM and DTCM CPU data/stack; linker
and offline ELF gates fence startup copy/zeroing, loads, vectors and overlap. The
checked size-optimized RAM image has 241,848 initialized bytes (including 12,704 DMA bytes), 1,208
BSS bytes and additional stack/automatic storage. Its host ELF is 4,403,476 bytes.
The shared caller-stack region is 18,688 bytes; other arrays, DMA and stack are
additional. Capacities are not measured peak usage. Flash programming is zero.

The extended `ied-flash` image, built with Cargo profile `release-ied`, contains
606,052 initialized Flash bytes in a 606,056-byte image span, 13,884 SRAM BSS bytes
and additional stack/automatic storage; its 9,899,896-byte ELF retains debug information. The probed MCU has 1 MiB
Flash. Programming and initialized-payload readback are checked against the final ELF;
the original full-bank backup is retained. Bytes beyond the touched 768 KiB sector
range remain unchanged in the earlier startup baseline. Its three resets after poisoning all SRAM/DTCM require successful
independent MMS service cycles and distinct hardware-RNG BRCB boot namespaces.
This proves startup without debugger-initialized RAM; physical power removal remains open.

The pinned upstream high-level client accepts physical CO select/operate/feedback,
SGCB edit/confirm/activate/read, URCB GI/integrity/sequence, LCB query/value and release.
The separate BRCB check accepts the complete 15-field parent, reservation, purge,
enabled connection loss, offline capture, unknown EntryID refusal, exclusive valid
EntryID replay on reconnect and release. Original report values/times are retained in
eight caller-supplied slots; reboot loses history. Boot namespaces reduce accidental
old-ID reuse and are neither persistent storage nor authentication. The lab uses
remote IPv4 as an explicit principal, not a secure peer identity.

The physical performance profile uses the board's HSE25 source, 216 MHz CPU,
instruction cache enabled and data cache disabled. LAN8742A is initialized through
MDIO/MDC and negotiated speed is applied before DMA transmission. Hardware references
are [ST UM1907](https://www.st.com/resource/en/user_manual/um1907-discovery-kit-for-stm32f7-series-with-stm32f746ng-mcu-stmicroelectronics.pdf)
and [AN4839](https://www.st.com/resource/en/application_note/an4839-level-1-cache-on-stm32f7-series-and-stm32h7-series-stmicroelectronics.pdf).
These hardware sources do not establish IEC normative acceptance.

The detailed timings and full-bank/startup observations below describe the prior
591,392-byte payload baseline. They are not new measurements of the current
qualified local-capture image. Its programming verifies all 606,052 initialized
bytes, preserving a full-bank backup before erase; physical service and BRCB
offline/reconnect peers pass against its actual installed BR runtime.

The host capture assumption was independently falsified: successive SV counters
40/41 receive the identical Npcap timestamp `1792878960226809000` ns at sample
56,206, with no preceding counter gap. This occurs with moderation, EEE and Green
Ethernet disabled. Those settings reduce batching but cannot guarantee a suitable
capture clock. Npcap's [timestamp contract](https://npcap.com/guide/wpcap/pcap-tstamp.html)
explicitly permits host delivery delay and non-monotonic ordering. This is not an
SV `refrTm` or MMS time-field error; the synthetic SV profile has no reference-time field.

Device-timing acceptance therefore observes successful SV DMA admission with the
original Cortex-M DWT counter, independent of SysTick/Windows. It retains count,
64-bit accumulated cycles, min/max and the count within 10.5 ms; every observed
maximum must stay within 15 ms and the mean within 99.5–100.5 Hz. Complete MCU
observations and raw sample continuity remain required. Original host timestamps,
including equal/regressing pairs and signed intervals, are reported separately
without normalization or deletion. Missing hardware evidence refuses acceptance;
the default standalone host-timing mode still refuses invalid host clocks. These
are producer/DMA-admission measurements, not MAC/PHY timestamps or calibrated wire
jitter. The final ELF SHA-256 is
`9cc3ad042ea0297db332bcce39e26b54b0bf3820605480813794260966eb1cd7`.

The device loop services its original input/report/log/history producers during
orderly Conclude drain as well as listen, active and abort phases. Suspending them
in that bounded transport-only drain lost periodic BRCB opportunities even though
SV and the individual replay peers passed. The one-second BR profile retains its
total-progress requirement and additionally rejects a progress gap over 2.1 seconds;
no reservation, local buffering or source clock is fabricated for the closing owner.

The final image passes the complete 600-second load/recovery acceptance: 132,725
mixed MMS requests (8,296 schema queries), 75-second same-association idle, eleven
TCP fault/reset cases and six BRCB replay/overflow checks. Capture receives 59,998
contiguous SV frames at 99.997 Hz; host p95/max intervals are 10.012/11.401 ms and
that run has no host clock anomaly. The same evidence passes both the original
host-jitter bounds and the mandatory DWT producer bounds. DWT measures 60,053
intervals at 100.000 Hz with maximum 10.031944 ms; 612 new local BR records have
zero refusals and a maximum observed progress gap of 1,012 ms. MCU missed periods,
lateness, publication retries, decode errors and raw counter gaps are zero.
Observed painted stack is 88,964 bytes, not a worst-case bound. Final evidence is
in `target/sv-final-full-soak.log` and the paired raw/RTT logs; original Flash backups
are retained. This bounded result does not close calibrated MAC/PHY timing,
physical power removal, cable/switch recovery or multi-day endurance gates.

The shared MMS writer avoids repeated nested length-only subtree traversal; virtual
preflight still mirrors emission and projection-work quotas. Regressions check deep
traversal bounds, independent wire vectors, long lengths, exact output capacities
and late quota/error atomicity. Ordinary Reads check original model identity without
revalidating unrelated CO/SG contracts; owned requests and all Writes retain full
validation. Timer SV uses the original codec and shared periodic deadlines with one
DMA owner, short interrupt-masked frame copies and no protocol/model callbacks under
the lock. It continues during long foreground service execution.

The 128-Read C benchmark reports API mean 3.046 ms, p50 3.030 ms, p95 3.081 ms,
maximum 4.757 ms and 328.27/s. Npcap pairs 132 Reads including setup, with mean
request-to-first-response 3.013 ms, zero capture drops and one TCP payload per reply.
Seven schema profiles pass root/child-type validation through the independent public
C API. CO-parent p50/mean/max are 13.165/15.574/26.569 ms; the same-board original
median was 171.876 ms. No cross-request schema or permission cache is introduced.
The MCU service-6 dispatch maximum during the soak is 2,734,571 cycles (12.66 ms).

A 600-second continuous physical capture spans two long mixed MMS associations
(120 s / 35,652 requests; 343 s / 102,146 requests), a 75-second idle association,
eleven silent/incomplete/malformed/reset TCP cases, five BRCB loss/replay cycles
and offline BRCB eviction/recovery. The idle association accepts a subsequent Read
without reconnect. Mixed work totals 137,798 calls: 4,306 Writes, 8,612 SGCB Reads,
2,153 directories, 1,077 BRCB parents, 1,076 populated journal queries, 8,613 schema
queries and 111,961 ordinary Reads. Mixed API rates are 297.08/297.80 per second,
means 3.366/3.358 ms, p95 5.803/5.800 ms; the largest call is 30.503 ms.

Capture decodes 59,998 SV frames at 99.996 Hz; interval min/p95/max are
8.559/10.014/11.436 ms. Counter gaps, additional MCU missed periods, publication
retries and decode errors are zero; 5,949 injected frames of each type are received.
The timing window includes deliberate connection faults, not just successful MMS
exchanges. A declared p95/max bound of 10.5/15 ms and complete observation coverage
are enforced by the soak harness; these are lab acceptance bounds, not IEC limits.
Silent/partial protocol peers are reclaimed in 7.032 s and malformed length in
2.031 s, including drain and host/connect scheduling. Healthy sessions have no
60-second forced lifetime. Keepalive uses the original smoltcp TCP engine;
separate host tests drop every Ethernet frame, verify timeout and reuse the same
socket/buffers. Physical cable/switch outage and speed renegotiation are not inferred
from these tests.

The pinned C history peer also receives an interrupted segment prefix, reconnects
and accepts all complete original reports from subsequence zero (13 callbacks).
Local tests interrupt after either partial segment, reject old-generation/evicted
receipts and check overflow restart during delivery. The physical overflow profile
keeps capture active for eleven seconds while disconnected, refuses the now-evicted
EntryID and deliberately selects oldest; the independent C report carries overflow.
EntryID/TimeofEntry publish only complete locally admitted logical checkpoints;
local transport admission does not establish remote consumption or durable history.

Observed soak IP poll windows have weighted mean 1,723 cycles (7.98 microseconds)
and maximum 21,431 cycles (99.22 microseconds). Painted stack reaches 89,044 bytes,
including a 1 KiB guard and timer frames, unchanged in the final 100 observation
windows. The erased-gap-filled 591,400-byte exported BIN matches physical readback
byte for byte; initialized ELF load payload is 591,392 bytes.
Neither an average nor a watermark proves a worst-case bound. Full engineering,
calibrated timing, multi-day endurance, D-cache/MPU coherence and normative/edition coverage
remain open. See the example for full measurement scope and reproducible commands.

### Native local coordinated SGCB publication

Allocator-counted native fixtures exercise the actual SCL-installed SGCB with two original
RCBs and, separately, two LCBs and independent retained journals. Physical refusal, a late
journal identity refusal, a late report comparison-buffer limit, complete-assignment quota,
duplicate owners and callback/model overlap preserve retained participants. Retry commits
SG/ActSG/LActTm, the active group, report windows and both journal/counter pairs through the
existing publication engine. Journal records cover every activation assignment, including
ActSG and LActTm; trigger selection does not shorten that record.

The authored C caller-plan consumer calls the generated-header API and observes the original
pending RCB, requiring `settings_publication=1`. These are local transaction/ABI checks;
they do not establish automatic publication in the common native MMS router, retained-history
LCB rebind, device delivery, cross-platform acceptance or normative conformance. Shared-journal
catalog publication uses the existing explicit catalog admission profile; broader independent
acceptance of this SGCB composition remains open.

The safe Rust RCB group also lends its original service runtimes through `event_targets`.
The SGCB fixture exercises original MMS Read, the scoped URCB/BRCB loan and activation,
then original MMS disable/Read on those same services. Late comparison-buffer failure and
physical refusal allow retry; original class-specific disable clears only the URCB window.
Short/excess staging, foreign association/generation/time and a late endpoint-context mismatch
refuse the complete loan. Dropping a partial iterator releases its unused borrowers. An empty
table lends nothing. A compile-fail example rejects simultaneous service use during the loan.
These are scoped ownership/transaction checks, not automatic per-member native MMS publication.

Exclusive LCB services likewise lend the same original controls/journals. The SGCB fixture
combines two of these services, two report windows and both independent histories; it checks
late full-journal/report-buffer and physical refusals, successful retry, exact SG/ActSG/LActTm
record values and original MMS/authorized ReadJournal after publication and disable. A disabled
full journal does not block the other producer. Capability, complete staging/record cardinality,
association/generation/time, ID/time metadata, partial iterator and empty-group checks refuse
before retained changes. A low-level append violating declared time width blocks subsequent
MMS disclosure without altering history; explicit metadata correction restores service.
The exclusive profile revalidates current bindings/history; legacy immutable service construction
and its existing catalog path remain unchanged. A compile-fail example checks the exclusive
journal loan. Native common-router LCB/journal publication, routed publication handoff from shared catalogs, managed native
history rebind and independent/device/normative acceptance remain open.

The Rust common IED/discovery coordinator is checked with sixteen explicit/named mixed-Write
combinations over actual original service owners. LCB disable precedes ActSG, publication sees
that current disabled state, and later LCB/RCB commands resume those same services. Report
windows, active-group readback, per-journal records and physical calls are checked. Short reply
space causes no coordination or earlier mutation. Physical/member/setup and default-strategy
refusals preserve that activation; prior/later members retain their sequential semantics.
Skipping a dispatch, swallowing its actual error or returning a false post-commit error cannot
falsify the original indexed outcome. Exact-N custom opt-in retains its original cardinality
checks. A compile-fail example prevents consuming one member twice. This does not independently
accept all heterogeneous/parent/resource interleavings or accept the native C coordinated report profile independently.

### Native IED establishment stop evidence

The pinned high-level C client in `run-stm32-services-test.py` independently accepts
the actual generated STM32 model and original allocator-free service handlers on host
TCP: whole URCB, canonical CO discovery/select/operate/feedback, SGCB edits/activation,
URCB GI/change/integrity/sequence, LCB journal Boolean values and orderly release.
Five focused parent-read regressions cover complete-reply preflight, default parent
denial, nested permissions, original named-list indices and parent-Write refusal.
The device journal uses an explicit context-tagged profile at storage, dispatch and
response-validation boundaries. `probe-journal-wire.py` observes a separate upstream
server's populated journal through public APIs; no implementation source is imported.
These host checks establish bounded interoperability, not normative tagging acceptance.
The separate physical Flash/BRCB evidence above extends device coverage; persistent
history, physical power-cycle and normative acceptance remain separate gates.

The FFI establishment suite checks a real loopback peer that accepts TCP and receives protocol
bytes but sends no response. A separate thread requests only the native token; connection exits
with CANCELLED before its original deadline and releases the socket without publishing a handle.
Other real-socket cases distinguish deadline RESOURCE_LIMIT from peer-close/connection-refused
OPERATION_FAILED, and retry a cancelled attempt with a fresh token against the shared owned
MMS server. Pre-cancel opens no socket. Controlled shared-connector handoff tests cancel or expire
an already started TCP attempt before stream handoff, without depending on external blackhole
addresses or OS retransmission timing. This is a structural cut-point test, not an arbitrary
network impairment campaign.

Callback transport tests cover cancellation before transfer I/O, cancellation during a callback,
association timeout, argument rejection and exactly-once destruction. Polling association tests
retain error kinds 4/5, deliver one operation=1 completion with CANCELLED/RESOURCE_LIMIT and
publish no handle on pre-cancelled startup. Nested Connect/Connection/Framing stop errors retain
their original cause. Existing established-service status/detail semantics are preserved.
These are local lifecycle/status/ownership checks; broader cross-platform/resource/fuzz and
network impairment matrices remain open.

### Native common IED settings/report publication

The additive `arena_server_ied_handle_settings_reports` and retained-DATA counterpart reuse
the original ready common IED engine, source-qualified SGCB/RCB services and admitted activation
transaction. Each original setting endpoint has its own ordered report event staging table;
complete source-specific assignments and RCB references are not inferred from request order.
Counted local FFI fixtures check two heterogeneous sources, original URCB/BRCB pending windows,
continuation of mixed MMS members, short reply before activation, late-buffer and physical
refusal with successful retry, complete mutable/descriptor/callback overlap and report ordering.
A malformed last selection checks cleanup after partial staging preparation. The official-header
C consumer checks queried scratch lifecycle, refuses publication without installed RCBs and
performs a positive source-qualified URCB/BRCB activation after source release. Its exact
MMS success bytes and original pending windows require `settings_ied_publication=1`.
The counted native retained-DATA fixture checks successful publication, physical refusal and
late-buffer refusal with blocked transmission. Repeated dispatch invokes no additional physical
callbacks and preserves original windows. The mixed response keeps each member's actual outcome
and can drain after all IED/publication owners are retired and freed; no further request is sent
to retired owners. These checks do not independently accept the combined pinned-peer profile,
shared-journal/catalog/native LCB installation, device behavior or normative requirements.
The complete upstream matrix remains a separate verification gate.

### Explicit common native LCB/catalog/journal installation

The common IED logs profile uses the original scoped LCB/catalog frame and the original common
Rust IED/discovery engine with original CO/SGCB/RCB/model owners. Plain and catalog workspace
queries explicitly bound the additional union of IED/server/request/response/settings/report
owners. No large temporary array is added to the dispatch stack. Original callback/generation,
mutable/nested-span, short reply and resource admission remain ahead of command mutation.
Counted fixtures exercise two LCBs/journals, mixed family Read/Write, late aliases, exact trusted
generation, insufficient foreign capacity, independent ReadJournal denial and complete IED PDU
limits. Two catalogs share one original journal and preserve their actual selected LogRef across
service loans. A retained native DATA fixture checks full server-alias preflight, blocked output,
no replay and delivery after all IED/LCB owners are retired and freed. The official-header C
consumer independently checks a tracked source LCB and its exact IntgPd MMS response after
source release, requiring `ied_logs=1`. Source receipts are checked separately by the caller.
This evidence does not establish automatic receipt attachment/refresh, live SGCB/process event
publication through shared-catalog owners, managed retained-history rebind, journal catalog-wide
discovery or independent pinned-peer/device/normative acceptance of the combined profile.

### Scoped original log service sources

The original common IED/ready discovery engine accepts a scoped log-service source. Concrete
legacy groups/coordinators use adapters to that same engine. Each source closure lends original
LCB/catalog services only for its operation; readonly journal views end before the admitted
SGCB transaction borrows shared history exclusively. Original pure-family batches, complete
response/context/aggregate/member checks and actual operation outcomes remain authoritative.
Owner-classification setup failures propagate before commands instead of becoming ordinary
cache fallback. A compile-fail example prevents returning the temporary group view.
Safe Rust fixtures exercise 24 explicit/named combinations with two LCBs, one shared journal,
original SGCB/URCB/BRCB owners, current disable/enable state and fresh NewEntr after publication.
They cover one/two-record commit, shared history capacity refusal before physical action,
physical/policy/setup and strategy refusal, skipped token, swallowed failure, false post-commit
failure and a factory error after an actual scoped operation.
The existing native common-IED logs and retained-DATA profiles install the same scoped-source
engine. Owner admission precedes the sole common-model loan; each source operation protects
that region without reconstructing a model reference, and drops all original log/catalog/history
views on return. Allocation-counted native fixtures repeatedly switch the same catalog twice
within one mixed Write, interleave original SGCB activation, retain different selections for two
producers, and verify actual subsequent LogRef/IntgPd values and physical callback counts.
Existing alias/generation/quota/backpressure and source-release C fixtures remain required;
existing C signatures remain unchanged. The explicit combined publication profile below adds
separate entry points and a source-table descriptor. Managed shared-catalog retained-history
refresh, new pinned-peer acceptance, device timing and normative acceptance remain separate.

### Explicit native SGCB shared-history publication

The combined native C profile installs per-SGCB report/log event and record plans into the original
common IED/scoped-source engine. All source rows and catalog choices are admitted before commands;
source identity/order and independent read policy cannot be replaced. At each original setting
member, current catalog destinations and actual RCB services are lent to the original routed-log
transaction. All temporary history/control/target views are retired before later MMS operations.

Allocation-counted native tests cover ten direct scenarios: two heterogeneous SGCBs, URCB/BRCB,
two producers sharing one history, full one/two-record admission refusal, earlier-member commit,
physical refusal, late report/log buffers and successful retry on the same owners, whole short
reply, no-report operation, already switched catalogs, and a catalog switch between SGCB members.
They check exact member outcomes, actual physical counts, pending windows, retained record counts
in both destinations and subsequent NewEntr. Eight malformed whole profiles exercise late source
owner/table/record/event/catalog/read-policy refusals before commands. Three retained-DATA modes
save actual success/refusal replies under blocked output, prohibit replay and free every original
IED/log/publication owner before draining the saved bytes. A C11 consumer executes positive combined
SGCB publication on original source-qualified URCB/BRCBs after SCL source release, verifies exact
MMS success bytes and one retained journal record, and requires `settings_ied_logs_publication=1`.
Publication is inside the existing report buffer window; serving a due window remains an explicit
runner operation. This is local native API/transport evidence. No new pinned-peer, hardware timing,
managed retained-history rebind or normative acceptance follows from these checks.

### Managed native LCB source rebinding

The original producer engineering transaction admits optional prepared source evidence before
its sole fallible commit. On success, after original owner loans end, it publishes fresh caller
checkpoints and rotates the original control/service/catalog markers. Old receipts are not repaired;
they become stale. The source plan must match actual complete model schemas, the final definition,
selected catalog and original fixed LCB identity. Journal receipts/records retain their old origins.

A counted native fixture uses two original tracked LCBs and one populated original journal. Both
create and replace scenarios change a one-member definition to two actual typed members. Twelve
late/source/namespace/extent/definition/profile refusals and a deadline-overflow refusal preserve
identity outputs, old checkpoints and every journal byte; valid retry publishes both receipts,
retains actual counters/history and stales both old receipts. New receipts require the new exact
graph origin, survive source/graph release and reject attempts to renew from stale original receipts.
The public-header C consumer also stages and commits original owners, verifies old/new receipt
validity, unchanged selected definition identity and updated IntgPd, then releases the replacement
source and checks/retire its receipt. It requires `scl_log_rebind=1`.

A counted public-API fixture reserves capacity two at tracked installation, then grows one
source-qualified LCB from a populated old journal to selected position one in a two-store
catalog. It checks late journal-source refusal and unchanged old owners/identity outputs,
new exact graph provenance, guarded DATA readback through the full catalog, and rejection of
checkpoint aliases even in the inactive choice. Shrink refuses to abandon the populated old
store; explicit administrative removal permits retry. The new receipt captures count one/
selection zero and stales the preceding receipt without relabelling either journal origin.
These are local fixed-model Rust/C-boundary resource/lifecycle observations. They do
not independently accept structural-model publication,
external producer/transport/driver quiescence, automatic service-table receipt attachment, device
behavior, a new pinned-peer profile or normative requirements.

### Caller-memory retained journal recovery

Caller-memory retained journal recovery uses the same source-history evaluator as owned recovery.
Local allocation-counted wire fixtures cover original-owner handoff, unchanged quotas/deadline,
repeated association replacement, wrong-binding refusal, sparse missing-anchor uncertainty,
latched dense-history loss, transport reset/clean EOF and evidence withdrawal after I/O/final-page acceptance. Complete
pages remain staged until explicit fresh-evidence publication; a complete staged result can
survive another handoff without a new wire request. These are library regression checks, not
IEC conformance evidence or independent acceptance of any authenticated production source.
Association markers identify local owners; the external adapter must establish real source and
association provenance. Device/RTOS acceptance and broader source/query profiles remain open.

Allocation-counted dense caller fixtures additionally exercise an original-association anchor,
phase-receipt consumption with equal clock ticks, fragmented staged transport, two-record counted
endpoint admission with old-anchor eviction, capacity repair using the same pending ID/receipt,
aggregate-budget refusal, wrong endpoint, unsupported density, skipped positions/history rotation,
stale metadata and empty-tail uncertainty. Explicit advancement of already accepted pages and
advancement after association handoff preserve the anchor's protected accepted-entry count, original
lower cursor/count/deadline and request allowance. Completed results survive another association
without another ReadJournal. Injected EOF/reset/deadline/cancellation/clock regression retain
original cleanup ownership and expose no complete result. These checks share the existing pure
history evaluator; they do not independently accept any source's density/authentication contract.

### Typed original-association LCB client

The Rust caller session and native arena use one shared `CallerLcbLifecycle` and typed LG
attribute vocabulary. Project-authored fixtures exercise actual fragmented associations,
explicit inspection/disable/configure/enable/readback, optional unsupported/access distinctions,
late malformed fields and wrong-ID retention, short caller output retry, partial ACK,
source loss, deadline/cancellation/clock/transport stops and no post-abandon transmission.
Native calls are allocation-counted after caller storage construction. The LCB scalar profile
uses the shared BinaryTime width/milliseconds-of-day validator, including last-millisecond
and one-day-overflow cases for both four- and six-octet metadata.

`run-lcb-peer-test.py` separately builds the original public-API upstream fixture at
`664aa00b447292afdf86330745df1b25328aa98f` and an official-header native caller linked only
to our DLL. The supervisor requires 91 cases: four legacy, eleven caller Rust, eleven caller C,
eleven managed C and eighteen each for owned polling, blocking and Future clients.
The typed scenarios cover configuration, initial enable/explicit disable, core/optional read
permissions, partial four-member ACK, an empty journal, continuous-source loss, cancellation
before transmission and after peer response, unchanged deadline and actual lost Write ACK.
Owned clients additionally exercise explicit cancellation tokens and source invalidation inside
receive; evidence is checked again before typed ACK/readback publication. Detached owned
snapshots survive transport shutdown. A complete nonmutating access refusal recovers the same
Ready connection, proven by Identify and orderly close; mutation/unknown/typed-stop failures
close before source release. Future drop and cancellation remove timer registrations.

The managed C client owns one aligned allocation containing the same original arena state,
slots and protocol buffers. Creation alone allocates; counted startup polling, alias refusals,
cancellation and destruction do not allocate. Invalid configuration preserves the previous
output handle; managed operations/destruction reject initialized caller-owned arenas without
freeing them. Overlapping outputs are refused before callbacks, and destruction invokes no
IO callback. The official-header native fixture is separately compiled for caller and managed
memory. All eleven lifecycle/error/stop cases run through both; successful managed cases also
perform a scalar Read, SP Write and changed ST Read on the same original connection.
`client_create_with_layout` also accepts queried fixed service workspace and retains its exact
allocation alignment. Counted tests reject undersized, zero/non-power-of-two alignment and
overflowed layouts without allocating or changing the output pointer. A fragmented connected
fixture uses 64-byte alignment, completes URCB and BRCB configuration/GI/unsubscribe,
then CO Operate/ACK on the same client without operation allocations. The matching managed
regression also attaches an LCB before CO preparation/discovery: both entries refuse without
I/O, original LCB progress/ID admission stays unchanged, and explicit LCB Read/Finish/end
allows subsequent CO admission on that same connection. The exclusion is implemented in the
common arena service and applies equally to both memory owners. The matching managed
SGCB C consumer passes nineteen independent pinned-server modes, including aggregate six-root
snapshots/selected values, commit/discard, partial refusal, expiry/takeover, source loss and
lost confirmation/release ACK. Those tests use the same public header and source as the
caller-memory consumer and reserve fixed snapshot workspace at creation.
In the aggregate-confirm profile, both C consumers capture six SG/SE root schemas at
generation 7 and refresh all six at generation 8 on the same association. Rejected
generation and roster changes preserve the published count. The refresh resets the retained
byte count, rejects a competing refresh during the first request, and keeps selection and
Confirm unavailable until the sixth response. The consumer then stages and confirms values
using the refreshed schemas.
The backend socket remains outside library ownership. Automatic multi-RCB discovery/engineering,
unknown pre-metadata backlog retention, broader CO/RCB peer/edition/interleaving acceptance,
higher-level model conveniences, wider managed file/list acceptance, allocator-failure
injection and full platform/package/alias/lifetime matrices remain open.
The peer counts exact LCB accesses: complete baseline 36 Reads/6 Writes, initially enabled
45/7, core refusal 9/0 with one denial, optional refusal 36/6 with four denials, partial ACK
9/4 with one denial, pre-transmit stops 9/0, and lost ACK/post-send cancellation 9/4. These
counts guard against skipped stages, hidden retry or writes after source/stop invalidation.

`run-managed-services-peer-test.py` builds an authored native client against our DLL and a
separate public-API fixture against the same clean pinned peer. Its 34 profiles cover all
four control models, both SBO Cancel cases, two enhanced negative completions and URCB/BRCB
success/IntgPd Write refusal/ConfRev metadata Read refusal. Schemas come from actual online
CO discovery. A disposable independent public-client probe confirms the declared normal-SBO
token `PeerLD0/CSWI1$CO$Pos`; this is peer evidence, not a universal token spelling, and it never
preselects the acceptance client's object. Every command retains ctlNum 42, orCat 3, origin
`operator`, Test=false and explicit Check bits. Peer callbacks verify those values and exactly
one operation attempt; Cancel cases perform no actuation. Enhanced negative completion is
Complete with termination=2/error=1/addCause=8, distinct from a protocol failure or positive
result. Final status Read confirms failed/cancelled commands did not change the output.

Each successful RCB case captures exact RptID/DatSet/ConfRev/member count, receives one GI
report with the expected value/reason, then disables/releases and passively reads eight
fields through `client_read_rcb` on the same original connection. Initial RptID and IntgPd
differ from the intended values. Peer accounting is exact: successful URCB/BRCB 13/12 Reads
and 11 Writes; IntgPd refusal 2/1 Reads and 7 Writes; metadata refusal 5/4 Reads and 8 Writes,
each refusal with one policy denial. Negative/abandoned workflows do not claim remote rollback.
The read API uses the shared class-qualified RP/BR builder; ordinary FC parsing continues
to reject RP/BR. Counted local tests reject invalid/wrong-class selectors, aliased names and
active service overlap before queueing, then accept the original ID and copy its scalar.

Six managed report cases cover URCB/BRCB retained delivery, irreversible source revocation
and replacement of the RCB with identical public epoch/model/metadata. The replacement test
does not inspect the old report until the new metadata is ready: private RCB generation
prevents the old snapshot from becoming valid again, for both allocation modes. Generation
is checked before source callbacks. Source restoration and baseline reset cannot revive it.
Two counted local child allocations hold independent client-memory leases; parent destruction
refuses until both children are destroyed, including empty/revoked children. Report operations
and destruction allocate nothing and perform no implicit remote cleanup.

Peer accounting for source-revoked URCB/BRCB is 5/4 Reads and 9 Writes; replacement is
18/16 Reads and 22 Writes. Replacement delivers two qualified GI reports. The BRCB fixture
also observes one previously delivered buffered record before replacement metadata is ready:
it copies and identifies that record by exact opaque EntryID/sequence, counts it separately,
and never routes it through the old handle or counts it as a fresh GI. This bounded known
duplicate policy does not prove retention of unknown pre-metadata backlog. Initial BRCB
BufOvfl requires resynchronization (continuity=3), even on a first observation. These cases
are evidence for this selected peer, not normative or device conformance.

Six source-bound FIFO cases use the same original router/queue engine with one ready RCB
source and finite count/byte budgets. URCB/BRCB pressure cycles admit three original GI
deliveries through two slots: the third admission retains DATA, an explicit oldest pop
creates space and retry accepts that same packet without another GI. Required callback
counts are 13/12 Reads and 13 Writes. All values, sequence/continuity and short-copy retry
are checked. Source revocation/restoration and same-identity RCB replacement irreversibly
hide old queued data; fresh queues start their own continuity baseline. Those cases retain
5/4 Reads + 9 Writes and 18/16 Reads + 22 Writes respectively. Known pre-metadata BRCB
duplicate replay remains separately accounted and does not qualify a new GI.

Allocation-counted local FIFO tests additionally hold two independent child leases, require
one allocation per queue creation, preserve DATA on pressure and verify no I/O/allocation
during operations or destruction. The source checks live in the common caller-region router,
so `arena_client_rcb_report_router_init` provides the same behavior without heap allocation.
Parent memory and source context remain live through queue deinit; managed parent destruction
is fenced until all reports/queues are destroyed. This establishes one bound RCB FIFO, not
automatic discovery/provenance or lifecycle engineering for arbitrary multi-RCB subscriptions.

The fixed caller/managed RCB bank retains original ready owners and source generations on
the same association. Eight explicit public-peer profiles cover mixed URCB/BRCB pairs in
both class orders, isolated source failure, transport stop and switching at full one-slot
capacity. Public callback counters separately identify report01/report02. Normal and swap
cycles require 25 Reads/24 Writes; source-failed owner abandonment leaves 17/23, while another
owner successfully delivers a further GI; stop recovery leaves 9/20. No activation/swap
requeries metadata. Retained queue data is hidden after source/transport loss, and final
lease/mutation flags survive explicit abandonment without remote cleanup/replay.

Local counted tests additionally refuse duplicate addresses/RptIDs before request admission,
preserve original queue validity while another command owner is present and validate parent/
bank/queue destruction fences. Pool storage is opt-in/fixed rather than an unbounded client
table; only the managed factory/destructor allocate. These declared profiles do not establish
arbitrary interleaving, automatic discovery/engineering, all editions or device conformance.

The common caller/managed report group is a fixed reference table over these original
source-bound FIFOs. Its ten explicit peer profiles add RptID dispatch, mixed classes,
round-robin selection, source/transport loss and full-capacity switching. A full FIFO retains
original DATA while another queue remains readable; pop/retry uses no additional GI, keeping
25 Reads/25 Writes for the pressure cycle. Per-admission evidence counts require exactly one
selected engineering callback. Allocation-counted local tests cover one factory allocation,
no allocation/I/O during use/destruction, duplicate RptID refusal, output-bank boundaries,
partial deadlines and queue/parent lifetime fences through detach/replacement. This does not
establish automatic engineering, arbitrary source replacement/backlog or device conformance.

Managed C model/list/file operations forward into the same arena engine with the original
request IDs, limits, workspace and response ownership. The allocation-counted file fixture
is compiled for both ownership APIs rather than copied: it covers five direct file operations,
directory paging/scanning and quotas, buffered/streaming download, short result retry,
cancellation/uncertain cleanup and reverse upload. The batch/named-list fixture is shared too.
Three additional managed discovery profiles use the same public-header native consumer as
caller memory, linked only to our DLL. The separate clean pinned peer accepts whole multi-domain
refreshes, configured/automatic agreement, quota/negative recovery, changing observations and
six envelope/interleaving refusal cases. These observations do not prove atomic remote
snapshot provenance, normative compliance or broader managed file/list peer acceptance.

`run-native-files-peer-test.py` independently accepts twenty native file cases, ten per memory
owner, using one public-header C consumer and one separately linked public-API server. Three
baseline sizes (0/513/65539) upload copied immutable input; nonempty baselines check every byte
through direct Read and buffered/streaming download, then Delete. Whole-directory paging
returns all 81 entries, while a one-entry quota publishes no partial result. Other cases cover
missing/denied Open, streaming cancellation with acknowledged known-handle Close, lost final
Obtain ACK, and cancellation/injected workflow expiry after actual peer commit. The proxy
observes one Obtain and one reverse Close; public peer callbacks require one Obtain/completion,
exact original Open/Delete/directory counts and no unauthorized access. Host readback verifies
committed bytes and unchanged unrelated files. Empty Open/blocked Delete and disabled Rename
are checked as explicit correlated negatives, not skipped successes.

The post-commit handshake waits for a new poll to drain the queued Close, then for the proxy
to observe/drop the real final ACK. Group expiry is checked through the upload workflow, whose
deadline can precede the connection deadline; generic poll alone does not expire that child.
Recovery remains inspectable after transport stop, and explicit local cancellation/end neither
resolves remote effects nor performs I/O/replay. Broader loss points, concurrent file/report/
control interactions, platforms and normative storage/durability acceptance remain open.

The loss gate counts complete COTP TSDUs within bounded TPKT frames. It forwards the original
configuration and drops its actual peer response, then closes both transports without MMS
rewriting. Four attempted peer writes remain locally unacknowledged/uncertain; cancellation
retires only original local IDs. Successful workflows explicitly finish, query an authored
journal on the same association and complete Conclude/release. Baseline query output is empty
or one fixed record with an authored Boolean and separate seven-bit ReasonCode.

The three additional owned-adapter cases enable the actual upstream change producer and
acknowledge eight alternating SP writes, each followed by observation of its generated ST
record. A project-authored public logging-SPI provider retains three records. Peer counters
require eight generated headers/data rows, five evictions, three retained rows, no storage
errors and no writes to the other journal. Exact cursor continuation returns the final two
records, then none after the newest; equal input and input after disable add none. LCB access
counts are 45 Reads/6 Writes. OldEntr/NewEntr agree with queried opaque IDs. Real change
records carry ReasonCode 0x40; the older fixed fixture's 0x80 is an authored raw-code fixture.
For cursor requests this peer requires standalone entryToStartAfter: when both time-range
bounds are present, its server selects the range and ignores continuation. The library's
duplicate-cursor rejection correctly detects the resulting repeat; the fixture selects
cursor-only requests instead. IDs and occurrence times remain opaque.

This establishes bounded event production/retention/eviction, not durable storage, concurrent
rotation, historical continuity or all edition mappings.

Explicit public peer configuration selects editions 1/2/2.1; matching client profiles exercise
the same complete owned lifecycle. Edition selection is checked independently in peer output.
For each owned adapter, two separate associations also share one LCB without changing its
engineering. The first enables, the second reads enabled and locally refuses Configure,
then disables; the first explicitly reinspects disabled state on its original connection.
Peer counts require 54 Reads/6 Writes. A separate race starts both from disabled observations,
then enables through one client before the other's Configure. All four writes return code 2,
not the permission fixture's code 3; the original ordered results remain visible, successes
and uncertainty are zero, and the failed mutation workflow closes without retry. The first
client reinspects, disables, verifies the configuration and closes normally. Counts require
54 Reads/10 Writes with no access-policy denials. Distinct source association epochs remain
fixed; this is runtime state competition, not concurrent engineering acceptance.

Broader multi-client reengineering/interleaving/native-owned ownership,
physical behavior and normative conformance remain unverified. No peer implementation is copied or linked into
our library, and the upstream checkout remains separate and unmodified.

### Caller-owned IED server C build isolation

`caller-server` compiles the same server/model/IED/report/log/control/setting runtime with
no default features, no SCL parser and no allocated server owner. Native model/list/producer
transactions stay enabled; optional hosted plan fields require NULL, while SCL-derived
control rebinding and source-receipt reconfiguration require the hosted API. Graph-origin
checks reject every non-NULL graph without dereferencing in this profile. Hosted source
identity and the complete default ABI remain separate from caller ownership.

The shared caller-server fixture exercises 68 allocation-counted server tests, including
fragmented association, model Read/Write, URCB/BRCB/history, reports/queues, journals/LCB,
group dispatch, native producer reconfiguration and direct DataSet/report bootstrap.
The original C consumer covers model copies, journal seed/source checks and polling lifecycle.
The ARM checker requires the exact 13-package dependency set, 459 header/archive exports,
no defined/imported allocator/std symbols and no unresolved symbols in Cortex-M0/M7 C links.
These are implementation and linking checks, not bootable firmware, board performance,
independent protocol-peer acceptance or authoritative IEC conformance evidence.

### Native CO plan publication and joint SGCB declarations

Plain borrowed CO plans and hosted SCL maps use the same full-schema binder, original inactive
name banks and model/producer commit. The caller-only fixture constructs its own typed C model
without an SCL parser, tests all four modes plus zero controls and two bank switches, rejects
root/attribute/schema owner/output aliases, quota/type/mode/duplicate targets and busy SBO.
Timer expiry remains an explicit original poll operation. Source storage is destroyed before
successful typed parent schema readback. Both source adapters exercise the original hosted
rename/swap/replay scenario; the SGCB fixture publishes staged declarations with direct CO
plans while retaining committed/private values and exact original graph checks. Allocator
counters cover construction/publication/refusal/teardown; the ARM audit covers all exported
code, including direct joint publication. These are local implementation/ABI checks; independent
peer/device and authoritative normative acceptance remain separate.

### Routed-session caller C build isolation

`caller-r-session` compiles the same borrowed sender/receiver and RustCrypto provider without
MMS/SCL/hosted owners. The combined caller-server/R-Session profile retains the same IED and
routed-session engines. Native counted FFI tests exercise 128 application/version/protection/wire
configurations and reserved nonce callbacks with per-thread alloc/zeroed/realloc/free counters.
Nonce prefixes are distinct across the matrix. The C lifecycle consumer uses fixed caller
storage for protected retry/replay/exhaustion/rekey and explicit reservation; its backend is
RAM-only test code. Standalone/combined ARM archive and C-link checks require exact dependency
and API sets (23/25 and 33/476 respectively) and no allocator/std/unresolved symbols. Linking
is not ARM execution, physical persistence, independent-peer acceptance or normative conformance.

### Explicit routed-session version policy

V1 and V2 share the original codec, sender, receiver, replay and crypto engines.
Legacy Rust/C and managed constructors retain V2. Versioned constructors fix local
policy; incoming algorithm IDs cannot select protection or downgrade the receiver.
An independently authored 41-byte V1 header/payload plus a Python stdlib HMAC-SHA256
vector checks exact bytes, every truncation/output capacity and every single-byte
mutation. The local matrix spans both kinds, seven signature choices and all four
length-profile combinations. It checks provisional replay, commit/replay refusal,
rekey and refusal of encrypted rekey without advancing generation. V1 encrypted
prepare preserves sequence/output and refuses before the nonce backend is invoked.
C counted tests add 32 V1 configurations to the 96 legacy V2 cases and reject unknown
versions and encrypted V1 construction. Python/.NET UDP V1 fixtures cover fourteen
kind/signature cases, explicit V2 rejection, replay and encrypted rekey refusal.

The independent pinned public C receiver accepts authored GOOSE and SV V1 APDUs
without protection and with HMAC-SHA256-128/256 (six positive rows). It uses only
public RSession configuration, separately linked as an external process. The pinned
public publisher has no version-selection API, so this evidence does not establish
incoming V1 interoperability. HMAC-80 remains a local primitive/lifecycle check.
V1 encryption is unsupported. Existing V2 combined-protection receiver refusals
remain explicit negative evidence; no fallback or authentication-order change is
introduced. These tests establish implementation/observed compatibility, not IEC
62351 normative acceptance, production key provisioning or physical persistence.

### Numeric SCL physical parameters

The original-source enum profile supplies label/ordinal/EnumType/EnumVal evidence without
embedding an IEC code list. Authored ordinals -7/11 and labels alpha/beta test instance/default
selection, original identity and exact-group refusal. Appended duplicate ordinals or labels
prevent positive interpretation even after an earlier matching entry. Cancellation is exercised
at every checkpoint and the original work allowance is preserved. This also corrects ordinary
instance enum validation; it does not establish units/multiplier semantics, a C ordinal API or
normative acceptance of every enum representation.

The Rust declared-path profile additionally resolves numeric parameters that are not DataSet
members. Authored fixtures retain explicit nested-array selections, original instance/default
origins and copied ObjRef/AP scopes; mixed FCDA/path destinations share one original mapping.
Checks refuse unsupported aggregate/whole-array scope, missing paths and conflicting mixed
destinations. A separate query fixture cancels at every checkpoint and distinguishes a valid
standalone declaration result from a combined reference/instance byte-budget refusal. This
profile reuses the existing declaration/instance engine without synthesizing FCDA nodes.
Hosted C path creation reuses this same mixed Rust transaction. Native fixtures check absent
and explicit AP scopes, copied input-string lifetime, path provenance flags, destination
conflict, invalid flags/UTF-8/selectors, input/output aliases and historical path inspection.
Short path output changes only required length; invalid index/aliases and cancellation preserve
copied metadata/payload. A standalone C11 consumer additionally uses an indexed array path
through the public DLL/header and reads the exact copied string after source retirement.
Conventional CDC discovery and independent physical/normative acceptance remain open.

The Rust physical mapping parameter profile freezes explicitly selected numeric FCDA values
from the same original LN into scale/offset/base. Authored Windows/Linux fixtures cover
instance override versus template default, all three destinations, duplicate destinations,
cross-LN refusal, missing setting group, cancellation and retained historical provenance
after retirement. Integer conversion tests cover binary64 precision loss and saturating
i64/u64 endpoints. The existing source/stream/association guards remain in use. These checks
do not establish active device setting-group readback, unit/multiplier code semantics,
freestanding parameter integration or independent vendor/physical/normative acceptance.
The hosted C parameter profile reuses the same Rust preparation. Native tests check copied
input lifetime, exact numeric representation, descriptor/choice/flag/index refusal, output
alias refusal and historical reads after source/role retirement. The standalone C11 consumer
creates a mapping from an authored numeric template default through the public header/DLL,
checks per-field source origin, old caller-only behavior and null binding/index refusal.

### Caller-memory MMS polling groups

The original caller-memory MMS runner now has a borrowed fair connection group,
without protocol translation or new dependencies. Allocation-counted fixtures live
beside the existing native MMS counter so the protocol crates retain their unsafe-code
prohibition. Two original associations use the same invoke ID and produce distinct
Identify responses through one-byte I/O; unhandled DATA suppresses only its original
row's receive while the other response drains. Other cases cover per-row expiry
before backend calls, retained-owner return/replacement, fatal backend isolation,
EOF without fabricated release, no implicit row revival, cancellation and sticky
shared clock regression. Context capping preserves the original cancellation and
clock and cannot extend deadlines. No physical fairness or independently accepted
multi-client/device workflow is inferred from these deterministic local checks.
The shared group also retains actual typed MMS and IED facades through sealed original
poll/drain adapters. Two IED owners use independent invoke sequences with identical IDs,
validate distinct typed responses and retain pending work/policies after ownership return.
A wrong-ID reply is rejected by the typed facade without retiring the original operation;
the subsequent correct reply completes it. Fixed-membership admission checks declared
connection/handshake/buffer limits, deriving handshakes from real MMS phases. Counted
fixtures cover atomic quota refusal, unknown/zero/overflow charges, retained stopped owners,
phase advancement, and late buffer/handshake replacement refusal before I/O. Charges in
these tests are synthetic accounting inputs, not measured stack/driver footprints. Core
admission values are shared with the unchanged hosted controller and available without alloc.
The native server group uses the same extracted scheduler and original single-connection
server_poll, with no protocol translation. Its counted tests retain two original associations
with identical IDs, held DATA and blocked replies, isolate original callback failure and
return/reinitialize/re-attach a stopped owner without reviving it implicitly. Other cases
exercise dynamic handshake admission, original-phase resource accounting, byte overflow,
foreign/stale tokens, complete group/connection/context/output-region refusal and sticky
clock/deadline/cancellation. The C consumer additionally exercises attachment, fair turns,
info, token-qualified lookup/reuse and detach/deinit in pre-existing caller regions. Pure
scheduler tests cover sparse slots, incoherent metadata and refusal before owner callbacks.
Native client grouping now delegates to the same membership/region engine through a client
role adapter. Its counted fixture preserves two original associations with identical IDs,
distinct Identify values, short-result retry, wrong-ID refusal and original DATA backpressure.
A transport failure stops only its member; backend repair cannot implicitly revive that
terminal arena. Explicit detach/reinitialization/reattachment invalidates old slot tokens.
Other cases accept original Conclude/Release while retaining closed resident owners, and
refuse quota/region errors and cross-role group storage before I/O. Both pure C consumers
exercise dynamic membership with queried storage. These are local implementation/ABI
checks. The C listener probe also exercises would-block, driver failure, successful
accept, alias and quota refusal before the callback, and rejection of a previously
polled arena. The live service-graph comparison accepts three successive TCP connections
per transport profile through the C ABI, polls them through the group and detaches each
original driver before reuse. Independent grouped recovery on devices remains open.

The C consumer checks simultaneous service-owner bindings, duplicate numeric IDs across
generations, stale group tokens and preservation of the owner on reattachment. The
grouped Status tests bind two simultaneous upstream clients. In the live IED service
graph, each confirmed request first encounters an obsolete generation and a foreign ID.
Both attempts must leave the same request pending for dispatch by its bound owner.
The upstream client checks controls, reports, settings and journal reads over ordinary
and fragmented TCP, including reconnects.

In the combined IED profile the same upstream connection also identifies the
device, opens a file, reads Status with the file handle live, checks the exact
three returned octets and closes the file. It receives an MMS file-not-found
error and continues accessing the original service graph. Each of the three
connections binds its own file owner. On Windows GNU and Debian Linux the live
profile exercises 164 confirmed requests and 290 client checks per transport mode
against upstream `664aa00b447292afdf86330745df1b25328aa98f`.

The embedded-IP listener acceptance uses two software Ethernet interfaces and fixed smoltcp
socket buffers. The `embedded_ip` tests in the platform and MMS crates check concurrent
stream identity, slot reuse, orderly shutdown, retransmission and MMS Read/Write.
`python tests/interop/run-stm32-services-test.py` runs the pinned upstream C client on
loopback. A byte relay carries its traffic across the software Ethernet pair to the
accepted server stream. The three connections exercise CO, SGCB, URCB, LCB and BRCB
with reconnect. The comparison checks that a replayed EntryID falls within the range
captured during disconnection. The fixture uses the board's SCL model on the host.

The Rust `CallerMmsListenerGroup` extends the same scheduler and row poll path to sparse
caller-owned slots through the existing `ByteListener` boundary. Public-consumer fixtures
exercise two original MMS responders with identical invocation IDs and distinct replies,
through both one-byte injected streams and real bounded local TCP. Separate cases refuse
connection/handshake/byte quotas before accept, retain stopped charges, return the exact
accepted stream after factory failure, distinguish an expired proposed member from a group
stop, and preserve sticky group cancellation/deadline/clock refusal without further accepts.
Quota refusal does not advance the observed group clock. These authored local peers do not
qualify independent grouped recovery, physical scheduling, a vendor device or full conformance.
