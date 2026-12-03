# openiec61850-scl

Zero-copy XML primitives for IEC 61850 System Configuration Language.

Standard baseline: IEC 61850-6:2009+A1:2018+A2:2024 CSV, Edition 2.2.
Verification: `PROVISIONAL`.

The reader borrows element names, attributes, text, and CDATA directly from the input document.
It enforces document-size, nesting-depth, attribute-count, name-length, and text-length limits and
rejects DTD declarations. Namespace interpretation and SCL semantic models are separate milestones.

The namespace-aware wrapper follows W3C Namespaces in XML 1.0, Third Edition (2009-12-08). It
resolves default and prefixed names with lexical scoping, applies the special unprefixed-attribute
rule, and rejects undeclared prefixes, invalid reserved bindings, and duplicate expanded
attributes. Schema-semantic compatibility remains provisional and separate.

Root fingerprinting recognizes Edition 1, Edition 2.0 (including the early `2007A` normative XSD),
Edition 2.1 (`2007B4`), and Edition 2.2 (`2007C5`). Callers explicitly select exact-edition or
backward-through compatibility; unknown tuples are rejected instead of guessed.

Both lexical and namespace-resolved readers can return exact half-open byte ranges for every
event. Diagnostics can therefore point into the original SCL buffer without copying element or
attribute data.

The bounded core validator enforces the normative root sequence, the required `Header/@id`, unique
top-level `IED/@name` and `Substation/@name` keys, and `ConnectedAP/@iedName` references. It returns
a borrowed summary and byte-ranged diagnostics. Complete edition-specific XSD semantics remain
provisional and are tracked separately.

Explicit ICD, CID, SCD, IID, and SED model types expose borrowed header, IED, and substation
metadata in document order, plus source ranges for the major optional sections. The exchange role
is selected by the caller or filename extension because it is not reliably encoded inside SCL XML.

The runtime generator produces an owned IED/AccessPoint/LDevice/LN hierarchy that remains usable
after releasing the XML buffer. It enforces scoped identifiers, exactly one valid LN0 per logical
device, bounded collection sizes, and composite `(LNodeType/@id, @lnClass)` references.

The `information_model` module provides version-separated registries for all 153 instantiable
IEC 61850-7-4:2010 Edition 2.0 logical-node classes, all 40 IEC 61850-7-3:2010 common data classes,
the IEC 61850-6:2009 basic SCL types, and the 27 corporate logical-node classes plus VSD CDC from STO
56947007-25.040.30.309-2020. The FSK `RU61850:2017/A` profile is an explicit opt-in extension and
never replaces the IEC base catalog. Per-LN data-object rows and per-CDC attribute schemas remain
in progress and are not claimed complete.

The independent owned `type_model` graph parses and cross-references `LNodeType`, `DOType`,
`DAType`, and `EnumType` declarations, including DO/SDO/DA/BDA members, array counts, functional
constraints, trigger flags, basic types, structured attributes, and enumerations. Every declaration
and scoped member is bounded and unique. Template `Val` content owns setting-group metadata,
`valKind`/`valImport`, and validates boolean, bounded integer, finite floating-point, and exact enum
values. The current bounded lexical subset also handles Octet64/EntryID, Timestamp, bit-string
types, Unicode255, ObjRef and Currency. `TypeProfile::Supported` rejects INT128 declarations;
explicit `LegacyInt128` generation retains checked full-width engineering values without enabling
MMS/runtime INT128. `lexical_value_status` separates Valid/Invalid/Unsupported, including
unsupported scalar PhyComAddr text. Inspection retains those diagnostics without authorizing paths.
Remaining special forms are not claimed complete. Complete CDC-specific attribute rules, special-type lexical forms, and
later-edition deltas remain separate work.

The `instance_model` layer joins the hierarchy and type graph, owns DOI/SDI/DAI overrides, and
resolves every flattened attribute path through DO/SDO/DA/BDA declarations. It validates array
indices, scoped uniqueness, instance `valKind`/`valImport`, setting groups, typed values, and all
instance resource limits. The server crate maps the supported scalar, structure, DA/BDA-array
and SDO-array subset into its live fixed MMS store. The server can initialize an L2 PhyComAddr from a selected
GSE/SMV destination. Dbpos and Tcmd support their case-sensitive state and command labels. Full CDC/edition
rules remain open; see the [carry-over register](../../ROADMAP.md).
Runtime/type cancellation during final checks retains the current IED/access-point,
device/node or template/member/value tag. Temporary coordinates do not change public
model layouts and are dropped with the builder. Both generators check cancellation
again before returning the complete model, using EOF for that diagnostic. Root
validation cancellation after fingerprint detection retains the root tag. These
checks preserve existing error categories and do not impose a hard latency bound.

`instance_model::generate_cancellable` polls the caller's predicate throughout
validation, hierarchy/templates, instance parsing and binding, and before returning
an owned model. It stops without exposing partial results. Cancellation is a nested
`NamespaceError::Cancelled`; instance binding errors identify the offending tag.
Individual scans, lookups, lexical checks and memory operations are indivisible.

The deterministic static generator emits dependency-free Rust or C11-compatible tables from the
owned hierarchy. It is exposed as a bounded library API and does not require project-local scripts.

External schema validation is available through the XSD backend for selected IEC schema
bundles `1.7`, `2007B`, `2007B4`, and `2007C5`. The backend invokes a caller-selected XML Schema
processor directly (tested with MSYS2 `xmllint`), disables network access, and bounds document and
diagnostic sizes and execution time. IEC-licensed schemas remain outside the repository.
The package and executable are trusted deployment inputs, and validation does not imply complete
IEC 61850 conformance; the licensing and provenance boundary is documented in
[`docs/STANDARDS_AND_VERIFICATION.md`](../../docs/STANDARDS_AND_VERIFICATION.md#iec-code-components).

Octet64 templates and DAI values now use bounded Base64 validation through
lexical::decode_octet64. XML whitespace is accepted; invalid alphabet/padding/unused bits
and decoded values above 64 bytes are rejected. Unicode whitespace is not trimmed away
before validation. [Server mapping and evidence](../../docs/USER_GUIDE.md#scl-parsing-and-engineering).


## Engineering CLI and live model

The combined local verification has completed for the exercised profiles; see the
[verification summary](../../docs/STANDARDS_AND_VERIFICATION.md#current-implementation-and-acceptance).
The commands below are usage examples. Full normative and independent engineering-tool
acceptance remains in the [roadmap](../../ROADMAP.md#r2--complete-the-information-model-and-scl-toolchain).

Use `scl-tool` from this package with an explicit edition and exchange role:

```text
cargo run -p openiec61850-scl --bin scl-tool -- rust --input station.scd --edition 2.2 --output model.rs
cargo run -p openiec61850-scl --bin scl-tool -- c --input station.scd --edition 2.2 --output model.c
cargo run -p openiec61850-scl --bin scl-tool -- roundtrip --input station.scd --edition 2.2 --output station-copy.scd
cargo run -p openiec61850-scl --bin scl-tool -- manifest --input station.scd --edition 2.2 --xsd-bundle PATH_TO_IEC_BUNDLE --xmllint PATH_TO_XMLLINT
```

`--kind icd|cid|scd|iid|sed` overrides extension-based role selection. `--edition` accepts
`1`, `2.0`, `2.1`, or `2.2`. Without an XSD bundle, only the implemented semantic profile is
validated. Bundle hashes identify local schema contents; they do not prove IEC provenance.
No schema downloads or artifact archives are performed. Output files are published through a
same-directory temporary file; errors preserve the prior destination.

Rust/C output includes hierarchy, expanded engineering elements/attributes, the original source,
type/member declarations, FCs, trigger/value-ownership flags, enumeration ordinals, template values
and resolved instance overrides. IDs and source order remain explicit. These are static declarations;
the C output does not imply a new C server ABI. A build script can call
`generator::generate_model` with models parsed from the same input, writing the result into its
build output directory and declaring the SCL input as a build dependency.

For a live Rust server, `openiec61850_server::scl_model::fixed_model_from_document` constructs the
checked process model, resolves selected FCDA paths and installs report controls for the selected
IED/access point. Unsupported bindings fail instead of silently dropping the configuration.
Control/setting callbacks and raw Ethernet delivery are explicit application responsibilities.

`EngineeringDocument::original` preserves every input byte. `replace_elements` replaces complete,
non-overlapping element ranges and reparses the proposed result before returning it. All untouched
comments, namespace prefixes, `Private` content and foreign extensions remain byte-for-byte intact.
Inputs with no source binding remain explicitly unbound; parsing does not infer publisher identity.
Later-edition/CDC-specific semantic completeness and independent engineering-tool round trips remain
open acceptance work.

### Application build integration

Add `openiec61850-scl` as a build dependency. A build script can generate deterministic Rust
source in Cargo's output directory without launching a validator or a compiler itself:

```rust,ignore
use openiec61850_scl::{build_support::{generate_rust_for_build, BuildLimits},
    model::DocumentKind, version::{CompatibilityPolicy, SclEdition}};
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let output = std::path::PathBuf::from(std::env::var_os("OUT_DIR").ok_or("missing OUT_DIR")?);
    generate_rust_for_build(std::path::Path::new("model.cid"), &output.join("model.rs"),
        DocumentKind::Cid, CompatibilityPolicy::Exact(SclEdition::Edition2_0), BuildLimits::default())?;
    Ok(())
}
```

Include it in an application module with `include!(concat!(env!("OUT_DIR"), "/model.rs"));`.
The generated `SCL_SOURCE` can be passed to the server's `fixed_model_from_document` with the
same edition/kind and an explicit IED/AP selection. That constructor installs the selected model,
static data sets, reports, setting groups and log controls; physical actuation/activation callbacks
remain explicit application responsibilities.
`generate_file` also produces C declaration source for an external build. These tables do not
promise compatibility with an upstream C server ABI. Input/output SHA-256 values are returned;
unchanged output is preserved, and changed output is published through an adjacent temporary file.

### Original fixture corpus

`tests/fixtures/v1` contains 20 project-authored MIT OR Apache-2.0 documents. The corpus exercises
five parser roles and four edition markers, deterministic Rust/C generation and exact byte
preservation. It contains no IEC code components. Role/edition combinations (including Ed.1 IID/SED)
exercise parser selection only and do not assert normative schema validity or full semantic coverage.

Disable default features for a no_std + alloc profile. XML/namespace parsing,
edition policy, semantic validation, type/instance/runtime models, engineering
analysis and source generation remain available. Parsing/generation consume caller
input and produce owned model/text; supply an allocator and panic policy. The
filesystem build helpers, external-process XSD validation and `scl-tool` require
std. Default std preserves these hosted APIs. Both Cortex-M0/M4F profiles compile;
minimal host tests cover the same model/cancellation behavior. This is compile/local
functional evidence, not board execution or normative IEC/XSD acceptance.

Enable `nsd` with default features disabled to add NSD, SNSD and AppNS
admission and catalog validation to the alloc profile. The application
supplies reviewed XML bytes, provenance and a schema validation callback.
The library checks SHA-256 and header identity, and accepts a cancellation
callback during import and catalog preparation. The default `std` feature
includes `nsd`.

```text
cargo check --locked -p openiec61850-scl --no-default-features --features nsd --target thumbv6m-none-eabi
cargo check --locked -p openiec61850-scl --no-default-features --features nsd --target thumbv7em-none-eabihf
cargo test --locked -p openiec61850-scl --no-default-features --features nsd --lib
```

Explicit `resolve_publisher_bindings_paths` admission supports chosen intermediate SDO/DA/BDA
array elements and indexed structured publisher parents. Every intermediate dimension requires
an explicit location/index; original root counts and ordered payload steps are retained for the
shared MMS schema projection. Terminal-only entry points remain conservative. See the
[external-input guide](../../docs/USER_GUIDE.md#explicit-array-dimensions-in-external-inputs).
