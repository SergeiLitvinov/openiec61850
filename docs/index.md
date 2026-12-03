<section class="doc-hero" aria-labelledby="documentation">
<img class="doc-logo" src="theme/favicon.svg" alt="open-libiec61850: AC waveform and digital pulse inside a microchip" width="96" height="96">
<div class="doc-eyebrow">Rust · C ABI · IEC 61850</div>
<h1 id="documentation">open-libiec61850</h1>
<p class="doc-lead">Build connected IED applications.</p>
<p class="doc-description">A guide to the library's client and server APIs, information models, GOOSE/SV codecs and portable transport boundaries. Follow runnable examples, then explore the contracts beside the code.</p>
<div class="doc-actions">

[Implemented capabilities](USER_GUIDE.md#implemented-capabilities)

[Explore the API](API.md)

[Remaining work](../ROADMAP.md)

</div>
</section>

<div class="doc-grid">
<div>

## Client and server

Connect, discover models, read and write data, configure reports and drive application polling.

[Use the library →](USER_GUIDE.md)

</div>
<div>

## Models and protocols

Inspect SCL models and bounded MMS, GOOSE and Sampled Values codecs, with explicit editions and limits.

[Browse Rust API →](API.md)

</div>
<div>

## Native and device interfaces

Use C handles, language bindings and a portable C transport driver with caller-owned storage.

[Explore C ABI →](../crates/openiec61850-ffi/README.md)

</div>
</div>

<div class="doc-note">

**Evaluation release · 0.0.1.** Supported profiles and local test results are documented explicitly. Full upstream parity, independent conformance and release acceptance remain in the roadmap.

</div>

## Current capabilities and remaining work

The [capability overview](USER_GUIDE.md#implemented-capabilities) describes what you can
use today. The [roadmap](../ROADMAP.md) contains outstanding implementation and acceptance
criteria in dependency order. Source and verification limits are stated separately in
[standards and verification](STANDARDS_AND_VERIFICATION.md).

## Choose your next step

| Need | Read |
|---|---|
| Build, connect and use services | [User guide](USER_GUIDE.md) |
| Complete runnable programs | [Examples by interface](../examples/README.md) |
| Rust types and method contracts | [API reference](API.md) |
| Native installation and C examples | [C ABI guide](../crates/openiec61850-ffi/README.md) |
| Python and .NET consumers | [Bindings](../bindings/README.md) |
| Portable transport for devices | [C driver](../drivers/README.md) |
| What remains before parity/release | [Roadmap](../ROADMAP.md) |
| Architecture, checks and release | [Development](DEVELOPMENT.md) |
| Standards, IEC components and licensing | [Standards and verification](STANDARDS_AND_VERIFICATION.md) |

## Documentation beside the code

The handbook and all 13 Rust crate APIs build together. Search the handbook from the
navigation bar; each Rust API includes its own type and method search. Existing guide
URLs redirect to consolidated chapters, and historical evidence retains its original
bytes. [Build and preview instructions](DEVELOPMENT.md#documentation-maintenance)
describe local operation and checks.
