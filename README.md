<div align="center">

<img src="docs/theme/favicon.svg" width="96" height="96" alt="AC waveform and digital pulse inside a microchip">

# open-libiec61850

**English** · [Русский](README.ru.md)

**Build IEC 61850 clients and servers in Rust or C.**

[![CI](https://github.com/SergeiLitvinov/openiec61850/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/SergeiLitvinov/openiec61850/actions/workflows/ci.yml)
[![Documentation](https://github.com/SergeiLitvinov/openiec61850/actions/workflows/docs.yml/badge.svg?branch=main)](https://github.com/SergeiLitvinov/openiec61850/actions/workflows/docs.yml)
[![C ABI 1](https://raw.githubusercontent.com/SergeiLitvinov/openiec61850/main/docs/theme/abi.svg)](crates/openiec61850-ffi/README.md)
[![License](https://raw.githubusercontent.com/SergeiLitvinov/openiec61850/main/docs/theme/license.svg)](#license-and-contributions)

[User guide](docs/USER_GUIDE.md) · [API reference](docs/API.md) · [Examples](examples/README.md) · [Roadmap](ROADMAP.md)

</div>

## Download the SDK · [v0.0.1-sdk.2](https://github.com/SergeiLitvinov/openiec61850/releases/tag/v0.0.1-sdk.2)

**GitHub Actions builds** · [Windows GNU x64 · ZIP](https://github.com/SergeiLitvinov/openiec61850/releases/download/v0.0.1-sdk.2/ci-open-libiec61850-6cadfd454751-windows-gnu.zip) · [Linux GNU x64 · tar.gz](https://github.com/SergeiLitvinov/openiec61850/releases/download/v0.0.1-sdk.2/ci-open-libiec61850-6cadfd454751-linux-gnu.tar.gz) · [SHA-256](https://github.com/SergeiLitvinov/openiec61850/releases/download/v0.0.1-sdk.2/CI-SHA256SUMS) · [GitHub Packages](https://github.com/users/SergeiLitvinov/packages/container/package/openiec61850-sdk)

**Local builds** · [Windows x64 · ZIP](https://github.com/SergeiLitvinov/openiec61850/releases/download/v0.0.1-sdk.2/openiec61850-windows-gnu-x64.zip) · [Linux x64 · tar.gz](https://github.com/SergeiLitvinov/openiec61850/releases/download/v0.0.1-sdk.2/openiec61850-linux-gnu-x64.tar.gz) · [Checksums](https://github.com/SergeiLitvinov/openiec61850/releases/download/v0.0.1-sdk.2/SHA256SUMS)

Unsigned evaluation build for GNU x64. Includes shared and static C libraries, headers and CMake targets. Rust sources and prerequisites are on the release page.

## What you can build

| Application | Implemented capabilities |
|---|---|
| IED client and server | MMS over TCP, discovery, read/write, DataSets, reports, controls, setting groups, journals and files |
| Model engineering | SCL import, validation and generation with explicit edition selection |
| Ethernet publisher and subscriber | GOOSE retransmission and supervision, SV with configurable ASDU counts, VLAN and capture |
| Embedded IED | Caller-owned memory, polling and bounded protocol services. See the [STM32F746 example](examples/stm32f746-multicast/README.md). |

## Scope of 0.0.1

**Public prerelease for evaluation.** The tag is unsigned. See the [version notes](release-notes/v0.0.1.md) for provenance and checksum verification. The binary SDK targets Linux GNU x64.
Rust applications build from the matching source archive. C applications can link
the shared or static FFI library. The portable C driver is static.
Windows GNU x64 and macOS ARM64 are CI validation platforms.

SCL recognition covers Edition 1, 2.0, 2.1 and 2.2. The
[SDK contract](docs/DEVELOPMENT.md#first-release-candidate-scope) lists the
accepted revision codes and limits. TLS, routed sessions, SNTP and experimental
Python/.NET bindings have separate verification scopes.

**Still open** — complete behavioral parity with upstream, independent device
interoperability, normative verification, industrial clock accuracy and guaranteed
real-time delivery. There is no production support commitment or IEC certification.
See the [coverage matrix](docs/STANDARDS_AND_VERIFICATION.md#functional-coverage)
and [version notes](release-notes/v0.0.1.md).

## Start

Use Rust 1.88 or newer (edition 2024). Bundled SQLite requires Rust 1.89.
Build the examples before starting their 30-second deadlines.

```sh
cargo build -p openiec61850-server --examples
```

In separate terminals, start the server, wait for `LISTENING`, then start the client:

```sh
cargo run -p openiec61850-server --example scl_server -- 127.0.0.1:8102
cargo run -p openiec61850-server --example scl_client -- 127.0.0.1:8102
```

The loopback demonstration performs discovery and Read/Write/Read followed by orderly close.
See the [user guide](docs/USER_GUIDE.md) for application APIs, configuration and limitations.

## Find your entry point

| Task | Location |
|---|---|
| Use the Rust library | crates/ — protocol packages and application APIs; [API index](docs/API.md) |
| Use C/C++ | [C ABI](crates/openiec61850-ffi/README.md), generated header in crates/openiec61850-ffi/include |
| Use Python or .NET | [bindings](bindings/README.md) |
| Connect a device transport | [portable C driver](drivers/README.md) |
| Run a client/server or codec example | [examples index](examples/README.md) |
| Run tests or find interoperability evidence | [verification index](tests/README.md) |
| Build or install | Root Cargo.toml / CMakeLists.txt; cmake/ contains package templates |
| Find local binaries | lib/ for installed artifacts, toolchains/ for tools, target/ for temporary build output |

Directory ownership and placement rules are in
[workspace layout](docs/DEVELOPMENT.md#workspace-layout-and-cleanup).

## Documentation

Use EN or RU in the handbook and Rust API. RU + EN shows the source text alongside translated paragraphs. The Russian technical reference uses machine translation. English defines API behavior. The Russian section finder searches both sets of headings. Full-text and identifier search use the original text.

- [User guide](docs/USER_GUIDE.md): implemented behavior and practical workflows.
- [Documentation portal](docs/index.md): handbook, examples and generated Rust API.
- [Roadmap](ROADMAP.md): the single list of remaining implementation and acceptance work.
- [Development and release](docs/DEVELOPMENT.md): architecture, checks, support and release procedure.
- [Standards and verification](docs/STANDARDS_AND_VERIFICATION.md): evidence, licensing and claim boundaries.

Build the web documentation with Python 3.11+ and the Rust/platform prerequisites:

```sh
python tools/docs.py install
python tools/docs.py build
python tools/docs.py serve
```

Open <http://127.0.0.1:8000>. Generated output is local; building does not publish it.

## License and contributions

Original project code is licensed under [MIT](LICENSE-MIT) or
[Apache-2.0](LICENSE-APACHE), at your option. External IEC components retain their own
terms and are not implicitly covered by this choice. No GPL implementation may be
copied or translated into this project. See [contributing](CONTRIBUTING.md) and
[private security reporting](SECURITY.md).
