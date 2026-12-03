# Runnable library examples

Examples demonstrate the public library interfaces. Rust examples stay beside their Cargo
packages so cargo run --example works; C consumers are collected here.

| Interface / purpose | Source and entry point |
|---|---|
| C static process model and polling IED server | [direct row import, owned values and listener lifecycle](c/static_process.c) |
| Rust/C static model generation | [unified identity/process/settings/controls/data-set/report construction and individual tables, without runtime XML loading](../crates/openiec61850-server/examples/static_process_codegen.rs) |
| C owned semantic SCL hierarchy and types | [creation, indexed traversal, references and ownership](c/scl_runtime.c) |
| C multicast encoding/SV decoding and incremental XML | [caller-buffer codecs and XML reader](c/multicast_codec.c) |
| C IED client/server, reports, controls, discovery, settings, L2 | [client](c/client.c), [server](c/server.c), [reports](c/reports.c), [control](c/control.c), [managed control](c/managed_control.c), [discovery](c/discovery.c), [settings](c/settings.c), [L2](c/l2.c) |
| C application-driven transport polling | [one-loop client/server](c/polling_pair.c), [portable driver client](c/driver_client.c) |
| C stateless GOOSE frame decoder | [decoder and synthetic fixture](c/goose_decode.c) |
| C application-owned mutual TLS | [OpenSSL adapter](c/mutual_tls.c) |
| Installed CMake package consumer | [independent consumer project](c-consumer/CMakeLists.txt), [source](c-consumer/client.c) |
| Rust IED/MMS application examples | [commands and behavior](../crates/openiec61850-server/examples/README.md) |
| Rust GOOSE/SV | [Ethernet component](../crates/openiec61850-ethernet/README.md) |
| STM32F746 Discovery GOOSE/SV lab | [RAM-only polling example and finite PC peer](stm32f746-multicast/README.md) |
| Rust SNTP time query | [numeric-peer polling client](../crates/openiec61850-sntp/examples/query.rs), never changes host time |
| Rust TLS | [security component](../crates/openiec61850-security/README.md) |
| Python and .NET | [binding examples and verification](../bindings/README.md) |

Build from the repository root:

~~~sh
cargo build -p openiec61850-server --examples
cmake -S . -B target/cmake -DCMAKE_BUILD_TYPE=Debug -DOPENIEC61850_BUILD_EXAMPLES=ON
cmake --build target/cmake
~~~

The C executables are named iec_client, iec_server, iec_polling_pair, iec_goose_decode,
and so on. The mutual TLS example is separately enabled with
OPENIEC61850_OPENSSL_EXAMPLE=ON and requires OpenSSL 3.
Select a generator/toolchain supported by your host; the full-library Windows profile is GNU.

The c-consumer project deliberately uses find_package rather than building the source
tree. Configure it with CMAKE_PREFIX_PATH pointing at a matching installation, after
building/installing the library. Native headers and libraries must come from the same build.

See the [user guide](../docs/USER_GUIDE.md) for runtime arguments, ownership and limitations.
Interoperability peer programs and historical test output belong to
[verification](../tests/README.md), not to application examples.
