"""Independent GO/MS schema observation against an original public-API upstream server."""
from pathlib import Path
import hashlib
import json
import os
import socket
import subprocess
import tempfile
import threading
from peer_environment import require_loopback_tcp
from owned_report_results import publish

ROOT = Path(__file__).resolve().parents[2]
PIN = "664aa00b447292afdf86330745df1b25328aa98f"
FLAGS = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
MARKER = "MULTICAST SCHEMA CLIENT PASS families=2 positive=6 refusals=13 foreign=2 cancelled=2 replacements=2 releases=4"
SCL_MARKER = "MULTICAST SCL CLIENT PASS families=2 admitted=4 membership=2 cardinality=2 types=2 missing=2 quota_kept=2 changed=2 retired=2 source_drop=2 pending_retired=2 pending_drop=2 foreign=4"


def execute(arguments, env=None, timeout=600):
    result = subprocess.run(list(map(str, arguments)), cwd=ROOT, env=env, capture_output=True,
                            text=True, encoding="utf-8", errors="replace", timeout=timeout, creationflags=FLAGS)
    if result.returncode:
        raise RuntimeError(" ".join(map(str, arguments)) + " exit=" + str(result.returncode) + "\n" + result.stdout[-16000:] + result.stderr[-16000:])
    return result.stdout


def sources():
    paths = execute(["git", "ls-files", "--cached", "--others", "--exclude-standard", "-z"]).split("\0")
    digest = hashlib.sha256()
    for name in sorted(set(paths)):
        path = ROOT / name
        if name and path.is_file() and (path.suffix in (".rs", ".c", ".h", ".py", ".toml", ".cid", ".scd", ".icd", ".xml", ".hex", ".json") or name == "Cargo.lock"):
            digest.update(name.encode("utf-8") + b"\0" + path.read_bytes() + b"\0")
    return digest.hexdigest()


def build_client(package):
    artifacts = execute(["cargo", "test", "--locked", "-p", package, "--all-features",
                         "--test", "multicast_schema_peer", "--no-run", "--message-format=json"])
    clients = [row["executable"] for line in artifacts.splitlines() if line.startswith("{")
               and (row := json.loads(line)).get("reason") == "compiler-artifact"
               and row.get("executable") and row.get("target", {}).get("name") == "multicast_schema_peer"]
    if len(clients) != 1:
        raise RuntimeError("Missing unique current Rust consumer artifact: " + package)
    return Path(clients[0])


class Peer:
    """Own and reap only one explicitly started local comparison process."""
    def __init__(self, executable, mode=None):
        self.executable = executable
        self.mode = mode
        self.output = []

    def __enter__(self):
        with socket.socket() as reserve:
            reserve.bind(("127.0.0.1", 0))
            port = reserve.getsockname()[1]
        self.address = f"127.0.0.1:{port}"
        ready = threading.Event()
        self.process = subprocess.Popen([str(self.executable), str(port)] + ([self.mode] if self.mode else []),
            cwd=ROOT, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, creationflags=FLAGS)
        def drain():
            for line in self.process.stdout:
                self.output.append(line.decode("utf-8", errors="replace"))
                if line.strip() == f"LISTENING {port}".encode():
                    ready.set()
        self.reader = threading.Thread(target=drain, daemon=True)
        self.reader.start()
        if not ready.wait(10):
            self.close()
            raise RuntimeError("Independent peer readiness failed: " + "".join(self.output))
        return self

    def close(self):
        if self.process.poll() is None:
            try:
                self.process.stdin.write(b"\n")
                self.process.stdin.flush()
                self.process.wait(timeout=10)
            except (OSError, subprocess.TimeoutExpired):
                self.process.kill()
                self.process.wait(timeout=10)
        self.reader.join(timeout=3)
        self.process.stdin.close()
        self.process.stdout.close()
        print("PEER " + (self.mode or "original") + "\n" + "".join(self.output), end="", flush=True)

    def __exit__(self, exception, value, traceback):
        self.close()
        if exception is None and self.process.returncode != 0:
            raise RuntimeError("Independent peer failed: " + "".join(self.output))
        return False

    def acceptance(self):
        lines = [line for line in "".join(self.output).splitlines()
                 if line.startswith("MULTICAST SCHEMA PEER PASS writes=0 reads=")]
        if self.process.returncode != 0 or len(lines) != 1:
            raise RuntimeError("Missing independent read-only peer acceptance")
        return lines[0]


def check_mapping(physical_preparation, physical_paths, native_env):
    preparation_output = execute([physical_preparation, ROOT / "crates/openiec61850-server/tests/fixtures/multicast_schema.cid"],
                                 native_env)
    if preparation_output != "NATIVE PHYSICAL MAPPING PASS source=1 roles=1 original=1 arrays=1 foreign=1 cancel=1 atomic=1 history=1 parameters=1 paths=1\n":
        raise RuntimeError("Incomplete portable physical preparation: " + preparation_output)
    paths_output = execute([physical_paths, ROOT / "crates/openiec61850-server/tests/fixtures/physical_array_paths.cid"],
                           native_env)
    if paths_output != "NATIVE PHYSICAL PATHS PASS roles=3 dimensions=9 omitted=1 bounds=1 atomic=1 history=1\n":
        raise RuntimeError("Incomplete portable physical paths: " + paths_output)
    return preparation_output, paths_output


def check_streams(c_client, c_group, normal, changed, env):
    c_output = execute([c_client, normal.address, changed.address, ROOT / "crates/openiec61850-server/tests/fixtures/multicast_schema.cid"], env)
    fixture = (ROOT / "crates/openiec61850-server/tests/fixtures/multicast_schema.cid").read_bytes()
    header = b'version="2007" revision="B" release="4"'
    if fixture.count(header) != 1:
        raise RuntimeError("Unexpected multicast fixture edition")
    editions = {"2007B4": 21}
    with tempfile.TemporaryDirectory() as directory:
        for name, selector, attributes in (
            ("Edition1", 1, b""),
            ("2007A", 20, b'version="2007" revision="A"'),
            ("2007B", 20, b'version="2007" revision="B"'),
            ("2007C5", 22, b'version="2007" revision="C" release="5"'),
        ):
            path = Path(directory) / (name + ".cid")
            path.write_bytes(fixture.replace(header, attributes))
            result = execute([c_client, normal.address, changed.address, path, str(selector)], env)
            if result != c_output:
                raise RuntimeError(f"Incomplete {name} multicast admission: {result}")
            editions[name] = selector
    c_group_output = execute([c_group, normal.address, changed.address, ROOT / "crates/openiec61850-server/tests/fixtures/multicast_schema.cid"], env)
    c_marker = "MULTICAST C ABI PASS families=2 admitted=4 typed=2 identity=1 backpressure=2 foreign=2 changed=2 pending_drop=2 cancellation=2 short_output=2 source_identity=2 quota=2 history=2"
    physical_marker = "PHYSICAL C ABI PASS families=2 provenance=2 arrays=2 backpressure=2 foreign=2 mapping_retired=2 source_retired=2 history=2"
    if c_output.splitlines() != [c_marker, physical_marker]:
        raise RuntimeError("Incomplete C ABI consumer acceptance: " + c_output)
    c_group_marker = "MULTICAST C GROUP PASS mixed=1 transfer=2 quota=2 foreign=2 stale_stream=2 stale_connection=1 backpressure=1 cancellation=2 changed=1 history=2 facade=2"
    if c_group_output.splitlines() != [c_group_marker]:
        raise RuntimeError("Incomplete C group consumer acceptance: " + c_group_output)
    return c_output, c_group_output, editions, c_marker, physical_marker, c_group_marker


def main():
    windows = os.name == "nt"
    suffix = "" if windows else "-linux"
    extension = ".exe" if windows else ""
    link = ["-lws2_32", "-lwinmm"] if windows else ["-pthread", "-lpcap"]
    evidence = ROOT / f"target/interop/multicast-schema{suffix}.json"
    evidence.parent.mkdir(parents=True, exist_ok=True)
    publish(evidence, {"complete": False, "peer": PIN})
    require_loopback_tcp()
    source = ROOT / ".standards/upstream/libiec61850"
    if execute(["git", "-C", source, "rev-parse", "HEAD"]).strip() != PIN or execute(["git", "-C", source, "status", "--porcelain"]).strip():
        raise RuntimeError("Unexpected or dirty comparison source")
    build = ROOT / f"target/upstream-multicast-schema-build{suffix}"
    execute(["cmake", "-S", source, "-B", build, "-G", "MinGW Makefiles" if windows else "Unix Makefiles",
             "-DCMAKE_POLICY_VERSION_MINIMUM=3.5", "-DCMAKE_BUILD_TYPE=Release",
             "-DBUILD_EXAMPLES=OFF", "-DBUILD_TESTS=OFF",
             "-DCONFIG_IEC61850_L2_GOOSE=OFF", "-DCONFIG_IEC61850_L2_SMV=OFF",
             "-DDEBUG_COTP=OFF", "-DDEBUG_ISO_SERVER=OFF"])
    cache = (build / "CMakeCache.txt").read_text(encoding="utf-8")
    if ("CMAKE_HOME_DIRECTORY:INTERNAL=" + source.as_posix()).casefold() not in cache.casefold():
        raise RuntimeError("Wrong comparison build identity")
    config = (build / "config/stack_config.h").read_text(encoding="utf-8")
    for define in ("CONFIG_INCLUDE_GOOSE_SUPPORT 1", "CONFIG_IEC61850_SAMPLED_VALUES_SUPPORT 1",
                   "CONFIG_IEC61850_L2_GOOSE 0", "CONFIG_IEC61850_L2_SMV 0", "CONFIG_MMS_SINGLE_THREADED 1"):
        if "#define " + define + "\n" not in config:
            raise RuntimeError("Comparison requires MMS controls enabled and L2 publishing disabled: " + define)
    before = sources()
    execute(["cmake", "--build", build, "--target", "iec61850", "--parallel", "2"])
    peer = evidence.parent / f"upstream_multicast_schema_server{extension}"
    includes = ("hal/inc", "src/common/inc", "src/mms/inc", "src/iec61850/inc", "src/tls", "src/logging")
    execute(["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-I" + str(build / "config")]
            + ["-I" + str(source / item) for item in includes]
            + [ROOT / "tests/interop/upstream_multicast_schema_server.c", build / "src/libiec61850.a",
               build / "hal/libhal.a", *link, "-o", peer])
    mutation_peer = evidence.parent / f"upstream_multicast_mutation_server{extension}"
    execute(["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-I" + str(build / "config")]
            + ["-I" + str(source / item) for item in includes + ("src/mms/inc_private",)]
            + [ROOT / "tests/interop/upstream_multicast_mutation_server.c", build / "src/libiec61850.a",
               build / "hal/libhal.a", *link, "-o", mutation_peer])
    physical_peer = evidence.parent / f"upstream_physical_schema_server{extension}"
    execute(["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-I" + str(build / "config")]
            + ["-I" + str(source / item) for item in includes]
            + [ROOT / "tests/interop/upstream_physical_schema_server.c", build / "src/libiec61850.a",
               build / "hal/libhal.a", *link, "-o", physical_peer])
    client = build_client("openiec61850-mms")
    scl_client = build_client("openiec61850-server")
    execute(["cargo", "build", "--locked", "--offline", "-p", "openiec61850-ffi", "--all-features"])
    target = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target"))
    library = target / "debug" / ("openiec61850_ffi.dll" if windows else "libopeniec61850_ffi.so")
    native_env = os.environ.copy()
    search = "PATH" if windows else "LD_LIBRARY_PATH"
    native_env[search] = os.pathsep.join(filter(None, (str(library.parent), native_env.get(search))))
    c_client = evidence.parent / f"native_multicast_schema_client{extension}"
    physical_preparation = evidence.parent / f"native_scl_physical{extension}"
    execute(["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
             "-I" + str(ROOT / "crates/openiec61850-ffi/include"), ROOT / "tests/interop/native_scl_physical.c",
             library, "-o", physical_preparation])
    physical_paths = evidence.parent / f"native_scl_physical_paths{extension}"
    execute(["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
             "-I" + str(ROOT / "crates/openiec61850-ffi/include"), ROOT / "tests/interop/native_scl_physical_paths.c",
             library, "-o", physical_paths])
    preparation_output, paths_output = check_mapping(physical_preparation, physical_paths, native_env)
    execute(["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
             "-I" + str(ROOT / "crates/openiec61850-ffi/include"), ROOT / "tests/interop/native_multicast_schema_client.c",
             library, "-o", c_client])
    c_group = evidence.parent / f"native_multicast_group_client{extension}"
    execute(["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
             "-I" + str(ROOT / "crates/openiec61850-ffi/include"), ROOT / "tests/interop/native_multicast_group_client.c",
             library, "-o", c_group])
    with Peer(peer) as normal, Peer(peer, "changed") as changed:
        env = dict(native_env, OPENIEC61850_MULTICAST_SCHEMA_PEER=normal.address,
                   OPENIEC61850_MULTICAST_SCHEMA_CHANGED_PEER=changed.address,
                   OPENIEC61850_MULTICAST_SCHEMA_SERVER_EXE=str(peer),
                   OPENIEC61850_MULTICAST_MUTATION_SERVER_EXE=str(mutation_peer))
        c_output, c_group_output, editions, c_marker, physical_marker, c_group_marker = check_streams(c_client, c_group, normal, changed, env)
        client_output = execute([client, "--ignored", "--exact", "pinned_multicast_schema_peer", "--nocapture"], env)
        scl_output = execute([scl_client, "--ignored", "--exact", "pinned_scl_multicast_schema_peer", "--nocapture"], env)
    if client_output.splitlines().count(MARKER) != 1 or "test result: ok. 1 passed; 0 failed" not in client_output:
        raise RuntimeError("Incomplete client acceptance: " + client_output)
    if scl_output is None or scl_output.splitlines().count(SCL_MARKER) != 1 or "test result: ok. 1 passed; 0 failed" not in scl_output:
        raise RuntimeError("Incomplete SCL consumer acceptance: " + str(scl_output))
    stream_marker = "MULTICAST STREAM PASS families=2 identity=1 typed=2 backpressure=2 duplicate=2 foreign=2 retired=2 replacement=2 cancelled=2 eof=2"
    if scl_output.splitlines().count(stream_marker) != 1:
        raise RuntimeError("Incomplete guarded stream acceptance: " + scl_output)
    physical_rust_marker = "PHYSICAL RUST PASS families=2 provenance=2 arrays=2 backpressure=2 foreign=2 mapping_drop=2 source_retired=2 association_changed=2 eof=2 historical_refused=2"
    if scl_output.splitlines().count(physical_rust_marker) != 1:
        raise RuntimeError("Incomplete physical Rust acceptance: " + scl_output)
    group_marker = "MULTICAST GROUP PASS mixed=1 retirement=1 eof=1 stale_stream=2 stale_connection=1 report_injected=2 aggregate_quota=1 expiry_gate=2 all_paused_io=1 no_active_io=1"
    if scl_output.splitlines().count(group_marker) != 1:
        raise RuntimeError("Incomplete shared group acceptance: " + scl_output)
    context_marker = "MULTICAST GROUP CONTEXT PASS paused_cancel=1 isolated=1 report_preserved=1"
    if scl_output.splitlines().count(context_marker) != 1:
        raise RuntimeError("Incomplete per-client context acceptance: " + scl_output)
    mutation_marker = "MULTICAST LIVE MUTATION PASS profiles=2 cases=16 baseline=16 same_association=16 revocation=16 no_partial=16"
    mutation_peers = [line for line in scl_output.splitlines() if line.startswith("MULTICAST MUTATION PEER PASS connections=1 client_writes=0 mutations=1 reads=")]
    if scl_output.splitlines().count(mutation_marker) != 1 or len(mutation_peers) != 30:
        raise RuntimeError("Incomplete live model mutation acceptance: " + scl_output)
    report_mutation_marker = "REPORT LIVE MUTATION PASS profiles=2 cases=14 baseline=14 same_association=14 no_partial=14"
    if scl_output.splitlines().count(report_mutation_marker) != 1:
        raise RuntimeError("Incomplete report schema mutation acceptance: " + scl_output)
    stop_marker = "REPORT VERIFY STOP PASS profiles=2 cancelled=2 deadline=2 no_mms_io=4 no_partial=4"
    stop_peers = [line for line in scl_output.splitlines() if line.startswith("SCHEMA VERIFY STOP PEER PASS connections=1 client_writes=0 checkpoints=1 reads=")]
    if scl_output.splitlines().count(stop_marker) != 1 or len(stop_peers) != 4:
        raise RuntimeError("Incomplete verification stop acceptance: " + scl_output)
    with Peer(physical_peer) as physical:
        env = dict(os.environ, OPENIEC61850_PHYSICAL_SCHEMA_PEER=physical.address)
        physical_output = execute([scl_client, "--ignored", "--exact", "pinned_physical_composition_peer", "--nocapture"], env)
    physical_marker = "PHYSICAL COMPOSITION PASS families=2 nested=2 batches=12 malformed=2 retry=2 duplicate=2 quality=2 utc=2 sample_sync=1 absent=2 retired=2"
    if physical_output.splitlines().count(physical_marker) != 1 or "test result: ok. 1 passed; 0 failed" not in physical_output:
        raise RuntimeError("Incomplete nested physical composition: " + physical_output)
    physical_server_line = physical.acceptance()
    peer_line = normal.acceptance()
    changed_line = changed.acceptance()
    if before != sources():
        raise RuntimeError("Sources changed during run")
    publish(evidence, {"complete": True, "physical_composition": physical_marker, "physical_server": physical_server_line,
                       "physical_peer_sha256": hashlib.sha256(physical_peer.read_bytes()).hexdigest(), "physical_paths": paths_output.strip(), "peer": PIN, "project_sources": before,
                       "peer_sha256": hashlib.sha256(peer.read_bytes()).hexdigest(),
                       "mutation_peer_sha256": hashlib.sha256(mutation_peer.read_bytes()).hexdigest(),
                       "mutation_client": mutation_marker, "mutation_servers": mutation_peers,
                       "report_mutation_client": report_mutation_marker,
                       "report_verification_stop": stop_marker, "stop_servers": stop_peers,
                       "client_sha256": hashlib.sha256(client.read_bytes()).hexdigest(),
                       "scl_client_sha256": hashlib.sha256(scl_client.read_bytes()).hexdigest(),
                       "client": MARKER, "server": peer_line, "changed_server": changed_line,
                       "scl_client": SCL_MARKER, "stream_client": stream_marker,
                       "group_client": group_marker, "group_context": context_marker,
                       "source_editions": editions, "c_group": c_group_marker, "c_group_sha256": hashlib.sha256(c_group.read_bytes()).hexdigest(), "c_client": c_marker, "c_client_sha256": hashlib.sha256(c_client.read_bytes()).hexdigest(),
                       "library_sha256": hashlib.sha256(library.read_bytes()).hexdigest(),
                       "scope": "read-only GO/MS observations; isolated nested value/q/t Rust composition with caller-declared Quality13 raw mapping; owned Rust/C streams and mixed groups; injected Ethernet/report transport; isolated actual MMS loss; live model mutation via pinned test-only internal administration; no physical Ethernet"})
    print("MULTICAST SCL EDITIONS PASS", *editions, flush=True)
    print(c_group_output, end="", flush=True)
    print(c_output, end="", flush=True)
    print(preparation_output, end="", flush=True)
    print(physical_output, end="", flush=True)
    print(client_output, end="", flush=True)
    print(scl_output, end="", flush=True)


if __name__ == "__main__":
    main()
