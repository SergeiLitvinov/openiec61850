"""Verify owned StdIedServer BRCB delivery/reconnect/GI with an independent pinned C client."""
from pathlib import Path
import argparse
import hashlib
import os
import platform
import socket
import subprocess
import sys
from peer_environment import require_loopback_tcp
from owned_report_results import observations, summary, publish, pressure_observations, loss_observations

ROOT = Path(__file__).resolve().parents[2]
PIN = "664aa00b447292afdf86330745df1b25328aa98f"


def run(command, env=None):
    result = subprocess.run([str(x) for x in command], cwd=ROOT, env=env, capture_output=True,
                            text=True, encoding="utf-8", errors="replace", timeout=900)
    if result.returncode:
        raise RuntimeError(result.stdout[-16000:] + result.stderr[-16000:])
    return result.stdout


def hosted_c_editions(peer, windows, independent=False):
    run(["cargo", "build", "--locked", "-p", "openiec61850-ffi"])
    library = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target")) / "debug"
    server = peer.with_name("native_report_edition_server" + (".exe" if windows else ""))
    run(["gcc", "-std=c11", "-Wall", "-Wextra", "-Werror",
         "-Icrates/openiec61850-ffi/include", "tests/interop/native_report_edition_server.c",
         "-L" + str(library), "-lopeniec61850_ffi", "-o", server])
    env = os.environ.copy()
    search = "PATH" if windows else "LD_LIBRARY_PATH"
    env[search] = os.pathsep.join(filter(None, (str(library), env.get(search))))
    profiles = [("ed1", 1, 0), ("2007A", 2, 3), ("2007B", 2, 3),
                ("2007B4", 3, 3), ("2007C5", 3, 3)]
    profiles += [(source, edition, flags) for source in ("static", "scl")
                 for edition in (1, 2, 3) for flags in range(1 if edition == 1 else 4)]
    profiles.append(("scl", 0, 0))
    peers = [(peer, "UPSTREAM")]
    if independent:
        from independent_mms import build_peer
        peers.append((build_peer("edition-client"), "INDEPENDENT"))
    for client, label in peers:
        check_editions(client, label, profiles, server, env)


def check_editions(peer, label, profiles, server, env):
    for source, edition, flags in profiles:
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            port = reservation.getsockname()[1]
        with subprocess.Popen([server, f"127.0.0.1:{port}", str(edition), str(flags), source],
                              stdout=subprocess.PIPE, text=True, env=env) as process:
            try:
                if process.stdout.readline().strip() != "LISTENING":
                    raise RuntimeError(f"{source} server startup failed for edition {edition}, flags {flags}")
                mode = f"--edition-{flags & 1}{flags >> 1}" if edition else "--default-schema"
                if source not in ("static", "scl"):
                    mode = "--indexed-1" if source == "ed1" else "--indexed-2"
                result = subprocess.run([peer, str(port), mode], capture_output=True, text=True, timeout=60)
                if result.returncode or f"{label} REPORT EDITION PASS" not in result.stdout.splitlines():
                    raise RuntimeError(f"{source} report edition {edition}, flags {flags}: {result.stderr}")
                if process.wait(timeout=10):
                    raise RuntimeError("C server failed after disconnect")
            finally:
                if process.poll() is None:
                    process.kill()
    print(f"PASS hosted C server / pinned {label.lower()}: 9 static + 9 SCL schemas + default + 5 indexed XML profiles", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    workload = parser.add_mutually_exclusive_group()
    workload.add_argument("--budgets", action="store_true", help="Release memory/latency budgets during sustained MMS service, pressure and reconnect")
    workload.add_argument("--load", action="store_true", help="Full 3x3 TCP drain/second-client/cancellation matrix")
    workload.add_argument("--pressure", action="store_true", help="Deterministic driver WouldBlock/short-write tests with the real TCP peer")
    workload.add_argument("--disconnect", action="store_true", help="Real process/socket loss with a held frame and replacement consumer")
    workload.add_argument("--kernel", action="store_true", help="Drain and reconnect after actual kernel WouldBlock during BRCB replay")
    workload.add_argument("--wire-pdu", action="store_true", help="Verify Initiate local detail and report PDU lengths with upstream raw MMS callbacks")
    parser.add_argument("--repetitions", type=int, choices=range(1,11), default=3)
    parser.add_argument("--release", action="store_true")
    parser.add_argument("--independent-editions", action="store_true", help="Repeat hosted report profiles with pinned csp0924")
    parser.add_argument("--independent-delivery", action="store_true", help="Run paired URCB/BRCB delivery and interrupted segment replay")
    parser.add_argument("--paired-journal", action="store_true", help="Compare hosted ReadJournal pages with both pinned clients")
    args = parser.parse_args()
    if args.paired_journal and len(sys.argv) != 2:
        parser.error("--paired-journal must be used alone")
    if args.independent_delivery and len(sys.argv) != 2:
        parser.error("--independent-delivery must be used alone")
    if args.independent_editions and not args.wire_pdu:
        parser.error("--independent-editions requires --wire-pdu")
    if sys.platform not in ("win32", "linux"):
        parser.error("The pinned peer harness supports Windows GNU and Linux")
    if args.budgets and not args.release:
        parser.error("--budgets requires --release")
    windows = sys.platform == "win32"
    suffix = "" if windows else "-linux"
    destination = ROOT / f"target/owned-report-load{suffix}"
    mode = "release" if args.release else "debug"
    result_path = destination / (("budgets-" if args.budgets else "loss-" if args.disconnect else "pressure-" if args.pressure else "") + mode+".json")
    if args.budgets or args.load or args.pressure or args.disconnect:
        destination.mkdir(parents=True, exist_ok=True)
        publish(result_path, {"complete":False, "mode":mode, "planned":2 if args.budgets or args.pressure or args.disconnect else 9*args.repetitions})
    require_loopback_tcp()
    snapshot = source_snapshot()
    source = ROOT / ".standards/upstream/libiec61850"
    if run(["git", "-C", source, "rev-parse", "HEAD"]).strip() != PIN or run(["git", "-C", source, "status", "--porcelain"]).strip():
        raise RuntimeError("Unexpected or dirty comparison source")
    args.wire_pdu |= args.independent_delivery
    profile = "wire" if args.wire_pdu else "quiet"
    build = ROOT / f"target/upstream-report-{profile}-build{suffix}"
    # Report clients are polled to completion before reading stdout. The shared peer
    # build enables COTP tracing, which can fill that pipe during a large replay.
    run(["cmake", "-S", source, "-B", build,
         "-G", "MinGW Makefiles" if windows else "Unix Makefiles",
         "-DCMAKE_BUILD_TYPE=Release", "-DBUILD_EXAMPLES=OFF", "-DBUILD_TESTS=OFF",
         "-DDEBUG_COTP=OFF", "-DDEBUG_ISO_CLIENT=OFF", "-DDEBUG_ISO_SERVER=OFF",
         "-DCONFIG_MMS_RAW_MESSAGE_LOGGING=" + ("ON" if args.wire_pdu else "OFF"),
         *(["-DCONFIG_IEC61850_L2_GOOSE=OFF", "-DCONFIG_IEC61850_L2_SMV=OFF"] if windows else [])])
    if args.wire_pdu:
        if "#define CONFIG_MMS_RAW_MESSAGE_LOGGING 1" not in (build / "config/stack_config.h").read_text():
            raise RuntimeError("Independent build did not enable raw MMS callbacks")
    if ("CMAKE_HOME_DIRECTORY:INTERNAL=" + source.as_posix()).casefold() not in (build / "CMakeCache.txt").read_text().casefold():
        raise RuntimeError("Wrong independent build identity")
    run(["cmake", "--build", build, "--target", "iec61850", "--parallel", "2"])
    peer_name = "upstream_owned_report_wire_client" if args.wire_pdu else "upstream_owned_report_client"
    if args.paired_journal:
        peer_name = "upstream_journal_pages"
    peer = ROOT / "target/interop" / (peer_name + (".exe" if windows else ""))
    peer.parent.mkdir(parents=True, exist_ok=True)
    includes = ("hal/inc", "src/common/inc", "src/mms/inc", "src/iec61850/inc", "src/tls", "src/logging")
    platform_libs = ["-lws2_32", "-lwinmm"] if windows else ["-pthread", "-lpcap"]
    run(["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-I" + str(build / "config")]
        + ["-I" + str(source / item) for item in includes]
        + [ROOT / "tests/interop" / ("upstream_journal_pages.c" if args.paired_journal else "upstream_owned_report_client.c"), build / "src/libiec61850.a",
           build / "hal/libhal.a"] + platform_libs + ["-o", peer])
    print("PEER", PIN, "SHA256", hashlib.sha256(peer.read_bytes()).hexdigest(), flush=True)
    if args.paired_journal:
        from independent_mms import build_peer
        clients = dict(OPENIEC61850_UPSTREAM_JOURNAL=str(peer),
                       OPENIEC61850_INDEPENDENT_JOURNAL=build_peer("journal-client"))
        output = run(["cargo", "test", "--locked", "-p", "openiec61850-server", "--lib",
                      "paired_journal_pages", "--", "--ignored", "--nocapture"], dict(os.environ, **clients))
        if any(name + " JOURNAL PAGES PASS" not in output for name in clients):
            raise RuntimeError("Missing journal checks")
        print(output)
        return
    if args.independent_delivery:
        from independent_mms import build_peer
        clients = dict(OPENIEC61850_OWNED_REPORT_CLIENT=str(peer),
                       OPENIEC61850_INDEPENDENT_REPORT_CLIENT=build_peer("delivery-client"))
        output = run(["cargo", "test", "--locked", "-p", "openiec61850-server", "--lib",
                      "independent_report_delivery", "--", "--ignored", "--nocapture", "--test-threads=1"],
                     dict(os.environ, **clients))
        if any(name + " REPORT DELIVERY PASS" not in output for name in clients):
            raise RuntimeError("Missing delivery checks")
        if any(label + " INTERRUPTED REPLAY PASS" not in output for label in ("UPSTREAM", "INDEPENDENT")):
            raise RuntimeError("Missing interrupted replay checks")
        if output.splitlines().count("BRCB TCP CUT admitted=3 connections=0 replayed=2") != 2:
            raise RuntimeError("Missing server-side TCP cut evidence")
        print(output)
        return
    if args.wire_pdu:
        hosted_c_editions(peer, windows, args.independent_editions)
    output = run(["cargo", "test", "--locked", *(["--release"] if args.release else []), "-p", "openiec61850-server", "--lib",
                  "--", "--ignored", "--nocapture", "--test-threads=1",
                  *(["pinned_upstream_owned_report_budgets"] if args.budgets else
                    ["pinned_upstream_owned_report_disconnect"] if args.disconnect else
                    ["pinned_upstream_owned_report_kernel"] if args.kernel else
                    ["pinned_upstream_owned_report_load"] if args.load else
                    ["pinned_upstream_owned_report_pressure"] if args.pressure else
                    ["pinned_upstream_owned_report_client", "pinned_upstream_owned_report_branch",
                     "pinned_upstream_owned_report_editions", "pinned_upstream_owned_report_identifier_limit", "pinned_upstream_owned_report_set_migration",
                     *(["pinned_upstream_owned_report_resegmentation", "pinned_upstream_owned_segment_disconnect"] if args.wire_pdu else [])])],
                 dict(os.environ, OPENIEC61850_OWNED_REPORT_CLIENT=str(peer), OPENIEC61850_OWNED_REPORT_REPEATS=str(args.repetitions)))
    if args.wire_pdu and any(
        f"UPSTREAM REPORT PDU PASS phase={phase} detail={detail}" not in output
        for phase, detail in enumerate((2048, 512))
    ):
        raise RuntimeError("Both independent wire-PDU observations are required")
    if args.wire_pdu and "UPSTREAM BRCB RESEGMENT PASS" not in output:
        raise RuntimeError("Independent resegmentation observation is required")
    if args.wire_pdu and "UPSTREAM INTERRUPTED REPLAY PASS" not in output:
        raise RuntimeError("Missing independent reconnect after an incomplete segmented report")
    if args.kernel:
        print(output, flush=True)
        if any(output.count(f"OWNED KERNEL PASS reconnect={mode} ") != 1
               for mode in ("false", "true")):
            raise RuntimeError("Kernel saturation profile did not run")
        return
    if args.budgets:
        print(output, flush=True)
        rows = loss_observations(output)
        hosts = [dict(field.split("=") for field in line.split("BUDGET HOST ", 1)[1].split())
                 for line in output.splitlines() if "BUDGET HOST " in line]
        clients = [line.split("BUDGET CLIENT ", 1)[1] for line in output.splitlines() if "BUDGET CLIENT " in line]
        if len(hosts) != 2 or len(clients) != 2 or snapshot != source_snapshot():
            raise RuntimeError("Incomplete or inconsistent host budget evidence")
        for row, host, client in zip(rows, hosts, clients):
            row["host_budget"] = {key:int(value) for key,value in host.items()}
            row["sustained"] = {key:int(value) for key,value in (field.split("=") for field in client.split())}
            if (row["host_budget"]["fresh"] != row["fresh"] or row["sustained"]["cycles"] != 12
                    or row["sustained"]["elapsed_us"] < 60_000_000):
                raise RuntimeError("Wrong sustained profile")
        publish(result_path, {"complete":True, "mode":mode, "upstream":PIN, "project_sources":snapshot,
                              "system":platform.platform(), "observations":rows})
        return
    if args.pressure or args.disconnect:
        rows = loss_observations(output) if args.disconnect else pressure_observations(output)
        if snapshot != source_snapshot():
            raise RuntimeError("Project sources changed during pressure profiles")
        publish(result_path, {"complete":True, "mode":mode, "upstream":PIN,
            "project_sources":snapshot, "peer_sha256":hashlib.sha256(peer.read_bytes()).hexdigest(),
            "scope":("actual peer-process/socket loss while a frame is held; replacement consumer explicitly replays all retained history and remaining events; local queue admission is not remote receipt" if args.disconnect else "real loopback TCP with driver WouldBlock and 31-byte short-write injection; original quotas; fresh/replay retry after cancel/deadline and appended event"),
            "observations":rows})
        print(output,flush=True)
        print("OWNED LOSS PASS 2 profiles" if args.disconnect else "OWNED PRESSURE PASS 2 profiles",mode,flush=True)
        return
    if args.load:
        rows = observations(output, args.repetitions, args.release)
        if snapshot != source_snapshot():
            raise RuntimeError("Project sources changed during the workload")
        publish(destination / (mode + ".json"), {
            "complete":True, "mode":mode, "upstream":PIN,
            "project_sources":snapshot, "repetitions":args.repetitions,
            "peer_sha256":hashlib.sha256(peer.read_bytes()).hexdigest(),
            "system":platform.platform(), "machine":platform.machine(), "rustc":run(["rustc","-Vv"]),
            "clock":("Rust Instant / client QPC" if windows else "Rust Instant / client CLOCK_MONOTONIC")
                    + "; unsynchronised simulated UTC",
            "scope":"all synchronous server polls; emitting subset; caller-boundary cancellation; setup excluded; requested allocation bytes are cumulative, not peak/live memory",
            "observations":rows, "summary":summary(rows),
        })
        print(output, flush=True)
        print("OWNED LOAD PASS", len(rows), "observations", mode, flush=True)
        return
    for marker in ("UPSTREAM OWNED REPORT PASS initial=16 resumed=4 gi=1 entryid=1 sequence=1 timestamp=1 release=2",
                   "OWNED IED REPORT PASS history=17 pending=0",
                   "UPSTREAM REPORT IDENTIFIER LIMIT PASS",
                   "OWNED BRCB REINSTALL PASS survivor_history=17 restored_history=0",
                   "UPSTREAM BRCB ASSOCIATION HANDOVER PASS",
                   "UPSTREAM BRCB MOVE PASS",
                   "UPSTREAM BRCB RENAME PASS",
                   "UPSTREAM BRANCH REPORT PASS confrev=8 gi=2 dchg=1 unselected=0 replay=1",
                   "UPSTREAM SET MOVE BEFORE PASS", "UPSTREAM SET MOVE AFTER PASS",
                   "UPSTREAM SET REINSTALL PASS"):
        if marker not in output:
            raise RuntimeError("Missing owned report acceptance: " + marker + "\n" + output)
    print(output, flush=True)


def source_snapshot():
    paths = run(["git", "ls-files", "-co", "--exclude-standard", "-z"]).split("\0")
    digest, count = hashlib.sha256(), 0
    for relative in sorted(set(paths)):
        if not relative or not (relative.startswith(("crates/", "tests/", "tools/", ".cargo/")) or relative in ("Cargo.toml", "Cargo.lock")):
            continue
        path = ROOT / relative
        if not path.is_file():
            continue
        digest.update(relative.encode("utf-8") + b"\0" + hashlib.sha256(path.read_bytes()).digest())
        count += 1
    return {"git_head":run(["git","rev-parse","HEAD"]).strip(), "files":count, "sha256":digest.hexdigest()}


if __name__ == "__main__":
    main()
