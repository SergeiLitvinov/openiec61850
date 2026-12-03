"""Run the same Rust MMS client against independently built loopback MMS servers."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import queue
import subprocess
import sys
import threading

ROOT = Path(__file__).resolve().parents[2]
PEERS = {
    "otfabric": ("go-mms", "7f639f4d4b058f89578366f5692e2f7192c8e91d"),
    "sigma": ("iec61850-sim", "92530d85723c40afd8514ec45e3b89184a5eae1e"),
}


def run_one_test(command, test_name, env, timeout):
    result = subprocess.run(command, cwd=ROOT, env=env, timeout=timeout, text=True,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    print(result.stdout, end="", flush=True)
    result.check_returncode()
    passed = [line for line in result.stdout.splitlines()
              if line.startswith("test ") and line.endswith(" ... ok")]
    names = [line.removeprefix("test ").removesuffix(" ... ok").split("::")[-1] for line in passed]
    if names.count(test_name) != 1:
        raise RuntimeError(f"expected exactly one passing {test_name} test, got {passed!r}")


def run_peer(server, client, mode):
    proc = subprocess.Popen([server], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    try:
        ready = queue.Queue()
        reader = threading.Thread(target=lambda: ready.put(proc.stdout.readline().strip()), daemon=True)
        reader.start()
        addr = ready.get(timeout=10)
        if not addr.startswith("127.0.0.1:") or not addr[10:].isdigit():
            raise RuntimeError(f"{mode} readiness failed: {addr!r}")
        env = dict(os.environ, OPENIEC_SELECTED_PEER=addr, OPENIEC_SELECTED_MODE=mode)
        run_one_test([client, "--ignored", "--exact", "independent_selected_workflow", "--nocapture"],
                     "independent_selected_workflow", env, 25)
        output, _ = proc.communicate("\n", timeout=5)
        if proc.returncode or (mode == "otfabric" and "SERVER PARENT PASS" not in output):
            raise RuntimeError(f"{mode} server validation failed: {output}")
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()


def run_open61850(wheel, client):
    expected = "e6dfbce9895b593ac9b0e841c140186957dc4a87ac35d209006b34c525bb336a"
    if hashlib.sha256(wheel.read_bytes()).hexdigest() != expected:
        raise ValueError("expected open61850 0.9.29 release wheel")
    sys.path.insert(0, str(wheel.resolve()))
    from open61850.data import ArrayData, IntData
    from open61850.mms.pdu import ObjectName
    from open61850.mms.types import ArrayType, PrimitiveType, StructureType
    from open61850.server import IedModel, MmsServer
    from open61850.server.model import _build

    parent = ObjectName("LLN0$SP$values", "LD0")
    array = ArrayType(3, PrimitiveType("integer", 32))
    shape = StructureType([("SP", StructureType([("values", array)]))])
    model = IedModel()
    model.logical_devices["LD0"] = {"LLN0": _build("LLN0", shape, None, "SP")}
    initial = ArrayData([IntData(i) for i in [1, 2, 3]])
    model.set(parent, initial)
    model.data_sets[ObjectName("whole", "LD0")] = [parent]
    peer = MmsServer(model, host="127.0.0.1", port=0, reports=False, controls=False)
    peer.start()
    try:
        name = "open61850_static_list_and_dynamic_rejection"
        run_one_test([client, "--ignored", "--exact", name, "--nocapture"], name,
                     dict(os.environ, OPENIEC_SELECTED_PEER=f"127.0.0.1:{peer.port}"), 25)
        if model.get(parent) != initial:
            raise RuntimeError("parent array was not restored")
    finally:
        peer.stop()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--peers", type=Path, default=ROOT/"target/r13-peers")
    parser.add_argument("--build-for", choices=["windows", "linux"], help="build pinned Go peers only (amd64)")
    parser.add_argument("--writable-peer", metavar="LOOPBACK:PORT",
                        help="run the positive R1.3 probe against a disposable external fixture")
    parser.add_argument("--open61850-wheel", type=Path, help="run the pinned Python server profile only")
    args = parser.parse_args()
    if args.open61850_wheel and (args.build_for or args.writable_peer):
        parser.error("--open61850-wheel selects a separate server profile")
    if args.build_for and args.writable_peer:
        parser.error("--writable-peer runs an existing server fixture and cannot be used with --build-for")
    system = args.build_for or platform.system().lower()
    if not args.build_for:
        cargo = subprocess.check_output(["cargo","test","--locked","--offline","-p","openiec61850-mms",
                "--all-features","--test","selected_peer","--no-run","--message-format=json"],cwd=ROOT,text=True)
        client, = [row["executable"] for row in map(json.loads, cargo.splitlines())
                   if row.get("executable") and row["target"]["name"]=="selected_peer"]
        if args.open61850_wheel:
            run_open61850(args.open61850_wheel, client)
            return
        if args.writable_peer:
            run_one_test([client, "--ignored", "--exact", "writable_named_branch_peer", "--nocapture"],
                         "writable_named_branch_peer", dict(os.environ, OPENIEC_SELECTED_PEER=args.writable_peer), 25)
            return
        run_one_test(["cargo", "test", "--locked", "--offline", "-p", "openiec61850-server",
                        "--lib", "writable_branch_probe_over_tcp", "--", "--ignored", "--nocapture"],
                       "writable_branch_probe_over_tcp", dict(os.environ, OPENIEC_BRANCH_PROBE=client), 240)
    for mode,(directory,pin) in PEERS.items():
        source=args.peers/directory
        binary=args.peers/(mode+"-"+system+(".exe" if system=="windows" else ""))
        if args.build_for:
            if subprocess.check_output(["git","rev-parse","HEAD"],cwd=source,text=True).strip()!=pin or subprocess.check_output(["git","status","--porcelain"],cwd=source):
                raise RuntimeError(f"Expected clean {directory} at {pin}")
            subprocess.run(["go","build","-mod=readonly","-o",binary.resolve(),ROOT/"tests/interop"/(mode+"_selected_peer.go")],
                           cwd=source,env=dict(os.environ,GOOS=system,GOARCH="amd64",CGO_ENABLED="0"),check=True)
        else:
            print(mode,system,hashlib.sha256(binary.read_bytes()).hexdigest(),flush=True)
            run_peer(binary,client,mode)
            if mode == "sigma":
                run_one_test(
                    ["cargo", "test", "--locked", "--offline", "-p", "openiec61850-server",
                     "--lib", "independent_client_branch_write_over_tcp", "--", "--ignored", "--nocapture"],
                    "independent_client_branch_write_over_tcp",
                    dict(os.environ, OPENIEC_SELECTED_CLIENT=str(binary.resolve())), 240)


if __name__=="__main__":
    main()
