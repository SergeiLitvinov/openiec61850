"""Native C SCL report consumer and server against our DLL; Windows GNU local evidence."""
from pathlib import Path
import os
import shutil
import socket
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]

def main():
    if sys.platform != "win32":
        raise RuntimeError("This local native smoke harness requires Windows GNU")
    output = ROOT / "target/native-scl-report"
    output.mkdir(parents=True, exist_ok=True)
    library = ROOT / "target/debug/openiec61850_ffi.dll"
    executable = output / "native_scl_report.exe"
    compiler = os.environ.get("CC") or shutil.which("gcc")
    if not compiler:
        raise RuntimeError("Set CC to a Windows GNU C compiler executable, or add gcc to PATH")
    subprocess.run([compiler, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
        "-I" + str(ROOT / "crates/openiec61850-ffi/include"),
        str(ROOT / "tests/interop/native_scl_report.c"), str(library), "-o", str(executable)], check=True)
    env = os.environ.copy()
    env["PATH"] = str(library.parent) + ";" + env["PATH"]
    engineering = output / "native_scl_engineering.exe"
    subprocess.run([compiler,"-std=c11","-O2","-Wall","-Wextra","-Werror",
        "-I"+str(ROOT/"crates/openiec61850-ffi/include"),str(ROOT/"tests/interop/native_scl_engineering.c"),
        str(library),"-o",str(engineering)],check=True)
    result=subprocess.run([str(engineering)],env=env,capture_output=True,text=True,check=True,timeout=15,
                          creationflags=subprocess.CREATE_NO_WINDOW)
    if result.stdout!="NATIVE SCL ENGINEERING PASS client_owner=1 inputs=3 members=2 source=1 detached=1 report_origin=1 multicast_origin=1 controlled=1 inspection=1 source_link=1 fcda_path=1\n":
        raise RuntimeError("Incomplete native engineering evidence: "+result.stdout+result.stderr)
    print(result.stdout,end="",flush=True)
    inspection_graph = output / "native_scl_inspection_graph.exe"
    subprocess.run([compiler,"-std=c11","-O2","-Wall","-Wextra","-Werror",
        "-I"+str(ROOT/"crates/openiec61850-ffi/include"),str(ROOT/"tests/interop/native_scl_inspection_graph.c"),
        str(library),"-o",str(inspection_graph)],check=True)
    result=subprocess.run([str(inspection_graph),str(ROOT/"crates/openiec61850-scl/tests/fixtures/v1/inspection_links.scd")],
        env=env,capture_output=True,text=True,check=True,timeout=30,creationflags=subprocess.CREATE_NO_WINDOW)
    if result.stdout!="NATIVE SCL INSPECTION GRAPH PASS unverified=1 strict=1 source=1 opaque=1 incomplete=1 forward=5 reverse=2 foreign=1 quota=1\n":
        raise RuntimeError("Incomplete native diagnostic-graph evidence: "+result.stdout+result.stderr)
    print(result.stdout,end="",flush=True)
    fcda_paths = output / "native_scl_fcda_paths.exe"
    instances = output / "native_scl_instances.exe"
    subprocess.run([compiler,"-std=c11","-O2","-Wall","-Wextra","-Werror",
        "-I"+str(ROOT/"crates/openiec61850-ffi/include"),str(ROOT/"tests/interop/native_scl_instances.c"),
        str(library),"-o",str(instances)],check=True)
    result=subprocess.run([str(instances),str(ROOT/"crates/openiec61850-scl/tests/fixtures/v1/instance_navigation.cid")],
        env=env,capture_output=True,text=True,check=True,timeout=30,creationflags=subprocess.CREATE_NO_WINDOW)
    if result.stdout!=("NATIVE SCL ENUM CHOICES PASS\n"
                       "NATIVE SCL SCALAR METADATA PASS\n"
                       "NATIVE SCL OBJREF PASS profile=0 batch=9 exact=1 arrays=1 atomic=1\n"
                       "NATIVE SCL INSTANCES PASS prepared=1 ownership=1 source=1 profiles=13 arrays=1 defaults=1 groups=1 reverse=1 quota=1 foreign=1\n"):
        raise RuntimeError("Incomplete native original-instance evidence: "+result.stdout+result.stderr)
    print(result.stdout,end="",flush=True)
    subprocess.run([compiler,"-std=c11","-O2","-Wall","-Wextra","-Werror",
        "-I"+str(ROOT/"crates/openiec61850-ffi/include"),str(ROOT/"tests/interop/native_scl_fcda_paths.c"),
        str(library),"-o",str(fcda_paths)],check=True)
    result=subprocess.run([str(fcda_paths),str(ROOT/"crates/openiec61850-scl/tests/fixtures/v1/source_paths.scd")],
        env=env,capture_output=True,text=True,check=True,timeout=15,creationflags=subprocess.CREATE_NO_WINDOW)
    if result.stdout!="NATIVE SCL FCDA PATHS PASS source=1 dimensions=3 fc=1 capacity=1 cancellation=1 quota=1 whole_array=1 fc_tree=1\n":
        raise RuntimeError("Incomplete native FCDA-path evidence: "+result.stdout+result.stderr)
    print(result.stdout,end="",flush=True)
    legacy = output / "native_scl_legacy_inspection.exe"
    subprocess.run([compiler,"-std=c11","-O2","-Wall","-Wextra","-Werror",
        "-I"+str(ROOT/"crates/openiec61850-ffi/include"),str(ROOT/"tests/interop/native_scl_legacy_inspection.c"),
        str(library),"-o",str(legacy)],check=True)
    result=subprocess.run([str(legacy),str(ROOT/"crates/openiec61850-scl/tests/fixtures/v1/legacy_templates.xml")],
        env=env,capture_output=True,text=True,check=True,timeout=15,creationflags=subprocess.CREATE_NO_WINDOW)
    if result.stdout!="NATIVE SCL LEGACY INSPECTION PASS unverified=1 edition_unknown=1 source=1 opaque=1 nested=1 fc=1 whole=1 strict=1 duplicate=1\n":
        raise RuntimeError("Incomplete native legacy-inspection evidence: "+result.stdout+result.stderr)
    print(result.stdout,end="",flush=True)
    array_paths = output / "native_scl_array_paths.exe"
    subprocess.run([compiler,"-std=c11","-O2","-Wall","-Wextra","-Werror",
        "-I"+str(ROOT/"crates/openiec61850-ffi/include"),str(ROOT/"tests/interop/native_scl_array_paths.c"),
        str(library),"-o",str(array_paths)],check=True)
    result=subprocess.run([str(array_paths),str(ROOT/"crates/openiec61850-scl/tests/fixtures/v1/extref_arrays.cid")],
        env=env,capture_output=True,text=True,check=True,timeout=15,creationflags=subprocess.CREATE_NO_WINDOW)
    if result.stdout!="NATIVE SCL ARRAY PATHS PASS steps=3 index=1,2,3 source=1 detached=1 refusal=1 cancellation=1 quota=1 inspection=1\n":
        raise RuntimeError("Incomplete native array-path evidence: "+result.stdout+result.stderr)
    print(result.stdout,end="",flush=True)
    profiles = output / "native_scl_type_profiles.exe"
    subprocess.run([compiler,"-std=c11","-O2","-Wall","-Wextra","-Werror",
        "-I"+str(ROOT/"crates/openiec61850-ffi/include"),str(ROOT/"tests/interop/native_scl_type_profiles.c"),
        str(library),"-o",str(profiles)],check=True)
    result=subprocess.run([str(profiles)],env=env,capture_output=True,text=True,check=True,timeout=15,
                          creationflags=subprocess.CREATE_NO_WINDOW)
    if result.stdout!="NATIVE SCL TYPE PROFILES PASS default=1 legacy=1 unsupported=1 output=1 retained=1\n":
        raise RuntimeError("Incomplete native type-profile evidence: "+result.stdout+result.stderr)
    print(result.stdout,end="",flush=True)
    caller_plan = output / "native_scl_caller_plan.exe"
    subprocess.run([compiler,"-std=c11","-O2","-Wall","-Wextra","-Werror",
        "-I"+str(ROOT/"crates/openiec61850-ffi/include"),str(ROOT/"tests/interop/native_scl_caller_plan.c"),
        str(library),"-o",str(caller_plan)],check=True)
    result=subprocess.run([str(caller_plan),str(ROOT/"crates/openiec61850-scl/tests/fixtures/server/caller_control.icd"),
        str(ROOT/"crates/openiec61850-scl/tests/fixtures/server/caller_producers.icd"),
        str(ROOT/"crates/openiec61850-scl/tests/fixtures/server/caller_settings.icd")],
        env=env,capture_output=True,text=True,check=True,timeout=30,creationflags=subprocess.CREATE_NO_WINDOW)
    if result.stdout!="NATIVE SCL CALLER PLAN PASS variables=7 controls=1 mode=4 hierarchy=6 detached=1 quota=1 startup=1 reports=2 logging=1 settings=1 settings_mms=1 settings_publication=1 settings_ied_publication=1 ied_logs=1 settings_ied_logs_publication=1 scl_log_rebind=1 scl_log_model_refresh_refusal=1 scl_log_producer_publication_refusal=1 scl_services_publication_refusal=1 scl_report_rebind=1 scl_graph_publication_refusal=1\n":
        raise RuntimeError("Incomplete native caller-plan evidence: "+result.stdout+result.stderr)
    print(result.stdout,end="",flush=True)
    for buffered in (0, 1):
        for mismatch in (0, 1, 2):
            with socket.socket() as reservation:
                reservation.bind(("127.0.0.1", 0))
                port = reservation.getsockname()[1]
            args = [str(port), str(buffered), str(mismatch)]
            server = subprocess.Popen([str(executable), "server"] + args, env=env,
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, creationflags=subprocess.CREATE_NO_WINDOW)
            try:
                # Readiness is bounded by the server's own 15 s deadline and process exit.
                ready = server.stdout.readline()
                if ready.strip() != b"LISTENING":
                    raise RuntimeError("Native SCL server failed readiness: " + ready.decode(errors="replace"))
                try:
                    client = subprocess.run([str(executable), "client"] + args, env=env,
                        capture_output=True, text=True, timeout=10, creationflags=subprocess.CREATE_NO_WINDOW)
                except subprocess.TimeoutExpired as failure:
                    raise RuntimeError("Native client timed out: " + str(failure.stdout)
                        + str(failure.stderr)) from failure
                if client.returncode:
                    server_status = server.poll()
                    server_output = server.stdout.read().decode(errors="replace") if server_status is not None else "server still running"
                    raise RuntimeError(client.stdout + client.stderr + "\nServer: " + server_output)
                if server.wait(timeout=5):
                    raise RuntimeError(server.stdout.read().decode(errors="replace"))
                print(f"PASS buffered={buffered}, mismatch={mismatch}", flush=True)
            finally:
                if server.poll() is None:
                    server.kill()
                    server.wait(timeout=5)
                server.stdout.close()
    print("PASS 6 native C SCL report profiles", flush=True)

if __name__ == "__main__":
    main()
