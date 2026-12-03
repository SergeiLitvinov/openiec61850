"""Explicit selected Read/Write workflows with an authored pinned public-model observer."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import threading
from peer_environment import PeerEnvironmentError, require_loopback_tcp

ROOT=Path(__file__).resolve().parents[2]
PIN="664aa00b447292afdf86330745df1b25328aa98f"
FLAGS=subprocess.CREATE_NO_WINDOW if os.name=="nt" else 0
PROFILES=tuple("read-"+name for name in ("index","range","component","path","mixed","invalid-index","all","branches","named-branch"))+tuple(
    "write-"+name for name in ("index","range","component","path","mixed","short-range","branches-scalar","branches-structure"))+tuple(
    scope+"-named-"+kind for scope in ("domain","association") for kind in ("selected","array","whole","recovery","hybrid","branches"))+("public-short-range",)+tuple(
    "projection-"+name for name in ("whole","indexed","count","member","binding","revision"))+("protection-signals","mhai-directory")


def execute(arguments,timeout=240):
    result=subprocess.run(list(map(str,arguments)),cwd=ROOT,capture_output=True,text=True,errors="replace",timeout=timeout,creationflags=FLAGS)
    if result.returncode:raise RuntimeError(" ".join(map(str,arguments))+"\n"+result.stdout[-5000:]+result.stderr[-5000:])
    return result.stdout


def run(peer,client,profile,public_probe):
    with socket.socket() as reserve:
        reserve.bind(("127.0.0.1",0));port=reserve.getsockname()[1]
    output=[];ready=threading.Event()
    process=subprocess.Popen([str(peer),str(port),profile],cwd=ROOT,stdin=subprocess.PIPE,stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT,creationflags=FLAGS)
    def drain():
        for line in process.stdout:
            output.append(line.decode(errors="replace"))
            if line.startswith(f"LISTENING {port}".encode()):ready.set()
    reader=threading.Thread(target=drain,daemon=True);reader.start()
    result=None
    try:
        if not ready.wait(5):
            raise RuntimeError(f"peer readiness timeout (exit={process.poll()}): {''.join(output)[-3000:]}")
        env=dict(os.environ,OPENIEC_SELECTED_PEER=f"127.0.0.1:{port}",OPENIEC_SELECTED_MODE=profile)
        command=[str(public_probe),str(port)] if profile=="public-short-range" else [str(client),"--ignored","--exact","mhai_directory_and_named_read" if profile == "mhai-directory" else "selected_public_peer_workflow","--nocapture"]
        result=subprocess.run(command,cwd=ROOT,env=env,capture_output=True,text=True,errors="replace",timeout=25,creationflags=FLAGS)
    finally:
        if process.poll() is None:
            try:process.stdin.write(b"\n");process.stdin.flush();process.wait(timeout=5)
            except (OSError,subprocess.TimeoutExpired):process.kill();process.wait(timeout=5)
        reader.join(timeout=2);process.stdin.close();process.stdout.close()
    text="".join(output)
    if process.returncode or result is None or result.returncode:
        raise RuntimeError((result.stdout+result.stderr if result else "no client")+"\nPEER\n"+text)
    marker="PUBLIC SHORT RANGE PASS mms_error=33 access=7 vector=10,222,30,40 original=1" if profile=="public-short-range" else f"SELECTED CLIENT PASS mode={profile} original=1 correlated=1 whole_readback=1 release=1"
    if profile == "mhai-directory":
        marker = "MHAI DIRECTORY PASS columns=5 indices=7..11 release=1"
    if marker not in result.stdout or f"SELECTED PEER PASS mode={profile} " not in text:
        raise RuntimeError("missing independent result and model acceptance")
    if profile.startswith("projection-") and ("PROJECTION CLIENT PASS " not in result.stdout or "PROJECTION PEER PASS " not in text):
        raise RuntimeError("missing live projection and independent read-only acceptance")
    print(result.stdout,end="",flush=True);print(text,end="",flush=True)


def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument("--profile",choices=PROFILES);parser.add_argument("--output-dir",type=Path,default=None);args=parser.parse_args()
    destination=args.output_dir or ROOT/"target/interop";destination.mkdir(parents=True,exist_ok=True)
    selected=(args.profile,) if args.profile else PROFILES
    summary=destination/"selected-summary.json";out={"complete":False,"planned":len(selected),"profiles":[]}
    summary.write_text(json.dumps(out,indent=2))
    try:
        require_loopback_tcp()
    except PeerEnvironmentError as error:
        out["environment_error"]=str(error)
        summary.write_text(json.dumps(out,indent=2))
        raise
    windows=os.name=="nt"
    suffix=".exe" if windows else ""
    peer_libs=["-lws2_32","-lwinmm"] if windows else ["-pthread","-lpcap"]
    source=ROOT/".standards/upstream/libiec61850";build=ROOT/("target/upstream-peer-build" if windows else "target/upstream-peer-build-linux")
    if execute(["git","-C",source,"rev-parse","HEAD"]).strip()!=PIN or execute(["git","-C",source,"status","--porcelain"]).strip():
        raise RuntimeError("clean selected peer required")
    if ("CMAKE_HOME_DIRECTORY:INTERNAL="+source.as_posix()).casefold() not in (build/"CMakeCache.txt").read_text().casefold():
        raise RuntimeError("wrong peer build source")
    execute(["cmake","--build",build,"--target","iec61850","--parallel","2"])
    output=execute(["cargo","test","--locked","--offline","-p","openiec61850-mms","--all-features","--test","selected_peer","--no-run","--message-format=json"],600)
    executables=[row["executable"] for line in output.splitlines() if line.startswith("{")
                 and (row:=json.loads(line)).get("reason")=="compiler-artifact" and row.get("executable")]
    if len(executables)!=1:raise RuntimeError("missing unique current client executable")
    client=Path(executables[0]);peer=destination/("upstream_selected_server"+suffix)
    includes=["hal/inc","src/common/inc","src/mms/inc","src/iec61850/inc","src/tls","src/logging"]
    execute(["gcc","-std=c11","-O2","-Wall","-Wextra","-Werror","-I"+str(build/"config")]+
            ["-I"+str(source/p) for p in includes]+[ROOT/"tests/interop/upstream_selected_server.c",build/"src/libiec61850.a",build/"hal/libhal.a"]+peer_libs+["-o",peer])
    public_probe=destination/("upstream_selected_range_probe"+suffix)
    execute(["gcc","-std=c11","-O2","-Wall","-Wextra","-Werror","-I"+str(build/"config")]+
            ["-I"+str(source/p) for p in includes]+[ROOT/"tests/interop/upstream_selected_range_probe.c",build/"src/libiec61850.a",build/"hal/libhal.a"]+peer_libs+["-o",public_probe])
    out.update({"peer":PIN,"peer_sha256":hashlib.sha256(peer.read_bytes()).hexdigest(),"client_sha256":hashlib.sha256(client.read_bytes()).hexdigest(),"public_probe_sha256":hashlib.sha256(public_probe.read_bytes()).hexdigest(),"rustc":execute(["rustc","--version"]).strip()})
    if "mhai-directory" in selected:
        example = source/"examples/server_example_complex_array"
        mhai_peer = destination/("upstream_mhai_server"+suffix)
        execute(["gcc","-std=c11","-O2","-I"+str(build/"config"),"-I"+str(example)]+
                ["-I"+str(source/p) for p in includes]+[ROOT/"tests/interop/upstream_mhai_server.c",
                example/"static_model.c",build/"src/libiec61850.a",build/"hal/libhal.a"]+peer_libs+["-o",mhai_peer])
        out["mhai_peer_sha256"] = hashlib.sha256(mhai_peer.read_bytes()).hexdigest()
    failures=[]
    for profile in selected:
        print("PROFILE "+profile,flush=True)
        record={"name":profile,"passed":False}
        try:
            run(mhai_peer if profile == "mhai-directory" else peer,client,profile,public_probe)
            record["passed"]=True
        except (RuntimeError,subprocess.TimeoutExpired) as error:
            record["error"]=str(error)
            print("FAIL "+profile+"\n"+str(error),flush=True);failures.append(profile)
        out["profiles"].append(record);summary.write_text(json.dumps(out,indent=2))
    out["complete"]=True;summary.write_text(json.dumps(out,indent=2))
    print(f"TOTAL {len(selected)-len(failures)}/{len(selected)} selected profiles",flush=True)
    if failures:raise RuntimeError("failed profiles: "+", ".join(failures))


if __name__=="__main__":main()
