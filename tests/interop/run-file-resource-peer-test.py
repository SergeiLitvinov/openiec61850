"""Attribute small-TPDU/large-FileRead resource refusal without changing protocol defaults."""
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import threading
from file_resource_proxy import FileResourceProxy

ROOT = Path(__file__).resolve().parents[2]
PIN = "664aa00b447292afdf86330745df1b25328aa98f"
FLAGS = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0


def execute(args, timeout=240):
    result = subprocess.run(list(map(str,args)),cwd=ROOT,capture_output=True,text=True,errors="replace",timeout=timeout,creationflags=FLAGS)
    if result.returncode:
        raise RuntimeError(" ".join(map(str,args))+"\n"+result.stdout[-6000:]+result.stderr[-6000:])
    return result.stdout


def run(peer, consumer, owner, exponent, pdu, size, timeout):
    with tempfile.TemporaryDirectory(prefix="file-resource-",dir=ROOT/"target") as directory:
        store=Path(directory); data=bytes(i%251 for i in range(size));(store/"source").write_bytes(data)
        with socket.socket() as reserved:
            reserved.bind(("127.0.0.1",0));port=reserved.getsockname()[1]
        process=subprocess.Popen([str(peer),str(port),store.as_posix()+"/"],cwd=ROOT,stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,stderr=subprocess.STDOUT,creationflags=FLAGS)
        ready=threading.Event(); output=[]
        def drain():
            for line in process.stdout:
                if len(output)<100:output.append(line.decode(errors="replace"))
                if line.startswith(b"LISTENING "):ready.set()
        reader=threading.Thread(target=drain,daemon=True);reader.start()
        try:
            if not ready.wait(5):raise RuntimeError("peer readiness timeout")
            with FileResourceProxy(port,exponent,rewrite=owner=="public") as proxy:
                if owner=="public":
                    text=execute([consumer,proxy.port,pdu,size,int(timeout)],15)
                    if f"timeout={int(timeout)}" not in text:raise RuntimeError("missing public acceptance")
                else:
                    destination=store/"destination";destination.write_bytes(b"preserved")
                    command=[str(consumer),f"127.0.0.1:{proxy.port}","--tpdu-exponent",str(exponent),
                             "--mms-pdu",str(pdu),"--timeout-ms","2000","download","source",str(destination)]
                    result=subprocess.run(command,cwd=ROOT,capture_output=True,text=True,errors="replace",timeout=15,creationflags=FLAGS)
                    if timeout:
                        if result.returncode==0 or "DeadlineElapsed" not in result.stderr or destination.read_bytes()!=b"preserved":
                            raise RuntimeError("owned timeout/atomic destination failure\n"+result.stdout+result.stderr)
                    elif result.returncode or destination.read_bytes()!=data:
                        raise RuntimeError("owned FileRead failed\n"+result.stdout+result.stderr)
                    if list(store.glob(".openiec61850-*.part")):raise RuntimeError("temporary destination leaked")
            requests=[r for r in proxy.messages if r[0]==0 and r[1][0]==0xA0 and r[1][2]==73]
            replies=[r for r in proxy.messages if r[0]==1 and r[1][0]==0xA1 and r[1][2]==73]
            if len(proxy.offers)!=2 or proxy.offers[1]!=(1,exponent):raise RuntimeError("missing original negotiation")
            opens=[r for r in proxy.messages if r[0]==0 and r[1][0]==0xA0 and r[1][2]==72]
            closes=[r for r in proxy.messages if r[0]==0 and r[1][0]==0xA0 and r[1][2]==74]
            if len(opens)!=1 or len(closes)!=(0 if timeout else 1):raise RuntimeError("hidden Open/Close retry or missing cleanup")
            if (store/"source").read_bytes()!=data:raise RuntimeError("source unexpectedly changed")
            if timeout:
                if len(requests)!=1 or replies:raise RuntimeError("timeout was not an unanswered original FileRead")
            elif len(requests)!=len(replies) or not replies:
                raise RuntimeError("FileRead request/response mismatch")
            for _,_,tsdu,packets in replies:
                if sum(packets)!=tsdu+7*len(packets) or len(packets)!=(tsdu+(1<<exponent)-4)//((1<<exponent)-3):
                    raise RuntimeError("segmentation accounting mismatch")
            row={"owner":owner,"tpdu":1<<exponent,"pdu":pdu,"size":size,"expected_peer_timeout":timeout,
                 "requests":len(requests),"replies":len(replies),"reply_tsdu":[r[2] for r in replies],
                 "reply_framed_bytes":[sum(r[3]) for r in replies]}
            print("PASS "+json.dumps(row),flush=True);return row
        finally:
            if process.poll() is None:
                try:process.stdin.write(b"\n");process.stdin.flush();process.wait(timeout=5)
                except (OSError,subprocess.TimeoutExpired):process.kill();process.wait(timeout=5)
            reader.join(timeout=2);process.stdin.close();process.stdout.close()
            if process.returncode:raise RuntimeError("peer failed\n"+"".join(output))


def main():
    destination=ROOT/"target/interop";destination.mkdir(parents=True,exist_ok=True)
    summary=destination/"file-resource-summary.json"
    rows=[]
    result={"complete":False,"planned":13,"expected_peer":PIN,"profiles":rows}
    summary.write_text(json.dumps(result,indent=2))
    source=ROOT/".standards/upstream/libiec61850";build=ROOT/"target/upstream-peer-build"
    if execute(["git","-C",source,"rev-parse","HEAD"]).strip()!=PIN or execute(["git","-C",source,"status","--porcelain"]).strip():
        raise RuntimeError("clean selected peer required")
    cache=(build/"CMakeCache.txt").read_text()
    if ("CMAKE_HOME_DIRECTORY:INTERNAL="+source.as_posix()).casefold() not in cache.casefold():raise RuntimeError("wrong peer build")
    execute(["cmake","--build",build,"--target","iec61850","--parallel","2"])
    execute(["cargo","build","--locked","--offline","-p","openiec61850-server","--all-features","--example","ied_application"])
    destination=ROOT/"target/interop";destination.mkdir(parents=True,exist_ok=True)
    includes=[build/"config"]+[source/p for p in ("hal/inc","src/common/inc","src/mms/inc","src/iec61850/inc","src/tls","src/logging")]
    libraries=[build/"src/libiec61850.a",build/"hal/libhal.a","-lws2_32","-lwinmm"]
    binaries=[]
    for name in ("upstream_native_files_server","upstream_file_read_probe"):
        binary=destination/(name+".exe")
        execute(["gcc","-std=c11","-O2","-Wall","-Wextra","-Werror"]+["-I"+str(p) for p in includes]+[ROOT/f"tests/interop/{name}.c",*libraries,"-o",binary])
        binaries.append(binary)
        digest=hashlib.sha256(binary.read_bytes()).hexdigest()
        result[name+"_sha256"]=digest
        print(name+" SHA256 "+digest,flush=True)
    peer,public=binaries;owned=ROOT/"target/debug/examples/ied_application.exe"
    result["peer"]=PIN
    result["owned_sha256"]=hashlib.sha256(owned.read_bytes()).hexdigest()
    print("OWNED SHA256 "+result["owned_sha256"],flush=True)
    warm=run(peer,public,"public",8,65000,64000,False);rows.append(warm)
    summary.write_text(json.dumps(result,indent=2))
    overhead=warm["reply_tsdu"][0]-64000
    framed=lambda size:size+overhead+7*((size+overhead+252)//253)
    boundary=max(size for size in range(64000,64501) if framed(size)<=66000)
    if not 64000<boundary<64500:raise RuntimeError("unexpected observed boundary")
    for owner,consumer in (("public",public),("owned",owned)):
        for exponent,pdu,size,timeout in ((8,65000,boundary,False),(8,65000,boundary+1,True),
             (8,65000,65539,True),(8,64000,65539,False),(10,65000,65539,False),(11,65000,65539,False)):
            rows.append(run(peer,consumer,owner,exponent,pdu,size,timeout))
            summary.write_text(json.dumps(result,indent=2))
    result.update({"complete":True,"peer_extension_bytes":66000,"single_final_tsdu_overhead":overhead,
                   "last_fitting_file_size":boundary,"next_framed_bytes":framed(boundary+1)})
    summary.write_text(json.dumps(result,indent=2))
    print(f"PASS {len(rows)} resource-attribution profiles; last fitting file={boundary}; next framed={framed(boundary+1)} > peer buffer=66000",flush=True)


if __name__=="__main__":main()
