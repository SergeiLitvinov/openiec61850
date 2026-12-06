"""Offline public-API upstream exchange of actual GOOSE/SV Ethernet frames."""
from pathlib import Path
import argparse
import hashlib
import os
import shutil
import subprocess

ROOT=Path(__file__).resolve().parents[2]
PIN="664aa00b447292afdf86330745df1b25328aa98f"
MBED_PIN="068ff080b369adfac81509f9b57b2afabaf82dc5"

def run(command,env=None,input=None):
    result=subprocess.run([str(x) for x in command],cwd=ROOT,env=env,text=True,encoding="utf-8",errors="replace",capture_output=True,timeout=300,input=input)
    if result.returncode: raise RuntimeError(result.stdout[-12000:]+result.stderr[-12000:])
    return result.stdout

def historical_publisher(version, revision, sdk_source, includes, wrapped_hal):
    windows = os.name == "nt"
    root = ROOT / "target/interop"
    root.mkdir(parents=True, exist_ok=True)
    source = root / f"source-{version}"
    if not source.exists():
        run(["git", "clone", "--depth", "1", "--branch", f"v{version}",
             "https://github.com/mz-automation/libiec61850.git", source])
    if run(["git", "-C", source, "rev-parse", "HEAD"]).strip() != revision:
        raise RuntimeError(f"Unexpected publisher revision for {version}")
    if windows:
        for directory in ("Include","Lib"):
            shutil.copytree(sdk_source / directory, source / "third_party/winpcap" / directory, dirs_exist_ok=True)
    if run(["git","-C",source,"status","--porcelain","--untracked-files=no"]).strip():
        raise RuntimeError(f"Modified publisher sources for {version}")
    output = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target")).resolve() / "interop"
    build = output / (f"build-{version}" if windows else f"build-{version}-linux")
    generator = "MinGW Makefiles" if windows else "Unix Makefiles"
    run(["cmake","-S",source,"-B",build,"-G",generator,"-DBUILD_EXAMPLES=OFF"])
    run(["cmake","--build",build,"--target","iec61850","--parallel","6"])
    publisher = output / (f"publisher-{version}.exe" if windows else f"publisher-{version}")
    libs = ([sdk_source/"Lib/wpcap.lib",sdk_source/"Lib/Packet.lib",
             "-lws2_32","-lwinmm","-liphlpapi","-lbcrypt"] if windows else ["-pthread","-lpcap"])
    run(["gcc","-std=c11","-O2","-DPUBLISH_ONLY","-I"+str(build/"config")]
        + ["-I"+str(source/item) for item in includes]
        + ["-Wl,--wrap=Ethernet_"+function for function in wrapped_hal]
        + [ROOT/"tests/interop/upstream_publisher_transactions.c",build/"src/libiec61850.a",
           build/"hal/libhal.a"] + libs + ["-o",publisher])
    print("PUBLISHER", version, revision, "SHA256", hashlib.sha256(publisher.read_bytes()).hexdigest(), flush=True)
    return publisher

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pinned-only", action="store_true", help="Run R5 timing/load and wire acceptance against the pinned revision")
    args = parser.parse_args()
    windows = os.name == "nt"
    target = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target")).resolve()
    source=ROOT/".standards/upstream/libiec61850"
    mbed=ROOT/".standards/mbedtls-3.6.7"
    for path,pin in ((source,PIN),(mbed,MBED_PIN)):
        git = ["git"]
        if not windows and path.as_posix().startswith("/mnt/c/"):
            git.extend(["-c","core.filemode=false","-c","core.autocrlf=true"])
        git.extend(["-C",path])
        if run([*git,"rev-parse","HEAD"]).strip()!=pin or run([*git,"status","--porcelain"]).strip():
            raise RuntimeError(f"Unexpected/dirty independent comparison source: {path}")
    build=ROOT/("target/r-session-upstream" if windows else "target/r-session-upstream-linux")
    crypto=ROOT/("target/r-session-mbedtls" if windows else "target/r-session-mbedtls-linux")
    for build_dir,original in ((build,source),(crypto,mbed)):
        if ("CMAKE_HOME_DIRECTORY:INTERNAL="+original.as_posix()).casefold() not in (build_dir/"CMakeCache.txt").read_text(encoding="utf-8").casefold():
            raise RuntimeError("Wrong comparison build identity")
    run(["cmake","--build",crypto,"--parallel","2"])
    run(["cmake","--build",build,"--target","iec61850","--parallel","2"])
    peer=target/"interop"/("upstream_publisher_transactions.exe" if windows else "upstream_publisher_transactions"); peer.parent.mkdir(parents=True,exist_ok=True)
    includes=("hal/inc","src/common/inc","src/mms/inc","src/iec61850/inc","src/goose","src/sampled_values","src/tls","src/logging","src/r_session")
    wrapped_hal=("getInterfaceMACAddress","createSocket","destroySocket","sendPacket")
    run(["gcc","-std=c11","-O2","-Wall","-Wextra","-Werror","-I"+str(build/"config")]
        +["-I"+str(source/item) for item in includes]
        +["-Wl,--wrap=Hal_getTimeInMs"]+["-Wl,--wrap=Ethernet_"+function for function in wrapped_hal]
        +[ROOT/"tests/interop/upstream_publisher_transactions.c",build/"src/libiec61850.a",build/"hal/libhal.a",
          "-L"+str(crypto/"library"),"-lmbedtls","-lmbedx509","-lmbedcrypto"] + ([source/"third_party/winpcap/Lib/wpcap.lib",source/"third_party/winpcap/Lib/Packet.lib","-lws2_32","-lwinmm","-liphlpapi","-lbcrypt"] if windows else ["-pthread","-lpcap"]) + ["-o",peer])
    print("PEER",PIN,"MBED",MBED_PIN,"SHA256",hashlib.sha256(peer.read_bytes()).hexdigest(),flush=True)
    peer_env = dict(os.environ, OPENIEC61850_PUBLISHER_PEER=str(peer))
    if os.name == "nt":
        npcap = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "Npcap"
        if (npcap / "wpcap.dll").is_file():
            peer_env["PATH"] += os.pathsep + str(npcap)
    if args.pinned_only:
        peer_env["OPENIEC61850_PINNED_ONLY"] = "1"
    else:
        peer_env.pop("OPENIEC61850_PINNED_ONLY", None)
        publishers = [historical_publisher(version, rev, source/"third_party/winpcap", includes, wrapped_hal)
                      for version, rev in (("1.5.1","210cf30897631fe2006ac50483caf8fd616622a2"),
                                           ("1.6.0","519b0208cc79d1af09d5ca40fb9ad1fd93822e93"))]
        peer_env["OPENIEC61850_HISTORICAL_PUBLISHERS"] = os.pathsep.join(map(str,publishers))
    output=run(["cargo","test","--locked","-p","openiec61850-ethernet","--test","publisher_peer","--","--ignored","--nocapture"],
               peer_env)
    if "UPSTREAM PUBLISHER TRANSACTIONS PASS goose=4 sv=6 curve=6 manual=3" not in output or "1 passed; 0 failed" not in output:
        raise RuntimeError("Missing independent publisher acceptance\n"+output)
    print(output,flush=True)
    native=target/"caller-goose-native"
    run(["cargo","build","--locked","-p","openiec61850-ffi","--no-default-features","--features","caller-goose","--target-dir",native])
    consumer=native/("consumer.exe" if windows else "consumer")
    run(["gcc","-std=c11","-Wall","-Wextra","-Werror","-DOPENIEC61850_CALLER_ONLY","-DOPENIEC61850_CALLER_GOOSE",
         "-I"+str(ROOT/"crates/openiec61850-ffi/include"),ROOT/"tests/interop/native_caller_goose.c",
         "-L"+str(native/"debug"),"-lopeniec61850_ffi","-o",consumer])
    native_env=dict(os.environ,PATH=str(native/"debug")+os.pathsep+os.environ["PATH"])
    if not windows:
        native_env["LD_LIBRARY_PATH"] = str(native/"debug") + os.pathsep + os.environ.get("LD_LIBRARY_PATH","")
    smoke=run([consumer],env=native_env)
    if "NATIVE CALLER GOOSE PASS" not in smoke: raise RuntimeError("Missing native C acceptance")
    frames=run([consumer,"--frames"],env=native_env)
    if len(frames.splitlines())!=9: raise RuntimeError("Wrong native C frame count")
    decoded=run([peer,"--caller-goose"],env=peer_env,input=frames)
    marker="UPSTREAM CALLER GOOSE PASS curve=6 manual=3"
    if decoded.splitlines().count(marker)!=1 or decoded.splitlines()[-1]!=marker:
        raise RuntimeError("Missing independent C encoder acceptance\n"+decoded)
    print(smoke.strip(),flush=True)
    print(marker,flush=True)
    run(["cargo","build","--locked","-p","openiec61850-ffi","--target-dir",target])
    clock=target/"interop"/("native_sv_clock.exe" if windows else "native_sv_clock")
    run(["gcc","-std=c11","-Wall","-Wextra","-Werror","-I"+str(ROOT/"crates/openiec61850-ffi/include"),
         ROOT/"tests/interop/native_sv_clock.c","-L"+str(target/"debug"),"-lopeniec61850_ffi","-o",clock])
    loader="PATH" if windows else "LD_LIBRARY_PATH"
    clock_env=dict(os.environ)
    clock_env[loader]=str(target/"debug")+os.pathsep+os.environ.get(loader,"")
    captured=run([peer,"--publish-sv-metadata"],env=peer_env)
    frames=run([clock],env=clock_env,input=captured).splitlines()
    if len(frames)!=254 or frames[-1]!="NATIVE SV CLOCK PASS frames=256":
        raise RuntimeError("Missing native SV clock frames or completion marker")
    received=run([peer,"--receive-sv-metadata"],env=peer_env,input="\n".join(frames[:-1])+"\n")
    if received.splitlines()[-1]!="UPSTREAM SV METADATA PASS frames=253 asdus=1012":
        raise RuntimeError("Missing upstream acceptance of C-encoded clock metadata")
    print(frames[-1],flush=True)
    print("NATIVE SV CLOCK ENCODE PASS frames=253 asdus=1012",flush=True)
    sequence=run([peer,"--publish-sv-sequence"],env=peer_env)
    result=run([clock,"--sequence"],env=clock_env,input=sequence).strip()
    if result!="NATIVE SV SEQUENCE PASS accepted=6 missing=4": raise RuntimeError(result)
    print(result,flush=True)
    goose=target/"interop"/("native_goose_metadata.exe" if windows else "native_goose_metadata")
    run(["gcc","-std=c11","-Wall","-Wextra","-Werror","-I"+str(ROOT/"crates/openiec61850-ffi/include"),
         ROOT/"tests/interop/native_goose_metadata.c","-L"+str(target/"debug"),"-lopeniec61850_ffi","-o",goose])
    output=run([goose],env=clock_env,input=run([peer,"--publish-pair"],env=peer_env)).strip()
    if output!="NATIVE GOOSE METADATA PASS frames=6 expiries=2": raise RuntimeError(output)
    print(output,flush=True)
    output=run([goose,"--flags"],env=clock_env,input=run([peer,"--publish-flags"],env=peer_env)).strip()
    if output!="NATIVE GOOSE POLICY PASS cases=32": raise RuntimeError(output)
    print(output,flush=True)


if __name__=="__main__": main()
