"""Build an independent pinned R-Session peer; never import it into library packages."""
from pathlib import Path
import argparse
import hashlib
import os
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
PIN = "664aa00b447292afdf86330745df1b25328aa98f"
MBED_PIN = "068ff080b369adfac81509f9b57b2afabaf82dc5"
SIGMA_PIN = "f121ba3464665ea06a0e7f7bc81316beb7312dd2"


def run(args, env=None):
    result = subprocess.run([str(x) for x in args], cwd=ROOT, env=env, text=True,
                            capture_output=True, errors="replace", timeout=240)
    if result.returncode:
        raise RuntimeError(" ".join(map(str, args)) + "\n" + result.stdout[-12000:] + result.stderr[-12000:])
    return result.stdout


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--build-only",action="store_true")
    parser.add_argument("--trace",action="store_true")
    parser.add_argument("--replay-journal", action="store_true",
                        help="Also test firmware journal recovery at full key capacity on the host")
    parser.add_argument("--sigma-source", type=Path, help="Also run the independent UDP GMAC peer from this pinned Go checkout")
    parser.add_argument("--dsc-source", type=Path, help="Also run SHA3 V1/V2 codec and UDP lifecycle exchanges with the pinned independent Go checkout")
    parser.add_argument("--sigma-gdoi-source", type=Path, help="Run certificate registration and GROUPKEY-PUSH from the pinned IEC 62351 checkout")
    board = parser.add_mutually_exclusive_group()
    board.add_argument("--stm32-native-pull", action="store_true", help="Run native certificate registration and GROUPKEY-PULL on STM32")
    board.add_argument("--stm32-signed-push", action="store_true", help="Verify encrypted signed GROUPKEY-PUSH on the provisioned STM32")
    board.add_argument("--stm32-short-revoke", action="store_true", help="Restore Ethernet and check old-key refusal before the original lease deadline")
    board.add_argument("--stm32-phy-revoke", action="store_true", help="Power down the STM32 PHY during key withdrawal and verify recovery")
    board.add_argument("--stm32-missed-revoke", action="store_true", help="Also exercise the prepared SRAM device over RTT and Ethernet")
    managed = parser.add_mutually_exclusive_group()
    managed.add_argument("--managed", dest="managed", action="store_const", const=("python", "dotnet"),
                         help="Also test Python and .NET peers in both UDP directions")
    managed.add_argument("--managed-python", dest="managed", action="store_const", const=("python",),
                         help="Also test the installed Python peer without a .NET SDK")
    args=parser.parse_args()
    if args.replay_journal and args.build_only:
        parser.error("--replay-journal requires a live peer run")
    device_test = any((args.stm32_missed_revoke, args.stm32_phy_revoke, args.stm32_short_revoke,
                       args.stm32_signed_push, args.stm32_native_pull))
    if device_test and not args.sigma_gdoi_source:
        parser.error("The STM32 revocation tests require --sigma-gdoi-source")
    if (args.sigma_source or args.dsc_source or args.sigma_gdoi_source) and args.build_only:
        parser.error("Additional comparison sources require a live peer run")
    if sys.platform not in ("win32", "linux") or (sys.platform == "linux" and (args.managed or args.dsc_source or device_test)):
        parser.error("This platform does not support the selected peer profile")
    if args.managed and args.build_only:
        parser.error("--managed requires the complete native and peer acceptance pass")
    if args.managed and args.trace:
        parser.error("--trace and --managed are separate diagnostic/acceptance profiles")
    source = ROOT / ".standards/upstream/libiec61850"
    mbed = ROOT / ".standards/mbedtls-3.6.7"
    for path, pin in ((source, PIN), (mbed, MBED_PIN)):
        if run(["git", "-C", path, "rev-parse", "HEAD"]).strip() != pin:
            raise RuntimeError(f"Wrong comparison revision in {path}")
        if run(["git", "-c", "core.filemode=false", "-c", "core.autocrlf=true", "-C", path, "status", "--porcelain"]).strip():
            raise RuntimeError(f"Comparison source must be clean: {path}")
    windows = sys.platform == "win32"
    suffix = "" if windows else "-linux"
    build = ROOT / f"target/r-session-upstream{suffix}"
    crypto = ROOT / f"target/r-session-mbedtls{suffix}"
    for target, original in ((build, source), (crypto, mbed)):
        cache = (target / "CMakeCache.txt").read_text(encoding="utf-8")
        if ("CMAKE_HOME_DIRECTORY:INTERNAL=" + original.as_posix()).casefold() not in cache.casefold():
            raise RuntimeError("Comparison build has the wrong source identity")
    run(["cmake", "--build", crypto, "--parallel", "2"])
    run(["cmake", "--build", build, "--target", "iec61850", "hal", "--parallel", "2"])
    name = "upstream_r_session_peer_trace" if args.trace else "upstream_r_session_peer"
    peer = ROOT / "target/interop" / (name + (".exe" if windows else ""))
    peer.parent.mkdir(exist_ok=True)
    includes = ["hal/inc", "src/common/inc", "src/mms/inc", "src/iec61850/inc",
                "src/goose", "src/sampled_values", "src/r_session", "src/logging", "src/tls"]
    trace = (["-DTRACE_RSESSION_HAL", "-I" + str(mbed / "include")] + [f"-Wl,--wrap={name}" for name in
             ("UdpSocket_bind", "UdpSocket_receiveFrom", "Handleset_waitReady", "Handleset_addSocket", "mbedtls_md_hmac",
              "mbedtls_md_hmac_starts", "mbedtls_md_hmac_update", "mbedtls_md_hmac_finish", "memcmp")]) if args.trace else []
    platform_libs = ([source / "third_party/winpcap/Lib/wpcap.lib",
                      source / "third_party/winpcap/Lib/Packet.lib", "-lws2_32", "-lwinmm",
                      "-liphlpapi", "-lbcrypt"] if windows else ["-lpthread", "-lpcap"])
    run(["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-I" + str(build / "config")] + trace
        + ["-I" + str(source / item) for item in includes]
        + [ROOT / "tests/interop/upstream_r_session_peer.c", build / "src/libiec61850.a",
           build / "hal/libhal.a", "-L" + str(crypto / "library"), "-lmbedtls", "-lmbedx509",
           "-lmbedcrypto"] + platform_libs + ["-o", peer])
    print(f"PEER {PIN} MBED {MBED_PIN} SHA256 {hashlib.sha256(peer.read_bytes()).hexdigest()}", flush=True)
    if args.build_only:
        return
    peer_env = dict(os.environ, OPENIEC61850_RSESSION_PEER=str(peer))
    # Current Npcap installs keep their WinPcap-compatible DLLs outside PATH.
    npcap = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32/Npcap"
    if (npcap / "wpcap.dll").is_file() and (npcap / "Packet.dll").is_file():
        peer_env["PATH"] = str(npcap) + os.pathsep + peer_env.get("PATH", "")
    run(["cargo", "build", "--locked", "-p", "openiec61850-ffi"])
    library = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target")) / "debug" / ("openiec61850_ffi.dll" if windows else "libopeniec61850_ffi.so")
    native = peer.parent / ("native_r_session.exe" if windows else "native_r_session")
    run(["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
         "-I" + str(ROOT / "crates/openiec61850-ffi/include"),
         ROOT / "tests/interop/native_r_session.c", library, "-o", native])
    native_output = run([native], dict(os.environ, PATH=str(library.parent) + os.pathsep + os.environ["PATH"]))
    if native_output != "NATIVE RSESSION PASS protected=1 retry=1 replay=1 rekey=1 old_key=1 exhaustion=1\nNATIVE RSESSION EPOCH PASS committed=2 would_block=1 no_retry_reservation=1\n":
        raise RuntimeError("Incomplete native R-Session evidence: " + native_output)
    print(native_output, end="", flush=True)
    output = run(["cargo", "test", "--locked", "-p", "openiec61850-r-session", "--all-features",
                  "--test", "upstream_peer", "--", "--ignored", "--nocapture", "--test-threads=1"],
                 peer_env)
    for direction in ("receive", "send"):
        for protocol in ("goose", "sv"):
            for profile in (0, 2, 3, 4, 5, 11):
                marker = (f"RSESSION-KNOWN-REFUSAL {direction} {protocol} {profile} CONFIRMED"
                          if direction == "send" and profile == 11 else
                          f"RSESSION-INTEROP {direction} {protocol} {profile} PASS")
                if marker not in output:
                    raise RuntimeError(f"Missing {marker}\n{output[-12000:]}")
    for protocol in ("goose", "sv"):
        for profile in (0, 2, 3):
            marker = f"RSESSION-V1 send {protocol} {profile} PASS"
            if marker not in output:
                raise RuntimeError(f"Missing {marker}\n{output[-12000:]}")
    if output.count("test result: ok. 3 passed; 0 failed") != 1:
        raise RuntimeError("Expected exactly three executed external peer tests")
    if "RSESSION EPOCH PEER PASS reservations=12\n" not in output:
        raise RuntimeError("Missing reserved-epoch public receiver evidence")
    print(output, flush=True)
    if args.replay_journal:
        print(run(["cargo", "test", "--locked", "--manifest-path",
                   ROOT / "tests/interop/replay-journal/Cargo.toml",
                   "--target-dir", library.parent.parent, "--test", "journal"]), flush=True)
    if args.sigma_source:
        source = args.sigma_source.resolve()
        if (run(["git", "-C", source, "rev-parse", "HEAD"]).strip() != SIGMA_PIN
                or run(["git", "-C", source, "status", "--porcelain"]).strip()):
            raise RuntimeError("Independent GMAC peer requires a clean pinned checkout")
        sigma = peer.parent / ("sigma_gmac_peer.exe" if windows else "sigma_gmac_peer")
        run(["go", "-C", source, "build", "-mod=readonly", "-o", sigma,
             ROOT / "tests/interop/sigma_gmac_peer.go"])
        report = run(["cargo", "test", "--locked", "-p", "openiec61850-r-session",
                      "--features", "rustcrypto", "--test", "gmac_peer", "--",
                      "--ignored", "--nocapture"], dict(peer_env, OPENIEC_SIGMA_GMAC_PEER=str(sigma)))
        if "test result: ok. 1 passed" not in report or report.count("both directions R-GOOSE/R-SV PASS") != 4:
            raise RuntimeError("Incomplete independent GMAC peer run: " + report)
        print(report, flush=True)
        tunnel = peer.parent / ("sigma_tunnel_peer.exe" if windows else "sigma_tunnel_peer")
        run(["go", "-C", source, "build", "-mod=readonly", "-o", tunnel,
             ROOT / "tests/interop/sigma_tunnel_peer.go"])
        report = run(["cargo", "test", "--locked", "-p", "openiec61850-r-session",
                      "--features", "rustcrypto", "--test", "unsecured_v2", "--", "--include-ignored", "--nocapture"],
                     dict(peer_env, OPENIEC_SIGMA_TUNNEL_PEER=str(tunnel)))
        if "test result: ok. 3 passed" not in report or report.count("management and tunnel accepted") != 5:
            raise RuntimeError("Incomplete management/tunnel comparison: " + report)
        print(report, flush=True)
    if args.dsc_source:
        checkout = args.dsc_source.resolve()
        if (run(["git", "-C", checkout, "rev-parse", "HEAD"]).strip() != "2b7bb9620ae2870ba5ce3034ab81b10713e8fe67"
                or run(["git", "-C", checkout, "status", "--porcelain"]).strip()):
            raise RuntimeError("Independent SHA3 peer requires a clean v0.3.2 checkout")
        dsc = peer.parent / "dsc_sha3_peer.exe"
        run(["go", "-C", checkout, "build", "-mod=readonly", "-o", dsc, ROOT / "tests/interop/dsc_sha3_peer.go"])
        report = run(["cargo", "test", "--locked", "-p", "openiec61850-r-session", "--features", "rustcrypto",
                      "--test", "sha3_peer", "--", "--ignored", "--nocapture"], dict(peer_env, OPENIEC_DSC_SHA3_PEER=str(dsc)))
        expected = {f"SHA3-UDP V{v} sig={sig} si={si} PASS"
                    for v in (1, 2) for sig in (6, 7, 8) for si in (161, 162)}
        if ("test result: ok. 2 passed" not in report
                or not expected.issubset(report.splitlines())):
            raise RuntimeError("Incomplete SHA3 matrix: " + report)
        print("SHA3 PASS V1/V2 x 3 tags x GOOSE/SV, both codec and UDP directions, replay and rekey", flush=True)
        authority = peer.parent / "dsc_gdoi_peer.exe"
        run(["go", "-C", checkout, "build", "-mod=readonly", "-o", authority, ROOT / "tests/interop/dsc_gdoi_peer.go"])
        with tempfile.TemporaryDirectory(prefix="gdoi-", dir=peer.parent) as state:
            report = run(["cargo", "test", "--locked", "-p", "openiec61850-r-session", "--features", "host-group-keys",
                          "--test", "sha3_peer", "gdoi::authority_lifecycle", "--", "--ignored", "--nocapture"],
                         dict(peer_env, OPENIEC_GDOI_PEER=str(authority), OPENIEC_GDOI_STATE=state))
        for stream in ("goose", "sv"):
            marker = f"GDOI PULL {stream} delivery rotation withdrawal restart PASS"
            if marker not in report or "test result: ok. 1 passed" not in report:
                raise RuntimeError("Missing GDOI lifecycle result: " + stream)
            print(marker, flush=True)
    if args.sigma_gdoi_source:
        checkout = args.sigma_gdoi_source.resolve()
        if (run(["git", "-C", checkout, "rev-parse", "HEAD"]).strip() != "5d6f6808855d2aafd70016d81864ee0d006bd1e5"
                or run(["git", "-C", checkout, "status", "--porcelain"]).strip()):
            raise RuntimeError("GROUPKEY-PUSH requires the clean pinned IEC 62351 checkout")
        authority = peer.parent / ("sigma_gdoi_push.exe" if windows else "sigma_gdoi_push")
        run(["go", "-C", checkout, "build", "-mod=readonly", "-o", authority, ROOT / "tests/interop/sigma_gdoi_push.go"])
        report = run(["cargo", "test", "--locked", "-p", "openiec61850-r-session", "--features", "host-group-keys",
                      "--test", "sha3_peer", "certificate_activation_push", "--", "--ignored", "--nocapture"],
                     dict(peer_env, OPENIEC_SIGMA_PUSH_PEER=str(authority)))
        for stream in ("goose", "sv"):
            marker = f"SIGMA GDOI {stream} certificates activation push revoke PASS"
            rollover = f"SIGMA GDOI {stream} retired CA refused and both members re-enrolled PASS"
            if not {marker, rollover}.issubset(report.splitlines()) or "test result: ok. 1 passed" not in report:
                raise RuntimeError("Missing certificate/push result for " + stream)
            print(marker, flush=True)
            print(rollover, flush=True)
        if device_test:
            case = "physical_link_recovery" if args.stm32_phy_revoke else "disconnected_subscriber"
            outage = "physical link loss" if args.stm32_phy_revoke else "missed withdrawal"
            if args.stm32_native_pull:
                case, outage = "native_certificate_pull", "certificate pull"
            if args.stm32_signed_push:
                case, outage = "signed_push_on_device", "signed push"
            if args.stm32_short_revoke:
                case, outage = "short_link_recovery", "short link loss"
            report = run(["cargo", "test", "--locked", "-p", "openiec61850-r-session", "--features", "host-group-keys",
                          "--test", "sha3_peer", case, "--", "--ignored", "--nocapture"],
                         dict(peer_env, OPENIEC_SIGMA_PUSH_PEER=str(authority)))
            for stream in ("goose", "sv"):
                if f"STM32 {stream} {outage} and authenticated recovery PASS" not in report:
                    raise RuntimeError("Missing device recovery evidence: " + stream)
            print(report, flush=True)
    if args.managed:
        from managed_r_session import run as run_managed
        run_managed(peer, library, peer_env, languages=args.managed)


if __name__ == "__main__":
    main()
