"""Check Rust directory-query APDUs with the installed Wireshark GOOSE dissector."""
import argparse
from pathlib import Path
import struct
import subprocess


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tshark", required=True, type=Path)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--frames", action="store_true", help="Check complete Rust-generated Ethernet frames including both routes and VLAN")
    modes.add_argument("--negative", action="store_true", help="Check the six directory refusal exchanges")
    parser.add_argument("trace", type=Path, nargs="+")
    args = parser.parse_args()
    fields = ("stateID", "ident", "confRev", "datSet", "reference", "offset", "error", "responseNegative",
              "getReferenceRequest_offset_item", "references_item")
    command = [args.tshark, "-r", "-", "-d", "ethertype==0x88b9,goose", "-T", "fields"]
    for field in fields:
        command.extend(["-e", "goose." + field])
    command.extend(["-e", "_ws.malformed"])
    if args.frames:
        for field in ("eth.src", "eth.dst", "vlan.id", "vlan.priority", "goose.appid"):
            command.extend(["-e", field])
    request = ["12", "CB", "", "", "", "", "", "", ""]
    expected = [request, ["12", "CB", "7", "DS", "Y,X", "", "1", "", ""],
                request, ["12", "CB", "7", "DS", "", "2,1", "1", "", ""],
                request, ["12", "CB", "", "", "", "", "", "1", ""]]
    for i, row in enumerate(expected):
        expected[i] = row[:-1] + (["2,5,1", ""] if i in (0, 4) else
                                  ["", "Y,Z,X"] if i == 2 else ["", ""]) + row[-1:]
    if args.negative:
        expected = []
        for state, control, offsets, names, references, numbers, error, global_error in [
            (20, "unknown", "1", "", "", "", "", "1"),
            (21, "CB", "0,1,2", "", "X,Y", "", "1", ""),
            (22, "CB", "1,2,3", "", "X,Y", "", "1", ""),
            (23, "CB", "", "Y,X,Z", "", "2,1", "1", ""),
            (24, "CB", "", "Z", "", "", "1", ""),
            (25, "unknown", "", "X", "", "", "", "1"),
        ]:
            expected.append([str(state), control, "", "", "", "", "", "", offsets, names, ""])
            revision, dataset = ("", "") if global_error else ("7", "DS")
            expected.append([str(state), control, revision, dataset, references, numbers,
                             error, global_error, "", "", ""])
    if args.frames:
        client, server = "02:00:00:00:00:01", "02:00:00:00:00:02"
        expected = [row + ([client, server] if i % 2 == 0 else [server, client])
                    + (["17", "4"] if i in (2, 3) else ["", ""]) + ["0x0001"]
                    for i, row in enumerate(expected)]
    for path in args.trace:
        capture = bytearray(struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        for index, row in enumerate(path.read_text().splitlines()):
            apdu = bytes.fromhex(row)
            frame = apdu if args.frames else bytes.fromhex("010ccd01000102000000000188b9") + struct.pack(">HHI", 1, len(apdu)+8, 0) + apdu
            capture.extend(struct.pack("<IIII", index+1, 0, len(frame), len(frame)) + frame)
        result = subprocess.run(command, input=capture, capture_output=True, timeout=30, check=True)
        rows = [line.split("\t") for line in result.stdout.decode().splitlines() if line]
        if rows != expected:
            raise ValueError(f"{path}: unexpected decoded fields: {rows!r}")
        print(f"{path}: {len(rows)} GSE management APDUs decoded")


if __name__ == "__main__":
    main()
