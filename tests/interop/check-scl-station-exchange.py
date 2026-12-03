"""Observe the Rust fixture merge with the pinned Go SCL reader and Java C generator."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET


def main():
    fixtures = Path(__file__).resolve().parents[2] / "crates/openiec61850-scl/tests/fixtures/exchange"
    jar = Path(os.environ["OPENIEC61850_UPSTREAM_EXAMPLES"]).resolve().parent / "tools/model_generator/genmodel.jar"
    assert hashlib.sha256(jar.read_bytes()).hexdigest() == "84c0cd7cdec876c174b0f89e830eab94b611206163f87e30bf82b18d19c9e14b"
    with tempfile.TemporaryDirectory() as directory:
        work = Path(directory)
        merged = work / "merged.scd"
        merged.write_bytes(sys.stdin.buffer.read())
        returned = Path(sys.argv[1]) if len(sys.argv) >= 2 else fixtures / "device.iid"
        station = Path(sys.argv[2]) if len(sys.argv) == 3 else fixtures / "station.scd"
        stations = []
        c_models = []
        for path, owner, value in (
            (fixtures / "device.icd", "TEMPLATE", "false"),
            (station, "TestIED", "false"),
            (returned, "TestIED", "true"),
            (merged, "TestIED", "true"),
        ):
            model = json.loads(subprocess.check_output([os.environ["OPENIEC61850_SCLPARSE"], "dump-json", path]))
            ied, = model["IEDs"]
            assert ied["Name"] == owner
            ap, = ied["AccessPoints"]
            ld, = ap["Server"]["LDevices"]
            ln = ld["LN0"]
            doi, = ln["DOIs"]
            dai, = doi["DAIs"]
            assert (ap["Name"], ld["Inst"], doi["Name"], dai["Name"], dai["Val"]) == ("AP1", "LD0", "Mod", "stVal", value)
            dataset, = ln["DataSets"]
            member, = dataset["FCDAs"]
            report, = ln["Reports"]
            assert (dataset["Name"], member["FC"], member["DOName"], member["DAName"]) == ("events", "ST", "Mod", "stVal")
            assert (report["Name"], report["DatSet"], report["ConfRev"]) == ("report", "events", 1)
            stage = work / path.stem
            stage.mkdir(exist_ok=True)
            result = subprocess.run([os.environ["OPENIEC61850_JAVA"], "-jar", jar, path, "-out", "model"],
                                    cwd=stage, capture_output=True, text=True)
            if path.suffix != ".scd" and not model["Communication"]:
                # These standalone device descriptions have no ConnectedAP for their GSE.
                assert result.returncode and "StaticModelGenerator.printGSEControlBlocks" in result.stderr, result
                continue
            if path == returned and len(sys.argv) >= 2:
                # Meinberg indents the CDATA-wrapped SMV MAC. The pinned Java
                # generator attempts to parse the leading whitespace as hex.
                assert result.returncode and "NumberFormatException" in result.stderr, result
                assert "scl.communication.PhyComAddress" in result.stderr
                continue
            assert result.returncode == 0, result.stderr
            c_model = (stage / "model.c").read_text()
            start = c_model.index('#include "model.h"')
            c_model = c_model[start:]
            init = f"iedModel_LD0_LLN0_Mod_stVal.mmsValue = MmsValue_newBoolean({value});"
            assert c_model.count(init) == 1
            assert '"report01", NULL, false, "events", 1,' in c_model
            if path.suffix != ".scd":
                continue
            c_models.append(c_model.replace(init, "INSTANCE_VALUE"))
            # The public Go model omits ClientServices. The Rust exchange test checks it.
            dai["Val"] = "INSTANCE_VALUE"
            stations.append(model)
        assert len(stations) == 2 and stations[0] == stations[1]
        assert len(c_models) == 2 and c_models[0] == c_models[1]
        if len(sys.argv) >= 2 and "OPENIEC61850_EXTRACTOR_BROWSER" in os.environ:
            if len(sys.argv) == 3:
                saved = work / "reopened-station.scd"
                subprocess.run([sys.executable, Path(__file__).with_name("openscd-station-roundtrip.py"),
                                "--browser", os.environ["OPENIEC61850_EXTRACTOR_BROWSER"],
                                "--modules", os.environ["OPENIEC61850_OPENSCD_MODULES"],
                                "--input", merged, "--output", saved], check=True)
                assert ET.canonicalize(from_file=saved) == ET.canonicalize(from_file=merged)
                merged = saved
            reopened = work / "reopened.iid"
            subprocess.run([sys.executable, Path(__file__).with_name("export-meinberg-test-iid.py"),
                            "--browser", os.environ["OPENIEC61850_EXTRACTOR_BROWSER"],
                            "--plugin", os.environ["OPENIEC61850_EXTRACTOR_MODULE"],
                            "--reopen", merged, "--output", reopened], check=True)
            assert ET.canonicalize(from_file=returned, strip_text=True) == ET.canonicalize(from_file=reopened, strip_text=True)



if __name__ == "__main__":
    main()
