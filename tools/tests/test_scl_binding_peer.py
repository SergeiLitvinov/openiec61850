"""Missing native observations or upstream policy failures cannot certify SCL binding."""
import importlib.util
from pathlib import Path
import unittest

PATH = Path(__file__).resolve().parents[2] / "tests/interop/run-scl-binding-peer-test.py"
SPEC = importlib.util.spec_from_file_location("scl_binding_peer", PATH)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class SclBindingEvidence(unittest.TestCase):
    def test_positive_requires_full_schemas_values_lifetimes_and_correct_class(self):
        output = MODULE.ADMITTED + "\nNATIVE BINDING PASS buffered=1 mode=0\n"
        MODULE.accept_output(output, 1, 0)
        for invalid in (output.replace("schemas=3", "schemas=2"), output.replace("foreign=1", "foreign=0"),
                        output.replace("indexed=1", "indexed=0"), output.replace("detached=1", "detached=0"),
                        output.replace("buffered=1", "buffered=0"), output + output,
                        output.splitlines()[1] + "\n"):
            with self.subTest(output=invalid), self.assertRaises(RuntimeError):
                MODULE.accept_output(invalid, 1, 0)

    def test_each_negative_requires_exact_stage_reason_and_no_partial_result(self):
        for mode, (stage, reason) in MODULE.REFUSALS.items():
            ready = int(mode not in MODULE.DISCONNECTED)
            output = (f"REFUSED mode={mode} stage={stage} reason={reason} ready={ready} partial=0\n"
                      f"NATIVE BINDING PASS buffered=0 mode={mode}\n")
            MODULE.accept_output(output, 0, mode)
            for invalid in (output.replace(f"stage={stage}", "stage=99"),
                            output.replace(f"reason={reason}", "reason=99"),
                            output.replace("partial=0", "partial=1"), output.replace(f"ready={ready}", f"ready={1-ready}")):
                with self.subTest(mode=mode, output=invalid), self.assertRaises(RuntimeError):
                    MODULE.accept_output(invalid, 0, mode)

    def test_peer_requires_read_only_access_and_exact_denial(self):
        fields = ("reads", "writes", "observer_writes", "denied", "delayed", "directories", "directory_denied", "definitions")
        for buffered in (0,1):
            for mode, reads in enumerate(MODULE.READS):
                values = (reads, (1 if buffered else 2) if mode in (24,25,26) else 0,
                          0, int(mode in MODULE.DENIED), MODULE.DELAYS.get(mode, 0),
                          MODULE.DIRECTORIES[mode], int(mode in (22,23)), 3 if mode>=28 else 0)
                output = "PEER PASS "+" ".join(f"{key}={value}" for key,value in zip(fields,values))
                MODULE.accept_peer(output, mode, buffered)
                invalids = [output.replace(f" {key}={value}", f" {key}={value+1}") for key,value in zip(fields,values)]
                for invalid in invalids+[output+"\n"+output, ""]:
                    with self.subTest(output=invalid, mode=mode, buffered=buffered), self.assertRaises(RuntimeError):
                        MODULE.accept_peer(invalid, mode, buffered)


def request(tag, content, invoke=1):
    # Framing fixture only; actual acceptance uses each library's original service encoder.
    def encoded(kind, value):
        length = bytes([len(value)]) if len(value)<128 else b"\x82"+len(value).to_bytes(2,"big")
        return bytes([kind])+length+value
    mms = encoded(0xa0,encoded(2,bytes([invoke]))+encoded(tag,content))
    return b"\x03\x00"+(len(mms)+7).to_bytes(2,"big")+b"\x02\xf0\x80"+mms


class BindingGateEvidence(unittest.TestCase):
    def test_fragmented_and_concatenated_tpkts_preserve_every_original_byte(self):
        packets = [request(0xa4,b"$ConfRev"), request(0xac,b"events"), request(0xa4,b"x"*300+b"$DatSet")]
        wire = b"".join(packets)
        for chunk in (1,3,17,4096):
            framer = MODULE.GATE.Framer()
            actual = []
            for offset in range(0,len(wire),chunk):
                actual.extend(framer.feed(wire[offset:offset+chunk]))
            self.assertEqual(actual,packets)
            self.assertEqual(framer.pending,b"")
        for invalid in (b"\x03\x00\x00\x00",b"\x03\x00\x00\x06",b"\x02\x00\x00\x07"):
            with self.assertRaises(ValueError):
                MODULE.GATE.Framer().feed(invalid)

    def test_gate_mutates_real_peer_only_at_the_selected_request_checkpoint(self):
        for mode, needle, count in ((24,b"$ConfRev",3),(25,b"$DatSet",2),(26,b"$ConfRev",3),(28,b"$ConfRev",3),(29,b"$ConfRev",3)):
            calls = []
            gate = MODULE.GATE.RequestGate(mode,lambda:calls.append(True))
            packet = request(0xa4,needle)
            for index in range(count):
                self.assertEqual(gate.apply(packet),packet)
                self.assertEqual(len(calls),int(index==count-1))
            self.assertEqual(gate.hits,1)
            # Same string in another service is not another control Read.
            gate.apply(request(0xac,needle))
            self.assertEqual(len(calls),1)

    def test_reject_changes_one_service_tag_and_preserves_length_and_invoke_id(self):
        gate = MODULE.GATE.RequestGate(27,lambda:self.fail("Reject must not mutate RCB"))
        packet = request(0xac,b"events",invoke=37)
        changed = gate.apply(packet)
        self.assertEqual(len(changed),len(packet))
        self.assertEqual(sum(a!=b for a,b in zip(changed,packet)),1)
        self.assertEqual(MODULE.GATE.service(changed)[1],0xbe)
        self.assertEqual(changed[:4],packet[:4])
        self.assertEqual(gate.apply(packet),packet)
        self.assertEqual(gate.hits,1)

    def test_incomplete_or_ambiguous_mms_cannot_select_a_fault_target(self):
        self.assertIsNone(MODULE.GATE.service(b"\x03\x00\x00\x08\x02\xf0\x80\x00"))
        for invalid in (b"\xa0\x80", b"\xa0\x84\x01\x00\x00\x00", b"\xa0\x03\x02"):
            self.assertIsNone(MODULE.GATE.service(b"\x00"*7+invalid))
        nested = request(0xa4,b"$ConfRev")[7:]
        with self.assertRaises(ValueError):
            MODULE.GATE.service(request(0xa0,nested[2:]))


if __name__ == "__main__":
    unittest.main()
