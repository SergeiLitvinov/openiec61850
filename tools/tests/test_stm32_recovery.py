"""Soak evidence must reject skipped samples and incomplete MCU observations."""
import importlib.util
import json
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, Mock, patch

SCRIPT = Path(__file__).resolve().parents[2] / "examples/stm32f746-multicast/soak-recovery.py"
SPEC = importlib.util.spec_from_file_location("stm32_recovery", SCRIPT)
RECOVERY = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(RECOVERY)
LINK_SPEC = importlib.util.spec_from_file_location("stm32_link", SCRIPT.with_name("check-link.py"))
LINK = importlib.util.module_from_spec(LINK_SPEC)
LINK_SPEC.loader.exec_module(LINK)
BRCB_SPEC = importlib.util.spec_from_file_location("brcb_peer",
    SCRIPT.parents[2] / "tests/interop/run-brcb-history-peer-test.py")
BRCB = importlib.util.module_from_spec(BRCB_SPEC)
BRCB_SPEC.loader.exec_module(BRCB)


class PhyOutageEvidenceTests(unittest.TestCase):
    def test_rtt_requires_complete_markers_in_order(self):
        rtt = Mock()
        rtt.recv.side_effect = [b"PHY restored stale\nPHY lab power ", b"down\r\nPHY link down\r\n",
                                b"PHY restored FullDuplexBase100Tx\nPHY lab recovery confirmed ms=45311\n"]
        pending = b""
        for marker in (b"PHY lab power down", b"PHY link down", b"PHY restored ",
                       b"PHY lab recovery confirmed"):
            pending = BRCB.wait_rtt(rtt, pending, marker, 1)
        self.assertEqual(pending, b"")
        self.assertEqual(rtt.recv.call_count, 3)

    def test_earlier_restore_cannot_satisfy_recovery_after_loss(self):
        rtt = Mock()
        rtt.recv.side_effect = [b"PHY restored stale\nPHY link down\n", TimeoutError()]
        pending = BRCB.wait_rtt(rtt, b"", b"PHY link down", 1)
        with self.assertRaisesRegex(RuntimeError, "Missing RTT marker"):
            BRCB.wait_rtt(rtt, pending, b"PHY restored ", 1)

    def test_peer_is_released_only_after_confirmed_recovery(self):
        for confirmed in (False, True):
            with self.subTest(confirmed=confirmed):
                rtt = MagicMock()
                rtt.__enter__.return_value = rtt
                trace = b"IED TCP lab\nPHY lab power down\nPHY link down\nPHY restored 100M\n"
                if confirmed:
                    trace += b"PHY lab recovery confirmed ms=45311\n"
                rtt.recv.side_effect = [trace, TimeoutError()]
                client = MagicMock()
                client.__enter__.return_value = client
                client.stdout.readline.return_value = "STM32-BRCB PHY-OUTAGE READY\n"
                client.returncode = 0
                client.poll.return_value = None if not confirmed else 0
                client.communicate.return_value = (
                    "STM32-BRCB old association refused after PHY outage\n"
                    "STM32-BRCB-OVERFLOW parent/reservation/purge/loss/offline-capture/EntryID/reconnect/replay/release PASS\n",
                    None,
                )
                with patch.object(BRCB.socket, "create_connection", return_value=rtt), \
                     patch.object(BRCB.subprocess, "Popen", return_value=client):
                    if confirmed:
                        BRCB.phy_outage("peer", "192.0.2.2")
                        client.communicate.assert_called_once_with("R\n", timeout=25)
                    else:
                        with self.assertRaisesRegex(RuntimeError, "Missing RTT marker"):
                            BRCB.phy_outage("peer", "192.0.2.2")
                        client.communicate.assert_not_called()
                        client.kill.assert_called_once()


class CaptureProfileTests(unittest.TestCase):
    device = r"\Device\NPF_{12345678-1234-5678-9ABC-DEF012345678}"

    def result(self, moderation=0, identity="{12345678-1234-5678-9ABC-DEF012345678}"):
        return SimpleNamespace(returncode=0, stderr="", stdout=json.dumps({
            "adapter": "selected lab adapter", "interface_guid": identity,
            "interrupt_moderation": moderation, "link_speed": "100 Mbps"}))

    def test_selected_profile_is_read_only_and_requires_no_batching(self):
        calls = []
        def query(arguments, **kwargs):
            calls.append(arguments)
            return self.result()
        self.assertEqual(LINK.windows_timing_profile(self.device, query)["interrupt_moderation"], 0)
        self.assertEqual(len(calls), 1)
        self.assertNotIn("Set-NetAdapter", " ".join(calls[0]))
        enabled = self.result(1)
        enabled.stdout = enabled.stdout[:-1]+', "eee": 1, "green_ethernet": 1}'
        self.assertEqual(LINK.windows_timing_profile(self.device, lambda *a, **kw: enabled,
                                                   require_low_latency=False)["interrupt_moderation"], 1)
        for value in (1, "0", False, None):
            with self.subTest(value=value), self.assertRaises(RuntimeError):
                LINK.windows_timing_profile(self.device, lambda *a, **kw: self.result(value))
        for option in ("eee", "green_ethernet"):
            for value in (0, None, 1, "0", False):
                result = self.result()
                profile = json.loads(result.stdout)
                profile[option] = value
                result.stdout = json.dumps(profile)
                query = lambda *a, **kw: result
                with self.subTest(option=option, value=value):
                    if value is None or type(value) is int and value == 0:
                        LINK.windows_timing_profile(self.device, query)
                    else:
                        with self.assertRaises(RuntimeError):
                            LINK.windows_timing_profile(self.device, query)

    def test_wrong_interface_and_query_failures_refuse(self):
        for result in (self.result(identity="{00000000-0000-0000-0000-000000000000}"),
                       SimpleNamespace(returncode=1, stderr="access failure", stdout="")):
            with self.assertRaises(RuntimeError):
                LINK.windows_timing_profile(self.device, lambda *a, **kw: result)
        def forbidden(*args, **kwargs):
            self.fail("Invalid device must be refused before querying Windows")
        for device in ("Ethernet 2", self.device+";exit", r"\Device\NPF_{------------------------------------}"):
            with self.subTest(device=device), self.assertRaises(ValueError):
                LINK.windows_timing_profile(device, forbidden)

    def test_failed_capture_stops_an_active_load(self):
        healthy = SimpleNamespace(poll=lambda: None)
        failed = SimpleNamespace(poll=lambda: 1)
        for monitors in ([(failed, "link.log")], [(healthy, "link.log"), (failed, "routed.log")]):
            with self.assertRaisesRegex(RuntimeError, monitors[-1][1]):
                RECOVERY.peer([sys.executable, "-c", "import time; time.sleep(20)"], 30, [], watch=monitors)


class RecoveryEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.output = ("SV-TIMING samples=60000 span_ns=599990000000 rate_hz=100.000 "
                       "interval_ns_min=9900000 p50=10000000 p95=10010000 max=10060000\n"
                       "BOARD BEFORE (1000, 1, 1, 0, 0, 0, 0)\n"
                       "BOARD AFTER  (601000, 601, 60001, 1, 1, 0, 0)\n")
        self.rows = [f"SV_TIMING missed=0 lateness_ms_max=0\nms={ms}\n" for ms in range(1000, 601001, 1000)]

    def test_complete_evidence(self):
        self.assertIn("samples=60000", RECOVERY.verify_observations(self.output, "".join(self.rows), 600))

    def test_missed_deadline_or_observation_gap_refuses(self):
        for rows in [self.rows[:100]+self.rows[104:],
                     self.rows[:100]+[self.rows[100].replace("missed=0", "missed=1")]+self.rows[101:],
                     self.rows[:100], []]:
            with self.subTest(rows=len(rows)), self.assertRaises(RuntimeError):
                RECOVERY.verify_observations(self.output, "".join(rows), 600)

    def test_local_capture_requires_progress_and_no_refusals(self):
        rows = ["BRCB_CAPTURE events="+str(i)+" refusals=0 source_local=true\n"+row
                for i, row in enumerate(self.rows)]
        raw = "".join(rows)
        self.assertIn("samples=60000", RECOVERY.verify_observations(self.output, raw, 600, require_local_capture=True))
        for bad in ("".join(self.rows), raw.replace("refusals=0", "refusals=1"),
                    raw.replace("events=600 ", "events=0 "), raw.replace("source_local=true", "source_local=false")):
            with self.subTest(evidence=bad[:60]), self.assertRaises(RuntimeError):
                RECOVERY.verify_observations(self.output, bad, 600, require_local_capture=True)
        stalled = raw
        for i in (100, 101, 102):
            stalled = stalled.replace(f"events={i} ", "events=99 ")
        with self.assertRaisesRegex(RuntimeError, "capture stalled"):
            RECOVERY.verify_observations(self.output, stalled, 600, require_local_capture=True)

    def test_rate_and_jitter_bounds_are_independent(self):
        for output in [self.output.replace("rate_hz=100.000", "rate_hz=98.000"),
                       self.output.replace("p95=10010000", "p95=11000000"),
                       self.output.replace("max=10060000", "max=16000000"),
                       self.output.replace("samples=60000", "samples=2000"),
                       self.output.replace("BOARD AFTER", "missing")]:
            with self.subTest(output=output), self.assertRaises(RuntimeError):
                RECOVERY.verify_observations(output, "".join(self.rows), 600)

    def hardware_rows(self):
        return [f"SV_CYCLES count={(i+1)*100} sum={(i+1)*216000000} min=2150000 max=2170000 within={(i+1)*100} cpu_hz=216000000\n"+row
                for i, row in enumerate(self.rows)]

    def test_hardware_timing_qualifies_device_not_batched_host_delivery(self):
        raw = "".join(self.hardware_rows())
        # Every host packet is still counted; host clock anomalies are diagnostics.
        host = self.output.replace("max=10060000", "max=30000000")
        self.assertIn("source=dwt", RECOVERY.verify_observations(host, raw, 600, require_hardware_timing=True))
        with self.assertRaises(RuntimeError):
            RECOVERY.verify_observations(host, raw, 600)
        with self.assertRaises(RuntimeError):
            RECOVERY.verify_observations(self.output, "".join(self.rows), 600, require_hardware_timing=True)
        slower = "".join(f"SV_CYCLES count={(i+1)*100} sum={(i+1)*96000000} min=955000 max=965000 within={(i+1)*100} cpu_hz=96000000\n"+row
                         for i,row in enumerate(self.rows))
        self.assertIn("rate_hz=100.000", RECOVERY.verify_observations(host, slower, 600, require_hardware_timing=True))

    def test_hardware_timing_preserves_max_p95_rate_and_continuity_bounds(self):
        rows = self.hardware_rows()
        raw = "".join(rows)
        bad_p95 = "".join(row.replace(f"within={(i+1)*100}", f"within={(i+1)*90}") for i,row in enumerate(rows))
        for bad in (raw.replace("max=2170000", "max=3240001"), bad_p95,
                    raw.replace("sum=432000000", "sum=1"),
                    raw.replace("count=200 ", "count=0 "),
                    raw.replace("cpu_hz=216000000", "cpu_hz=0"),
                    "".join(rows[:100]+rows[104:]), "".join(rows[:100])):
            with self.subTest(evidence=bad[:80]), self.assertRaises(RuntimeError):
                RECOVERY.verify_observations(self.output, bad, 600, require_hardware_timing=True)


if __name__ == "__main__":
    unittest.main()
