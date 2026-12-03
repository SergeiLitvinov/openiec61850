"""The independent wire oracle must enforce complete observations and fresh IDs."""
import importlib.util
from pathlib import Path
import unittest

PATH = Path(__file__).resolve().parents[2] / "tests/interop/discovery_mutation_proxy.py"
SPEC = importlib.util.spec_from_file_location("discovery_mutation", PATH)
M = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(M)


def request(invoke, service, content):
    return M.packet(M.field(0xa0, M.field(2, bytes((invoke,))) + M.field(service, content)))


def directory(invoke, domain=None, after=None):
    content = M.field(0xa0, M.field(0x80, bytes((9 if domain is None else 0,))))
    content += M.field(0xa1, M.field(0x80 if domain is None else 0x81, domain or b""))
    if after is not None:
        content += M.field(0x82, after)
    return request(invoke, 0xa1, content)


def attributes(invoke, domain, name):
    return request(invoke, 0xa6, M.field(0xa0, M.field(0xa1, M.field(0x1a, domain) + M.field(0x1a, name))))


class MutationOracle(unittest.TestCase):
    def test_faults_require_real_identify_then_allow_complete_recovery(self):
        oracle = M.FaultDiscoveryOracle()
        invoke = 0

        def send(build, *args):
            nonlocal invoke
            invoke += 1
            return oracle.reply(build(invoke, *args))

        def identity():
            nonlocal invoke
            invoke += 1
            self.assertIsNone(oracle.reply(request(invoke, 0x82, b"")))
            reply = M.packet(M.field(0xa1, M.field(2, bytes((invoke,))) + M.field(0xa2, b"")))
            return oracle.server_reply(reply)

        for phase in range(1, 9):
            reply = send(directory)
            if phase == 7:
                with self.assertRaises(ValueError):
                    M.confirmed(reply, 0xa1)
            if phase == 8:
                self.assertEqual(reply, b"")
                original = oracle.held
                delivered = identity()
                reject = M.packet(M.field(0xa4, M.field(0x80, bytes((invoke,))) + M.field(0x81, b"\x01")))
                self.assertTrue(delivered.endswith(reject + original))
                self.assertTrue(oracle.interleaved)
            if phase in (2, 3, 5, 6, 8):
                send(directory, None, b"LD0")
            if phase == 3:
                send(directory, None, b"LD1")
            if phase in (5, 6, 8):
                send(directory, b"LD0")
                if phase != 5:
                    send(directory, b"LD1")
                send(attributes, b"LD0", b"v")
                if phase in (6, 8):
                    send(attributes, b"LD1", b"n")
            if phase <= 7:
                self.assertEqual(oracle.faults[-1], phase)
                identity()
        self.assertEqual(oracle.faults, list(range(1, 8)))
        self.assertEqual(oracle.requests, 24)
        self.assertEqual(oracle.identifies, 8)
        self.assertFalse(oracle.remaining)
        self.assertIsNone(oracle.identify_invoke)

    def test_complete_changed_empty_and_restored_observations(self):
        oracle = M.DiscoveryOracle()
        invoke = 0
        for phase, model in enumerate(M.MODELS, 1):
            for index in range(max(1, len(model))):
                invoke += 1
                oracle.reply(directory(invoke, after=None if index == 0 else list(model)[index - 1]))
            for domain, names in model.items():
                for index in range(max(1, len(names))):
                    invoke += 1
                    oracle.reply(directory(invoke, domain, None if index == 0 else list(names)[index - 1]))
                for name in names:
                    invoke += 1
                    reply = oracle.reply(attributes(invoke, domain, name))
                    self.assertIn(M.field(0xa2, names[name]), reply)
            self.assertEqual(oracle.phase, phase)
            self.assertFalse(oracle.remaining)
        self.assertEqual(oracle.requests, 23)
        self.assertTrue(oracle.catalog_shift_observed)
        with self.assertRaises(ValueError):
            oracle.reply(directory(24))

    def test_stale_skipped_and_wrong_continuations_fail(self):
        for bad in (directory(1), directory(2), directory(2, after=b"LD1"), directory(2, b"LD0")):
            oracle = M.DiscoveryOracle()
            oracle.reply(directory(1))
            with self.assertRaises(ValueError):
                oracle.reply(bad)
        oracle = M.DiscoveryOracle()
        with self.assertRaises(ValueError):
            oracle.reply(attributes(1, b"LD0", b"v"))

    def test_bounded_ber_refuses_partial_or_long_lengths(self):
        for data in (b"\x02", b"\x02\x01", b"\x02\x81\x01\x00"):
            with self.assertRaises(ValueError):
                M.fields(data)
        with self.assertRaises(ValueError):
            M.field(2, bytes(128))
