"""Original host-binding vectors against the real DLL; no sockets or external keys."""
import gc
import itertools
import os
import socket
import subprocess
import traceback
import threading
import unittest
import weakref
from dataclasses import replace

from openiec61850 import Library
from openiec61850_r_session import (RSessionSender, RSessionReceiver, RSessionHeader,
    RSessionScope, RSessionSecurity, RSessionPolicy, RSessionPayload, RSessionError,
    RSessionCallbackError)

POLICY = RSessionPolicy(max_datagram=512, max_payloads=2, max_apdu=64)
PREFIX = b"\x01" + b"\0" * 7

def secret(encryption=1, signature=3, key_id=7, fill=1):
    return RSessionSecurity(key_id, bytes([fill]) * (32 if encryption == 2 else 16)
        if encryption or signature else b"", encryption, signature, not (encryption or signature))

class RoutedSessions(unittest.TestCase):
    @classmethod
    def setUpClass(cls): cls.library = Library(os.environ["OPENIEC61850_LIBRARY"])
    def test_source_and_checkpoint_representation(self):
        from openiec61850_r_session import RSessionReplaySnapshot, RSessionMessage
        def samples(marker):
            scope = RSessionScope(marker, marker, marker)
            header = RSessionHeader(1, marker, marker, marker, marker)
            payload = RSessionPayload(1, marker, bytes([marker % 256]))
            snapshot = RSessionReplaySnapshot(scope, marker, marker, 1, 2, 0, 0, 1, 0)
            self.assertEqual(snapshot.scope.source, marker)
            return tuple(map(repr, (scope, header, payload, RSessionMessage(header, (payload,)), snapshot, secret(key_id=marker))))
        self.assertEqual(samples(32101), samples(43202))

    def test_pinned_receiver_validates_without_borrowing_key(self):
        POLICY.validate_pinned_receiver(self.library, RSessionSecurity(7, encryption=1))
        POLICY.validate_pinned_receiver(self.library, secret(0, 3), protocol_version=1)
        with self.assertRaises(RSessionError):
            POLICY.validate_pinned_receiver(self.library, secret(1, 2))
        with self.assertRaises(RSessionError):
            RSessionPolicy(payload_length=2).validate_pinned_receiver(self.library, secret(1, 0))
    def test_version_one_fixed_policy_and_encryption_refusal(self):
        for kind, signature in itertools.product((1, 2), range(4)):
            with self.subTest(kind=kind, signature=signature):
                security = secret(0, signature)
                scope = RSessionScope(42, 7, 1)
                with RSessionSender(self.library, RSessionHeader(kind, 9, 7), security,
                        nonce_prefix=PREFIX, policy=POLICY, protocol_version=1) as sender, \
                     RSessionReceiver(self.library, kind, scope, security,
                        policy=POLICY, protocol_version=1) as receiver, \
                     RSessionReceiver(self.library, kind, scope, security, policy=POLICY) as legacy:
                    sender.prepare([RSessionPayload(kind, 1, b"abc")])
                    packets = []
                    sender.flush(lambda packet: packets.append(packet) is None)
                    self.assertEqual(packets[0][14:16], b"\0\1")
                    with self.assertRaises(RSessionError):
                        legacy.receive(packets[0], scope=scope, consumer=lambda _: True)
                    self.assertIsNone(legacy.info().highest)
                    self.assertFalse(receiver.receive(packets[0], scope=scope, consumer=lambda _: False))
                    self.assertTrue(receiver.receive(packets[0], scope=scope, consumer=lambda _: True))
                    with self.assertRaises(RSessionError):
                        receiver.receive(packets[0], scope=scope, consumer=lambda _: True)
                    with self.assertRaises(RSessionError):
                        sender.rekey(RSessionHeader(kind, 0, 7), secret(2, signature, fill=2), nonce_prefix=bytes([2])*8)
                    self.assertEqual(sender.info().next_sequence, 10)
                    with self.assertRaises(RSessionError):
                        receiver.rekey(RSessionScope(42, 7, 2), secret(2, signature, fill=2))
                    self.assertEqual(receiver.info().highest, 9)
        with self.assertRaises(RSessionError):
            RSessionSender(self.library, RSessionHeader(1, 0, 7), secret(), nonce_prefix=PREFIX, protocol_version=1)
        with self.assertRaises(RSessionError):
            RSessionReceiver(self.library, 1, RSessionScope(42, 7, 1), secret(), protocol_version=1)
        for version in (0, 3, True):
            with self.assertRaises(ValueError):
                RSessionReceiver(self.library, 1, RSessionScope(42, 7, 1), secret(), protocol_version=version)

    def pair(self, *, kind=2, security=None, sequence=17, policy=POLICY):
        security = security or secret()
        scope = RSessionScope(42, security.key_id, 1)
        sender = RSessionSender(self.library,
            RSessionHeader(kind, sequence, security.key_id, 123, 456), security,
            nonce_prefix=PREFIX, policy=policy)
        self.addCleanup(sender.close)
        receiver = RSessionReceiver(self.library, kind, scope, security, policy=policy)
        self.addCleanup(receiver.close)
        return sender, receiver, scope
    def packet(self, sender, kind=2):
        sender.prepare([RSessionPayload(kind, 0x4000, b"\x60\x01\0", True)])
        captured = []
        self.assertTrue(sender.flush(lambda data: captured.append(data) is None))
        return captured[0]
    def test_poll_driver_and_consumer_refusal_preserve_replay(self):
        sender, receiver, scope = self.pair()
        packet = self.packet(sender)
        self.assertIsNone(receiver.poll(lambda _: None, scope=scope, consumer=self.fail))
        with self.assertRaises(RSessionError):
            receiver.poll(lambda capacity: bytes(capacity), scope=scope, consumer=self.fail)
        def failed(_):
            raise OSError("driver failed")
        with self.assertRaises(RSessionCallbackError) as error:
            receiver.poll(failed, scope=scope, consumer=self.fail)
        self.assertIsInstance(error.exception.cause, OSError)
        self.assertNotIn("driver failed", "".join(traceback.format_exception(error.exception)))
        self.assertEqual(str(error.exception.cause), "driver failed")
        self.assertFalse(receiver.poll(lambda _: packet, scope=scope, consumer=lambda _: False))
        self.assertIsNone(receiver.info().highest)
        messages = []
        self.assertTrue(receiver.poll(lambda _: packet, scope=scope,
            consumer=lambda message: messages.append(message) is None))
        self.assertEqual(messages[0].payloads[0].apdu, b"\x60\x01\0")
        with self.assertRaises(RSessionError):
            receiver.poll(lambda _: packet, scope=scope, consumer=self.fail)
    def test_replay_snapshot_survives_receiver_recreation(self):
        for poll in (False, True):
            with self.subTest(poll=poll):
                sender, receiver, scope = self.pair()
                packets = [self.packet(sender) for _ in range(65)]
                packet = packets[64]
                def admit(consumer):
                    if poll:
                        return receiver.poll_checkpointed(lambda _: packet, scope=scope, consumer=consumer)
                    return receiver.receive_checkpointed(packet, scope=scope, consumer=consumer)
                if poll:
                    self.assertIsNone(receiver.poll_checkpointed(lambda _: None, scope=scope, consumer=self.fail))
                self.assertFalse(admit(lambda *_: False))
                self.assertIsNone(receiver.replay_snapshot().highest)
                saved = []
                self.assertTrue(admit(lambda message, candidate: saved.append(candidate) is None))
                packet = packets[1]
                self.assertTrue(admit(lambda message, candidate: saved.append(candidate) is None))
                checkpoint = saved[-1]
                self.assertEqual(checkpoint.seen, (1 << 63) | 1)
                self.assertEqual(receiver.replay_snapshot(), checkpoint)
                receiver.close()
                with RSessionReceiver(self.library, 2, scope, secret(), policy=POLICY) as restored:
                    with self.assertRaises(RSessionError):
                        restored.restore_replay(replace(checkpoint, protocol_version=1))
                    with self.assertRaises(RSessionError):
                        restored.restore_replay_at_least(replace(checkpoint, seen=1), checkpoint)
                    self.assertIsNone(restored.replay_snapshot().highest)
                    restored.restore_replay_at_least(checkpoint, checkpoint)
                    for index in (0, 1, 64):
                        with self.assertRaises(RSessionError):
                            restored.receive(packets[index], scope=scope, consumer=self.fail)
                    self.assertTrue(restored.receive(packets[2], scope=scope, consumer=lambda _: True))
                    self.assertTrue(restored.receive(self.packet(sender), scope=scope, consumer=lambda _: True))
    def test_all_algorithms_kinds_and_both_explicit_wire_lengths(self):
        for kind, encryption, signature, length in itertools.product((1, 2), range(3), range(4), (1, 2)):
            with self.subTest(kind=kind, encryption=encryption, signature=signature, length=length):
                policy = RSessionPolicy(length, int(signature == 3), 512, 2, 64)
                sender, receiver, scope = self.pair(kind=kind, security=secret(encryption, signature), policy=policy)
                mutable = bytearray(b"\x60\x01\0")
                sender.prepare([RSessionPayload(kind, 0x4000, mutable, True), RSessionPayload(kind, 3, b"other")])
                mutable[:] = b"bad"
                attempts = []
                self.assertFalse(sender.flush(lambda packet: attempts.append(packet) is not None))
                gc.collect()
                self.assertTrue(sender.flush(lambda packet: attempts.append(packet) is None))
                self.assertEqual(attempts[0], attempts[1])
                messages = []
                self.assertFalse(receiver.receive(attempts[0], scope=scope,
                    consumer=lambda message: messages.append(message) is not None))
                self.assertIsNone(receiver.info().highest)
                self.assertTrue(receiver.receive(attempts[0], scope=scope,
                    consumer=lambda message: messages.append(message) is None))
                self.assertEqual(receiver.info().highest, 17)
                with self.assertRaises(RSessionError): receiver.receive(attempts[0], scope=scope, consumer=lambda _: True)
                receiver.close(); sender.close()
                self.assertEqual(messages[0].header, RSessionHeader(kind, 17, 7, 123, 456))
                self.assertEqual(messages[0].payloads[0].apdu, b"\x60\x01\0")
                self.assertEqual(messages[0].payloads[1].apdu, b"other")
    def test_callback_failure_reentry_and_retry_preserve_original_state(self):
        sender, receiver, scope = self.pair()
        sender.prepare([RSessionPayload(2, 1, b"apdu")])
        def bad_send(_): sender.discard(); return True
        with self.assertRaises(RSessionCallbackError) as caught: sender.flush(bad_send)
        self.assertIsInstance(caught.exception.cause, RuntimeError)
        self.assertGreater(sender.info().pending_octets, 0)
        packets = []
        sender.flush(lambda data: packets.append(data) is None)
        def bad_receive(_): receiver.close(); return True
        with self.assertRaises(RSessionCallbackError): receiver.receive(packets[0], scope=scope, consumer=bad_receive)
        self.assertIsNone(receiver.info().highest)
        for consumer in (lambda _: 1, lambda _: (_ for _ in ()).throw(ValueError("failure"))):
            with self.assertRaises(RSessionCallbackError): receiver.receive(packets[0], scope=scope, consumer=consumer)
            self.assertIsNone(receiver.info().highest)
        self.assertTrue(receiver.receive(packets[0], scope=scope, consumer=lambda _: True))
    def test_authentication_source_and_malformed_rejection_do_not_call_consumer(self):
        sender, receiver, scope = self.pair()
        packet = self.packet(sender)
        mutated = bytearray(packet); mutated[-1] ^= 1
        calls = []
        for data, source in ((mutated, scope), (packet[:-1], scope), (b"invalid", scope),
                (packet, RSessionScope(43, 7, 1)), (packet, RSessionScope(42, 7, 2))):
            with self.subTest(length=len(data), source=source):
                with self.assertRaises(RSessionError): receiver.receive(data, scope=source, consumer=lambda m: calls.append(m) is None)
                self.assertIsNone(receiver.info().highest)
        self.assertEqual(calls, [])
        self.assertTrue(receiver.receive(packet, scope=scope, consumer=lambda _: True))
    def test_exhaustion_discard_and_failed_rekey_keep_old_epoch(self):
        sender, receiver, scope = self.pair(sequence=0xffffffff)
        old = self.packet(sender)
        self.assertIsNone(sender.info().next_sequence)
        with self.assertRaises(RSessionError): sender.prepare([RSessionPayload(2, 1, b"x")])
        self.assertTrue(receiver.receive(old, scope=scope, consumer=lambda _: True))
        fresh_scope = RSessionScope(42, 7, 2)
        before = receiver.info()
        with self.assertRaises(RSessionError): receiver.rekey(fresh_scope, secret())
        self.assertEqual(receiver.info(), before)
        fresh = secret(fill=2)
        with self.assertRaises(RSessionError): sender.rekey(RSessionHeader(2, 0, 7), fresh, nonce_prefix=PREFIX)
        self.assertIsNone(sender.info().next_sequence)
        sender.rekey(RSessionHeader(2, 0, 7), fresh, nonce_prefix=b"\x02"+b"\0"*7)
        receiver.rekey(fresh_scope, fresh)
        with self.assertRaises(RSessionError): receiver.receive(old, scope=fresh_scope, consumer=lambda _: True)
        new = self.packet(sender)
        self.assertTrue(receiver.receive(new, scope=fresh_scope, consumer=lambda _: True))
        self.assertEqual(receiver.info().highest, 0)
        sender.prepare([RSessionPayload(2, 1, b"discard")])
        with self.assertRaises(RSessionError): sender.rekey(RSessionHeader(2, 0, 8), secret(key_id=8), nonce_prefix=b"\x03"+b"\0"*7)
        sender.discard()
        self.assertEqual(sender.info().next_sequence, 2)
    def test_prepare_bounds_aggregate_copies_and_preserves_pending_packet(self):
        for kind in (1, 2):
            policy = RSessionPolicy(max_datagram=128, max_payloads=4, max_apdu=128)
            sender, receiver, scope = self.pair(kind=kind, policy=policy)
            value = lambda data: RSessionPayload(kind, 1, data)
            def oversized():
                yield value(bytes(80))
                yield value(bytes(49))
                self.fail("Consumed input beyond aggregate limit")
            initial = sender.info()
            with self.assertRaises(RSessionError) as refused:
                sender.prepare(oversized())
            self.assertEqual(refused.exception.status, 4)
            self.assertEqual(sender.info(), initial)
            # Include envelope and authentication overhead in the exact wire limit.
            size = sender.prepare([value(b"x"), value(b"y")])
            sender.discard()
            shared = bytearray(b"a" * (129 - size))
            def exact():
                yield value(memoryview(shared))
                shared[:] = b"z" * len(shared)
                yield value(memoryview(b"xy")[::2])
            self.assertEqual(sender.prepare(exact()), 128)
            before = sender.info()
            packets = []
            self.assertFalse(sender.flush(lambda packet: packets.append(packet) is not None))
            with self.assertRaises(RSessionError):
                sender.prepare(oversized())
            self.assertEqual(sender.info(), before)
            self.assertTrue(sender.flush(lambda packet: packets.append(packet) is None))
            self.assertEqual(packets[0], packets[1])
            messages = []
            self.assertTrue(receiver.receive(packets[1], scope=scope, consumer=lambda m: messages.append(m) is None))
            self.assertEqual([p.apdu for p in messages[0].payloads], [b"a" * len(shared), b"x"])
            with self.assertRaises(RSessionError):
                sender.prepare([value(bytes(len(shared) + 1)), value(b"x")])
    def test_bounds_unsigned_wrapping_and_dangerous_defaults_refused(self):
        with self.assertRaises(RSessionError): self.pair(security=RSessionSecurity(7))
        with self.assertRaises(ValueError): self.pair(policy=RSessionPolicy(max_payloads=65))
        with self.assertRaises(ValueError): self.pair(sequence=-1)
        sender, receiver, scope = self.pair()
        for values in ([], itertools.repeat(RSessionPayload(2, 1, b"x")),
                [RSessionPayload(2, 65536, b"x")], [RSessionPayload(2, 1, b"x"*65)]):
            with self.assertRaises(ValueError): sender.prepare(values)
        self.assertEqual(sender.info().next_sequence, 17)
        with self.assertRaises(ValueError): receiver.receive(b"x"*513, scope=scope, consumer=lambda _: True)
        packet = self.packet(sender)
        with self.assertRaises(ValueError): receiver.receive(packet, scope=RSessionScope(-1, 7, 1), consumer=lambda _: True)
        self.assertIsNone(receiver.info().highest)
        self.assertNotIn("\\x01", repr(secret()))
    def test_reserved_epoch_wait_failure_rekey_and_original_key_ownership(self):
        # RAM-only admission model, not durability/rollback acceptance.
        calls, last = [], [0]
        def reserve():
            gc.collect()
            calls.append(1); last[0] += 1
            return last[0].to_bytes(8, "big")
        header = RSessionHeader(2, 17, 7)
        self.assertIsNone(RSessionSender.try_create_reserved(self.library, header, secret(), lambda: None, policy=POLICY))
        def fail_after_commit():
            reserve()
            raise OSError("storage result lost")
        with self.assertRaises(RSessionCallbackError) as caught:
            RSessionSender.try_create_reserved(self.library, header, secret(), fail_after_commit, policy=POLICY)
        self.assertIsInstance(caught.exception.cause, OSError)
        sender = RSessionSender.try_create_reserved(self.library, header, secret(), reserve, policy=POLICY)
        self.addCleanup(sender.close)
        receiver = RSessionReceiver(self.library, 2, RSessionScope(42, 7, 1), secret(), policy=POLICY)
        self.addCleanup(receiver.close)
        packet = self.packet(sender)
        self.assertTrue(receiver.receive(packet, scope=RSessionScope(42, 7, 1), consumer=lambda _: True))
        before = sender.info()
        self.assertFalse(sender.rekey_reserved(RSessionHeader(2, 0, 7), secret(fill=2), lambda: None))
        self.assertEqual(sender.info(), before)
        for bad in (lambda: b"short", fail_after_commit, lambda: sender.info()):
            with self.assertRaises(RSessionCallbackError): sender.rekey_reserved(RSessionHeader(2, 0, 7), secret(fill=2), bad)
            self.assertEqual(sender.info(), before)
        with self.assertRaises(RSessionError):
            sender.rekey_reserved(RSessionHeader(2, 0, 7), secret(fill=2), lambda: (1).to_bytes(8, "big"))
        self.assertEqual(sender.info(), before)
        self.assertTrue(sender.rekey_reserved(RSessionHeader(2, 0, 7), secret(fill=2), reserve))
        receiver.rekey(RSessionScope(42, 7, 2), secret(fill=2))
        packet = self.packet(sender)
        self.assertTrue(receiver.receive(packet, scope=RSessionScope(42, 7, 2), consumer=lambda _: True))
        self.assertEqual(receiver.info().highest, 0)
        self.assertEqual(len(calls), 4)
        sender.prepare([RSessionPayload(2, 1, b"pending")])
        with self.assertRaises(RSessionError): sender.rekey_reserved(header, secret(fill=3), reserve)
        self.assertEqual(len(calls), 4)
        sender.discard()
        with self.assertRaises(RSessionError): sender.rekey_reserved(header, secret(fill=2), reserve)
        self.assertEqual(len(calls), 4)

    def test_reserved_epoch_static_refusal_and_invalid_source_results(self):
        calls = []
        def unexpected(): calls.append(1); return bytes(8)
        for header, key in ((RSessionHeader(2, 0, 8), secret()), (RSessionHeader(2, 0, 7), secret(0, 2))):
            with self.assertRaises(RSessionError):
                RSessionSender.try_create_reserved(self.library, header, key, unexpected, policy=POLICY)
        self.assertEqual(calls, [])
        for value in (b"", b"1234567", b"123456789", True, 8):
            with self.assertRaises(RSessionCallbackError):
                RSessionSender.try_create_reserved(self.library, RSessionHeader(2, 0, 7), secret(), lambda: value, policy=POLICY)
        with self.assertRaises(TypeError):
            RSessionSender.try_create_reserved(self.library, RSessionHeader(2, 0, 7), secret(), None, policy=POLICY)

    def test_process_payload_and_key_repr_do_not_serialize_owned_bytes(self):
        sender, receiver, scope = self.pair()
        confidential = b"private-process-signal"
        payload = RSessionPayload(2, 1, confidential)
        sender.prepare([payload])
        packets, messages = [], []
        sender.flush(lambda packet: packets.append(packet) is None)
        self.assertTrue(receiver.receive(packets[0], scope=scope, consumer=lambda message: messages.append(message) is None))
        self.assertEqual(messages[0].payloads[0].apdu, confidential)
        self.assertEqual(repr(payload), repr(RSessionPayload(2, 1, b"a different and longer signal")))
        self.assertNotIn(repr(confidential), repr(messages[0]))
        self.assertEqual(repr(secret(fill=1)), repr(secret(fill=2)))
    def test_other_thread_and_callback_disposal_are_rejected(self):
        sender, _, _ = self.pair()
        sender.prepare([RSessionPayload(2, 1, b"x")])
        errors = []
        def transmit(_):
            def other_thread():
                for action in (sender.info, sender.close):
                    try: action()
                    except RuntimeError as error: errors.append(error)
            thread = threading.Thread(target=other_thread); thread.start(); thread.join(2)
            self.assertFalse(thread.is_alive())
            return False
        self.assertFalse(sender.flush(transmit))
        self.assertEqual(len(errors), 2)
        self.assertGreater(sender.info().pending_octets, 0)
    def test_finalizer_ends_native_borrows_and_erases_owned_copies(self):
        sender = RSessionSender(self.library, RSessionHeader(2, 1, 7), secret(), nonce_prefix=PREFIX, policy=POLICY)
        storage, key, packet = sender._storage, sender._storage.key, sender._storage.packet
        ref = weakref.ref(sender)
        del sender; gc.collect()
        self.assertIsNone(ref())
        self.assertFalse(storage.live)
        self.assertEqual(bytes(key), bytes(len(key)))
        self.assertEqual(bytes(packet), bytes(len(packet)))
        receiver = RSessionReceiver(self.library, 2, RSessionScope(42, 7, 1), secret(), policy=POLICY)
        storage, key = receiver._storage, receiver._storage.key
        ref = weakref.ref(receiver)
        del receiver; gc.collect()
        self.assertIsNone(ref()); self.assertFalse(storage.live)
        self.assertEqual(bytes(key), bytes(len(key)))

    @unittest.skipUnless(os.environ.get("OPENIEC61850_RSESSION_PEER"), "Pinned external R-Session publisher not configured")
    def test_independent_upstream_publisher_through_managed_receiver(self):
        key_id = 0x01020304
        for kind, protocol in ((1, "goose"), (2, "sv")):
            for profile in (0, 2, 3, 4, 5, 11):
                with self.subTest(protocol=protocol, profile=profile):
                    encryption = 1 if profile in (4, 11) else 2 if profile == 5 else 0
                    signature = 2 if profile in (2, 11) else 3 if profile == 3 else 0
                    key = bytes(range(16 if encryption == 1 else 32)) if profile else b""
                    security = RSessionSecurity(key_id, key, encryption, signature, profile == 0)
                    scope = RSessionScope(42, key_id, 1)
                    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as listener:
                        listener.bind(("127.0.0.1", 0)); listener.settimeout(5)
                        peer = subprocess.Popen([os.environ["OPENIEC61850_RSESSION_PEER"], "send", protocol,
                            str(profile), str(listener.getsockname()[1])], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                        try:
                            with RSessionReceiver(self.library, kind, scope, security,
                                    policy=RSessionPolicy(2, 1, 2048, 2, 1800)) as receiver:
                                messages, origin = [], None
                                for count in range(2):
                                    packet, address = listener.recvfrom(65535)
                                    self.assertEqual(address[0], "127.0.0.1")
                                    if origin is None: origin = address
                                    self.assertEqual(address, origin)
                                    self.assertTrue(receiver.poll(lambda _: packet, scope=scope,
                                        consumer=lambda message: messages.append(message) is None))
                                    self.assertEqual(messages[-1].header.sequence, count)
                                    self.assertEqual(messages[-1].header.key_id, key_id)
                                    self.assertEqual(messages[-1].payloads[0].kind, kind)
                                    self.assertEqual(messages[-1].payloads[0].app_id, 0x1000 if kind == 1 else 0x4000)
                                self.assertEqual(receiver.info().highest, 1)
                                self.assertNotEqual(messages[0].payloads[0].apdu, messages[1].payloads[0].apdu)
                            output, errors = peer.communicate(timeout=8)
                            self.assertEqual(peer.returncode, 0, errors.decode(errors="replace"))
                            self.assertIn(f"RSESSION send {protocol} {profile} PASS".encode(), output)
                        finally:
                            if peer.poll() is None: peer.kill()
                            peer.communicate()
if __name__ == "__main__": unittest.main()
