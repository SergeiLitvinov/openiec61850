"""Experimental version-2 routed sessions over the original caller-storage C API.

No socket, key discovery, nonce generation or receive-driven policy fallback is installed.
Applications admit complete datagrams/sources and reserve all consumer capacity before
returning True. Managed buffers allocate; this is a host binding, not a no-heap runtime.
"""
import ctypes as C
import threading
import weakref
from contextlib import contextmanager
from dataclasses import dataclass, field

P, Z, U32 = C.c_void_p, C.c_size_t, C.c_uint32

class _Bytes(C.Structure):
    _fields_ = [("data", P), ("length", Z)]
class _Header(C.Structure):
    _fields_ = [("kind", U32), ("sequence", U32), ("key_id", U32),
                ("time_of_next_key", U32), ("time_to_next_key", C.c_uint16)]
class _Scope(C.Structure):
    _fields_ = [("source", C.c_uint64), ("key_id", U32), ("generation", C.c_uint64)]
class _Security(C.Structure):
    _fields_ = [("key_id", U32), ("encryption", U32), ("signature", U32),
                ("allow_unprotected", C.c_uint8), ("key", _Bytes)]
class _Limits(C.Structure):
    _fields_ = [("max_datagram", Z), ("max_payloads", Z), ("max_apdu", Z)]
class _Policy(C.Structure):
    _fields_ = [("payload_length", U32), ("hmac256_length", U32), ("limits", _Limits)]
class _Payload(C.Structure):
    _fields_ = [("kind", U32), ("simulation", C.c_uint8), ("app_id", C.c_uint16), ("apdu", _Bytes)]
class _Layout(C.Structure):
    _fields_ = [("sender_bytes", Z), ("sender_alignment", Z), ("receiver_bytes", Z), ("receiver_alignment", Z)]
class _SenderConfig(C.Structure):
    _fields_ = [("abi_version", U32), ("header", _Header), ("security", _Security),
                ("policy", _Policy), ("nonce_prefix", C.c_uint8 * 8), ("packet", P), ("packet_capacity", Z)]
class _ReceiverConfig(C.Structure):
    _fields_ = [("abi_version", U32), ("kind", U32), ("scope", _Scope), ("security", _Security), ("policy", _Policy)]
class _SenderInfo(C.Structure):
    _fields_ = [("pending_octets", Z), ("has_next_sequence", C.c_uint8), ("next_sequence", U32)]
class _ReceiverInfo(C.Structure):
    _fields_ = [("scope", _Scope), ("has_highest", C.c_uint8), ("highest", U32)]
class _Epoch(C.Structure):
    _fields_ = [("header", _Header), ("security", _Security), ("nonce_prefix", C.c_uint8 * 8)]
_Transmit = C.CFUNCTYPE(C.c_ssize_t, P, P, Z)
_ReadDatagram = C.CFUNCTYPE(C.c_ssize_t, P, P, Z)
_ReserveEpoch = C.CFUNCTYPE(C.c_int32, P, P)
_Consumer = C.CFUNCTYPE(C.c_uint8, P, C.POINTER(_Header), C.POINTER(_Payload), Z)
class _ReplaySnapshot(C.Structure):
    _fields_ = [("scope", _Scope), ("seen", C.c_uint64), ("highest", U32), ("kind", U32),
                ("protocol_version", U32), ("encryption", U32), ("signature", U32),
                ("payload_length", U32), ("hmac256_length", U32), ("has_highest", C.c_uint8)]
_CheckpointConsumer = C.CFUNCTYPE(C.c_uint8, P, C.POINTER(_Header), C.POINTER(_Payload), Z,
                                C.POINTER(_ReplaySnapshot))
class _Receive(C.Structure):
    _fields_ = [("scope", _Scope), ("packet", _Bytes), ("workspace", P),
                ("workspace_capacity", Z), ("consumer", _Consumer), ("context", P)]
class _CheckpointReceive(C.Structure):
    _fields_ = [("scope", _Scope), ("packet", _Bytes), ("workspace", P),
                ("workspace_capacity", Z), ("consumer", _CheckpointConsumer), ("context", P)]
class _Poll(C.Structure):
    _fields_ = [("scope", _Scope), ("packet", P), ("packet_capacity", Z), ("workspace", P),
                ("workspace_capacity", Z), ("read", _ReadDatagram), ("read_context", P),
                ("consumer", _Consumer), ("consumer_context", P)]

class _CheckpointPoll(C.Structure):
    _fields_ = _Poll._fields_[:-2] + [("consumer", _CheckpointConsumer), ("consumer_context", P)]

def _consumer_callback(consumer, failure, checkpointed=False):
    def callback(_, header, payloads, count, *snapshot):
        try:
            h = header.contents
            copied = RSessionMessage(RSessionHeader(*(getattr(h, name) for name, _ in _Header._fields_)),
                tuple(RSessionPayload(p.kind, p.app_id, C.string_at(p.apdu.data, p.apdu.length),
                                      bool(p.simulation)) for p in payloads[:count]))
            accepted = consumer(copied, RSessionReplaySnapshot._copy(snapshot[0].contents)) if snapshot else consumer(copied)
            if type(accepted) is not bool: raise TypeError("Consumer must return bool")
            return int(accepted)
        except BaseException as cause:
            failure.append(cause)
            return 2
    return (_CheckpointConsumer if checkpointed else _Consumer)(callback)

class RSessionError(RuntimeError):
    """Native status; no packet replay, retransmission or key fallback is automatic."""
    def __init__(self, status):
        self.status = status
        super().__init__(f"R-Session operation failed: status={status}")

class RSessionCallbackError(RuntimeError):
    def __init__(self, cause):
        self.cause = cause
        super().__init__("R-Session callback failed; external effects and reserved epochs are not rolled back")

def _epoch_callback(reserve):
    if not callable(reserve): raise TypeError("Epoch source must be callable")
    failure = []
    def callback(_, output):
        try:
            value = reserve()
            if value is None: return 0
            prefix = _data(value, 8)
            if len(prefix) != 8: raise ValueError("Reserved epoch must contain exactly 8 bytes")
            C.memmove(output, prefix, 8)
            return 1
        except BaseException as cause:
            failure.append(cause)
            return -1
    return _ReserveEpoch(callback), failure

def _epoch_result(status, failure):
    if failure: raise RSessionCallbackError(failure[0]) from None
    _check(status)

def _check(status):
    if status: raise RSessionError(status)

def _uint(value, bits):
    if type(value) is not int or not 0 <= value < 1 << bits:
        raise ValueError(f"Expected unsigned {bits}-bit integer")
    return value

def _data(value, maximum, *, empty=False):
    if not isinstance(value, (bytes, bytearray, memoryview)):
        raise TypeError("Expected bytes, bytearray or memoryview")
    if not (0 if empty else 1) <= memoryview(value).nbytes <= maximum:
        raise ValueError("Byte length outside configured bound")
    return bytes(value)

@dataclass(frozen=True)
class RSessionHeader:
    kind: int
    sequence: int = field(repr=False)
    key_id: int = field(repr=False)
    time_of_next_key: int = field(default=0, repr=False)
    time_to_next_key: int = field(default=0, repr=False)
    def _native(self):
        return _Header(*(_uint(getattr(self, name), 16 if name == "time_to_next_key" else 32)
                         for name, _ in _Header._fields_))

@dataclass(frozen=True)
class RSessionScope:
    source: int = field(repr=False)
    key_id: int = field(repr=False)
    generation: int = field(repr=False)
    def _native(self):
        return _Scope(_uint(self.source, 64), _uint(self.key_id, 32), _uint(self.generation, 64))

@dataclass(frozen=True)
class RSessionPolicy:
    """Explicit wire interpretation: payload_length 1=APDU, 2=APDU+2;
    hmac256_length 0=actual32, 1=reported16/verified32. No negotiation.
    """
    payload_length: int = 1
    hmac256_length: int = 0
    max_datagram: int = 65507
    max_payloads: int = 64
    max_apdu: int = 65533
    def validate_pinned_receiver(self, library, security, *, protocol_version=2):
        """Check the outgoing policy against the pinned upstream receiver, without keys."""
        validate = getattr(_Native(library), "validate_pinned_receiver", None)
        if validate is None:
            raise NotImplementedError("Native library does not export the pinned receiver validator")
        if type(security.allow_unprotected) is not bool:
            raise ValueError("allow_unprotected must be bool")
        _check(validate(_uint(protocol_version, 32), _uint(security.encryption, 32),
                        _uint(security.signature, 32), security.allow_unprotected, self._native()))
    def _native(self):
        for value, low, high in ((self.payload_length, 1, 2), (self.hmac256_length, 0, 1),
                (self.max_datagram, 31, 65507), (self.max_payloads, 1, 64), (self.max_apdu, 1, 65533)):
            if type(value) is not int or not low <= value <= high: raise ValueError("Invalid R-Session policy")
        return _Policy(self.payload_length, self.hmac256_length,
                       _Limits(self.max_datagram, self.max_payloads, self.max_apdu))

@dataclass(frozen=True)
class RSessionSecurity:
    """encryption: 0/1/2=none/AES128-GCM/AES256-GCM; signature:
    0/1/2/3=none/HMAC-SHA256-80/128/256, 5=V2 GMAC-128, 6/7/8=HMAC-SHA3-256 with 80/128/256-bit tags. Plain lab traffic requires explicit opt-in.
    Key bytes are hidden from repr, not erased from the original Python object.
    """
    key_id: int = field(repr=False)
    key: bytes = field(default=b"", repr=False)
    encryption: int = 0
    signature: int = 0
    allow_unprotected: bool = False
    def _borrow(self):
        key = _data(self.key, 64, empty=True)
        if type(self.allow_unprotected) is not bool: raise ValueError("allow_unprotected must be bool")
        native = _Security(_uint(self.key_id, 32), _uint(self.encryption, 32),
                           _uint(self.signature, 32), self.allow_unprotected, _Bytes())
        owned = C.create_string_buffer(key, len(key)) if key else None
        if owned is not None: native.key = _Bytes(C.addressof(owned), len(key))
        return native, owned

@dataclass(frozen=True)
class RSessionPayload:
    kind: int
    app_id: int = field(repr=False)
    apdu: bytes = field(repr=False)
    simulation: bool = False

@dataclass(frozen=True)
class RSessionMessage:
    header: RSessionHeader
    payloads: tuple[RSessionPayload, ...] = field(repr=False)

@dataclass(frozen=True)
class RSessionSenderInfo:
    pending_octets: int
    next_sequence: int | None = field(repr=False)

@dataclass(frozen=True)
class RSessionReceiverInfo:
    scope: RSessionScope
    highest: int | None = field(repr=False)

@dataclass(frozen=True)
class RSessionReplaySnapshot:
    scope: RSessionScope
    seen: int = field(repr=False)
    highest: int | None = field(repr=False)
    kind: int
    protocol_version: int
    encryption: int
    signature: int
    payload_length: int
    hmac256_length: int

    @classmethod
    def _copy(cls, value):
        scope = RSessionScope(value.scope.source, value.scope.key_id, value.scope.generation)
        return cls(scope, value.seen, value.highest if value.has_highest else None,
                   *(getattr(value, name) for name, _ in _ReplaySnapshot._fields_[3:-1]))

    def _native(self):
        return _ReplaySnapshot(self.scope._native(), _uint(self.seen, 64),
            0 if self.highest is None else _uint(self.highest, 32),
            *(_uint(getattr(self, name), 32) for name, _ in _ReplaySnapshot._fields_[3:-1]),
            self.highest is not None)

class _Native:
    def __init__(self, library):
        self.library = library
        def declare(name, args):
            fn = getattr(library.native, "openiec61850_r_session_" + name)
            fn.argtypes, fn.restype = args, C.c_int32
            setattr(self, name, fn)
        declare("layout", [C.POINTER(_Layout)])
        declare("sender_init", [P, Z, _SenderConfig])
        declare("sender_init_reserved", [P, Z, _SenderConfig, _ReserveEpoch, P, C.POINTER(C.c_uint8)])
        declare("receiver_init", [P, Z, _ReceiverConfig])
        # Optional exports preserve legacy V2 use with older native artifacts.
        for role, config in (("sender", _SenderConfig), ("receiver", _ReceiverConfig)):
            if hasattr(library.native, "openiec61850_r_session_" + role + "_init_version"):
                declare(role + "_init_version", [P, Z, config, C.c_uint32])
        for role, info in (("sender", _SenderInfo), ("receiver", _ReceiverInfo)):
            declare(role + "_info", [P, Z, C.POINTER(info)])
            declare(role + "_deinit", [P, Z])
        declare("sender_prepare", [P, Z, C.POINTER(_Payload), Z, P, Z, C.POINTER(Z)])
        declare("sender_flush", [P, Z, _Transmit, P, C.POINTER(C.c_uint8)])
        declare("sender_discard", [P, Z])
        declare("sender_rekey", [P, Z, _Epoch])
        declare("sender_rekey_reserved", [P, Z, _Epoch, _ReserveEpoch, P, C.POINTER(C.c_uint8)])
        declare("receiver_receive", [P, Z, _Receive])
        for name, arguments in (
                ("receiver_poll_checkpointed", [P, Z, _CheckpointPoll, C.POINTER(C.c_uint8)]),
                ("receiver_receive_checkpointed", [P, Z, _CheckpointReceive]),
                ("receiver_snapshot", [P, Z, C.POINTER(_ReplaySnapshot)]),
                ("receiver_restore", [P, Z, _ReplaySnapshot]),
                ("receiver_restore_at_least", [P, Z, _ReplaySnapshot, _ReplaySnapshot])):
            if hasattr(library.native, "openiec61850_r_session_" + name):
                declare(name, arguments)
        if hasattr(library.native, "openiec61850_r_session_receiver_poll"):
            declare("receiver_poll", [P, Z, _Poll, C.POINTER(C.c_uint8)])
        if hasattr(library.native, "openiec61850_r_session_validate_pinned_receiver"):
            declare("validate_pinned_receiver", [U32, U32, U32, C.c_uint8, _Policy])
        declare("receiver_rekey", [P, Z, _Scope, _Security])

def _wipe(buffer):
    if buffer is not None: C.memset(C.addressof(buffer), 0, C.sizeof(buffer))

class _Storage:
    def __init__(self, native, role, size, alignment, key, packet=None):
        if not 0 < size <= 1048576 or not 0 < alignment <= 4096 or alignment & (alignment - 1):
            raise RuntimeError("Unsupported native R-Session storage layout")
        self.native, self.role, self.size = native, role, size
        self.arena = C.create_string_buffer(size + alignment - 1)
        self.pointer = P((C.addressof(self.arena) + alignment - 1) & -alignment)
        self.key, self.packet, self.live = key, packet, False
    def release(self):
        if self.live:
            _check(getattr(self.native, self.role + "_deinit")(self.pointer, self.size))
            self.live = False
        _wipe(self.key); _wipe(self.packet); _wipe(self.arena)
        self.key = self.packet = None

class _Session:
    def _allocate(self, library, role, key, packet=None):
        self._lock = threading.Lock()
        try:
            native, layout = _Native(library), _Layout()
            _check(native.layout(C.byref(layout)))
            self._storage = _Storage(native, role, getattr(layout, role + "_bytes"),
                                     getattr(layout, role + "_alignment"), key, packet)
        except BaseException:
            _wipe(key); _wipe(packet)
            raise
    def _initialized(self, status):
        if status:
            self._storage.release()
            raise RSessionError(status)
        self._storage.live = True
        self._finalizer = weakref.finalize(self, _Storage.release, self._storage)
    @contextmanager
    def _exclusive(self):
        if not self._lock.acquire(False): raise RuntimeError("R-Session handle busy or reentrant")
        try:
            if not self._storage.live: raise RuntimeError("R-Session handle closed")
            yield self._storage
        finally: self._lock.release()
    def close(self):
        if not self._lock.acquire(False): raise RuntimeError("R-Session handle busy or reentrant")
        try:
            self._storage.release()
            self._finalizer.detach()
        finally: self._lock.release()
    def __enter__(self): return self
    def __exit__(self, *_): self.close()

class RSessionSender(_Session):
    """Owns aligned native arena/packet/key copies. Prefix is exactly 8 externally
    provisioned bytes, globally unique for this key epoch; no random/default nonce.
    flush(callback) returns False for would-block, preserving the exact pending packet.
    """
    @classmethod
    def try_create_reserved(cls, library, header, security, reserve, *, policy=RSessionPolicy()):
        """Try once; return None on WouldBlock. reserve returns eight durably committed
        globally coordinated bytes or None. Exceptions never cross the C callback boundary.
        No persistence/anti-rollback guarantee is inferred from the callback's return.
        """
        callback, failure = _epoch_callback(reserve)
        wire, value = policy._native(), header._native()
        native_key, key = security._borrow()
        self = cls.__new__(cls)
        packet = C.create_string_buffer(policy.max_datagram)
        self._allocate(library, "sender", key, packet)
        self._policy = policy
        s, ready = self._storage, C.c_uint8()
        config = _SenderConfig(1, value, native_key, wire, (C.c_uint8 * 8)(),
                               C.addressof(packet), policy.max_datagram)
        with self._lock:
            try:
                status = s.native.sender_init_reserved(s.pointer, s.size, config, callback, None, C.byref(ready))
                _epoch_result(status, failure)
                if not ready.value: return None
                self._initialized(0)
                return self
            finally:
                if not s.live: s.release()
    def __init__(self, library, header, security, *, nonce_prefix, policy=RSessionPolicy(), protocol_version=2):
        if type(protocol_version) is not int or protocol_version not in (1, 2):
            raise ValueError("Protocol version must be 1 or 2")
        wire, value = policy._native(), header._native()
        prefix = _data(nonce_prefix, 8)
        if len(prefix) != 8: raise ValueError("Nonce prefix must contain exactly 8 bytes")
        native_key, key = security._borrow()
        packet = C.create_string_buffer(policy.max_datagram)
        self._allocate(library, "sender", key, packet)
        self._policy = policy
        s = self._storage
        config = _SenderConfig(1, value, native_key, wire, (C.c_uint8 * 8).from_buffer_copy(prefix),
                               C.addressof(packet), policy.max_datagram)
        self._initialized(s.native.sender_init(s.pointer, s.size, config) if protocol_version == 2 else
            s.native.sender_init_version(s.pointer, s.size, config, protocol_version))
    def prepare(self, payloads):
        with self._exclusive() as s:
            buffers, descriptors = [], []
            remaining = self._policy.max_datagram
            scratch = None
            try:
                for value in payloads:
                    if len(descriptors) == self._policy.max_payloads:
                        raise ValueError("Too many payloads")
                    if type(value.simulation) is not bool:
                        raise ValueError("simulation must be bool")
                    kind, app_id = _uint(value.kind, 32), _uint(value.app_id, 16)
                    if not isinstance(value.apdu, (bytes, bytearray, memoryview)):
                        raise TypeError("Expected bytes, bytearray or memoryview")
                    with memoryview(value.apdu) as view:
                        size = view.nbytes
                        if not 1 <= size <= self._policy.max_apdu:
                            raise ValueError("APDU outside configured bound")
                        if size > remaining:
                            raise RSessionError(4)  # OPENIEC61850_STATUS_RESOURCE_LIMIT
                        buffer = (C.c_uint8 * size).from_buffer_copy(
                            view if view.c_contiguous else view.tobytes())
                    buffers.append(buffer)
                    remaining -= size
                    descriptors.append(_Payload(kind, value.simulation, app_id,
                                                _Bytes(C.addressof(buffer), size)))
                if not descriptors:
                    raise ValueError("At least one payload is required")
                scratch = C.create_string_buffer(self._policy.max_datagram)
                written = Z()
                _check(s.native.sender_prepare(s.pointer, s.size, (_Payload * len(descriptors))(*descriptors),
                                               len(descriptors), scratch, len(scratch), C.byref(written)))
                return written.value
            finally:
                _wipe(scratch)
                for buffer in buffers: _wipe(buffer)
    def flush(self, transmit):
        with self._exclusive() as s:
            failure = []
            def callback(_, packet, length):
                try:
                    accepted = transmit(C.string_at(packet, length))
                    if type(accepted) is not bool: raise TypeError("Transmit must return bool")
                    return length if accepted else -1
                except BaseException as cause:
                    failure.append(cause)
                    return -3
            sent = C.c_uint8()
            status = s.native.sender_flush(s.pointer, s.size, _Transmit(callback), None, C.byref(sent))
            if failure: raise RSessionCallbackError(failure[0]) from None
            _check(status)
            return bool(sent.value)
    def discard(self):
        with self._exclusive() as s: _check(s.native.sender_discard(s.pointer, s.size))
    def info(self):
        with self._exclusive() as s:
            value = _SenderInfo()
            _check(s.native.sender_info(s.pointer, s.size, C.byref(value)))
            return RSessionSenderInfo(value.pending_octets, value.next_sequence if value.has_next_sequence else None)
    def rekey(self, header, security, *, nonce_prefix):
        value = header._native()
        prefix = _data(nonce_prefix, 8)
        if len(prefix) != 8: raise ValueError("Nonce prefix must contain exactly 8 bytes")
        with self._exclusive() as s:
            native_key, key = security._borrow()
            try:
                _check(s.native.sender_rekey(s.pointer, s.size,
                    _Epoch(value, native_key, (C.c_uint8 * 8).from_buffer_copy(prefix))))
            except BaseException:
                _wipe(key)
                raise
            old, s.key = s.key, key
            _wipe(old)

    def rekey_reserved(self, header, security, reserve):
        """Try one reservation; False leaves the old key/epoch installed. Lost or rejected
        reservations stay consumed by the backend. No receive replay generation is changed.
        """
        callback, failure = _epoch_callback(reserve)
        value = header._native()
        with self._exclusive() as s:
            native_key, key = security._borrow()
            installed = False
            try:
                ready = C.c_uint8()
                status = s.native.sender_rekey_reserved(s.pointer, s.size,
                    _Epoch(value, native_key, (C.c_uint8 * 8)()), callback, None, C.byref(ready))
                _epoch_result(status, failure)
                installed = bool(ready.value)
                if installed:
                    old, s.key = s.key, key
                    _wipe(old)
                return installed
            finally:
                if not installed: _wipe(key)

class RSessionReceiver(_Session):
    """One trusted source/key epoch. Receive requires explicit external source scope.
    Consumer receives owned message copies and returns exactly bool. False or an exception
    does not commit replay. Consumer side effects are the application's transaction.
    """
    def __init__(self, library, kind, scope, security, *, policy=RSessionPolicy(), protocol_version=2):
        if type(protocol_version) is not int or protocol_version not in (1, 2):
            raise ValueError("Protocol version must be 1 or 2")
        wire, admitted, kind = policy._native(), scope._native(), _uint(kind, 32)
        native_key, key = security._borrow()
        self._allocate(library, "receiver", key)
        self._policy = policy
        s = self._storage
        config = _ReceiverConfig(1, kind, admitted, native_key, wire)
        self._initialized(s.native.receiver_init(s.pointer, s.size, config) if protocol_version == 2 else
            s.native.receiver_init_version(s.pointer, s.size, config, protocol_version))
    def receive(self, packet, *, scope, consumer):
        return self._receive(packet, scope, consumer, False)
    def receive_checkpointed(self, packet, *, scope, consumer):
        """Pass the message and candidate snapshot to one application admission callback."""
        return self._receive(packet, scope, consumer, True)
    def _receive(self, packet, scope, consumer, checkpointed):
        with self._exclusive() as s:
            receive = getattr(s.native, "receiver_receive_checkpointed", None) if checkpointed else s.native.receiver_receive
            if receive is None:
                raise NotImplementedError("Native library does not export checkpointed R-Session receive")
            request = _CheckpointReceive if checkpointed else _Receive
            source = scope._native()
            data = _data(packet, self._policy.max_datagram)
            packet_copy = C.create_string_buffer(data, len(data))
            workspace = C.create_string_buffer(len(data))
            failure = []
            try:
                status = receive(s.pointer, s.size, request(source,
                    _Bytes(C.addressof(packet_copy), len(data)), C.addressof(workspace), len(workspace),
                    _consumer_callback(consumer, failure, checkpointed), None))
                if failure: raise RSessionCallbackError(failure[0]) from None
                if status == 100: return False
                _check(status)
                return True
            finally:
                _wipe(workspace); _wipe(packet_copy)
    def replay_snapshot(self):
        with self._exclusive() as s:
            snapshot = getattr(s.native, "receiver_snapshot", None)
            if snapshot is None:
                raise NotImplementedError("Native library does not export R-Session snapshots")
            value = _ReplaySnapshot()
            _check(snapshot(s.pointer, s.size, C.byref(value)))
            return RSessionReplaySnapshot._copy(value)
    def restore_replay(self, snapshot):
        with self._exclusive() as s:
            restore = getattr(s.native, "receiver_restore", None)
            if restore is None:
                raise NotImplementedError("Native library does not export R-Session replay restore")
            _check(restore(s.pointer, s.size, snapshot._native()))
    def restore_replay_at_least(self, snapshot, floor):
        """Restore into an empty receiver using an independently trusted checkpoint floor."""
        with self._exclusive() as s:
            restore = getattr(s.native, "receiver_restore_at_least", None)
            if restore is None:
                raise NotImplementedError("Native library does not export bounded R-Session replay restore")
            _check(restore(s.pointer, s.size, snapshot._native(), floor._native()))
    def poll(self, read, *, scope, consumer):
        """Read one complete admitted datagram via read(capacity), or None if empty.

        Returns None for an empty queue, False on consumer refusal, or True on commit.
        The driver must detect truncated packets and raise rather than return partial bytes.
        """
        return self._poll(read, scope, consumer, False)

    def poll_checkpointed(self, read, *, scope, consumer):
        """Like poll, with consumer(message, candidate_snapshot) for atomic admission."""
        return self._poll(read, scope, consumer, True)

    def _poll(self, read, scope, consumer, checkpointed):
        with self._exclusive() as s:
            name = "receiver_poll_checkpointed" if checkpointed else "receiver_poll"
            native_poll = getattr(s.native, name, None)
            if native_poll is None:
                raise NotImplementedError(f"Native library does not export R-Session {name}")
            request = _CheckpointPoll if checkpointed else _Poll
            if not callable(read) or not callable(consumer):
                raise TypeError("Reader and consumer must be callable")
            source = scope._native()
            capacity = self._policy.max_datagram + 1
            packet = C.create_string_buffer(capacity)
            workspace = C.create_string_buffer(capacity)
            failure = []
            def driver(_, output, length):
                try:
                    data = read(length)
                    if data is None: return -1
                    if not isinstance(data, bytes): raise TypeError("Reader must return bytes or None")
                    if len(data) >= length: return -2
                    if data: C.memmove(output, data, len(data))
                    return len(data)
                except BaseException as cause:
                    failure.append(cause)
                    return -3
            received = C.c_uint8()
            try:
                status = native_poll(s.pointer, s.size, request(source,
                    C.addressof(packet), capacity, C.addressof(workspace), capacity,
                    _ReadDatagram(driver), None, _consumer_callback(consumer, failure, checkpointed), None),
                    C.byref(received))
                if failure: raise RSessionCallbackError(failure[0]) from None
                if status == 100: return False
                _check(status)
                return True if received.value else None
            finally:
                _wipe(workspace); _wipe(packet)
    def info(self):
        with self._exclusive() as s:
            value = _ReceiverInfo()
            _check(s.native.receiver_info(s.pointer, s.size, C.byref(value)))
            return RSessionReceiverInfo(RSessionScope(value.scope.source, value.scope.key_id, value.scope.generation),
                                        value.highest if value.has_highest else None)
    def rekey(self, scope, security):
        admitted = scope._native()
        with self._exclusive() as s:
            native_key, key = security._borrow()
            try: _check(s.native.receiver_rekey(s.pointer, s.size, admitted, native_key))
            except BaseException:
                _wipe(key)
                raise
            old, s.key = s.key, key
            _wipe(old)
