"""Experimental callback-driven SNTP polling. Native codec/state machine owns protocol behavior.
No socket, worker, automatic retry, DNS or host clock adjustment is installed.
"""
import ctypes as C
import threading
import weakref
from contextlib import contextmanager
from dataclasses import dataclass

P, Z = C.c_void_p, C.c_size_t
_IO = C.CFUNCTYPE(C.c_ssize_t, P, P, Z)
_Clock = C.CFUNCTYPE(C.c_uint64, P)
_Cancel = C.CFUNCTYPE(C.c_uint8, P)
_Drop = C.CFUNCTYPE(None, P)

class _Config(C.Structure):
    _fields_ = [("abi_version", C.c_uint32), ("reserved", C.c_uint32),
                ("min_interval_ms", C.c_uint64), ("max_rejected_packets", Z),
                ("max_delay_ms", C.c_uint32), ("max_offset_seconds", C.c_uint32)]
class _Sample(C.Structure):
    _fields_ = [("receive_timestamp", C.c_uint64), ("transmit_timestamp", C.c_uint64),
                ("destination_timestamp", C.c_uint64), ("offset_q32", C.c_int64),
                ("delay_q32", C.c_int64), ("root_delay_q16", C.c_int32),
                ("root_dispersion_q16", C.c_uint32), ("reference_id", C.c_uint8 * 4),
                ("leap", C.c_uint8), ("stratum", C.c_uint8), ("reserved", C.c_uint8 * 2)]
class _Result(C.Structure):
    _fields_ = [("state", C.c_uint32), ("event", C.c_uint32), ("error", C.c_uint32),
                ("protocol_error", C.c_uint32), ("next_allowed_ms", C.c_uint64),
                ("kiss_code", C.c_uint8 * 4), ("reserved", C.c_uint8 * 4), ("sample", _Sample)]
class _ScheduleResult(C.Structure):
    _fields_ = [("query", _Result), ("action", C.c_uint32), ("running", C.c_uint8),
                ("reserved", C.c_uint8 * 3), ("next_due_ms", C.c_uint64), ("deadline_ms", C.c_uint64)]

class _Driver(C.Structure):
    _fields_ = [("context", P), ("receive", _IO), ("transmit", _IO),
                ("monotonic_ms", _Clock), ("ntp_timestamp", _Clock),
                ("is_cancelled", _Cancel), ("destroy", _Drop)]

@dataclass(frozen=True)
class SntpSample:
    receive_timestamp: int
    transmit_timestamp: int
    destination_timestamp: int
    offset_q32: int
    delay_q32: int
    root_delay_q16: int
    root_dispersion_q16: int
    reference_id: bytes
    leap: int
    stratum: int

@dataclass(frozen=True)
class SntpOutcome:
    status: int
    state: int
    event: int
    error: int
    protocol_error: int
    next_allowed_ms: int
    kiss_code: bytes
    sample: SntpSample | None

@dataclass(frozen=True)
class SntpScheduleOutcome:
    query: SntpOutcome
    action: int
    running: bool
    next_due_ms: int
    deadline_ms: int

class SntpTruncated(Exception):
    """Receive consumed an oversized/truncated complete datagram; discard it."""

class SntpError(RuntimeError):
    def __init__(self, status, outcome=None):
        self.status, self.outcome = status, outcome
        super().__init__(f"SNTP call failed: status={status}")

class SntpCallbackError(RuntimeError):
    def __init__(self, cause, outcome=None):
        self.cause, self.outcome = cause, outcome
        super().__init__("SNTP driver callback failed; no automatic retry")

def _unsigned(value, bits):
    if not isinstance(value, int) or not 0 <= value < 1 << bits:
        raise ValueError(f"Expected an unsigned {bits}-bit integer")
    return value

def _outcome(status, value):
    sample = value.sample
    copied = SntpSample(*(getattr(sample, field) for field in
        ("receive_timestamp", "transmit_timestamp", "destination_timestamp", "offset_q32",
         "delay_q32", "root_delay_q16", "root_dispersion_q16")),
        bytes(sample.reference_id), sample.leap, sample.stratum) if value.event == 6 else None
    return SntpOutcome(status, value.state, value.event, value.error,
                       value.protocol_error, value.next_allowed_ms, bytes(value.kiss_code), copied)

class _DriverState:
    def __init__(self, receive, transmit, monotonic_ms, ntp_timestamp, cancelled, destroy,
                 shared_failed=lambda: False):
        self.failure = None
        def fail(error, result):
            if self.failure is None: self.failure = error
            return result
        def rx(_, destination, capacity):
            if self.failure is not None or shared_failed(): return -3
            try:
                packet = receive(capacity)
                if packet is None: return -1
                if not isinstance(packet, (bytes, bytearray, memoryview)):
                    raise TypeError("Receive must return bytes or None")
                packet = bytes(packet)
                if len(packet) > capacity: return -2
                if packet: C.memmove(destination, packet, len(packet))
                return len(packet)
            except SntpTruncated: return -2
            except BaseException as error: return fail(error, -3)
        def tx(_, source, length):
            if self.failure is not None or shared_failed(): return -3
            try:
                sent = transmit(C.string_at(source, length))
                if type(sent) is not bool: raise TypeError("Transmit must return a bool")
                return length if sent else -1
            except BaseException as error: return fail(error, -3)
        def clock(function):
            def sample(_):
                try: return _unsigned(function(), 64)
                except BaseException as error: return fail(error, 0)
            return _Clock(sample)
        def cancel(_):
            try: return int(bool(cancelled()))
            except BaseException as error: return fail(error, 1)
        def drop(_):
            try: destroy()
            except BaseException as error: fail(error, None)
        self.driver = _Driver(None, _IO(rx), _IO(tx), clock(monotonic_ms),
                              clock(ntp_timestamp), _Cancel(cancel), _Drop(drop))

def _release(function, handle, state):
    # The finalizer keeps state/delegates alive until native destroy returns.
    function(handle)

class SntpClient:
    """Exclusive polling client over an immutable connected-peer application driver.

    receive(capacity) consumes one peer-filtered packet and returns bytes or None for
    would-block; SntpTruncated means consumed truncation. transmit(bytes) returns True
    for an atomic complete send or False for would-block. Clock callbacks retain the
    same monotonic origin and return milliseconds / NTP 32.32 respectively. Callbacks
    must not block or reenter. Callback exceptions are caught at the ABI boundary and
    raised after the native call. destroy() transfers to the client only on success.
    """
    def __init__(self, library, *, receive, transmit, monotonic_ms, ntp_timestamp,
                 cancelled=lambda: False, destroy=lambda: None, min_interval_ms=15000,
                 max_rejected_packets=16, max_delay_ms=60000, max_offset_seconds=86400, protocol_version=4):
        if type(protocol_version) is not int or protocol_version not in (3, 4):
            raise ValueError("SNTP protocol_version must be 3 or 4")
        self.library, self._lock = library, threading.Lock()
        native = library.native
        def declare(name, args, result=C.c_int32):
            fn = getattr(native, "openiec61850_sntp_client_" + name)
            fn.argtypes, fn.restype = args, result
            return fn
        create = declare("create", [_Config, _Driver, C.POINTER(P)]) if protocol_version == 4 else declare(
            "create_with_version", [_Config, _Driver, C.c_uint32, C.POINTER(P)])
        self._begin = declare("begin", [P, C.c_uint64, C.POINTER(_Result)])
        self._poll = declare("poll", [P, C.c_uint64, C.POINTER(_Result)])
        self._cancel = declare("cancel", [P, C.POINTER(_Result)])
        self._start_schedule = declare("start_schedule", [P, C.c_uint64, C.c_uint64, C.c_uint64, C.POINTER(_ScheduleResult)])
        self._poll_schedule = declare("poll_schedule", [P, C.POINTER(_ScheduleResult)])
        self._stop_schedule = declare("stop_schedule", [P, C.POINTER(_ScheduleResult)])
        release = declare("destroy", [P], None)
        config = _Config(1, 0, _unsigned(min_interval_ms, 64),
            _unsigned(max_rejected_packets, C.sizeof(Z) * 8),
            _unsigned(max_delay_ms, 32), _unsigned(max_offset_seconds, 32))
        self._state = _DriverState(receive, transmit, monotonic_ms, ntp_timestamp, cancelled, destroy)
        self._handle = P()
        status = create(config, self._state.driver, C.byref(self._handle)) if protocol_version == 4 else create(
            config, self._state.driver, protocol_version, C.byref(self._handle))
        if status: raise SntpError(status)
        self._finalizer = weakref.finalize(self, _release, release, self._handle, self._state)
    @contextmanager
    def _exclusive(self):
        if not self._lock.acquire(False): raise RuntimeError("SNTP handle busy or reentrant")
        try:
            if not self._finalizer.alive: raise RuntimeError("SNTP handle closed")
            self._state.failure = None
            yield
        finally: self._lock.release()
    def _call(self, function, deadline=None):
        if deadline is not None: deadline = _unsigned(deadline, 64)
        with self._exclusive():
            result = _Result()
            status = function(self._handle, C.byref(result)) if deadline is None else function(self._handle, deadline, C.byref(result))
            outcome = _outcome(status, result)
            if self._state.failure is not None:
                # A failed clock callback may have returned a syntactically valid fallback.
                # Retire any admitted query without callbacks; preserve native cooldown/KoD.
                retired = _Result()
                self._cancel(self._handle, C.byref(retired))
                raise SntpCallbackError(self._state.failure, outcome) from self._state.failure
            if status and not result.error: raise SntpError(status, outcome)
            return outcome
    def begin(self, deadline_ms): return self._call(self._begin, deadline_ms)
    def poll(self, deadline_ms): return self._call(self._poll, deadline_ms)
    def cancel(self): return self._call(self._cancel)
    def _schedule_call(self, function, *values):
        values = tuple(_unsigned(value, 64) for value in values)
        with self._exclusive():
            result = _ScheduleResult()
            status = function(self._handle, *values, C.byref(result))
            outcome = SntpScheduleOutcome(_outcome(status, result.query), result.action,
                bool(result.running), result.next_due_ms, result.deadline_ms)
            if self._state.failure is not None:
                retired = _Result()
                self._cancel(self._handle, C.byref(retired))
                raise SntpCallbackError(self._state.failure, outcome) from self._state.failure
            if status and not result.query.error: raise SntpError(status, outcome)
            return outcome
    def start_schedule(self, period_ms, timeout_ms, first_due_ms=0):
        return self._schedule_call(self._start_schedule, period_ms, timeout_ms, first_due_ms)
    def poll_schedule(self): return self._schedule_call(self._poll_schedule)
    def stop_schedule(self): return self._schedule_call(self._stop_schedule)
    def close(self):
        if not self._lock.acquire(False): raise RuntimeError("SNTP handle busy or reentrant")
        try:
            if not self._finalizer.alive: return
            self._state.failure = None
            self._finalizer()
            if self._state.failure is not None: raise SntpCallbackError(self._state.failure) from self._state.failure
        finally: self._lock.release()
    def __enter__(self): return self
    def __exit__(self, *_): self.close()


@dataclass(frozen=True)
class SntpSource:
    """Distinct peer transport adopted only after successful pool creation."""
    receive: object
    transmit: object
    destroy: object = lambda: None
    protocol_version: int = 4
    min_interval_ms: int = 15000
    max_rejected_packets: int = 16
    max_delay_ms: int = 60000
    max_offset_seconds: int = 86400

class _PoolSource(C.Structure):
    _fields_ = [("config", _Config), ("driver", _Driver), ("version", C.c_uint32), ("reserved", C.c_uint32)]
class _PoolConfig(C.Structure):
    _fields_ = [("abi_version", C.c_uint32), ("oscillator_ppm", C.c_uint32), ("min_agree", Z),
                ("max_age_ms", C.c_uint64), ("max_distance_q32", C.c_uint64), ("timeout_ms", C.c_uint64)]
class _PoolResult(C.Structure):
    _fields_ = [("query", _Result), ("source", Z), ("agreeing", Z), ("received_ms", C.c_uint64),
                ("distance_q32", C.c_uint64), ("peer_deadline_ms", C.c_uint64), ("action", C.c_uint32),
                ("selection_error", C.c_uint32), ("running", C.c_uint8), ("reserved", C.c_uint8 * 7)]

@dataclass(frozen=True)
class SntpPoolOutcome:
    query: SntpOutcome
    source: int | None
    agreeing: int
    received_ms: int
    distance_q32: int
    peer_deadline_ms: int
    action: int
    selection_error: int
    running: bool

class SntpPool:
    """Hosted owner over the native pool. One shared clock/cancellation domain, no Python
    selection/protocol engine. Callbacks must be prompt, peer-filtering and non-reentrant.
    All source destroy callbacks transfer together on successful construction only.
    """
    def __init__(self, library, sources, *, monotonic_ms, ntp_timestamp, min_agree,
                 max_age_ms, max_distance_q32, oscillator_ppm=15, timeout_ms=1000,
                 cancelled=lambda: False):
        sources = tuple(sources)
        if not sources: raise ValueError("SNTP pool requires sources")
        records = []
        for source in sources:
            if type(source.protocol_version) is not int or source.protocol_version not in (3, 4):
                raise ValueError("SNTP protocol_version must be 3 or 4")
            if not all(callable(f) for f in (source.receive, source.transmit, source.destroy)):
                raise TypeError("SNTP source callbacks must be callable")
            records.append(_PoolSource(config=_Config(1, 0, _unsigned(source.min_interval_ms, 64),
                _unsigned(source.max_rejected_packets, C.sizeof(Z)*8), _unsigned(source.max_delay_ms, 32),
                _unsigned(source.max_offset_seconds, 32)), version=source.protocol_version))
        if not all(callable(f) for f in (monotonic_ms, ntp_timestamp, cancelled)):
            raise TypeError("SNTP clock/cancellation callbacks must be callable")
        config = _PoolConfig(1, _unsigned(oscillator_ppm, 32), _unsigned(min_agree, C.sizeof(Z)*8),
            _unsigned(max_age_ms, 64), _unsigned(max_distance_q32, 64), _unsigned(timeout_ms, 64))
        def declare(name, args, result=C.c_int32):
            fn = getattr(library.native, "openiec61850_sntp_pool_" + name)
            fn.argtypes, fn.restype = args, result
            return fn
        create = declare("create", [_PoolConfig, C.POINTER(_PoolSource), Z, C.POINTER(P)])
        self._start = declare("start", [P, C.c_uint64, C.POINTER(_PoolResult)])
        self._poll = declare("poll", [P, C.c_uint64, C.POINTER(_PoolResult)])
        self._stop = declare("stop", [P, C.POINTER(_PoolResult)])
        release = declare("destroy", [P], None)
        self.library, self._lock = library, threading.Lock()
        primary, *remaining = sources
        clock_state = _DriverState(primary.receive, primary.transmit, monotonic_ms,
                                   ntp_timestamp, cancelled, primary.destroy)
        def shared_failed(): return clock_state.failure is not None
        self._states = [clock_state, *(_DriverState(s.receive, s.transmit, monotonic_ms,
            ntp_timestamp, cancelled, s.destroy, shared_failed) for s in remaining)]
        for record, state in zip(records, self._states): record.driver = state.driver
        self._handle = P()
        status = create(config, (_PoolSource * len(records))(*records), len(records), C.byref(self._handle))
        if status: raise SntpError(status)
        self._finalizer = weakref.finalize(self, _release, release, self._handle, self._states)
    def _call(self, function, deadline=None):
        if deadline is not None: deadline = _unsigned(deadline, 64)
        if not self._lock.acquire(False): raise RuntimeError("SNTP pool busy or reentrant")
        try:
            if not self._finalizer.alive: raise RuntimeError("SNTP pool closed")
            for state in self._states: state.failure = None
            result = _PoolResult()
            status = function(self._handle, C.byref(result)) if deadline is None else function(self._handle, deadline, C.byref(result))
            outcome = SntpPoolOutcome(_outcome(status, result.query),
                None if result.source == Z(-1).value else result.source, result.agreeing, result.received_ms,
                result.distance_q32, result.peer_deadline_ms, result.action, result.selection_error, bool(result.running))
            failure = next((s.failure for s in self._states if s.failure is not None), None)
            if failure is not None:
                self._stop(self._handle, C.byref(_PoolResult()))
                raise SntpCallbackError(failure, outcome) from failure
            if status and not result.query.error: raise SntpError(status, outcome)
            return outcome
        finally: self._lock.release()
    def start(self, deadline_ms): return self._call(self._start, deadline_ms)
    def poll(self, deadline_ms): return self._call(self._poll, deadline_ms)
    def stop(self): return self._call(self._stop)
    def close(self):
        if not self._lock.acquire(False): raise RuntimeError("SNTP pool busy or reentrant")
        try:
            if not self._finalizer.alive: return
            for state in self._states: state.failure = None
            self._finalizer()
            failure = next((s.failure for s in self._states if s.failure is not None), None)
            if failure is not None: raise SntpCallbackError(failure) from failure
        finally: self._lock.release()
    def __enter__(self): return self
    def __exit__(self, *_): self.close()
