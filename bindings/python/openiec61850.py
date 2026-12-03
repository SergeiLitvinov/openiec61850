"""Experimental C application binding. Native library path is explicit; no downloads or fallback.
Context exit destroys the client without a network request. Use close() explicitly for release.
MMS values are complete BER bytes; access/cancellation failures never cause automatic retries.
"""
import ctypes as C
import os
import threading
import weakref
from contextlib import contextmanager

class Span(C.Structure):
    _fields_ = [("data", C.c_void_p), ("length", C.c_size_t)]

class SettingStatus(C.Structure):
    _fields_ = [("number_of_groups", C.c_uint32), ("active_group", C.c_uint32),
                ("edit_group", C.c_uint32), ("confirm_edit", C.c_uint8),
                ("last_activation", C.c_uint8 * 8), ("has_reservation", C.c_uint8),
                ("reservation_seconds", C.c_uint32)]

class ClientError(C.Structure):
    _fields_ = [("kind", C.c_uint32), ("category", C.c_uint32), ("code", C.c_int64),
                ("flags", C.c_uint32), ("additional_code", C.c_int64),
                ("modifier_position", C.c_uint32)]

class Error(RuntimeError):
    def __init__(self, status, detail=None):
        self.status, self.detail = status, detail
        super().__init__(f"IEC operation failed: status={status}, detail={detail}; no automatic retry")

def _span(value):
    if isinstance(value, str):
        value = value.encode("utf-8")
    value = bytes(value)
    buffer = C.create_string_buffer(value)
    return Span(C.cast(buffer, C.c_void_p), len(value)), buffer

class Library:
    """Keep this object alive through all handles; supports only this experimental ABI-1 surface."""
    def __init__(self, path):
        self.native = C.CDLL(os.path.abspath(os.fspath(path)))
        def declare(name, args, result=C.c_int32):
            fn = getattr(self.native, "openiec61850_" + name)
            fn.argtypes, fn.restype = args, result
            setattr(self, name, fn)
        P, U, Z = C.c_void_p, C.c_uint32, C.c_size_t
        declare("abi_version", [], U)
        if self.abi_version() != 1:
            raise RuntimeError("Unsupported native ABI")
        declare("ied_client_connect_unsecured_cancellable", [Span, U, P, C.POINTER(P)])
        declare("ied_client_destroy", [P], None)
        declare("ied_client_close", [P, U])
        declare("ied_client_read", [P, Span, Span, U])
        declare("ied_client_write", [P, Span, Span, Span, U])
        declare("ied_client_result", [P, P, Z, C.POINTER(Z)])
        declare("ied_client_error", [P, C.POINTER(ClientError)])
        declare("ied_client_download", [P, Span, Z, U])
        declare("ied_client_upload", [P, Span, Span, U])
        declare("ied_client_delete_file", [P, Span, U])
        declare("ied_client_setting_group_read", [P, Span, C.c_uint8, U, C.POINTER(SettingStatus)])
        declare("ied_client_setting_group_command", [P, Span, U, U, U])
        declare("cancellation_create", [C.POINTER(P)])
        declare("cancellation_request", [P])
        declare("cancellation_destroy", [P], None)

class Cancellation:
    """Request is safe from another thread; do not destroy until requesting threads finish."""
    def __init__(self, library):
        self.library, self.handle = library, C.c_void_p()
        status = library.cancellation_create(C.byref(self.handle))
        if status: raise Error(status)
        self._release = weakref.finalize(self, library.cancellation_destroy, self.handle)
        self._lock = threading.Lock()
        self._users = 0
    @contextmanager
    def _borrow(self):
        with self._lock:
            if not self.handle: raise RuntimeError("Token destroyed")
            self._users += 1
            value = self.handle
        try: yield value
        finally:
            with self._lock: self._users -= 1
    def request(self):
        with self._lock:
            if not self.handle: raise RuntimeError("Token destroyed")
            status = self.library.cancellation_request(self.handle)
            if status: raise Error(status)
    def destroy(self):
        with self._lock:
            if self._users: raise RuntimeError("Token in use by connection")
            if self.handle:
                self._release()
                self.handle = C.c_void_p()
    def __enter__(self): return self
    def __exit__(self, *_): self.destroy()

class Client:
    """Explicit unsecured numeric-address connection. Other threads cancel using a separate token.
    Calls fail locally when a handle is busy; no implicit concurrency, workers or callback reentry.
    """
    def __init__(self, library, address, timeout_ms=5000, cancellation=None):
        self.library, self.handle, self._lock = library, C.c_void_p(), threading.Lock()
        address, keep = _span(address)
        if cancellation is not None and cancellation.library is not library:
            raise ValueError("Token belongs to another loaded library")
        if cancellation is None:
            status = library.ied_client_connect_unsecured_cancellable(address, timeout_ms, None, C.byref(self.handle))
        else:
            with cancellation._borrow() as token:
                status = library.ied_client_connect_unsecured_cancellable(address, timeout_ms, token, C.byref(self.handle))
        if status: raise Error(status)
        self._release = weakref.finalize(self, library.ied_client_destroy, self.handle)
    @contextmanager
    def _exclusive(self):
        if not self._lock.acquire(blocking=False): raise RuntimeError("Client busy or reentrant call")
        try:
            if not self.handle: raise RuntimeError("Client destroyed")
            yield
        finally: self._lock.release()
    def _check(self, status):
        if status:
            detail = ClientError()
            self.library.ied_client_error(self.handle, C.byref(detail))
            raise Error(status, {name: getattr(detail, name) for name, _ in detail._fields_})
    def _result(self, maximum):
        size = C.c_size_t()
        status = self.library.ied_client_result(self.handle, None, 0, C.byref(size))
        if status not in (0, 5): self._check(status)
        if size.value > maximum: raise RuntimeError("Result exceeds binding bound")
        data = (C.c_uint8 * size.value)()
        self._check(self.library.ied_client_result(self.handle, data, size.value, C.byref(size)))
        if size.value != len(data): raise RuntimeError("Retained result length changed during copy")
        return bytes(data)
    def read(self, reference, fc, timeout_ms=5000):
        name, a = _span(reference); constraint, b = _span(fc)
        with self._exclusive():
            self._check(self.library.ied_client_read(self.handle, name, constraint, timeout_ms))
            return self._result(65000)
    def write(self, reference, fc, encoded, timeout_ms=5000):
        name, a = _span(reference); constraint, b = _span(fc); value, c = _span(encoded)
        with self._exclusive():
            self._check(self.library.ied_client_write(self.handle, name, constraint, value, timeout_ms))
    def download(self, name, maximum_bytes=16*1024*1024, timeout_ms=5000):
        name, keep = _span(name)
        with self._exclusive():
            if not 1 <= maximum_bytes <= 16*1024*1024: raise Error(1)
            self._check(self.library.ied_client_download(self.handle, name, maximum_bytes, timeout_ms))
            return self._result(maximum_bytes)
    def upload(self, name, content, timeout_ms=5000):
        name, a = _span(name); content, b = _span(content)
        with self._exclusive():
            self._check(self.library.ied_client_upload(self.handle, name, content, timeout_ms))
    def delete_file(self, name, timeout_ms=5000):
        name, keep = _span(name)
        with self._exclusive():
            self._check(self.library.ied_client_delete_file(self.handle, name, timeout_ms))
    def settings(self, name, reservation=False, timeout_ms=5000):
        name, keep = _span(name); result = SettingStatus()
        with self._exclusive():
            self._check(self.library.ied_client_setting_group_read(self.handle, name, int(reservation), timeout_ms, C.byref(result)))
            return result
    def setting_command(self, name, action, group=0, timeout_ms=5000):
        name, keep = _span(name)
        with self._exclusive():
            self._check(self.library.ied_client_setting_group_command(self.handle, name, action, group, timeout_ms))
    def close(self, timeout_ms=5000):
        with self._exclusive():
            self._check(self.library.ied_client_close(self.handle, timeout_ms))
    def destroy(self):
        if not self._lock.acquire(blocking=False): raise RuntimeError("Cannot destroy busy client")
        try:
            if self.handle:
                self._release()
                self.handle = C.c_void_p()
        finally: self._lock.release()
    def __enter__(self): return self
    def __exit__(self, *_): self.destroy()
