"""Current C polling ABI over an application-owned nonblocking loopback socket.

Reuses the repository's verified ctypes ABI declarations. No capture/archive is created.
Any wait belongs to this harness; transport/clock callbacks never wait or unwind.
"""
import ctypes as C
from pathlib import Path
import select
import socket
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
for directory in (ROOT / "bindings/python", ROOT / "bindings/python/tests"):
    if str(directory) not in sys.path:
        sys.path.insert(0, str(directory))
import openiec61850 as iec
from test_polling import Clock, Drop, Event, Now, Read, Shutdown, Transport, UploadRecovery, Write


def upload(library_path, port, name, content, success, *, failure=None, final_ack=None,
           forward_final_ack=None, after_ack=False):
    assert failure in (None, "cancel", "timeout")
    assert failure is None or (success == after_ack and final_ack is not None)
    assert forward_final_ack is None or failure is not None
    assert not after_ack or forward_final_ack is not None
    library = iec.Library(library_path)
    native = library.native

    def function(name, arguments):
        result = getattr(native, "openiec61850_" + name)
        result.argtypes, result.restype = arguments, C.c_int32
        return result

    pointer = C.c_void_p
    start = function("ied_client_start_transport", [Transport, Clock, C.c_uint32, pointer, C.POINTER(pointer)])
    poll = function("ied_client_poll_event", [pointer, C.POINTER(Event)])
    begin = function("ied_client_begin_upload", [pointer, iec.Span, iec.Span, C.c_size_t, C.c_uint32])
    begin_delete = function("ied_client_begin_delete_file", [pointer, iec.Span, C.c_uint32])
    recovery = function("ied_client_upload_recovery", [pointer, C.POINTER(UploadRecovery)])
    destination = function("ied_client_upload_destination", [pointer, C.POINTER(iec.Span)])
    error = function("ied_client_error", [pointer, C.POINTER(iec.ClientError)])
    connection = socket.create_connection(("127.0.0.1", port), timeout=5)
    connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    connection.setblocking(False)
    started = time.monotonic()
    calls = 0
    drops = 0
    forced_clock = None
    fault_applied = False
    token = iec.Cancellation(library) if failure == "cancel" else None

    def receive(context, output, capacity):
        nonlocal calls
        calls += 1
        try:
            data = connection.recv(min(capacity, 64))
            if data:
                C.memmove(output, data, len(data))
            return len(data)
        except BlockingIOError:
            return -1
        except OSError:
            return -2

    def transmit(context, data, length):
        nonlocal calls
        calls += 1
        try:
            return connection.send(C.string_at(data, min(length, 64)))
        except BlockingIOError:
            return -1
        except OSError:
            return -2

    def shutdown(context):
        nonlocal calls
        calls += 1
        try:
            connection.shutdown(socket.SHUT_WR)
            return 0
        except OSError:
            return -2

    def destroy(context):
        nonlocal drops
        drops += 1
        connection.close()

    callbacks = (Read(receive), Write(transmit), Shutdown(shutdown), Drop(destroy))
    clock_callback = Now(lambda context: forced_clock if forced_clock is not None else int((time.monotonic() - started) * 1000) + 1)
    client = pointer()

    def apply_fault(deadline):
        nonlocal forced_clock, fault_applied
        if failure == "cancel":
            token.request()
        else:
            forced_clock = deadline + 1
        fault_applied = True

    def completed(operation):
        ack_forwarded = False
        while time.monotonic() - started < 20:
            if (operation == 6 and failure is not None and final_ack.is_set()
                    and not fault_applied and not ack_forwarded):
                # Only trigger after the peer actually committed and emitted its final ACK.
                if not after_ack:
                    apply_fault(initial.deadline_ms)
                if forward_final_ack is not None:
                    forward_final_ack()
                    ack_forwarded = True
                    readable, _, _ = select.select([connection], [], [], 2)
                    if not readable or connection.recv(1, socket.MSG_PEEK) != b"\x03":
                        raise AssertionError("Final ACK was not queued before polling the fault")
            event = Event()
            assert poll(client, C.byref(event)) == 0
            if event.kind == 2:
                assert event.operation == operation
                return event
            assert event.kind in (0, 1)
            if event.kind == 0:
                time.sleep(0.0005)
        raise TimeoutError("native peer operation did not complete")

    try:
        assert start(Transport(None, *callbacks), Clock(None, clock_callback), 12000, token.handle if token else None, C.byref(client)) == 0
        assert completed(1).status == 0
        remote, remote_storage = iec._span(name)
        source, source_storage = iec._span(content)
        assert begin(client, remote, source, 65536, 12000) == 0
        initial = UploadRecovery()
        assert recovery(client, C.byref(initial)) == 0
        assert initial.outcome == 1 and initial.destination_uncertain == 1
        event = completed(6)
        if after_ack:
            assert event.status == 0 and not fault_applied
            apply_fault(initial.deadline_ms)
            idle = Event()
            status = poll(client, C.byref(idle))
            if failure == "cancel":
                assert status == 8 and drops == 1
            else:
                assert status == 0 and idle.kind != 2 and drops == 0
        assert failure is None or fault_applied
        assert (event.status == 0) == success
        before_calls = calls
        before_error, after_error = iec.ClientError(), iec.ClientError()
        assert error(client, C.byref(before_error)) == 0
        if failure is not None and not after_ack:
            assert event.status == 8
            assert before_error.kind == (4 if failure == "cancel" else 5)
        result = UploadRecovery()
        for _ in range(3):
            assert recovery(client, C.byref(result)) == 0
            assert (result.invoke_id, result.deadline_ms) == (initial.invoke_id, initial.deadline_ms)
            assert result.invoke_id == event.invoke_id
            assert result.bytes_supplied == len(content) == result.total_bytes
            assert result.source_opened == 1 and result.source_close_queued == 1
            assert result.outcome == (2 if success else 3)
            assert result.destination_uncertain == (0 if success else 1)
            view = iec.Span()
            assert destination(client, C.byref(view)) == 0
            assert C.string_at(view.data, view.length) == name.encode("utf-8")
        assert error(client, C.byref(after_error)) == 0
        assert (before_error.kind, before_error.category, before_error.code) == (after_error.kind, after_error.category, after_error.code)
        assert calls == before_calls
        if not success:
            assert drops == 1
            assert poll(client, C.byref(Event())) != 0
            assert calls == before_calls
        elif failure is None:
            # Queue a separate request without polling it. The receipt must remain
            # available while the application starts reconciling the destination.
            assert begin_delete(client, remote, 12000) == 0
            retained = UploadRecovery()
            view = iec.Span()
            assert recovery(client, C.byref(retained)) == 0
            assert bytes(retained) == bytes(result)
            assert destination(client, C.byref(view)) == 0
            assert C.string_at(view.data, view.length) == name.encode("utf-8")
            assert calls == before_calls
        return result
    finally:
        if client.value:
            library.ied_client_destroy(client)
        else:
            connection.close()
        if token is not None:
            token.destroy()
        assert drops == 1, "transport ownership released exactly once"
