"""Actual C IED client/server over an application-owned in-memory stream.
No sockets, background threads, sleeps or hardware clock. Deliberately fragmented I/O.
Run with a freshly built OPENIEC61850_LIBRARY and bindings/python on PYTHONPATH.
"""
import ctypes as C
import os
from pathlib import Path
import unittest
import openiec61850 as iec
from test_native import ModelInput, Callbacks, Accept, Authorize, RcbAddress

P, Z, U = C.c_void_p, C.c_size_t, C.c_uint32
Read = C.CFUNCTYPE(C.c_ssize_t, P, P, Z)
Write = C.CFUNCTYPE(C.c_ssize_t, P, P, Z)
Shutdown = C.CFUNCTYPE(C.c_int32, P)
Drop = C.CFUNCTYPE(None, P)
Now = C.CFUNCTYPE(C.c_uint64, P)
Report = C.CFUNCTYPE(None, P, P, Z)

class Transport(C.Structure):
    _fields_ = [("context", P), ("receive", Read), ("transmit", Write),
                ("shutdown", Shutdown), ("destroy", Drop)]
ListenerAccept = C.CFUNCTYPE(C.c_int32, P, C.POINTER(Transport))
class Listener(C.Structure):
    _fields_ = [("context", P), ("accept", ListenerAccept), ("destroy", Drop)]
class Clock(C.Structure):
    _fields_ = [("context", P), ("now_ms", Now)]
class Event(C.Structure):
    _fields_ = [("kind", U), ("operation", U), ("invoke_id", U), ("status", C.c_int32)]
class UploadRecovery(C.Structure):
    _fields_ = [("invoke_id", U), ("outcome", U), ("deadline_ms", C.c_uint64),
                ("bytes_supplied", C.c_uint64), ("total_bytes", C.c_uint64),
                ("source_opened", C.c_uint8), ("source_close_queued", C.c_uint8),
                ("destination_uncertain", C.c_uint8), ("reserved", C.c_uint8)]
class DirectoryLimits(C.Structure):
    _fields_ = [("maximum_pages", Z), ("maximum_entries", Z), ("maximum_name_bytes", Z)]
class DirectoryEntry(C.Structure):
    _fields_ = [("components", Z), ("size", U), ("has_last_modified", C.c_uint8), ("last_modified_length", Z)]
class LogRecovery(C.Structure):
    _fields_ = [("initial_invoke_id", U), ("invoke_id", U), ("outcome", U), ("reserved", U),
                ("deadline_ms", C.c_uint64), ("requested_pages", C.c_uint64),
                ("accepted_pages", C.c_uint64), ("accepted_entries", C.c_uint64),
                ("accepted_bytes", C.c_uint64)]
class LogLimits(C.Structure):
    _fields_ = [("pages", Z), ("entries", Z), ("bytes", Z)]
class LogEntry(C.Structure):
    _fields_ = [("entry_id", iec.Span), ("time", iec.Span), ("originating_application", iec.Span),
                ("event_scope", U), ("event_domain", iec.Span), ("event_name", iec.Span),
                ("event_state", C.c_int64), ("has_annotation", C.c_uint8),
                ("annotation", iec.Span), ("variable_count", Z)]
class LogVariable(C.Structure):
    _fields_ = [("tag", iec.Span), ("value", iec.Span)]
class DiscoveryLimits(C.Structure):
    _fields_ = [("pages", Z), ("domains", Z), ("variables", Z), ("type_nodes", Z), ("identifier_bytes", Z), ("type_bytes", Z)]
class DiscoveredVariable(C.Structure):
    _fields_ = [("name", iec.Span), ("type_description", iec.Span), ("deletable", C.c_uint8)]
class BrcbSnapshotLimits(C.Structure):
    _fields_ = [("members",Z),("max_segments",Z),("max_bytes",Z),("max_recoveries",Z)]
class ReportMetadata(C.Structure):
    _fields_ = [("flags",U),("sequence",C.c_uint16),("timestamp",C.c_uint8*6),("entry_id",C.c_uint8*8),("configuration_revision",U),("overflow",C.c_uint8),("included",Z),("needs_recovery",C.c_uint8)]
class BrcbSubscriptionConfig(C.Structure):
    _fields_ = [("data_set", iec.Span), ("report_id", iec.Span),
                ("optional_fields", C.c_uint8 * 2), ("trigger_options", C.c_uint8),
                ("buffer_time_ms", U), ("integrity_period_ms", U), ("reserve", C.c_uint8),
                ("reservation_seconds", C.c_int16), ("resume", C.c_uint8), ("entry_id", C.c_uint8 * 8)]
DiscoveryCallback = C.CFUNCTYPE(C.c_uint8, P, U, iec.Span, iec.Span, iec.Span, C.c_uint8)
class FileService(C.Structure):
    _fields_ = [("handles", Z), ("handles_per_association", Z), ("snapshot_bytes", Z),
                ("file_bytes", Z), ("chunk_bytes", Z), ("directory_entries", Z)]

class ControlCommand(C.Structure):
    _fields_ = [("value",iec.Span),("origin_category",C.c_uint8),("origin_identifier",iec.Span),("timestamp",C.c_uint8*8),("test",C.c_uint8),("synchrocheck",C.c_uint8),("interlock",C.c_uint8)]
class ControlOutcome(C.Structure):
    _fields_ = [("kind",U),("error",C.c_int64),("additional_cause",C.c_int64)]
class ControlPolicy(C.Structure):
    _fields_ = [("model",C.c_uint8),("selection_timeout",C.c_uint64),("max_value_octets",Z),("max_origin_octets",Z),("cancel_scheduled_on_disconnect",C.c_uint8)]
class StaticControl(C.Structure):
    _fields_ = [("domain",iec.Span),("item",iec.Span),("policy",ControlPolicy)]
class ActuationRequest(C.Structure):
    _fields_ = [("association",C.c_uint64),("value",iec.Span),("origin",iec.Span),("origin_category",C.c_uint8),("control_number",C.c_uint8),("test",C.c_uint8),("interlock",C.c_uint8),("synchrocheck",C.c_uint8)]
Actuate = C.CFUNCTYPE(C.c_uint16,P,C.POINTER(ActuationRequest))
class Actuation(C.Structure):
    _fields_ = [("callback",Actuate),("context",P)]

class PollingTests(unittest.TestCase):
    def setUp(self):
        self.lib = iec.Library(os.environ["OPENIEC61850_LIBRARY"])
        self.native = self.lib.native
        def declare(name, args, result=C.c_int32):
            fn = getattr(self.native, "openiec61850_" + name)
            fn.argtypes, fn.restype = args, result
            return fn
        self.create = declare("ied_server_create_transport",
            [ModelInput, Listener, Clock, U, Callbacks, C.POINTER(P)])
        self.start = declare("ied_client_start_transport", [Transport, Clock, U, P, C.POINTER(P)])
        self.poll = declare("ied_client_poll_event", [P, C.POINTER(Event)])
        self.server_poll = declare("ied_server_poll", [P, C.POINTER(U)])
        self.set_utc = declare("ied_server_set_utc", [P, iec.Span])
        self.read = declare("ied_client_begin_read", [P, iec.Span, iec.Span, U])
        self.write = declare("ied_client_begin_write", [P, iec.Span, iec.Span, iec.Span, U])
        self.urcb_write = declare("ied_client_begin_urcb_write", [P, RcbAddress, iec.Span, iec.Span, U])
        self.urcb_read = declare("ied_client_begin_urcb_read", [P, RcbAddress, iec.Span, U])
        self.brcb_write = declare("ied_client_begin_brcb_write", [P, RcbAddress, iec.Span, iec.Span, U])
        self.brcb_read = declare("ied_client_begin_brcb_read", [P, RcbAddress, iec.Span, U])
        self.brcb_subscription = declare("ied_client_begin_brcb_subscription", [P, RcbAddress, BrcbSubscriptionConfig, U])
        self.control_begin = declare("ied_client_begin_control_step", [P,U,ControlCommand,iec.Span,U])
        self.control_reconcile = declare("ied_client_control_reconcile", [P,U])
        self.control_result = declare("ied_client_control_result", [P,C.POINTER(ControlOutcome)])
        self.control_finish = declare("ied_client_control_step", [P,U,ControlCommand,iec.Span,U,C.POINTER(ControlOutcome)])
        self.static_controls = declare("ied_server_apply_static_controls", [P,C.POINTER(StaticControl),Z,C.POINTER(Actuation),Z])
        self.complete_control = declare("ied_server_complete_control", [P,iec.Span,C.c_uint64,C.c_uint8,C.c_uint8,C.c_uint16])
        self.old_control_open = declare("ied_client_control_open", [P, iec.Span, U])
        self.control_open = declare("ied_client_begin_control_open", [P, iec.Span, U])
        self.restore_brcb_baseline = declare("ied_client_restore_brcb_report_baseline", [P,P,iec.Span,BrcbSnapshotLimits])
        self.next_brcb_report = declare("ied_client_begin_brcb_next_report", [P,U])
        self.take_brcb_report = declare("ied_client_take_brcb_report", [P,C.POINTER(P),C.POINTER(C.c_uint8)])
        self.brcb_snapshot = declare("ied_client_begin_brcb_snapshot", [P,iec.Span,BrcbSnapshotLimits,U])
        self.take_brcb_snapshot = declare("ied_client_take_brcb_snapshot", [P,C.POINTER(P)])
        self.snapshot_metadata = declare("report_monitor_metadata", [P,C.POINTER(ReportMetadata)])
        self.snapshot_destroy = declare("report_monitor_destroy", [P],None)
        self.brcb_release = declare("ied_client_begin_brcb_release", [P, U])
        self.sg_read = declare("ied_client_begin_setting_group_read", [P, iec.Span, C.c_uint8, U])
        self.sg_command = declare("ied_client_begin_setting_group_command", [P, iec.Span, U, U, U])
        self.sg_result = declare("ied_client_setting_group_result", [P, C.POINTER(iec.SettingStatus)])
        self.download = declare("ied_client_begin_download", [P, iec.Span, Z, Z, U])
        self.upload = declare("ied_client_begin_upload", [P, iec.Span, iec.Span, Z, U])
        self.upload_recovery = declare("ied_client_upload_recovery", [P, C.POINTER(UploadRecovery)])
        self.upload_destination = declare("ied_client_upload_destination", [P, C.POINTER(iec.Span)])
        self.delete_file = declare("ied_client_begin_delete_file", [P, iec.Span, U])
        self.rename_file = declare("ied_client_begin_rename_file", [P, iec.Span, iec.Span, U])
        self.directory = declare("ied_client_begin_file_directory", [P, iec.Span, DirectoryLimits, U])
        self.directory_count = declare("ied_client_directory_count", [P, C.POINTER(Z)])
        self.directory_entry = declare("ied_client_directory_entry", [P, Z, C.POINTER(DirectoryEntry)])
        self.directory_component = declare("ied_client_directory_component", [P, Z, Z, P, Z, C.POINTER(Z)])
        self.directory_modified = declare("ied_client_directory_last_modified", [P, Z, P, Z, C.POINTER(Z)])
        self.log_recovery = declare("ied_client_log_recovery", [P, C.POINTER(LogRecovery)])
        self.log_by_time = declare("ied_client_begin_log_by_time", [P, iec.Span, iec.Span, iec.Span, LogLimits, U])
        self.log_after = declare("ied_client_begin_log_after", [P, iec.Span, iec.Span, iec.Span, LogLimits, U])
        self.take_log = declare("ied_client_take_log", [P, C.POINTER(P)])
        self.old_log = declare("ied_client_log_by_time", [P, iec.Span, iec.Span, iec.Span, LogLimits, U, C.POINTER(P)])
        self.log_count = declare("log_count", [P, C.POINTER(Z)])
        self.log_entry = declare("log_entry", [P, Z, C.POINTER(LogEntry)])
        self.log_variable = declare("log_variable", [P, Z, Z, C.POINTER(LogVariable)])
        self.log_destroy = declare("log_destroy", [P], None)
        self.begin_discovery = declare("ied_client_begin_discovery", [P, DiscoveryLimits, U])
        self.take_discovery = declare("ied_client_take_discovery", [P, C.POINTER(P)])
        self.discovery_count = declare("discovery_domain_count", [P, C.POINTER(Z)])
        self.discovery_name = declare("discovery_domain_name", [P, Z, C.POINTER(iec.Span)])
        self.discovery_variables = declare("discovery_variable_count", [P, Z, C.POINTER(Z)])
        self.discovery_variable = declare("discovery_variable", [P, Z, Z, C.POINTER(DiscoveredVariable)])
        self.discovery_destroy = declare("discovery_destroy", [P], None)
        self.old_discovery = declare("ied_client_discover", [P, DiscoveryCallback, P, U])
        self.update = declare("ied_server_update", [P, iec.Span, iec.Span, iec.Span])
        self.old_download = declare("ied_client_download", [P, iec.Span, Z, U])
        self.old_upload = declare("ied_client_upload", [P, iec.Span, iec.Span, U])
        self.old_delete = declare("ied_client_delete_file", [P, iec.Span, U])
        self.create_files = declare("memory_files_create", [Z, Z, C.POINTER(P)])
        self.put_file = declare("memory_files_put", [P, iec.Span, iec.Span])
        self.attach_files = declare("ied_server_attach_files", [P, P])
        self.static_files = declare("ied_server_apply_static_file_service", [P, FileService, P, Z])
        self.destroy_files = declare("memory_files_destroy", [P], None)
        self.old_sg_read = declare("ied_client_setting_group_read", [P, iec.Span, C.c_uint8, U, C.POINTER(iec.SettingStatus)])
        self.old_sg_command = declare("ied_client_setting_group_command", [P, iec.Span, U, U, U])
        self.close = declare("ied_client_begin_close", [P, U])
        self.result = declare("ied_client_result", [P, P, Z, C.POINTER(Z)])
        self.error = declare("ied_client_error", [P, C.POINTER(iec.ClientError)])
        self.reports = declare("ied_client_reports", [P, Report, P])
        self.old_poll = declare("ied_client_poll", [P])
        self.old_poll = declare("ied_client_poll", [P])
        self.old_read = declare("ied_client_read", [P, iec.Span, iec.Span, U])
        self.client_destroy = declare("ied_client_destroy", [P], None)
        self.server_destroy = declare("ied_server_destroy", [P], None)
        self.token_create = declare("cancellation_create", [C.POINTER(P)])
        self.token_cancel = declare("cancellation_request", [P])
        self.token_destroy = declare("cancellation_destroy", [P], None)
        self.rx = {1: bytearray(), 2: bytearray()}
        self.eof = {1: False, 2: False}
        self.dropped = {1: 0, 2: 0, 3: 0}
        self.calls = self.accept_calls = 0
        self.now = 10
        self.available = True
        self.accept_code = 1
        self.broken_table = False
        self.bad_read = False
        self.bad_write = False
        self.block = False
        self.allowed = True
        self.service_allowed = True
        self.peers = []
        self.received_reports = []
        self.client, self.server, self.token = P(), P(), P()
        self.addCleanup(self.cleanup)
        def read(context, out, capacity):
            self.calls += 1
            if context == 1 and self.drive_server_on_read:
                event = U()
                self.blocking_server_status.append(self.server_poll(self.server,C.byref(event)))
            if self.bad_read and context == 1:
                return capacity + 1
            if self.block:
                return -1
            count = min(13, capacity, len(self.rx[context]))
            if count:
                C.memmove(out, bytes(self.rx[context][:count]), count)
                del self.rx[context][:count]
                return count
            return 0 if self.eof[context] else -1
        def write(context, data, length):
            self.calls += 1
            if self.bad_write and context == 1:
                return length + 1
            if self.block:
                return -1
            count = min(17, length)
            self.rx[3-context].extend(C.string_at(data, count))
            return count
        def shutdown(context):
            self.calls += 1
            self.eof[3-context] = True
            return 0
        def drop(context):
            self.dropped[context] += 1
            if context in (1, 2):
                self.eof[3-context] = True
        self.cb_read, self.cb_write = Read(read), Write(write)
        self.cb_shutdown, self.cb_drop = Shutdown(shutdown), Drop(drop)
        self.drive_server_on_read = False
        self.blocking_server_status = []
        self.clock_calls = 0
        def clock_now(_):
            self.clock_calls += 1
            return self.now
        self.cb_now = Now(clock_now)
        def accept(_, out):
            self.accept_calls += 1
            if not self.available:
                return 0
            if self.accept_code != 1:
                return self.accept_code
            self.available = False
            out[0] = self.transport(2)
            if self.broken_table:
                out[0].receive = Read()
            return 1
        self.cb_accept = ListenerAccept(accept)
        def policy(_, peer, length):
            self.peers.append(C.string_at(peer, length))
            return int(self.allowed)
        self.cb_policy, self.cb_authorize = Accept(policy), Authorize(lambda *_: int(self.service_allowed))
        self.cb_report = Report(lambda _, data, size: self.received_reports.append(C.string_at(data, size)))
        self.listener = Listener(3, self.cb_accept, self.cb_drop)
        self.clock = Clock(None, self.cb_now)
        self.policy = Callbacks(None, self.cb_policy, self.cb_authorize)
        root = Path(__file__).resolve().parents[3]
        xml = (root/"crates/openiec61850-scl/tests/fixtures/v1/ed2_1.cid").read_bytes()
        xml = xml.replace(b'</DOType>', b'<DA name="setting" bType="BOOLEAN" fc="CF"><Val>false</Val></DA></DOType>')
        xml = xml.replace(b'</LN0>', b'<ReportControl name="buffered" datSet="events" confRev="1" buffered="true" indexed="true"><TrgOps dchg="true" gi="true"/><OptFields seqNum="true" reasonCode="true"/><RptEnabled max="1"/></ReportControl></LN0>')
        xml = xml.replace(b'<DataSet name=', b'<SettingControl numOfSGs="2" actSG="2"/><DataSet name=')
        xml = xml.replace(b'<DO name="Mod" type="sps"/>', b'<DO name="Mod" type="sps"/><DO name="Setting" type="setting"/>')
        xml = xml.replace(b'</DataTypeTemplates>', b'<DOType id="setting" cdc="ING"><DA name="setVal" bType="INT32" fc="SG"><Val sGroup="1">11</Val><Val sGroup="2">22</Val></DA></DOType></DataTypeTemplates>')
        self.model_xml = xml
        xml, a = iec._span(xml)
        kind, b = iec._span("cid")
        ied, c = iec._span("TestIED")
        ap, d = iec._span("AP1")
        self.input_storage = (a, b, c, d)
        self.model = ModelInput(xml, kind, 21, ied, ap)

    def cleanup(self):
        self.client_destroy(self.client)
        self.server_destroy(self.server)
        self.token_destroy(self.token)
        self.assertTrue(all(count <= 1 for count in self.dropped.values()), self.dropped)

    def transport(self, context):
        return Transport(context, self.cb_read, self.cb_write, self.cb_shutdown, self.cb_drop)

    def create_pair(self, timeout=5000, token=False, files=False, directory_page=0, control_mode=None):
        self.assertEqual(self.create(self.model, self.listener, self.clock, 2,
                                     self.policy, C.byref(self.server)), 0)
        if control_mode is not None:
            domain, a = iec._span("TestIEDLD0")
            item, b = iec._span("LLN0$CO$Switch")
            row = StaticControl(domain,item,ControlPolicy(control_mode,5000,1024,64,1))
            self.actuations = []
            self.actuation_status = 0
            def actuate(_, pointer):
                r = pointer.contents
                self.actuations.append((r.association,r.control_number,C.string_at(r.value.data,r.value.length),C.string_at(r.origin.data,r.origin.length)))
                return self.actuation_status
            self.cb_actuate = Actuate(actuate)
            actuation = Actuation(self.cb_actuate,None)
            self.assertEqual(self.static_controls(self.server,C.byref(row),1,C.byref(actuation),4096),0)
        if files:
            store = P()
            self.assertEqual(self.create_files(8, 1024 * 1024, C.byref(store)), 0)
            self.file_data = b"bounded polling file\x00\xff" * 80
            try:
                for filename, content in (("seed.bin", self.file_data), ("empty.bin", b"")):
                    name, a = iec._span(filename)
                    data, b = iec._span(content)
                    self.assertEqual(self.put_file(store, name, data), 0)
                if directory_page:
                    self.assertEqual(self.static_files(self.server, FileService(64, 4,
                        1024 * 1024, 1024 * 1024, 512, directory_page), store, 1024 * 1024), 0)
                else:
                    self.assertEqual(self.attach_files(self.server, store), 0)
            finally:
                self.destroy_files(store)
        if token:
            self.assertEqual(self.token_create(C.byref(self.token)), 0)
        self.assertEqual(self.start(self.transport(1), self.clock, timeout,
                                   self.token, C.byref(self.client)), 0)
        self.assertEqual((self.calls, self.accept_calls), (0, 0))

    def turn(self, server=True):
        if server:
            event = U()
            self.assertEqual(self.server_poll(self.server, C.byref(event)), 0)
        event = Event()
        self.assertEqual(self.poll(self.client, C.byref(event)), 0)
        self.now += 1
        return event

    def complete(self, operation, status=0):
        for _ in range(2000):
            event = self.turn()
            if event.kind == 2:
                self.assertEqual((event.operation, event.status), (operation, status))
                return event
        self.fail("bounded polling did not complete")

    def begin_read(self, name="TestIEDLD0/LLN0.Mod.stVal", timeout=5000):
        name, a = iec._span(name)
        fc, b = iec._span("ST")
        return self.read(self.client, name, fc, timeout)

    def rcb(self, buffered=False):
        domain, a = iec._span("TestIEDLD0")
        ln, b = iec._span("LLN0")
        name, c = iec._span("buffered01" if buffered else "report01")
        return RcbAddress(domain, ln, name, int(buffered)), (a, b, c)

    def buffered_read(self, field, timeout=5000):
        rcb, buffers = self.rcb(True)
        attribute, a = iec._span(field)
        return self.brcb_read(self.client, rcb, attribute, timeout)

    def buffered_write(self, field, value, timeout=5000):
        rcb, buffers = self.rcb(True)
        attribute, a = iec._span(field)
        value, b = iec._span(value)
        return self.brcb_write(self.client, rcb, attribute, value, timeout)

    def copied_result(self):
        out, length = (C.c_uint8 * 256)(), Z()
        calls = self.calls
        self.assertEqual(self.result(self.client, out, len(out), C.byref(length)), 0)
        self.assertEqual(self.calls, calls)
        return bytes(out[:length.value])

    def setting_read(self, reservation=0, timeout=5000):
        name, storage = iec._span("TestIEDLD0/LLN0.SGCB")
        return self.sg_read(self.client, name, reservation, timeout)

    def begin_download(self, filename="seed.bin", maximum=4096, chunks=100, timeout=5000):
        name, storage = iec._span(filename)
        return self.download(self.client, name, maximum, chunks, timeout)

    def begin_upload(self, filename="new.bin", content=b"abc", chunks=100, timeout=5000):
        name, a = iec._span(filename)
        data, b = iec._span(content)
        return self.upload(self.client, name, data, chunks, timeout)

    def begin_delete(self, filename="seed.bin", timeout=5000):
        name, storage = iec._span(filename)
        return self.delete_file(self.client, name, timeout)

    def begin_rename(self, source="seed.bin", destination="renamed.bin", timeout=5000):
        source, a = iec._span(source)
        destination, b = iec._span(destination)
        return self.rename_file(self.client, source, destination, timeout)

    def begin_directory(self, path="", pages=100, entries=100, name_bytes=4096, timeout=5000):
        path, storage = iec._span(path)
        return self.directory(self.client, path, DirectoryLimits(pages, entries, name_bytes), timeout)

    def test_directory_multiple_pages_retained_metadata_and_copy_retries_without_io(self):
        self.create_pair(files=True, directory_page=1)
        self.complete(1)
        calls = self.calls
        self.assertEqual(self.begin_directory(pages=2, entries=2, name_bytes=17), 0)
        self.assertEqual(self.calls, calls)
        self.assertEqual(self.begin_read(), 6)
        self.assertEqual(self.begin_download(), 6)
        self.assertEqual(self.begin_delete(), 6)
        count = Z(99)
        self.assertEqual(self.directory_count(self.client, C.byref(count)), 6)
        self.assertEqual(count.value, 99)
        event = self.complete(9)
        self.assertGreater(event.invoke_id, 0)
        calls = self.calls
        self.assertEqual(self.directory_count(self.client, C.byref(count)), 0)
        self.assertEqual(count.value, 2)
        self.assertEqual(self.copied_result(), b"")
        for index, (name, size) in enumerate(((b"empty.bin", 0), (b"seed.bin", len(self.file_data)))):
            row = DirectoryEntry()
            self.assertEqual(self.directory_entry(self.client, index, C.byref(row)), 0)
            self.assertEqual((row.components, row.size, row.has_last_modified, row.last_modified_length), (1, size, 0, 0))
            required = Z(99)
            self.assertEqual(self.directory_component(self.client, index, 0, None, 0, C.byref(required)), 5)
            self.assertEqual(required.value, len(name))
            buffer = (C.c_uint8 * len(name))()
            self.assertEqual(self.directory_component(self.client, index, 0, buffer, len(buffer), C.byref(required)), 0)
            self.assertEqual(bytes(buffer), name)
            self.assertEqual(self.directory_modified(self.client, index, None, 0, C.byref(required)), 0)
            self.assertEqual(required.value, 0)
        self.assertEqual(self.calls, calls)
        self.assertNotEqual(self.turn().kind, 2)
        self.assertEqual(self.begin_directory("missing-prefix"), 0)
        self.assertEqual(self.directory_count(self.client, C.byref(count)), 6)
        self.complete(9)
        self.assertEqual(self.directory_count(self.client, C.byref(count)), 0)
        self.assertEqual(count.value, 0)
        self.assertEqual(self.begin_read(), 0)
        self.complete(2)
        self.assertEqual(self.directory_count(self.client, C.byref(count)), 6)

    def test_disabled_file_profile_rejects_open_delete_rename_without_dropping_connection(self):
        self.create_pair()
        self.complete(1)
        for begin, operation in ((self.begin_download, 5), (self.begin_delete, 7), (self.begin_rename, 8)):
            self.assertEqual(begin(), 0)
            self.complete(operation, 7)
            error = iec.ClientError()
            self.assertEqual(self.error(self.client, C.byref(error)), 0)
            self.assertEqual((error.kind, error.category, error.code), (3, 1, 1))
            self.assertEqual(self.dropped[1], 0)
            self.assertEqual(self.begin_read(), 0)
            self.complete(2)
    def test_directory_invalid_arguments_and_aggregate_limits_preserve_connection(self):
        self.create_pair(files=True, directory_page=1)
        self.complete(1)
        calls = self.calls
        for path, pages, entries, names, timeout in (("../bad", 1, 1, 100, 100),
                ("", 0, 1, 100, 100), ("", 65537, 1, 100, 100),
                ("", 1, 0, 100, 100), ("", 1, 65537, 100, 100),
                ("", 1, 1, 0, 100), ("", 1, 1, 16 * 1024 * 1024 + 1, 100),
                ("", 1, 1, 100, 0)):
            self.assertEqual(self.begin_directory(path, pages, entries, names, timeout), 1)
        self.assertEqual(self.calls, calls)
        for limits in ((1, 100, 4096), (100, 1, 4096), (100, 100, 8)):
            self.assertEqual(self.begin_directory(pages=limits[0], entries=limits[1], name_bytes=limits[2]), 0)
            self.complete(9, 8)
            count = Z(99)
            self.assertEqual(self.directory_count(self.client, C.byref(count)), 6)
            self.assertEqual(count.value, 99)
            self.assertEqual(self.dropped[1], 0)
        self.assertEqual(self.begin_directory(), 0)
        self.complete(9)

    def test_directory_result_rejects_indices_alignment_null_and_overlap_without_io(self):
        self.create_pair(files=True)
        self.complete(1)
        self.assertEqual(self.begin_directory(), 0)
        self.complete(9)
        calls = self.calls
        row = DirectoryEntry(99, 99, 99, 99)
        before = bytes(row)
        self.assertEqual(self.directory_entry(self.client, 2, C.byref(row)), 1)
        self.assertEqual(bytes(row), before)
        self.assertEqual(self.directory_entry(self.client, 0, None), 1)
        raw = (C.c_uint8 * (C.sizeof(row) + 1))()
        self.assertEqual(self.directory_entry(self.client, 0, C.cast(C.byref(raw, 1), C.POINTER(DirectoryEntry))), 1)
        self.assertEqual(self.directory_entry(self.client, 0, C.cast(self.client, C.POINTER(DirectoryEntry))), 1)
        self.assertEqual(self.directory_count(self.client, None), 1)
        self.assertEqual(self.directory_count(self.client, C.cast(self.client, C.POINTER(Z))), 1)
        required = Z(99)
        self.assertEqual(self.directory_component(self.client, 2, 0, None, 0, C.byref(required)), 1)
        self.assertEqual(self.directory_component(self.client, 0, 1, None, 0, C.byref(required)), 1)
        self.assertEqual(required.value, 99)
        self.assertEqual(self.directory_component(self.client, 0, 0, None, 1, C.byref(required)), 1)
        buffer = (C.c_uint8 * 32)(*([0xcc] * 32))
        self.assertEqual(self.directory_component(self.client, 0, 0, buffer, 2, C.byref(required)), 5)
        self.assertEqual(bytes(buffer), b"\xcc" * 32)
        self.assertEqual(self.directory_component(self.client, 0, 0, buffer, 32, C.cast(buffer, C.POINTER(Z))), 1)
        self.assertEqual(self.directory_modified(self.client, 2, None, 0, C.byref(required)), 1)
        self.assertEqual(self.calls, calls)

    def test_directory_peer_rejection_preserves_association(self):
        self.create_pair(files=True)
        self.complete(1)
        self.service_allowed = False
        self.assertEqual(self.begin_directory(), 0)
        self.complete(9, 7)
        count = Z(99)
        self.assertEqual(self.directory_count(self.client, C.byref(count)), 6)
        self.assertEqual(count.value, 99)
        self.service_allowed = True
        self.assertEqual(self.begin_read(), 0)
        self.complete(2)

    def test_directory_disabled_server_profile_rejects_and_preserves_connection(self):
        self.create_pair()
        self.complete(1)
        self.assertEqual(self.begin_directory(), 0)
        event = self.complete(9, 7)
        self.assertGreater(event.invoke_id, 0)
        error = iec.ClientError()
        self.assertEqual(self.error(self.client, C.byref(error)), 0)
        self.assertEqual((error.kind, error.category, error.code), (3, 1, 1))
        self.assertEqual(self.dropped[1], 0)
        self.assertEqual(self.begin_read(), 0)
        self.complete(2)

    def test_disabled_obtain_file_preserves_association_on_refusal(self):
        self.create_pair()
        self.complete(1)
        self.assertEqual(self.begin_upload(), 0)
        self.complete(6, 7)
        error = iec.ClientError()
        self.assertEqual(self.error(self.client, C.byref(error)), 0)
        self.assertEqual((error.kind, error.category, error.code), (3, 1, 1))
        self.assertEqual(self.dropped[1], 0)
        self.assertEqual(self.begin_read(), 0)
        self.complete(2)

    def test_directory_cancel_drops_transport_and_publishes_no_rows(self):
        self.create_pair(token=True, files=True)
        self.complete(1)
        self.assertEqual(self.begin_directory(), 0)
        self.assertEqual(self.token_cancel(self.token), 0)
        calls = self.calls
        event = self.turn(server=False)
        self.assertEqual((event.kind, event.operation, event.status), (2, 9, 8))
        self.assertEqual(self.calls, calls)
        self.assertEqual(self.dropped[1], 1)
        count = Z(99)
        self.assertEqual(self.directory_count(self.client, C.byref(count)), 6)
        self.assertEqual(self.poll(self.client, C.byref(Event())), 6)

    def test_directory_deadline_cannot_extend_and_publishes_no_rows(self):
        self.create_pair(files=True, directory_page=1)
        self.complete(1)
        self.assertEqual(self.begin_directory(timeout=100), 0)
        self.now += 100
        calls = self.calls
        event = self.turn(server=False)
        self.assertEqual((event.kind, event.operation, event.status), (2, 9, 8))
        self.assertEqual(self.calls, calls)
        self.assertEqual(self.dropped[1], 1)
        count = Z(99)
        self.assertEqual(self.directory_count(self.client, C.byref(count)), 6)

    def test_file_mutations_change_remote_store_and_complete_exactly_once(self):
        self.create_pair(files=True)
        self.complete(1)
        calls = self.calls
        self.assertEqual(self.begin_rename(), 0)
        self.assertEqual(self.calls, calls)
        self.assertEqual(self.begin_delete(), 6)
        self.assertEqual(self.begin_read(), 6)
        self.assertEqual(self.begin_rename(), 6)
        event = self.complete(8)
        self.assertGreater(event.invoke_id, 0)
        self.assertEqual(self.copied_result(), b"")
        self.assertNotEqual(self.turn().kind, 2)
        self.assertEqual(self.begin_download("seed.bin"), 0)
        self.complete(5, 7)
        self.assertEqual(self.begin_download("renamed.bin"), 0)
        self.complete(5)
        out, required = (C.c_uint8 * len(self.file_data))(), Z()
        self.assertEqual(self.result(self.client, out, len(out), C.byref(required)), 0)
        self.assertEqual(bytes(out), self.file_data)
        calls = self.calls
        self.assertEqual(self.begin_delete("renamed.bin"), 0)
        self.assertEqual(self.calls, calls)
        self.assertEqual(self.copied_result(), b"")
        self.assertEqual(self.begin_upload(), 6)
        deleted = self.complete(7)
        self.assertGreater(deleted.invoke_id, event.invoke_id)
        self.assertNotEqual(self.turn().kind, 2)
        self.assertEqual(self.begin_download("renamed.bin"), 0)
        self.complete(5, 7)
        self.assertEqual(self.begin_read(), 0)
        self.complete(2)

    def test_file_mutation_rejections_and_invalid_arguments_preserve_association(self):
        self.create_pair(files=True)
        self.complete(1)
        calls = self.calls
        for path in ("../bad", "", "/absolute", "a*", "x" * 1025):
            self.assertEqual(self.begin_delete(path), 1)
            self.assertEqual(self.begin_rename(path), 1)
            self.assertEqual(self.begin_rename(destination=path), 1)
        self.assertEqual(self.begin_delete(timeout=0), 1)
        self.assertEqual(self.begin_rename(timeout=0), 1)
        self.assertEqual(self.calls, calls)
        self.assertEqual(self.begin_delete("missing.bin"), 0)
        self.complete(7, 7)
        self.assertEqual(self.begin_rename("missing.bin"), 0)
        self.complete(8, 7)
        self.assertEqual(self.begin_rename(destination="empty.bin"), 0)
        self.complete(8, 7)
        self.assertEqual(self.dropped[1], 0)
        self.assertEqual(self.begin_download("empty.bin"), 0)
        self.complete(5)
        self.assertEqual(self.copied_result(), b"")
        self.assertEqual(self.begin_download(), 0)
        self.complete(5)

    def test_file_delete_cancel_is_terminal_without_io_or_replay(self):
        self.create_pair(token=True, files=True)
        self.complete(1)
        self.assertEqual(self.begin_delete(), 0)
        self.assertEqual(self.token_cancel(self.token), 0)
        calls = self.calls
        event = self.turn(server=False)
        self.assertEqual((event.kind, event.operation, event.status), (2, 7, 8))
        self.assertEqual(self.calls, calls)
        self.assertEqual(self.dropped[1], 1)
        self.assertEqual(self.poll(self.client, C.byref(Event())), 6)

    def test_file_rename_deadline_is_terminal_without_io_or_replay(self):
        self.create_pair(files=True)
        self.complete(1)
        self.assertEqual(self.begin_rename(timeout=100), 0)
        self.now += 100
        calls = self.calls
        event = self.turn(server=False)
        self.assertEqual((event.kind, event.operation, event.status), (2, 8, 8))
        self.assertEqual(self.calls, calls)
        self.assertEqual(self.dropped[1], 1)
        self.assertEqual(self.poll(self.client, C.byref(Event())), 6)

    def test_file_rename_cancel_is_terminal_without_io_or_replay(self):
        self.create_pair(token=True, files=True)
        self.complete(1)
        self.assertEqual(self.begin_rename(), 0)
        self.assertEqual(self.token_cancel(self.token), 0)
        calls = self.calls
        event = self.turn(server=False)
        self.assertEqual((event.kind, event.operation, event.status), (2, 8, 8))
        self.assertEqual(self.calls, calls)
        self.assertEqual(self.dropped[1], 1)
        self.assertEqual(self.poll(self.client, C.byref(Event())), 6)

    def test_file_delete_deadline_is_terminal_without_io_or_replay(self):
        self.create_pair(files=True)
        self.complete(1)
        self.assertEqual(self.begin_delete(timeout=100), 0)
        self.now += 100
        calls = self.calls
        event = self.turn(server=False)
        self.assertEqual((event.kind, event.operation, event.status), (2, 7, 8))
        self.assertEqual(self.calls, calls)
        self.assertEqual(self.dropped[1], 1)
        self.assertEqual(self.poll(self.client, C.byref(Event())), 6)

    def test_upload_copies_source_and_round_trips_multiple_chunks_and_empty_file(self):
        self.create_pair(files=True)
        self.complete(1)
        original = b"owned upload\x00\xff" * 80
        source = C.create_string_buffer(original)
        name, storage = iec._span("new.bin")
        calls = self.calls
        self.assertEqual(self.upload(self.client, name, iec.Span(C.cast(source, P), len(original)), 100, 5000), 0)
        C.memset(source, 0, len(original))
        self.assertEqual(self.calls, calls)
        self.assertEqual(self.begin_read(), 6)
        self.assertEqual(self.begin_download(), 6)
        self.assertEqual(self.begin_upload(), 6)
        event = self.complete(6)
        self.assertGreater(event.invoke_id, 0)
        self.assertEqual(self.copied_result(), b"")
        self.assertNotEqual(self.turn().kind, 2)
        self.assertEqual(self.begin_download("new.bin"), 0)
        self.complete(5)
        out, required = (C.c_uint8 * len(original))(), Z()
        self.assertEqual(self.result(self.client, out, len(out), C.byref(required)), 0)
        self.assertEqual(bytes(out), original)
        self.assertEqual(self.begin_upload("new-empty.bin", b""), 0)
        self.complete(6)
        self.assertEqual(self.begin_download("new-empty.bin"), 0)
        self.complete(5)
        self.assertEqual(self.copied_result(), b"")

    def test_upload_invalid_arguments_do_not_queue_or_touch_transport(self):
        self.create_pair(files=True)
        self.complete(1)
        calls = self.calls
        for filename, chunks, timeout in (("../bad", 1, 100), ("new.bin", 0, 100),
                ("new.bin", 65537, 100), ("new.bin", 1, 0)):
            self.assertEqual(self.begin_upload(filename, chunks=chunks, timeout=timeout), 1)
        name, a = iec._span("new.bin")
        data, b = iec._span(b"x")
        oversized = iec.Span(data.data, 16 * 1024 * 1024 + 1)
        self.assertEqual(self.upload(self.client, name, oversized, 100, 100), 1)
        self.assertEqual(self.calls, calls)
        self.assertEqual(self.begin_upload(), 0)
        self.complete(6)

    def test_upload_chunk_failure_is_terminal(self):
        self.create_pair(files=True)
        self.complete(1)
        self.assertEqual(self.begin_upload(content=b"x" * 1024, chunks=1), 0)
        self.complete(6, 8)
        self.assertEqual(self.dropped[1], 1)
        self.assertEqual(self.copied_result(), b"")
        self.assertEqual(self.poll(self.client, C.byref(Event())), 6)

    def test_upload_recovery_survives_read_until_next_accepted_upload(self):
        self.create_pair(files=True)
        self.complete(1)
        info = UploadRecovery(outcome=99, total_bytes=99)
        self.assertEqual(self.upload_recovery(self.client, C.byref(info)), 6)
        self.assertEqual((info.outcome, info.total_bytes), (99, 99))
        self.assertEqual(self.begin_upload("recovery.bin", b"abcd"), 0)
        calls = self.calls
        self.assertEqual(self.upload_recovery(self.client, C.byref(info)), 0)
        self.assertEqual((info.outcome, info.total_bytes, info.bytes_supplied,
                          info.source_opened, info.source_close_queued, info.destination_uncertain),
                         (1, 4, 0, 0, 0, 1))
        invoke, deadline = info.invoke_id, info.deadline_ms
        destination = iec.Span()
        self.assertEqual(self.upload_destination(self.client, C.byref(destination)), 0)
        self.assertEqual(C.string_at(destination.data, destination.length), b"recovery.bin")
        self.assertEqual(self.upload_recovery(self.client, None), 1)
        self.assertEqual(self.upload_recovery(self.client, C.cast(self.client, C.POINTER(UploadRecovery))), 1)
        self.assertEqual(self.upload_destination(self.client, C.cast(self.client, C.POINTER(iec.Span))), 1)
        self.assertEqual(self.calls, calls)
        self.complete(6)
        self.assertEqual(self.begin_upload("../bad"), 1)
        calls = self.calls
        self.assertEqual(self.upload_recovery(self.client, C.byref(info)), 0)
        self.assertEqual((info.invoke_id, info.deadline_ms), (invoke, deadline))
        self.assertEqual((info.outcome, info.bytes_supplied, info.source_opened,
                          info.source_close_queued, info.destination_uncertain, info.reserved),
                         (2, 4, 1, 1, 0, 0))
        self.assertEqual(C.string_at(destination.data, destination.length), b"recovery.bin")
        self.assertEqual(self.calls, calls)
        self.assertEqual(self.begin_read(), 0)
        self.complete(2)
        self.assertEqual(self.upload_recovery(self.client, C.byref(info)), 0)
        self.assertEqual((info.invoke_id, info.deadline_ms, info.outcome), (invoke, deadline, 2))
        self.assertEqual(C.string_at(destination.data, destination.length), b"recovery.bin")
        self.assertEqual(self.begin_upload("next.bin", b"x"), 0)
        self.assertEqual(self.upload_recovery(self.client, C.byref(info)), 0)
        self.assertNotEqual(info.invoke_id, invoke)
        self.assertEqual((info.outcome, info.total_bytes), (1, 1))
        self.assertEqual(self.upload_destination(self.client, C.byref(destination)), 0)
        self.assertEqual(C.string_at(destination.data, destination.length), b"next.bin")

    def test_upload_recovery_survives_cancellation_without_error_or_io_mutation(self):
        self.create_pair(token=True, files=True)
        self.complete(1)
        self.assertEqual(self.begin_upload("cancelled.bin", b"abcd"), 0)
        self.assertEqual(self.token_cancel(self.token), 0)
        calls = self.calls
        self.complete(6, 8)
        before, after = iec.ClientError(), iec.ClientError()
        self.assertEqual(self.error(self.client, C.byref(before)), 0)
        info = UploadRecovery()
        for _ in range(3):
            self.assertEqual(self.upload_recovery(self.client, C.byref(info)), 0)
            self.assertEqual((info.outcome, info.total_bytes, info.bytes_supplied,
                              info.source_opened, info.source_close_queued, info.destination_uncertain),
                             (3, 4, 0, 0, 0, 1))
            name = iec.Span()
            self.assertEqual(self.upload_destination(self.client, C.byref(name)), 0)
            self.assertEqual(C.string_at(name.data, name.length), b"cancelled.bin")
        self.assertEqual(self.error(self.client, C.byref(after)), 0)
        self.assertEqual((before.kind, before.category, before.code),
                         (after.kind, after.category, after.code))
        self.assertEqual(self.calls, calls)

    def test_upload_peer_commit_rejection_is_terminal(self):
        self.create_pair(files=True)
        self.complete(1)
        self.assertEqual(self.begin_upload("seed.bin"), 0)
        self.complete(6, 7)
        info = UploadRecovery()
        self.assertEqual(self.upload_recovery(self.client, C.byref(info)), 0)
        self.assertEqual((info.outcome, info.source_opened, info.source_close_queued,
                          info.destination_uncertain), (3, 1, 1, 1))
        self.assertEqual(self.dropped[1], 0)
        self.assertEqual(self.begin_read(), 0)
        self.complete(2)
        retained = UploadRecovery()
        self.assertEqual(self.upload_recovery(self.client, C.byref(retained)), 0)
        self.assertEqual(bytes(retained), bytes(info))

    def test_upload_cancel_drops_transport_without_replay(self):
        self.create_pair(token=True, files=True)
        self.complete(1)
        self.assertEqual(self.begin_upload(content=b"x" * 2048), 0)
        for _ in range(30):
            self.turn()
        self.assertEqual(self.token_cancel(self.token), 0)
        calls = self.calls
        event = self.turn(server=False)
        self.assertEqual((event.kind, event.operation, event.status), (2, 6, 8))
        self.assertEqual(self.calls, calls)
        self.assertEqual(self.dropped[1], 1)
        self.assertEqual(self.poll(self.client, C.byref(Event())), 6)

    def test_upload_original_deadline_is_terminal(self):
        self.create_pair(files=True)
        self.complete(1)
        self.assertEqual(self.begin_upload(timeout=100), 0)
        self.now += 100
        calls = self.calls
        event = self.turn(server=False)
        self.assertEqual((event.kind, event.operation, event.status), (2, 6, 8))
        self.assertEqual(self.calls, calls)
        self.assertEqual(self.dropped[1], 1)

    def test_download_multiple_chunks_empty_file_and_result_copy_without_io(self):
        self.create_pair(files=True)
        self.complete(1)
        self.assertEqual(self.begin_read(), 0)
        self.complete(2)
        calls = self.calls
        self.assertEqual(self.begin_download(), 0)
        self.assertEqual(self.calls, calls)
        self.assertEqual(self.begin_read(), 6)
        name, storage = iec._span("seed.bin")
        self.assertEqual(self.old_download(self.client, name, 4096, 100), 6)
        self.assertEqual(self.old_delete(self.client, name, 100), 6)
        content, data = iec._span(b"new")
        self.assertEqual(self.old_upload(self.client, name, content, 100), 6)
        required = Z(99)
        self.assertEqual(self.result(self.client, None, 0, C.byref(required)), 0)
        self.assertEqual(required.value, 0)  # old/partial data is not exposed
        self.assertEqual(self.calls, calls)
        event = self.complete(5)
        self.assertGreater(event.invoke_id, 0)
        calls = self.calls
        self.assertEqual(self.result(self.client, None, 0, C.byref(required)), 5)
        self.assertEqual(required.value, len(self.file_data))
        out = (C.c_uint8 * required.value)()
        self.assertEqual(self.result(self.client, out, len(out), C.byref(required)), 0)
        self.assertEqual(bytes(out), self.file_data)
        self.assertEqual(self.calls, calls)
        self.assertNotEqual(self.turn().kind, 2)
        self.assertEqual(self.begin_download("empty.bin", maximum=1), 0)
        self.complete(5)
        self.assertEqual(self.result(self.client, None, 0, C.byref(required)), 0)
        self.assertEqual(required.value, 0)
        self.assertEqual(self.close(self.client, 5000), 0)
        self.complete(4)

    def test_download_limits_cleanup_and_peer_rejection_preserve_connection(self):
        self.create_pair(files=True)
        self.complete(1)
        calls = self.calls
        for filename, maximum, chunks, timeout in (("../bad", 10, 1, 100),
            ("seed.bin", 0, 1, 100), ("seed.bin", 10, 0, 100),
            ("seed.bin", 10, 65537, 100), ("seed.bin", 10, 1, 0)):
            self.assertEqual(self.begin_download(filename, maximum, chunks, timeout), 1)
        self.assertEqual(self.calls, calls)
        self.assertEqual(self.begin_download("missing.bin"), 0)
        self.complete(5, 7)
        # More failures than the four handle/association budget prove cleanup.
        for _ in range(6):
            self.assertEqual(self.begin_download(maximum=1), 0)
            self.complete(5, 8)
            self.assertEqual(self.begin_download(chunks=1), 0)
            self.complete(5, 8)
            length = Z(99)
            self.assertEqual(self.result(self.client, None, 0, C.byref(length)), 0)
            self.assertEqual(length.value, 0)
        self.assertEqual(self.begin_download(), 0)
        self.complete(5)
        self.assertEqual(self.begin_read(), 0)
        self.complete(2)

    def test_download_cancel_and_deadline_are_terminal_without_partial_result(self):
        self.create_pair(token=True, files=True)
        self.complete(1)
        self.assertEqual(self.begin_download(), 0)
        for _ in range(30):
            self.turn()
        self.assertEqual(self.token_cancel(self.token), 0)
        calls = self.calls
        event = self.turn(server=False)
        self.assertEqual((event.kind, event.operation, event.status), (2, 5, 8))
        self.assertEqual(self.calls, calls)
        self.assertEqual(self.dropped[1], 1)
        length = Z(99)
        self.assertEqual(self.result(self.client, None, 0, C.byref(length)), 0)
        self.assertEqual(length.value, 0)
        self.assertEqual(self.poll(self.client, C.byref(Event())), 6)

    def test_download_fixed_deadline_cannot_extend_between_chunks(self):
        self.create_pair(files=True)
        self.complete(1)
        self.assertEqual(self.begin_download(timeout=100), 0)
        self.now += 100
        calls = self.calls
        event = self.turn(server=False)
        self.assertEqual((event.kind, event.operation, event.status), (2, 5, 8))
        self.assertEqual(self.calls, calls)
        self.assertEqual(self.dropped[1], 1)
        self.assertEqual(self.poll(self.client, C.byref(Event())), 6)

    def setting_command(self, action, group=0, timeout=5000):
        name, storage = iec._span("TestIEDLD0/LLN0.SGCB")
        return self.sg_command(self.client, name, action, group, timeout)

    def setting_status(self, reservation=0):
        calls = self.calls
        self.assertEqual(self.setting_read(reservation), 0)
        self.assertEqual(self.calls, calls)
        self.complete(2)
        status = iec.SettingStatus()
        calls = self.calls
        self.assertEqual(self.sg_result(self.client, C.byref(status)), 0)
        self.assertEqual(self.calls, calls)
        self.assertEqual(status.has_reservation, reservation)
        self.assertEqual(self.copied_result()[0], 0xa2)  # validated MMS Structure
        return status

    def test_setting_edit_confirm_activate_cancel_in_polling_loop(self):
        self.create_pair()
        self.complete(1)
        utc, storage = iec._span((1_780_000_000).to_bytes(4, "big") + bytes(4))
        self.assertEqual(self.set_utc(self.server, utc), 0)
        status = self.setting_status(1)
        self.assertEqual((status.number_of_groups, status.active_group, status.edit_group), (2, 2, 0))
        self.assertEqual(self.setting_command(2, 1), 0)
        self.complete(3)
        name, a = iec._span("TestIEDLD0/LLN0.Setting.setVal")
        se, b = iec._span("SE")
        sg, c = iec._span("SG")
        value, d = iec._span(b"\x85\x01\x21")
        calls = self.calls
        self.assertEqual(self.write(self.client, name, se, value, 5000), 0)
        self.assertEqual(self.calls, calls)
        self.complete(3)
        self.assertEqual(self.read(self.client, name, sg, 5000), 0)
        self.complete(2)
        self.assertEqual(self.copied_result(), b"\x85\x01\x16")
        for action, group in ((3, 0), (1, 1)):
            self.assertEqual(self.setting_command(action, group), 0)
            self.complete(3)
        self.assertEqual(self.read(self.client, name, sg, 5000), 0)
        self.complete(2)
        self.assertEqual(self.copied_result(), b"\x85\x01\x21")
        status = self.setting_status()
        self.assertEqual(status.active_group, 1)
        self.assertEqual(bytes(status.last_activation), (1_780_000_000).to_bytes(4, "big") + bytes(4))
        for action, group in ((2, 2), (4, 0)):
            self.assertEqual(self.setting_command(action, group), 0)
            self.complete(3)
        self.assertEqual(self.setting_status().edit_group, 0)
        self.assertEqual(self.close(self.client, 5000), 0)
        self.complete(4)

    def test_setting_validation_busy_result_copy_and_remote_rejection(self):
        self.create_pair()
        self.complete(1)
        sentinel = iec.SettingStatus(number_of_groups=1234)
        before = bytes(sentinel)
        calls = self.calls
        self.assertEqual(self.sg_result(self.client, C.byref(sentinel)), 6)
        self.assertEqual(self.sg_result(self.client, None), 1)
        self.assertEqual(self.setting_read(2), 1)
        self.assertEqual(self.setting_read(timeout=0), 1)
        for action, group in ((0, 0), (1, 0), (2, 0), (3, 1), (4, 1), (5, 0)):
            self.assertEqual(self.setting_command(action, group), 1)
        self.assertEqual(bytes(sentinel), before)
        self.assertEqual(self.calls, calls)
        self.assertEqual(self.setting_read(), 0)
        self.assertEqual(self.sg_result(self.client, C.byref(sentinel)), 6)
        self.assertEqual(bytes(sentinel), before)
        self.assertEqual(self.setting_command(2, 1), 6)
        sg_name, storage = iec._span("TestIEDLD0/LLN0.SGCB")
        self.assertEqual(self.old_sg_read(self.client, sg_name, 0, 100, C.byref(sentinel)), 6)
        self.assertEqual(self.old_sg_command(self.client, sg_name, 2, 1, 100), 6)
        self.assertEqual(bytes(sentinel), before)
        self.assertEqual(self.calls, calls)
        self.complete(2)
        calls = self.calls
        self.assertEqual(self.sg_result(self.client, C.byref(sentinel)), 0)
        self.assertEqual(sentinel.number_of_groups, 2)
        self.assertEqual(self.sg_result(self.client, C.cast(self.client, C.POINTER(iec.SettingStatus))), 1)
        memory = (C.c_uint8 * (C.sizeof(iec.SettingStatus) + 1))()
        self.assertEqual(self.sg_result(self.client, C.cast(C.byref(memory, 1), C.POINTER(iec.SettingStatus))), 1)
        self.assertEqual(bytes(memory), bytes(len(memory)))
        self.assertEqual(self.calls, calls)
        self.assertEqual(self.setting_command(1, 3), 0)
        self.complete(3, 7)
        self.assertEqual(self.sg_result(self.client, C.byref(sentinel)), 6)
        self.assertEqual(self.setting_status().active_group, 2)
        self.assertEqual(self.begin_read(), 0)
        self.complete(2)
        self.assertEqual(self.sg_result(self.client, C.byref(sentinel)), 6)

    def test_setting_command_cancel_no_replay(self):
        self.create_pair(token=True)
        self.complete(1)
        self.assertEqual(self.setting_command(2, 1), 0)
        self.turn(server=False)
        self.assertEqual(self.token_cancel(self.token), 0)
        calls = self.calls
        event = self.turn(server=False)
        self.assertEqual((event.kind, event.operation, event.status), (2, 3, 8))
        self.assertEqual(self.calls, calls)
        self.assertEqual(self.poll(self.client, C.byref(Event())), 6)

    def test_setting_read_fixed_deadline_and_no_stale_status(self):
        self.create_pair()
        self.complete(1)
        self.assertEqual(self.setting_read(timeout=5), 0)
        self.block = True
        self.now += 5
        calls = self.calls
        event = self.turn(server=False)
        self.assertEqual((event.kind, event.operation, event.status), (2, 2, 8))
        self.assertEqual(self.calls, calls)
        self.assertEqual(self.sg_result(self.client, C.byref(iec.SettingStatus())), 6)
        self.assertEqual(self.poll(self.client, C.byref(Event())), 6)

    def test_setting_malformed_peer_range_is_terminal_and_output_unchanged(self):
        self.create_pair()
        self.complete(1)
        self.assertEqual(self.setting_read(), 0)
        # Send the complete request, then collect the server response before the
        # client reads it. Change NumOfSG from 2 to 0 while retaining valid MMS BER.
        for _ in range(30):
            self.turn(server=False)
        for _ in range(300):
            self.assertEqual(self.server_poll(self.server, C.byref(U())), 0)
        self.assertIn(b"\x86\x01\x02", self.rx[1])
        self.rx[1] = self.rx[1].replace(b"\x86\x01\x02", b"\x86\x01\x00", 1)
        self.complete(2, 8)
        sentinel = iec.SettingStatus(number_of_groups=1234)
        before = bytes(sentinel)
        self.assertEqual(self.sg_result(self.client, C.byref(sentinel)), 6)
        self.assertEqual(bytes(sentinel), before)
        detail = iec.ClientError()
        self.assertEqual(self.error(self.client, C.byref(detail)), 0)
        self.assertEqual(detail.kind, 6)
        self.assertEqual(self.dropped[1], 1)
        self.assertEqual(self.poll(self.client, C.byref(Event())), 6)

    def test_buffered_fields_explicit_enable_and_gi(self):
        self.create_pair()
        self.complete(1)
        # Buffered entries require explicit application UTC (binary time since 1984).
        utc, storage = iec._span((1_780_000_000).to_bytes(4, "big") + bytes(4))
        self.assertEqual(self.set_utc(self.server, utc), 0)
        calls = self.calls
        self.assertEqual(self.buffered_write("RptEna", b"\x83\x01\x01"), 6)
        self.assertEqual(self.buffered_write("GI", b"\x83\x01\x01"), 6)
        self.assertEqual(self.calls, calls)
        self.assertEqual(self.reports(self.client, self.cb_report, None), 0)
        for field, expected in (("EntryID", b"\x89\x08" + bytes(8)),
                                ("SqNum", b"\x86\x01\x00"),
                                ("RptEna", b"\x83\x01\x00")):
            calls = self.calls
            self.assertEqual(self.buffered_read(field), 0)
            self.assertEqual(self.calls, calls)
            self.assertEqual(self.buffered_read("RptEna"), 6)
            self.complete(2)
            self.assertEqual(self.copied_result(), expected)
            self.assertNotEqual(self.turn().kind, 2)
        for field in ("PurgeBuf", "RptEna", "GI"):
            calls = self.calls
            self.assertEqual(self.buffered_write(field, b"\x83\x01\x01"), 0)
            self.assertEqual(self.calls, calls)
            with self.subTest(field=field):
                self.complete(3)
        for _ in range(300):
            if self.received_reports:
                break
            self.turn()
        self.assertTrue(self.received_reports)
        self.assertEqual(self.close(self.client, 5000), 0)
        self.complete(4)

    def test_buffered_invalid_fields_leave_queue_idle(self):
        self.create_pair()
        self.complete(1)
        calls = self.calls
        for field, value in (("SqNum", b"\x86\x01\x01"),
                             ("TimeofEntry", b"\x8c\x06" + bytes(6)),
                             ("Owner", b"\x89\x00"),
                             ("EntryID", b"\x89\x07" + bytes(7)),
                             ("ResvTms", b"\x85\x01\xfe"),
                             ("PurgeBuf", b"\x86\x01\x01")):
            self.assertEqual(self.buffered_write(field, value), 1)
        self.assertEqual(self.buffered_read("Resv"), 1)
        self.assertEqual(self.buffered_read("EntryID", timeout=0), 1)
        address, buffers = self.rcb()
        field, a = iec._span("EntryID")
        self.assertEqual(self.brcb_read(self.client, address, field, 5000), 1)
        self.assertEqual(self.calls, calls)
        address, buffers = self.rcb(True)
        address.name, a = iec._span("Missing01")
        self.assertEqual(self.brcb_read(self.client, address, field, 5000), 0)
        self.complete(2, 7)
        self.assertEqual(self.buffered_read("RptEna"), 0)
        self.complete(2)

    def test_buffered_cancel_and_deadline_complete_without_replay(self):
        self.create_pair(token=True)
        self.complete(1)
        self.assertEqual(self.buffered_write("PurgeBuf", b"\x83\x01\x01"), 0)
        self.turn(server=False)
        self.assertEqual(self.token_cancel(self.token), 0)
        calls = self.calls
        event = self.turn(server=False)
        self.assertEqual((event.kind, event.operation, event.status), (2, 3, 8))
        self.assertEqual(self.calls, calls)
        self.assertEqual(self.poll(self.client, C.byref(Event())), 6)

    def test_buffered_read_deadline_completion_once(self):
        self.create_pair()
        self.complete(1)
        self.assertEqual(self.buffered_read("EntryID", timeout=5), 0)
        self.block = True
        self.now += 5
        calls = self.calls
        event = self.turn(server=False)
        self.assertEqual((event.kind, event.operation, event.status), (2, 2, 8))
        self.assertEqual(self.calls, calls)
        self.assertEqual(self.poll(self.client, C.byref(Event())), 6)

    def begin_write(self, field, value=b"\x83\x01\x01"):
        rcb, buffers = self.rcb()
        attribute, a = iec._span(field)
        value, b = iec._span(value)
        return self.urcb_write(self.client, rcb, attribute, value, 5000)

    def test_associate_read_write_report_close_in_one_loop(self):
        self.create_pair()
        self.complete(1)
        self.assertEqual(self.peers, [b""])
        self.assertEqual(self.begin_read(), 0)
        calls = self.calls
        self.assertEqual(self.begin_read(), 6)
        self.assertEqual(self.close(self.client, 100), 6)
        self.assertEqual(self.old_poll(self.client), 6)
        name, a = iec._span("TestIEDLD0/LLN0.Mod.stVal")
        fc, b = iec._span("ST")
        self.assertEqual(self.old_read(self.client, name, fc, 100), 6)
        self.assertEqual(self.calls, calls)
        completed = self.complete(2)
        self.assertGreater(completed.invoke_id, 0)
        required = Z()
        calls = self.calls
        self.assertEqual(self.result(self.client, None, 0, C.byref(required)), 5)
        out = (C.c_uint8 * required.value)()
        self.assertEqual(self.result(self.client, out, len(out), C.byref(required)), 0)
        self.assertEqual(bytes(out), b"\x83\x01\x00")
        self.assertEqual(self.calls, calls)
        self.assertNotEqual(self.turn().kind, 2)  # completion is not repeated
        self.assertEqual(self.reports(self.client, self.cb_report, None), 0)
        rcb, buffers = self.rcb()
        attribute, storage = iec._span("RptEna")
        self.assertEqual(self.urcb_read(self.client, rcb, attribute, 5000), 0)
        self.complete(2)
        for field in ("Resv", "RptEna", "GI"):
            self.assertEqual(self.begin_write(field), 0)
            self.complete(3)
        for _ in range(200):
            if self.received_reports:
                break
            self.turn()
        self.assertTrue(self.received_reports)
        self.assertEqual(self.close(self.client, 5000), 0)
        self.complete(4)
        self.assertEqual(self.dropped[1], 1)
        self.assertEqual(self.poll(self.client, C.byref(Event())), 6)

    def test_remote_rejection_preserves_connection(self):
        self.create_pair()
        self.complete(1)
        self.assertEqual(self.begin_read("TestIEDLD0/LLN0.Missing.stVal"), 0)
        self.complete(2, 7)
        detail = iec.ClientError()
        self.assertEqual(self.error(self.client, C.byref(detail)), 0)
        self.assertEqual(detail.kind, 1)
        self.assertEqual(self.begin_read(), 0)
        self.complete(2)
        self.assertEqual(self.error(self.client, C.byref(detail)), 0)
        self.assertEqual(detail.kind, 0)

    def test_deadline_is_fixed_and_completion_once(self):
        self.create_pair(timeout=5)
        self.block = True
        self.turn(server=False)
        self.now = 15
        calls = self.calls
        event = self.turn(server=False)
        # Association establishment preserves the documented resource/deadline status;
        # established service operations below retain their separate completion contract.
        self.assertEqual((event.kind, event.operation, event.status), (2, 1, 4))
        self.assertEqual(self.calls, calls)
        self.assertEqual(self.dropped[1], 1)
        self.assertEqual(self.poll(self.client, C.byref(Event())), 6)
        self.assertEqual(self.calls, calls)

    def test_cancel_pending_request_without_replay(self):
        self.create_pair(token=True)
        self.complete(1)
        self.assertEqual(self.begin_read(), 0)
        self.turn(server=False)  # some request bytes accepted
        self.assertEqual(self.token_cancel(self.token), 0)
        calls = self.calls
        event = self.turn(server=False)
        self.assertEqual((event.kind, event.operation, event.status), (2, 2, 8))
        self.assertEqual(self.calls, calls)
        detail = iec.ClientError()
        self.assertEqual(self.error(self.client, C.byref(detail)), 0)
        self.assertEqual(detail.kind, 4)
        self.assertEqual(self.begin_read(), 6)
        self.assertEqual(self.dropped[1], 1)

    def test_clock_regression_stops_without_io(self):
        self.create_pair()
        self.complete(1)
        self.assertEqual(self.begin_read(), 0)
        self.now = 0
        calls = self.calls
        event = self.turn(server=False)
        self.assertEqual((event.kind, event.status), (2, 8))
        self.assertEqual(self.calls, calls)
        self.assertEqual(self.dropped[1], 1)

    def test_invalid_callback_count_is_terminal(self):
        self.create_pair()
        self.bad_write = True
        event = self.turn(server=False)
        self.assertEqual((event.kind, event.operation, event.status), (2, 1, 8))
        self.assertEqual(self.dropped[1], 1)

    def test_invalid_arguments_do_not_transfer_or_poll(self):
        sentinel = P(1234)
        self.assertEqual(self.start(self.transport(1), self.clock, 0, None, C.byref(sentinel)), 1)
        self.assertEqual(sentinel.value, 1234)
        self.assertEqual(self.create(self.model, self.listener, self.clock, 0,
                                     self.policy, C.byref(sentinel)), 1)
        self.assertEqual(sentinel.value, 1234)
        self.assertEqual(self.dropped, {1: 0, 2: 0, 3: 0})
        self.create_pair()
        calls = self.calls
        self.assertEqual(self.poll(self.client, None), 1)
        self.assertEqual(self.calls, calls)
        self.complete(1)

    def test_policy_refusal_drops_accepted_transport(self):
        self.allowed = False
        self.create_pair()
        self.complete(1, 8)
        self.assertEqual(self.peers, [b""])
        self.assertEqual(self.dropped[2], 1)

    def test_malformed_accept_table_released_once(self):
        self.broken_table = True
        self.create_pair()
        self.turn()
        self.assertEqual(self.dropped[2], 1)
        self.assertEqual(self.dropped[3], 0)

    def test_destroy_pending_releases_each_owned_resource_once(self):
        self.create_pair()
        self.turn()
        self.client_destroy(self.client)
        self.client = P()
        self.server_destroy(self.server)
        self.server = P()
        self.assertEqual(self.dropped, {1: 1, 2: 1, 3: 1})

    def test_plain_data_write_and_read_back(self):
        self.create_pair()
        self.complete(1)
        name, a = iec._span("TestIEDLD0/LLN0.Mod.setting")
        fc, b = iec._span("CF")
        value, c = iec._span(b"\x83\x01\x01")
        calls = self.calls
        self.assertEqual(self.write(self.client, name, fc, value, 5000), 0)
        self.assertEqual(self.calls, calls)  # queueing performs no transport I/O
        self.complete(3)
        self.assertEqual(self.read(self.client, name, fc, 5000), 0)
        self.complete(2)
        out, required = (C.c_uint8 * 3)(), Z()
        self.assertEqual(self.result(self.client, out, 3, C.byref(required)), 0)
        self.assertEqual(bytes(out), b"\x83\x01\xff")

    def test_server_clock_regression_performs_no_accept_or_io(self):
        self.create_pair()
        self.complete(1)
        calls, accepts = self.calls, self.accept_calls
        self.now = 0
        self.assertEqual(self.server_poll(self.server, C.byref(U())), 8)
        self.assertEqual((self.calls, self.accept_calls), (calls, accepts))

    def test_invalid_poll_output_is_unchanged_and_does_not_consume_completion(self):
        self.create_pair()
        storage = (C.c_uint8 * (C.sizeof(Event) + 8))()
        misaligned = C.cast(C.byref(storage, 1), C.POINTER(Event))
        calls = self.calls
        self.assertEqual(self.poll(self.client, misaligned), 1)
        self.assertEqual(self.calls, calls)
        self.assertEqual(bytes(storage), bytes(len(storage)))
        self.complete(1)

    def test_accept_error_is_isolated_and_listener_can_accept_next_turn(self):
        self.accept_code = -1
        self.create_pair()
        self.turn()
        self.assertEqual(self.dropped[2], 0)
        self.accept_code = 1
        self.complete(1)

    def test_precancelled_start_consumes_transport_but_not_output(self):
        self.assertEqual(self.token_create(C.byref(self.token)), 0)
        self.assertEqual(self.token_cancel(self.token), 0)
        output = P(1234)
        self.assertEqual(self.start(self.transport(1), self.clock, 100,
                                   self.token, C.byref(output)), 9)
        self.assertEqual(output.value, 1234)
        self.assertEqual((self.calls, self.dropped[1]), (0, 1))

    def create_log_pair(self, entries=0, token=False):
        xml = C.string_at(self.model.xml.data, self.model.xml.length).replace(b'</LN0>',
            b'<Log name="historyLog"/><LogControl name="history" datSet="events" logName="historyLog" logEna="true" intgPd="0"><TrgOps dchg="true"/></LogControl></LN0>')
        self.model.xml, storage = iec._span(xml)
        self.input_storage += (storage,)
        self.create_pair(token=token)
        utc, storage = iec._span((1700000000).to_bytes(4, "big") + bytes(4))
        self.assertEqual(self.set_utc(self.server, utc), 0)
        self.complete(1)
        name, a = iec._span("TestIEDLD0/LLN0.Mod.stVal")
        fc, b = iec._span("ST")
        for index in range(entries):
            value, c = iec._span(b"\x83\x01" + bytes([1 if index % 2 == 0 else 0]))
            self.assertEqual(self.update(self.server, name, fc, value), 0)

    def begin_log(self, bounds=None, name="TestIEDLD0/LLN0.historyLog", timeout=60000):
        name, a = iec._span(name)
        start, b = iec._span(bytes(6))
        end, c = iec._span((86399999).to_bytes(4, "big") + b"\xff\xff")
        return self.log_by_time(self.client, name, start, end, bounds or LogLimits(256, 4096, 16777216), timeout)

    def finish_log(self, status=0):
        for _ in range(10000):
            event = self.turn()
            if event.kind == 2:
                self.assertEqual((event.operation, event.status), (10, status))
                return event
        self.fail("journal traversal did not terminate")

    def test_log_recovery_preserves_terminal_snapshot_invalid_inputs_and_no_io(self):
        self.create_log_pair(entries=3)
        info = LogRecovery(outcome=99)
        self.assertEqual(self.log_recovery(self.client, C.byref(info)), 6)
        self.assertEqual(info.outcome, 99)
        self.assertEqual(self.begin_log(), 0)
        self.assertEqual(self.log_recovery(self.client, C.byref(info)), 0)
        original = (info.initial_invoke_id, info.deadline_ms)
        self.assertEqual((info.outcome, info.requested_pages, info.accepted_pages), (1, 1, 0))
        self.finish_log()
        self.assertEqual(self.log_recovery(self.client, C.byref(info)), 0)
        self.assertEqual((info.outcome, info.accepted_pages, info.accepted_entries), (2, 1, 3))
        self.assertGreater(info.accepted_bytes, 0)
        saved = bytes(info)
        calls = self.calls
        self.assertEqual(self.log_recovery(self.client, None), 1)
        self.assertEqual(self.log_recovery(self.client, C.cast(self.client, C.POINTER(LogRecovery))), 1)
        self.assertEqual(self.begin_log(LogLimits(0, 1, 1)), 1)
        self.assertEqual(self.log_recovery(self.client, C.byref(info)), 0)
        self.assertEqual(bytes(info), saved)
        self.assertEqual(self.calls, calls)
        result = P()
        self.assertEqual(self.take_log(self.client, C.byref(result)), 0)
        self.log_destroy(result)
        self.assertEqual(self.log_recovery(self.client, C.byref(info)), 0)
        self.assertEqual((info.initial_invoke_id, info.deadline_ms), original)
        self.assertEqual(self.close(self.client, 60000), 0)
        self.assertEqual(self.log_recovery(self.client, C.byref(info)), 6)
        self.assertEqual(bytes(info), saved)
        self.complete(4)

    def test_log_recovery_failure_preserves_original_error_without_partial_result(self):
        self.create_log_pair(entries=257)
        self.assertEqual(self.begin_log(LogLimits(1, 4096, 16777216)), 0)
        self.finish_log(8)
        info = LogRecovery()
        self.assertEqual(self.log_recovery(self.client, C.byref(info)), 0)
        # The continued first page cannot fit the query budget, so none is admitted.
        self.assertEqual((info.outcome, info.accepted_pages, info.accepted_entries, info.accepted_bytes), (3, 0, 0, 0))
        saved = bytes(info)
        before, after = iec.ClientError(), iec.ClientError()
        self.assertEqual(self.error(self.client, C.byref(before)), 0)
        calls = self.calls
        for _ in range(3):
            self.assertEqual(self.log_recovery(self.client, C.byref(info)), 0)
            self.assertEqual(bytes(info), saved)
        self.assertEqual(self.error(self.client, C.byref(after)), 0)
        self.assertEqual(bytes(before), bytes(after))
        self.assertEqual(self.calls, calls)
        out = P(1234)
        self.assertEqual(self.take_log(self.client, C.byref(out)), 6)
        self.assertEqual(out.value, 1234)
        self.assertEqual(self.begin_read(), 0)
        self.assertEqual(self.log_recovery(self.client, C.byref(info)), 6)
        self.complete(2)

    def test_log_polling_complete_snapshot_survives_client_and_moves_once(self):
        self.create_log_pair(entries=3)
        calls = self.calls
        self.assertEqual(self.begin_log(), 0)
        self.assertEqual(self.calls, calls)
        snapshot = P(1234)
        self.assertEqual(self.take_log(self.client, C.byref(snapshot)), 6)
        self.assertEqual(snapshot.value, 1234)
        self.finish_log()
        self.assertEqual(self.take_log(self.client, None), 1)
        self.assertEqual(self.take_log(self.client, C.byref(snapshot)), 0)
        again = P(1234)
        self.assertEqual(self.take_log(self.client, C.byref(again)), 6)
        self.assertEqual(again.value, 1234)
        try:
            count = Z()
            self.assertEqual(self.log_count(snapshot, C.byref(count)), 0)
            self.assertEqual(count.value, 3)
            row, variable = LogEntry(), LogVariable()
            self.assertEqual(self.log_entry(snapshot, 0, C.byref(row)), 0)
            self.assertEqual(row.variable_count, 1)
            self.assertEqual(self.log_variable(snapshot, 0, 0, C.byref(variable)), 0)
            self.client_destroy(self.client)
            self.client = P()
            calls = self.calls
            self.assertEqual(C.string_at(variable.tag.data, variable.tag.length), b"TestIEDLD0/LLN0$ST$Mod$stVal")
            # Existing LogControl mapping: Structure(value, six-bit reason dchg).
            self.assertEqual(C.string_at(variable.value.data, variable.value.length), b"\xa2\x07\x83\x01\xff\x84\x02\x02\x40")
            self.assertEqual(self.log_count(snapshot, C.byref(count)), 0)
            self.assertEqual((count.value, self.calls), (3, calls))
        finally:
            self.log_destroy(snapshot)

    def test_log_polling_exclusive_cursor_and_empty_result(self):
        self.create_log_pair(entries=3)
        self.assertEqual(self.begin_log(), 0)
        self.finish_log()
        snapshot = P()
        self.assertEqual(self.take_log(self.client, C.byref(snapshot)), 0)
        try:
            row = LogEntry()
            self.assertEqual(self.log_entry(snapshot, 2, C.byref(row)), 0)
            name, storage = iec._span("TestIEDLD0/LLN0.historyLog")
            calls = self.calls
            self.assertEqual(self.log_after(self.client, name, row.time, row.entry_id, LogLimits(256,4096,16777216), 60000), 0)
            self.assertEqual(self.calls, calls)
        finally:
            self.log_destroy(snapshot)
        self.finish_log()
        self.assertEqual(self.take_log(self.client, C.byref(snapshot)), 0)
        try:
            count = Z(1234)
            self.assertEqual(self.log_count(snapshot, C.byref(count)), 0)
            self.assertEqual(count.value, 0)
        finally:
            self.log_destroy(snapshot)

    def test_log_polling_multipage_quotas_and_association_reuse(self):
        self.create_log_pair(entries=257)
        for bounds in [LogLimits(1,4096,16777216), LogLimits(256,1,16777216), LogLimits(256,4096,1)]:
            self.assertEqual(self.begin_log(bounds), 0)
            self.finish_log(8)
            snapshot = P(1234)
            self.assertEqual(self.take_log(self.client, C.byref(snapshot)), 6)
            self.assertEqual(snapshot.value, 1234)
            self.assertEqual(self.begin_read(), 0)
            self.complete(2)
        self.assertEqual(self.begin_log(), 0)
        first = self.finish_log()
        snapshot = P()
        self.assertEqual(self.take_log(self.client, C.byref(snapshot)), 0)
        try:
            count = Z()
            self.assertEqual(self.log_count(snapshot, C.byref(count)), 0)
            self.assertEqual(count.value, 257)
            self.assertGreater(first.invoke_id, 0)
        finally:
            self.log_destroy(snapshot)

    def test_log_polling_invalid_busy_and_retained_result_invalidation(self):
        self.create_log_pair()
        for bounds in [LogLimits(0,1,1), LogLimits(1,0,1), LogLimits(1,1,0)]:
            calls = self.calls
            self.assertEqual(self.begin_log(bounds), 1)
            self.assertEqual(self.calls, calls)
        name, a = iec._span("TestIEDLD0/LLN0.historyLog")
        end, b = iec._span(bytes(6))
        start, c = iec._span(b"\x00\x00\x00\x01\x00\x00")
        self.assertEqual(self.log_by_time(self.client, name, start, end, LogLimits(1,1,1024), 5000), 1)
        self.assertEqual(self.begin_log(), 0)
        self.assertEqual(self.begin_log(), 6)
        self.assertEqual(self.begin_read(), 6)
        calls = self.calls
        snapshot = P(1234)
        self.assertEqual(self.old_log(self.client, name, end, start, LogLimits(1,1,1024), 5000, C.byref(snapshot)), 6)
        self.assertEqual((snapshot.value, self.calls), (1234, calls))
        self.finish_log()
        self.assertEqual(self.take_log(self.client, C.cast(self.client, C.POINTER(P))), 1)
        self.assertEqual(self.begin_log(LogLimits(0,1,1)), 1)
        snapshot = P()
        self.assertEqual(self.take_log(self.client, C.byref(snapshot)), 0)
        self.log_destroy(snapshot)
        self.assertEqual(self.begin_log(), 0)
        self.finish_log()
        self.assertEqual(self.begin_read(), 0)
        self.complete(2)
        snapshot = P(1234)
        self.assertEqual(self.take_log(self.client, C.byref(snapshot)), 6)
        self.assertEqual(snapshot.value, 1234)

    def test_log_polling_remote_failure_keeps_association(self):
        self.create_log_pair()
        for denied in [False, True]:
            self.service_allowed = not denied
            self.assertEqual(self.begin_log(name="TestIEDLD0/LLN0.historyLog" if denied else "TestIEDLD0/LLN0.missing"), 0)
            self.finish_log(7)
            self.service_allowed = True
            self.assertEqual(self.begin_read(), 0)
            self.complete(2)
        self.assertEqual(self.dropped[1], 0)

    def test_log_polling_cancellation_is_terminal_and_no_snapshot(self):
        self.create_log_pair(token=True)
        self.assertEqual(self.begin_log(), 0)
        self.assertEqual(self.token_cancel(self.token), 0)
        self.finish_log(8)
        error = iec.ClientError()
        self.assertEqual(self.error(self.client, C.byref(error)), 0)
        self.assertEqual(error.kind, 4)
        self.assertEqual(self.dropped[1], 1)
        snapshot = P(1234)
        self.assertEqual(self.take_log(self.client, C.byref(snapshot)), 6)
        self.assertEqual(snapshot.value, 1234)

    def test_log_polling_fixed_deadline_emits_once(self):
        self.create_log_pair()
        self.assertEqual(self.begin_log(timeout=10), 0)
        self.now += 11
        event = self.turn(server=False)
        self.assertEqual((event.kind,event.operation,event.status), (2,10,8))
        error = iec.ClientError()
        self.assertEqual(self.error(self.client, C.byref(error)), 0)
        self.assertEqual(error.kind, 5)
        self.assertEqual(self.dropped[1], 1)
        self.assertEqual(self.poll(self.client, C.byref(Event())), 6)

    def test_log_polling_routes_interleaved_report(self):
        self.create_log_pair()
        self.assertEqual(self.reports(self.client, self.cb_report, None), 0)
        for field in ("Resv", "RptEna"):
            self.assertEqual(self.begin_write(field), 0)
            self.complete(3)
        name, a = iec._span("TestIEDLD0/LLN0.Mod.stVal")
        fc, b = iec._span("ST")
        value, c = iec._span(b"\x83\x01\x01")
        self.assertEqual(self.update(self.server, name, fc, value), 0)
        reports = len(self.received_reports)
        self.assertEqual(self.begin_log(), 0)
        self.finish_log()
        self.assertGreater(len(self.received_reports), reports)
        snapshot = P()
        self.assertEqual(self.take_log(self.client, C.byref(snapshot)), 0)
        self.log_destroy(snapshot)

    def discovery_bounds(self):
        return DiscoveryLimits(256, 256, 4096, 65536, 1048576, 16777216)

    def test_discovery_polling_detached_names_types_and_lifetime(self):
        self.create_pair()
        self.complete(1)
        calls = self.calls
        self.assertEqual(self.begin_discovery(self.client, self.discovery_bounds(), 60000), 0)
        self.assertEqual(self.calls, calls)
        snapshot = P(1234)
        self.assertEqual(self.take_discovery(self.client, C.byref(snapshot)), 6)
        self.assertEqual(snapshot.value, 1234)
        event = self.complete(11)
        self.assertEqual(event.invoke_id, 1)
        self.assertEqual(self.take_discovery(self.client, None), 1)
        self.assertEqual(self.take_discovery(self.client, C.cast(self.client, C.POINTER(P))), 1)
        self.assertEqual(self.take_discovery(self.client, C.byref(snapshot)), 0)
        again = P(1234)
        self.assertEqual(self.take_discovery(self.client, C.byref(again)), 6)
        self.assertEqual(again.value, 1234)
        try:
            calls = self.calls
            count = Z()
            name = iec.Span()
            self.assertEqual(self.discovery_count(snapshot, C.byref(count)), 0)
            self.assertEqual(count.value, 1)
            self.assertEqual(self.discovery_name(snapshot, 0, C.byref(name)), 0)
            self.assertEqual(C.string_at(name.data, name.length), b"TestIEDLD0")
            self.assertEqual(self.discovery_variables(snapshot, 0, C.byref(count)), 0)
            self.assertGreater(count.value, 1)
            selected = None
            for index in range(count.value):
                row = DiscoveredVariable()
                self.assertEqual(self.discovery_variable(snapshot, 0, index, C.byref(row)), 0)
                if C.string_at(row.name.data, row.name.length) == b"LLN0$ST$Mod$stVal":
                    selected = row
            self.assertIsNotNone(selected)
            self.assertEqual(C.string_at(selected.type_description.data, selected.type_description.length), b"\x83\x00")
            self.assertEqual(selected.deletable, 0)
            count.value = 1234
            self.assertEqual(self.discovery_variables(snapshot, 1000, C.byref(count)), 1)
            self.assertEqual(count.value, 1234)
            self.assertEqual(self.calls, calls)
            self.client_destroy(self.client)
            self.client = P()
            self.assertEqual(C.string_at(selected.name.data, selected.name.length), b"LLN0$ST$Mod$stVal")
            self.assertEqual(self.discovery_count(snapshot, C.byref(count)), 0)
        finally:
            self.discovery_destroy(snapshot)

    def test_discovery_polling_whole_scan_and_schema_quotas_allow_reuse(self):
        self.create_pair()
        self.complete(1)
        for field in ("pages", "variables", "type_nodes", "identifier_bytes", "type_bytes"):
            bounds = self.discovery_bounds()
            setattr(bounds, field, 1)
            self.assertEqual(self.begin_discovery(self.client, bounds, 60000), 0)
            self.complete(11, 8)
            snapshot = P(1234)
            self.assertEqual(self.take_discovery(self.client, C.byref(snapshot)), 6)
            self.assertEqual(snapshot.value, 1234)
            self.assertEqual(self.begin_read(), 0)
            self.complete(2)
        self.assertEqual(self.dropped[1], 0)

    def test_discovery_polling_validation_busy_and_result_invalidation(self):
        self.create_pair()
        self.complete(1)
        for field, _ in DiscoveryLimits._fields_:
            bounds = self.discovery_bounds()
            setattr(bounds, field, 0)
            calls = self.calls
            self.assertEqual(self.begin_discovery(self.client, bounds, 5000), 1)
            self.assertEqual(self.calls, calls)
        self.assertEqual(self.begin_discovery(self.client, self.discovery_bounds(), 60000), 0)
        calls = self.calls
        self.assertEqual(self.begin_read(), 6)
        self.assertEqual(self.begin_discovery(self.client, self.discovery_bounds(), 5000), 6)
        callback = DiscoveryCallback(lambda *_: 1)
        self.assertEqual(self.old_discovery(self.client, callback, None, 5000), 6)
        self.assertEqual(self.calls, calls)
        self.complete(11)
        self.assertEqual(self.begin_discovery(self.client, DiscoveryLimits(), 5000), 1)
        snapshot = P()
        self.assertEqual(self.take_discovery(self.client, C.byref(snapshot)), 0)
        self.discovery_destroy(snapshot)
        self.assertEqual(self.begin_discovery(self.client, self.discovery_bounds(), 60000), 0)
        self.complete(11)
        self.assertEqual(self.begin_read(), 0)
        self.complete(2)
        snapshot = P(1234)
        self.assertEqual(self.take_discovery(self.client, C.byref(snapshot)), 6)
        self.assertEqual(snapshot.value, 1234)

    def test_discovery_polling_remote_refusal_preserves_association(self):
        self.create_pair()
        self.complete(1)
        self.service_allowed = False
        self.assertEqual(self.begin_discovery(self.client, self.discovery_bounds(), 5000), 0)
        self.complete(11, 7)
        self.service_allowed = True
        self.assertEqual(self.begin_read(), 0)
        self.complete(2)
        self.assertEqual(self.dropped[1], 0)

    def test_discovery_polling_cancellation_is_terminal(self):
        self.create_pair(token=True)
        self.complete(1)
        self.assertEqual(self.begin_discovery(self.client, self.discovery_bounds(), 5000), 0)
        self.assertEqual(self.token_cancel(self.token), 0)
        self.complete(11, 8)
        error = iec.ClientError()
        self.assertEqual(self.error(self.client, C.byref(error)), 0)
        self.assertEqual(error.kind, 4)
        self.assertEqual(self.dropped[1], 1)

    def test_discovery_polling_fixed_deadline_and_no_partial_snapshot(self):
        self.create_pair()
        self.complete(1)
        self.assertEqual(self.begin_discovery(self.client, self.discovery_bounds(), 10), 0)
        self.now += 11
        event = self.turn(server=False)
        self.assertEqual((event.kind,event.operation,event.status), (2,11,8))
        error = iec.ClientError()
        self.assertEqual(self.error(self.client, C.byref(error)), 0)
        self.assertEqual(error.kind, 5)
        self.assertEqual(self.dropped[1], 1)
        snapshot = P(1234)
        self.assertEqual(self.take_discovery(self.client, C.byref(snapshot)), 6)
        self.assertEqual(snapshot.value, 1234)
        self.assertEqual(self.poll(self.client, C.byref(Event())), 6)

    def test_discovery_polling_forwards_reports(self):
        self.create_log_pair()
        self.assertEqual(self.reports(self.client, self.cb_report, None), 0)
        for field in ("Resv", "RptEna"):
            self.assertEqual(self.begin_write(field), 0)
            self.complete(3)
        name, a = iec._span("TestIEDLD0/LLN0.Mod.stVal")
        fc, b = iec._span("ST")
        value, c = iec._span(b"\x83\x01\x01")
        self.assertEqual(self.update(self.server, name, fc, value), 0)
        reports = len(self.received_reports)
        self.assertEqual(self.begin_discovery(self.client, self.discovery_bounds(), 60000), 0)
        self.complete(11)
        self.assertGreater(len(self.received_reports), reports)
        snapshot = P()
        self.assertEqual(self.take_discovery(self.client, C.byref(snapshot)), 0)
        self.discovery_destroy(snapshot)

    def subscription_config(self, reserve=None, resume=False, report_id="compound"):
        data_set, a = iec._span("TestIEDLD0/LLN0$events")
        report, b = iec._span(report_id)
        config = BrcbSubscriptionConfig(data_set=data_set, report_id=report,
            optional_fields=(C.c_uint8 * 2)(0x40, 0), trigger_options=0x44,
            reserve=int(reserve is not None), reservation_seconds=reserve or 0, resume=int(resume))
        return config, (a, b)

    def begin_subscription(self, reserve=None, resume=False, report_id="compound", timeout=60000):
        address, a = self.rcb(True)
        config, b = self.subscription_config(reserve, resume, report_id)
        return self.brcb_subscription(self.client, address, config, timeout)

    def control_pair(self, mode=1, token=False):
        xml = self.model_xml.replace(b'<DO name="Mod" type="sps"/>',b'<DO name="Mod" type="sps"/><DO name="Switch" type="ctl"/>')
        types = b'<DOType id="ctl" cdc="SPC"><DA name="ctlModel" bType="INT8" fc="CF"><Val>'+str(mode).encode()+b'</Val></DA><DA name="Oper" bType="Struct" type="cmd" fc="CO"/><DA name="SBOw" bType="Struct" type="cmd" fc="CO"/><DA name="Cancel" bType="Struct" type="cmd" fc="CO"/><DA name="SBO" bType="VisString129" fc="CO"/></DOType><DAType id="cmd"><BDA name="ctlVal" bType="BOOLEAN"/><BDA name="origin" bType="Struct" type="origin"/><BDA name="ctlNum" bType="INT8U"/><BDA name="T" bType="Timestamp"/><BDA name="Test" bType="BOOLEAN"/><BDA name="Check" bType="Check"/><BDA name="operTm" bType="Timestamp"/></DAType><DAType id="origin"><BDA name="orCat" bType="INT8"/><BDA name="orIdent" bType="Octet64"/></DAType>'
        xml = xml.replace(b'</DataTypeTemplates>',types+b'</DataTypeTemplates>')
        xml, a = iec._span(xml)
        self.control_xml_storage = a
        self.model.xml = xml
        self.create_pair(token=token,control_mode=mode)
        self.complete(1)
        utc, keep = iec._span((1700000000).to_bytes(4,"big")+bytes(4))
        self.assertEqual(self.set_utc(self.server,utc),0)
        self.assertEqual(self.reports(self.client,self.cb_report,None),0)
        name, keep = iec._span("TestIEDLD0/LLN0.Switch")
        self.assertEqual(self.control_open(self.client,name,5000),0)
        self.complete(14)

    def control_input(self):
        value, a = iec._span(b"\x83\x01\xff")
        origin, b = iec._span(b"operator")
        return ControlCommand(value,1,origin,(C.c_uint8*8)(),0,0,0),(a,b)

    def begin_control(self, action, command=None, time=None, timeout=5000):
        if command is None:
            command, keep = self.control_input()
        schedule, keep_time = iec._span(time or b"")
        return self.control_begin(self.client,action,command,schedule,timeout)

    def control_completed(self, mode):
        self.control_pair(mode)
        if mode in (2,4):
            self.assertEqual(self.begin_control(1),0)
            self.complete(15)
            result = ControlOutcome()
            self.assertEqual(self.control_result(self.client,C.byref(result)),0)
            self.assertEqual(result.kind,0)
        command, keep = self.control_input()
        calls = self.calls
        self.assertEqual(self.begin_control(2,command),0)
        self.assertEqual(self.calls,calls)
        self.assertEqual(self.begin_control(2),6)
        C.memset(command.value.data,0,command.value.length) # accepted operation owns ctlVal
        self.complete(15)
        self.assertEqual(len(self.actuations),1)
        self.assertEqual(self.actuations[0][2:],(b"\x83\x01\xff",b"operator"))
        result = ControlOutcome()
        self.assertEqual(self.control_result(self.client,C.byref(result)),0)
        self.assertEqual(result.kind,0 if mode>=3 else 1)
        if mode>=3:
            association, number, *_ = self.actuations[0]
            reference, keep = iec._span("TestIEDLD0/LLN0$CO$Switch")
            self.assertEqual(self.complete_control(self.server,reference,association,number,1,0),0)
            self.assertEqual(self.begin_control(4),0)
            self.assertEqual(self.control_result(self.client,C.byref(result)),6)
            self.complete(15)
            self.assertEqual(self.control_result(self.client,C.byref(result)),0)
            self.assertEqual(result.kind,2)
        calls = (self.calls,self.clock_calls)
        self.assertEqual(self.control_reconcile(self.client,6),0)
        self.assertEqual((self.calls,self.clock_calls),calls)
        self.assertEqual(self.begin_read(),0)
        self.complete(2)
        self.assertEqual(self.dropped[1],0)

    def test_control_polling_direct_normal(self):
        self.control_completed(1)
    def test_control_polling_sbo_normal(self):
        self.control_completed(2)
    def test_control_polling_direct_enhanced(self):
        self.control_completed(3)
    def test_control_polling_sbo_enhanced(self):
        self.control_completed(4)

    def test_control_polling_negative_termination_retains_finished_session(self):
        self.control_pair(3)
        self.assertEqual(self.begin_control(2),0)
        self.complete(15)
        association, number, *_ = self.actuations[0]
        reference, keep = iec._span("TestIEDLD0/LLN0$CO$Switch")
        self.assertEqual(self.complete_control(self.server,reference,association,number,0,23),0)
        self.assertEqual(self.begin_control(4),0)
        self.complete(15,7)
        result = ControlOutcome()
        self.assertEqual(self.control_result(self.client,C.byref(result)),0)
        self.assertEqual((result.kind,result.additional_cause),(3,23))
        self.assertEqual(self.dropped[1],0)
        calls = (self.calls,self.clock_calls)
        self.assertEqual(self.control_reconcile(self.client,6),0)
        self.assertEqual((self.calls,self.clock_calls),calls)

    def test_control_polling_local_selection_guard_and_scheduled_cancel(self):
        self.control_pair(2)
        self.assertEqual(self.begin_control(2),8)
        self.assertEqual(self.begin_control(1),0)
        self.complete(15)
        future = (1700000100).to_bytes(4,"big")+bytes(4)
        # Selection must include exactly the intended schedule.
        self.assertEqual(self.begin_control(2,time=future),8)
        self.assertEqual(self.begin_control(3),0)
        self.complete(15)
        self.assertEqual(self.begin_control(1,time=future),0)
        self.complete(15)
        self.assertEqual(self.begin_control(2,time=future),0)
        self.complete(15)
        self.assertEqual(self.actuations,[])
        self.assertEqual(self.begin_control(3,time=future),0)
        self.complete(15)
        result = ControlOutcome()
        self.assertEqual(self.control_result(self.client,C.byref(result)),0)
        self.assertEqual(result.kind,0)
        calls = (self.calls,self.clock_calls)
        self.assertEqual(self.control_reconcile(self.client,6),0)
        self.assertEqual((self.calls,self.clock_calls),calls)

    def test_control_polling_cancellation_disposes_without_actuation(self):
        self.control_pair(1,token=True)
        self.assertEqual(self.begin_control(2),0)
        self.assertEqual(self.token_cancel(self.token),0)
        self.complete(15,8)
        self.assertEqual(self.actuations,[])
        self.assertEqual(self.dropped[1],1)

    def test_control_polling_normal_scheduled_reconcile_after_observed_actuation(self):
        self.control_pair(1)
        future = (1700000100).to_bytes(4,"big")+bytes(4)
        self.assertEqual(self.begin_control(2,time=future),0)
        self.complete(15)
        self.assertEqual(self.actuations,[])
        self.assertEqual(self.control_reconcile(self.client,6),8)
        utc, keep = iec._span(future)
        self.assertEqual(self.set_utc(self.server,utc),0)
        self.now += 100000  # accepted UTC schedule was converted to a monotonic deadline
        event = U()
        for _ in range(10):
            self.assertEqual(self.server_poll(self.server,C.byref(event)),0)
            if self.actuations:
                break
        self.assertEqual(len(self.actuations),1)
        calls = (self.calls,self.clock_calls)
        self.assertEqual(self.control_reconcile(self.client,5),0)
        self.assertEqual(self.control_reconcile(self.client,5),8)
        self.assertEqual(self.control_reconcile(self.client,6),0)
        self.assertEqual((self.calls,self.clock_calls),calls)

    def test_control_polling_argument_and_outcome_guards_preserve_session(self):
        self.control_pair(1)
        result = ControlOutcome(99,88,77)
        self.assertEqual(self.control_result(self.client,C.byref(result)),6)
        self.assertEqual((result.kind,result.error,result.additional_cause),(99,88,77))
        self.assertEqual(self.control_result(self.client,None),1)
        self.assertEqual(self.begin_control(9),1)
        command, keep = self.control_input()
        command.test = 2
        self.assertEqual(self.begin_control(2,command),1)
        command.test = 0
        self.assertEqual(self.begin_control(2,command,time=bytes(7)),1)
        self.assertEqual(self.begin_control(3,command),8)
        self.assertEqual(self.begin_control(4),8)
        calls = self.calls
        self.assertEqual(self.begin_control(2,command),0)
        self.assertEqual(self.calls,calls)
        self.assertEqual(self.control_finish(self.client,6,ControlCommand(),iec.Span(),5000,C.byref(result)),6)
        self.assertEqual(self.control_result(self.client,C.byref(result)),6)
        self.complete(15)
        self.assertEqual(len(self.actuations),1)

    def test_control_polling_actuation_refusal_disconnects_without_replay(self):
        self.control_pair(3)
        self.actuation_status = 23
        self.assertEqual(self.begin_control(2),0)
        self.complete(15,7)
        self.assertEqual(len(self.actuations),1)
        self.assertEqual(self.dropped[1],1)
        result = ControlOutcome()
        self.assertEqual(self.control_result(self.client,C.byref(result)),0)
        self.assertEqual(self.begin_control(2),6)

    def test_control_polling_termination_timeout_disposes_uncertain_command(self):
        self.control_pair(3)
        self.assertEqual(self.begin_control(2),0)
        self.complete(15)
        self.assertEqual(self.begin_control(4,timeout=10),0)
        self.now += 11
        event = self.turn(server=False)
        self.assertEqual((event.kind,event.operation,event.status),(2,15,8))
        self.assertEqual(len(self.actuations),1)
        self.assertEqual(self.dropped[1],1)

    def test_control_open_queues_without_io_and_remote_refusal_preserves_client(self):
        self.subscription_pair()
        name, keep = iec._span(b"TestIEDLD0/XCBR1.Pos")
        calls = self.calls
        self.assertEqual(self.control_open(self.client, name, 5000), 0)
        self.assertEqual(self.calls, calls)
        self.assertEqual(self.control_open(self.client, name, 5000), 6)
        self.assertEqual(self.old_control_open(self.client, name, 5000), 6)
        event = self.complete(14, 7)
        self.assertEqual(event.invoke_id, 1)
        self.assertEqual(self.dropped[1], 0)
        self.assertEqual(self.begin_read(), 0)
        self.complete(2)

    def test_control_open_requires_report_sink_and_valid_reference(self):
        self.create_pair()
        self.complete(1)
        name, keep = iec._span(b"TestIEDLD0/XCBR1.Pos")
        self.assertEqual(self.control_open(self.client, name, 5000), 6)
        self.assertEqual(self.reports(self.client, self.cb_report, None), 0)
        invalid, keep_invalid = iec._span(b"not-a-reference")
        calls = self.calls
        self.assertEqual(self.control_open(self.client, invalid, 5000), 8)
        self.assertEqual(self.calls, calls)
        self.assertEqual(self.begin_read(), 0)
        self.complete(2)

    def test_control_open_cancel_and_deadline_publish_no_session(self):
        for cancel in (False, True):
            if self.client or self.server:
                self.cleanup()
                self.client, self.server, self.token = P(), P(), P()
                self.calls = self.accept_calls = 0
                self.rx = {1: bytearray(), 2: bytearray()}
                self.eof = {1: False, 2: False}
                self.available = True
                self.dropped = {1: 0, 2: 0, 3: 0}
            self.subscription_pair(token=cancel)
            name, keep = iec._span(b"TestIEDLD0/XCBR1.Pos")
            self.assertEqual(self.control_open(self.client, name, 10), 0)
            if cancel:
                self.assertEqual(self.token_cancel(self.token), 0)
            else:
                self.now += 11
            event = self.turn(server=False)
            self.assertEqual((event.kind,event.operation,event.status), (2,14,8))
            self.assertEqual(self.dropped[1], 1)

    def subscription_pair(self, token=False):
        self.create_pair(token=token)
        self.complete(1)
        utc, a = iec._span((1700000000).to_bytes(4, "big") + bytes(4))
        self.assertEqual(self.set_utc(self.server, utc), 0)
        self.assertEqual(self.reports(self.client, self.cb_report, None), 0)

    def snapshot_subscription(self, token=False):
        self.subscription_pair(token=token)
        address, a = self.rcb(True)
        config, b = self.subscription_config()
        config.optional_fields[:] = (0x5b,0x80)  # SqNum/reason/DatSet/ConfRev/EntryID/overflow
        self.assertEqual(self.brcb_subscription(self.client,address,config,5000),0)
        self.complete(12)

    def begin_snapshot(self, limits=None, dataset="TestIEDLD0/LLN0$events", timeout=5000):
        dataset, keep = iec._span(dataset)
        return self.brcb_snapshot(self.client,dataset,limits or BrcbSnapshotLimits(1,64,1024*1024,2),timeout)

    def buffered_baseline(self, token=False):
        self.snapshot_subscription(token=token)
        self.assertEqual(self.begin_snapshot(),0)
        self.complete(16)
        self.buffered_result(True)

    def buffered_result(self, recovered):
        out = P()
        flag = C.c_uint8(99)
        self.assertEqual(self.take_brcb_report(self.client,C.byref(out),C.byref(flag)),0)
        try:
            self.assertEqual(flag.value,int(recovered))
            metadata = ReportMetadata()
            self.assertEqual(self.snapshot_metadata(out,C.byref(metadata)),0)
            self.assertEqual(metadata.needs_recovery,0)
            return metadata
        finally:
            self.snapshot_destroy(out)

    def buffered_change(self, value):
        name, a = iec._span("TestIEDLD0/LLN0.Mod.stVal")
        fc, b = iec._span("ST")
        encoded, c = iec._span(b"\x83\x01"+(b"\xff" if value else b"\x00"))
        self.assertEqual(self.update(self.server,name,fc,encoded),0)

    def idle_report(self):
        count = len(self.received_reports)
        for _ in range(2000):
            self.turn()
            if len(self.received_reports)>count:
                return
        self.fail("idle report missing")

    def resumed_baseline_flow(self, resume):
        self.snapshot_subscription()
        self.assertEqual(self.begin_snapshot(),0)
        self.complete(16)
        previous = P()
        flag = C.c_uint8()
        self.assertEqual(self.take_brcb_report(self.client,C.byref(previous),C.byref(flag)),0)
        try:
            metadata = ReportMetadata()
            self.assertEqual(self.snapshot_metadata(previous,C.byref(metadata)),0)
            dataset, keep = iec._span("TestIEDLD0/LLN0$events")
            bounds = BrcbSnapshotLimits(1,64,1024*1024,2)
            calls = (self.calls,self.clock_calls)
            self.assertEqual(self.restore_brcb_baseline(self.client,previous,dataset,bounds),8)
            self.assertEqual((self.calls,self.clock_calls),calls)
            self.assertEqual(self.brcb_release(self.client,5000),0)
            self.complete(13)
            address, a = self.rcb(True)
            config, b = self.subscription_config(resume=resume)
            config.optional_fields[:] = (0x5b,0x80)
            config.entry_id[:] = tuple(metadata.entry_id)
            self.assertEqual(self.brcb_subscription(self.client,address,config,5000),0)
            self.complete(12)
            wrong, keep_wrong = iec._span("TestIEDLD0/LLN0$other")
            calls = (self.calls,self.clock_calls)
            self.assertEqual(self.restore_brcb_baseline(self.client,previous,wrong,bounds),8)
            self.assertEqual(self.restore_brcb_baseline(self.client,None,dataset,bounds),1)
            self.assertEqual(self.restore_brcb_baseline(self.client,previous,dataset,bounds),0 if resume else 8)
            self.assertEqual((self.calls,self.clock_calls),calls)
            if resume:
                self.assertEqual(self.restore_brcb_baseline(self.client,previous,dataset,bounds),8)
                self.assertEqual(self.next_brcb_report(self.client,5000),0)
                self.buffered_change(True)
                event = self.complete(17)
                self.assertEqual(event.invoke_id,0)
                result = P()
                self.assertEqual(self.take_brcb_report(self.client,C.byref(result),C.byref(flag)),0)
                self.snapshot_destroy(result)
            else:
                self.assertEqual(self.next_brcb_report(self.client,5000),8)
                self.assertEqual(self.begin_snapshot(),0)
                self.complete(16)
                self.buffered_result(True)
        finally:
            self.snapshot_destroy(previous)

    def test_brcb_next_report_acknowledged_resume_restores_baseline_without_io(self):
        self.resumed_baseline_flow(True)

    def test_brcb_next_report_fresh_subscription_cannot_claim_saved_resume(self):
        self.resumed_baseline_flow(False)

    def test_brcb_next_report_continuous_without_gi_and_repeated_ownership(self):
        self.buffered_baseline()
        for value in (True,False):
            calls = self.calls
            self.assertEqual(self.next_brcb_report(self.client,5000),0)
            self.assertEqual(self.calls,calls)
            self.buffered_change(value)
            event = self.complete(17)
            self.assertEqual(event.invoke_id,0)
            self.assertEqual(self.buffered_result(False).included,1)
        self.assertEqual(self.brcb_release(self.client,5000),0)
        self.complete(13)

    def test_brcb_next_report_idle_capture_delivers_without_io(self):
        self.buffered_baseline()
        self.buffered_change(True)
        self.idle_report()
        self.assertEqual(self.next_brcb_report(self.client,5000),0)
        calls = self.calls
        event = self.turn(server=False)
        self.assertEqual((event.kind,event.operation,event.status),(2,17,0))
        self.assertEqual(self.calls,calls)
        self.buffered_result(False)

    def test_brcb_next_report_captures_during_another_polling_read(self):
        self.buffered_baseline()
        self.buffered_change(True)
        server_event = U()
        for _ in range(30):
            self.assertEqual(self.server_poll(self.server,C.byref(server_event)),0)
        self.assertEqual(self.begin_read(),0)
        self.complete(2)
        self.assertTrue(self.received_reports)
        self.assertEqual(self.next_brcb_report(self.client,5000),0)
        self.complete(17)
        self.buffered_result(False)

    def test_brcb_next_report_captures_during_legacy_blocking_read(self):
        self.buffered_baseline()
        self.buffered_change(True)
        before = len(self.received_reports)
        name, a = iec._span("TestIEDLD0/LLN0.Mod.stVal")
        fc, b = iec._span("ST")
        self.drive_server_on_read = True
        try:
            self.assertEqual(self.old_read(self.client,name,fc,5000),0)
        finally:
            self.drive_server_on_read = False
        self.assertTrue(self.blocking_server_status)
        self.assertEqual(set(self.blocking_server_status),{0})
        self.assertGreater(len(self.received_reports),before)
        self.assertEqual(self.next_brcb_report(self.client,5000),0)
        calls = self.calls
        event = self.turn(server=False)
        self.assertEqual((event.kind,event.operation,event.status),(2,17,0))
        self.assertEqual(self.calls,calls)
        self.buffered_result(False)

    def test_brcb_next_report_captures_during_legacy_idle_poll(self):
        self.buffered_baseline()
        self.buffered_change(True)
        before = len(self.received_reports)
        for _ in range(2000):
            event = U()
            self.assertEqual(self.server_poll(self.server,C.byref(event)),0)
            self.assertEqual(self.old_poll(self.client),0)
            if len(self.received_reports)>before:
                break
        else:
            self.fail("legacy idle report missing")
        self.assertEqual(self.next_brcb_report(self.client,5000),0)
        calls = self.calls
        event = self.turn(server=False)
        self.assertEqual((event.kind,event.operation,event.status),(2,17,0))
        self.assertEqual(self.calls,calls)
        self.buffered_result(False)

    def test_brcb_next_report_single_slot_overflow_requires_gi(self):
        self.buffered_baseline()
        self.buffered_change(True)
        self.idle_report()
        self.buffered_change(False)
        self.idle_report()
        self.assertEqual(self.next_brcb_report(self.client,5000),0)
        event = self.complete(17)
        self.assertNotEqual(event.invoke_id,0)
        self.buffered_result(True)

    def test_brcb_next_report_baseline_pending_and_overlap_guards(self):
        self.snapshot_subscription()
        self.assertEqual(self.next_brcb_report(self.client,5000),8)
        self.assertEqual(self.begin_snapshot(),0)
        self.complete(16)
        out = P(123)
        self.assertEqual(self.take_brcb_report(self.client,C.byref(out),C.cast(C.byref(out),C.POINTER(C.c_uint8))),1)
        self.assertEqual(out.value,123)
        self.buffered_result(True)
        self.assertEqual(self.next_brcb_report(self.client,5000),0)
        flag = C.c_uint8(99)
        self.assertEqual(self.take_brcb_report(self.client,C.byref(out),C.byref(flag)),6)
        self.assertEqual((out.value,flag.value),(123,99))
        self.assertEqual(self.begin_read(),6)
        self.buffered_change(True)
        self.complete(17)
        self.buffered_result(False)

    def test_brcb_next_report_cancel_discards_wait_and_session(self):
        self.buffered_baseline(token=True)
        self.assertEqual(self.next_brcb_report(self.client,5000),0)
        self.assertEqual(self.token_cancel(self.token),0)
        self.complete(17,8)
        self.assertEqual(self.dropped[1],1)

    def test_brcb_snapshot_publishes_detached_complete_gi_and_preserves_release(self):
        self.snapshot_subscription()
        calls = self.calls
        self.assertEqual(self.begin_snapshot(),0)
        self.assertEqual(self.calls,calls)
        out = P(123)
        self.assertEqual(self.take_brcb_snapshot(self.client,C.byref(out)),6)
        self.assertEqual(out.value,123)
        self.assertEqual(self.brcb_release(self.client,5000),6)
        self.complete(16)
        self.assertEqual(self.take_brcb_snapshot(self.client,C.byref(out)),0)
        try:
            metadata = ReportMetadata()
            self.assertEqual(self.snapshot_metadata(out,C.byref(metadata)),0)
            self.assertEqual((metadata.included,metadata.needs_recovery),(1,0))
            self.assertTrue(metadata.flags & 4)
            other = P(123)
            self.assertEqual(self.take_brcb_snapshot(self.client,C.byref(other)),6)
            self.assertEqual(other.value,123)
            self.assertEqual(self.brcb_release(self.client,5000),0)
            self.complete(13)
            self.client_destroy(self.client)
            self.client = P()
            self.assertEqual(self.snapshot_metadata(out,C.byref(metadata)),0)
        finally:
            self.snapshot_destroy(out)

    def test_brcb_snapshot_two_explicit_gi_operations_and_untaken_replacement(self):
        self.snapshot_subscription()
        self.assertEqual(self.begin_snapshot(),0)
        self.complete(16)
        self.assertEqual(self.begin_snapshot(),0)
        self.complete(16)
        out = P()
        self.assertEqual(self.take_brcb_snapshot(self.client,C.byref(out)),0)
        self.snapshot_destroy(out)

    def test_brcb_snapshot_limits_and_output_guards_preserve_session(self):
        self.snapshot_subscription()
        self.assertEqual(self.take_brcb_snapshot(self.client,None),1)
        for limits in (BrcbSnapshotLimits(0,1,1,1),BrcbSnapshotLimits(1,65,1,1),BrcbSnapshotLimits(1,1,1048577,1),BrcbSnapshotLimits(1,1,1,0)):
            self.assertEqual(self.begin_snapshot(limits),1)
        self.assertEqual(self.begin_snapshot(),0)
        self.complete(16)
        out = P()
        self.assertEqual(self.take_brcb_snapshot(self.client,C.byref(out)),0)
        self.snapshot_destroy(out)

    def test_brcb_snapshot_byte_budget_exhaustion_publishes_nothing(self):
        self.snapshot_subscription()
        self.assertEqual(self.begin_snapshot(BrcbSnapshotLimits(1,1,1,2)),0)
        self.complete(16,8)
        out = P(123)
        self.assertEqual(self.take_brcb_snapshot(self.client,C.byref(out)),6)
        self.assertEqual(out.value,123)
        self.assertEqual(self.dropped[1],1)

    def test_brcb_snapshot_cancel_disposes_owned_session(self):
        self.snapshot_subscription(token=True)
        self.assertEqual(self.begin_snapshot(),0)
        self.assertEqual(self.token_cancel(self.token),0)
        self.complete(16,8)
        self.assertEqual(self.dropped[1],1)

    def test_brcb_snapshot_timeout_disposes_without_publication(self):
        self.snapshot_subscription()
        self.assertEqual(self.begin_snapshot(timeout=10),0)
        self.now += 11
        event = self.turn(server=False)
        self.assertEqual((event.kind,event.operation,event.status),(2,16,8))
        self.assertEqual(self.dropped[1],1)

    def test_brcb_compound_configure_enable_gi_and_release(self):
        self.subscription_pair()
        calls = self.calls
        self.assertEqual(self.begin_subscription(), 0)
        self.assertEqual(self.calls, calls)
        self.assertEqual(self.begin_read(), 6)
        event = self.complete(12)
        self.assertEqual(event.invoke_id, 1)
        self.assertEqual(self.begin_subscription(), 6)
        self.assertEqual(self.buffered_read("RptEna"), 0)
        self.complete(2)
        self.assertEqual(self.copied_result(), b"\x83\x01\xff")
        self.assertEqual(self.buffered_write("GI", b"\x83\x01\x01"), 0)
        self.complete(3)
        for _ in range(300):
            if self.received_reports: break
            self.turn()
        self.assertTrue(self.received_reports)
        calls = self.calls
        self.assertEqual(self.brcb_release(self.client, 5000), 0)
        self.assertEqual(self.calls, calls)
        self.complete(13)
        self.assertEqual(self.brcb_release(self.client, 5000), 6)
        for field, expected in [("RptEna", b"\x83\x01\x00"), ("ResvTms", b"\x85\x01\x00")]:
            self.assertEqual(self.buffered_read(field), 0)
            self.complete(2)
            self.assertEqual(self.copied_result(), expected)

    def test_brcb_compound_resume_verifies_config_before_mutation(self):
        self.subscription_pair()
        self.assertEqual(self.begin_subscription(), 0)
        self.complete(12)
        self.assertEqual(self.brcb_release(self.client, 5000), 0)
        self.complete(13)
        self.assertEqual(self.begin_subscription(resume=True, report_id="different"), 0)
        self.complete(12, 8)
        self.assertEqual(self.dropped[1], 0)
        self.assertEqual(self.buffered_read("ResvTms"), 0)
        self.complete(2)
        self.assertEqual(self.copied_result(), b"\x85\x01\x00")
        self.assertEqual(self.begin_subscription(resume=True), 0)
        self.complete(12)
        self.assertEqual(self.brcb_release(self.client, 5000), 0)
        self.complete(13)

    def test_brcb_compound_without_optional_reservation(self):
        self.subscription_pair()
        self.assertEqual(self.begin_subscription(reserve=None), 0)
        self.complete(12)
        self.assertEqual(self.brcb_release(self.client, 5000), 0)
        self.complete(13)
        self.assertEqual(self.begin_subscription(reserve=None), 0)
        self.complete(12)
        self.assertEqual(self.brcb_release(self.client, 5000), 0)
        self.complete(13)

    def test_brcb_compound_local_validation_and_missing_report_sink(self):
        self.create_pair()
        self.complete(1)
        calls = self.calls
        self.assertEqual(self.begin_subscription(), 6)
        self.assertEqual(self.brcb_release(self.client, 5000), 6)
        self.assertEqual(self.reports(self.client, self.cb_report, None), 0)
        for reservation in (0, -2):
            self.assertEqual(self.begin_subscription(reserve=reservation), 1)
        address, a = self.rcb(True)
        config, b = self.subscription_config()
        config.optional_fields[0] = 0x80
        self.assertEqual(self.brcb_subscription(self.client, address, config, 5000), 1)
        self.assertEqual(self.calls, calls)

    def test_brcb_compound_refusal_before_mutation_keeps_association(self):
        self.subscription_pair()
        self.service_allowed = False
        self.assertEqual(self.begin_subscription(), 0)
        self.complete(12, 7)
        self.service_allowed = True
        self.assertEqual(self.begin_read(), 0)
        self.complete(2)
        self.assertEqual(self.dropped[1], 0)

    def test_brcb_compound_refusal_after_mutation_queue_disconnects(self):
        self.subscription_pair()
        self.assertEqual(self.begin_subscription(reserve=60), 0)
        for _ in range(1000):
            if b"ResvTms" in self.rx[2]: break
            self.turn()
        else: self.fail("reservation request was not queued")
        self.service_allowed = False
        self.complete(12, 7)
        self.assertEqual(self.dropped[1], 1)
        self.assertEqual(self.begin_read(), 6)

    def test_brcb_compound_cancellation_disposes_unfinished_setup(self):
        self.subscription_pair(token=True)
        self.assertEqual(self.begin_subscription(), 0)
        self.assertEqual(self.token_cancel(self.token), 0)
        self.complete(12, 8)
        error = iec.ClientError()
        self.assertEqual(self.error(self.client, C.byref(error)), 0)
        self.assertEqual(error.kind, 4)
        self.assertEqual(self.dropped[1], 1)

    def test_brcb_compound_expired_deadline_disposes_setup(self):
        self.subscription_pair()
        self.assertEqual(self.begin_subscription(timeout=10), 0)
        self.now += 11
        event = self.turn(server=False)
        self.assertEqual((event.kind,event.operation,event.status), (2,12,8))
        error = iec.ClientError()
        self.assertEqual(self.error(self.client, C.byref(error)), 0)
        self.assertEqual(error.kind, 5)
        self.assertEqual(self.dropped[1], 1)

    def test_brcb_compound_anonymous_reservation_refusal_is_explicit(self):
        self.subscription_pair()
        self.assertEqual(self.begin_subscription(reserve=60), 0)
        self.complete(12, 7)
        self.assertEqual(self.dropped[1], 1)

    def test_brcb_compound_release_cancellation_disposes_active_ownership(self):
        self.subscription_pair(token=True)
        self.assertEqual(self.begin_subscription(), 0)
        self.complete(12)
        self.assertEqual(self.brcb_release(self.client, 5000), 0)
        self.assertEqual(self.token_cancel(self.token), 0)
        self.complete(13, 8)
        error = iec.ClientError()
        self.assertEqual(self.error(self.client, C.byref(error)), 0)
        self.assertEqual(error.kind, 4)
        self.assertEqual(self.dropped[1], 1)

    def test_brcb_compound_existing_enabled_state_is_rejected_without_mutation(self):
        self.subscription_pair()
        self.assertEqual(self.buffered_write("RptEna", b"\x83\x01\x01"), 0)
        self.complete(3)
        self.assertEqual(self.begin_subscription(), 0)
        self.complete(12, 8)
        self.assertEqual(self.dropped[1], 0)
        self.assertEqual(self.buffered_read("RptEna"), 0)
        self.complete(2)
        self.assertEqual(self.copied_result(), b"\x83\x01\xff")
        self.assertEqual(self.buffered_write("RptEna", b"\x83\x01\x00"), 0)
        self.complete(3)
