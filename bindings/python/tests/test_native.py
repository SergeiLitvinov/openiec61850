"""Integration of the actual C ABI, Python ownership and live owned server.
Set OPENIEC61850_LIBRARY to the freshly built DLL/shared library; no download or peer required.
"""
import ctypes as C
import gc
import base64
import os
from pathlib import Path
import socket
import subprocess
import struct
import threading
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import openiec61850 as iec

ROOT = Path(__file__).resolve().parents[3]
EXE_SUFFIX = ".exe" if os.name == "nt" else ""
Accept = C.CFUNCTYPE(C.c_uint8, C.c_void_p, C.c_void_p, C.c_size_t)
Authorize = C.CFUNCTYPE(C.c_uint8, C.c_void_p, C.c_uint64, C.c_uint32, C.c_void_p, C.c_size_t)
class RcbAddress(C.Structure):
    _fields_ = [("domain", iec.Span), ("ln", iec.Span), ("name", iec.Span), ("buffered", C.c_uint8)]
class ReportMember(C.Structure):
    _fields_ = [("index", C.c_size_t), ("value", iec.Span), ("failed", C.c_uint8),
                ("access_error", C.c_int64), ("has_reference", C.c_uint8), ("reference", iec.Span),
                ("has_reason", C.c_uint8), ("reason", C.c_uint8)]
class ModelInput(C.Structure):
    _fields_ = [("xml", iec.Span), ("kind", iec.Span), ("edition", C.c_uint32), ("ied", iec.Span), ("ap", iec.Span)]
class Callbacks(C.Structure):
    _fields_ = [("context", C.c_void_p), ("accept", Accept), ("authorize", Authorize)]
class NativeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lib = iec.Library(os.environ["OPENIEC61850_LIBRARY"])
        cls.native = cls.lib.native
        P, U, Z = C.c_void_p, C.c_uint32, C.c_size_t
        def declare(name,args,ret=C.c_int32):
            fn=getattr(cls.native,"openiec61850_"+name);fn.argtypes=args;fn.restype=ret;return fn
        cls.create=staticmethod(declare("ied_server_create_unsecured",[ModelInput,iec.Span,U,Callbacks,C.POINTER(P)]))
        cls.poll=staticmethod(declare("ied_server_poll",[P,C.POINTER(U)]))
        cls.destroy_server=staticmethod(declare("ied_server_destroy",[P],None))
        cls.create_files=staticmethod(declare("memory_files_create",[Z,Z,C.POINTER(P)]))
        cls.put_file=staticmethod(declare("memory_files_put",[P,iec.Span,iec.Span]))
        cls.attach=staticmethod(declare("ied_server_attach_files",[P,P]))
        cls.destroy_files=staticmethod(declare("memory_files_destroy",[P],None))
        cls.stop=threading.Event();cls.poll_errors=[]
        cls.read_barrier = None
        def authorize(context, association, service, reference, length):
            barrier = cls.read_barrier
            if service == 1 and barrier is not None:
                entered, release = barrier
                entered.set()
                return int(release.wait(12))
            return 1
        cls.accept=Accept(lambda *_:1);cls.authorize=Authorize(authorize)
        with socket.socket() as probe:
            probe.bind(("127.0.0.1",0));cls.address=f"127.0.0.1:{probe.getsockname()[1]}"
        xml_text = (ROOT/"crates/openiec61850-scl/tests/fixtures/v1/ed2_1.cid").read_text()
        xml_text = xml_text.replace('<DataSet name=', '<SettingControl numOfSGs="2" actSG="2"/><DataSet name=')
        xml_text = xml_text.replace('<DO name="Mod" type="sps"/>', '<DO name="Mod" type="sps"/><DO name="Setting" type="setting"/>')
        xml_text = xml_text.replace('</DataTypeTemplates>', '<DOType id="setting" cdc="ING"><DA name="setVal" bType="INT32" fc="SG"><Val sGroup="1">11</Val><Val sGroup="2">22</Val></DA></DOType></DataTypeTemplates>')
        xml, a = iec._span(xml_text)
        kind,b=iec._span("cid");ied,c=iec._span("TestIED");ap,d=iec._span("AP1");address,e=iec._span(cls.address)
        cls.server=P()
        assert cls.create(ModelInput(xml,kind,21,ied,ap),address,8,Callbacks(None,cls.accept,cls.authorize),C.byref(cls.server))==0
        files=P();assert cls.create_files(64,32*1024*1024,C.byref(files))==0
        name,f=iec._span("seed.bin");content,g=iec._span(b"owned file seed")
        assert cls.put_file(files,name,content)==0
        assert cls.attach(cls.server,files)==0
        cls.destroy_files(files)
        cls.activations = []
        cls.reject_activation = False
        Activation = C.CFUNCTYPE(C.c_uint16, P, C.c_uint16, C.POINTER(iec.Span), Z)
        def activate(_, group, values, count):
            if cls.reject_activation: return 1
            cls.activations.append((group, [C.string_at(values[i].data,values[i].length) for i in range(count)]))
            return 0
        cls.activation_callback = Activation(activate)
        register_activation = declare("ied_server_setting_activation",[P,iec.Span,Activation,P])
        sgcb,h = iec._span("TestIEDLD0/LLN0.SGCB")
        assert register_activation(cls.server,sgcb,cls.activation_callback,None)==0
        def serve():
            event=U()
            while not cls.stop.is_set():
                status=cls.poll(cls.server,C.byref(event))
                if status: cls.poll_errors.append(status);break
                time.sleep(.0005)
        cls.worker=threading.Thread(target=serve);cls.worker.start()
    @classmethod
    def tearDownClass(cls):
        cls.stop.set();cls.worker.join(3)
        if cls.worker.is_alive(): raise AssertionError("server thread failed to stop")
        cls.destroy_server(cls.server)
        if cls.poll_errors: raise AssertionError(cls.poll_errors)
    @unittest.skipUnless(os.environ.get("OPENIEC61850_DRIVER_CLIENT"), "driver client executable not configured")
    def test_c_poll_driver_bridge(self):
        completed = subprocess.run(
            [os.environ["OPENIEC61850_DRIVER_CLIENT"], self.address.rsplit(":", 1)[1],
             "TestIEDLD0/LLN0.Mod.stVal", "ST"],
            capture_output=True, text=True, timeout=20, check=True)
        self.assertEqual(completed.stdout.strip(), "830100")

    def test_read_result_and_remote_error(self):
        with iec.Client(self.lib,self.address) as client:
            self.assertEqual(client.read("TestIEDLD0/LLN0.Mod.stVal","ST"),b"\x83\x01\x00")
            with self.assertRaises(iec.Error) as caught: client.read("TestIEDLD0/LLN0.Missing.stVal","ST")
            self.assertEqual(caught.exception.status,7)
            self.assertEqual(caught.exception.detail["kind"],1)
            self.assertEqual(client.read("TestIEDLD0/LLN0.Mod.stVal","ST"),b"\x83\x01\x00")
            detail=iec.ClientError();self.assertEqual(self.lib.ied_client_error(client.handle,C.byref(detail)),0)
            self.assertEqual(detail.kind,0);client.close()
    def test_files_zero_chunk_and_multiframe(self):
        with iec.Client(self.lib,self.address) as client:
            self.assertEqual(client.download("seed.bin"),b"owned file seed")
            for count in (0,512,65539):
                payload=bytes(i%251 for i in range(count));name=f"file-{count}.bin"
                budget = 20000 if count > 512 else 5000
                client.upload(name, payload, timeout_ms=budget)
                self.assertEqual(client.download(name, timeout_ms=budget), payload)
                client.delete_file(name)
            client.close()
    @contextmanager
    def held_read(self):
        entered, release = threading.Event(), threading.Event()
        type(self).read_barrier = (entered, release)
        try:
            yield entered
        finally:
            release.set()
            type(self).read_barrier = None

    def test_managed_ied_busy_cancel(self):
        with iec.Cancellation(self.lib) as token, iec.Client(self.lib, self.address, cancellation=token) as client:
            with ThreadPoolExecutor(1) as workers, self.held_read() as entered:
                read = workers.submit(client.read, "TestIEDLD0/LLN0.Mod.stVal", "ST", 10000)
                self.assertTrue(entered.wait(4))
                with self.assertRaisesRegex(RuntimeError, "busy"): client.read("x", "ST")
                with self.assertRaisesRegex(RuntimeError, "busy"): client.destroy()
                token.request()
                with self.assertRaises(iec.Error) as failure: read.result(timeout=3)
                self.assertEqual(failure.exception.detail["kind"], 4)

    def test_managed_ied_buffers_and_lifetime(self):
        token = iec.Cancellation(self.lib)
        with iec.Client(self.lib, self.address, cancellation=token) as client:
            token.destroy()
            token.destroy()
            with self.assertRaises(RuntimeError): token.request()
            payload = bytearray(range(256))
            client.upload("managed.bin", memoryview(payload))
            payload[:] = bytes(len(payload))
            retained = client.download("managed.bin", 256)
            with self.assertRaises(iec.Error): client.download("managed.bin", 255)
            with self.assertRaises(iec.Error): client.download("managed.bin", (1 << 64) + 256)
            client.delete_file("managed.bin")
        client.destroy()
        with self.assertRaises(RuntimeError): client.read("x", "ST")
        self.assertEqual(retained, bytes(range(256)))

    def test_managed_ied_finalizers(self):
        token = iec.Cancellation(self.lib)
        client = iec.Client(self.lib, self.address, cancellation=token)
        releases = [token._release, client._release]
        del token, client
        gc.collect()
        self.assertFalse(any(release.alive for release in releases))

    @unittest.skipUnless(os.environ.get("OPENIEC61850_DOTNET_SMOKE"), "built .NET consumer required")
    def test_dotnet_busy_cancel(self):
        with self.held_read() as entered, subprocess.Popen([
            os.environ["OPENIEC61850_DOTNET"], os.environ["OPENIEC61850_DOTNET_SMOKE"],
            "--held-read", os.environ["OPENIEC61850_LIBRARY"], self.address,
        ], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as proc:
            try:
                self.assertTrue(entered.wait(5), ".NET client did not reach server read barrier")
                out, err = proc.communicate("held\n", timeout=6)
                self.assertEqual(proc.returncode, 0, out + err)
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.communicate()
    def test_invalid_path_preserves_client(self):
        with iec.Client(self.lib,self.address) as client:
            with self.assertRaises(iec.Error) as caught: client.upload("../escape.bin",b"x")
            self.assertEqual(caught.exception.status,1)
            self.assertEqual(client.download("seed.bin"),b"owned file seed");client.close()
    def test_setting_groups_edit_activate_cancel_and_ownership(self):
        name = "TestIEDLD0/LLN0.SGCB"
        value = "TestIEDLD0/LLN0.Setting.setVal"
        def restore_active_group():
            # The class shares one server; leave the C/managed consumer fixture intact.
            with iec.Client(self.lib, self.address) as cleanup:
                cleanup.setting_command(name, 1, 2)
                cleanup.close()
        self.addCleanup(restore_active_group)
        with iec.Client(self.lib,self.address) as client, iec.Client(self.lib,self.address) as other:
            before = client.settings(name)
            self.assertEqual((before.number_of_groups,before.active_group,before.edit_group),(2,2,0))
            client.setting_command(name,2,1)
            client.write(value,"SE",b"\x85\x01\x21")
            with self.assertRaises(iec.Error): other.write(value,"SE",b"\x85\x01\x2c")
            self.assertEqual(client.read(value,"SG"),b"\x85\x01\x16")
            client.setting_command(name,3)
            client.setting_command(name,1,1)
            self.assertEqual(client.read(value,"SG"),b"\x85\x01\x21")
            self.assertEqual(self.activations[-1], (1,[b"\x85\x01\x21"]))
            type(self).reject_activation = True
            try:
                with self.assertRaises(iec.Error): client.setting_command(name,1,2)
                self.assertEqual(client.settings(name).active_group,1)
                self.assertEqual(client.read(value,"SG"),b"\x85\x01\x21")
            finally: type(self).reject_activation = False
            client.setting_command(name,2,2)
            client.setting_command(name,4)
            self.assertEqual(client.settings(name).edit_group,0)
            client.close();other.close()

    def test_typed_report_gi_result_and_consumption(self):
        P, U, Z = C.c_void_p, C.c_uint32, C.c_size_t
        def declare(name,args,ret=C.c_int32):
            fn=getattr(self.native,"openiec61850_"+name);fn.argtypes=args;fn.restype=ret;return fn
        Callback=C.CFUNCTYPE(None,P,P,Z)
        received=[]
        callback=Callback(lambda _,data,length:received.append(C.string_at(data,length)))
        reports=declare("ied_client_reports",[P,Callback,P])
        poll=declare("ied_client_poll",[P])
        read=declare("ied_client_rcb_read",[P,RcbAddress,iec.Span,U])
        write=declare("ied_client_rcb_write",[P,RcbAddress,iec.Span,iec.Span,U])
        create=declare("report_monitor_create",[iec.Span,iec.Span,U,Z,C.POINTER(P)])
        feed=declare("report_monitor_feed",[P,iec.Span,C.POINTER(U)])
        member=declare("report_monitor_member",[P,Z,C.POINTER(ReportMember)])
        consume=declare("report_monitor_consume",[P])
        destroy=declare("report_monitor_destroy",[P],None)
        domain,a=iec._span("TestIEDLD0");ln,b=iec._span("LLN0");name,c=iec._span("report01")
        rcb=RcbAddress(domain,ln,name,0)
        with iec.Client(self.lib,self.address) as client:
            def get(field):
                attr,keep=iec._span(field);self.assertEqual(read(client.handle,rcb,attr,5000),0)
                encoded=client._result(65000)
                self.assertEqual(encoded[0],0x8a);self.assertLess(encoded[1],128)
                return encoded[2:]
            def put(field,value):
                attr,keep=iec._span(field);data,keep2=iec._span(value)
                self.assertEqual(write(client.handle,rcb,attr,data,5000),0)
            report_id=get("RptID");data_set=get("DatSet")
            rid,d=iec._span(report_id);ds,e=iec._span(data_set);monitor=P()
            self.assertEqual(create(rid,ds,0,1,C.byref(monitor)),0)
            try:
                self.assertEqual(reports(client.handle,callback,None),0)
                put("Resv",b"\x83\x01\x01")
                put("OptFlds",b"\x84\x03\x06\x58\x80")
                put("RptEna",b"\x83\x01\x01")
                put("GI",b"\x83\x01\x01")
                end=time.monotonic()+3
                while not received and time.monotonic()<end:
                    self.assertEqual(poll(client.handle),0);time.sleep(.001)
                self.assertTrue(received)
                raw,f=iec._span(received[-1]);disposition=U()
                self.assertEqual(feed(monitor,raw,C.byref(disposition)),0)
                self.assertEqual(disposition.value,4)
                value=ReportMember()
                self.assertEqual(member(monitor,0,C.byref(value)),0)
                self.assertEqual((value.index,value.failed,value.has_reason),(0,0,1))
                self.assertEqual(C.string_at(value.value.data,value.value.length),b"\x83\x01\x00")
                self.assertEqual(consume(monitor),0)
                self.assertNotEqual(member(monitor,0,C.byref(value)),0)
                self.assertNotEqual(consume(monitor),0)
                put("RptEna",b"\x83\x01\x00");put("Resv",b"\x83\x01\x00")
                client.close()
            finally: destroy(monitor)

    def test_precancelled_connection(self):
        with iec.Cancellation(self.lib) as token:
            token.request()
            with self.assertRaises(iec.Error):
                with iec.Client(self.lib,self.address,cancellation=token): pass

    def test_precancelled_close_does_not_enqueue_an_operation(self):
        begin_close = self.native.openiec61850_ied_client_begin_close
        begin_close.argtypes = [C.c_void_p, C.c_uint32]
        begin_close.restype = C.c_int32
        with iec.Cancellation(self.lib) as token:
            with iec.Client(self.lib, self.address, cancellation=token) as client:
                token.request()
                for _ in range(2):
                    self.assertEqual(begin_close(client.handle, 5000), 8)
                    with self.assertRaises(iec.Error) as failure:
                        client.close()
                    self.assertEqual(failure.exception.status, 8)
    def test_cancel_during_association_and_token_lifetime(self):
        with socket.socket() as listener, iec.Cancellation(self.lib) as token:
            listener.bind(("127.0.0.1",0));listener.listen()
            accepted=threading.Event();release=threading.Event()
            def peer():
                conn,_=listener.accept()
                with conn: accepted.set();release.wait(3)
            thread=threading.Thread(target=peer);thread.start()
            def cancel():
                if accepted.wait(2): token.request()
            canceller=threading.Thread(target=cancel);canceller.start()
            started=time.monotonic()
            try:
                with self.assertRaises(iec.Error): iec.Client(self.lib,f"127.0.0.1:{listener.getsockname()[1]}",5000,token)
                self.assertLess(time.monotonic()-started,2)
            finally:
                release.set();thread.join(3);canceller.join(3)
    @unittest.skipUnless(os.environ.get("OPENIEC61850_C_EXAMPLES"), "set C example build directory")
    def test_c_examples_and_installed_consumers(self):
        directory = Path(os.environ["OPENIEC61850_C_EXAMPLES"])
        cases = [
            ("iec_client", ["TestIEDLD0/LLN0.Mod.stVal", "ST"], "830100"),
            ("iec_discovery", [], "complete:"),
            ("iec_settings", ["TestIEDLD0/LLN0.SGCB"], "groups=2 active=2 edit=0"),
            ("iec_reports", ["TestIEDLD0", "LLN0", "report01"], "report PDU:"),
        ]
        for name, arguments, expected in cases:
            executable = directory / (name + EXE_SUFFIX)
            with self.subTest(executable=executable):
                result = subprocess.run([str(executable), self.address, *arguments], capture_output=True, text=True, timeout=20)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn(expected, result.stdout)

    @unittest.skipUnless(os.environ.get("OPENIEC61850_INSTALLED_CONSUMERS"), "set installed C consumer paths")
    def test_installed_c_consumers(self):
        for executable in os.environ["OPENIEC61850_INSTALLED_CONSUMERS"].split(os.pathsep):
            with self.subTest(executable=executable):
                refused = subprocess.run(
                    [executable, self.address, "TestIEDLD0/LLN0.Missing.stVal", "ST"],
                    capture_output=True, text=True, timeout=20,
                )
                self.assertEqual(refused.returncode, 1, refused.stdout + refused.stderr)
                self.assertEqual(refused.stdout, "")
                self.assertEqual(refused.stderr.strip(), "read failed: status 7")
                result = subprocess.run(
                    [executable, self.address, "TestIEDLD0/LLN0.Mod.stVal", "ST"],
                    capture_output=True, text=True, timeout=20,
                )
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(result.stdout.strip(), "830100")

    @unittest.skipUnless(os.environ.get("OPENIEC61850_RUST_RELEASE_CONSUMER"), "set Rust release consumer path")
    def test_installed_rust_consumer(self):
        result = subprocess.run(
            [os.environ["OPENIEC61850_RUST_RELEASE_CONSUMER"], self.address],
            capture_output=True, text=True, timeout=20,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    @unittest.skipUnless(os.environ.get("OPENIEC61850_CONCLUDE_SERVER"), "set Conclude server example path")
    def test_c_abi_conclude_refusal_preserves_association(self):
        class ClientEvent(C.Structure):
            _fields_ = [("kind", C.c_uint32), ("operation", C.c_uint32),
                        ("invoke_id", C.c_uint32), ("status", C.c_int32)]

        begin_close = self.native.openiec61850_ied_client_begin_close
        begin_close.argtypes = [C.c_void_p, C.c_uint32]
        begin_close.restype = C.c_int32
        poll = self.native.openiec61850_ied_client_poll_event
        poll.argtypes = [C.c_void_p, C.POINTER(ClientEvent)]
        poll.restype = C.c_int32

        def polling_close(client):
            self.assertEqual(begin_close(client.handle, 5000), 0)
            deadline = time.monotonic() + 6
            event = ClientEvent()
            while time.monotonic() < deadline:
                self.assertEqual(poll(client.handle, C.byref(event)), 0)
                if event.kind == 2:
                    self.assertEqual((event.operation, event.invoke_id), (4, 0))
                    return event.status
                time.sleep(0.001)
            self.fail("polling Conclude completion timed out")

        peers = [(os.environ["OPENIEC61850_CONCLUDE_SERVER"], False)]
        if compat := os.environ.get("OPENIEC61850_CONCLUDE_COMPAT_SERVER"):
            peers.append((compat, True))
        for executable, primitive in peers:
            for polling in (False, True):
                with self.subTest(polling=polling, primitive=primitive):
                    self.check_conclude_refusal(executable, primitive, polling_close if polling else None)

    def check_conclude_refusal(self, executable, primitive, polling_close):
        with subprocess.Popen([executable, "127.0.0.1:0"], stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, text=True) as server:
            ready = []
            reader = threading.Thread(target=lambda: ready.append(server.stdout.readline().strip()))
            reader.start()
            try:
                reader.join(5)
                self.assertFalse(reader.is_alive(), "Conclude server startup timed out")
                self.assertTrue(ready[0].startswith("LISTENING "), ready)
                with iec.Client(self.lib, ready[0].removeprefix("LISTENING ")) as client:
                    expected = 8 if primitive else 7
                    if polling_close is None:
                        with self.assertRaises(iec.Error) as refusal:
                            client.close()
                        self.assertEqual(refusal.exception.status, expected)
                    else:
                        self.assertEqual(polling_close(client), expected)
                    detail = iec.ClientError()
                    self.assertEqual(self.lib.ied_client_error(client.handle, C.byref(detail)), 0)
                    if primitive:
                        self.assertEqual((detail.kind, detail.category, detail.code), (6, 0, 0))
                        with self.assertRaises(iec.Error):
                            client.read("DemoIEDLD0/LLN0.Cfg.setVal", "CF")
                        return
                    self.assertEqual((detail.kind, detail.category, detail.code), (7, 9, 1))
                    self.assertEqual(client.read("DemoIEDLD0/LLN0.Cfg.setVal", "CF"), b"\x83\x01\x00")
                    if polling_close is None:
                        client.close()
                    else:
                        self.assertEqual(polling_close(client), 0)
                out, _ = server.communicate(timeout=5)
                self.assertEqual(server.returncode, 0, out)
                self.assertIn("SERVER COMPLETE", out)
            finally:
                if server.poll() is None:
                    server.kill()
                reader.join()
                server.wait()

    @unittest.skipUnless(os.environ.get("OPENIEC61850_TLS_EXAMPLE") and os.environ.get("OPENIEC61850_C_EXAMPLES"), "set TLS and C example paths")
    def test_c_mutual_tls(self):
        executable = os.environ["OPENIEC61850_TLS_EXAMPLE"]
        with tempfile.TemporaryDirectory(prefix="tls-c-", dir=ROOT/"target") as directory:
            subprocess.run([executable, "init", directory], check=True, capture_output=True, timeout=5)
            for source, target, label in [
                ("server.der", "ca.pem", "CERTIFICATE"),
                ("client.der", "cert.pem", "CERTIFICATE"),
                ("client.key.der", "key.pem", "PRIVATE KEY"),
            ]:
                encoded = base64.encodebytes((Path(directory)/source).read_bytes()).decode()
                (Path(directory)/target).write_text(f"-----BEGIN {label}-----\n{encoded}-----END {label}-----\n")
            # Success and authenticated hostname rejection each get a fresh one-connection peer.
            for hostname, expected in [("localhost", 0), ("wrong.invalid", 1)]:
                with self.subTest(hostname=hostname):
                    with subprocess.Popen([executable, "server", "127.0.0.1:0", directory],
                                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as server:
                        try:
                            ready = server.stdout.readline().strip()
                            self.assertTrue(ready.startswith("TLS MMS LISTENING "), ready)
                            address = ready.removeprefix("TLS MMS LISTENING ")
                            result = subprocess.run([
                                str(Path(os.environ["OPENIEC61850_C_EXAMPLES"]) / ("iec_mutual_tls" + EXE_SUFFIX)),
                                address, hostname, str(Path(directory)/"ca.pem"),
                                str(Path(directory)/"cert.pem"), str(Path(directory)/"key.pem"),
                                "DemoIEDLD0/LLN0.Cfg.setVal", "CF", "3000",
                            ], capture_output=True, text=True, timeout=10)
                            if result.returncode != expected:
                                if server.poll() is None: server.kill()
                                out, err = server.communicate(timeout=5)
                                self.fail(result.stdout+result.stderr+out+err)
                            if expected == 0:
                                out, err = server.communicate(timeout=5)
                                self.assertEqual(server.returncode, 0, out+err)
                                self.assertIn("TLS AUTHENTICATED", out)
                                self.assertIn("TLS MMS SERVER COMPLETE", out)
                        finally:
                            if server.poll() is None: server.kill()
                            server.communicate(timeout=5)

    @unittest.skipUnless(os.environ.get("OPENIEC61850_DOTNET_SMOKE") and os.environ.get("OPENIEC61850_DOTNET"), "set .NET SDK and built consumer paths")
    def test_dotnet_consumer(self):
        result = subprocess.run([
            os.environ["OPENIEC61850_DOTNET"], os.environ["OPENIEC61850_DOTNET_SMOKE"],
            os.environ["OPENIEC61850_LIBRARY"], self.address,
        ], capture_output=True, text=True, timeout=90)
        self.assertEqual(result.returncode,0,result.stdout+result.stderr)
        self.assertIn("PASS .NET:",result.stdout)

    @unittest.skipUnless(os.environ.get("OPENIEC61850_REPLAY"), "set built multicast_replay path")
    def test_offline_goose_replay(self):
        # Original project APDU vector from ethernet/apdu.rs, not a normative/vendor capture.
        apdu=bytes.fromhex("61 24 80 01 67 81 01 01 82 01 64 84 08 00 00 00 00 00 00 00 00 85 01 01 86 01 00 88 01 01 8a 01 01 ab 03 83 01 ff")
        frame=bytes.fromhex("01 0c cd 01 00 01 02 00 00 00 00 01 88 b8")+struct.pack(">HHHH",0x1000,len(apdu)+8,0,0)+apdu
        with tempfile.TemporaryDirectory(prefix="replay-",dir=ROOT/"target") as directory:
            path=Path(directory)/"original.pcap"
            def run():
                return subprocess.run([os.environ["OPENIEC61850_REPLAY"],str(path),"goose","01:0c:cd:01:00:01","untagged","1000","g","d","1","1","4000","5"],capture_output=True,text=True,timeout=5)
            for order in ("<",">"):
                for magic in (0xa1b2c3d4,0xa1b23c4d):
                    with self.subTest(order=order,magic=magic):
                        header=struct.pack(order+"IHHIIII",magic,2,4,0,0,1522,1)
                        record=struct.pack(order+"IIII",1,0,len(frame),len(frame))+frame
                        path.write_bytes(header+record+record)
                        result=run()
                        self.assertEqual(result.returncode,0,result.stderr)
                        for counter in ("delivered: 1","stale: 1","expired: 1"): self.assertIn(counter,result.stdout)
            path.write_bytes(header+record+struct.pack(order+"IIII",0,0,len(frame),len(frame))+frame)
            self.assertIn("capture time regression",run().stderr)
            path.write_bytes(header+record[:-1])
            self.assertNotEqual(run().returncode,0)

    def test_destroyed_and_busy_handle(self):
        client=iec.Client(self.lib,self.address)
        client._lock.acquire()
        try:
            with self.assertRaises(RuntimeError): client.destroy()
        finally: client._lock.release()
        client.destroy()
        with self.assertRaises(RuntimeError): client.read("TestIEDLD0/LLN0.Mod.stVal","ST")
if __name__=="__main__":unittest.main()
