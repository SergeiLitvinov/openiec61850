"""Trust boundaries for the file resource observer: exact rewriting and TCP half-close."""
import importlib.util
from pathlib import Path
import socket
import sys
import threading
import unittest

DIRECTORY=Path(__file__).resolve().parents[2]/"tests/interop"
sys.path.insert(0,str(DIRECTORY))
SPEC=importlib.util.spec_from_file_location("file_resource_proxy",DIRECTORY/"file_resource_proxy.py")
MODULE=importlib.util.module_from_spec(SPEC);SPEC.loader.exec_module(MODULE)
CR=bytes.fromhex("0300001611e00000000100c0010ac1020001c2020001")
CC=CR[:5]+b"\xd0"+CR[6:]


def exact(stream,count):
    data=bytearray()
    while len(data)<count:
        part=stream.recv(count-len(data))
        if not part:raise RuntimeError("unexpected EOF")
        data.extend(part)
    return bytes(data)


def frame(payload):
    return b"\x03\x00"+(len(payload)+7).to_bytes(2,"big")+b"\x02\xf0\x80"+payload


class FileResourceObserver(unittest.TestCase):
    def test_explicit_offer_edit_preserves_every_other_byte(self):
        modified,original=MODULE.tpdu_offer(CR,8)
        self.assertEqual(original,10)
        self.assertEqual([i for i,(a,b) in enumerate(zip(CR,modified)) if a!=b],[13])
        self.assertEqual(MODULE.tpdu_offer(modified),(modified,8))

    def test_truncated_duplicate_and_absent_offer_refuse(self):
        duplicate=bytearray(CR+b"\xc0\x01\x08");duplicate[2:4]=len(duplicate).to_bytes(2,"big");duplicate[4]+=3
        absent=CR[:11]+b"\xc1"+CR[12:]
        for data in (CR[:-1],bytes(duplicate),absent):
            with self.subTest(data=data),self.assertRaises(ValueError):MODULE.tpdu_offer(data)

    def test_tcp_half_close_keeps_final_peer_bytes_and_fin(self):
        errors=[];request=frame(b"request");reply=frame(b"final response")
        with socket.socket() as listener:
            listener.bind(("127.0.0.1",0));listener.listen(1);listener.settimeout(3)
            def peer():
                try:
                    with listener.accept()[0] as stream:
                        stream.settimeout(3)
                        self.assertEqual(exact(stream,len(CR)),CR)
                        stream.sendall(CC)
                        self.assertEqual(exact(stream,len(request)),request)
                        self.assertEqual(stream.recv(1),b"")
                        stream.sendall(reply);stream.shutdown(socket.SHUT_WR)
                except Exception as error:errors.append(error)
            worker=threading.Thread(target=peer,daemon=True);worker.start()
            with MODULE.FileResourceProxy(listener.getsockname()[1],10) as proxy:
                with socket.create_connection(("127.0.0.1",proxy.port),timeout=3) as client:
                    client.sendall(CR);self.assertEqual(exact(client,len(CC)),CC)
                    client.sendall(request);client.shutdown(socket.SHUT_WR)
                    self.assertEqual(exact(client,len(reply)),reply)
                    self.assertEqual(client.recv(1),b"")
            worker.join(timeout=3)
            self.assertFalse(worker.is_alive());self.assertEqual(errors,[])


if __name__=="__main__":unittest.main()
