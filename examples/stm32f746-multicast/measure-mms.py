"""Compare native-client API latency with captured MMS request/response turnaround (Windows/Npcap)."""
import argparse
import ctypes as c
import ipaddress
import json
from pathlib import Path
import subprocess
import threading
import time

ROOT=Path(__file__).resolve().parents[2]
class Header(c.Structure):
    _fields_=[("seconds",c.c_long),("microseconds",c.c_long),("captured",c.c_uint),("length",c.c_uint)]
class Filter(c.Structure):
    _fields_=[("length",c.c_uint),("instructions",c.c_void_p)]
class Stats(c.Structure):
    _fields_=[(name,c.c_uint) for name in ("received","dropped","interface_dropped","captured","sent","network_dropped")]

def tlv(data):
    if len(data)<2:raise ValueError("short TLV")
    tag,length=data[0],data[1];offset=2
    if length&128:
        width=length&127
        if not 0<width<=4 or len(data)<offset+width:raise ValueError("length")
        length=int.from_bytes(data[offset:offset+width],"big");offset+=width
    if len(data)<offset+length:raise ValueError("truncated TLV")
    return tag,data[offset:offset+length],data[offset+length:]

class Observer:
    def __init__(self):
        self.streams={};self.requests={};self.first={};self.durations=[];self.prefix=[];self.chunks={}
    def mms(self,key,payload,stamp):
        if not payload.startswith(b"\x01\x00\x01\x00"):return
        try:
            tag,value,_=tlv(payload[4:])
            if tag!=0x61:return
            tag,value,_=tlv(value)
            if tag!=0x30:return
            tag,_,rest=tlv(value)
            if tag!=2:return
            tag,value,_=tlv(rest)
            if tag!=0xa0:return
            kind,value,_=tlv(value)
            tag,invoke,service=tlv(value)
            if tag!=2:return
            invoke=int.from_bytes(invoke,"big")
            if kind==0xa0 and b"GGIO1$ST$Ind$stVal" in service:
                self.requests.setdefault((key,invoke),stamp)
            elif kind==0xa1:
                opposite=(key[1],key[0])
                start=self.requests.pop((opposite,invoke),None)
                if start is not None:
                    if stamp<start:raise RuntimeError("Capture timestamps regressed")
                    self.durations.append(stamp-start)
                    first=self.first.pop((opposite,invoke),None)
                    if first is not None:self.prefix.append(first-start)
        except ValueError:
            return  # Association/other service traffic is not this bounded Read workload.
    def packet(self,frame,stamp):
        if len(frame)<54 or frame[12:14]!=b"\x08\x00":return
        ip=frame[14:];ihl=(ip[0]&15)*4
        if ip[0]>>4!=4 or ihl<20 or ip[9]!=6 or int.from_bytes(ip[6:8],"big")&0x3fff:return
        ip=ip[:int.from_bytes(ip[2:4],"big")];tcp=ip[ihl:]
        if len(tcp)<20:return
        offset=(tcp[12]>>4)*4
        if offset<20 or offset>len(tcp):return
        source=(bytes(ip[12:16]),int.from_bytes(tcp[:2],"big"));dest=(bytes(ip[16:20]),int.from_bytes(tcp[2:4],"big"))
        key=(source,dest);seq=int.from_bytes(tcp[4:8],"big")
        state=self.streams.setdefault(key,{"next":None,"pending":{},"bytes":bytearray(),"cotp":bytearray()})
        if tcp[13]&2:state["next"]=(seq+1)&0xffffffff
        data=tcp[offset:]
        if not data:return
        if source[1]==102:
            self.chunks[len(data)]=self.chunks.get(len(data),0)+1
            for request in self.requests:
                if request[0]==(dest,source):self.first.setdefault(request,stamp)
        if state["next"] is None:state["next"]=seq
        delta=(seq-state["next"])&0xffffffff
        if delta>=0x80000000:
            trim=(state["next"]-seq)&0xffffffff
            if trim>=len(data):return
            data=data[trim:];seq=state["next"]
        state["pending"].setdefault(seq,(data,stamp))
        if len(state["pending"])>64:raise RuntimeError("TCP observation reorder budget exceeded")
        while state["next"] in state["pending"]:
            data,stamp=state["pending"].pop(state["next"])
            state["next"]=(state["next"]+len(data))&0xffffffff;state["bytes"].extend(data)
            wire=state["bytes"]
            if len(wire)>65536:raise RuntimeError("TPKT observation budget exceeded")
            while len(wire)>=4:
                length=int.from_bytes(wire[2:4],"big")
                if wire[:2]!=b"\x03\x00" or length<7:raise RuntimeError("Unexpected TPKT framing")
                if len(wire)<length:break
                packet=bytes(wire[:length]);del wire[:length]
                if packet[4]==2 and packet[5]==0xf0:
                    state["cotp"].extend(packet[7:])
                    if len(state["cotp"])>65536:raise RuntimeError("COTP observation budget exceeded")
                    if packet[6]&0x80:
                        self.mms(key,bytes(state["cotp"]),stamp);state["cotp"].clear()

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("device",help="explicit isolated-lab Npcap interface")
    parser.add_argument("address",type=ipaddress.IPv4Address)
    parser.add_argument("--peer",type=Path,default=ROOT/"target/interop/upstream_stm32_ied_client.exe")
    args=parser.parse_args()
    if args.address.is_unspecified or args.address.is_multicast or args.address.is_loopback:parser.error("Expected unicast lab board")
    api=c.CDLL(r"C:\Windows\System32\Npcap\wpcap.dll")
    api.pcap_open_live.argtypes=[c.c_char_p,c.c_int,c.c_int,c.c_int,c.c_char_p];api.pcap_open_live.restype=c.c_void_p
    api.pcap_compile.argtypes=[c.c_void_p,c.POINTER(Filter),c.c_char_p,c.c_int,c.c_uint]
    api.pcap_setfilter.argtypes=[c.c_void_p,c.POINTER(Filter)];api.pcap_freecode.argtypes=[c.POINTER(Filter)]
    api.pcap_setnonblock.argtypes=[c.c_void_p,c.c_int,c.c_char_p];api.pcap_setmintocopy.argtypes=[c.c_void_p,c.c_int]
    api.pcap_next_ex.argtypes=[c.c_void_p,c.POINTER(c.POINTER(Header)),c.POINTER(c.POINTER(c.c_ubyte))]
    api.pcap_stats.argtypes=[c.c_void_p,c.POINTER(Stats)];api.pcap_close.argtypes=[c.c_void_p]
    error=c.create_string_buffer(256)
    handle=api.pcap_open_live(args.device.encode(),65535,0,100,error)
    if not handle:raise RuntimeError(error.value.decode(errors="replace"))
    stop=threading.Event();failures=[];observer=Observer();reader=None
    try:
        selected=Filter()
        if api.pcap_compile(handle,c.byref(selected),f"tcp and host {args.address} and port 102".encode(),1,0xffffffff):raise RuntimeError("Capture filter failed")
        try:
            if api.pcap_setfilter(handle,c.byref(selected)):raise RuntimeError("Capture filter installation failed")
        finally:api.pcap_freecode(c.byref(selected))
        if api.pcap_setnonblock(handle,1,error) or api.pcap_setmintocopy(handle,0):raise RuntimeError("Nonblocking capture setup failed")
        def receive():
            header=c.POINTER(Header)();data=c.POINTER(c.c_ubyte)();packets=0
            try:
                while not stop.is_set():
                    result=api.pcap_next_ex(handle,c.byref(header),c.byref(data))
                    if result==0:time.sleep(0.001);continue
                    if result!=1:raise RuntimeError("Capture receive failure")
                    packets+=1
                    if packets>10000 or header.contents.captured>65535:raise RuntimeError("Capture packet budget exceeded")
                    stamp=header.contents.seconds*1_000_000_000+header.contents.microseconds*1000
                    observer.packet(c.string_at(data,header.contents.captured),stamp)
            except Exception as exc:failures.append(str(exc))
        reader=threading.Thread(target=receive);reader.start()
        result=subprocess.run([str(args.peer.resolve()),str(args.address),"--bench"],cwd=ROOT,capture_output=True,text=True,errors="replace",timeout=40)
        time.sleep(0.3);stop.set();reader.join(timeout=3)
        if reader.is_alive() or failures:raise RuntimeError("Capture did not complete: "+str(failures))
        (ROOT/"target/stm32f746-wire-client.log").write_text(result.stdout+result.stderr,encoding="utf-8")
        if result.returncode:raise RuntimeError(result.stdout[-2000:]+result.stderr[-1000:])
        stats=Stats()
        if api.pcap_stats(handle,c.byref(stats)) or stats.dropped or stats.interface_dropped:raise RuntimeError("Capture dropped packets or unavailable stats")
        values=sorted(observer.durations)
        if len(values)<128:raise RuntimeError(f"Missing paired reads: {len(values)}")
        summary={"paired_reads":len(values),"capture_drop":stats.dropped,"wire_ns_min":values[0],
            "wire_ns_p50":values[(len(values)-1)//2],"wire_ns_p95":values[(len(values)-1)*95//100],
            "wire_ns_max":values[-1],"wire_ns_mean":sum(values)//len(values)}
        if len(observer.prefix)!=len(values):raise RuntimeError("Missing first-byte timing")
        summary["first_response_byte_ns_mean"]=sum(observer.prefix)//len(observer.prefix)
        summary["server_tcp_payload_sizes"]=observer.chunks
        for line in result.stdout.splitlines():
            if "MMS-METRICS" in line:print(line,flush=True)
        print(json.dumps(summary),flush=True)
        print("PASS captured complete-request/complete-response timing; includes device and network, not pure codec time",flush=True)
    finally:
        stop.set()
        if reader:reader.join(timeout=3)
        if reader and reader.is_alive():raise RuntimeError("Refusing to close capture while reader is active")
        api.pcap_close(handle)

if __name__=="__main__":main()
