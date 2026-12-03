"""Final-image gates, including the observed startup-zeroing regression."""
import importlib.util
from pathlib import Path
import struct
import unittest

ROOT=Path(__file__).resolve().parents[2]
spec=importlib.util.spec_from_file_location("stm32_image",ROOT/"examples/stm32f746-multicast/inspect-image.py")
image=importlib.util.module_from_spec(spec)
spec.loader.exec_module(image)


def fixture(profile):
    flash=profile=="ied-flash"
    code=0x08000000 if flash else 0x20010000
    ram=0x20000000 if profile=="ied" else (0x20030000 if profile=="multicast" else 0x20010000)
    stack=0x20010000 if profile=="ied" else 0x20050000
    names=("__sbss","__ebss","__sdata","__edata","__sidata","_stack_start","_stack_end")
    values=(ram,ram+16,ram,ram,code+64,stack,ram+16)
    strings=b"\0"
    symbols=bytearray(16)
    for name,value in zip(names,values):
        index=len(strings);strings+=name.encode()+b"\0"
        symbols+=struct.pack("<IIIBBH",index,value,0,0,0,0xfff1)
    section_names=b"\0.vector_table\0.text\0.bss\0.dma\0.strtab\0.symtab\0.shstrtab\0"
    def section(name,kind,flags,address,offset,size,link=0,entsize=0):
        return (section_names.index(name.encode()+b"\0"),kind,flags,address,offset,size,link,0,4,entsize)
    sections=[(0,)*10,
        section(".vector_table",1,2,code,512,8),
        section(".text",1,6,code+8,520,56),
        section(".bss",8,3,ram,0,16),
        section(".dma",1,3,0x2004c000,592,16 if profile=="ied" else 0),
        section(".strtab",3,0,0,1024,len(strings)),
        section(".symtab",2,0,0,768,len(symbols),5,16),
        section(".shstrtab",3,0,0,1280,len(section_names))]
    data=bytearray(2048)
    struct.pack_into("<16sHHIIIIIHHHHHH",data,0,b"\x7fELF\x01\x01\x01"+bytes(9),2,40,1,code+9,52,1536,0,52,32,3 if profile=="ied" else 2,40,8,7)
    struct.pack_into("<8I",data,52,1,512,code,code,64,64,5,4)
    struct.pack_into("<8I",data,84,1,0,ram,ram,0,16,6,4)
    if profile=="ied":
        struct.pack_into("<8I",data,116,1,592,0x2004c000,0x2004c000,16,16,6,4)
    struct.pack_into("<II",data,512,stack,code+9)
    data[768:768+len(symbols)]=symbols
    data[1024:1024+len(strings)]=strings
    data[1280:1280+len(section_names)]=section_names
    for i,entry in enumerate(sections):
        struct.pack_into("<10I",data,1536+i*40,*entry)
    return data


class ImageTests(unittest.TestCase):
    def test_all_declared_profiles_and_wrong_profile_refusal(self):
        for profile in ("multicast","ied","ied-flash"):
            data=fixture(profile)
            result=image.inspect(data,profile)
            self.assertEqual(result["initialized_bytes"],80 if profile=="ied" else 64)
            self.assertEqual(result["flash_payload_bytes"],64 if profile=="ied-flash" else 0)
            for other in ("multicast","ied","ied-flash"):
                if other!=profile:
                    with self.assertRaises(ValueError):image.inspect(data,other)

    def test_startup_zeroing_cannot_cross_executable_sram(self):
        data=fixture("ied")
        # __ebss is the second authored symbol after the null symbol.
        struct.pack_into("<I",data,768+2*16+4,0x2004f1a0)
        with self.assertRaisesRegex(ValueError,"Startup copy/zeroing"):
            image.inspect(data,"ied")

    def test_flash_dma_cannot_depend_on_debugger_initialization(self):
        data=fixture("ied-flash")
        struct.pack_into("<I",data,1536+4*40+20,16)
        with self.assertRaisesRegex(ValueError,"normal startup-zeroed"):
            image.inspect(data,"ied-flash")

    def test_vector_and_truncated_tables_are_refused(self):
        data=fixture("ied-flash")
        for length in (0,51,147,767,1855):
            with self.assertRaises(ValueError):image.inspect(data[:length],"ied-flash")
        struct.pack_into("<I",data,516,0)
        with self.assertRaisesRegex(ValueError,"Thumb reset"):
            image.inspect(data,"ied-flash")

    def test_overlapping_flash_loads_are_refused(self):
        data=fixture("ied-flash")
        struct.pack_into("<H",data,44,3)
        struct.pack_into("<8I",data,116,1,512,0x08000000,0x08000000,64,64,5,4)
        with self.assertRaisesRegex(ValueError,"Overlapping physical"):
            image.inspect(data,"ied-flash")


if __name__=="__main__":
    unittest.main()
