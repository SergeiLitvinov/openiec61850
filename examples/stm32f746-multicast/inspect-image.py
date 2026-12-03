"""Inspect a final STM32F746 ELF and startup/DMA ranges without accessing hardware."""
import argparse
from pathlib import Path
import struct

FLASH=(0x08000000,0x08100000)
SRAM=(0x20010000,0x20050000)
DTCM=(0x20000000,0x20010000)


def inside(address,size,bounds):
    return bounds[0]<=address and address+size<=bounds[1]


def inspect(data,profile):
    def require(condition,message):
        if not condition:
            raise ValueError(message)

    def unpack(fmt,offset):
        require(0<=offset and offset+struct.calcsize(fmt)<=len(data),"Truncated ELF structure")
        return struct.unpack_from(fmt,data,offset)

    def block(offset,size):
        require(0<=offset and 0<=size and offset+size<=len(data),"Truncated ELF data")
        return data[offset:offset+size]

    require(profile in ("multicast","ied","ied-flash"),"Unknown profile")
    header=unpack("<16sHHIIIIIHHHHHH",0)
    require(header[0][:7]==b"\x7fELF\x01\x01\x01" and header[1:4]==(2,40,1),"Expected ARM ELF32 executable")
    _,_,_,_,entry,phoff,shoff,_,ehsize,phsize,phnum,shsize,shnum,shnames=header
    require(ehsize==52 and phsize==32 and shsize==40 and shnum>0 and shnames<shnum,"Unsupported ELF tables")
    sections=[unpack("<10I",shoff+i*shsize) for i in range(shnum)]
    strings=block(sections[shnames][4],sections[shnames][5])

    def name(table,index):
        require(index<len(table),"ELF string index out of bounds")
        end=table.find(b"\0",index)
        require(end>=0,"Unterminated ELF string")
        return table[index:end].decode("ascii")

    named={name(strings,s[0]):s for s in sections}
    symbols={}
    for section in sections:
        if section[1]==2: # SHT_SYMTAB, final linked symbol values.
            require(section[9]==16 and section[5]%16==0 and section[6]<shnum,"Invalid symbol table")
            table=sections[section[6]]
            names=block(table[4],table[5])
            for offset in range(section[4],section[4]+section[5],16):
                index,value,_,_,_,defined=unpack("<IIIBBH",offset)
                if index and defined:
                    symbols[name(names,index)]=value
    required=("__sbss","__ebss","__sdata","__edata","__sidata","_stack_start","_stack_end")
    require(all(k in symbols for k in required),"Missing original startup symbols; inspect the unstripped ELF")
    flash=profile=="ied-flash"
    cpu_ram=DTCM if profile=="ied" else ((0x20030000,SRAM[1]) if profile=="multicast" else SRAM)
    code=FLASH if flash else (SRAM[0],0x2004c000 if profile=="ied" else 0x20030000)
    vector=named.get(".vector_table")
    require(vector is not None and vector[3]==code[0] and vector[5]>=8,"Wrong vector-table placement")
    stack,reset=struct.unpack_from("<II",block(vector[4],vector[5]),0)
    require(reset==entry and entry&1 and inside(entry&~1,2,code),"Wrong Thumb reset vector/entry")
    require(stack%8==0 and cpu_ram[0]<stack<=cpu_ram[1] and stack==symbols["_stack_start"],"Wrong stack vector")
    require(cpu_ram[0]<=symbols["_stack_end"]<stack,"Static storage overlaps stack region")
    for first,last in (("__sbss","__ebss"),("__sdata","__edata")):
        require(symbols[first]<=symbols[last] and inside(symbols[first],symbols[last]-symbols[first],cpu_ram),"Startup copy/zeroing escapes CPU RAM")
    require(inside(symbols["__sidata"],symbols["__edata"]-symbols["__sdata"],code),"Data initialization source escapes code image")
    dma=named.get(".dma")
    if profile=="ied":
        require(dma is not None and dma[1]==1 and dma[5]>0 and inside(dma[3],dma[5],(0x2004c000,SRAM[1])),"RAM IED DMA must be initialized in dedicated SRAM")
    else:
        require(dma is None or dma[5]==0,"DMA must use the normal startup-zeroed SRAM BSS")
    total=0
    flash_bytes=0
    flash_end=FLASH[0]
    zero=0
    virtual=[]
    physical=[]
    for i in range(phnum):
        kind,offset,vaddr,paddr,filesz,memsz,flags,_=unpack("<8I",phoff+i*phsize)
        if kind!=1 or memsz==0:
            continue
        require(filesz<=memsz,"File bytes exceed segment memory")
        block(offset,filesz)
        writable=bool(flags&2)
        bounds=cpu_ram if writable and (not dma or not inside(vaddr,memsz,(0x2004c000,SRAM[1]))) else code
        if profile=="ied" and inside(vaddr,memsz,(0x2004c000,SRAM[1])):
            bounds=(0x2004c000,SRAM[1])
            require(writable and not flags&1,"DMA segment must be writable and non-executable")
        require(inside(vaddr,memsz,bounds),"Segment escapes selected virtual memory region")
        if filesz:
            require(inside(paddr,filesz,FLASH if flash else SRAM),"Initialized segment escapes selected physical load region")
            require(all(paddr+filesz<=a or paddr>=b for a,b in physical),"Overlapping physical loads")
            physical.append((paddr,paddr+filesz))
        require(all(vaddr+memsz<=a or vaddr>=b for a,b in virtual),"Overlapping virtual segments")
        virtual.append((vaddr,vaddr+memsz))
        total+=filesz
        zero+=memsz-filesz
        if flash:
            flash_bytes+=filesz
            flash_end=max(flash_end,paddr+filesz if filesz else FLASH[0])
    require(total>0,"No initialized load image")
    return dict(profile=profile,elf_bytes=len(data),initialized_bytes=total,
                flash_payload_bytes=flash_bytes,flash_image_span=flash_end-FLASH[0],
                zero_bytes=zero,stack_capacity=stack-symbols["_stack_end"])


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("elf",type=Path)
    parser.add_argument("--profile",required=True,choices=("multicast","ied","ied-flash"))
    args=parser.parse_args()
    for key,value in inspect(args.elf.read_bytes(),args.profile).items():
        print(f"{key}: {value}")
    print("PASS ELF/startup/DMA layout; no device access or programming")


if __name__=="__main__":
    main()
