
import pefile, sys, struct
from unicorn import *
from unicorn.x86_const import *
BIN='/workspace/vmprotect-target/lv01_x64.vmp.exe'
pe=pefile.PE(BIN); IB=pe.OPTIONAL_HEADER.ImageBase
img=pe.get_memory_mapped_image()
SIZE=(len(img)+0xfff)&~0xfff
mu=Uc(UC_ARCH_X86,UC_MODE_64)
mu.mem_map(IB,SIZE); mu.mem_write(IB,img)
STK=0x7ff00000; mu.mem_map(STK,0x100000)
TEB=0x7fe00000; mu.mem_map(TEB,0x10000)
mu.mem_write(TEB+0x30,struct.pack('<Q',TEB)); mu.mem_write(TEB+0x60,struct.pack('<Q',TEB+0x1000))
mu.mem_write(TEB+0x1000+0x10,struct.pack('<Q',IB))
PEB=TEB+0x1000
mu.mem_write(PEB+0x118,struct.pack('<IIHHI',10,0,19045,0,2))  # OSMajor/Minor/Build/CSD/Platform (Win10 22H2)
# --- VMP runtime context (normally built by the VMP loader at the PE entry point) ---
# The VM prologue reads ctx=*(u64*)0x14004a900, count=*(u32*)(ctx+0x158)^0xe7a09685 and scans
# 8-byte entries at ctx+0x30 for (*(u32*)e ^ 0xcb06ff83) == key, key = f(CPUID(1), PEB.OSBuildNumber) ^ (u32)ctx.
import os
CTX=0x50000000; mu.mem_map(CTX,0x10000)
mu.mem_write(0x14004a900,struct.pack('<Q',CTX))
KEY=int(os.environ.get('VMP_KEY','0x50284144'),0)
mu.mem_write(CTX+0x158,struct.pack('<I',int(os.environ.get('VMP_COUNT','2'),0)^0xe7a09685))
mu.mem_write(CTX+0x30,struct.pack('<II',KEY^0xcb06ff83,int(os.environ.get('VMP_E1','0'),0)))
mu.msr_write(0xC0000101,TEB)
RET=0xdead0000; mu.mem_map(RET,0x1000)
ARG=int(sys.argv[1],0) if len(sys.argv)>1 else 0x31
RSP0=STK+0x80000; mu.mem_write(RSP0,struct.pack('<Q',RET))
mu.reg_write(UC_X86_REG_RSP,RSP0); mu.reg_write(UC_X86_REG_RCX,ARG)
