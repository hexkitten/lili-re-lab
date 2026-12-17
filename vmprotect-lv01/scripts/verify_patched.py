# Sandbox-verify: run verify_key in the PATCHED binary (no VMP context, no VM) and in the ORIGINAL (VM) for many inputs.
import pefile, struct, random, json
from unicorn import *; from unicorn.x86_const import *
def run(path,arg,ctx):
    pe=pefile.PE(path); IB=pe.OPTIONAL_HEADER.ImageBase; img=pe.get_memory_mapped_image()
    mu=Uc(UC_ARCH_X86,UC_MODE_64); mu.mem_map(IB,(len(img)+0xfff)&~0xfff); mu.mem_write(IB,img)
    mu.mem_map(0x7f000000,0x100000); TEB=0x7fe00000; mu.mem_map(TEB,0x10000)
    mu.mem_write(TEB+0x30,struct.pack('<Q',TEB)); mu.mem_write(TEB+0x60,struct.pack('<Q',TEB+0x1000))
    mu.mem_write(TEB+0x1118,struct.pack('<IIH',10,0,19045)); mu.msr_write(0xC0000101,TEB)
    if ctx:
        mu.mem_map(0x50000000,0x10000); mu.mem_write(0x14004a900,struct.pack('<Q',0x50000000))
        mu.mem_write(0x50000158,struct.pack('<I',2^0xe7a09685)); mu.mem_write(0x50000030,struct.pack('<I',0x50284144^0xcb06ff83))
    mu.mem_map(0xdead0000,0x1000); rsp=0x7f080000; mu.mem_write(rsp,struct.pack('<Q',0xdead0000))
    mu.reg_write(UC_X86_REG_RSP,rsp); mu.reg_write(UC_X86_REG_RCX,arg)
    st={'n':0,'vm':0}
    def hc(uc,a,s,u):
        st['n']+=1
        if 0x140013000<=a<0x14010a000: st['vm']+=1
    mu.hook_add(UC_HOOK_CODE,hc); mu.emu_start(0x140001650,0xdead0000,count=5000000)
    return mu.reg_read(UC_X86_REG_RAX)&0xffffffff, st
M=0xffffffff
def ref(x):
    h=(0xCAFEBABE^x)&M; h=((h<<7)|(h>>25))&M; h=(h+0x1337)&M; h^=0xDEADBEEF
    return ((h*0x45D9F3B)&M)^(h>>16)
r,st=run('/workspace/vmprotect-target/lv01_x64.devirt.exe',0x31,False)
print('PATCHED verify_key(0x31)=%#x  insns=%d  insns_inside_VMP_section=%d  -> %s'%(r,st['n'],st['vm'],'SUCCESS' if r==0x469D4DF1 else 'FAILED'))
r,st=run('/workspace/vmprotect-target/lv01_x64.vmp.exe',0x31,True)
print('ORIGINAL verify_key(0x31)=%#x insns=%d insns_inside_VMP_section=%d'%(r,st['n'],st['vm']))
random.seed(1); bad=0; N=200
for t in [random.getrandbits(32) for _ in range(N)]:
    a,_=run('/workspace/vmprotect-target/lv01_x64.vmp.exe',t,True); b,_=run('/workspace/vmprotect-target/lv01_x64.devirt.exe',t,False)
    if not (a==b==ref(t)): bad+=1
print('random differential test: %d inputs, %d mismatches (VM vs patched native vs python model)'%(N,bad))
