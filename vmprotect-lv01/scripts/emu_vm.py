
# Unicorn emulator for verify_key in lv01_x64.vmp.exe (VMProtect 3). Pure CPU emulation, no OS.
import pefile, sys, struct, json
from unicorn import *
from unicorn.x86_const import *
import capstone
BIN='/workspace/vmprotect-target/lv01_x64.vmp.exe'
pe=pefile.PE(BIN); IB=pe.OPTIONAL_HEADER.ImageBase
img=pe.get_memory_mapped_image()
SIZE=(len(img)+0xfff)&~0xfff
mu=Uc(UC_ARCH_X86,UC_MODE_64)
mu.mem_map(IB,SIZE); mu.mem_write(IB,img)
STK=0x7ff00000; mu.mem_map(STK,0x100000)
TEB=0x7fe00000; mu.mem_map(TEB,0x10000)
mu.mem_write(TEB+0x30,struct.pack('<Q',TEB)); mu.mem_write(TEB+0x60,struct.pack('<Q',TEB+0x1000))
mu.mem_write(TEB+0x1000+0x10,struct.pack('<Q',IB))  # PEB->ImageBaseAddress
mu.mem_write(0x14004a900,struct.pack('<Q',IB))  # runtime slot normally filled by the VMP loader at EP (image base)
mu.msr_write(0xC0000101,TEB)  # GS base
RET=0xdead0000; mu.mem_map(RET,0x1000)
arg=int(sys.argv[1],0) if len(sys.argv)>1 else 0x31
mode=sys.argv[2] if len(sys.argv)>2 else 'run'
rsp=STK+0x80000; mu.mem_write(rsp,struct.pack('<Q',RET))
mu.reg_write(UC_X86_REG_RSP,rsp); mu.reg_write(UC_X86_REG_RCX,arg)
regs=[('rax',UC_X86_REG_RAX),('rbx',UC_X86_REG_RBX),('rcx',UC_X86_REG_RCX),('rdx',UC_X86_REG_RDX),('rsi',UC_X86_REG_RSI),('rdi',UC_X86_REG_RDI),('rbp',UC_X86_REG_RBP),('rsp',UC_X86_REG_RSP)]+[('r%d'%i,getattr(sys.modules['unicorn.x86_const'],'UC_X86_REG_R%d'%i)) for i in range(8,16)]
cnt=[0]
out=open(sys.argv[3],'w') if mode=='trace' else None
def hook_code(uc,addr,size,ud):
    cnt[0]+=1
    if out:
        r=[uc.reg_read(x) for _,x in regs]
        out.write('%x %s %s\n'%(addr,uc.mem_read(addr,size).hex(),' '.join('%x'%v for v in r)))
    if cnt[0]>120000000: uc.emu_stop()
def hook_mem(uc,acc,addr,size,val,ud):
    if out: out.write('M %s %x %d %x\n'%('W' if acc==UC_MEM_WRITE else 'R',addr,size,val if acc==UC_MEM_WRITE else int.from_bytes(uc.mem_read(addr,size),'little')))
def bad(uc,acc,addr,size,val,ud):
    print('BAD MEM',acc,hex(addr),'rip',hex(uc.reg_read(UC_X86_REG_RIP))); return False
mu.hook_add(UC_HOOK_CODE,hook_code)
if out: mu.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,hook_mem)
mu.hook_add(UC_HOOK_MEM_INVALID,bad)
try:
    mu.emu_start(0x140001650,RET)
except UcError as e:
    print('ERR',e,hex(mu.reg_read(UC_X86_REG_RIP)))
print(json.dumps({'arg':hex(arg),'rax':hex(mu.reg_read(UC_X86_REG_RAX)&0xffffffff),'insns':cnt[0],'rip':hex(mu.reg_read(UC_X86_REG_RIP)),'rsp_ok':mu.reg_read(UC_X86_REG_RSP)==rsp+8}))
if out: out.close()
