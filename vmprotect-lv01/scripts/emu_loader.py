
# Emulate the VMProtect loader from the PE entry point with minimal WinAPI stubs, until it reaches the
# original entry in .text. Then save a memory snapshot so verify_key can be run with a correctly initialised runtime.
import pefile, sys, struct, json, pickle
from unicorn import *
from unicorn.x86_const import *
BIN='/workspace/vmprotect-target/lv01_x64.vmp.exe'
pe=pefile.PE(BIN); IB=pe.OPTIONAL_HEADER.ImageBase
img=pe.get_memory_mapped_image(); SIZE=(len(img)+0xfff)&~0xfff
mu=Uc(UC_ARCH_X86,UC_MODE_64)
mu.mem_map(IB,SIZE); mu.mem_write(IB,img)
STK=0x7f000000; mu.mem_map(STK,0x100000)
TEB=0x7fe00000; PEB=TEB+0x1000; mu.mem_map(TEB,0x10000)
mu.mem_write(TEB+0x30,struct.pack('<Q',TEB)); mu.mem_write(TEB+0x60,struct.pack('<Q',PEB))
mu.mem_write(TEB+0x40,struct.pack('<QQ',0x1234,0x5678))  # pid,tid
mu.mem_write(PEB+0x10,struct.pack('<Q',IB))
mu.mem_write(PEB+0x118,struct.pack('<IIHHI',10,0,19045,0,2))
mu.msr_write(0xC0000101,TEB)
KUSD=0x7ffe0000; mu.mem_map(KUSD,0x1000)
mu.mem_write(KUSD+0x26c,struct.pack('<II',10,0)); mu.mem_write(KUSD+0x260,struct.pack('<I',19045))
STUB=0x70000000; mu.mem_map(STUB,0x10000); mu.mem_write(STUB,b'\xc3'*0x10000)
HEAP=0x60000000; mu.mem_map(HEAP,0x4000000); heap=[HEAP]
stubs={}; names={}
def stub_for(name):
    if name not in stubs:
        a=STUB+len(stubs)*16; stubs[name]=a; names[a]=name
    return stubs[name]
for e in pe.DIRECTORY_ENTRY_IMPORT:
    for i in e.imports:
        n=(e.dll.decode()+'!'+(i.name.decode() if i.name else 'ord%d'%i.ordinal))
        mu.mem_write(i.address,struct.pack('<Q',stub_for(n)))
calls=[]
def R(r): return mu.reg_read(r)
def cstr(a):
    s=b''
    while True:
        c=bytes(mu.mem_read(a,1))
        if c==b'\0' or len(s)>200: return s.decode('latin1')
        s+=c; a+=1
def alloc(n):
    a=heap[0]; heap[0]+= (n+0xfff)&~0xfff; return a
modbase={}
def api(uc,addr,size,ud):
    if addr not in names: return
    n=names[addr]; rcx,rdx,r8,r9=R(UC_X86_REG_RCX),R(UC_X86_REG_RDX),R(UC_X86_REG_R8),R(UC_X86_REG_R9)
    ret=1; short=n.split('!')[-1]
    if short in('GetModuleHandleA','GetModuleHandleW','LoadLibraryA'):
        if rcx==0: ret=IB
        else:
            nm=cstr(rcx) if short!='GetModuleHandleW' else 'w'
            ret=modbase.setdefault(nm.lower(),0x10000000+0x100000*len(modbase))
    elif short=='GetProcAddress':
        nm=cstr(rdx) if rdx>0xffff else 'ord%d'%rdx; ret=stub_for('dyn!'+nm)
    elif short=='VirtualAlloc': ret=alloc(rdx)
    elif short=='VirtualProtect':
        if r9: uc.mem_write(r9,struct.pack('<I',0x20))
    elif short=='GetSystemInfo':
        si=struct.pack('<HHIQQQIIIHH',9,0,0x1000,0x10000,0x7ffffffeffff,0xff,8,8664,0x10000,6,0x5507); uc.mem_write(rcx,si.ljust(48,b'\0'))
    elif short in('GetTickCount',): ret=0x100000
    elif short=='GetCurrentProcessId': ret=0x1234
    elif short=='GetCurrentThreadId': ret=0x5678
    elif short=='GetProcessAffinityMask':
        uc.mem_write(rdx,struct.pack('<Q',1)); uc.mem_write(r8,struct.pack('<Q',1))
    elif short=='CreateToolhelp32Snapshot': ret=0x44
    elif short in('Thread32First','Thread32Next'): ret=0
    elif short=='HeapAlloc': ret=alloc(r8)
    elif short=='GetProcessHeap': ret=0x5000
    elif short=='IsDebuggerPresent': ret=0
    else: ret=1
    calls.append((n, hex(rcx), hex(rdx), hex(ret)))
    uc.reg_write(UC_X86_REG_RAX,ret)
mu.hook_add(UC_HOOK_CODE,api,begin=STUB,end=STUB+0x10000)
sysc=[]
def hsys(uc,ud):
    sysc.append((hex(R(UC_X86_REG_RAX)),hex(R(UC_X86_REG_RIP))))
    uc.reg_write(UC_X86_REG_RAX,0xC0000353 if False else 0)  # STATUS_SUCCESS
mu.hook_add(UC_HOOK_INSN,hsys,None,1,0,UC_X86_INS_SYSCALL)
slotw=[]
def hw(uc,acc,a,s,v,u): slotw.append((hex(v),hex(R(UC_X86_REG_RIP))))
mu.hook_add(UC_HOOK_MEM_WRITE,hw,begin=0x14004a900,end=0x14004a907)
oep=[None]; cnt=[0]
def hc(uc,a,s,u):
    cnt[0]+=1
    if 0x140001000<=a<0x140009000 and oep[0] is None:
        oep[0]=a; uc.emu_stop()
    if cnt[0]>int(sys.argv[1]): uc.emu_stop()
mu.hook_add(UC_HOOK_CODE,hc)
mu.hook_add(UC_HOOK_MEM_INVALID,lambda uc,acc,ad,s,v,u:(print('BAD',acc,hex(ad),hex(uc.reg_read(UC_X86_REG_RIP))),False)[1])
rsp=STK+0x80000; mu.mem_write(rsp,struct.pack('<Q',0xdead0000)); mu.reg_write(UC_X86_REG_RSP,rsp)
EP=IB+pe.OPTIONAL_HEADER.AddressOfEntryPoint
try: mu.emu_start(EP,0xdead0000)
except UcError as e: print('ERR',e,hex(R(UC_X86_REG_RIP)))
print(json.dumps({'insns':cnt[0],'oep':hex(oep[0]) if oep[0] else None,'rip':hex(R(UC_X86_REG_RIP)),'slot_writes':slotw,'syscalls':sysc[:20],'nsys':len(sysc)}))
for c in calls[:80]: print(c)
print('ncalls',len(calls))
if oep[0]:
    snap={'regions':[(b,bytes(mu.mem_read(b,sz))) for b,sz in [(IB,SIZE),(TEB,0x10000),(KUSD,0x1000),(STUB,0x10000),(HEAP,heap[0]-HEAP)] if sz>0],'heap':(HEAP,0x4000000),'stubs':names}
    pickle.dump(snap,open('/workspace/vmprotect-target/traces/snapshot_after_loader.pkl','wb'))
    print('snapshot saved')
