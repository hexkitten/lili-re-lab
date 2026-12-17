
# VM-level tracer: logs each dispatch (VIP, opcode, handler) plus per-handler memory effects.
import sys, struct, json
sys.argv=[sys.argv[0]]+sys.argv[1:]
exec(open('/workspace/vmprotect-target/scripts/emu_core.py').read())
TB=0x140055820
LIM=int(sys.argv[2],0) if len(sys.argv)>2 else 3000000
outf=open(sys.argv[3],'w')
cur=None; recs=[]
def flush():
    if cur: outf.write(json.dumps(cur)+'\n')
def hm(uc,acc,addr,size,val,ud):
    global cur
    if acc==UC_MEM_READ and TB<=addr<TB+0x400 and size==4:
        flush()
        cur={'vip':uc.reg_read(UC_X86_REG_RSI)-1,'op':(addr-TB)//4,'vsp':uc.reg_read(UC_X86_REG_RBP),'rsp':uc.reg_read(UC_X86_REG_RSP),'h':(TB+struct.unpack('<i',uc.mem_read(addr,4))[0]),'m':[]}
        return
    if cur is None: return
    if acc==UC_MEM_READ: v=int.from_bytes(uc.mem_read(addr,size),'little'); k='R'
    else: v=val & ((1<<(8*size))-1); k='W'
    cur['m'].append([k,addr,size,v])
cnt=[0]
def hc(uc,a,s,u):
    cnt[0]+=1
    if cnt[0]>LIM: uc.emu_stop()
mu.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,hm)
mu.hook_add(UC_HOOK_CODE,hc)
mu.hook_add(UC_HOOK_MEM_INVALID,lambda uc,a,ad,s,v,u:(print('BAD',hex(ad),hex(uc.reg_read(UC_X86_REG_RIP))),False)[1])
try: mu.emu_start(0x140001650,RET)
except UcError as e: print('ERR',e,hex(mu.reg_read(UC_X86_REG_RIP)))
flush(); outf.close()
print(json.dumps({'rax':hex(mu.reg_read(UC_X86_REG_RAX)&0xffffffff),'insns':cnt[0],'rip':hex(mu.reg_read(UC_X86_REG_RIP))}))
