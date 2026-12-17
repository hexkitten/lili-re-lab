
# Dump native instruction sequence of the first execution of every VM handler (opcode), from emulation.
import sys, json
exec(open('/workspace/vmprotect-target/scripts/emu_core.py').read())
import capstone
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
TB=0x140055820
LIM=int(sys.argv[2],0)
seqs={}; cur=[None]; buf=[]
cnt=[0]
def hc(uc,a,s,u):
    cnt[0]+=1
    if cnt[0]>LIM: uc.emu_stop()
    ins=next(md.disasm(bytes(uc.mem_read(a,s)),a))
    buf.append('%x: %s %s'%(a,ins.mnemonic,ins.op_str))
def hm(uc,acc,addr,size,val,u):
    if TB<=addr<TB+0x400 and size==4:
        if cur[0] is not None and cur[0] not in seqs: seqs[cur[0]]=list(buf)
        buf.clear(); cur[0]=(addr-TB)//4
mu.hook_add(UC_HOOK_CODE,hc); mu.hook_add(UC_HOOK_MEM_READ,hm)
try: mu.emu_start(0x140001650,RET)
except UcError as e: print('ERR',e)
json.dump({str(k):v for k,v in seqs.items()},open(sys.argv[3],'w'),indent=0)
print(len(seqs),'handlers')
