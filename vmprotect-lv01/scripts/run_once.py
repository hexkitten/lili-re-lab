# run verify_key(arg) once in the emulator, report result
import sys, json
exec(open('/workspace/vmprotect-target/scripts/emu_core.py').read())
cnt=[0]
def hc(uc,a,s,u):
    cnt[0]+=1
    if cnt[0]>int(sys.argv[2] if len(sys.argv)>2 else '50000000'): uc.emu_stop()
mu.hook_add(UC_HOOK_CODE,hc)
mu.hook_add(UC_HOOK_MEM_INVALID,lambda uc,a,ad,s,v,u:(print('BAD',hex(ad),hex(uc.reg_read(UC_X86_REG_RIP))),False)[1])
try: mu.emu_start(0x140001650,RET)
except UcError as e: print('ERR',e,hex(mu.reg_read(UC_X86_REG_RIP)))
rip=mu.reg_read(UC_X86_REG_RIP)
print(json.dumps({'arg':hex(ARG),'returned':rip==RET,'eax':hex(mu.reg_read(UC_X86_REG_RAX)&0xffffffff),'insns':cnt[0],'rsp_balanced':mu.reg_read(UC_X86_REG_RSP)==RSP0+8}))
