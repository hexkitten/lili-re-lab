
import pefile, capstone, sys
pe=pefile.PE('/workspace/vmprotect-target/lv01_x64.vmp.exe')
IB=pe.OPTIONAL_HEADER.ImageBase
img=pe.get_memory_mapped_image()
def find(s):
    out=[];i=img.find(s)
    while i!=-1: out.append(i); i=img.find(s,i+1)
    return out
targets={}
for s in [b'Result: 0x%08X',b'SUCCESS',b'Devirtualization FAILED',b'If you have devirtualized',b'Press to Verify']:
    for o in find(s): targets[o]=s
print({hex(IB+k):v for k,v in targets.items()})
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64); md.detail=True
text=pe.sections[0]
code=img[text.VirtualAddress:text.VirtualAddress+text.Misc_VirtualSize]
insns=list(md.disasm(code, IB+text.VirtualAddress))
idx={i.address:n for n,i in enumerate(insns)}
for n,i in enumerate(insns):
    for op in i.operands:
        if op.type==capstone.x86.X86_OP_MEM and op.mem.base==capstone.x86.X86_REG_RIP:
            t=i.address+i.size+op.mem.disp-IB
            if t in targets:
                print('XREF',hex(i.address),targets[t])
                for j in insns[max(0,n-40):n+12]: print('   ',hex(j.address),j.mnemonic,j.op_str)

