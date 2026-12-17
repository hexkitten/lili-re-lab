
#!/usr/bin/env python3
"""Static disassembler for the VMProtect 3.x VM in lv01_x64.vmp.exe.
 - decodes the encrypted VIP passed to the VM entry (push imm32; call vm_entry)
 - walks bytecode linearly: 1-byte opcode -> handler table @0x140055820 (int32 rel offsets), operands plain little-endian
Usage: vmdis.py [entry_stub_va ...]"""
import pefile, struct, sys
sys.path.insert(0,'/workspace/vmprotect-target/scripts')
from vmlift import OPS
BIN='/workspace/vmprotect-target/lv01_x64.vmp.exe'
pe=pefile.PE(BIN); IB=pe.OPTIONAL_HEADER.ImageBase; img=pe.get_memory_mapped_image()
TB=0x140055820
def u(fmt,va): return struct.unpack_from(fmt,img,va-IB)[0]
M32=0xffffffff
def rol(x,n): return ((x<<n)|(x>>(32-n)))&M32
def decode_entry(imm):
    # vm_entry @0x140050ad1: esi=[rsp+0x80]; add 0x20234f0f; rol 3; inc; bswap; sub 0xc63b433b; neg; xor 0xbcb14905; rsi+=0x100000000
    e=(imm+0x20234f0f)&M32; e=rol(e,3); e=(e+1)&M32
    e=struct.unpack('<I',struct.pack('>I',e))[0]
    e=(e-0xc63b433b)&M32; e=(-e)&M32; e^=0xbcb14905
    return e+0x100000000
OPLEN={'PUSH_IMM_B':1,'PUSH_IMM_W':2,'PUSH_IMM_D':4,'PUSH_IMM_Q':8,'PUSH_VREG_D':1,'PUSH_VREG_Q':1,'POP_VREG_D':1,'POP_VREG_Q':1}
def handler(op): return TB+u('<i',TB+op*4)
def disasm(vip,maxn=2000):
    out=[]
    for _ in range(maxn):
        op=img[vip-IB]; n=OPS.get(op,'OP_%d'%op); L=OPLEN.get(n,0)
        opnd=int.from_bytes(img[vip-IB+1:vip-IB+1+L],'little') if L else None
        s='%x: %02x  %-12s'%(vip,op,n)
        if opnd is not None: s+=(' v%02x'%opnd if 'VREG' in n else ' %#x'%opnd)
        out.append(s); vip+=1+L
        if n in('JMP','VMEXIT','VMEXIT_CALL') or n.startswith('OP_'): break
    return out
if __name__=='__main__':
    for a in sys.argv[1:]:
        a=int(a,16)
        # entry stub: e9 rel32 -> push imm32 ; call vm_entry
        if img[a-IB]==0xe9: a=a+5+u('<i',a+1)
        assert img[a-IB]==0x68, hex(img[a-IB])
        imm=u('<I',a+1); vip=decode_entry(imm)
        print('; entry stub %x push %#x -> VIP %#x'%(a,imm,vip))
        print('\n'.join(disasm(vip)))
