# Replace the VMProtect entry of verify_key (0x140001650) with the recovered native code -> lv01_x64.devirt.exe
import pefile, capstone
SRC='/workspace/vmprotect-target/lv01_x64.vmp.exe'; DST='/workspace/vmprotect-target/lv01_x64.devirt.exe'
code=bytes.fromhex(
 '89c8'          # mov eax, ecx
 '35bebafeca'    # xor eax, 0xCAFEBABE
 'c1c007'        # rol eax, 7
 '0537130000'    # add eax, 0x1337
 '35efbeadde'    # xor eax, 0xDEADBEEF
 '89c2'          # mov edx, eax
 'c1ea10'        # shr edx, 16
 '69c03b9f5d04'  # imul eax, eax, 0x45D9F3B
 '31d0'          # xor eax, edx
 'c3')           # ret
pe=pefile.PE(SRC); off=pe.get_offset_from_rva(0x1650)
data=bytearray(open(SRC,'rb').read()); data[off:off+len(code)]=code
open(DST,'wb').write(data)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
for i in md.disasm(code,0x140001650): print('  %x: %s %s'%(i.address,i.mnemonic,i.op_str))
print('patched',len(code),'bytes at file offset',hex(off))
