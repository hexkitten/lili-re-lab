
import pefile, struct
pe=pefile.PE('/workspace/vmprotect-target/lv01_x64.vmp.exe')
IB=pe.OPTIONAL_HEADER.ImageBase
img=pe.get_memory_mapped_image()
targets={0x9c64:'Result1',0x9c80:'Result2',0x9c78:'SUCCESS',0x9c90:'FAILED',0x9c40:'IfYouHave',0x9c11:'Press'}
for s in pe.sections:
    if not s.Characteristics & 0x20000000: continue
    a=s.VirtualAddress; b=a+s.Misc_VirtualSize
    for p in range(a,b-4):
        d=struct.unpack_from('<i',img,p)[0]
        t=p+4+d
        if t in targets: print(s.Name.rstrip(b'\0'),hex(IB+p),targets[t], img[p-3:p].hex())

