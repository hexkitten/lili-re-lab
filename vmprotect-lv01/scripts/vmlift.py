
# VM trace lifter for lv01_x64.vmp.exe (VMProtect 3.x, x64). Turns the dispatch log into VM assembly with concrete values.
import json,sys
OPS={}
def d(name,*ops):
    for o in ops: OPS[o]=name
d('POP_VREG_D',0,132,229); d('POP_VREG_Q',78,186)
d('PUSH_VREG_D',13); d('PUSH_VREG_Q',87,163,176,224)
d('PUSH_IMM_W',70,124,143,243); d('PUSH_IMM_D',43,120,192,219,245); d('PUSH_IMM_Q',48,204,212,249)
d('PUSH_VSP',10); d('CPUID',8)
d('NOR_Q',9,122,159,246); d('NAND_Q',66); d('NAND_D',30,127); d('NOR_D',76,116)
d('ADD_Q',27); d('ADD_D',51,214); d('SUB_D',24,179); d('SHL_D',52); d('SHR_Q',57)
d('READ_GS_Q',59); d('READ_D',61,184); d('READ_Q',225); d('READ_W',115); d('READ_SS_Q',67); d('READ_SS_D',112)
d('JMP',83)
d('POPF',44); d('WRITE_SS_D',232,60); d('SUB_Q',34); d('POP_VSP',156,169); d('VMEXIT_CALL',147); d('VMEXIT',141)
d('READ_SS_D',217,74,135); d('PUSH_IMM_B',162,5,160); d('SHR_D',220,79); d('IMUL_D',102)
def fmt(x):
    n=OPS.get(x['op'],'OP_%d'%x['op'])
    vip=x['vip']; rsp=x['rsp']
    bc=[(a-vip,s,v) for k,a,s,v in x['m'] if k=='R' and vip<a<vip+12]
    st=[(k,a-x['vsp'],s,v) for k,a,s,v in x['m'] if x['vsp']-0x20<=a<x['vsp']+0x40]
    ext=[(k,a,s,v) for k,a,s,v in x['m'] if not (vip<=a<vip+12) and not (x['vsp']-0x20<=a<x['vsp']+0x40) and not (rsp-8<=a<rsp+0x180) and not (0x140055820<=a<0x140055c20)]
    vr=[(k,a-rsp,s,v) for k,a,s,v in x['m'] if rsp<=a<rsp+0x180]
    arg=''
    if n.startswith('PUSH_IMM'): arg='%#x'%bc[0][2]
    elif 'VREG' in n: arg='v%02x = %#x'%(vr[0][1],vr[0][3])
    else:
        rd=[v for k,o,s,v in st if k=='R']; wr=[v for k,o,s,v in st if k=='W']
        arg='in=%s out=%s'%([hex(v) for v in rd],[hex(v) for v in wr])
        if ext: arg+=' mem=%s'%[(k,hex(a),hex(v)) for k,a,s,v in ext]
    return '%x  %-12s %s'%(vip,n,arg)
if __name__=='__main__':
    L=[json.loads(l) for l in open(sys.argv[1])]
    a=int(sys.argv[2]); b=int(sys.argv[3])
    for x in L[a:b]: print(fmt(x))
