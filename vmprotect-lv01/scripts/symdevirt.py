
#!/usr/bin/env python3
"""Trace-driven symbolic devirtualizer.
Replays a VM-level trace (vmtrace.py output) with handler semantics over claripy bitvectors.
The VM-entry stack slot holding native RCX (= verify_key's argument) is made symbolic; every
intermediate result is self-checked against the concrete values the emulator wrote."""
import json, sys, claripy
sys.path.insert(0,'/workspace/vmprotect-target/scripts')
from vmlift import OPS
trace=sys.argv[1]; ARG=int(sys.argv[2],0)
L=[json.loads(l) for l in open(trace)]
X=claripy.BVS('x',32)
mem={}   # byte address -> 8-bit expr
def wr(a,size,e):
    for i in range(size): mem[a+i]=claripy.Extract(8*i+7,8*i,e)
def rd(a,size,conc):
    parts=[]
    for i in range(size):
        b=mem.get(a+i)
        if b is None: b=claripy.BVV((conc>>(8*i))&0xff,8)
        parts.append(b)
    e=parts[0] if size==1 else claripy.Concat(*reversed(parts))
    return e
# seed: native RCX pushed by vm_entry
v0=L[0]['vsp']
seeded=False
for k,a,s,v in L[0]['m']:
    pass
for off in range(0,0x100,8):
    pass
mism=0; checked=0
def B(e,n): # resize to n bits
    w=e.size()
    if w==n: return e
    return claripy.ZeroExt(n-w,e) if w<n else claripy.Extract(n-1,0,e)
def check(e,conc,where):
    global mism,checked
    checked+=1
    val=claripy.Solver().eval(e,1,extra_constraints=[X==ARG])[0] if e.symbolic else e.concrete_value
    if val!=conc:
        mism+=1
        if mism<10: print('MISMATCH',where,hex(val),hex(conc))
for idx,x in enumerate(L):
    n=OPS.get(x['op'],'OP_%d'%x['op']); vip=x['vip']; rsp=x['rsp']
    m=[t for t in x['m'] if not (t[1]==rsp-8) and not (0x140055820<=t[1]<0x140055c20) and not (t[0]=='R' and vip<t[1]<vip+12)]
    R=[t for t in m if t[0]=='R']; W=[t for t in m if t[0]=='W']
    if idx<40 and not seeded:
        # first time: mark native-RCX slot (value==ARG among first reads) symbolic
        for k,a,s,v in R:
            if s==8 and v==ARG and a not in mem:
                wr(a,8,claripy.ZeroExt(32,X)); seeded=True; print('input slot',hex(a)); break
    re=[rd(a,s,v) for k,a,s,v in R]
    outs=None
    try:
        if n.startswith('PUSH_IMM') or n=='PUSH_VSP' or n=='CPUID':
            outs=[claripy.BVV(v,8*s) for k,a,s,v in W]
        elif n.startswith('PUSH_VREG') or n.startswith('POP_VREG'):
            outs=[B(re[0],8*W[0][2])]
        elif n.split('_')[0] in('ADD','SUB','NOR','NAND','SHL','SHR','IMUL'):
            op=n.split('_')[0]; sz=W[0][2]*8 if op!='IMUL' else 32
            a=B(re[0],sz); b=B(re[1],sz) if op not in('SHL','SHR') else re[1]
            if op=='ADD': r=a+b
            elif op=='SUB': r=a-b
            elif op=='NOR': r=~(a|b)
            elif op=='NAND': r=~(a&b)
            elif op in('SHL','SHR'):
                cnt=B(b,sz)&(sz-1)
                r=(a<<cnt) if op=='SHL' else claripy.LShR(a,cnt)
            if op=='IMUL':
                p=claripy.SignExt(32,a)*claripy.SignExt(32,b)
                outs=[claripy.Extract(63,32,p),claripy.Extract(31,0,p),claripy.BVV(W[2][3],8*W[2][2])]
            else:
                outs=[r,claripy.BVV(W[1][3],8*W[1][2])]   # flags kept concrete
        elif n.startswith('READ'):
            outs=[B(re[1],8*W[0][2])]
        elif n.startswith('WRITE'):
            outs=[B(re[1],8*W[0][2])]
        else:
            # generic (VMEXIT_CALL / POPF / POP_VSP / JMP): value-matching data flow
            outs=[]
            for k,a,s,v in W:
                src=None
                for (k2,a2,s2,v2),e in zip(R,re):
                    if s2==s and v2==v: src=e
                outs.append(src if src is not None else claripy.BVV(v,8*s))
    except Exception as ex:
        print('ERR at',idx,n,ex,R,W); raise
    for (k,a,s,v),e in zip(W,outs):
        e=B(e,8*s); wr(a,s,e)
        if e.symbolic: check(e,v,'%d %s %x'%(idx,n,vip))
# result: rax slot read by final VMEXIT == concrete returned eax
last=L[-1]
print('checked',checked,'mismatches',mism)
import pickle
res=None
for k,a,s,v in last['m']:
    if k=='R' and s==8:
        e=rd(a,8,v)
        if e.symbolic:
            print('symbolic slot',hex(a),'concrete',hex(v))
            if res is None: res=e   # first symbolic slot popped by VMEXIT = RAX (verified below vs emulator)
res32=claripy.Extract(31,0,res)
s=claripy.simplify(res32)
open('/workspace/vmprotect-target/traces/devirt_expr.txt','w').write(str(s))
pickle.dump(s,open('/workspace/vmprotect-target/traces/devirt_expr.pkl','wb'))
print('expr size',len(str(s)))
print(str(s)[:3000])

# validate the recovered expression against the emulator for the traced input and a few others
import random
print('f(ARG)=',hex(claripy.Solver().eval(s,1,extra_constraints=[X==ARG])[0]))
for t in [0x31,0x30,0x32,0x0,0x41]:
    print('f(%#x)='%t, hex(claripy.Solver().eval(s,1,extra_constraints=[X==t])[0]))
