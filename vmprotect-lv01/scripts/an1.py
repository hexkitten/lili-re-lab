
import json,collections,sys
L=[json.loads(l) for l in open(sys.argv[1])]
def norm(x):
    out=[]
    vip=x['vip']; vsp=x['vsp']; rsp=x['rsp']
    for k,a,s,v in x['m']:
        if a==rsp-8: continue  # dispatcher push rax/ret
        if 0x140055820<=a<0x140055c20: continue
        if vip<a<vip+16 and k=='R': t='bc+%d'%(a-vip)
        elif rsp<=a<rsp+0x180: t='vr[%#x]'%(a-rsp)
        elif vsp-0x40<=a<vsp+0x100: t='vs%+d'%(a-vsp)
        else: t='@%x'%a
        out.append('%s:%s/%d=%x'%(k,t,s,v))
    return out
seen={}
for x in L:
    if x['op'] not in seen: seen[x['op']]=(x,norm(x))
for op in sorted(seen):
    x,n=seen[op]; print(op,hex(x['h']),' '.join(n))
