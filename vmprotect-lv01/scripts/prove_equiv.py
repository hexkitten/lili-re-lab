# Prove (Z3 via claripy) the native reconstruction == devirtualized VM expression for ALL 2^32 inputs.
import pickle, claripy
E=pickle.load(open('/workspace/vmprotect-target/traces/devirt_expr.pkl','rb'))
X=[l for l in E.leaf_asts() if l.symbolic][0]
def recon(x):
    h=claripy.BVV(0xCAFEBABE,32) ^ x
    h=claripy.RotateLeft(h,7)
    h=h+0x1337
    h=h ^ 0xDEADBEEF
    return (h*0x45D9F3B) ^ claripy.LShR(h,16)
s=claripy.Solver(); s.add(recon(X)!=E)
print('counterexample exists?', s.satisfiable())
M=0xffffffff
def py(x):
    h=(0xCAFEBABE^x)&M; h=((h<<7)|(h>>25))&M; h=(h+0x1337)&M; h^=0xDEADBEEF
    return ((h*0x45D9F3B)&M) ^ (h>>16)
print('verify_key(0x31)=%#x'%py(0x31))
# which inputs give the target? (invert: solve for x)
s2=claripy.Solver(); s2.add(E==0x469D4DF1)
print('solutions for 0x469D4DF1:', [hex(v) for v in s2.eval(X,4)])
