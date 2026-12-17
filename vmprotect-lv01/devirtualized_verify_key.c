// Devirtualized verify_key (lv01_x64.vmp.exe @ 0x140001650), recovered from VM bytecode 0x14005AC45..0x14005AF31
// Proven equal to the VM's output for ALL 2^32 inputs (Z3, scripts/prove_equiv.py). Debug build: the VM also spills ecx
// to the shadow space, does sub rsp,0x30 and calls __CheckForDebuggerJustMyCode (0x14000126C) through VMEXIT_CALL.
uint32_t verify_key(uint32_t key)          // called as verify_key('1') from WndProc @0x140001919
{
    uint32_t h = 0xCAFEBABE;
    h ^= key;
    h  = (h << 7) | (h >> 25);              // rotl32(h, 7)
    h += 0x1337;
    h ^= 0xDEADBEEF;
    return (h * 0x45D9F3B) ^ (h >> 16);     // imul low 32 bits XOR (pre-multiply h >> 16)
}
// verify_key(0x31) = 0x469D4DF1 -> "If you have devirtualized, Success!"  (0x31 is the only preimage, per Z3)
//
// VMP-injected prologue (runs before the code above, it is not part of the original function):
//   ctx   = *(u64*)0x14004A900                        // runtime context, filled by the VMP loader at the PE entry point
//   key   = f(CPUID(1).eax/ebx, PEB->OSBuildNumber<<7) ^ (u32)ctx
//   count = *(u32*)(ctx+0x158) ^ 0xE7A09685
//   for (e = ctx+0x30; count; e += 8, count--) if ((*(u32*)e ^ 0xCB06FF83) == key) break;
//   -> if the context is missing (standalone emulation) this loop runs ~3.9e9 times (the "hang")
