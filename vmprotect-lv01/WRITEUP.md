# VMProtect Lv01 write-up

```text
VMProtect 3.x devirtualization: banda59 "VMP Devirtualize Chall Lv01" (x64)
Target : (Lv01)-chall-x64.vmp.exe  sha256 288df62b1a4c12118c79adac7538127c811df990a324fa10aa15b2e0b5b13fc9
Source : https://github.com/banda59/VMP-devirtualize-project  (Challenge/)
Prior  : hackyboiz "VMProtect Devirtualization Part 2" (https://hackyboiz.github.io/2025/12/11/banda/VMPpart2/en/),
         done with Intel Pin + Triton on Windows. This run is separate: it used Unicorn, a trace lifter and a Z3 proof on Linux,
         and no Windows.
Goal   : remove the VM from verify_key so that it still returns 0x469D4DF1 with no interpreter

[Triage]
PE64 MSVC 19.50 debug build. The VMP sections have random names (.ZgT, .Cw", ."!o). The entry point is in VMP code.
DIE gives only "(Heur) Protection/Packer: Generic". .text is native except verify_key.
WndProc @0x140001905: key '1' -> verify_key(0x31) -> cmp eax,0x469D4DF1 -> "Success"/"Devirtualization FAILED"
verify_key @0x140001650 = jmp 0x140018685 -> push 0xFE3CE08A ; call vm_entry(0x140050AD1)

[VM architecture]
VM entry : pushes 16 GPRs + RFLAGS, then decrypts the VIP from the pushed imm32:
           e=imm+0x20234F0F; rol 3; +1; bswap; -0xC63B433B; neg; ^0xBCB14905; VIP=e+0x100000000  (0xFE3CE08A -> 0x1400E084D)
Registers: VIP=RSI (goes forward)  VSP=RBP (stack VM)  VREGs=[RSP+idx] (idx byte 0..0xC0)  R11=handler table base
Dispatch : one central fetch-decode loop @0x140050BFE:
           movzx r10d,[rsi]; inc rsi; movsxd rax,[r11+r10*4]; add rax,r11; push rax; ret
Table    : 0x140055820, 256 int32 relative slots -> 256 distinct handlers (many duplicates with different junk code)
Encoding : 1-byte opcode + plain little-endian operand (none, B/W/D/Q imm, or 1-byte vreg index).
           In this build the bytecode has no rolling key. Junk code (cmc/clc/bswap/movsx on dead registers) is mixed into every handler.
Guard    : 0x140050C22 checks the VM stack against RSP+0x180 after pushes
Handlers : 62 exercised and classified: PUSH_IMM_{B,W,D,Q}, PUSH/POP_VREG_{D,Q}, PUSH_VSP, POP_VSP,
           ADD/SUB_{D,Q}, NOR/NAND_{D,Q}, SHL_D, SHR_{D,Q}, IMUL_D, READ_{W,D,Q}, READ_SS_{D,Q}, WRITE_SS_D,
           READ_GS_Q, CPUID, POPF, JMP, VMEXIT_CALL (native call + re-enter), VMEXIT
Idioms   : xor = NOR/NAND chains; rotl = SHL|SHR combined with NAND;
           branches = ZF taken as (flags>>6)&1 and used to pick between two pushed addresses with PUSH_VSP/READ_SS

[What VMP adds to the function]
Before the original code, the VM reads ctx=*(u64*)0x14004A900, which the VMP loader fills at the entry point.
It builds key = f(CPUID(1), PEB->OSBuildNumber) ^ (u32)ctx, then scans ctx+0x30 for an entry with (e ^ 0xCB06FF83)==key,
counting down count = [ctx+0x158] ^ 0xE7A09685.
With no loader-built ctx, the loop runs ~3.9e9 times, so plain emulation of the function looks like it hangs.
I built a minimal fake ctx (one matching entry), and verify_key then ran to the end: 22,692 native instructions, stack balanced.
(Reading this table as an environment-keyed runtime lookup is my inference. The loop logic above is taken from the lifted trace.)

[Devirtualized logic]  bytecode 0x14005AC45..0x14005AF31 (after a JMC VMEXIT_CALL to 0x14000126C)
  uint32_t verify_key(uint32_t k) {
      uint32_t h = 0xCAFEBABE ^ k;
      h = rotl32(h, 7);
      h += 0x1337;
      h ^= 0xDEADBEEF;
      return (h * 0x45D9F3B) ^ (h >> 16);
  }
Lifted trace for k=0x31: xor->0xCAFEBA8F, rotl7->0x7F5D47E5, +0x1337->0x7F5D5B1C, ^DEADBEEF->0xA1F0E5F3,
  imul lo 0x469DEC01 ^ 0xA1F0 = 0x469D4DF1

[How it was cracked]
1. Unicorn emulation of the function only, inside bubblewrap (no network, read-only root, timeout), with a fake TEB/PEB
2. Logged every dispatch (VIP, opcode, VSP, every memory read and write) and classified handlers from their native
   bodies and data flow
3. Symbolic devirtualizer: replay the VM trace over claripy bitvectors with arg = symbol x. Every symbolic write was checked
   against the concrete value the emulator wrote: 89 checks, 0 mismatches
4. Z3: the native reconstruction == the VM expression for ALL 2^32 inputs (no counterexample); 0x31 is the only preimage of 0x469D4DF1
5. Patch: replaced the VM entry at 0x140001650 with 34 bytes of native code -> lv01_x64.devirt.exe

[Proof]  (sandboxed)
  ORIGINAL verify_key(0x31)=0x469d4df1  insns=22692  inside VMP section=22678
  PATCHED  verify_key(0x31)=0x469d4df1  insns=10     inside VMP section=0   -> SUCCESS
  Random differential test: 200 inputs, 0 mismatches (VM vs patched native vs Python model)
  Result: 0x469D4DF1   (input key '1' = 0x31)

[New in this run]
- The loader-dependent context table in the prologue explains why VMP functions "hang" under bare emulation, and
  how to satisfy it with a one-entry fake context
- A general trace -> claripy lifter that checks itself against the concrete trace, finished with a full Z3 equivalence proof
  (no Pin, no Windows)
```
