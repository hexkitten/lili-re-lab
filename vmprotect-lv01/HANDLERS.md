# VM handler table — lv01_x64.vmp.exe (VMProtect 3.x, x64)
Dispatcher 0x140050BFE: movzx r10d, byte [rsi]; add rsi,1; movsxd rax, dword [r11 + r10*4]; add rax, r11; push rax; ret
Table base r11 = 0x140055820, 256 int32 slots (relative to the table), 256 distinct handlers. 62 were exercised by verify_key and classified below.
Stack-overflow guard 0x140050C22: if rbp <= rsp+0x180 move the VM stack (only on PUSH handlers).
VIP=RSI (goes forward, opcodes and operands in plain text), VSP=RBP, VREGS=[RSP+idx] (idx = 1 operand byte, 0x00..0xC0), handler base=R11

| class | opcodes (decimal) | semantics |
|---|---|---|
| PUSH_IMM_B (zero-extended to word) | 5,160,162 | push u8 operand |
| PUSH_IMM_W | 70,124,143,243 | push u16 |
| PUSH_IMM_D | 43,120,192,219,245 | push u32 |
| PUSH_IMM_Q | 48,204,212,249 | push u64 |
| PUSH_VREG_D / _Q | 13 / 87,163,176,224 | push vreg[idx] |
| POP_VREG_D / _Q | 0,132,229 / 78,186 | vreg[idx] = pop |
| PUSH_VSP | 10 | push rbp |
| POP_VSP | 156,169 | rbp = [rbp] |
| ADD_D / ADD_Q | 51,214 / 27 | a+b, push result and RFLAGS |
| SUB_D / SUB_Q | 24,179 / 34 | a-b, push result and RFLAGS |
| NOR_D / NOR_Q | 76,116 / 9,122,159,246 | ~a & ~b (+flags) |
| NAND_D / NAND_Q | 30,127 / 66 | ~a or ~b (+flags) |
| SHL_D | 52 | a << (cl&31) (+flags) |
| SHR_D / SHR_Q | 79,220 / 57 | a >> cl (+flags) |
| IMUL_D | 102 | edx:eax = a*b signed, push hi, lo, flags |
| READ_D / READ_W / READ_Q | 61,184 / 115 / 225 | push [pop] (DS) |
| READ_SS_D / READ_SS_Q | 74,112,135,217 / 67 | push ss:[pop] |
| WRITE_SS_D | 60,232 | ss:[pop] = pop |
| READ_GS_Q | 59 | push gs:[pop] (TEB/PEB access) |
| CPUID | 8 | pops eax,ecx; pushes eax,ebx,ecx,edx |
| POPF | 44 | RFLAGS = pop |
| JMP | 83 | rsi = pop; r11 reloaded (new block) |
| VMEXIT_CALL | 147 | pop all native regs, call native target, re-enter VM (push imm32; call vm_entry) |
| VMEXIT | 141 | pop all native regs + ret |

VM entry 0x140050AD1: push 16 GPRs + RFLAGS, then decrypt the VIP from the pushed imm32:
  e=imm+0x20234F0F; e=rol32(e,3); e+=1; e=bswap(e); e-=0xC63B433B; e=-e; e^=0xBCB14905; VIP = e + 0x100000000
  (verify_key stub: push 0xFE3CE08A -> VIP 0x1400E084D, checked against the emulator)
Idioms: XOR = NOR(NOR(a,a)... ) / NAND chains; OR = NAND(~a,~b); a-b uses SUB handlers; branches = flag>>6 (ZF) &1 -> pick address from a pushed pair via PUSH_VSP+READ_SS
