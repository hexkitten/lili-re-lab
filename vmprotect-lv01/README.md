# vmprotect-lv01

Devirtualization of banda59's public **"VMP Devirtualize Chall Lv01"** (x64, VMProtect 3.x):
https://github.com/banda59/VMP-devirtualize-project (`Challenge/`). The binary is not redistributed here.

- `WRITEUP.md`: full write-up (triage, VM architecture, loader context, recovered logic, proof).
- `HANDLERS.md`: classified VM handlers (62 of 256 slots).
- `devirtualized_verify_key.c`: recovered native `verify_key`.
- `vm_trace_lifted_verify_key.txt`: lifted VM trace for key `0x31`.
- `vm_static_disasm_entry_block.txt`: static disassembly of the VM bytecode entry block.
- `devirt_expr_symbolic.txt`: symbolic expression recovered by the claripy lifter.
- `die_output.txt`: Detect It Easy output for the target.
- `scripts/`: emulation (`emu_*.py`, `emu_core.py`), tracing and lifting (`vmtrace.py`, `vmlift.py`, `vmdis.py`, `handler_dump.py`), symbolic devirtualization (`symdevirt.py`), Z3 proof (`prove_equiv.py`), patching and verification (`patch_devirt.py`, `verify_patched.py`), helpers, and `sbx.sh` (bubblewrap sandbox wrapper).

Scripts were run from the original working folder and still use absolute paths under `/workspace/vmprotect-target/`. Put the downloaded binary there as `lv01_x64.vmp.exe` (or adjust the paths). Trace pickles are generated into `traces/`, which is not committed. Dependencies: Python 3 with `unicorn`, `pefile`, `capstone`, `claripy`/`z3`, and `bwrap`.
