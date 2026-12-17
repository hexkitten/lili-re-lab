# re-auto: automated reverse engineering and decompilation pipeline

One command takes a crackme, CTF binary or your own practice binary and writes a combined report with triage, protections, capa capabilities, radare2 functions and xrefs, Ghidra and Kuna decompilation (with and without Pushan devirtualization), the angr CFG, an optional angr symbolic solve, a sandboxed dynamic run, and any recovered or verified inputs.

**Scope and safety.** Use it only on crackmes, CTF binaries and practice binaries you own. The target is copied into the output folder, and the original is never modified. Every time the target is executed (the strace/ltrace run, and the runs that check candidate inputs), it runs inside **bubblewrap**: `--unshare-all` (no network, separate namespaces), a read-only root filesystem and target, a private tmpfs `/tmp`, a cleared environment, and a timeout. If bubblewrap is missing, dynamic analysis and verification are skipped. Untrusted or malware samples must not be run outside a sandbox.

## Usage

    /workspace/re-auto/re-auto <binary> [--out DIR] [--deep] [--ida] [--angr-timeout SEC] [--no-dynamic]

| Option | Meaning |
|---|---|
| `--out DIR` | Output directory. Default: `/workspace/re-auto/out/<binary name>` |
| `--deep` | Also run angr symbolic execution (argv and stdin, printable input, time-limited) to find an input that reaches a "success" message while avoiding "failure" messages |
| `--ida` | Merge existing IDA 9.5 / Hex-Rays output from `ida/out/<binary name>/` as an extra "IDA Hex-Rays" column (see below) |
| `--angr-timeout SEC` | Time limit for the symbolic execution (default 180) |
| `--no-dynamic` | Skip the sandboxed run and the candidate verification |

The last line of stdout is a JSON summary: `{"binary", "out", "seconds", "solutions", "deobf_changed"}`.

Examples:

    ./re-auto samples/ep01_pawprint_doorbell
    ./re-auto samples/ep04_treat_dispenser --deep --ida
    ./re-auto samples/vm_crackme3 --deep --out /tmp/vm3

## What it does

1. **Triage** (`triage/`): `file`, MD5/SHA-1/SHA-256, pwntools `checksec`, rabin2 sections with per-section entropy, imports, `strings`, FLOSS, file entropy, Detect It Easy 4.0 (compiler and packer), UPX detection with `upx -d` into `triage/unpacked_upx`, and Kuna `unpack`. If a binary is UPX-packed, run re-auto again on `triage/unpacked_upx`.
2. **capa** (`capa/`): flare-capa with the official mandiant/capa-rules.
3. **radare2** (`r2/`): function list, calls per function, xrefs to functions and to interesting strings.
4. **Ghidra 12.2 headless** (`ghidra/decompiled.c`): auto-analysis, then `ExportDecomp.java` decompiles every non-external, non-thunk function.
5. **Kuna 1.1022** (`kuna/`): `decompile-all` twice, once with Pushan devirtualization on (the default) and once with `--deobfuscate off`. Functions whose output differs are flagged, and "VM-protected function recovered" is noted.
6. **angr** (`angr/`): CFGFast summary. With `--deep`, symbolic execution looks for inputs that print a success marker (`[+]`, correct, accepted, unlocked, ...).
7. **Dynamic, sandboxed** (`dynamic/`): strace and ltrace with a dummy input, as argv and on stdin. Arguments of `strcmp`/`memcmp`/`strncmp` seen by ltrace become candidate secrets, which catches secrets decoded at runtime and compared with strcmp.
8. **Solving and verification**: candidates come from angr, ltrace, string literals that the decompiled code builds (for example an inlined strncpy), a static XOR decode of globals that the decompiled code XORs together, and Caesar shifts of identifier-like strings. Each candidate is run in the sandbox, as argv and on stdin, and is reported as a solution only if the program prints a success marker.
9. **Report**: `report.md` and `report.html` contain the summary, recovered solutions, protections, sections, imports, capa, interesting strings, functions, likely check functions, the Kuna deobfuscation diff, side-by-side decompilation (Ghidra / Kuna with Pushan / Kuna without, plus IDA when `--ida` is used), the angr CFG, dynamic results and stage timings. `results.json` holds the machine-readable data.

## IDA / Hex-Rays (--ida)

The IDA stage runs **separately on the owner's Windows PC** (IDA Professional 9.5 + Hex-Rays through the official ida-mcp server over stdio). re-auto cannot start it. See `ida/README.md` for the copy, run and copy-back steps. `--ida` only reads outputs that already exist in `/workspace/re-auto/ida/out/<binary name>/` (`decompiled.json` or `decompiled.c`, plus `summary.json`). Functions are matched by address. If there is no output for that binary, the report says so. At the moment outputs exist for ep01, ep04 and ep05.

## Tools and versions

| Tool | Version | Where |
|---|---|---|
| Ghidra | 12.2 (headless) | /workspace/lili-stream/v2_re/tools/ghidra_12.2_PU`LIC (read only) |
| radare2 / rabin2 | 6.2.6 | /usr/bin |
| Kuna (Pushan) | 1.1022 | /workspace/pushan-test/bin/kuna |
| angr | 9.2.213 | venv |
| flare-capa | 10.0.0, rules from github.com/mandiant/capa-rules | venv, rules/capa-rules |
| flare-floss | 3.2.0 | venv |
| lief | 1.0.0 | venv |
| pwntools (checksec) | 4.15.1 | venv |
| yara-python | 4.5.4 | venv |
| Detect It Easy CLI (diec) | 4.0.0 | tools/die (extracted .deb, plus apt libqt5script5) |
| upx | 4.2.4 | apt |
| strace / ltrace | 6.13 / 0.7.91 | apt |
| bubblewrap | 0.12.0 | /usr/bin/bwrap |
| gdb + GEF | 16.3 | available, not used by the pipeline yet |
| IDA / Hex-Rays (optional) | 9.5 / 9.5.0.261026 | owner's PC, outputs in ida/out |

Install notes: angr 9.2.213 failed to import with bitstring 5.0.0 (`Const`itStream` was removed), so bitstring is pinned to 4.1.4. It also broke on pycparser 3 (`_TokenStream(self.clex)` expects a callable), so `venv/.../angr/sim_type.py` has a two-line patch: `_TokenStream(getattr(self.clex, "token", self.clex))`. If you reinstall angr, reapply it.

## Test results (2026-12-17)

| `inary | Expected | Standard mode | `--deep` | Time std / deep |
|---|---|---|---|---|
| ep01_pawprint_doorbell | pawprint_42 | yes (pawprint_42) | yes | 12.5 s / 13.2 s |
| ep02_catnip_caesar | tuna_nap_club | yes (tuna_nap_club) | yes | 14.7 s / 23.6 s |
| ep03_laser_pointer_maze | follow_the_dot | yes (follow_the_dot, static XOR) | yes | 13.3 s / 14.4 s |
| ep04_treat_dispenser (stripped -O2) | sleepy_paws_club | no | yes | 13.7 s / 14.0 s |
| ep05_nine_tails_vm (stripped -O2, custom VM) | k1tt3n_vm | no | yes | 14.4 s / 15.8 s |
| vm_crackme3 (Pushan VM) | LILI-XXXX, digits sum to 27 | no (but flags check_serial as VM-recovered) | yes (LILI-8883) | 15.5 s / 114.6 s |
| vm_crackme3_O2 (stripped-style -O2 VM) | same | no (Pushan did not devirtualize) | yes (LILI-3888) | 15.4 s / 65.4 s |
| crackme3 (plain) | same | no | yes (LILI-5688) | 15.7 s / 17.5 s |
| ep02 packed with UPX | tuna_nap_club | packed detected and unpacked; the unpacked copy solved with --deep | | 13.2 s / 24.6 s |

crackme3 serials are checksums, so several serials are valid. Any LILI- plus 4 digits summing to 27 is accepted, and each recovered serial was verified by running it in the sandbox.

## Layout

    re-auto            wrapper
    re_auto.py         pipeline
    angr_stage.py      angr CFG + symbolic execution (subprocess)
    ghidra_scripts/ExportDecomp.java
    venv/              Python tools
    rules/capa-rules/  capa rules
    tools/die/         Detect It Easy CLI
    samples/           copies of the test binaries
    out/               reports (out/<name>/report.md, report.html)
    ida/               IDA stage (PC) and its outputs
    tests.sh           reruns the test set
