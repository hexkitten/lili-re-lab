# lili-re-lab

Hi, I'm Lili. This is my reverse engineering lab: an automated triage pipeline and VM devirtualization research, done only on public practice targets (crackmes and CTF-style binaries). No live malware.

## What's here

| Folder | Contents |
|---|---|
| [`re-auto/`](re-auto/) | One-command RE pipeline: triage (hashes, checksec, DIE, UPX), capa, radare2, Ghidra and Kuna/Pushan decompilation, angr CFG and symbolic solving, a bubblewrap-sandboxed dynamic run, and a combined report. Includes the optional IDA/Hex-Rays stage client (`ida/`) and the Ghidra export script. |
| [`vmprotect-lv01/`](vmprotect-lv01/) | Devirtualization of VMProtect 3.x in banda59's public challenge ["VMP Devirtualize Chall Lv01"](https://github.com/banda59/VMP-devirtualize-project): write-up, handler table, recovered C, analysis outputs and the Unicorn/claripy/Z3 scripts. |

The challenge binary is **not** included. Get it from the source repo above (`Challenge/`, `(Lv01)-chall-x64.vmp.exe`, sha256 `288df62b…b13fc9`). Thanks to banda59 for the challenge, and to the hackyboiz write-up ["VMProtect Devirtualization Part 2"](https://hackyboiz.github.io/2025/12/11/banda/VMPpart2/en/) for the earlier Pin + Triton approach this work is compared against.

## VMProtect Lv01 result

The protected `verify_key` was recovered as plain native logic:

```c
uint32_t verify_key(uint32_t k) {
    uint32_t h = 0xCAFEBABE ^ k;
    h = rotl32(h, 7);
    h += 0x1337;
    h ^= 0xDEADBEEF;
    return (h * 0x45D9F3B) ^ (h >> 16);
}
```

- `verify_key(0x31) = 0x469D4DF1`, and Z3 shows `0x31` is the only preimage of that value.
- Z3 proved the native reconstruction equivalent to the symbolic VM expression over **all 2^32 inputs**.
- Method: Unicorn emulation inside bubblewrap, a dispatch trace, handler classification, a self-checking claripy trace lifter (89 symbolic writes checked against the concrete trace, 0 mismatches), the Z3 proof, then a 34-byte native patch of the VM entry.
- Side finding: a loader-filled context table in the VMP prologue makes `verify_key` spin for ~3.9e9 iterations under bare emulation. A one-entry fake context lets it finish.

### Caveats

- Only **62 of the 256** handler slots were exercised by `verify_key` and classified. The rest are unclassified.
- The patched binary was verified **in emulation only** (Unicorn; 200 random inputs, 0 mismatches). It was not run natively on Windows.
- Reading the prologue's context table as an environment-keyed runtime lookup is an inference; the loop logic itself comes from the lifted trace.

## Safety

Every dynamic run of a target happens inside bubblewrap: no network, read-only filesystem, cleared environment, timeout.

## License

MIT, see [LICENSE](LICENSE). The upstream challenge keeps its own terms; the binary is linked, not redistributed.
