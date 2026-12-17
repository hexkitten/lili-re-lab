# IDA / Hex-Rays stage for re-auto

Runs IDA Professional 9.5 + Hex-Rays on a separate Windows PC (IDA host) through the **official Hex-Rays IDA MCP server**
(ida-mcp 20261028.0.3, plugin at %APPDATA%\Hex-Rays\IDA Pro\plugins\ida-mcp), over **stdio only**.
No HTTP listener is started; nothing is exposed to the network. Static analysis only: IDA loads
the binary, it is never executed.

## Status (tested 2026-12-17 ~02:56 UTC+3)

| binary | result | time | main found | user funcs decompiled |
|---|---|---|---|---|
| ep01_pawprint_doorbell (not stripped) | ok | 12.8 s (incl. first uv env build) | main @ 0x4011f6 | 3 (main, check_code, build_secret) |
| ep04_treat_dispenser (stripped -O2) | ok | 2.1 s | main @ 0x4010a0 | 5 |
| ep05_nine_tails_vm (stripped -O2 VM) | ok | 2.4 s | main @ 0x4010a0 | 6 (incl. VM interpreter sub_401260) |

Hex-Rays decompiler is available: IDA 9.5, Hex-Rays 9.5.0.261026 (full decompiler, not Free-only).
git, uv and Python 3.11 are already on the PC; nothing was installed system-wide.
Headless workers ran with backend idat.

## Files

- client/ida_stage.py - stdlib-only MCP stdio client. Starts the server, then for each binary:
  open_database(path, gui=false) -> execute_python(code) (lists functions, finds main, decompiles
  every non-library, non-thunk function in .text) -> close_database.
  On the PC it lives at C:\Users\<user>\re-auto-work\ida_stage.py.
- out/<name>/decompiled.c - Hex-Rays pseudocode, main first.
- out/<name>/decompiled.json - same, per function with address, size, is_main.
- out/<name>/functions.json - all functions IDA found (name, ea, size, segment, lib/thunk flags) + IDA/Hex-Rays versions.
- out/<name>/summary.json, out/summaries.json, out/mcp_calls.json, out/ida_mcp_server.stderr.log.
- bins/ - copies of the test binaries used.

## Command flow for the pipeline

1. Copy the binary from the box to the PC (CopyFromBox):
   /workspace/.../<binary> -> C:/Users/<user>/re-auto-work/bins/<binary>
   (copy client/ida_stage.py -> C:/Users/<user>/re-auto-work/ida_stage.py if missing or changed).
2. Run on the PC (PowerShell), one approval:

       & '%APPDATA%\uv\python\cpython-3.11.15-windows-x86_64-none\python.exe' C:\Users\<user>\re-auto-work\ida_stage.py C:\Users\<user>\re-auto-work\out C:\Users\<user>\re-auto-work\bins\<binary> [more binaries...]
       Compress-Archive -Path C:\Users\<user>\re-auto-work\out\* -DestinationPath C:\Users\<user>\re-auto-work\ida_out.zip -Force

   The client itself launches the server as:
   uv run --no-dev --project "%APPDATA%\Hex-Rays\IDA Pro\plugins\ida-mcp" ida-mcp stdio --agent=re-auto
   (cwd = plugin dir). Several binaries can be passed in one run; they are processed one after another
   in the same server process.
3. Copy results back (CopyToBox): C:/Users/<user>/re-auto-work/ida_out.zip -> /workspace/re-auto/ida/.
   Note: Compress-Archive stores names with backslashes, so extract with Python and split on backslash:

       import zipfile, os
       zipfile.ZipFile('ida_out.zip').extractall('out')
       for f in os.listdir('out'):
           if '\\' in f:
               d, n = f.split('\\', 1); os.makedirs('out/'+d, exist_ok=True); os.replace('out/'+f, 'out/'+d+'/'+n)

## Server details

- Launch configs (.codex-plugin/mcp.json, .claude-plugin/plugin.json): uv run --no-dev [--project <plugin>] ida-mcp stdio --agent=<label>.
  cli.py also supports --database <path> to open a file on startup, and an http mode (not used).
- Tools: open_database, execute_python, reference, list_databases, save_database, close_database.
  Decompilation is done inside execute_python with ida_hexrays.decompile(ea).
- MCP stdio framing: newline-delimited JSON-RPC (worked).

## Notes / side effects

- The first run's server log says "Creating virtual environment at: .venv" (cwd = plugin dir), so
  uv run --project <plugin dir> probably created a .venv folder inside the ida-mcp plugin folder.
  That wasn't re-checked on the PC because the follow-up check wasn't approved. The client on the box now
  sets UV_PROJECT_ENVIRONMENT=C:\Users\<user>\re-auto-work\.venv-ida-mcp to keep uv out of the plugin
  folder; the copy on the PC is still the older version.
- IDA wrote <binary>.i64 databases next to the binaries in C:\Users\<user>\re-auto-work\bins\.
- Two "ida-mcp stdio --agent=codex" processes were already running before this (started by another
  client). They were left alone.
- Stripped binaries: IDA still labels main (recognised from start); the client also has a fallback
  that looks for main from the entry point.
