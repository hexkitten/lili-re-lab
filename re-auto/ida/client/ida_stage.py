#!/usr/bin/env python3
"""ida_stage.py - drive the official Hex-Rays IDA MCP server (stdio) headlessly.

Stdlib only. Starts:  uv run --no-dev --project <ida-mcp plugin dir> ida-mcp stdio --agent=re-auto
then calls open_database -> execute_python (list functions, decompile) -> close_database.

Usage:
  python ida_stage.py OUTDIR BINARY [BINARY ...]
Outputs per binary in OUTDIR/<name>/:
  functions.json, decompiled.c, decompiled.json, summary.json ; plus OUTDIR/mcp_calls.json
Static analysis only: the binary is loaded by IDA, never executed.
"""
import json, os, subprocess, sys, threading, time, queue

PLUGIN_DIR = os.environ.get(
    "IDA_MCP_PLUGIN_DIR",
    os.path.join(os.environ.get("APPDATA", ""), "Hex-Rays", "IDA Pro", "plugins", "ida-mcp"),
)


class McpStdio:
    def __init__(self, cmd, cwd, env, log_path):
        self.log = open(log_path, "ab")
        self.p = subprocess.Popen(cmd, cwd=cwd, env=env, stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE, stderr=self.log)
        self.q = queue.Queue()
        self.next_id = 0
        threading.Thread(target=self._reader, daemon=True).start()

    def _reader(self):
        for line in self.p.stdout:
            line = line.strip()
            if not line:
                continue
            try:
                self.q.put(json.loads(line))
            except Exception:
                self.q.put({"_raw": line.decode("utf-8", "replace")})
        self.q.put(None)

    def _send(self, obj):
        self.p.stdin.write((json.dumps(obj) + "\n").encode("utf-8"))
        self.p.stdin.flush()

    def notify(self, method, params=None):
        msg = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            msg["params"] = params
        self._send(msg)

    def call(self, method, params=None, timeout=600):
        self.next_id += 1
        rid = self.next_id
        msg = {"jsonrpc": "2.0", "id": rid, "method": method}
        if params is not None:
            msg["params"] = params
        self._send(msg)
        deadline = time.time() + timeout
        while True:
            left = deadline - time.time()
            if left <= 0:
                raise TimeoutError("%s timed out" % method)
            try:
                m = self.q.get(timeout=left)
            except queue.Empty:
                raise TimeoutError("%s timed out" % method)
            if m is None:
                raise RuntimeError("server closed stdout during %s (rc=%s)" % (method, self.p.poll()))
            if m.get("id") == rid and ("result" in m or "error" in m):
                return m
            if "method" in m and "id" in m:
                self._send({"jsonrpc": "2.0", "id": m["id"],
                            "error": {"code": -32601, "message": "not supported"}})

    def tool(self, name, args, timeout=600):
        m = self.call("tools/call", {"name": name, "arguments": args}, timeout=timeout)
        if "error" in m:
            return {"_error": m["error"]}
        res = m["result"]
        sc = res.get("structuredContent")
        if sc is None:
            texts = [c.get("text", "") for c in res.get("content", []) if c.get("type") == "text"]
            joined = "\n".join(texts)
            try:
                sc = json.loads(joined)
            except Exception:
                sc = {"_text": joined}
        if res.get("isError"):
            sc = {"_isError": True, **(sc if isinstance(sc, dict) else {"_value": sc})}
        return sc

    def close(self):
        try:
            self.p.stdin.close()
        except Exception:
            pass
        try:
            self.p.wait(timeout=30)
        except Exception:
            self.p.kill()
        self.log.close()


PYCODE = r'''
import json, idautils, ida_funcs, ida_hexrays, idaapi, ida_nalt, ida_segment, ida_entry

info = {}
info["ida_version"] = idaapi.get_kernel_version()
info["input_file"] = ida_nalt.get_input_file_path()
info["hexrays_available"] = bool(ida_hexrays.init_hexrays_plugin())
try:
    info["hexrays_version"] = ida_hexrays.get_hexrays_version()
except Exception as e:
    info["hexrays_version"] = str(e)

LIBNAMES = set("""_start start _init _fini __libc_csu_init __libc_csu_fini frame_dummy
_dl_relocate_static_pie deregister_tm_clones register_tm_clones __do_global_dtors_aux
__libc_start_main __gmon_start__""".split())
SKIPSEGS = {".plt", ".plt.sec", ".plt.got", "extern", ".init", ".fini"}

funcs = []
for ea in idautils.Functions():
    f = ida_funcs.get_func(ea)
    s = ida_segment.getseg(ea)
    funcs.append({
        "ea": "0x%x" % ea, "name": ida_funcs.get_func_name(ea), "size": f.end_ea - f.start_ea,
        "seg": ida_segment.get_segm_name(s) if s else "",
        "lib": bool(f.flags & ida_funcs.FUNC_LIB), "thunk": bool(f.flags & ida_funcs.FUNC_THUNK),
    })

entries = []
for i in range(ida_entry.get_entry_qty()):
    o = ida_entry.get_entry_ordinal(i)
    entries.append((ida_entry.get_entry(o), ida_entry.get_entry_name(o)))
info["entries"] = [["0x%x" % a, n] for a, n in entries]

user = [f for f in funcs if not f["lib"] and not f["thunk"] and f["seg"] not in SKIPSEGS]
byname = {f["name"]: f for f in funcs}
main_ea = None
for cand in ("main", "_main", "wmain"):
    if cand in byname:
        main_ea = int(byname[cand]["ea"], 16)
        break
if main_ea is None:
    # stripped: _start passes main to __libc_start_main, usually as 'lea rdi, main'
    user_eas = {int(f["ea"], 16): f for f in user}
    for a, n in entries:
        sf = ida_funcs.get_func(a)
        if not sf:
            continue
        for head in idautils.FuncItems(sf.start_ea):
            for r in list(idautils.DataRefsFrom(head)) + list(idautils.CodeRefsFrom(head, 0)):
                if r in user_eas and user_eas[r]["name"] not in LIBNAMES:
                    main_ea = r
                    break
            if main_ea:
                break
        if main_ea:
            break
info["main"] = {"ea": ("0x%x" % main_ea) if main_ea else None,
                "name": ida_funcs.get_func_name(main_ea) if main_ea else None}

dec = []
for f in user:
    ea = int(f["ea"], 16)
    if f["name"] in LIBNAMES:
        continue
    item = dict(f)
    item["is_main"] = (main_ea == ea)
    try:
        if info["hexrays_available"]:
            cf = ida_hexrays.decompile(ea)
            item["pseudocode"] = str(cf) if cf else None
            if not cf:
                item["error"] = "decompile returned None"
        else:
            item["pseudocode"] = None
            item["error"] = "hexrays not available"
    except Exception as e:
        item["pseudocode"] = None
        item["error"] = "%s: %s" % (type(e).__name__, e)
    dec.append(item)

{"info": info, "functions": funcs, "decompiled": dec}
'''


def run_one(mcp, binary, outroot, calls):
    name = os.path.basename(binary)
    outdir = os.path.join(outroot, name)
    os.makedirs(outdir, exist_ok=True)
    t0 = time.time()
    summary = {"binary": binary, "name": name}
    op = mcp.tool("open_database", {"path": binary, "gui": False, "set_current": True}, timeout=600)
    calls.append({"tool": "open_database", "binary": name, "result": op})
    summary["open_database"] = op
    if isinstance(op, dict) and (op.get("_error") or op.get("_isError")):
        summary["ok"] = False
    else:
        ex = mcp.tool("execute_python", {"code": PYCODE, "timeout": 600}, timeout=900)
        calls.append({"tool": "execute_python", "binary": name,
                      "stderr": ex.get("stderr") if isinstance(ex, dict) else None})
        data = ex.get("result") if isinstance(ex, dict) else None
        if isinstance(data, str):
            try:
                data = json.loads(data)
            except Exception:
                pass
        if not isinstance(data, dict) or "functions" not in data:
            summary["ok"] = False
            summary["execute_python"] = ex
        else:
            info = data["info"]
            funcs = data["functions"]
            dec = data["decompiled"]
            with open(os.path.join(outdir, "functions.json"), "w", encoding="utf-8") as fh:
                json.dump({"info": info, "functions": funcs}, fh, indent=2)
            with open(os.path.join(outdir, "decompiled.json"), "w", encoding="utf-8") as fh:
                json.dump(dec, fh, indent=2)
            dec_sorted = sorted(dec, key=lambda d: (not d.get("is_main"), int(d["ea"], 16)))
            with open(os.path.join(outdir, "decompiled.c"), "w", encoding="utf-8") as fh:
                fh.write("// Hex-Rays decompilation of %s (IDA %s, Hex-Rays %s)\n\n" % (
                    name, info.get("ida_version"), info.get("hexrays_version")))
                for d in dec_sorted:
                    fh.write("// ---- %s @ %s%s ----\n" % (d["name"], d["ea"], "  [main]" if d.get("is_main") else ""))
                    fh.write((d.get("pseudocode") or ("// decompilation failed: %s" % d.get("error"))) + "\n\n")
            ok = [d for d in dec if d.get("pseudocode")]
            summary.update({
                "ok": bool(ok),
                "info": info,
                "function_count": len(funcs),
                "user_functions_decompiled": len(ok),
                "user_functions_failed": [d["name"] for d in dec if not d.get("pseudocode")],
                "main": info.get("main"),
            })
        iid = op.get("instance_id") if isinstance(op, dict) else None
        cl = mcp.tool("close_database", {"instance_id": iid} if iid else {}, timeout=300)
        calls.append({"tool": "close_database", "binary": name, "result": cl})
        summary["close_database"] = cl
    summary["elapsed_s"] = round(time.time() - t0, 1)
    with open(os.path.join(outdir, "summary.json"), "w", encoding="utf-8") as fh:
        json.dump(summary, fh, indent=2)
    return summary


def main():
    outroot = os.path.abspath(sys.argv[1])
    binaries = [os.path.abspath(b) for b in sys.argv[2:]]
    os.makedirs(outroot, exist_ok=True)
    env = dict(os.environ)
    env.setdefault("IDADIR", r"C:\Program Files\IDA Professional 9.5")
    env["PYTHONIOENCODING"] = "utf-8"
    # keep uv's virtualenv out of the IDA plugin folder
    env.setdefault("UV_PROJECT_ENVIRONMENT", os.path.join(os.path.dirname(outroot), ".venv-ida-mcp"))
    cmd = ["uv", "run", "--no-dev", "--project", PLUGIN_DIR, "ida-mcp", "stdio", "--agent=re-auto"]
    mcp = McpStdio(cmd, PLUGIN_DIR, env, os.path.join(outroot, "ida_mcp_server.stderr.log"))
    calls = []
    results = []
    try:
        init = mcp.call("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                       "clientInfo": {"name": "re-auto-ida-stage", "version": "0.1"}}, timeout=180)
        calls.append({"method": "initialize", "result": init})
        mcp.notify("notifications/initialized")
        tl = mcp.call("tools/list", {}, timeout=60)
        tools = [t["name"] for t in tl.get("result", {}).get("tools", [])]
        calls.append({"method": "tools/list", "tools": tools})
        print("server:", json.dumps(init.get("result", {}).get("serverInfo")), "tools:", tools, flush=True)
        for b in binaries:
            s = run_one(mcp, b, outroot, calls)
            results.append(s)
            print(json.dumps({k: s.get(k) for k in ("name", "ok", "elapsed_s", "function_count",
                                                    "user_functions_decompiled", "main")}), flush=True)
    finally:
        mcp.close()
        with open(os.path.join(outroot, "mcp_calls.json"), "w", encoding="utf-8") as fh:
            json.dump(calls, fh, indent=2)
        with open(os.path.join(outroot, "summaries.json"), "w", encoding="utf-8") as fh:
            json.dump(results, fh, indent=2)


if __name__ == "__main__":
    main()
