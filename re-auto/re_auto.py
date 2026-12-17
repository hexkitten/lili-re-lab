#!/usr/bin/env python3
"""re-auto: automated static (+ optional sandboxed dynamic) reverse-engineering pipeline
for crackmes, CTF binaries and own practice binaries. See README.md."""
import argparse, hashlib, html, json, math, os, re, shutil, subprocess, sys, time, difflib
from collections import Counter
from datetime import datetime

ROOT = os.path.dirname(os.path.realpath(__file__))
VENV = os.path.join(ROOT, "venv", "bin")
KUNA = "/workspace/pushan-test/bin/kuna"
GHIDRA = "/workspace/lili-stream/v2_re/tools/ghidra_12.2_PUBLIC/support/analyzeHeadless"
DIEC = os.path.join(ROOT, "tools", "die", "usr", "bin", "diec")
DIE_DB = os.path.join(ROOT, "tools", "die", "usr", "lib", "die", "db")
CAPA_RULES = os.path.join(ROOT, "rules", "capa-rules")
FENCE = chr(96) * 3

LIBC_NOISE = set("""_init _fini _start __libc_csu_init __libc_csu_fini __libc_start_main frame_dummy
deregister_tm_clones register_tm_clones __do_global_dtors_aux __do_global_ctors_aux _DT_INIT _DT_FINI
_INIT_0 _FINI_0 entry _init_0 _dl_relocate_static_pie __cxa_finalize _FINI_1 _INIT_1""".split())

def log(msg):
    print("[re-auto] " + msg, file=sys.stderr, flush=True)

def run(cmd, timeout=120, input_bytes=None, env=None, cwd=None):
    t = time.time()
    try:
        p = subprocess.run(cmd, capture_output=True, timeout=timeout, input=input_bytes, env=env, cwd=cwd)
        return {"rc": p.returncode, "out": p.stdout.decode("utf-8", "replace"),
                "err": p.stderr.decode("utf-8", "replace"), "secs": round(time.time() - t, 2), "timeout": False}
    except subprocess.TimeoutExpired as e:
        return {"rc": None, "out": (e.stdout or b"").decode("utf-8", "replace"),
                "err": (e.stderr or b"").decode("utf-8", "replace"), "secs": round(time.time() - t, 2), "timeout": True}
    except FileNotFoundError as e:
        return {"rc": None, "out": "", "err": str(e), "secs": 0, "timeout": False}

def w(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)

def entropy(b):
    if not b:
        return 0.0
    c = Counter(b)
    return -sum(v / len(b) * math.log2(v / len(b)) for v in c.values())

# ---------------------------------------------------------------- sandbox
def sandbox_prefix(target_dir, timeout, extra_ro=()):
    """bubblewrap: no network (--unshare-all), read-only fs, private /tmp, timeout."""
    cmd = ["bwrap", "--unshare-all", "--die-with-parent", "--new-session",
           "--ro-bind", "/usr", "/usr", "--ro-bind", "/lib", "/lib", "--ro-bind-try", "/lib64", "/lib64",
           "--ro-bind-try", "/bin", "/bin", "--ro-bind", target_dir, "/t"]
    for src, dst in extra_ro:
        cmd += ["--ro-bind", src, dst]
    cmd += ["--tmpfs", "/tmp", "--dev", "/dev", "--proc", "/proc", "--chdir", "/t", "--clearenv",
            "--setenv", "PATH", "/usr/bin", "--setenv", "HOME", "/tmp", "--", "timeout", str(timeout)]
    return cmd

# ---------------------------------------------------------------- parsing
FUNC_RE = re.compile(r"^// Function: (\S+) @ (\S+)\s*$", re.M)

def split_funcs(text):
    funcs = {}
    ms = list(FUNC_RE.finditer(text))
    for i, m in enumerate(ms):
        end = ms[i + 1].start() if i + 1 < len(ms) else len(text)
        funcs[m.group(1)] = {"addr": m.group(2), "code": text[m.end():end].strip() + "\n"}
    return funcs

def norm_addr(a):
    try:
        return int(a, 16)
    except Exception:
        return None

def is_lib(name):
    n = name
    for p in ("sym.imp.", "sym.", "imp.", "fcn."):
        if n.startswith(p):
            n = n[len(p):]
    return n in LIBC_NOISE or name.startswith(("sym.imp.", "imp.", "__")) or n.startswith("sub_4010") and False

# ---------------------------------------------------------------- stages
def stage_triage(binp, out, R):
    d = os.path.join(out, "triage"); os.makedirs(d, exist_ok=True)
    data = open(binp, "rb").read()
    t = {"size": len(data), "md5": hashlib.md5(data).hexdigest(), "sha1": hashlib.sha1(data).hexdigest(),
         "sha256": hashlib.sha256(data).hexdigest(), "entropy": round(entropy(data), 3)}
    t["file"] = run(["file", "-b", binp])["out"].strip()
    cs = run([os.path.join(VENV, "checksec"), "--file=" + binp])
    j = {}
    for line in (cs["out"] + cs["err"]).splitlines():
        m = re.match(r"\s+([A-Za-z]+):\s+(.*)$", line)
        if m:
            j[m.group(1)] = m.group(2).strip()
    if j:
        t["checksec"] = j
    else:
        t["checksec_raw"] = (cs["out"] + cs["err"]).strip()
    w(os.path.join(d, "checksec.txt"), cs["out"] + cs["err"])
    info = run(["rabin2", "-Ij", binp])
    try:
        t["rabin2_info"] = json.loads(info["out"])
    except Exception:
        t["rabin2_info"] = {}
    secs = run(["rabin2", "-Sj", binp])
    try:
        sl = json.loads(secs["out"]).get("sections", [])
    except Exception:
        sl = []
    for s in sl:
        try:
            off, sz = int(s.get("paddr", 0)), int(s.get("size", 0))
            s["entropy"] = round(entropy(data[off:off + sz]), 3) if sz else None
        except Exception:
            s["entropy"] = None
    t["sections"] = [{k: s.get(k) for k in ("name", "size", "vsize", "perm", "entropy")} for s in sl]
    imps = run(["rabin2", "-ij", binp])
    try:
        t["imports"] = sorted({i["name"] for i in json.loads(imps["out"]).get("imports", [])})
    except Exception:
        t["imports"] = []
    st = run(["strings", "-n", "4", "-a", binp])["out"]
    w(os.path.join(d, "strings.txt"), st)
    t["strings"] = st.splitlines()
    fl = os.path.join(VENV, "floss")
    if os.path.exists(fl):
        r = run([fl, "-q", binp], timeout=180)
        w(os.path.join(d, "floss.txt"), r["out"] + ("\n[stderr]\n" + r["err"] if r["rc"] else ""))
        t["floss"] = {"ok": r["rc"] == 0, "timeout": r["timeout"], "secs": r["secs"]}
    if os.path.exists(DIEC):
        r = run([DIEC, "-D", DIE_DB, "-d", binp], timeout=60)
        txt = re.sub(r"\x1b\[[0-9;]*m", "", r["out"]).strip()
        w(os.path.join(d, "die.txt"), txt + r["err"])
        t["die"] = txt
    upx = {"detected": bool(re.search(r"UPX", t.get("die", "")) or b"UPX!" in data)}
    if upx["detected"] and shutil.which("upx"):
        unpacked = os.path.join(d, "unpacked_upx")
        shutil.copy(binp, unpacked); os.chmod(unpacked, 0o644)
        r = run(["upx", "-d", "-q", unpacked], timeout=60)
        upx["unpack_rc"] = r["rc"]; upx["unpack_msg"] = (r["out"] + r["err"]).strip()
        if r["rc"] == 0:
            upx["unpacked"] = unpacked
    t["upx"] = upx
    ku = run([KUNA, "unpack", binp, "-o", os.path.join(d, "kuna_unpacked"), "--json"], timeout=60)
    t["kuna_unpack"] = (ku["out"] or ku["err"]).strip()[:800]
    R["triage"] = t
    w(os.path.join(d, "triage.json"), json.dumps(t, indent=2))

def stage_capa(binp, out, R):
    d = os.path.join(out, "capa"); os.makedirs(d, exist_ok=True)
    capa = os.path.join(VENV, "capa")
    if not os.path.exists(capa):
        R["capa"] = {"ok": False, "error": "capa not installed"}; return
    cmd = [capa, "-j"] + (["-r", CAPA_RULES] if os.path.isdir(CAPA_RULES) else []) + [binp]
    r = run(cmd, timeout=300)
    w(os.path.join(d, "capa.json"), r["out"])
    caps = []
    try:
        j = json.loads(r["out"])
        for name, rule in j.get("rules", {}).items():
            meta = rule.get("meta", {})
            if meta.get("lib") or meta.get("is_subscope_rule"):
                continue
            caps.append({"rule": name, "namespace": meta.get("namespace", "")})
        R["capa"] = {"ok": True, "capabilities": caps, "secs": r["secs"]}
    except Exception:
        R["capa"] = {"ok": False, "error": (r["err"] or r["out"])[-600:], "timeout": r["timeout"]}

def r2json(text):
    i = text.find("[")
    try:
        return json.loads(text[i:]) if i >= 0 else []
    except Exception:
        return []

def stage_r2(binp, out, R):
    d = os.path.join(out, "r2"); os.makedirs(d, exist_ok=True)
    r = run(["r2", "-q", "-e", "scr.color=0", "-c", "aaa; aflj", binp], timeout=180)
    funcs = r2json(r["out"])
    fl = []
    for f in funcs:
        name = f.get("name", "")
        fl.append({"name": name, "addr": hex(f.get("addr", 0)), "size": f.get("size", 0),
                   "nbbs": f.get("nbbs", 0), "cc": f.get("cc", 0),
                   "lib": is_lib(name) or name.startswith("sym.imp") or f.get("type") == "imp"})
    r2s = run(["r2", "-q", "-e", "scr.color=0", "-c", "aaa; izzj", binp], timeout=180)
    strs = r2json(r2s["out"])
    cmds = ["aaa"]
    for f in fl:
        cmds.append("?e @@FUNC %s" % f["name"]); cmds.append("axt @ %s" % f["addr"])
        if not f["lib"]:
            cmds.append("?e @@CALLS %s" % f["name"]); cmds.append("afxj @ %s" % f["addr"])
    interesting = [s for s in strs if re.search(r"(?i)^\s*(\[\+\]|\[-\])|correct|wrong|success|congrat|password|passphrase|serial|flag|key|code|phrase", s.get("string", ""))]
    for s in interesting[:60]:
        cmds.append("?e @@STR %s" % hex(s.get("vaddr", 0))); cmds.append("axt @ %s" % hex(s.get("vaddr", 0)))
    rr = run(["r2", "-q", "-e", "scr.color=0", "-i", "/dev/stdin", binp], timeout=240,
             input_bytes=("\n".join(cmds) + "\n").encode())
    w(os.path.join(d, "xrefs.txt"), rr["out"])
    xrefs = {"func": {}, "str": {}}
    calls = {}
    cur = None; kind = None; buf = []
    def flush():
        if kind == "calls" and cur:
            try:
                refs = json.loads("".join(buf))
                calls[cur] = {"calls": sorted({x.get("name", "") for x in refs if x.get("type") == "CALL"}),
                              "data": sorted({x.get("name", "") for x in refs if x.get("type") in ("STRN", "DATA")})}
            except Exception:
                pass
    for line in rr["out"].splitlines():
        if line.startswith("@@"):
            flush(); buf = []
            tag, _, rest = line[2:].partition(" ")
            kind = {"FUNC": "func", "STR": "str", "CALLS": "calls"}.get(tag)
            cur = rest.strip()
            if kind in ("func", "str"):
                xrefs[kind][cur] = []
            continue
        if kind == "calls":
            buf.append(line); continue
        m = re.match(r"(\S+)\s+0x([0-9a-f]+)\s+\[(\w+)\]", line.strip())
        if m and cur and kind in ("func", "str"):
            xrefs[kind][cur].append({"from_func": m.group(1), "at": "0x" + m.group(2), "type": m.group(3)})
    flush()
    for f in fl:
        c = calls.get(f["name"], {})
        f["calls"] = c.get("calls", []); f["data_refs"] = c.get("data", [])
    R["r2"] = {"functions": fl, "xrefs": xrefs,
               "strings": [{"vaddr": hex(s.get("vaddr", 0)), "section": s.get("section", ""), "string": s.get("string", "")} for s in strs],
               "interesting_strings": [{"vaddr": hex(s.get("vaddr", 0)), "string": s.get("string", "")} for s in interesting]}
    w(os.path.join(d, "functions.json"), json.dumps(fl, indent=2))
    with open(os.path.join(d, "functions.txt"), "w") as fh:
        for f in fl:
            fh.write("%s  %-40s size=%-5d bbs=%-3d cc=%s  calls=%s\n" % (f["addr"], f["name"], f["size"], f["nbbs"], f["cc"], ",".join(f["calls"])))

def stage_ghidra(binp, out, R):
    d = os.path.join(out, "ghidra"); os.makedirs(d, exist_ok=True)
    proj = os.path.join(d, "proj"); os.makedirs(proj, exist_ok=True)
    cfile = os.path.join(d, "decompiled.c")
    env = dict(os.environ, MAXMEM="3G")
    r = run([GHIDRA, proj, "reauto", "-import", binp, "-scriptPath", os.path.join(ROOT, "ghidra_scripts"),
             "-postScript", "ExportDecomp.java", cfile, "-deleteProject", "-analysisTimeoutPerFile", "300",
             "-max-cpu", "4"], timeout=600, env=env)
    shutil.rmtree(proj, ignore_errors=True)
    w(os.path.join(d, "ghidra.log"), r["out"] + r["err"])
    txt = open(cfile).read() if os.path.exists(cfile) else ""
    R["ghidra"] = {"ok": bool(txt), "secs": r["secs"], "timeout": r["timeout"], "functions": split_funcs(txt), "file": cfile}

def stage_kuna(binp, out, R):
    d = os.path.join(out, "kuna"); os.makedirs(d, exist_ok=True)
    res = {}
    for tag, extra in (("devirt", []), ("nodeobf", ["--deobfuscate", "off"])):
        r = run([KUNA, "decompile-all", binp] + extra, timeout=300)
        w(os.path.join(d, "decompiled_%s.c" % tag), r["out"])
        w(os.path.join(d, "decompiled_%s.err" % tag), r["err"])
        res[tag] = {"funcs": split_funcs(r["out"]), "secs": r["secs"], "rc": r["rc"]}
    changed = []
    a, b = res["devirt"]["funcs"], res["nodeobf"]["funcs"]
    for name in sorted(set(a) | set(b)):
        ca = a.get(name, {}).get("code", ""); cb = b.get(name, {}).get("code", "")
        if ca.strip() != cb.strip():
            ratio = difflib.SequenceMatcher(None, ca, cb).ratio()
            changed.append({"name": name, "addr": a.get(name, b.get(name, {})).get("addr"),
                            "similarity": round(ratio, 3), "lines_devirt": ca.count("\n"), "lines_nodeobf": cb.count("\n"),
                            "vm_recovered": "VM-protected" in ca})
    res["changed"] = changed
    R["kuna"] = res

def stage_angr(binp, out, R, deep, timeout):
    d = os.path.join(out, "angr"); os.makedirs(d, exist_ok=True)
    cmd = [os.path.join(VENV, "python"), os.path.join(ROOT, "angr_stage.py"), binp, d, "--timeout", str(timeout)]
    if deep:
        cmd.append("--solve")
    r = run(cmd, timeout=timeout + 240)
    w(os.path.join(d, "angr.log"), r["out"] + r["err"])
    try:
        R["angr"] = json.load(open(os.path.join(d, "angr.json")))
    except Exception:
        R["angr"] = {"errors": ["angr stage failed: " + (r["err"] or r["out"])[-500:]], "cfg": {}, "symbolic": {}}

def stage_dynamic(binp, out, R, enabled):
    d = os.path.join(out, "dynamic"); os.makedirs(d, exist_ok=True)
    dyn = {"enabled": enabled}
    if not enabled:
        R["dynamic"] = dyn; return
    if not shutil.which("bwrap"):
        dyn["skipped"] = "bubblewrap not available; refusing to run target outside a sandbox"
        R["dynamic"] = dyn; return
    tdir = os.path.dirname(binp); name = os.path.basename(binp)
    dyn["sandbox"] = "bubblewrap --unshare-all (no network; separate PID/IPC/UTS namespaces), read-only root filesystem and target, private tmpfs /tmp, cleared environment, timeout"
    probe = b"AAAABBBBCCCCDDDDEEEE\n"
    for tool in ("strace", "ltrace"):
        if not shutil.which(tool):
            dyn[tool] = "not installed"; continue
        cmd = sandbox_prefix(tdir, 10) + [tool, "-f", "-s", "200", "/t/" + name, "AAAA"]
        outs = []
        for extra in (["AAAABBBBCCCCDDDDEEEE"], []):
            r = run(cmd + extra, timeout=20, input_bytes=probe)
            outs.append("$ /t/%s %s\n" % (name, " ".join(extra)) + r["err"] + "\n[stdout]\n" + r["out"])
        txt = "\n".join(outs)
        w(os.path.join(d, tool + ".txt"), txt)
        dyn[tool] = {"lines": txt.count("\n")}
        if tool == "ltrace":
            dyn["ltrace_candidates"] = ltrace_candidates(txt)
    r = run(sandbox_prefix(tdir, 5) + ["/t/" + name, "AAAA"], timeout=10, input_bytes=probe)
    dyn["baseline_output"] = (r["out"] + r["err"])[-1500:]
    dyn["baseline_rc"] = r["rc"]
    R["dynamic"] = dyn


def ltrace_candidates(txt):
    """Strings passed to strcmp/memcmp/strncmp in the sandboxed ltrace (a decoded secret compared at runtime)."""
    out = []
    for m in re.finditer(r'\b(?:strcmp|strncmp|memcmp)\((.*)\)\s*=', txt):
        for a in re.findall(r'"((?:[^"\\]|\\.)*)"', m.group(1)):
            try:
                v = a.encode("latin1").decode("unicode_escape")
            except Exception:
                v = a
            if 3 <= len(v) <= 64 and v not in ("AAAA", "AAAABBBBCCCCDDDDEEEE") and re.fullmatch(r"[!-~ ]+", v) and v not in out:
                out.append(v)
    return out


def kuna_read(binp, name, n):
    r = run([KUNA, "read", binp, name, "--bytes", str(n)], timeout=30)
    data = bytearray()
    for line in r["out"].splitlines():
        m = re.match(r"\s*0x[0-9a-f]+\s+((?:[0-9a-f]{2} )+)", line)
        if m:
            data += bytes(int(x, 16) for x in m.group(1).split())
    return bytes(data[:n])

def xor_candidates(binp, R):
    """If decompiled code XORs one global with another (repeating key), try decoding it."""
    out = []
    kuna = R["kuna"]["devirt"]["funcs"]
    names = set()
    for f in kuna.values():
        for line in f["code"].splitlines():
            if "^" in line and "[" in line:
                names.update(re.findall(r"&?\b([A-Za-z_]\w*)\s*\[", line))
                names.update(re.findall(r"&([A-Za-z_]\w*)", line))
    syms = set()
    try:
        syms = {x["name"] for x in json.loads(run(["rabin2", "-sj", binp])["out"]).get("symbols", [])}
    except Exception:
        pass
    names = [n for n in names if (n in syms) or n.startswith(("dat_", "DAT_"))]
    sizes = {}
    try:
        sizes = {x["name"]: int(x.get("size") or 0) for x in json.loads(run(["rabin2", "-sj", binp])["out"]).get("symbols", [])}
    except Exception:
        pass
    blobs = {}
    for n in names:
        sz = sizes.get(n) or 0
        b = kuna_read(binp, n, sz if 0 < sz <= 256 else 64)
        if b:
            blobs[n] = b if sz else (b.rstrip(b"\x00") or b)
    for a in blobs:
        for k in blobs:
            if a == k or len(blobs[k]) == 0 or len(blobs[k]) > len(blobs[a]):
                continue
            key = blobs[k]
            dec = bytes(c ^ key[i % len(key)] for i, c in enumerate(blobs[a]))
            try:
                v = dec.decode("ascii")
            except Exception:
                continue
            if 4 <= len(v) <= 64 and re.fullmatch(r"[!-~]+", v):
                out.append({"value": v, "source": "static XOR decode of %s with repeating key %s (%s)" % (a, k, key.hex())})
    return out

# ---------------------------------------------------------------- analysis helpers
SUCC_RE = re.compile(r"(?i)correct|success|welcome|granted|unlock|accepted|congrat|good job|well done")
FAIL_RE = re.compile(r"(?i)wrong|incorrect|fail|denied|invalid|bad |nope|try again|mismatch")

def classify_strings(strings):
    succ, fail = [], []
    for s in strings:
        st = s.strip()
        if st.startswith("[-]"):
            fail.append(s); continue
        if st.startswith("[+]") or SUCC_RE.search(st):
            succ.append(s)
        if FAIL_RE.search(st):
            fail.append(s)
    return succ, fail

def find_interesting_functions(R):
    kuna = R["kuna"]["devirt"]["funcs"]
    succ, fail = classify_strings(R["triage"]["strings"])
    imports = set(R["triage"].get("imports", []))
    scores = {}; reasons = {}
    def add(n, sc, why):
        scores[n] = scores.get(n, 0) + sc; reasons.setdefault(n, []).append(why)
    changed = {c["name"] for c in R["kuna"]["changed"]}
    kaddr = {norm_addr(v["addr"]): k for k, v in kuna.items()}
    for name, f in kuna.items():
        if is_lib(name) or name == "main" or name in imports or name.split(".")[-1] in imports:
            continue
        code = f["code"]
        if re.search(r"(?i)(check|verify|valid|password|serial|key|auth|cmp|vm)", name):
            add(name, 3, "name suggests a check")
        if name in changed:
            add(name, 4, "Kuna/Pushan deobfuscation changed this function (possibly VM-protected)")
        if re.search(r"\b(strcmp|memcmp|strncmp|strcasecmp)\s*\(", code):
            add(name, 2, "compares buffers (strcmp/memcmp)")
        if "^" in code and re.search(r"for|while", code):
            add(name, 1, "loop with XOR")
        if "switch" in code and len(code) > 600:
            add(name, 1, "large switch (interpreter/VM?)")
    main_code = kuna.get("main", {}).get("code", "")
    for name in set(re.findall(r"\b([A-Za-z_]\w*)\s*\(", main_code)):
        if name in kuna and not is_lib(name) and name != "main" and name not in imports:
            add(name, 2, "called from main")
    # r2 xrefs from interesting strings -> containing function
    r2funcs = sorted([(norm_addr(f["addr"]), f) for f in R["r2"]["functions"]], key=lambda x: x[0] or 0)
    for addr, lst in R["r2"]["xrefs"]["str"].items():
        for x in lst:
            at = norm_addr(x["at"])
            owner = None
            for a, f in r2funcs:
                if a is not None and at is not None and a <= at < a + max(f["size"], 1):
                    owner = a
            if owner in kaddr and kaddr[owner] != "main":
                add(kaddr[owner], 1, "references interesting string @ %s" % addr)
    ranked = sorted(scores, key=lambda n: -scores[n])
    out = []
    for n in ranked[:8]:
        if scores[n] <= 1:
            continue
        out.append({"name": n, "addr": kuna[n]["addr"], "score": scores[n], "reasons": sorted(set(reasons[n]))})
    if "main" in kuna:
        out.append({"name": "main", "addr": kuna["main"]["addr"], "score": 0, "reasons": ["program entry logic"]})
    return out, succ, fail

def static_candidates(R):
    cands = []
    kuna = R["kuna"]["devirt"]["funcs"]
    msgs = set(s.strip() for s in R["triage"]["strings"])
    for name, f in kuna.items():
        if is_lib(name):
            continue
        for lit in re.findall(r'"((?:[^"\\]|\\.)*)"', f["code"]):
            try:
                s = lit.encode("latin1").decode("unicode_escape")
            except Exception:
                s = lit
            if 4 <= len(s) <= 64 and s.strip() not in msgs and "\n" not in s and re.fullmatch(r"[!-~ ]+", s):
                if not re.search(r"%|/", s):
                    cands.append({"value": s, "source": "string literal built in code (%s)" % name})
    for s in R["triage"]["strings"]:
        s = s.strip()
        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_\-]{4,40}", s) or s.startswith("_"):
            continue
        if "." in s:
            continue
        for k in range(1, 26):
            dec = []
            for ch in s:
                if "a" <= ch <= "z":
                    dec.append(chr((ord(ch) - 97 - k) % 26 + 97))
                elif "A" <= ch <= "Z":
                    dec.append(chr((ord(ch) - 65 - k) % 26 + 65))
                else:
                    dec.append(ch)
            cands.append({"value": "".join(dec), "source": "Caesar shift -%d of string '%s'" % (k, s), "weak": True})
    seen = set(); out = []
    for c in cands:
        if c["value"] not in seen:
            seen.add(c["value"]); out.append(c)
    return out

def verify_candidates(binp, cands, succ, max_runs=600):
    results = []
    if not shutil.which("bwrap"):
        return results, "bubblewrap missing; candidates not verified"
    tdir = os.path.dirname(binp); name = os.path.basename(binp)
    marks = [m.split("%")[0].strip() for m in succ if len(m.split("%")[0].strip()) >= 3]
    if not marks:
        return results, "no success markers found in strings; cannot verify automatically"
    runs = 0
    for c in cands:
        for mode in ("argv", "stdin"):
            if runs >= max_runs:
                return results, "run budget exhausted"
            runs += 1
            if mode == "argv":
                r = run(sandbox_prefix(tdir, 3) + ["/t/" + name, c["value"]], timeout=8, input_bytes=b"\n")
            else:
                r = run(sandbox_prefix(tdir, 3) + ["/t/" + name], timeout=8, input_bytes=(c["value"] + "\n").encode())
            o = r["out"] + r["err"]
            if any(m in o for m in marks) and r["rc"] not in (124, 137):
                results.append(dict(c, mode=mode, verified=True, output_tail=o[-300:]))
                return results, "verified after %d sandbox runs" % runs
    return results, "no candidate verified (%d sandbox runs)" % runs


IDA_OUT = os.path.join(ROOT, "ida", "out")

def load_ida(name):
    d = os.path.join(IDA_OUT, name)
    if not os.path.isdir(d):
        return {"available": False, "dir": d}
    res = {"available": True, "dir": d, "functions": {}, "summary": {}}
    try:
        res["summary"] = json.load(open(os.path.join(d, "summary.json")))
    except Exception as e:
        res["summary_error"] = repr(e)
    try:
        for f in json.load(open(os.path.join(d, "decompiled.json"))):
            res["functions"][f["name"]] = {"addr": f.get("ea"), "code": f.get("pseudocode", "")}
    except Exception:
        try:
            txt = open(os.path.join(d, "decompiled.c")).read()
            ms = list(re.finditer(r"^// ---- (\S+) @ (\S+).*----\s*$", txt, re.M))
            for i, m in enumerate(ms):
                end = ms[i + 1].start() if i + 1 < len(ms) else len(txt)
                res["functions"][m.group(1)] = {"addr": m.group(2), "code": txt[m.end():end].strip() + "\n"}
        except Exception as e:
            res["error"] = repr(e)
    return res

# ---------------------------------------------------------------- report
def md_code(s, lang="c"):
    return FENCE + lang + "\n" + s.rstrip() + "\n" + FENCE + "\n"

def build_report(binp, out, R, args, elapsed):
    t = R["triage"]
    interesting, succ, fail = find_interesting_functions(R)
    L = []
    name = os.path.basename(binp)
    L.append("# re-auto report: %s\n" % name)
    L.append("Generated %s (Europe/Istanbul) · mode: %s · total time %.1f s\n" % (datetime.now().strftime("%Y-%m-%d %H:%M"), "--deep" if args.deep else "standard", elapsed))
    info = t.get("rabin2_info", {})
    vm = R["kuna"]["changed"]
    sols = R.get("solutions", [])
    L.append("## Summary\n")
    L.append("- **File**: %s, %d bytes, %s" % (name, t["size"], t["file"]))
    L.append("- **SHA-256**: " + chr(96) + t["sha256"] + chr(96))
    packed = bool(re.search(r"(?i)packer|protector", t.get("die", "")))
    L.append("- **Entropy**: %.2f bits/byte%s" % (t["entropy"], " (high: packed or encrypted?)" if t["entropy"] > 7.2 else ""))
    L.append("- **Packer**: %s" % ("UPX detected" + (" and unpacked to triage/unpacked_upx" if t["upx"].get("unpacked") else "") if t["upx"]["detected"] else ("Detect It Easy reports a packer/protector" if packed else "none detected (Detect It Easy: no packer signature)")))
    L.append("- **Functions**: radare2 %d (%d non-library), Ghidra decompiled %d, Kuna %d" % (
        len(R["r2"]["functions"]), len([f for f in R["r2"]["functions"] if not f["lib"]]),
        len(R["ghidra"].get("functions", {})), len(R["kuna"]["devirt"]["funcs"])))
    if vm:
        L.append("- **Deobfuscation**: Kuna/Pushan changed %d function(s) vs " % len(vm) + chr(96) + "--deobfuscate off" + chr(96) + ": " + ", ".join(chr(96) + c["name"] + chr(96) + (" (VM-protected function recovered)" if c["vm_recovered"] else "") for c in vm))
    else:
        L.append("- **Deobfuscation**: Kuna/Pushan output identical with and without deobfuscation (no VM/obfuscation recovered)")
    if interesting:
        L.append("- **Likely check functions**: " + ", ".join(chr(96) + f["name"] + chr(96) for f in interesting))
    if sols:
        L.append("- **Recovered inputs (verified in sandbox)**: " + ", ".join(chr(96) + s["value"] + chr(96) for s in sols))
    else:
        L.append("- **Recovered inputs**: none verified automatically" + ("" if args.deep else " (symbolic execution runs only with " + chr(96) + "--deep" + chr(96) + ")"))
    L.append("")
    L.append("## Recovered secrets / solutions\n")
    if sols:
        L.append("| Input | How found | Passed as | Verified |\n|---|---|---|---|")
        for s in sols:
            L.append("| " + chr(96) + s["value"].replace("|", "\\|") + chr(96) + " | %s | %s | %s |" % (s["source"], s.get("mode", ""), "yes" if s.get("verified") else "no"))
        L.append("")
        for s in sols:
            if s.get("output_tail"):
                L.append("Program output for " + chr(96) + s["value"] + chr(96) + ":\n"); L.append(md_code(s["output_tail"], "text"))
    else:
        L.append("No candidate was confirmed by running the program in the sandbox.\n")
    if R.get("verify_msg"):
        L.append("Verification: %s.\n" % R["verify_msg"])
    unver = [c for c in R.get("candidates", []) if not c.get("weak") and c["value"] not in [s["value"] for s in sols]]
    if unver:
        L.append("Other static candidates tried (not confirmed): " + ", ".join(chr(96) + c["value"] + chr(96) + " (%s)" % c["source"] for c in unver[:15]) + "\n")
    ang = R.get("angr", {}).get("symbolic", {})
    if ang.get("attempted"):
        L.append("angr symbolic execution: " + "; ".join(
            "%s: %s in %.1fs" % (m["mode"], ("found %d" % m.get("found", 0)) if "found" in m else ("timeout" if m.get("timeout") else m.get("error", "?")), m.get("seconds", 0))
            for m in ang.get("modes_tried", [])) + "\n")
        for f in ang.get("found", []):
            if f.get("solutions_sampled", 1) > 1:
                L.append("Note: angr reports more than one satisfying input (%s mode), e.g. a checksum with several valid serials.\n" % f["mode"])
    elif not args.deep:
        L.append("angr symbolic execution skipped (use " + chr(96) + "--deep" + chr(96) + ").\n")
    L.append("## Protections and triage\n")
    cs = t.get("checksec")
    if cs:
        L.append("| Check | Value |\n|---|---|")
        for k, v in cs.items():
            L.append("| %s | %s |" % (k, v))
    else:
        L.append(md_code(t.get("checksec_raw", ""), "text"))
    L.append("")
    L.append("Compiler/format: %s, stripped: %s, static: %s\n" % (info.get("compiler", "?"), info.get("stripped", "?"), info.get("static", "?")))
    L.append("Hashes: MD5 " + chr(96) + t["md5"] + chr(96) + ", SHA-1 " + chr(96) + t["sha1"] + chr(96) + "\n")
    if t.get("die"):
        L.append("Detect It Easy:\n"); L.append(md_code(t["die"], "text"))
    L.append("### Sections\n")
    L.append("| Section | Size | Perm | Entropy |\n|---|---|---|---|")
    for s in t["sections"]:
        L.append("| %s | %s | %s | %s |" % (s["name"], s["size"], s["perm"], s["entropy"]))
    L.append("")
    L.append("### Imports\n")
    L.append(", ".join(chr(96) + i + chr(96) for i in t["imports"]) + "\n")
    L.append("## Capabilities (capa)\n")
    cap = R.get("capa", {})
    if cap.get("ok"):
        if cap["capabilities"]:
            L.append("| Rule | Namespace |\n|---|---|")
            for c in cap["capabilities"]:
                L.append("| %s | %s |" % (c["rule"], c["namespace"]))
        else:
            L.append("No capa rules matched.")
    else:
        L.append("capa failed: %s" % cap.get("error", "?"))
    L.append("")
    L.append("## Interesting strings\n")
    L.append("Success markers: " + (", ".join(chr(96) + s.strip() + chr(96) for s in succ) or "none") + "\n")
    L.append("Failure markers: " + (", ".join(chr(96) + s.strip() + chr(96) for s in fail) or "none") + "\n")
    istr = R["r2"]["interesting_strings"]
    if istr:
        L.append("| Address | String |\n|---|---|")
        for s in istr[:40]:
            L.append("| %s | " % s["vaddr"] + chr(96) + s["string"].replace("|", "\\|").replace(chr(96), "'") + chr(96))
    L.append("\nFull lists: " + chr(96) + "triage/strings.txt" + chr(96) + ", " + chr(96) + "triage/floss.txt" + chr(96) + ".\n")
    L.append("## Functions (radare2)\n")
    L.append("| Address | Name | Size | Blocks | Calls |\n|---|---|---|---|---|")
    for f in R["r2"]["functions"]:
        if f["lib"]:
            continue
        L.append("| %s | %s | %s | %s | %s |" % (f["addr"], f["name"], f["size"], f["nbbs"], ", ".join(f.get("calls", []))[:120]))
    L.append("\nXrefs: " + chr(96) + "r2/xrefs.txt" + chr(96) + ".\n")
    L.append("## Likely check / password-validation functions\n")
    L.append("| Function | Address | Score | Why |\n|---|---|---|---|")
    for f in interesting:
        L.append("| " + chr(96) + f["name"] + chr(96) + " | %s | %s | %s |" % (f["addr"], f["score"], "; ".join(f["reasons"])))
    L.append("")
    L.append("## Kuna devirtualization / deobfuscation diff\n")
    if vm:
        L.append("| Function | Lines (deobf on) | Lines (off) | Similarity | VM recovered |\n|---|---|---|---|---|")
        for c in vm:
            L.append("| " + chr(96) + c["name"] + chr(96) + " | %d | %d | %s | %s |" % (c["lines_devirt"], c["lines_nodeobf"], c["similarity"], "yes" if c["vm_recovered"] else ""))
    else:
        L.append("No differences.")
    L.append("")
    if R.get("ida") is not None:
        ida = R["ida"]
        L.append("## IDA / Hex-Rays\n")
        if ida.get("available"):
            sm = ida.get("summary", {}); inf = sm.get("info", {})
            L.append("Merged from " + chr(96) + ida["dir"] + chr(96) + ": IDA %s, Hex-Rays %s, %s functions, %s user functions decompiled, main %s. Produced separately on the owner's PC (see ida/README.md).\n" % (
                inf.get("ida_version", "?"), inf.get("hexrays_version", "?"), sm.get("function_count", "?"), sm.get("user_functions_decompiled", "?"),
                (sm.get("main") or {}).get("ea", "?")))
        else:
            L.append("--ida was given, but no IDA output exists at " + chr(96) + ida["dir"] + chr(96) + ". Run the PC step described in ida/README.md first.\n")
    L.append("## Decompiled code, side by side\n")
    kf = R["kuna"]["devirt"]["funcs"]; kn = R["kuna"]["nodeobf"]["funcs"]; gf = R["ghidra"].get("functions", {})
    g_by_addr = {norm_addr(v["addr"]): (k, v) for k, v in gf.items()}
    ida = R.get("ida") or {"available": False}
    ida_by_addr = {norm_addr(v["addr"]): (k, v) for k, v in ida.get("functions", {}).items()} if ida.get("available") else {}
    side = []
    for f in interesting:
        n = f["name"]
        g = g_by_addr.get(norm_addr(f["addr"]))
        side.append({"name": n, "addr": f["addr"], "ghidra_name": g[0] if g else None,
                     "ghidra": g[1]["code"] if g else "(not found)",
                     "kuna": kf.get(n, {}).get("code", "(not found)"),
                     "kuna_off": kn.get(n, {}).get("code", "(not found)")})
        if ida.get("available"):
            x = ida_by_addr.get(norm_addr(f["addr"]))
            if not x and n in ida["functions"]:
                x = (n, ida["functions"][n])
            side[-1]["ida"] = x[1]["code"] if x else "(not found in IDA output)"
            side[-1]["ida_name"] = x[0] if x else None
    for s in side:
        L.append("### %s @ %s%s\n" % (s["name"], s["addr"], (" (Ghidra: %s)" % s["ghidra_name"]) if s["ghidra_name"] and s["ghidra_name"] != s["name"] else ""))
        L.append("<details open><summary>Kuna (Pushan on)</summary>\n\n" + md_code(s["kuna"]) + "\n</details>\n")
        if s["kuna_off"].strip() != s["kuna"].strip():
            L.append("<details><summary>Kuna (--deobfuscate off)</summary>\n\n" + md_code(s["kuna_off"]) + "\n</details>\n")
        L.append("<details><summary>Ghidra</summary>\n\n" + md_code(s["ghidra"]) + "\n</details>\n")
        if "ida" in s:
            L.append("<details><summary>IDA Hex-Rays%s</summary>\n\n" % ((" (%s)" % s["ida_name"]) if s.get("ida_name") else "") + md_code(s["ida"]) + "\n</details>\n")
    L.append("Full decompilations: " + chr(96) + "ghidra/decompiled.c" + chr(96) + ", " + chr(96) + "kuna/decompiled_devirt.c" + chr(96) + ", " + chr(96) + "kuna/decompiled_nodeobf.c" + chr(96) + ".\n")
    L.append("## angr CFG\n")
    cfg = R.get("angr", {}).get("cfg", {})
    if cfg:
        L.append("Functions: %s, user functions: %s, CFG nodes: %s, edges: %s\n" % (cfg.get("functions"), cfg.get("user_functions"), cfg.get("nodes"), cfg.get("edges")))
        if cfg.get("largest"):
            L.append("| Function | Address | Size | Blocks |\n|---|---|---|---|")
            for x in cfg["largest"]:
                L.append("| %s | %s | %s | %s |" % (x["name"], x["addr"], x["size"], x["blocks"]))
    else:
        L.append("angr CFG unavailable: %s" % "; ".join(R.get("angr", {}).get("errors", [])))
    L.append("")
    L.append("## Dynamic analysis (sandboxed)\n")
    dyn = R.get("dynamic", {})
    if not dyn.get("enabled"):
        L.append("Skipped (" + chr(96) + "--no-dynamic" + chr(96) + ").\n")
    elif dyn.get("skipped"):
        L.append("Skipped: %s\n" % dyn["skipped"])
    else:
        L.append("Sandbox: %s\n" % dyn.get("sandbox"))
        for tool in ("strace", "ltrace"):
            v = dyn.get(tool)
            L.append("- %s: %s" % (tool, json.dumps(v) if not isinstance(v, str) else v))
        L.append("\nBaseline run (input " + chr(96) + "AAAA" + chr(96) + "):\n"); L.append(md_code(dyn.get("baseline_output", ""), "text"))
        L.append("Traces: " + chr(96) + "dynamic/strace.txt" + chr(96) + ", " + chr(96) + "dynamic/ltrace.txt" + chr(96) + ".\n")
    L.append("## Stage timings\n")
    L.append("| Stage | Seconds |\n|---|---|")
    for k, v in R.get("timings", {}).items():
        L.append("| %s | %.1f |" % (k, v))
    L.append("")
    md = "\n".join(L)
    w(os.path.join(out, "report.md"), md)
    try:
        from markdown_it import MarkdownIt
        body = MarkdownIt("commonmark", {"html": True}).enable("table").render(md)
    except Exception:
        body = "<pre>" + html.escape(md) + "</pre>"
    sidehtml = ""
    for s in side:
        sidehtml += "<h3>%s @ %s</h3><div class='sbs'>" % (html.escape(s["name"]), s["addr"])
        cols = [("Ghidra", s["ghidra"]), ("Kuna (Pushan on)", s["kuna"]), ("Kuna (--deobfuscate off)", s["kuna_off"])]
        if "ida" in s:
            cols.append(("IDA Hex-Rays", s["ida"]))
        for title, code in cols:
            sidehtml += "<div><h4>%s</h4><pre>%s</pre></div>" % (title, html.escape(code))
        sidehtml += "</div>"
    css = """body{font-family:system-ui,sans-serif;max-width:1500px;margin:auto;padding:1em;background:#111;color:#ddd}
    table{border-collapse:collapse}td,th{border:1px solid #444;padding:3px 8px}pre{background:#1c1c1c;padding:8px;overflow:auto;font-size:12px}
    code{color:#f5c2e7}a{color:#89b4fa}h1,h2{color:#cba6f7}.sbs{display:grid;grid-auto-flow:column;grid-auto-columns:1fr;gap:8px}
    .sol{font-size:1.3em;color:#a6e3a1}"""
    sol = "".join("<div class='sol'>&#10004; recovered: <code>%s</code> (%s)</div>" % (html.escape(s["value"]), html.escape(s["source"])) for s in sols)
    page = "<!doctype html><html><head><meta charset='utf-8'><title>re-auto %s</title><style>%s</style></head><body>%s%s<h2>Side-by-side decompilation</h2>%s</body></html>" % (
        html.escape(name), css, sol, body, sidehtml)
    w(os.path.join(out, "report.html"), page)

# ---------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser(prog="re-auto", description="Automated RE / decompilation pipeline for crackmes and CTF binaries")
    ap.add_argument("binary")
    ap.add_argument("--out", help="output directory (default: /workspace/re-auto/out/<binary name>)")
    ap.add_argument("--deep", action="store_true", help="also run angr symbolic execution to search for inputs reaching success paths")
    ap.add_argument("--angr-timeout", type=int, default=180, help="seconds for angr symbolic execution (default 180)")
    ap.add_argument("--ida", action="store_true", help="merge existing IDA/Hex-Rays output from ida/out/<name>/ (produced separately on the owner's PC) as an extra decompilation column")
    ap.add_argument("--no-dynamic", action="store_true", help="skip the sandboxed dynamic run and candidate verification")
    args = ap.parse_args()
    src = os.path.abspath(args.binary)
    if not os.path.isfile(src):
        sys.exit("no such file: " + src)
    name = os.path.basename(src)
    out = os.path.abspath(args.out or os.path.join(ROOT, "out", name))
    os.makedirs(out, exist_ok=True)
    work = os.path.join(out, "sample"); os.makedirs(work, exist_ok=True)
    binp = os.path.join(work, name)
    shutil.copy2(src, binp); os.chmod(binp, 0o755)
    R = {"timings": {}}
    if args.ida:
        R["ida"] = load_ida(name)
    t0 = time.time()
    stages = [("triage", lambda: stage_triage(binp, out, R)),
              ("capa", lambda: stage_capa(binp, out, R)),
              ("radare2", lambda: stage_r2(binp, out, R)),
              ("ghidra", lambda: stage_ghidra(binp, out, R)),
              ("kuna", lambda: stage_kuna(binp, out, R)),
              ("angr", lambda: stage_angr(binp, out, R, args.deep, args.angr_timeout)),
              ("dynamic", lambda: stage_dynamic(binp, out, R, not args.no_dynamic))]
    for sname, fn in stages:
        ts = time.time(); log("%s: %s" % (name, sname))
        try:
            fn()
        except Exception as e:
            log("%s stage failed: %r" % (sname, e)); R.setdefault("errors", []).append("%s: %r" % (sname, e))
            R.setdefault(sname if sname != "radare2" else "r2", {})
        R["timings"][sname] = time.time() - ts
    ts = time.time()
    succ, fail = classify_strings(R["triage"]["strings"])
    cands = []
    for f in R.get("angr", {}).get("symbolic", {}).get("found", []):
        cands.append({"value": f["value"], "source": "angr symbolic execution (%s)" % f["mode"]})
    for v in R.get("dynamic", {}).get("ltrace_candidates", []):
        cands.append({"value": v, "source": "sandboxed ltrace: argument of strcmp/memcmp"})
    cands += xor_candidates(binp, R)
    st = static_candidates(R)
    cands += [c for c in st if not c.get("weak")] + [c for c in st if c.get("weak")]
    R["candidates"] = cands
    sols = []
    if not args.no_dynamic:
        sols, msg = verify_candidates(binp, cands, succ)
        R["verify_msg"] = msg
    else:
        sols = [dict(c, verified=False) for c in cands if c["source"].startswith("angr")]
    R["solutions"] = sols
    R["timings"]["solve+verify"] = time.time() - ts
    elapsed = time.time() - t0
    build_report(binp, out, R, args, elapsed)
    dump = dict(R)
    dump["ghidra"] = {"ok": R.get("ghidra", {}).get("ok"), "secs": R.get("ghidra", {}).get("secs")}
    for k in ("devirt", "nodeobf"):
        if k in dump.get("kuna", {}):
            dump["kuna"][k] = {"secs": dump["kuna"][k]["secs"], "functions": list(dump["kuna"][k]["funcs"])}
    json.dump(dump, open(os.path.join(out, "results.json"), "w"), indent=2, default=str)
    log("%s: done in %.1fs -> %s/report.md" % (name, elapsed, out))
    print(json.dumps({"binary": name, "out": out, "seconds": round(elapsed, 1),
                      "solutions": [s["value"] for s in sols],
                      "deobf_changed": [c["name"] for c in R["kuna"]["changed"]]}))

if __name__ == "__main__":
    main()
