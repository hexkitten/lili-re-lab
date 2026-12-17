#!/usr/bin/env python3
"""angr stage for re-auto: CFG summary + symbolic execution to reach 'success' output.
Usage: angr_stage.py <binary> <outdir> [--solve] [--timeout SEC] [--input-len N]
Writes <outdir>/angr.json"""
import sys, os, re, json, time, signal, logging
logging.disable(logging.WARNING)

def main():
    path = os.path.abspath(sys.argv[1]); out = sys.argv[2]
    solve = "--solve" in sys.argv
    timeout = int(sys.argv[sys.argv.index("--timeout") + 1]) if "--timeout" in sys.argv else 180
    inlen = int(sys.argv[sys.argv.index("--input-len") + 1]) if "--input-len" in sys.argv else 40
    res = {"cfg": {}, "symbolic": {"attempted": False}, "errors": []}
    t0 = time.time()
    import angr, claripy
    proj = angr.Project(path, auto_load_libs=False)
    try:
        cfg = proj.analyses.CFGFast(normalize=True)
        funcs = list(cfg.functions.values())
        user = [f for f in funcs if not f.is_plt and not f.is_simprocedure and not f.name.startswith("_")]
        res["cfg"] = {
            "functions": len(funcs),
            "user_functions": len(user),
            "nodes": cfg.graph.number_of_nodes(),
            "edges": cfg.graph.number_of_edges(),
            "largest": [{"name": f.name, "addr": hex(f.addr), "size": f.size, "blocks": len(f.block_addrs_set)}
                        for f in sorted(user, key=lambda f: -f.size)[:10]],
        }
    except Exception as e:
        res["errors"].append("cfg: %r" % e)
    res["cfg"]["seconds"] = round(time.time() - t0, 1)

    if solve:
        res["symbolic"]["attempted"] = True
        data = open(path, "rb").read()
        strs = [s.decode("latin1") for s in re.findall(rb"[ -~]{4,}", data)]
        succ_re = re.compile(r"(?i)correct|success|welcome|granted|unlock|accepted|congrat|good job|well done")
        fail_re = re.compile(r"(?i)wrong|incorrect|fail|denied|invalid|bad |nope|try again")
        succ = sorted({s.split("%")[0].rstrip() for s in strs
                       if (s.lstrip().startswith("[+]") or succ_re.search(s)) and not s.lstrip().startswith("[-]") and len(s.split("%")[0].strip()) >= 3})
        fail = sorted({s.split("%")[0].rstrip() for s in strs
                       if (s.lstrip().startswith("[-]") or fail_re.search(s)) and len(s.split("%")[0].strip()) >= 3})
        # a success marker must not be a prefix of a failure marker or vice versa
        succ = [s for s in succ if s not in fail]
        res["symbolic"]["success_markers"] = succ
        res["symbolic"]["failure_markers"] = fail
        imports = set()
        try:
            imports = {s.name for s in proj.loader.main_object.symbols if s.is_import}
        except Exception:
            pass
        uses_stdin = bool(imports & {"fgets", "scanf", "__isoc99_scanf", "gets", "read", "getline", "getchar", "fgetc", "__isoc23_scanf"})
        uses_argv = "main" in [f.name for f in proj.loader.main_object.symbols] or True
        modes = (["stdin"] if uses_stdin else []) + ["argv"] if uses_stdin else ["argv", "stdin"]
        # usage strings mentioning <...> or argv style suggest argv
        if any(re.search(r"(usage|\./\S+ <|\bargv)", s, re.I) for s in strs) and "argv" in modes:
            modes = ["argv"] + [m for m in modes if m != "argv"]
        res["symbolic"]["modes_tried"] = []
        found = []
        deadline = time.time() + timeout

        class Timeout(Exception):
            pass

        def handler(sig, frm):
            raise Timeout()
        signal.signal(signal.SIGALRM, handler)

        for mode in modes:
            remaining = int(deadline - time.time())
            if remaining <= 5 or found:
                break
            ts = time.time()
            entry = {"mode": mode}
            try:
                signal.alarm(remaining)
                flag = claripy.BVS("flag", inlen * 8)
                if mode == "argv":
                    st = proj.factory.entry_state(args=[path, flag], add_options={angr.options.ZERO_FILL_UNCONSTRAINED_MEMORY})
                else:
                    st = proj.factory.full_init_state(
                        stdin=angr.SimFileStream(name="stdin", content=flag, has_end=False),
                        add_options={angr.options.ZERO_FILL_UNCONSTRAINED_MEMORY})
                for i in range(inlen):
                    c = flag.get_byte(i)
                    st.solver.add(claripy.Or(claripy.And(c >= 0x20, c <= 0x7e), c == 0, c == 10))
                sm = proj.factory.simulation_manager(st)

                def txt(s):
                    try:
                        return s.posix.dumps(1).decode("latin1")
                    except Exception:
                        return ""
                sm.explore(find=lambda s: any(x in txt(s) for x in succ),
                           avoid=lambda s: any(x in txt(s) for x in fail), num_find=2)
                signal.alarm(0)
                entry.update(found=len(sm.found), deadended=len(sm.deadended), active=len(sm.active))
                for f in sm.found:
                    raw = f.solver.eval(flag, cast_to=bytes)
                    val = raw.split(b"\x00")[0].split(b"\n")[0].decode("latin1")
                    # concretize: pick one solution; also record if other solutions exist
                    n = len(f.solver.eval_upto(flag, 3, cast_to=bytes))
                    found.append({"mode": mode, "value": val, "raw": repr(raw), "solutions_sampled": n,
                                  "output_tail": txt(f)[-300:]})
            except Timeout:
                entry["timeout"] = True
            except Exception as e:
                signal.alarm(0)
                entry["error"] = repr(e)
            entry["seconds"] = round(time.time() - ts, 1)
            res["symbolic"]["modes_tried"].append(entry)
        res["symbolic"]["found"] = found
    res["seconds"] = round(time.time() - t0, 1)
    with open(os.path.join(out, "angr.json"), "w") as fh:
        json.dump(res, fh, indent=2)
    print(json.dumps({"cfg": res["cfg"].get("functions"), "found": res["symbolic"].get("found", [])}))

if __name__ == "__main__":
    main()
