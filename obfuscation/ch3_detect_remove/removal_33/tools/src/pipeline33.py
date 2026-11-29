#!/usr/bin/env python3
"""Detection-guided removal pipeline (PREREG_3.3 §6.1; order and EA level per Т2 draft, dev log §7).

  pipeline33.py <tools_dir> <gamba_src> <obfuscated.c|.ll> <function> <labels> <out.ll>
     labels: comma list of families to remove, e.g. "AO,F" (predicted or oracle); "" = nothing

Order (dev log §14):  clang-18 -O0 IR  ->  SP: spinline  ->  AO: ao_remove; when F is also removed with
        --memform (decisions on an SSA copy, applied to the memory form, because F needs the memory form),
        otherwise on SSA  ->  F: deflat + simplifycfg  ->  AO2: ao_remove on SSA (only when both AO and F are
        removed)  ->  EA: ea_simplify (GAMBA + Z3)  ->  out.ll
A step that is not in <labels> is skipped.  If no step after F runs, the IR stays in -O0 memory form.
Prints one JSON line with the per-step statistics and times.
"""
import json, os, subprocess, sys, tempfile, time

CLANG = ["clang-18", "-S", "-emit-llvm", "-O0", "-Xclang", "-disable-O0-optnone", "-D__malloc__(...)=__malloc__", "-w"]

def main():
    tools, gsrc, src, fn, labels, out = sys.argv[1:7]
    want = {x for x in labels.split(",") if x}
    st = {"labels": sorted(want)}
    t_all = time.monotonic()
    with tempfile.TemporaryDirectory() as td:
        cur = os.path.join(td, "s0.ll")
        if src.endswith(".c"):
            subprocess.run(CLANG + [src, "-o", cur], check=True, capture_output=True)
        else:
            subprocess.run(["cp", src, cur], check=True)
        def step(name, cmd_fn):
            nonlocal cur
            nxt = os.path.join(td, f"{name}.ll")
            t = time.monotonic()
            r = subprocess.run(cmd_fn(cur, nxt), capture_output=True, text=True)
            if r.returncode != 0:
                raise RuntimeError(f"{name} failed: {r.stderr[-400:]}")
            last = [l for l in r.stdout.splitlines() if l.startswith("{")]
            st[name] = json.loads(last[-1]) if last else {}
            st[name]["seconds"] = round(time.monotonic() - t, 2)
            cur = nxt
        if "SP" in want:
            step("SP", lambda i, o: [os.path.join(tools, "spinline"), i, fn, o])
        ao = lambda mem: (lambda i, o: [sys.executable, os.path.join(tools, "src", "ao_remove.py"), os.path.join(tools, "aoprune"),
                                        os.path.join(tools, "src", "ao_log.c"), i, fn, o] + (["--memform"] if mem else []))
        if "AO" in want:            # with F: before F, on the memory form (opaque branches inside the dispatcher);
            step("AO", ao("F" in want))  # without F: on SSA, so the dead predicate arithmetic is gone before EA
        if "F" in want:
            step("F", lambda i, o: ["bash", "-c", f'"{os.path.join(tools, "deflat")}" "{i}" {fn} "{o}.d.ll" && '
                                                  f'opt-18 -passes=simplifycfg -S "{o}.d.ll" -o "{o}"'])
        if "AO" in want and "F" in want:   # after F, on SSA: predicates that were flattened (AO then F)
            step("AO2", ao(False))
        if "EA" in want:
            step("EA", lambda i, o: [sys.executable, os.path.join(tools, "src", "ea_simplify.py"), os.path.join(tools, "eatool"),
                                     gsrc, i, fn, o])
        subprocess.run(["cp", cur, out], check=True)
    st["seconds"] = round(time.monotonic() - t_all, 2)
    print(json.dumps(st))

if __name__ == "__main__":
    main()
