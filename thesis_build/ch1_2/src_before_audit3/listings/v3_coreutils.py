def run_cases(binary, cases, timeout):
    """run each case in a fresh empty temp dir with a minimal environment; return [(stdout, rc)]"""
    out = []
    for c in cases:
        with tempfile.TemporaryDirectory() as td:
            rc, so = 0, ""
            try:
                r = subprocess.run([str(binary)] + c["args"], cwd=td, env=RUN_ENV, input=c["stdin"], timeout=timeout,
                                   stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, errors="replace")
                rc, so = r.returncode, r.stdout
            except subprocess.TimeoutExpired:
                rc, so = 124, "<timeout>"
        out.append([so, rc])
    return out

# [...] строки 131-382 опущены

def cmd_obfuscate(a):
    w = Path(a.work).resolve(); th = tigress_home(); check_trees(w)
    sel = json.load(open(a.selection)); assert sel.get("frozen"), "selection must be frozen (PREREG §5)"
    out = w / "samples"; out.mkdir(exist_ok=True); res = out / "results.tsv"
    if not res.exists():
        res.write_text("program\tfunction\tstratum\trecipe\ttigress_rc\tcompile_link_rc\tequivalence\tmismatches\tobf_timeouts\tm_blocks\tn_new\tseconds\n")
    items = sel["functions"]; total = len(items) * len(RECIPES); k = 0
    for it in items:
        prog, fn = it["program"], it["function"]
        sd = w / "screen" / prog; scr = json.load(open(sd / "screen.json"))
        cases = tests_for(prog); expected = json.load(open(sd / "expected.json"))
        objs = [u["object"] for u in scr["units"]]
        for name, steps in RECIPES.items():
            k += 1; o = out / f"{prog}__{fn}__{name}"
            if (o / ".done").exists():
                continue
            shutil.rmtree(o, ignore_errors=True); o.mkdir(parents=True)
            shutil.copy2(sd / "merged.c", o / "original.c"); shutil.copy2(Path(th) / "tigress.h", o / "tigress.h")
            args = []
            if any(s.startswith("AO") for s in steps):
                args += ["--Transform=InitEntropy", "--Functions=main", "--InitEntropyKinds=vars", "--Transform=InitOpaque", "--Functions=main"]
            args += sm(fn, "metrics_s0.json")
            for i, s in enumerate(steps, 1):
                args += step(s, fn) + sm(fn, f"metrics_s{i}.json")
            t0 = time.time()
            trc, _ = sh(TG + args + ["--out=obfuscated.c", "original.c"], cwd=o, log=o / "tigress.log")
            m = sum(1 for l in open(o / "tigress.log", errors="replace") if re.match(r"^BLOCK \d+ \{", l))
            nn = 0
            if "SP" in steps and (o / "obfuscated.c").exists():
                p2 = o / "pass2"; p2.mkdir(exist_ok=True)
                (p2 / "in_th.c").write_text('#include "tigress.h"\n' + (o / "obfuscated.c").read_text(errors="replace"))
                shutil.copy2(Path(th) / "tigress.h", p2 / "tigress.h")
                for f in split_new_functions(o / "obfuscated.c"):
                    nn += 1
                    sh(TG + sm(f, f"m_{f}.json") + ["--out=p2_out.c", "in_th.c"], cwd=p2, log=p2 / f"p2_{f}.log")
                    (p2 / "p2_out.c").unlink(missing_ok=True)
                (p2 / "tigress.h").unlink(missing_ok=True)
            eq, mm, to, crc = "FAIL", len(cases), 0, None
            if trc == 0 and (o / "obfuscated.c").exists():
                crc = build_binary(o / "obfuscated.c", o / "bin" / prog, scr["link"], objs, w / "base", th, o / "build.log")
                if crc == 0:
                    got = run_cases(o / "bin" / prog, cases, T_OBF)
                    to = sum(x[1] == 124 for x in got); mm = sum(x != y for x, y in zip(got, expected))
                    eq = "pass" if mm == 0 else "FAIL"
                shutil.rmtree(o / "bin", ignore_errors=True)
            (o / "tigress.h").unlink(missing_ok=True)
            with open(res, "a") as f:
                f.write(f"{prog}\t{fn}\t{it.get('stratum')}\t{name}\t{trc}\t{crc}\t{eq}\t{mm}\t{to}\t{m}\t{nn}\t{time.time() - t0:.1f}\n")
            (o / ".done").touch()
            print(f"[{k}/{total}] {prog} {fn} {name} tigress={trc} build={crc} eq={eq} m={m} new={nn}", flush=True)
    print(f"DONE obfuscate: {sum(1 for _ in open(res)) - 1} rows in {res}")

