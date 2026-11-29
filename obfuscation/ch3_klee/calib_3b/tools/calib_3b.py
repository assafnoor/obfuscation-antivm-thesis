#!/usr/bin/env python3
"""calib_3b.py — calibration on the DEMO samples only (PREREG_3.2b §7, amendments A1 and A3).

  phase-a   the 6 un-obfuscated demo origins, cap 3600 s, seed 1  ->  tau_3b.json
  phase-b   the obfuscated demo samples (33 grid scenarios), per-run cap from a3_3b.json  ->  calib_3b.json
  status    what is done / left

Frozen by A1 and reused unchanged from the install kit: harness_3b.c (7108ca6d…), tools/inner_3b.py (c4993a48…),
classify() of tools/install_checks_3b.py (509101ac…), compile flags (flags_3b.json), the KLEE command of A1.4,
J = 2 pinned to cores 0 and 1, external enforcement at cap + max(60 s, 10 %).
Nothing here touches measurement origins or the PREREG seeds. Standard library only; run with python3 -I.
"""
import argparse, fcntl, hashlib, json, os, queue, random, re, shutil, statistics, subprocess, sys, tarfile, threading, time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import install_checks_3b as ic   # noqa: E402  (frozen helpers: classify, Env, grace, sh, sha256_file, BASE_FLAGS, HOST_GCC)

SCRIPT_VERSION = "calib_3b v2 (2026-11-11, A3)"
FROZEN = {"harness_3b.c": "7108ca6d946fbf6738055ba31dad1c26a35af7bf50e21fa0c6dd1468ecfa90ec",
          "tools/inner_3b.py": "c4993a480be48a064dcaf750a43d0fba0023e798715e2deb83677050f91eb2f4",
          "tools/install_checks_3b.py": "509101acb1b36912234bb661167c1c7aa146322fe25802085bb1f75beeaf5638"}
EXTRA_FLAGS = ["-D__malloc__(...)=__malloc__"]                     # A1.2 (flags_3b.json rung 1)
KLEE_OPTS = ["--max-memory=2000", "--exit-on-error-type=Assert", "--external-calls=concrete",
             "--dump-states-on-halt=false"]                         # A1.4
CPUS = [0, 1]                                                       # A1.6: J = 2
CAP_A = 3600                                                        # PREREG §7.1
SEED_SECRET = "calib_3b_secret"     # calibration only; deliberately not a PREREG seed
RNG_SEED = 1                        # --rng-initial-seed for every calibration run
PRIORITY = [("P1", "AO_k2 F_sb EA_R1 EA_R2 SP"),
            ("P2", "AO_k1 AO_k4 AO_k8 F_sc F_gb F_sbS EA_R3 EA_R4"),
            ("P3", "AO-F F-AO EA-F F-EA"),
            ("P4", "AO-EA AO-SP F-SP EA-AO EA-SP SP-AO SP-F SP-EA AO-F_k1 F-AO_k1 AO-F_k4 F-AO_k4 AO-F_k8 F-AO_k8 AO-F-EA EA-AO-F")]
SCENARIOS = [(p, s) for p, ss in PRIORITY for s in ss.split()]      # 33, PREREG §7.3 order
COLS = ["origin", "scenario", "priority", "seed", "cap_s", "outcome", "wall_s", "instructions", "queries", "queries_incl_cache",
        "max_rss_kb", "x_found", "verified", "memory_kills", "query_timeouts", "swap_out_pages", "cpu", "klee_cmd_sha", "note"]


def die(msg):
    print("STOP: " + msg, file=sys.stderr); sys.exit(1)


def wjson(path, obj):
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(obj, f, indent=1, sort_keys=True)
    os.replace(tmp, path)
    return ic.sha256_file(path)


def swap_out():
    m = re.search(r"^pswpout (\d+)", ic.read("/proc/vmstat"), re.M)
    return int(m.group(1)) if m else None


class Calib:
    def __init__(self, a):
        self.a = a
        self.out = os.path.abspath(a.out)
        self.work = os.path.join(self.out, "work"); self.runs = os.path.join(self.out, "runs")
        for d in (self.work, self.runs, os.path.join(self.out, "logs")):
            os.makedirs(d, exist_ok=True)
        self.env = ic.Env("native", None, self.out, os.path.dirname(HERE))
        self.lock = threading.Lock()

    # ---------------------------------------------------------------- guards and setup
    def guards(self):
        pkg = os.path.dirname(HERE)
        for rel, h in FROZEN.items():
            got = ic.sha256_file(os.path.join(pkg, rel))
            if got != h:
                die("%s differs from the frozen file (%s)" % (rel, got[:16]))
        self.lockf = open(os.path.join(os.path.expanduser("~"), ".calib_3b.lock"), "w")
        try:
            fcntl.flock(self.lockf, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            die("another calib_3b.py is running")
        rc, txt = ic.sh(["pgrep", "-x", "klee"])
        if rc == 0 and txt.strip():
            die("a klee process is already running (PIDs %s)" % txt.split())
        rc, txt = ic.sh(["pgrep", "-x", "tigress"])
        if rc == 0 and txt.strip():
            die("tigress is running; wait for it to finish")
        if (os.cpu_count() or 1) < 2:
            die("fewer than 2 CPUs")

    def setup(self):
        p = self.env.run_json(["probe"], os.path.join(self.work, "probe.json"), timeout=600)
        self.t = {k: p.get(k) for k in ("klee", "clang", "llvm_link", "klee_include")}
        for k, v in self.t.items():
            if not v:
                die("tool not found: %s (is ~/klee-3.3/bin on PATH?)" % k)
        self.envinfo = {"script": SCRIPT_VERSION, "klee_version_text": p.get("klee_version_text"), "tools": self.t,
                        "clang_version": ic.first_line(p.get("clang_version_text", "")),
                        "host_gcc": "%s: %s" % (ic.HOST_GCC, ic.first_line(ic.sh([ic.HOST_GCC, "--version"])[1])),
                        "uname": " ".join(os.uname()), "nproc": os.cpu_count(),
                        "meminfo": dict(re.findall(r"^(MemTotal|SwapTotal):\s+(.*)$", ic.read("/proc/meminfo"), re.M)),
                        "python": sys.version.split()[0], "klee_opts": KLEE_OPTS, "flags": ic.BASE_FLAGS + EXTRA_FLAGS,
                        "frozen_sha256": FROZEN, "calib_3b.py": ic.sha256_file(os.path.abspath(__file__))}
        src = os.path.abspath(self.a.demo)
        self.envinfo["demo_sha256"] = ic.sha256_file(src)
        dst = os.path.join(self.work, "demo")
        if not os.path.isdir(os.path.join(dst, "samples_demo")):
            os.makedirs(dst, exist_ok=True)
            with tarfile.open(src) as tf:
                for m in tf.getmembers():
                    if m.name.startswith("/") or ".." in m.name.split("/") or not (m.isdir() or m.isfile()):
                        die("unexpected member in archive: %s" % m.name)
                try:
                    tf.extractall(dst, filter="data")
                except TypeError:
                    tf.extractall(dst)
        self.demo = os.path.join(dst, "samples_demo")
        self.origins = sorted({d.split("__")[0] for d in os.listdir(self.demo) if "__" in d})
        wjson(os.path.join(self.out, "calib_env.json"), self.envinfo)

    def orig_src(self, o):
        return os.path.join(self.demo, "%s__AO_k2" % o, "original.c")

    def gcc_bin(self, src, name):
        o = os.path.join(self.work, "gcc", name)
        os.makedirs(os.path.dirname(o), exist_ok=True)
        if not os.path.exists(o):
            rc, txt = ic.sh([ic.HOST_GCC, "-O0", "-w", "-o", o, src], timeout=300)
            if rc != 0:
                return None
        return o

    def secrets(self):
        """x* and y* per demo origin, by the procedure of PREREG §5 with a calibration-only seed."""
        p = os.path.join(self.out, "secrets_calib_3b.json")
        if os.path.exists(p):
            self.sec = json.load(open(p)); return
        rng = random.Random(SEED_SECRET)
        sec = {}
        for o in self.origins:
            g = self.gcc_bin(self.orig_src(o), "orig_%s" % o)
            if not g:
                die("gcc failed on the original of %s" % o)
            draws = []
            for _ in range(10):
                x = rng.getrandbits(64)
                r1, y1 = ic.sh([g, str(x)], timeout=10); r2, y2 = ic.sh([g, str(x)], timeout=10)
                draws.append([x, r1, y1.strip(), r2, y2.strip()])
                if r1 == 0 and r2 == 0 and y1 == y2 and y1.strip().isdigit():
                    sec[o] = {"x": x, "y": int(y1), "draws": draws, "original_sha256": ic.sha256_file(self.orig_src(o))}
                    break
            else:
                die("no stable y* for %s after 10 draws" % o)
        wjson(p, {"seed": SEED_SECRET, "gcc": self.envinfo["host_gcc"], "origins": sec})
        self.sec = json.load(open(p))

    # ---------------------------------------------------------------- one run
    def build(self, o, sc):
        """compile sample + harness, link. Returns (linked.bc, error or None)."""
        src = self.orig_src(o) if sc == "ORIG" else os.path.join(self.demo, "%s__%s" % (o, sc), "obfuscated.c")
        d = os.path.join(self.work, "bc", o); os.makedirs(d, exist_ok=True)
        sb, hb, lb = os.path.join(d, sc + ".bc"), os.path.join(d, "harness.bc"), os.path.join(d, sc + ".linked.bc")
        flags = ic.BASE_FLAGS + EXTRA_FLAGS
        with self.lock:
            if not os.path.exists(hb):
                rc, txt = ic.sh([self.t["clang"]] + flags + ["-I", self.t["klee_include"],
                                 "-DTARGET=%dUL" % self.sec["origins"][o]["y"], "-o", hb, ic.HARNESS], timeout=300)
                if rc != 0:
                    return None, "harness compile failed: " + txt[-300:]
        if not os.path.exists(src):
            return None, "source missing"
        rc, txt = ic.sh([self.t["clang"]] + flags + ["-o", sb, src], timeout=600)
        if rc != 0:
            return None, "compile failed: " + " | ".join(sorted(set(re.findall(r"error: ([^\n]*)", txt)))[:3])
        rc, txt = ic.sh([self.t["llvm_link"], sb, hb, "-o", lb], timeout=300)
        if rc != 0:
            return None, "link failed: " + txt[-300:]
        return lb, None

    def one(self, job, cpu):
        o, sc, pr, cap = job["origin"], job["scenario"], job["priority"], job["cap"]
        name = "%s__%s" % (o, sc)
        rd = os.path.join(self.runs, name)
        row = {"origin": o, "scenario": sc, "priority": pr, "seed": RNG_SEED, "cap_s": cap, "cpu": cpu, "note": ""}
        if os.path.exists(rd):
            shutil.rmtree(rd)                     # an unfinished run is repeated from scratch (PREREG §8)
        os.makedirs(rd)
        lb, err = self.build(o, sc)
        if err:
            row.update(outcome="tool_error", note=err)
        else:
            kd = os.path.join(rd, "klee-out")
            cmd = [self.t["klee"], "--output-dir=%s" % kd, "--max-time=%ds" % cap] + KLEE_OPTS + \
                  ["--rng-initial-seed=%d" % RNG_SEED, lb, "0"]
            generic = " ".join(cmd).replace(kd, "OUT").replace(lb, "linked.bc").replace("--max-time=%ds" % cap, "--max-time=<cap>s")
            row["klee_cmd_sha"] = hashlib.sha256(generic.encode()).hexdigest()[:16]
            hard = ic.grace(cap)
            sw0 = swap_out()
            log = os.path.join(rd, "klee.log")
            try:
                run = self.env.run_json(["klee-run", "--log", log, "--hard-limit", str(hard), "--cpu", str(cpu), "--", *cmd],
                                        os.path.join(rd, "run.json"), timeout=int(hard + 300))
            except Exception as e:  # noqa
                run = None
                row.update(outcome="tool_error", note="runner failed: %s" % str(e)[-200:])
            if run:
                run["log_ctrl_c"] = "KLEE: ctrl-c detected" in ic.read(log)
                c = ic.classify(kd, run)
                sw1 = swap_out()
                row.update(outcome=c["outcome"], wall_s=run["wall_s"], instructions=c.get("rs_Instructions"),
                           queries=c.get("rs_SolverQueries"), queries_incl_cache=c.get("rs_Queries"),
                           max_rss_kb=run["max_rss_kb"], x_found=c.get("x_found"), memory_kills=c["memory_kills"],
                           query_timeouts=c["query_timeouts"],
                           swap_out_pages=(sw1 - sw0) if sw0 is not None and sw1 is not None else "")
                notes = []
                if run.get("ext_sigint_at_s") is not None:
                    notes.append("ext_sigint")
                if c.get("harness_violations"):
                    notes.append("HARNESS_VIOLATION")
                if c.get("suspected_oom"):
                    notes.append("suspected_oom")
                if run.get("cpus_allowed_list") not in (str(cpu), None):
                    notes.append("pin=%s" % run.get("cpus_allowed_list"))
                if c["outcome"] == "solved":
                    y = self.sec["origins"][o]["y"]; x = c.get("x_found")
                    g = self.gcc_bin(self.orig_src(o), "orig_%s" % o)
                    r, out = ic.sh([g, str(x)], timeout=10) if x is not None else (1, "")
                    row["verified"] = bool(r == 0 and out.strip() == str(y))
                    if not row["verified"]:
                        row["outcome"] = "solved_unverified"      # PREREG §5
                        notes.append("original(x) printed %r, target %d" % (out.strip()[:30], y))
                row["note"] = ";".join(notes)
                wjson(os.path.join(rd, "classify.json"), {k: v for k, v in c.items() if k != "run_stats_columns"})
        if row["outcome"] == "interrupted":
            return row                               # not a result: no .done, repeated on the next start
        wjson(os.path.join(rd, "row.json"), row)
        open(os.path.join(rd, ".done"), "w").close()
        return row

    def run_jobs(self, jobs):
        todo = [j for j in jobs if not os.path.exists(os.path.join(self.runs, "%s__%s" % (j["origin"], j["scenario"]), ".done"))]
        print("%d runs planned, %d already done, %d to run; J = %d" % (len(jobs), len(jobs) - len(todo), len(todo), len(CPUS)), flush=True)
        q = queue.Queue()
        for j in todo:
            q.put(j)
        stop = threading.Event()
        t0 = time.time(); done = [0]

        def worker(cpu):
            while not stop.is_set():
                try:
                    j = q.get_nowait()
                except queue.Empty:
                    return
                row = self.one(j, cpu)
                with self.lock:
                    done[0] += 1
                    print("[%s] %3d/%d %-32s %-22s %8.1f s  %s" % (
                        time.strftime("%H:%M:%S"), done[0], len(todo), "%s__%s" % (j["origin"], j["scenario"]), row["outcome"],
                        row.get("wall_s") or 0, row.get("note", "")), flush=True)
                if row["outcome"] == "interrupted":
                    stop.set()

        th = [threading.Thread(target=worker, args=(c,)) for c in CPUS]
        for t in th:
            t.start()
        try:
            for t in th:
                t.join()
        except KeyboardInterrupt:
            stop.set()
            print("Ctrl-C: waiting for the running klee processes to stop; re-run the same command to resume.", flush=True)
            for t in th:
                t.join()
        if stop.is_set():
            die("interrupted; finished runs are kept. Re-run the same command to resume.")
        print("elapsed %.2f h" % ((time.time() - t0) / 3600), flush=True)

    def rows(self, jobs):
        out = []
        for j in jobs:
            p = os.path.join(self.runs, "%s__%s" % (j["origin"], j["scenario"]), "row.json")
            if os.path.exists(p):
                out.append(json.load(open(p)))
        return out

    def write_tsv(self, name, rows):
        p = os.path.join(self.out, name)
        with open(p, "w") as f:
            f.write("\t".join(COLS) + "\n")
            for r in rows:
                f.write("\t".join("" if r.get(c) is None else str(r.get(c)) for c in COLS) + "\n")
        return ic.sha256_file(p)

    # ---------------------------------------------------------------- phases
    def jobs_a(self):
        return [{"origin": o, "scenario": "ORIG", "priority": "P0", "cap": CAP_A} for o in self.origins]

    def phase_a(self):
        tp = os.path.join(self.out, "tau_3b.json")
        if os.path.exists(tp):
            print("tau_3b.json already exists (tau is fixed, PREREG §7.1): tau = %s s" % json.load(open(tp))["tau_s"]); return
        jobs = self.jobs_a()
        self.run_jobs(jobs)
        rows = self.rows(jobs)
        if len(rows) != len(jobs):
            die("phase A incomplete")
        sha_rows = self.write_tsv("calib_A_runs.tsv", rows)
        solved = [r for r in rows if r["outcome"] == "solved" and r.get("verified")]
        if not solved:
            die("no demo origin was solved within %d s: PREREG §7.1 -> the setup is redesigned by a dated amendment. "
                "Send calib_A_runs.tsv to Claude." % CAP_A)
        t_max = max(r["wall_s"] for r in solved)
        tau = max(int(-(-100 * t_max // 1)), 3600)
        obj = {"rule": "tau = max(100 * T_orig_max, 3600 s), PREREG_3.2b §7.1; rounded up to a whole second",
               "T_orig_max_s": t_max, "tau_s": tau, "cap_s": CAP_A, "rng_initial_seed": RNG_SEED,
               "origins": {r["origin"]: {"outcome": r["outcome"], "wall_s": r.get("wall_s"), "instructions": r.get("instructions"),
                                         "queries": r.get("queries"), "verified": r.get("verified")} for r in rows},
               "n_origins": len(rows), "n_solved_verified": len(solved), "calib_A_runs.tsv_sha256": sha_rows,
               "env": self.envinfo, "date": time.strftime("%Y-%m-%dT%H:%M:%S%z")}
        sha = wjson(tp, obj)
        open(tp + ".sha256", "w").write("%s  tau_3b.json\n" % sha)
        print("\n== PHASE A DONE ==")
        for r in rows:
            print("  %-16s %-22s %8.1f s" % (r["origin"], r["outcome"], r.get("wall_s") or 0))
        print("T_orig_max = %.1f s  ->  tau = %d s (%.2f h)   [%d/%d origins solved]" % (t_max, tau, tau / 3600, len(solved), len(rows)))
        print("tau_3b.json sha256 %s" % sha)

    def phase_b(self):
        tp = os.path.join(self.out, "tau_3b.json")
        if not os.path.exists(tp):
            die("tau_3b.json not found: run phase-a first")
        tau_reg = json.load(open(tp))
        tau = tau_reg["tau_s"]
        if not self.a.a3 or not os.path.exists(self.a.a3):
            die("phase B needs the A3 decision file (--a3 a3_3b.json), fixed before this run")
        a3 = json.load(open(self.a.a3))
        origins = self.origins if a3.get("origins", "all") == "all" else [o for o in self.origins if o in a3["origins"]]
        if not origins or (a3.get("origins", "all") != "all" and len(origins) != len(a3["origins"])):
            die("a3_3b.json origins do not match the demo origins")
        if "tau_s" in a3:
            # A3: tau by the same §7.1 formula, over the selected demo origins only (their phase-A runs, unchanged)
            solved = [tau_reg["origins"][o]["wall_s"] for o in origins
                      if tau_reg["origins"][o]["outcome"] == "solved" and tau_reg["origins"][o]["verified"]]
            if not solved:
                die("none of the A3 origins was solved in phase A")
            t_max = max(solved)
            tau_a3 = max(int(-(-100 * t_max // 1)), 3600)
            if tau_a3 != int(a3["tau_s"]):
                die("a3_3b.json tau_s %s differs from the formula over its origins (%d)" % (a3["tau_s"], tau_a3))
            tau = tau_a3
            obj = {"rule": "A3: tau = max(100 * T_orig_max, 3600 s) over the A3 demo origins (PREREG_3.2b §15)",
                   "origins": origins, "T_orig_max_s": t_max, "tau_s": tau,
                   "tau_3b.json_sha256": ic.sha256_file(tp), "tau_registered_rule_s": tau_reg["tau_s"],
                   "a3_3b.json_sha256": ic.sha256_file(self.a.a3)}
            ta = os.path.join(self.out, "tau_3b_A3.json")
            if os.path.exists(ta):
                old = json.load(open(ta))
                if old != obj:
                    die("tau_3b_A3.json exists with different content")
            else:
                sha = wjson(ta, obj)
                open(ta + ".sha256", "w").write("%s  tau_3b_A3.json\n" % sha)
            print("A3: tau = %d s over %s (registered-rule tau was %d s)" % (tau, ", ".join(origins), tau_reg["tau_s"]))
        cap = min(int(a3["cap_s"]), tau)
        fp = os.path.join(self.out, "a3_used.json")
        used = {"a3": a3, "a3_sha256": ic.sha256_file(self.a.a3), "cap_used_s": cap, "tau_s": tau, "origins": origins}
        if os.path.exists(fp) and json.load(open(fp)) != used:
            die("this output folder was started with a different A3 decision (a3_used.json)")
        wjson(fp, used)
        jobs = [{"origin": o, "scenario": s, "priority": p, "cap": cap} for p, s in SCENARIOS for o in origins]
        print("phase B: cap %d s (tau %d s), %d origins x %d scenarios; worst case %.1f h" % (
            cap, tau, len(origins), len(SCENARIOS), len(jobs) * (ic.grace(cap) + 60) / len(CPUS) / 3600))
        self.run_jobs(jobs)
        rows = self.rows(jobs)
        if len(rows) != len(jobs):
            die("phase B incomplete")
        sha_rows = self.write_tsv("calib_B_runs.tsv", rows)
        orig = json.load(open(tp))["origins"]
        per = {}
        for p, s in [("P0", "ORIG")] + SCENARIOS:
            if s == "ORIG":
                rr = [{"outcome": v["outcome"], "wall_s": v["wall_s"], "verified": v["verified"]} for o, v in orig.items() if o in origins]
                capx = CAP_A
            else:
                rr = [r for r in rows if r["scenario"] == s]; capx = cap
            eff, n_solved, n_cens, other = [], 0, 0, {}
            for r in rr:
                if r["outcome"] == "solved" and r.get("verified"):
                    eff.append(min(r["wall_s"], tau)); n_solved += 1
                elif r["outcome"] == "timeout":
                    eff.append(float(tau)); n_cens += 1        # A3: not solved within the cap -> counted as tau
                else:
                    eff.append(min(r.get("wall_s") or 0.0, tau)); other[r["outcome"]] = other.get(r["outcome"], 0) + 1
            per[s] = {"priority": p, "n": len(rr), "n_solved": n_solved, "n_not_solved_within_cap": n_cens, "other_outcomes": other,
                      "cap_s": capx, "fraction_not_solved_within_cap": round(n_cens / len(rr), 4) if rr else None,
                      "median_effort_s_budget": statistics.median(eff) if eff else None,
                      "median_wall_s_as_run": statistics.median([r.get("wall_s") or 0.0 for r in rr]) if rr else None}
        obj = {"note": "Budget estimate only; these numbers enter no analysis (PREREG §7.2).",
               "rule": "median of min(T, tau) per scenario; a run not solved within the calibration cap counts as tau (A3)",
               "tau_s": tau, "cap_used_s": cap, "a3": used, "origins": origins, "scenarios": per,
               "calib_B_runs.tsv_sha256": sha_rows, "env": self.envinfo, "date": time.strftime("%Y-%m-%dT%H:%M:%S%z")}
        sha = wjson(os.path.join(self.out, "calib_3b.json"), obj)
        open(os.path.join(self.out, "calib_3b.json.sha256"), "w").write("%s  calib_3b.json\n" % sha)
        print("\n== PHASE B DONE ==  calib_3b.json sha256 %s" % sha)
        print("%-10s %-3s %2s %6s %7s %12s" % ("scenario", "P", "n", "solved", "capped", "median(budget)"))
        for s, v in per.items():
            print("%-10s %-3s %2d %6d %7d %12.1f" % (s, v["priority"], v["n"], v["n_solved"], v["n_not_solved_within_cap"], v["median_effort_s_budget"]))

    def status(self):
        for nm, jobs in (("A", self.jobs_a()),):
            print("phase %s: %d/%d done" % (nm, len(self.rows(jobs)), len(jobs)))
        n = len([d for d in os.listdir(self.runs) if not d.endswith("__ORIG") and os.path.exists(os.path.join(self.runs, d, ".done"))])
        print("phase B: %d runs done" % n)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("phase", choices=["phase-a", "phase-b", "status"])
    ap.add_argument("--demo", required=True); ap.add_argument("--out", required=True); ap.add_argument("--a3")
    a = ap.parse_args()
    c = Calib(a)
    c.guards(); c.setup()
    if a.phase == "status":
        return c.status()
    c.secrets()
    c.phase_a() if a.phase == "phase-a" else c.phase_b()


if __name__ == "__main__":
    main()
