#!/usr/bin/env python3
"""run_3b.py — the KLEE measurement of PREREG_3.2b §8, with amendments A1 (tools, command), A2 (files from release 1.0.0)
and A3 (O1 origins, tau = 3600 s). Standard library only (+ the `zstd` program or Python 3.14 compression.zstd).

  prepare   extract the selected files from the release asset, verify sha256 against selection_3b.json (= MANIFEST),
            draw the secrets (random.Random(20261103), §5) and the run order (random.Random(20261104), §8); freeze them
  run       all (sample, rep) runs in that order, J = 2 pinned to cores 0 and 1, resumable; writes results_3b.tsv at the end
            --reps 1 (A5): only the jobs of these reps, in the same frozen order; the others are left undone
  finalize  (A5) results_3b.tsv from every completed run, results_3b_R1.tsv (rep 1 only) and coverage_3b.json
  status    progress (per rep)
The screen shows progress and tool problems only, not outcomes (the results are opened only after the analysis
script is frozen, §9).
"""
import argparse, fcntl, hashlib, io, json, os, queue, random, re, shutil, subprocess, sys, tarfile, threading, time

HERE = os.path.dirname(os.path.abspath(__file__))
PKG = os.path.dirname(HERE)
sys.path.insert(0, HERE)
import install_checks_3b as ic   # noqa: E402  frozen helpers (classify, Env, grace, sh, sha256_file, BASE_FLAGS, HOST_GCC)

SCRIPT_VERSION = "run_3b v2 (2026-11-15, A5: --reps, finalize)"
FROZEN = {"harness_3b.c": "7108ca6d946fbf6738055ba31dad1c26a35af7bf50e21fa0c6dd1468ecfa90ec",
          "tools/inner_3b.py": "c4993a480be48a064dcaf750a43d0fba0023e798715e2deb83677050f91eb2f4",
          "tools/install_checks_3b.py": "509101acb1b36912234bb661167c1c7aa146322fe25802085bb1f75beeaf5638",
          "ref/selection_3b.json": "3f3713c59e9e778e5405d5624d48fb602d6fbdbc96451d7e36f26a24f39f4fb3",
          "ref/plan_3b.json": "60e359fe57d46ca601624d4a4a4c2257fa1051301e554b99aea2e8bdb6cc2d54",
          "ref/tau_3b_A3.json": "f670750b2b39270902e84e90e95877b9414ca9690ae89d47d7d481ba88656a46"}
ASSET_SHA = "2890adff43c73c8d09c0c4ed232e517975c57e156ba2f114fbcabd821fbc4ab3"
EXTRA_FLAGS = ["-D__malloc__(...)=__malloc__"]                      # A1.2
KLEE_OPTS = ["--max-memory=2000", "--exit-on-error-type=Assert", "--external-calls=concrete",
             "--dump-states-on-halt=false"]                          # A1.4
CPUS = [0, 1]                                                        # A1.6, J = 2
SEED_SECRET, SEED_ORDER = 20261103, 20261104                         # §5, §8
COLS = ["source_id", "scenario", "rep", "seed", "outcome", "wall_s", "instructions", "queries", "max_rss_kb", "x_found",
        "verified", "klee_cmd_sha", "note",                                                  # §8 columns, in order
        "origin", "cell", "sample_id", "file_sha256", "queries_incl_cache", "memory_kills", "query_timeouts",
        "swap_out_pages", "cpu", "order_index", "cpu_s"]                                     # extra (A1.6, A1.7)
PROBLEMS = ("tool_error", "solved_unverified", "interrupted")


def die(msg):
    print("STOP: " + msg, file=sys.stderr); sys.exit(1)


def wjson(path, obj):
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(obj, f, indent=1, sort_keys=True)
    os.replace(tmp, path)
    return ic.sha256_file(path)


def freeze(path, obj):
    """write once; afterwards the file must not change"""
    if os.path.exists(path):
        return ic.sha256_file(path)
    sha = wjson(path, obj)
    open(path + ".sha256", "w").write("%s  %s\n" % (sha, os.path.basename(path)))
    return sha


def swap_out():
    m = re.search(r"^pswpout (\d+)", ic.read("/proc/vmstat"), re.M)
    return int(m.group(1)) if m else None


def open_zst_stream(path):
    """(tarfile stream, closer). Python 3.14 compression.zstd if present, else the zstd program."""
    try:
        return tarfile.open(path, "r|zst"), (lambda: None)
    except Exception:  # noqa
        pass
    if not shutil.which("zstd"):
        die("cannot read .tar.zst: install zstd (sudo apt install zstd) or use Python 3.14")
    p = subprocess.Popen(["zstd", "-dc", path], stdout=subprocess.PIPE)
    return tarfile.open(fileobj=p.stdout, mode="r|"), (lambda: (p.stdout.close(), p.wait()))


class Run:
    def __init__(self, a):
        self.a = a
        self.out = os.path.abspath(a.out)
        self.files = os.path.join(self.out, "files"); self.work = os.path.join(self.out, "work")
        self.runs = os.path.join(self.out, "runs")
        for d in (self.files, self.work, self.runs):
            os.makedirs(d, exist_ok=True)
        self.env = ic.Env("native", None, self.out, PKG)
        self.lock = threading.Lock()
        self.sel = json.load(open(os.path.join(PKG, "ref", "selection_3b.json")))
        self.plan = json.load(open(os.path.join(PKG, "ref", "plan_3b.json")))
        self.tau = json.load(open(os.path.join(PKG, "ref", "tau_3b_A3.json")))["tau_s"]
        self.orig = {o["origin"]: o for o in self.sel["origins"]}

    # ------------------------------------------------------------------ guards, tools
    def guards(self):
        for rel, h in FROZEN.items():
            got = ic.sha256_file(os.path.join(PKG, rel))
            if got != h:
                die("%s differs from the frozen file (%s…)" % (rel, got[:16]))
        if self.tau != 3600 or self.plan["tau_s"] != self.tau:
            die("tau mismatch between plan and tau_3b_A3.json")
        self.lockf = open(os.path.join(os.path.expanduser("~"), ".run_3b.lock"), "w")
        try:
            fcntl.flock(self.lockf, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            die("another run_3b.py is running")
        for name in ("klee", "tigress"):
            rc, txt = ic.sh(["pgrep", "-x", name])
            if rc == 0 and txt.strip():
                die("a %s process is already running (PIDs %s)" % (name, " ".join(txt.split())))
        st = os.statvfs(self.out)
        if st.f_bavail * st.f_frsize < 8 * 1024 ** 3:
            die("less than 8 GB free on the disk of %s" % self.out)

    def tools(self):
        p = self.env.run_json(["probe"], os.path.join(self.work, "probe.json"), timeout=600)
        self.t = {k: p.get(k) for k in ("klee", "clang", "llvm_link", "klee_include")}
        for k, v in self.t.items():
            if not v:
                die("tool not found: %s (is ~/klee-3.3/bin on PATH?)" % k)
        self.envinfo = {"script": SCRIPT_VERSION, "run_3b.py": ic.sha256_file(os.path.abspath(__file__)),
                        "klee_version_text": p.get("klee_version_text"), "tools": self.t,
                        "clang_version": ic.first_line(p.get("clang_version_text", "")),
                        "host_gcc": "%s: %s" % (ic.HOST_GCC, ic.first_line(ic.sh([ic.HOST_GCC, "--version"])[1])),
                        "uname": " ".join(os.uname()), "nproc": os.cpu_count(), "python": sys.version.split()[0],
                        "meminfo": dict(re.findall(r"^(MemTotal|SwapTotal):\s+(.*)$", ic.read("/proc/meminfo"), re.M)),
                        "klee_opts": KLEE_OPTS, "flags": ic.BASE_FLAGS + EXTRA_FLAGS, "tau_s": self.tau,
                        "frozen_sha256": FROZEN}
        if not ic.HOST_GCC.endswith("gcc-15"):
            die("gcc-15 not found (A1.8: y* and verification use gcc-15)")

    # ------------------------------------------------------------------ prepare
    def prepare(self):
        asset = os.path.abspath(self.a.release)
        if not os.path.exists(asset):
            die("release asset not found: %s" % asset)
        print("checking the release asset sha256 …", flush=True)
        if ic.sha256_file(asset) != ASSET_SHA:
            die("release asset sha256 differs from %s…" % ASSET_SHA[:16])
        want = {s["file"]: s["sha256"] for s in self.sel["samples"]}
        missing = [f for f, h in want.items()
                   if not (os.path.exists(os.path.join(self.files, f)) and ic.sha256_file(os.path.join(self.files, f)) == h)]
        if missing:
            print("extracting %d files from the release asset …" % len(missing), flush=True)
            need = set(missing) | {"MANIFEST.sha256"}
            tf, close = open_zst_stream(asset)
            got = 0
            for m in tf:
                parts = m.name.split("/", 1)
                if len(parts) != 2 or parts[1] not in need or not m.isfile():
                    continue
                dst = os.path.join(self.files, parts[1])
                os.makedirs(os.path.dirname(dst), exist_ok=True)
                with tf.extractfile(m) as src, open(dst + ".tmp", "wb") as f:
                    shutil.copyfileobj(src, f)
                os.replace(dst + ".tmp", dst); got += 1
            tf.close(); close()
            print("extracted %d files" % got, flush=True)
        if ic.sha256_file(os.path.join(self.files, "MANIFEST.sha256")) != self.sel["inputs"]["MANIFEST.sha256"]:
            die("MANIFEST.sha256 of the asset differs from the one used for selection_3b.json")
        bad = [f for f, h in want.items() if ic.sha256_file(os.path.join(self.files, f)) != h]
        if bad:
            die("%d files differ from MANIFEST (first: %s)" % (len(bad), bad[0]))
        print("A2.2 start condition: %d/%d files = MANIFEST" % (len(want), len(want)), flush=True)
        self.secrets()
        self.order()
        wjson(os.path.join(self.out, "env_3b.json"), self.envinfo)
        open(os.path.join(self.out, ".prepared"), "w").write(time.strftime("%Y-%m-%dT%H:%M:%S%z") + "\n")
        print("PREPARE DONE: %d origins, %d samples, %d runs" % (len(self.orig), len(self.sel["samples"]), len(self.jobs)))

    def gcc_bin(self, o):
        out = os.path.join(self.work, "gcc", o)
        os.makedirs(os.path.dirname(out), exist_ok=True)
        if not os.path.exists(out):
            rc, txt = ic.sh([ic.HOST_GCC, "-O0", "-w", "-o", out, os.path.join(self.files, self.orig[o]["gen_c"])], timeout=300)
            if rc != 0:
                die("gcc-15 failed on the original of %s: %s" % (o, txt[-200:]))
        return out

    def secrets(self):
        p = os.path.join(self.out, "secrets_3b.json")
        if os.path.exists(p):
            self.sec = json.load(open(p)); return
        rng = random.Random(SEED_SECRET)
        sec = {}
        for o in sorted(self.orig, key=lambda x: self.orig[x]["source_id"]):          # §5 step 1
            g = self.gcc_bin(o); draws = []
            for _ in range(10):                                                         # §5 step 4
                x = rng.getrandbits(64)
                r1, y1 = ic.sh([g, str(x)], timeout=10); r2, y2 = ic.sh([g, str(x)], timeout=10)
                draws.append([x, r1, y1.strip()[:40], r2, y2.strip()[:40]])
                if r1 == 0 and r2 == 0 and y1 == y2 and y1.strip().isdigit():
                    sec[o] = {"source_id": self.orig[o]["source_id"], "x": x, "y": int(y1), "n_draws": len(draws), "draws": draws}
                    break
            else:
                sec[o] = {"source_id": self.orig[o]["source_id"], "x": None, "y": None, "n_draws": 10, "draws": draws,
                          "note": "no stable y* after 10 draws: all samples of this origin -> tool_error"}
        freeze(p, {"seed": SEED_SECRET, "rule": "PREREG_3.2b §5 (gcc-15 -O0 per A1.8)", "gcc": self.envinfo["host_gcc"],
                   "origins": sec})
        self.sec = json.load(open(p))

    def order(self):
        p = os.path.join(self.out, "run_order_3b.json")
        if not os.path.exists(p):
            sc_rank = {s: i for i, s in enumerate(self.plan["scenarios"])}
            jobs = [{"origin": s["origin"], "scenario": s["scenario"], "rep": r, "file": s["file"], "sha256": s["sha256"],
                     "sample_id": s["sample_id"]}
                    for s in self.sel["samples"] for r in self.plan["seeds"]]
            jobs.sort(key=lambda j: (self.orig[j["origin"]]["source_id"], sc_rank[j["scenario"]], j["rep"]))
            random.Random(SEED_ORDER).shuffle(jobs)                                     # §8 run order
            for i, j in enumerate(jobs):
                j["order_index"] = i
            freeze(p, {"seed": SEED_ORDER, "rule": "PREREG_3.2b §8: random order over all (sample, rep)", "jobs": jobs})
        self.jobs = json.load(open(p))["jobs"]

    # ------------------------------------------------------------------ one run
    def build(self, o, sc, path):
        d = os.path.join(self.work, "bc", o); os.makedirs(d, exist_ok=True)
        hb, sb, lb = os.path.join(d, "harness.bc"), os.path.join(d, sc + ".bc"), os.path.join(d, sc + ".linked.bc")
        flags = ic.BASE_FLAGS + EXTRA_FLAGS
        with self.lock:
            if not os.path.exists(hb):
                rc, txt = ic.sh([self.t["clang"]] + flags + ["-I", self.t["klee_include"],
                                 "-DTARGET=%dUL" % self.sec["origins"][o]["y"], "-o", hb + ".tmp", ic.HARNESS], timeout=300)
                if rc != 0:
                    return None, "harness compile failed: " + txt[-300:]
                os.replace(hb + ".tmp", hb)
        done = lb + ".ok"
        if os.path.exists(done) and os.path.exists(lb):
            return lb, None
        rc, txt = ic.sh([self.t["clang"]] + flags + ["-o", sb, path], timeout=900)
        if rc != 0:
            return None, "compile failed: " + " | ".join(sorted(set(re.findall(r"error: ([^\n]*)", txt)))[:3])
        rc, txt = ic.sh([self.t["llvm_link"], sb, hb, "-o", lb], timeout=300)
        if rc != 0:
            return None, "link failed: " + txt[-300:]
        open(done, "w").close()
        return lb, None

    def name(self, j):
        return "%s__%s__r%d" % (j["origin"], j["scenario"], j["rep"])

    def one(self, j, cpu):
        o, sc, rep = j["origin"], j["scenario"], j["rep"]
        rd = os.path.join(self.runs, self.name(j))
        row = {"source_id": self.orig[o]["source_id"], "scenario": sc, "rep": rep, "seed": rep, "origin": o,
               "cell": self.orig[o]["cell"], "sample_id": j["sample_id"] or "", "cpu": cpu, "order_index": j["order_index"],
               "note": ""}
        if os.path.exists(rd):
            shutil.rmtree(rd)                                  # an unfinished run is repeated from scratch (§8)
        os.makedirs(rd)
        path = os.path.join(self.files, j["file"])
        fsha = ic.sha256_file(path)
        row["file_sha256"] = "MANIFEST_OK" if fsha == j["sha256"] else "MANIFEST_MISMATCH"      # A2.2
        if fsha != j["sha256"]:
            row.update(outcome="tool_error", note="file differs from MANIFEST")
        elif self.sec["origins"][o]["y"] is None:
            row.update(outcome="tool_error", note="no stable y* (§5)")
        else:
            lb, err = self.build(o, sc, path)
            if err:
                row.update(outcome="tool_error", note=err)
            else:
                kd = os.path.join(rd, "klee-out")
                cmd = [self.t["klee"], "--output-dir=%s" % kd, "--max-time=%ds" % self.tau] + KLEE_OPTS + \
                      ["--rng-initial-seed=%d" % rep, lb, "0"]
                generic = " ".join(cmd).replace(kd, "OUT").replace(lb, "linked.bc").replace("--rng-initial-seed=%d" % rep,
                                                                                            "--rng-initial-seed=<rep>")
                row["klee_cmd_sha"] = hashlib.sha256(generic.encode()).hexdigest()[:16]
                hard = ic.grace(self.tau); sw0 = swap_out(); log = os.path.join(rd, "klee.log")
                try:
                    run = self.env.run_json(["klee-run", "--log", log, "--hard-limit", str(hard), "--cpu", str(cpu), "--", *cmd],
                                            os.path.join(rd, "run.json"), timeout=int(hard + 300))
                except Exception as e:  # noqa
                    run = None
                    row.update(outcome="tool_error", note="runner failed: %s" % str(e)[-200:])
                if run:
                    run["log_ctrl_c"] = "KLEE: ctrl-c detected" in ic.read(log)
                    c = ic.classify(kd, run); sw1 = swap_out()
                    row.update(outcome=c["outcome"], wall_s=run["wall_s"], instructions=c.get("rs_Instructions"),
                               queries=c.get("rs_SolverQueries"), queries_incl_cache=c.get("rs_Queries"),
                               max_rss_kb=run["max_rss_kb"], x_found=c.get("x_found"), memory_kills=c["memory_kills"],
                               query_timeouts=c["query_timeouts"],
                               swap_out_pages=(sw1 - sw0) if sw0 is not None and sw1 is not None else "",
                               cpu_s=round((run.get("utime_s") or 0) + (run.get("stime_s") or 0), 3))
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
                        x = c.get("x_found"); y = self.sec["origins"][o]["y"]
                        r, out = ic.sh([self.gcc_bin(o), str(x)], timeout=10) if x is not None else (1, "")
                        row["verified"] = bool(r == 0 and out.strip() == str(y))
                        if not row["verified"]:
                            row["outcome"] = "solved_unverified"                    # §5
                            notes.append("original(x) printed %r" % out.strip()[:30])
                    row["note"] = ";".join(notes)
                    wjson(os.path.join(rd, "classify.json"), {k: v for k, v in c.items() if k != "run_stats_columns"})
        if row["outcome"] == "interrupted":
            return row
        wjson(os.path.join(rd, "row.json"), row)
        open(os.path.join(rd, ".done"), "w").close()
        return row

    # ------------------------------------------------------------------ run all
    def is_done(self, j):
        return os.path.exists(os.path.join(self.runs, self.name(j), ".done"))

    def run_all(self, reps=None):
        if not os.path.exists(os.path.join(self.out, ".prepared")):
            die("run `prepare` first")
        self.sec = json.load(open(os.path.join(self.out, "secrets_3b.json")))
        self.jobs = json.load(open(os.path.join(self.out, "run_order_3b.json")))["jobs"]
        scope = [j for j in self.jobs if reps is None or j["rep"] in reps]          # A5: same order, subset of reps
        todo = [j for j in scope if not self.is_done(j)]
        total = len(scope); done0 = total - len(todo)
        if reps is not None:
            print("A5: only reps %s (%d of %d jobs)" % (sorted(reps), len(scope), len(self.jobs)), flush=True)
        print("%s: %d runs, %d done, %d to run; J = %d; tau = %d s" % (SCRIPT_VERSION, total, done0, len(todo), len(CPUS), self.tau),
              flush=True)
        q = queue.Queue()
        for j in todo:
            q.put(j)
        stop = threading.Event(); t0 = time.time(); cnt = {"done": 0, "problems": 0}

        def worker(cpu):
            while not stop.is_set():
                try:
                    j = q.get_nowait()
                except queue.Empty:
                    return
                row = self.one(j, cpu)
                with self.lock:
                    cnt["done"] += 1
                    prob = row["outcome"] in PROBLEMS or "HARNESS" in row.get("note", "") or "oom" in row.get("note", "")
                    cnt["problems"] += prob
                    el = time.time() - t0
                    eta = el / cnt["done"] * (len(todo) - cnt["done"])
                    msg = "[%s] %5d/%d  elapsed %5.1f h  eta %5.1f h  problems %d" % (
                        time.strftime("%H:%M:%S"), done0 + cnt["done"], total, el / 3600, eta / 3600, cnt["problems"])
                    if prob:
                        msg += "  <- %s %s %s" % (self.name(j), row["outcome"], row.get("note", "")[:80])
                    print(msg, flush=True)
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
        if reps is not None:
            print("\n== RUN DONE (reps %s) == %d/%d; now run: finalize" % (sorted(reps), total, total), flush=True)
            return
        rows = [json.load(open(os.path.join(self.runs, self.name(j), "row.json"))) for j in self.jobs]
        p = os.path.join(self.out, "results_3b.tsv")
        with open(p, "w") as f:
            f.write("\t".join(COLS) + "\n")
            for r in rows:
                f.write("\t".join("" if r.get(c) is None else str(r.get(c)) for c in COLS) + "\n")
        sha = ic.sha256_file(p)
        open(p + ".sha256", "w").write("%s  results_3b.tsv\n" % sha)
        print("\n== RUN DONE == %d rows; results_3b.tsv sha256 %s" % (len(rows), sha), flush=True)

    def status(self):
        p = os.path.join(self.out, "run_order_3b.json")
        if not os.path.exists(p):
            print("not prepared"); return
        jobs = json.load(open(p))["jobs"]
        n = sum(self.is_done(j) for j in jobs)
        print("%d/%d runs done" % (n, len(jobs)))
        for rep in sorted({j["rep"] for j in jobs}):
            jr = [j for j in jobs if j["rep"] == rep]
            print("  rep %d: %d/%d done" % (rep, sum(self.is_done(j) for j in jr), len(jr)))

    def finalize(self):
        """A5: results from every completed run; rep-1 file for the primary analysis (R = 1, PREREG §6 fallback)"""
        self.jobs = json.load(open(os.path.join(self.out, "run_order_3b.json")))["jobs"]
        done = [j for j in self.jobs if self.is_done(j)]
        rows = [json.load(open(os.path.join(self.runs, self.name(j), "row.json"))) for j in done]
        by_sample = {}
        for j in done:
            by_sample.setdefault((j["origin"], j["scenario"]), set()).add(j["rep"])
        samples = {(s["origin"], s["scenario"]) for s in self.sel["samples"]}
        missing_r1 = sorted("%s__%s" % k for k in samples if 1 not in by_sample.get(k, set()))
        out = {}
        for name, rr in (("results_3b.tsv", rows), ("results_3b_R1.tsv", [r for r in rows if int(r["rep"]) == 1])):
            p = os.path.join(self.out, name)
            with open(p, "w") as f:
                f.write("\t".join(COLS) + "\n")
                for r in rr:
                    f.write("\t".join("" if r.get(c) is None else str(r.get(c)) for c in COLS) + "\n")
            sha = ic.sha256_file(p)
            open(p + ".sha256", "w").write("%s  %s\n" % (sha, name))
            out[name] = {"rows": len(rr), "sha256": sha}
        cov = {"script": SCRIPT_VERSION, "date": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "jobs_total": len(self.jobs),
               "jobs_done": len(done), "done_per_rep": {str(r): sum(1 for j in done if j["rep"] == r) for r in (1, 2, 3)},
               "samples": len(samples), "samples_with_rep1": len(samples) - len(missing_r1),
               "samples_with_all_3_reps": sum(1 for k in samples if by_sample.get(k, set()) >= {1, 2, 3}),
               "samples_reps_histogram": {str(n): sum(1 for k in samples if len(by_sample.get(k, set())) == n) for n in range(4)},
               "missing_rep1": missing_r1, "files": out}
        wjson(os.path.join(self.out, "coverage_3b.json"), cov)
        print(json.dumps({k: v for k, v in cov.items() if k != "missing_rep1"}, indent=1))
        if missing_r1:
            print("WARNING: %d samples have no rep-1 run; run `run --reps 1` again" % len(missing_r1))
        else:
            print("\n== FINALIZE DONE ==  every sample has its rep-1 run")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("phase", choices=["prepare", "run", "status", "finalize"])
    ap.add_argument("--reps", help="A5: comma list of reps to run, e.g. 1")
    ap.add_argument("--release", default="/mnt/hgfs/data_shaerd/release/dobf-outputs-synthetic-1.0.0.tar.zst")
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    r = Run(a)
    if a.phase == "status":
        return r.status()
    if a.phase == "finalize":
        return r.finalize()
    r.guards(); r.tools()
    if a.phase == "prepare":
        r.prepare()
    else:
        r.run_all({int(x) for x in a.reps.split(",")} if a.reps else None)


if __name__ == "__main__":
    main()
