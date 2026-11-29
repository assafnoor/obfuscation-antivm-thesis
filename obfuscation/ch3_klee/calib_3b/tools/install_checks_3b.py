#!/usr/bin/env python3
"""install_checks_3b.py — KLEE installation checks I1–I7 for PREREG_3.2b §11.

Runs on the host (Kali). KLEE itself runs either natively (--mode native) or inside a Docker
image (--mode docker); in both cases every compile/KLEE run goes through tools/inner_3b.py
executed inside the KLEE environment, so timing and rusage are measured next to KLEE.

Nothing is installed or modified on the system. All outputs go to --out.
Standard library only (Python >= 3.8).

Usage (see README):
  python3 -I tools/install_checks_3b.py --mode host-only --out OUT
  python3 -I tools/install_checks_3b.py --mode native --demo samples_demo.tgz --out OUT
  python3 -I tools/install_checks_3b.py --mode docker --image klee/klee:3.3 --demo samples_demo.tgz --out OUT
"""
import argparse
import datetime
import fcntl
import hashlib
import json
import os
import platform
import random
import re
import shutil
import struct
import subprocess
import sys
import tarfile
import threading
import time

PKG = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
INNER = os.path.join(PKG, "tools", "inner_3b.py")
HARNESS = os.path.join(PKG, "harness_3b.c")
TOYS = os.path.join(PKG, "toys")
SCRIPT_VERSION = "install_3b v3.1 (2026-11-10)"

# ------------------------------------------------------------------ fixed parameters (set before any run)
# PREREG_3.2b §8: compilation flags for sample and harness.
BASE_FLAGS = ["-emit-llvm", "-c", "-g", "-O0", "-Xclang", "-disable-O0-optnone"]
# I3 flag ladder, tried in this fixed order; the first rung under which ALL 222 files compile is
# selected. Rung 1 neutralises GCC's two-argument malloc attribute (malloc(deallocator, idx)),
# which Clang rejects; it only touches attributes on libc declarations, not code.
FLAG_LADDER = [
    {"rung": 0, "extra": [], "why": "PREREG_3.2b §8 flags as written"},
    {"rung": 1, "extra": ["-D__malloc__(...)=__malloc__"],
     "why": "GCC-only __malloc__(dealloc,idx) attribute in libc declarations -> plain __malloc__"},
]
# KLEE options common to all runs here (PREREG_3.2b §3, §8).
KLEE_COMMON = ["--max-memory=3000", "--exit-on-error-type=Assert"]
# Seeds for install checks only. Deliberately NOT 20261102/20261103/20261104/2026 (PREREG seeds).
SEED_I4_SECRET = "install_3b_I4"
SEED_I3B_INPUTS = "install_3b_I3b"
# Time caps (seconds) for install checks. None of these is tau.
CAP_I4 = 1800
CAP_I4B = 900
CAP_I5C = 60          # PREREG I5(c)
CAP_I5D = 30          # extra: solver-bound toy, max-time overshoot
CAP_I6 = 900
CAP_I7 = 120
I7_SAFETY_MB = int(os.environ.get("I7_SAFETY_MB", "400"))   # I7 stops the klee runs below this MemAvailable
# gcc used for y* = f(x*) and for verifying KLEE's inputs (PREREG_3.2b §5: "gcc -O0, as in the
# validity filter"). The chapter-2 validity filter ran with gcc 15.2, so gcc-15 is preferred when a
# system upgrade has made a newer gcc the default; override with HOST_GCC=...
HOST_GCC = os.environ.get("HOST_GCC") or ("gcc-15" if shutil.which("gcc-15") else "gcc")
GRACE_MIN = 60        # external enforcement: SIGINT at max_time + max(60 s, 10 %)


def grace(t):
    return t + max(GRACE_MIN, 0.1 * t)


# ------------------------------------------------------------------ small utilities

def now():
    return datetime.datetime.now().astimezone().isoformat(timespec="seconds")


def sha256_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def sh(cmd, timeout=120, cwd=None):
    try:
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout, cwd=cwd)
        return p.returncode, p.stdout.decode("utf-8", "replace")
    except FileNotFoundError as e:
        return 127, "not found: %s" % e
    except subprocess.TimeoutExpired:
        return 124, "timeout after %ss" % timeout


def first_line(t):
    for l in (t or "").splitlines():
        if l.strip():
            return l.strip()
    return ""


class Report:
    """Collects human-readable lines (install_3b.txt) and structured data (install_3b.json)."""

    def __init__(self, out):
        self.out = out
        self.lines = []
        self.data = {"script": SCRIPT_VERSION, "started": now(), "checks": {}}
        self.status = {}

    def h(self, title):
        self.lines += ["", "=" * 78, title, "=" * 78]
        print("\n== " + title, flush=True)

    def kv(self, k, v):
        s = "%s = %s" % (k, v)
        self.lines.append(s)
        print("   " + s, flush=True)

    def note(self, s):
        self.lines.append("   " + s)
        print("   " + s, flush=True)

    def set_status(self, check, st, why=""):
        self.status[check] = (st, why)
        self.kv("STATUS[%s]" % check, st + ((" — " + why) if why else ""))

    def save(self):
        self.data["finished"] = now()
        self.data["status"] = {k: {"status": v[0], "why": v[1]} for k, v in self.status.items()}
        with open(os.path.join(self.out, "install_3b.json"), "w") as f:
            json.dump(self.data, f, indent=1, sort_keys=True, default=str)
        summ = ["", "=" * 78, "SUMMARY", "=" * 78]
        for k in sorted(self.status):
            summ.append("%-4s %-6s %s" % (k, self.status[k][0], self.status[k][1]))
        txt = "\n".join(["install_3b.txt — KLEE installation checks I1–I7 (PREREG_3.2b §11)",
                         "script: " + SCRIPT_VERSION, "started: " + self.data["started"],
                         "finished: " + self.data["finished"]] + summ + self.lines + summ) + "\n"
        p = os.path.join(self.out, "install_3b.txt")
        with open(p, "w") as f:
            f.write(txt)
        d = sha256_file(p)
        with open(os.path.join(self.out, "install_3b.sha256"), "w") as f:
            f.write("%s  install_3b.txt\n" % d)
        return d


# ------------------------------------------------------------------ execution environment

class Env:
    """Runs inner_3b.py natively or inside the Docker image. All paths are absolute and identical
    inside and outside the container (bind mounts at the same path)."""

    def __init__(self, mode, image, out, pkg):
        self.mode, self.image, self.out, self.pkg = mode, image, out, pkg
        self.py = "python3"
        self.ro_mounts = []
        self.tools = {}

    def wrap(self, argv, cpus=None):
        if self.mode == "native":
            return argv
        uid, gid = os.getuid(), os.getgid()
        tmp = os.path.join(self.out, "work", "tmp")   # writable for the mapped uid (clang temp files)
        os.makedirs(tmp, exist_ok=True)
        d = [os.environ.get("DOCKER", "docker"), "run", "--rm", "-u", "%d:%d" % (uid, gid),
             "-e", "HOME=%s" % tmp, "-e", "TMPDIR=%s" % tmp,
             "--ulimit", "stack=-1:-1", "--network", "none",
             "-v", "%s:%s:ro" % (self.pkg, self.pkg), "-v", "%s:%s" % (self.out, self.out), "-w", self.out]
        for m in self.ro_mounts:
            d += ["-v", "%s:%s:ro" % (m, m)]
        for k in ("KLEE_BIN", "CLANG", "LLVM_LINK", "LLVM_NM", "KLEE_INCLUDE"):
            if os.environ.get(k):
                d += ["-e", "%s=%s" % (k, os.environ[k])]
        return d + [self.image] + argv

    def inner(self, args, timeout):
        argv = self.wrap([self.py, INNER] + args)
        return sh(argv, timeout=timeout)

    def run_json(self, args, out_json, timeout):
        if os.path.exists(out_json):
            os.remove(out_json)
        rc, txt = self.inner([args[0], "--out", out_json] + args[1:], timeout)
        if not os.path.exists(out_json):
            raise RuntimeError("inner_3b %s failed (rc=%s): %s" % (args[0], rc, txt[-3000:]))
        with open(out_json) as f:
            return json.load(f)


# ------------------------------------------------------------------ KLEE output classification

def read(p):
    try:
        with open(p, "r", errors="replace") as f:
            return f.read()
    except OSError:
        return ""


def dmesg_since(text, t0):
    """OOM-related kernel log lines whose [seconds-since-boot] stamp is >= t0 (last 6)."""
    out = []
    for l in text.splitlines():
        m = re.match(r"\[\s*(\d+\.\d+)\]", l)
        if m and float(m.group(1)) >= t0 and re.search(r"oom|Killed process", l, re.I):
            out.append(l)
    return out[-6:]


def parse_ktest(path):
    """Minimal .ktest reader (format of KLEE's lib/Basic/KTest.cpp): returns {name: bytes}."""
    with open(path, "rb") as f:
        b = f.read()
    if b[:5] not in (b"KTEST", b"BOUT\n"):
        raise ValueError("bad ktest magic")
    i = 5
    u32 = lambda: struct.unpack(">I", b[i:i + 4])[0]
    ver = u32(); i += 4
    nargs = u32(); i += 4
    for _ in range(nargs):
        n = u32(); i += 4 + n
    if ver >= 2:
        i += 8
    nobj = u32(); i += 4
    objs = {}
    for _ in range(nobj):
        n = u32(); i += 4
        name = b[i:i + n].decode(); i += n
        sz = u32(); i += 4
        objs[name] = b[i:i + sz]; i += sz
    return objs


def run_stats_last(outdir):
    """Last row of run.stats (SQLite in KLEE 3.x) as a dict; None if unavailable."""
    p = os.path.join(outdir, "run.stats")
    if not os.path.exists(p):
        return None, None
    try:
        import sqlite3
        c = sqlite3.connect("file:%s?mode=ro" % p, uri=True)
        cur = c.execute("SELECT * FROM stats ORDER BY rowid DESC LIMIT 1")
        cols = [d[0] for d in cur.description]
        row = cur.fetchone()
        c.close()
        return (dict(zip(cols, row)) if row else None), cols
    except Exception as e:  # noqa
        return {"error": str(e)}, None


def classify(outdir, run):
    """Outcome category per PREREG_3.2b §6, from KLEE's own files + the runner record.
    Returns dict with outcome, evidence (the exact text that decided it) and side information."""
    msgs = read(os.path.join(outdir, "messages.txt"))
    info = read(os.path.join(outdir, "info"))
    warns = read(os.path.join(outdir, "warnings.txt"))
    files = sorted(os.listdir(outdir)) if os.path.isdir(outdir) else []
    errs = [f for f in files if f.endswith(".err")]
    err_types = {}
    for f in errs:
        t = f.split(".", 1)[1][:-4] if "." in f else "?"
        err_types[t] = err_types.get(t, 0) + 1
    asserts = [f for f in errs if f.endswith(".assert.err")]
    c = {
        "files_total": len(files), "err_types": err_types,
        "halt_timer": "HaltTimer invoked" in msgs,
        "halting_msg": "halting execution" in msgs,
        "klee_done": "KLEE: done:" in info,
        "query_timeouts": msgs.count("Query timed out"),
        "memory_kills": len(re.findall(r"killing \d+ states \(over memory cap", warns + msgs)),
        "external_call_warnings": sorted(set(re.findall(r"calling external: ([^\s(]+)", warns + msgs))),
    }
    for k, pat in (("instructions", r"total instructions = (\d+)"), ("completed_paths", r"completed paths = (\d+)"),
                   ("partial_paths", r"partially completed paths = (\d+)"), ("generated_tests", r"generated tests = (\d+)"),
                   ("info_total_queries", r"total queries = (\d+)")):
        m = re.search(pat, info)
        c[k] = int(m.group(1)) if m else None
    last, cols = run_stats_last(outdir)
    c["run_stats_columns"] = cols
    if last and "error" not in last:
        for k in ("Instructions", "Queries", "SolverQueries", "WallTime", "QueryTime", "SolverTime"):
            c["rs_" + k] = last.get(k)
    harness_viol = err_types.get("harness", 0)
    c["harness_violations"] = harness_viol
    rc = run.get("returncode")
    if asserts:
        c["outcome"], c["evidence"] = "solved", "%s present; messages.txt: 'ASSERTION FAIL'" % asserts[0]
        k = os.path.join(outdir, asserts[0].replace(".assert.err", ".ktest"))
        try:
            x = parse_ktest(k)["x"]
            c["x_found"] = int.from_bytes(x, "little")
            c["ktest"] = k
        except Exception as e:  # noqa
            c["x_found"], c["ktest_error"] = None, str(e)
    elif run.get("runner_got_sigint_at_s") is not None:
        c["outcome"] = "interrupted"
        c["evidence"] = "SIGINT forwarded to klee by the runner at %ss (safety stop or Ctrl-C); not a KLEE outcome" % (
            run["runner_got_sigint_at_s"])
    elif run.get("ext_sigint_at_s") is not None:
        c["outcome"] = "timeout"
        c["evidence"] = "external SIGINT at %ss (max-time not honoured in time); HaltTimer=%s" % (
            run["ext_sigint_at_s"], c["halt_timer"])
    elif run.get("log_ctrl_c"):
        c["outcome"] = "interrupted"
        c["evidence"] = "klee stderr: 'KLEE: ctrl-c detected' (SIGINT from outside, e.g. the I7 safety stop); not a KLEE outcome"
    elif c["halt_timer"]:
        c["outcome"], c["evidence"] = "timeout", "messages.txt: 'KLEE: HaltTimer invoked'"
    elif c["klee_done"] and rc == 0:
        c["outcome"] = "exhausted_no_solution"
        c["evidence"] = "info: 'KLEE: done:' without HaltTimer and without *.assert.err"
    else:
        c["outcome"], c["evidence"] = "tool_error", "rc=%s, KLEE done=%s" % (rc, c["klee_done"])
        if rc == -9 and run.get("ext_sigkill_at_s") is None:
            c["evidence"] += "; SIGKILL was NOT sent by the runner -> most likely the kernel OOM killer (see dmesg)"
            c["suspected_oom"] = True
    if harness_viol:
        c["evidence"] += "; HARNESS VIOLATION files=%d" % harness_viol
    return c


# ------------------------------------------------------------------ the checks

class Checks:
    def __init__(self, a):
        self.a = a
        self.out = os.path.abspath(a.out)
        os.makedirs(self.out, exist_ok=True)
        self.work = os.path.join(self.out, "work")
        self.logs = os.path.join(self.out, "logs")
        os.makedirs(self.work, exist_ok=True)
        os.makedirs(self.logs, exist_ok=True)
        self.R = Report(self.out)
        self.env = Env(a.mode, a.image, self.out, PKG)
        self.t = {}
        self.flags = None
        self.samples = []

    # -------------------------------------------------- helpers
    def klee_cmd(self, bc, outdir, max_time, seed, extra=(), max_mem=None):
        common = list(KLEE_COMMON)
        if max_mem is not None:
            common = ["--max-memory=%d" % max_mem if c.startswith("--max-memory=") else c for c in common]
        return [self.t["klee"], "--output-dir=%s" % outdir, "--max-time=%ds" % max_time] + common + \
               ["--rng-initial-seed=%d" % seed] + list(extra) + [bc, "0"]

    def klee_run(self, name, bc, max_time, seed, cpu=None, extra=(), hard=None, max_mem=None):
        d = os.path.join(self.work, "klee", name)
        if os.path.exists(d):
            shutil.rmtree(d)
        os.makedirs(os.path.dirname(d), exist_ok=True)
        cmd = self.klee_cmd(bc, d, max_time, seed, extra, max_mem=max_mem)
        hard = grace(max_time) if hard is None else hard
        args = ["klee-run", "--log", os.path.join(self.logs, "klee_%s.log" % name), "--hard-limit", str(hard)]
        if cpu is not None:
            args += ["--cpu", str(cpu)]
        run = self.env.run_json(args + ["--", *cmd], os.path.join(self.work, "run_%s.json" % name),
                                timeout=int(hard + 300))
        run["log_ctrl_c"] = "KLEE: ctrl-c detected" in read(os.path.join(self.logs, "klee_%s.log" % name))
        cls = classify(d, run)
        rec = {"name": name, "bc": bc, "seed": seed, "max_time": max_time, "cmd": " ".join(cmd), "run": run, "cls": cls}
        self.R.data.setdefault("klee_runs", []).append(rec)
        return rec

    def compile_files(self, tag, items, flags, native=False, inputs=()):
        """items: list of (id, src). Returns {id: result}."""
        jobs = [{"id": i, "src": s, "flags": BASE_FLAGS + flags,
                 "out_bc": os.path.join(self.work, "bc", tag, i + ".bc")} for i, s in items]
        spec = {"clang": self.t["clang"], "jobs": jobs, "native": native, "inputs": list(inputs),
                "workers": self.a.workers}
        jp = os.path.join(self.work, "jobs_%s.json" % tag)
        with open(jp, "w") as f:
            json.dump(spec, f)
        res = self.env.run_json(["compile", "--jobs", jp], os.path.join(self.work, "res_%s.json" % tag),
                                timeout=4 * 3600)
        return {r["id"]: r for r in res["results"]}

    def link(self, tag, pairs, keep=True):
        jobs = [{"id": i, "inputs": ins, "out": o} for i, ins, o in pairs]
        spec = {"llvm_link": self.t["llvm_link"], "llvm_nm": self.t.get("llvm_nm"), "jobs": jobs, "keep": keep}
        jp = os.path.join(self.work, "link_%s.json" % tag)
        with open(jp, "w") as f:
            json.dump(spec, f)
        res = self.env.run_json(["link", "--jobs", jp], os.path.join(self.work, "lres_%s.json" % tag),
                                timeout=4 * 3600)
        return {r["id"]: r for r in res["results"]}

    def harness_bc(self, target, tag):
        o = os.path.join(self.work, "bc", "harness", "harness_%s.bc" % tag)
        os.makedirs(os.path.dirname(o), exist_ok=True)
        flags = BASE_FLAGS + (self.flags or []) + ["-I", self.t["klee_include"], "-DTARGET=%dUL" % target]
        argv = self.env.wrap([self.t["clang"]] + flags + ["-o", o, HARNESS])
        rc, txt = sh(argv, timeout=300)
        if rc != 0:
            raise RuntimeError("harness compile failed: " + txt[-2000:])
        return o

    def gcc_bin(self, src, name):
        o = os.path.join(self.work, "gcc", name)
        os.makedirs(os.path.dirname(o), exist_ok=True)
        if not os.path.exists(o):
            rc, txt = sh([HOST_GCC, "-O0", "-w", "-o", o, src], timeout=300)
            if rc != 0:
                raise RuntimeError("gcc failed on %s: %s" % (src, txt[-1500:]))
        return o

    def gcc_out(self, binp, x):
        rc, o = sh([binp, str(x)], timeout=10)
        return rc, o.strip()

    def verify(self, gcc_orig, x, target):
        if x is None:
            return False, "no x"
        rc, o = self.gcc_out(gcc_orig, x)
        return (rc == 0 and o == str(target)), "gcc original(%d) -> rc=%d out=%s ; target=%d" % (x, rc, o, target)

    # -------------------------------------------------- I1
    def I1(self):
        R = self.R
        R.h("I1  Versions (host, KLEE environment, solver, Docker)")
        host = {}
        host["uname"] = " ".join(platform.uname())
        host["os_release"] = read("/etc/os-release").strip()
        host["nproc"] = os.cpu_count()
        host["meminfo"] = {k: v for k, v in re.findall(r"^(MemTotal|SwapTotal):\s+(.*)$", read("/proc/meminfo"), re.M)}
        m = re.search(r"model name\s*:\s*(.*)", read("/proc/cpuinfo"))
        host["cpu_model"] = m.group(1) if m else None
        host["python"] = sys.version.split()[0]
        host["gcc"] = first_line(sh(["gcc", "--version"])[1])
        host["gcc_for_targets"] = "%s: %s" % (HOST_GCC, first_line(sh([HOST_GCC, "--version"])[1]))
        host["ulimit_stack"] = sh(["bash", "-c", "ulimit -s"])[1].strip()
        host["clang_default"] = first_line(sh(["clang", "--version"])[1])
        if shutil.which("apt-cache"):
            pk = ["clang", "llvm-dev"] + ["%s-%d" % (p, v) for v in (16, 17, 18, 19, 20, 21) for p in ("clang", "llvm")] + \
                 ["llvm-18-dev", "llvm-19-dev", "libz3-dev", "z3", "stp", "libstp-dev", "docker.io", "docker-ce", "klee"]
            rc, pol = sh(["apt-cache", "policy"] + pk, timeout=120)
            av = {}
            for blk in re.split(r"\n(?=\S)", pol):
                mm = re.match(r"(\S+):\s*\n\s+Installed:\s*(.*)\n\s+Candidate:\s*(.*)", blk)
                if mm:
                    av[mm.group(1)] = {"installed": mm.group(2).strip(), "candidate": mm.group(3).strip()}
            host["apt"] = av
        host["docker"] = first_line(sh(["docker", "--version"])[1]) if shutil.which("docker") else None
        R.data["checks"]["I1_host"] = host
        for k in ("uname", "cpu_model", "nproc", "python", "gcc", "gcc_for_targets", "clang_default", "ulimit_stack", "docker"):
            R.kv("host." + k, host.get(k))
        R.kv("host.meminfo", host["meminfo"])
        if host.get("apt"):
            R.note("apt-cache policy (installed / candidate):")
            for p, v in sorted(host["apt"].items()):
                R.note("  %-14s %-28s %s" % (p, v["installed"], v["candidate"]))
        if self.a.mode == "host-only":
            R.set_status("I1", "INFO", "host-only probe; KLEE environment not checked")
            return False
        if self.a.mode == "docker":
            rc, di = sh(["docker", "image", "inspect", "--format", "{{.Id}} {{.RepoDigests}} {{.Created}}", self.a.image])
            R.kv("docker.image", self.a.image)
            R.kv("docker.image_inspect", di.strip() if rc == 0 else "NOT PRESENT (docker pull %s first)" % self.a.image)
            rc2, sv = sh(["docker", "version", "--format", "server={{.Server.Version}} client={{.Client.Version}}"])
            R.kv("docker.version", sv.strip())
            if rc != 0:
                R.set_status("I1", "FAIL", "Docker image not available locally")
                return False
        pj = os.path.join(self.work, "probe.json")
        try:
            p = self.env.run_json(["probe"], pj, timeout=600)
        except Exception as e:  # noqa
            R.note(str(e))
            R.set_status("I1", "FAIL", "inner probe could not run in the KLEE environment (python3 missing?)")
            return False
        self.t = {k: p.get(k) for k in ("klee", "clang", "llvm_link", "llvm_nm", "ktest_tool", "klee_stats", "klee_include")}
        R.data["checks"]["I1_env"] = {k: v for k, v in p.items() if k not in ("klee_help", "klee_help_hidden")}
        with open(os.path.join(self.logs, "klee_help.txt"), "w") as f:
            f.write(p.get("klee_help", "") or "")
        with open(os.path.join(self.logs, "klee_help_hidden.txt"), "w") as f:
            f.write(p.get("klee_help_hidden", "") or "")
        self.help = p.get("klee_help", "") or ""
        self.help_hidden = p.get("klee_help_hidden", "") or ""
        R.kv("env.python", p.get("python"))
        R.kv("env.glibc", p.get("glibc_text"))
        R.kv("klee.path", p.get("klee"))
        R.note("klee --version:")
        for l in (p.get("klee_version_text") or "").splitlines():
            R.note("  | " + l)
        R.kv("klee.version", p.get("klee_version"))
        R.kv("klee.llvm_version", p.get("klee_llvm_version"))
        for t in ("clang", "llvm_link", "llvm_nm"):
            R.kv("%s.path" % t, p.get(t))
            R.kv("%s.version" % t, first_line(p.get(t + "_version_text")) + " (major %s)" % p.get(t + "_major"))
        R.kv("ktest_tool.path", p.get("ktest_tool"))
        R.kv("klee_stats.path", p.get("klee_stats"))
        R.kv("klee.include", p.get("klee_include"))
        # solver: backend list and default from --help
        sv = re.findall(r"^\s+=(\w+)\s+-\s+(.*?)\s*$", self.help.split("--solver-backend", 1)[1].split("\n  --", 1)[0], re.M) \
            if "--solver-backend" in self.help else []
        default = [n for n, d in sv if "(default)" in d]
        R.kv("solver.backends_listed", ", ".join(n for n, _ in sv))
        R.kv("solver.default_backend", default[0] if default else "UNKNOWN")
        R.kv("solver.z3", "%s %s" % (p.get("z3"), first_line(p.get("z3_version_text"))))
        R.kv("solver.stp", "%s %s" % (p.get("stp"), first_line(p.get("stp_version_text"))))
        libs = re.findall(r"(lib(?:z3|stp|tcmalloc)[^\s]*)\s+=>\s+(\S+)", p.get("klee_ldd") or "")
        R.kv("solver.linked_libs", "; ".join("%s=>%s" % l for l in libs) or "(static or not found)")
        R.data["checks"]["I1_solver"] = {"backends": sv, "default": default}
        problems = []
        for t in ("klee", "clang", "llvm_link", "klee_include"):
            if not p.get(t):
                problems.append("%s not found" % t)
        if p.get("clang_major") and p.get("klee_llvm_major") and p["clang_major"] != p["klee_llvm_major"]:
            problems.append("clang major %s != KLEE LLVM major %s (bitcode incompatible)" % (p["clang_major"], p["klee_llvm_major"]))
        if p.get("llvm_link_major") and p.get("klee_llvm_major") and p["llvm_link_major"] != p["klee_llvm_major"]:
            problems.append("llvm-link major %s != KLEE LLVM major %s" % (p["llvm_link_major"], p["klee_llvm_major"]))
        if not p.get("llvm_nm"):
            R.note("llvm-nm not found: undefined-symbol listing in I3 will be skipped")
        if problems:
            R.set_status("I1", "FAIL", "; ".join(problems))
            return False
        R.set_status("I1", "PASS", "KLEE %s, LLVM %s, default solver %s (recorded as is)" % (
            p.get("klee_version"), p.get("klee_llvm_version"), default[0] if default else "?"))
        return True

    # -------------------------------------------------- I2
    def I2(self):
        R = self.R
        R.h("I2  KLEE options (--help)")
        txt = self.help + "\n" + self.help_hidden
        req = ["max-time", "exit-on-error-type", "max-memory", "rng-initial-seed"]
        info = ["dump-states-on-halt", "external-calls", "solver-backend", "max-solver-time", "use-forked-solver",
                "watchdog", "search", "libc", "posix-runtime", "only-output-states-covering-new", "write-no-tests",
                "max-memory-inhibit", "optimize", "timer-interval"]
        found = {}
        for o in req + info:
            m = re.search(r"^\s+--%s(?:=<[^>]*>)?\s+-\s+(.*)$" % re.escape(o), txt, re.M)
            found[o] = m.group(1).strip() if m else None
        missing = [o for o in req if not found[o]]
        for o in req:
            R.kv("required --%s" % o, found[o] or "MISSING")
        ok_assert = re.search(r"^\s+=Assert\s+-", txt.split("--exit-on-error-type", 1)[1], re.M) if "--exit-on-error-type" in txt else None
        R.kv("exit-on-error-type accepts Assert", bool(ok_assert))
        for o in info:
            R.kv("info --%s" % o, found[o] or "not listed")
        R.data["checks"]["I2"] = {"found": found, "assert_value": bool(ok_assert)}
        if missing or not ok_assert:
            R.set_status("I2", "FAIL", "missing: %s%s" % (", ".join(missing), "" if ok_assert else "; Assert value"))
            return False
        R.set_status("I2", "PASS", "all four required options present")
        return True

    # -------------------------------------------------- demo samples
    def load_demo(self):
        src = os.path.abspath(self.a.demo)
        if os.path.isdir(src):
            base = src
            self.env.ro_mounts.append(src)
        else:
            dst = os.path.join(self.work, "demo")
            if not os.path.isdir(os.path.join(dst, "samples_demo")):
                os.makedirs(dst, exist_ok=True)
                with tarfile.open(src) as tf:
                    for m in tf.getmembers():
                        if m.name.startswith("/") or ".." in m.name.split("/") or not (m.isdir() or m.isfile()):
                            raise RuntimeError("unsafe or unexpected member in archive: %s" % m.name)
                    try:
                        tf.extractall(dst, filter="data")
                    except TypeError:
                        tf.extractall(dst)
            base = os.path.join(dst, "samples_demo")
            self.R.kv("demo.archive_sha256", sha256_file(src))
        self.R.kv("demo.dir", base)
        samples = []
        for d in sorted(os.listdir(base)):
            p = os.path.join(base, d)
            if os.path.isfile(os.path.join(p, "obfuscated.c")) and "__" in d:
                o, s = d.split("__", 1)
                samples.append({"dir": p, "name": d, "origin": o, "scenario": s})
        self.samples = samples
        self.origins = sorted(set(s["origin"] for s in samples))
        return base

    # -------------------------------------------------- I3
    def I3(self):
        R = self.R
        R.h("I3  Compile demo obfuscated.c (216) + original.c (6 unique) to bitcode; link with harness")
        self.load_demo()
        smp = self.samples
        if self.a.quick:
            keep = set(self.origins[:2])
            smp = [s for s in smp if s["origin"] in keep and s["scenario"] in ("AO_k2", "F_sb", "EA_R1", "SP", "VZ1", "EA-AO-F")]
            R.note("QUICK MODE: subset of %d samples — NOT valid for fixing flags" % len(smp))
        R.kv("demo.samples", len(self.samples))
        R.kv("demo.origins", "%d: %s" % (len(self.origins), ", ".join(self.origins)))
        # originals: verify the copies are identical per origin, compile one per origin
        orig = {}
        for s in self.samples:
            h = sha256_file(os.path.join(s["dir"], "original.c"))
            orig.setdefault(s["origin"], {}).setdefault(h, []).append(s["name"])
        uniq = []
        for o in self.origins:
            hs = orig[o]
            R.kv("origin %s original.c" % o, "%d copies, %d distinct sha256 %s" % (
                sum(len(v) for v in hs.values()), len(hs), ",".join(h[:12] for h in hs)))
            first = sorted(hs.items(), key=lambda kv: min(kv[1]))[0]
            uniq.append(("ORIG__" + o, os.path.join(self.samples_by_name(min(first[1]))["dir"], "original.c")))
        if self.a.quick:
            uniq = [u for u in uniq if u[0].split("__", 1)[1] in set(s["origin"] for s in smp)]
        self.orig_src = {u[0].split("__", 1)[1]: u[1] for u in uniq}
        items = uniq + [(s["name"], os.path.join(s["dir"], "obfuscated.c")) for s in smp]
        R.kv("files to compile", len(items))
        ladder = []
        chosen = None
        for rung in FLAG_LADDER:
            t0 = time.monotonic()
            res = self.compile_files("rung%d" % rung["rung"], items, rung["extra"])
            fails = sorted(i for i, r in res.items() if r["bc_rc"] != 0)
            errs = {}
            for i in fails:
                for e in res[i]["errors"]:
                    errs[e] = errs.get(e, 0) + 1
            warns = {}
            for r in res.values():
                for w in r["warnings"]:
                    warns[w] = warns.get(w, 0) + 1
            entry = {"rung": rung["rung"], "extra": rung["extra"], "why": rung["why"], "n": len(items),
                     "failed": len(fails), "failed_ids": fails, "errors": errs, "warnings": warns,
                     "elapsed_s": round(time.monotonic() - t0, 1)}
            ladder.append(entry)
            R.kv("rung %d flags" % rung["rung"], " ".join(BASE_FLAGS + rung["extra"]))
            R.kv("rung %d result" % rung["rung"], "%d/%d compiled, %d failed (%.0fs)" % (
                len(items) - len(fails), len(items), len(fails), entry["elapsed_s"]))
            for e, n in sorted(errs.items(), key=lambda kv: -kv[1])[:5]:
                R.note("  error x%d files: %s" % (n, e))
            for w, n in sorted(warns.items(), key=lambda kv: -kv[1])[:5]:
                R.note("  warning in %d files: %s" % (n, w[:150]))
            if not fails:
                chosen = rung
                self.compiled = res
                break
        R.data["checks"]["I3_ladder"] = ladder
        if chosen is None:
            R.set_status("I3", "FAIL", "no rung compiles all files; see ladder")
            return False
        self.flags = chosen["extra"]
        self.bc_tag = "rung%d" % chosen["rung"]
        fl = {"base_flags": BASE_FLAGS, "extra_flags": self.flags, "rung": chosen["rung"], "why": chosen["why"],
              "clang": self.t["clang"], "files": len(items), "quick": bool(self.a.quick),
              "selection_rule": "first rung of FLAG_LADDER (fixed in script) under which all files compile"}
        with open(os.path.join(self.out, "flags_3b.json"), "w") as f:
            json.dump(fl, f, indent=1)
        R.kv("SELECTED flags", " ".join(BASE_FLAGS + self.flags))
        R.kv("flags_3b.json sha256", sha256_file(os.path.join(self.out, "flags_3b.json")))
        # link every file with a harness (dummy TARGET), list undefined symbols
        hb = self.harness_bc(0, "dummy0")
        pairs = [(i, [os.path.join(self.work, "bc", self.bc_tag, i + ".bc"), hb],
                  os.path.join(self.work, "bc", "linked_dummy", i + ".bc")) for i, _ in items]
        os.makedirs(os.path.join(self.work, "bc", "linked_dummy"), exist_ok=True)
        lk = self.link("dummy", pairs, keep=False)
        lfail = sorted(i for i, r in lk.items() if r["link_rc"] != 0)
        undef = {}
        for i, r in lk.items():
            for u in (r.get("undefined") or []):
                undef.setdefault(u, []).append(i)
        not_res = sorted(i for i, r in lk.items() if r["link_rc"] == 0 and r.get("undefined") is not None and
                         ("__isoc23_strtoul" in r["undefined"] or "printf" in r["undefined"] or "strtoul" in r["undefined"]))
        R.kv("link with harness", "%d/%d linked" % (len(items) - len(lfail), len(items)))
        R.note("undefined symbols remaining after link (symbol: number of files):")
        for u, l in sorted(undef.items()):
            R.note("  %-28s %d" % (u, len(l)))
        R.kv("files where harness did NOT resolve strtoul/__isoc23_strtoul/printf", len(not_res))
        R.data["checks"]["I3_link"] = {"failed": lfail, "undefined": {k: len(v) for k, v in undef.items()},
                                       "unresolved_io": not_res}
        # extra: clang-built native binaries vs gcc-built original on fixed inputs
        self.I3b(items)
        if lfail or not_res:
            R.set_status("I3", "FAIL", "linking/harness resolution failed for %d/%d files" % (len(lfail), len(not_res)))
            return False
        i3b = R.data["checks"].get("I3b", {})
        R.set_status("I3", "PASS" if not self.a.quick else "QUICK",
                     "%d files compile with rung %d flags; all link and resolve I/O to the harness; "
                     "I3b(info): native build failures=%d, clang-vs-gcc output mismatches=%d" % (
                         len(items), chosen["rung"], len(i3b.get("native_fail", [])), len(i3b.get("mismatch", {}))))
        return True

    def samples_by_name(self, n):
        for s in self.samples:
            if s["name"] == n:
                return s
        raise KeyError(n)

    def I3b(self, items):
        R = self.R
        R.note("")
        R.note("I3b (extra, informational): do clang-built binaries print what the gcc-built original prints?")
        rng = random.Random(SEED_I3B_INPUTS)
        inputs = [0, 1, 2, 10, 4294967295, 4294967296, 18446744073709551615] + [rng.getrandbits(64) for _ in range(5)]
        ref = {}
        for o, src in self.orig_src.items():
            b = self.gcc_bin(src, "orig_%s" % o)
            ref[o] = [list(self.gcc_out(b, x)) for x in inputs]
        res = self.compile_files(self.bc_tag + "_native", items, self.flags, native=True, inputs=inputs)
        mism, nat_fail = {}, []
        for i, r in res.items():
            o = i.split("__", 1)[1] if i.startswith("ORIG__") else i.split("__", 1)[0]
            if r.get("native_rc") != 0:
                nat_fail.append(i)
                continue
            bad = [inputs[k] for k, (got, exp) in enumerate(zip(r["native_outputs"], ref[o])) if list(got) != exp]
            if bad:
                mism[i] = bad
        R.kv("I3b inputs", len(inputs))
        R.kv("I3b native build failures", len(nat_fail))
        R.kv("I3b files whose clang binary differs from gcc original on >=1 input", len(mism))
        for i, b in sorted(mism.items())[:20]:
            R.note("  MISMATCH %s on inputs %s" % (i, b[:4]))
        for i in nat_fail[:3]:
            R.note("  native build failed for %s: %s" % (i, first_line(res[i].get("native_err", ""))[:200]))
        R.data["checks"]["I3b"] = {"inputs": inputs, "native_fail": nat_fail, "mismatch": mism}
        self.i3b_mismatch = mism

    # -------------------------------------------------- I4
    def I4(self):
        R = self.R
        R.h("I4  Harness on one demo origin with a known secret x* (+ I4b: one sample per family)")
        o = self.origins[0]
        src = self.orig_src[o]
        g = self.gcc_bin(src, "orig_%s" % o)
        rng = random.Random(SEED_I4_SECRET)
        draws = []
        xs = ys = None
        for k in range(10):
            x = rng.getrandbits(64)
            r1, y1 = self.gcc_out(g, x)
            r2, y2 = self.gcc_out(g, x)
            draws.append([x, r1, y1, r2, y2])
            if r1 == 0 and r2 == 0 and y1 == y2 and y1.isdigit():
                xs, ys = x, int(y1)
                break
        R.kv("origin", o)
        R.kv("x* (Random('%s'))" % SEED_I4_SECRET, xs)
        R.kv("y* = f(x*) by gcc -O0 original (2 identical runs)", ys)
        R.data["checks"]["I4_secret"] = {"origin": o, "draws": draws}
        if xs is None:
            R.set_status("I4", "FAIL", "no stable y* after 10 draws")
            return False
        self.i4 = {"origin": o, "x": xs, "y": ys, "gcc": g}
        hb = self.harness_bc(ys, "I4")
        ob = os.path.join(self.work, "bc", self.bc_tag, "ORIG__%s.bc" % o)
        lb = os.path.join(self.work, "bc", "linked", "I4_ORIG__%s.bc" % o)
        os.makedirs(os.path.dirname(lb), exist_ok=True)
        lk = self.link("I4", [("ORIG", [ob, hb], lb)])
        if lk["ORIG"]["link_rc"] != 0:
            R.set_status("I4", "FAIL", "link failed")
            return False
        self.i4["bc"] = lb
        rec = self.klee_run("I4_orig", lb, CAP_I4, 1)
        c = rec["cls"]
        ok, why = self.verify(g, c.get("x_found"), ys)
        self.report_run(rec, verified=(ok, why))
        # run.stats / klee-stats field names
        R.kv("run.stats columns", ",".join(c.get("run_stats_columns") or []))
        if self.t.get("klee_stats"):
            d = os.path.join(self.work, "klee", "I4_orig")
            rc, ks = sh(self.env.wrap([self.t["klee_stats"], "--print-all", "--table-format=csv", d]), timeout=120)
            R.kv("klee-stats --print-all rc", rc)
            R.note("klee-stats header: " + (ks.splitlines()[0][:400] if ks.strip() else ""))
            with open(os.path.join(self.logs, "klee_stats_I4.txt"), "w") as f:
                f.write(ks)
        R.data["checks"]["I4"] = {"outcome": c["outcome"], "x_found": c.get("x_found"), "verified": ok, "why": why}
        status_ok = c["outcome"] == "solved" and ok and not c["harness_violations"]
        # I4b: one sample per family on the same origin, same target
        R.note("")
        R.note("I4b (extra): same origin and y*, one obfuscated sample per family; checks that main's")
        R.note("Tigress initialisation (InitEntropy/InitOpaque, annotation asm) runs under the harness.")
        fam = ["AO_k2", "F_sb", "EA_R1", "SP"] if not self.a.quick else ["AO_k2"]
        i4b = {}
        for sc in fam:
            name = "%s__%s" % (o, sc)
            sb = os.path.join(self.work, "bc", self.bc_tag, name + ".bc")
            if not os.path.exists(sb):
                R.note("  %s: bitcode missing, skipped" % name)
                continue
            lbs = os.path.join(self.work, "bc", "linked", "I4b_%s.bc" % name)
            lk = self.link("I4b_" + sc, [("S", [sb, hb], lbs)])
            if lk["S"]["link_rc"] != 0:
                i4b[sc] = "link_fail"
                continue
            rec = self.klee_run("I4b_%s" % sc, lbs, CAP_I4B, 1)
            okb, whyb = self.verify(g, rec["cls"].get("x_found"), ys)
            self.report_run(rec, verified=(okb, whyb))
            i4b[sc] = {"outcome": rec["cls"]["outcome"], "verified": okb,
                       "external_calls": rec["cls"]["external_call_warnings"]}
        R.data["checks"]["I4b"] = i4b
        R.set_status("I4", "PASS" if status_ok else "FAIL",
                     "origin %s: %s, x verified by gcc original = %s" % (o, c["outcome"], ok))
        # I4b is not an acceptance check of PREREG §11, but a crash on obfuscated samples blocks the
        # whole measurement, so it gets its own status line.
        bad = {sc: (v if isinstance(v, str) else v["outcome"]) for sc, v in i4b.items()
               if isinstance(v, str) or v["outcome"] == "tool_error" or (v["outcome"] == "solved" and not v["verified"])}
        if not i4b:
            R.set_status("I4b", "SKIP", "no obfuscated sample run")
        elif bad:
            R.set_status("I4b", "FAIL", "obfuscated samples not usable: %s (see klee_I4b_*.log)" % bad)
        else:
            R.set_status("I4b", "PASS", "; ".join("%s=%s" % (sc, v["outcome"]) for sc, v in i4b.items()))
        return status_ok

    def report_run(self, rec, verified=None):
        R, c, r = self.R, rec["cls"], rec["run"]
        R.kv("run %s" % rec["name"], "outcome=%s wall=%.1fs rc=%s maxrss=%sKB" % (
            c["outcome"], r["wall_s"], r["returncode"], r["max_rss_kb"]))
        R.note("    evidence: " + c["evidence"])
        R.note("    instructions(info)=%s rs_Instructions=%s info_total_queries=%s rs_SolverQueries=%s rs_Queries=%s "
               "completed=%s partial=%s tests=%s files=%d" % (
                   c.get("instructions"), c.get("rs_Instructions"), c.get("info_total_queries"),
                   c.get("rs_SolverQueries"), c.get("rs_Queries"), c.get("completed_paths"),
                   c.get("partial_paths"), c.get("generated_tests"), c["files_total"]))
        if c.get("err_types"):
            R.note("    error files: %s" % c["err_types"])
        if c.get("external_call_warnings"):
            R.note("    external calls: %s" % ", ".join(c["external_call_warnings"]))
        if c.get("memory_kills") or c.get("query_timeouts"):
            R.note("    memory-cap kills=%s query timeouts=%s" % (c["memory_kills"], c["query_timeouts"]))
        if r.get("ext_sigint_at_s") is not None:
            R.note("    EXTERNAL SIGINT at %ss (max-time %ss); SIGKILL at %s" % (
                r["ext_sigint_at_s"], rec["max_time"], r["ext_sigkill_at_s"]))
        if c["outcome"] == "solved":
            R.note("    x found = %s" % c.get("x_found"))
        if verified is not None:
            R.note("    verification: %s (%s)" % ("OK" if verified[0] else "FAILED", verified[1]))
        R.note("    cmd: " + rec["cmd"])

    # -------------------------------------------------- I5
    def toy(self, name, target):
        src = os.path.join(TOYS, name + ".c")
        res = self.compile_files("toys_%s" % name, [(name, src)], self.flags or [])
        if res[name]["bc_rc"] != 0:
            raise RuntimeError("toy compile failed: %s" % res[name]["errors"])
        hb = self.harness_bc(target, "toy_%s" % name)
        lb = os.path.join(self.work, "bc", "linked", "toy_%s.bc" % name)
        os.makedirs(os.path.dirname(lb), exist_ok=True)
        lk = self.link("toy_" + name, [("T", [os.path.join(self.work, "bc", "toys_%s" % name, name + ".bc"), hb], lb)])
        if lk["T"]["link_rc"] != 0:
            raise RuntimeError("toy link failed")
        return lb, self.gcc_bin(src, "toy_%s" % name)

    def I5(self):
        R = self.R
        R.h("I5  Outcome classification on toy programs")
        ok = True
        ga = self.gcc_bin(os.path.join(TOYS, "toy_a_solvable.c"), "toy_toy_a_solvable")
        ya = int(self.gcc_out(ga, 424242)[1])
        gc = self.gcc_bin(os.path.join(TOYS, "toy_c_long.c"), "toy_toy_c_long")
        yc = int(self.gcc_out(gc, 1234567890123)[1])
        gd = self.gcc_bin(os.path.join(TOYS, "toy_d_solver.c"), "toy_toy_d_solver")
        yd = int(self.gcc_out(gd, 987654321987654321)[1])
        plan = [("a", "toy_a_solvable", ya, CAP_I5C, "solved", ()),
                ("b", "toy_b_impossible", 1000, CAP_I5C, "exhausted_no_solution", ()),
                ("c", "toy_c_long", yc, CAP_I5C, "timeout", ()),
                ("c_nodump", "toy_c_long", yc, CAP_I5C, "timeout", ("--dump-states-on-halt=false",)),
                ("d", "toy_d_solver", yd, CAP_I5D, None, ())]
        res = {}
        for tag, name, tgt, mt, expect, extra in plan:
            lb, g = self.toy(name, tgt)
            rec = self.klee_run("I5_%s" % tag, lb, mt, 1, extra=extra)
            ver = self.verify(g, rec["cls"].get("x_found"), tgt) if rec["cls"]["outcome"] == "solved" else None
            self.report_run(rec, verified=ver)
            got = rec["cls"]["outcome"]
            overshoot = round(rec["run"]["wall_s"] - mt, 1)
            R.note("    expected=%s got=%s ; wall - max_time = %+.1fs" % (expect or "(any; overshoot test)", got, overshoot))
            res[tag] = {"expected": expect, "got": got, "evidence": rec["cls"]["evidence"], "overshoot_s": overshoot,
                        "files": rec["cls"]["files_total"]}
            if expect and got != expect:
                ok = False
            if tag == "a" and got == "solved" and not (ver and ver[0]):
                ok = False
        R.data["checks"]["I5"] = res
        R.note("")
        R.note("Distinguishing text (KLEE 3.x): solved = file test*.assert.err + 'ASSERTION FAIL' in messages.txt;")
        R.note("timeout = 'KLEE: HaltTimer invoked' in messages.txt; exhausted = info has 'KLEE: done:' with neither.")
        R.set_status("I5", "PASS" if ok else "FAIL",
                     "a=%s b=%s c=%s ; c_nodump files=%s vs c files=%s ; d overshoot=%+.0fs" % (
                         res["a"]["got"], res["b"]["got"], res["c"]["got"], res["c_nodump"]["files"],
                         res["c"]["files"], res["d"]["overshoot_s"]))
        return ok

    # -------------------------------------------------- I6
    def I6(self):
        R = self.R
        R.h("I6  Determinism: same sample + same --rng-initial-seed twice; and a different seed")
        if not getattr(self, "i4", None):
            R.set_status("I6", "SKIP", "needs I4")
            return False
        targets = [("orig", self.i4["bc"])]
        lb = os.path.join(self.work, "bc", "linked", "I4b_%s__AO_k2.bc" % self.i4["origin"])
        if os.path.exists(lb) and not self.a.quick:
            targets.append(("AO_k2", lb))
        rows = []
        for tag, bc in targets:
            for rep, seed in (("s1a", 1), ("s1b", 1), ("s2", 2)):
                rec = self.klee_run("I6_%s_%s" % (tag, rep), bc, CAP_I6, seed)
                c = rec["cls"]
                rows.append({"sample": tag, "rep": rep, "seed": seed, "outcome": c["outcome"],
                             "instr": c.get("instructions"), "solver_q": c.get("info_total_queries"),
                             "queries": c.get("rs_Queries"), "x": c.get("x_found"), "wall": rec["run"]["wall_s"],
                             "completed": c.get("completed_paths"), "partial": c.get("partial_paths")})
                R.kv("I6 %s %s seed=%d" % (tag, rep, seed),
                     "outcome=%s instr=%s solverQ=%s Q=%s paths=%s/%s x=%s wall=%.1fs" % (
                         c["outcome"], c.get("instructions"), c.get("info_total_queries"), c.get("rs_Queries"),
                         c.get("completed_paths"), c.get("partial_paths"), c.get("x_found"), rec["run"]["wall_s"]))
        verdict = {}
        for tag, _ in targets:
            r = {x["rep"]: x for x in rows if x["sample"] == tag}
            same = all(r["s1a"][k] == r["s1b"][k] for k in ("outcome", "instr", "solver_q", "queries", "x", "completed", "partial"))
            diff2 = any(r["s1a"][k] != r["s2"][k] for k in ("instr", "solver_q", "queries", "x"))
            spread = round(abs(r["s1a"]["wall"] - r["s1b"]["wall"]) / max(1e-9, min(r["s1a"]["wall"], r["s1b"]["wall"])), 3)
            verdict[tag] = {"same_seed_identical_counts": same, "seed2_differs": diff2, "same_seed_wall_rel_diff": spread}
            R.kv("I6 %s" % tag, "same seed -> identical counts: %s ; seed 2 changes counts/x: %s ; wall rel. diff (same seed): %.3f" % (
                same, diff2, spread))
        R.data["checks"]["I6"] = {"rows": rows, "verdict": verdict}
        errs = sorted(set(x["sample"] for x in rows if x["outcome"] == "tool_error"))
        if errs:
            R.set_status("I6", "FAIL", "tool_error on %s (see klee_I6_*.log)" % ", ".join(errs))
            return False
        R.set_status("I6", "INFO", "; ".join("%s: same-seed identical=%s, seed-2 differs=%s" % (
            t, v["same_seed_identical_counts"], v["seed2_differs"]) for t, v in verdict.items()))
        return True

    # -------------------------------------------------- I7
    def _signal_klee(self, tag):
        """SIGINT only to klee processes of this test (comm == 'klee' and output dir of the test);
        never to the runners, which must stay alive to record the result."""
        hit = []
        needle = "--output-dir=%s" % os.path.join(self.work, "klee", tag + "_cpu")
        for pid in os.listdir("/proc"):
            if not pid.isdigit():
                continue
            try:
                if read("/proc/%s/comm" % pid).strip() != "klee":
                    continue
                with open("/proc/%s/cmdline" % pid, "rb") as f:
                    cl = f.read().replace(b"\0", b" ").decode("utf-8", "replace")
                if needle in cl:
                    os.kill(int(pid), 2)
                    hit.append(int(pid))
            except (OSError, ValueError):
                pass
        return hit

    def _mem_test(self, tag, n_runs, max_mem, lb):
        """n_runs parallel KLEE runs, pinned to CPUs 0..n-1, --max-memory=max_mem, on the memory toy.
        Returns (ok, why_list, summary_dict)."""
        R = self.R
        vm0 = dict(re.findall(r"^(pswpin|pswpout)\s+(\d+)", read("/proc/vmstat"), re.M))
        try:
            up0 = float(read("/proc/uptime").split()[0])   # dmesg timestamps are seconds since boot
        except (IndexError, ValueError):
            up0 = 0.0
        samples, stop, tripped = [], threading.Event(), []

        def mon():
            while not stop.is_set():
                mi = dict(re.findall(r"^(\w+):\s+(\d+)", read("/proc/meminfo"), re.M))
                av = int(mi.get("MemAvailable", 0))
                samples.append((round(time.time(), 1), av, int(mi.get("SwapTotal", 0)) - int(mi.get("SwapFree", 0))))
                if av < I7_SAFETY_MB * 1024:
                    # repeat while memory stays low: also catches runs that had not started yet
                    pids = self._signal_klee(tag)
                    if not tripped:
                        tripped.append({"mem_available_kb": av, "signalled_pids": pids})
                    else:
                        tripped[0]["signalled_pids"] = sorted(set(tripped[0]["signalled_pids"]) | set(pids))
                stop.wait(1.0)

        th = threading.Thread(target=mon, daemon=True)
        th.start()
        recs, errs = [None] * n_runs, [None] * n_runs

        def go(k):
            try:
                recs[k] = self.klee_run("%s_cpu%d" % (tag, k), lb, CAP_I7, 1 + k, cpu=k,
                                        extra=("--dump-states-on-halt=false",), max_mem=max_mem)
            except Exception as e:  # noqa
                errs[k] = repr(e)[-600:]

        ts = [threading.Thread(target=go, args=(k,)) for k in range(n_runs)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        stop.set()
        th.join()
        vm1 = dict(re.findall(r"^(pswpin|pswpout)\s+(\d+)", read("/proc/vmstat"), re.M))
        dout = int(vm1.get("pswpout", 0)) - int(vm0.get("pswpout", 0))
        din = int(vm1.get("pswpin", 0)) - int(vm0.get("pswpin", 0))
        min_av = min(x[1] for x in samples) if samples else None
        max_sw = max(x[2] for x in samples) if samples else None
        good = [r for r in recs if r is not None]
        for k, rec in enumerate(recs):
            if rec is None:
                R.note("    run %s_cpu%d: RUNNER ERROR %s" % (tag, k, errs[k]))
                continue
            self.report_run(rec)
            R.note("    Cpus_allowed_list=%s (pin via %s)" % (rec["run"]["cpus_allowed_list"], rec["run"]["pin_method"]))
        caps = [r["cls"]["memory_kills"] for r in good]
        rss = [r["run"]["max_rss_kb"] for r in good]
        R.kv("%s memory-cap kill warnings per run (cap reached if > 0)" % tag, caps)
        R.kv("%s peak RSS per run (kB)" % tag, rss)
        R.kv("%s pages swapped out (/proc/vmstat pswpout delta)" % tag, dout)
        R.kv("%s pages swapped in (pswpin delta)" % tag, din)
        R.kv("%s min MemAvailable (kB)" % tag, min_av)
        R.kv("%s max swap in use (kB, includes swap used before the test)" % tag, max_sw)
        R.kv("%s safety stop triggered" % tag, tripped[0] if tripped else False)
        pinned = all(str(r["run"]["cpus_allowed_list"]) == str(k) for k, r in enumerate(recs) if r is not None)
        rcs = [r["run"]["returncode"] for r in good]
        rc_dm, dm = sh(["dmesg"], timeout=30)
        oom_lines = dmesg_since(dm, up0) if rc_dm == 0 else []
        R.kv("%s dmesg readable" % tag, rc_dm == 0)
        for l in oom_lines:
            R.note("  dmesg: " + l[:220])
        summ = {"n_runs": n_runs, "max_memory_mb": max_mem, "pswpout_delta": dout, "pswpin_delta": din,
                "min_mem_available_kb": min_av, "max_swap_used_kb": max_sw, "pinned": pinned, "cap_kills": caps,
                "safety_stop": tripped[0] if tripped else None, "peak_rss_kb": rss, "returncodes": rcs,
                "runner_errors": [e for e in errs if e], "dmesg_oom": oom_lines, "mem_samples": samples}
        why = []
        if dout:
            why.append("swap used")
        if not pinned:
            why.append("CPU pinning wrong")
        if tripped:
            why.append("safety stop (MemAvailable fell below %d MB)" % I7_SAFETY_MB)
        if any(errs):
            why.append("runner error")
        if any(rc != 0 for rc in rcs):
            why.append("klee exit codes %s%s" % (rcs, " (SIGKILL not from runner: likely OOM killer)"
                                                    if any(r["cls"].get("suspected_oom") for r in good) else ""))
        return (not why), why, summ

    def I7(self):
        R = self.R
        R.h("I7  Resources: two parallel KLEE runs pinned to CPUs 0 and 1, --max-memory=3000")
        R.note("Workload: toys/toy_e_memory.c with an unreachable target (2^63): every taken branch keeps 1 MiB,")
        R.note("so each run is expected to reach KLEE's memory cap. Safety: if MemAvailable < %d MB, the klee" % I7_SAFETY_MB)
        R.note("processes (only they) get SIGINT and the check FAILS (the VM would otherwise start swapping).")
        lb, _ = self.toy("toy_e_memory", 1 << 63)
        ok, why, summ = self._mem_test("I7", 2, 3000, lb)
        R.data["checks"]["I7"] = summ
        R.set_status("I7", "PASS" if ok else "FAIL", "%sswap-out pages=%d, peak RSS=%s kB, min MemAvailable=%s kB" % (
            ("FAILED BECAUSE: " + "; ".join(why) + " | ") if why else "",
            summ["pswpout_delta"], summ["peak_rss_kb"], summ["min_mem_available_kb"]))
        if ok:
            return True
        # Information for the dated amendment (not acceptance checks): which configuration does fit?
        for tag, n, mm in (("I7b", 2, 2000), ("I7c", 1, 3000)):
            R.h("%s  (information for the amendment) %d run(s), --max-memory=%d" % (tag, n, mm))
            okx, whyx, sx = self._mem_test(tag, n, mm, lb)
            R.data["checks"][tag] = sx
            R.set_status(tag, "INFO", "%s | swap-out pages=%d, peak RSS=%s kB, min MemAvailable=%s kB" % (
                "fits" if okx else "does NOT fit: " + "; ".join(whyx),
                sx["pswpout_delta"], sx["peak_rss_kb"], sx["min_mem_available_kb"]))
        return False

    # -------------------------------------------------- proposed fixed command
    def write_cmd(self):
        if not self.flags and self.flags != []:
            return
        p = os.path.join(self.out, "klee_cmd_3b.txt")
        with open(p, "w") as f:
            f.write("# Commands as exercised by install_3b (candidate for the dated amendment of PREREG_3.2b §8).\n")
            f.write("# compile (sample and harness):\n")
            f.write("%s %s -o SAMPLE.bc SAMPLE.c\n" % (self.t.get("clang"), " ".join("'%s'" % x if "(" in x else x for x in BASE_FLAGS + self.flags)))
            f.write("%s %s -I %s -DTARGET=<y*>UL -o harness.bc harness_3b.c\n" % (
                self.t.get("clang"), " ".join("'%s'" % x if "(" in x else x for x in BASE_FLAGS + self.flags), self.t.get("klee_include")))
            f.write("%s SAMPLE.bc harness.bc -o linked.bc\n" % self.t.get("llvm_link"))
            f.write("# run:\n%s --output-dir=OUT --max-time=<tau>s %s --rng-initial-seed=<rep> linked.bc 0\n" % (
                self.t.get("klee"), " ".join(KLEE_COMMON)))
            f.write("# harness_3b.c sha256: %s\n" % sha256_file(HARNESS))
        self.R.kv("klee_cmd_3b.txt sha256", sha256_file(p))

    def run(self):
        R = self.R
        R.kv("mode", self.a.mode)
        R.kv("out", self.out)
        R.kv("package", PKG)
        for f in ("harness_3b.c", "tools/inner_3b.py", "tools/install_checks_3b.py", "toys/toy_a_solvable.c",
                  "toys/toy_b_impossible.c", "toys/toy_c_long.c", "toys/toy_d_solver.c", "toys/toy_e_memory.c"):
            R.kv("sha256 " + f, sha256_file(os.path.join(PKG, f)))
        if self.a.quick:
            R.note("QUICK MODE — smoke test of the script only; results are not install_3b evidence.")
        ok1 = self.I1()
        if not ok1:
            return
        self.I2()
        if self.a.demo:
            try:
                self.I3()
            except Exception as e:  # noqa
                R.note("I3 aborted: %r" % e)
                R.set_status("I3", "FAIL", "exception")
        else:
            R.set_status("I3", "SKIP", "--demo not given")
        if self.flags is None:
            R.note("Flags not fixed by I3; toys use rung-1 flags provisionally.")
            self.flags = FLAG_LADDER[-1]["extra"]
            self.bc_tag = "rung%d" % FLAG_LADDER[-1]["rung"]
        if "I3" in R.status and R.status["I3"][0] in ("PASS", "QUICK"):
            for name, f in (("I4", self.I4),):
                try:
                    f()
                except Exception as e:  # noqa
                    R.note("%s aborted: %r" % (name, e))
                    R.set_status(name, "FAIL", "exception")
        else:
            R.set_status("I4", "SKIP", "needs I3")
        for name, f in (("I5", self.I5), ("I6", self.I6), ("I7", self.I7)):
            if name in self.a.skip:
                R.set_status(name, "SKIP", "--skip")
                continue
            try:
                f()
            except Exception as e:  # noqa
                import traceback
                R.note("%s aborted: %r\n%s" % (name, e, traceback.format_exc()[-1500:]))
                R.set_status(name, "FAIL", "exception")
        self.write_cmd()


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--mode", choices=["host-only", "native", "docker"], required=True)
    ap.add_argument("--image", default="klee/klee:3.3")
    ap.add_argument("--demo", help="samples_demo.tgz or the extracted samples_demo directory")
    ap.add_argument("--out", default="install_3b_out")
    ap.add_argument("--workers", type=int, default=2, help="parallel compile jobs in I3 (not used for KLEE runs)")
    ap.add_argument("--quick", action="store_true", help="smoke test on a small subset with the same code paths")
    ap.add_argument("--skip", nargs="*", default=[], choices=["I5", "I6", "I7"])
    a = ap.parse_args()
    if a.mode == "docker" and not shutil.which(os.environ.get("DOCKER", "docker")):
        sys.exit("docker not found")
    # rule (ch3_start §6): never two concurrent runs; refuse to start while any klee process exists
    rc, ps = sh(["pgrep", "-a", "-x", "klee"])
    if rc == 0 and ps.strip():
        sys.exit("A klee process is already running:\n%s\nRefusing to start (no two concurrent runs)." % ps)
    os.makedirs(a.out, exist_ok=True)
    lockf = open(os.path.join(a.out, ".install_3b.lock"), "w")
    try:
        fcntl.flock(lockf, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        sys.exit("another install_checks_3b.py is using %s" % a.out)
    c = Checks(a)
    try:
        c.run()
    finally:
        d = c.R.save()
        print("\ninstall_3b.txt sha256 = %s" % d)
        print("outputs in %s" % os.path.abspath(a.out))


if __name__ == "__main__":
    main()
