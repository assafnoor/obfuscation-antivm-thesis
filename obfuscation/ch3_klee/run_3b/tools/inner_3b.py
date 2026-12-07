#!/usr/bin/env python3
"""inner_3b.py — runs INSIDE the KLEE environment (natively, or inside the KLEE Docker container).

Sub-commands (all write one JSON result file; nothing is printed that the caller must parse):
  probe       versions, tool paths, `klee --help` text, include dir
  compile     compile a job list of C files to bitcode (and optionally to native, run on inputs)
  link        llvm-link sample.bc + harness.bc, list undefined symbols
  klee-run    one KLEE run with wall time, rusage (os.wait4), CPU pinning, external time enforcement

Standard library only; compatible with Python >= 3.8 (the KLEE image may ship an older Python).
"""
import argparse
import glob
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor


def sh(cmd, timeout=120, **kw):
    """Run a command, return (rc, stdout+stderr text). Never raises on non-zero exit."""
    try:
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           timeout=timeout, **kw)
        return p.returncode, p.stdout.decode("utf-8", "replace")
    except FileNotFoundError as e:
        return 127, "not found: %s" % e
    except subprocess.TimeoutExpired:
        return 124, "timeout after %ss" % timeout


def write_json(path, obj):
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(obj, f, indent=1, sort_keys=True)
    os.replace(tmp, path)


# ----------------------------------------------------------------------------- probe

def llvm_major_of(text):
    m = re.search(r"(?:LLVM|clang) version (\d+)\.", text)
    return int(m.group(1)) if m else None


def find_tool(names, globs_, want_major=None, version_flag="--version"):
    """Return (path, version_text) of the first candidate whose LLVM major matches want_major."""
    cands = []
    for n in names:
        p = shutil.which(n)
        if p:
            cands.append(p)
    for g in globs_:
        cands.extend(sorted(glob.glob(g)))
    seen, first = set(), None
    for c in cands:
        rc_ = os.path.realpath(c)
        if rc_ in seen:
            continue
        seen.add(rc_)
        rc, out = sh([c, version_flag], timeout=30)
        if rc != 0:
            continue
        if first is None:
            first = (c, out)
        if want_major is None or llvm_major_of(out) == want_major:
            return c, out
    return first if first else (None, "")


def cmd_probe(a):
    res = {"python": sys.version.split()[0], "env_PATH": os.environ.get("PATH", "")}
    klee = os.environ.get("KLEE_BIN") or shutil.which("klee")
    res["klee"] = klee
    if not klee:
        write_json(a.out, res)
        return
    rc, ver = sh([klee, "--version"], timeout=60)
    res["klee_version_rc"], res["klee_version_text"] = rc, ver
    m = re.search(r"KLEE (\d+\.\d+(?:\.\d+)?)", ver)
    res["klee_version"] = m.group(1) if m else None
    res["klee_llvm_major"] = llvm_major_of(ver)
    m = re.search(r"LLVM version (\S+)", ver)
    res["klee_llvm_version"] = m.group(1) if m else None
    rc, hlp = sh([klee, "--help"], timeout=60)
    res["klee_help_rc"], res["klee_help"] = rc, hlp
    rc, hlph = sh([klee, "--help-hidden"], timeout=60)
    res["klee_help_hidden_rc"], res["klee_help_hidden"] = rc, hlph
    kdir = os.path.dirname(os.path.realpath(klee))
    maj = res["klee_llvm_major"]
    llvm_globs = ["/tmp/llvm-*-install*/bin/%s", "/usr/lib/llvm-%s/bin/%%s" % maj if maj else "",
                  "/usr/local/bin/%s", "/opt/llvm*/bin/%s"]
    llvm_globs = [g for g in llvm_globs if g]

    def tool(base):
        names = [os.environ.get(base.upper().replace("-", "_"), ""), base]
        if maj:
            names.insert(1, "%s-%d" % (base, maj))
        names = [n for n in names if n]
        return find_tool(names, [g % base for g in llvm_globs], want_major=maj)

    for base in ("clang", "llvm-link", "llvm-nm", "llvm-dis"):
        p, out = tool(base)
        res[base.replace("-", "_")] = p
        res[base.replace("-", "_") + "_version_text"] = out
        res[base.replace("-", "_") + "_major"] = llvm_major_of(out)
    for t in ("ktest-tool", "klee-stats"):
        p = shutil.which(t) or (os.path.join(kdir, t) if os.path.exists(os.path.join(kdir, t)) else None)
        res[t.replace("-", "_")] = p
    inc = os.environ.get("KLEE_INCLUDE")
    if not inc:
        for c in [os.path.join(kdir, "..", "include"), "/home/klee/klee_src/include",
                  os.path.join(kdir, "..", "..", "include"), "/usr/local/include", "/usr/include"] + \
                 sorted(glob.glob("/opt/klee*/include")) + sorted(glob.glob("/home/*/klee*/include")):
            if os.path.exists(os.path.join(c, "klee", "klee.h")):
                inc = os.path.realpath(c)
                break
    res["klee_include"] = inc
    # solver binaries / libraries (informational)
    for b, flag in (("z3", "--version"), ("stp", "--version")):
        p = shutil.which(b)
        res[b] = p
        res[b + "_version_text"] = sh([p, flag], timeout=30)[1] if p else ""
    rc, ld = sh(["ldd", "--version"], timeout=30)
    res["glibc_text"] = ld.splitlines()[0] if ld else ""
    if klee:
        rc, out = sh(["ldd", os.path.realpath(klee)], timeout=30)
        res["klee_ldd"] = out
    res["taskset"] = shutil.which("taskset")
    res["gcc_in_env"] = shutil.which("gcc")
    write_json(a.out, res)


# ----------------------------------------------------------------------------- compile

SHIM_C = r"""
/* native-run shim for the clang/gcc agreement check only (never linked into KLEE runs):
   glibc < 2.38 has no __isoc23_strtoul; base-10 behaviour of both functions is identical. */
unsigned long strtoul(const char *, char **, int);
unsigned long __isoc23_strtoul(const char *s, char **e, int b) { return strtoul(s, e, b); }
"""


def compile_one(job, clang, inputs, native, workdir):
    r = {"id": job["id"]}
    cmd = [clang] + job["flags"] + ["-o", job["out_bc"], job["src"]]
    r["cmd"] = cmd
    t0 = time.monotonic()
    rc, out = sh(cmd, timeout=600)
    r["bc_rc"], r["bc_s"] = rc, round(time.monotonic() - t0, 3)
    r["errors"] = sorted(set(re.findall(r"error: ([^\n]*)", out)))[:20]
    r["n_errors"] = len(re.findall(r"error: ", out))
    r["warnings"] = sorted(set(re.sub(r"\s*\[-W[^\]]*\]$", "", w)
                               for w in re.findall(r"warning: ([^\n]*)", out)))[:20]
    r["n_warnings"] = len(re.findall(r"warning: ", out))
    if rc == 0 and native:
        exe = job["out_bc"][:-3] + ".native"
        shim = os.path.join(workdir, "shim_isoc23.c")
        rc2, out2 = sh([clang, "-O0", "-w", "-o", exe, job["out_bc"], shim], timeout=600)
        r["native_rc"] = rc2
        if rc2 != 0:
            r["native_err"] = out2[-2000:]
        else:
            outs = []
            for x in inputs:
                rc3, o3 = sh([exe, str(x)], timeout=10)
                outs.append([rc3, o3.strip()])
            r["native_outputs"] = outs
            try:
                os.remove(exe)
            except OSError:
                pass
    return r


def cmd_compile(a):
    with open(a.jobs) as f:
        spec = json.load(f)
    jobs, clang = spec["jobs"], spec["clang"]
    native, inputs = spec.get("native", False), spec.get("inputs", [])
    workdir = os.path.dirname(os.path.abspath(a.out))
    if native:
        with open(os.path.join(workdir, "shim_isoc23.c"), "w") as f:
            f.write(SHIM_C)
    for j in jobs:
        os.makedirs(os.path.dirname(j["out_bc"]), exist_ok=True)
    n = max(1, min(int(spec.get("workers", 2)), os.cpu_count() or 1))
    with ThreadPoolExecutor(max_workers=n) as ex:
        results = list(ex.map(lambda j: compile_one(j, clang, inputs, native, workdir), jobs))
    write_json(a.out, {"results": results, "workers": n})


# ----------------------------------------------------------------------------- link

def cmd_link(a):
    with open(a.jobs) as f:
        spec = json.load(f)
    out = []
    for j in spec["jobs"]:
        r = {"id": j["id"]}
        rc, txt = sh([spec["llvm_link"]] + j["inputs"] + ["-o", j["out"]], timeout=300)
        r["link_rc"] = rc
        if rc != 0:
            r["link_err"] = txt[-2000:]
        elif spec.get("llvm_nm"):
            rc2, nm = sh([spec["llvm_nm"], "--undefined-only", j["out"]], timeout=120)
            r["undefined"] = sorted(set(l.split()[-1] for l in nm.splitlines() if l.strip())) if rc2 == 0 else None
            rc3, nmd = sh([spec["llvm_nm"], "--defined-only", j["out"]], timeout=120)
            if rc3 == 0:
                defs = set(l.split()[-1] for l in nmd.splitlines() if l.strip())
                r["defines_isoc23_strtoul"] = "__isoc23_strtoul" in defs
                r["defines_printf"] = "printf" in defs
        if not spec.get("keep", True) and rc == 0:
            os.remove(j["out"])
        out.append(r)
    write_json(a.out, {"results": out})


# ----------------------------------------------------------------------------- klee-run

def cmd_klee_run(a):
    """One KLEE run. Wall time = monotonic clock from fork to reap of the klee process.
    External enforcement: SIGINT at --hard-limit seconds, SIGKILL 60 s later (like KLEE's --watchdog,
    but without its gdb step)."""
    cmd = a.cmd
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    pin = None
    if a.cpu is not None:
        ts = shutil.which("taskset")
        if ts:
            cmd = [ts, "-c", str(a.cpu)] + cmd
            pin = "taskset"
        else:
            pin = "sched_setaffinity"
    res = {"cmd": cmd, "pin_method": pin, "cpu": a.cpu, "hard_limit_s": a.hard_limit}
    log = open(a.log, "wb")

    def pre():
        if pin == "sched_setaffinity":
            os.sched_setaffinity(0, {int(a.cpu)})

    t0 = time.monotonic()
    p = subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT, preexec_fn=pre,
                         start_new_session=True)
    got_int = []

    def on_int(signum, frame):
        # A SIGINT meant for this run (Ctrl-C, safety stop) is forwarded to klee; the runner keeps
        # waiting so that wall time, rusage and the outcome are still recorded.
        got_int.append(round(time.monotonic() - t0, 3))
        try:
            os.kill(p.pid, signal.SIGINT)
        except OSError:
            pass

    signal.signal(signal.SIGINT, on_int)
    sent_int = sent_kill = None
    cpus_allowed = None
    status = ru = None
    while True:
        pid, status, ru = os.wait4(p.pid, os.WNOHANG)
        if pid == p.pid:
            break
        el = time.monotonic() - t0
        if cpus_allowed is None and el > 0.3:
            # find the klee process (taskset execs klee in place, so same pid)
            try:
                with open("/proc/%d/status" % p.pid) as f:
                    for line in f:
                        if line.startswith("Cpus_allowed_list"):
                            cpus_allowed = line.split(":", 1)[1].strip()
            except OSError:
                cpus_allowed = "unreadable"
        if a.hard_limit and el > a.hard_limit and sent_int is None:
            try:
                os.kill(p.pid, signal.SIGINT)
            except OSError:
                pass
            sent_int = round(el, 3)
        if a.hard_limit and sent_int is not None and el > a.hard_limit + 60 and sent_kill is None:
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except OSError:
                pass
            sent_kill = round(el, 3)
        time.sleep(0.2)
    wall = time.monotonic() - t0
    log.close()
    res.update({
        "wall_s": round(wall, 3),
        "returncode": os.waitstatus_to_exitcode(status) if hasattr(os, "waitstatus_to_exitcode")
        else (os.WEXITSTATUS(status) if os.WIFEXITED(status) else -os.WTERMSIG(status)),
        "signaled": os.WIFSIGNALED(status),
        "term_signal": os.WTERMSIG(status) if os.WIFSIGNALED(status) else None,
        "max_rss_kb": ru.ru_maxrss,          # Linux: kilobytes; includes waited-for children (forked solver)
        "utime_s": round(ru.ru_utime, 3), "stime_s": round(ru.ru_stime, 3),
        "ext_sigint_at_s": sent_int, "ext_sigkill_at_s": sent_kill,
        "cpus_allowed_list": cpus_allowed,
        "runner_got_sigint_at_s": got_int[0] if got_int else None,
    })
    p.returncode = res["returncode"]
    write_json(a.out, res)


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="sub", required=True)
    s = sub.add_parser("probe"); s.add_argument("--out", required=True); s.set_defaults(f=cmd_probe)
    s = sub.add_parser("compile"); s.add_argument("--jobs", required=True); s.add_argument("--out", required=True)
    s.set_defaults(f=cmd_compile)
    s = sub.add_parser("link"); s.add_argument("--jobs", required=True); s.add_argument("--out", required=True)
    s.set_defaults(f=cmd_link)
    s = sub.add_parser("klee-run")
    s.add_argument("--out", required=True); s.add_argument("--log", required=True)
    s.add_argument("--cpu", type=int); s.add_argument("--hard-limit", type=float, default=0)
    s.add_argument("cmd", nargs=argparse.REMAINDER)
    s.set_defaults(f=cmd_klee_run)
    a = ap.parse_args()
    a.f(a)


if __name__ == "__main__":
    main()
