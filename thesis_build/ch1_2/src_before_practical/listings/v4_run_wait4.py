def run(cmd, cwd=None, log=None, env=None, timeout=None, stdin=None):
    """run a command; return (rc, stdout_text, wall_s, max_rss_kb). stdout+stderr -> log when given.
    Uses os.wait4 for rusage (peak RSS); works without /usr/bin/time (R28)."""
    if isinstance(cmd, str):
        argv = ["/bin/sh", "-c", cmd]
    else:
        argv = list(cmd)
    t0 = time.time()
    try:
        p = subprocess.Popen(argv, cwd=cwd, env=env,
                             stdin=subprocess.PIPE if stdin is not None else subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace")
    except FileNotFoundError as e:
        return 127, str(e), 0.0, 0
    out_parts = []
    try:
        if stdin is not None:
            p.stdin.write(stdin)
        if p.stdin:
            p.stdin.close()
    except BrokenPipeError:
        pass
    # read with timeout via communicate-like loop using wait4 for rusage
    import threading
    def _reader():
        try:
            out_parts.append(p.stdout.read())
        except Exception:
            out_parts.append("")
    th = threading.Thread(target=_reader); th.start()
    rss = 0; rc = None
    try:
        if timeout:
            th.join(timeout)
            if th.is_alive():
                p.kill()
                rc = 124
        pid, status, ru = os.wait4(p.pid, 0)
        if rc is None:
            rc = os.waitstatus_to_exitcode(status) if hasattr(os, "waitstatus_to_exitcode") else (status & 0x7f or (status >> 8))
        rss = getattr(ru, "ru_maxrss", 0)
    except ChildProcessError:
        rc = p.poll() if p.poll() is not None else 0
    th.join()  # ensure all stdout is read before we use it (avoid a reaper/reader race)
    wall = time.time() - t0
    out = (out_parts[0] if out_parts else "") or ""
    if log:
        with open(log, "a") as f:
            f.write(f"$ {cmd if isinstance(cmd, str) else shlex.join(cmd)}\n# cwd={cwd} rc={rc} t={wall:.1f}s rss={rss}KB\n{out}\n")
    return rc, out, wall, rss


