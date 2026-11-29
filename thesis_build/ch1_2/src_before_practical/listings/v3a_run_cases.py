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


OBJ_RE = re.compile(r"(?<![\w./+-])(src/[\w./+-]+\.o)(?![\w.])")
