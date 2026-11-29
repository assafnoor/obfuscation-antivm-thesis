def identity(name, checks, note=""):
    """checks: list of (origin, recipe, bool, detail)"""
    n = len(checks)
    bad = [(o, r, d) for o, r, okk, d in checks if not okk]
    k = len(bad)
    lo, hi = wilson(k, n)
    IDENT[name] = {"n": n, "violations": k, "rate_wilson95": [lo, hi], "violators": bad[:40], "note": note}
    say(f"  {name}: {n - k}/{n} hold; violations {k} (rate 95% Wilson [{lo}, {hi}]) {note}")
    if bad:
        say("     e.g.", bad[:6])

