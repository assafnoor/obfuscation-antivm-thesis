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
# [...] строки 125-165 опущены
# H2 identities (m2)
k_sb, k_sc, k_gb, k_sbS = [], [], [], []
for o in O:
    m = M[o, "F_sb"]; v = last(o, "F_sb")["V"]; k_sb.append((o, "F_sb", v == V0[o] + m + 1, f"V={v} pred={V0[o]+m+1} m={m}"))
    m = M[o, "F_sc"]; v = last(o, "F_sc")["V"]; k_sc.append((o, "F_sc", v == 0 + m + 2, f"V={v} pred={m+2} m={m}"))
    m = M[o, "F_gb"]; v = last(o, "F_gb")["V"]; k_gb.append((o, "F_gb", v == V0[o] + m, f"V={v} pred={V0[o]+m} m={m}"))
    m = M[o, "F_sbS"]; v = last(o, "F_sbS")["V"]; k_sbS.append((o, "F_sbS", v == V0[o] + m + 1, f"V={v} pred={V0[o]+m+1} m_S={m}"))
identity("H2/m2 F_sb: V = V0 + m + 1", k_sb)
identity("H2/m2 F_sc: V = d_sw + m + 2", k_sc)
identity("H2/m2 F_gb: V = V0 + m   (= B6)", k_gb)
identity("H2/m2 F_sbS: V = V0 + m_S + 1", k_sbS)
