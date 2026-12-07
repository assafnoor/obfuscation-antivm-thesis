#!/usr/bin/env python3
"""Detection: training, prediction and analysis (PREREG_3.3 §5; amendment Т2 draft in the dev log).

  detect33.py train   <features_train.csv> <model.pkl>          # pilot
  detect33.py predict <model.pkl> <features.csv> <pred.csv>      # confirm / real layers
  detect33.py analyze <pred_confirm.csv> [<pred_real.csv>] <out_prefix> [--B 10000]

Models (§5.3), one per family (binary relevance), families AO, F, EA, SP:
  rf   : RandomForestClassifier(random_state=2026); n_estimators in {200, 500}, max_depth in {None, 10},
         chosen per family by mean F1 over GroupKFold(5) on the training units (ties -> first in grid order)
  rule : one feature + one threshold + direction per family, chosen on the whole training set by F1
         (thresholds = midpoints between consecutive distinct values; ties -> column order, '>=' first,
         smaller threshold)
  zero : the most frequent label of the family in the training set
Analysis (§5.4–5.5): macro-F1 = mean of the four binary F1 values (positive class 1, zero_division 0).
  H12: macro-F1(rf) - macro-F1(rule) on confirm; bootstrap over origins (paired, same resample for both).
  H13: macro-F1(rf, real layers) - macro-F1(rf, confirm restricted to the 15 shared scenarios + NONE);
       independent bootstrap of confirm origins and real-layer functions.
  Bootstrap: B = 10,000 resamples of units with replacement, random.Random(2026).  One-sided p-value
  p = (1 + #{diff_b <= 0}) / (B + 1) for H12 and (1 + #{diff_b >= 0}) / (B + 1) for H13; 95 % percentile
  interval reported.  Holm over H12–H17 is applied later, together with the removal tests.
Only rows with in_analysis == 1 are used.  No feature reads a name (irfeat).
"""
import csv, json, math, pickle, random, sys
import numpy as np

FAM = ("AO", "F", "EA", "SP")
GRID = [(200, None), (200, 10), (500, None), (500, 10)]
SEED = 2026
REAL15 = {"AO_k1", "AO_k2", "AO_k4", "AO_k8", "F_sb", "F_sc", "F_gb", "F_sbS", "EA_R1", "EA_R2", "SP", "SP_top",
          "AO-F", "F-AO", "EA-F", "F-EA", "NONE"}


def load(path):
    rows = list(csv.DictReader(open(path)))
    cols = list(rows[0].keys())
    feat = cols[cols.index("SP") + 1:]
    rows = [r for r in rows if r["in_analysis"] == "1"]
    X = np.array([[float(r[c]) for c in feat] for r in rows], dtype=float)
    Y = np.array([[int(r[f]) for f in FAM] for r in rows], dtype=int)
    return rows, feat, X, Y


def f1(y, p):
    tp = int(np.sum((y == 1) & (p == 1))); fp = int(np.sum((y == 0) & (p == 1))); fn = int(np.sum((y == 1) & (p == 0)))
    return 0.0 if tp == 0 else 2 * tp / (2 * tp + fp + fn)


def best_rule(X, y, feat):
    best = (-1.0, None)
    for j, name in enumerate(feat):
        x = X[:, j]
        u = np.unique(x)
        if len(u) < 2:
            continue
        ths = (u[:-1] + u[1:]) / 2.0
        for direction in (">=", "<="):
            for t in ths:
                p = (x >= t) if direction == ">=" else (x <= t)
                s = f1(y, p.astype(int))
                if s > best[0] + 1e-12:
                    best = (s, {"feature": name, "index": j, "threshold": float(t), "direction": direction, "train_f1": s})
    return best[1]


def apply_rule(rule, X):
    x = X[:, rule["index"]]
    return ((x >= rule["threshold"]) if rule["direction"] == ">=" else (x <= rule["threshold"])).astype(int)


def train(fin, fout):
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.model_selection import GroupKFold
    rows, feat, X, Y = load(fin)
    groups = np.array([r["unit"] for r in rows])
    gkf = GroupKFold(n_splits=5)
    folds = list(gkf.split(X, Y[:, 0], groups))
    for tr, te in folds:   # leakage guard: no unit on both sides
        assert not (set(groups[tr]) & set(groups[te]))
    model = {"features": feat, "families": FAM, "rf": {}, "cv": {}, "rule": {}, "zero": {}, "n_train": len(rows),
             "n_units": len(set(groups))}
    for k, fam in enumerate(FAM):
        y = Y[:, k]
        cv = []
        for (ne, md) in GRID:
            scores = []
            for tr, te in folds:
                clf = RandomForestClassifier(n_estimators=ne, max_depth=md, random_state=SEED, n_jobs=2)
                clf.fit(X[tr], y[tr])
                scores.append(f1(y[te], clf.predict(X[te])))
            cv.append({"n_estimators": ne, "max_depth": md, "fold_f1": scores, "mean_f1": float(np.mean(scores))})
        best = max(range(len(GRID)), key=lambda i: (cv[i]["mean_f1"], -i))
        ne, md = GRID[best]
        clf = RandomForestClassifier(n_estimators=ne, max_depth=md, random_state=SEED, n_jobs=2).fit(X, y)
        model["rf"][fam] = clf
        model["cv"][fam] = {"grid": cv, "chosen": {"n_estimators": ne, "max_depth": md}}
        model["rule"][fam] = best_rule(X, y, feat)
        model["zero"][fam] = int(np.mean(y) > 0.5)
    pickle.dump(model, open(fout, "wb"))
    summary = {"n_train": model["n_train"], "n_units": model["n_units"],
               "chosen": {f: model["cv"][f]["chosen"] for f in FAM},
               "cv_mean_f1": {f: max(g["mean_f1"] for g in model["cv"][f]["grid"]) for f in FAM},
               "rule": {f: {k: v for k, v in model["rule"][f].items() if k != "index"} for f in FAM},
               "zero": model["zero"],
               "rf_importance_top10": {f: sorted(zip(feat, map(float, model["rf"][f].feature_importances_)),
                                                 key=lambda t: -t[1])[:10] for f in FAM}}
    json.dump(summary, open(fout + ".json", "w"), indent=1)
    print(json.dumps(summary, indent=1))


def predict(fmodel, fin, fout):
    model = pickle.load(open(fmodel, "rb"))
    rows, feat, X, Y = load(fin)
    if feat != model["features"]:
        sys.exit("feature columns differ from the training table")
    out = {}
    for fam in FAM:
        out["rf_" + fam] = model["rf"][fam].predict(X).astype(int)
        out["rule_" + fam] = apply_rule(model["rule"][fam], X)
        out["zero_" + fam] = np.full(len(rows), model["zero"][fam], dtype=int)
    meta = [c for c in rows[0] if c.startswith("meta_")]
    with open(fout, "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["key", "unit", "layer", "scenario", *meta, *FAM, *out.keys()])
        for i, r in enumerate(rows):
            w.writerow([r["key"], r["unit"], r["layer"], r["scenario"], *[r[m] for m in meta], *Y[i], *[out[k][i] for k in out]])
    print(json.dumps({"rows": len(rows), "file": fout}))


# ------------------------------------------------------------------ analysis
def read_pred(path):
    rows = list(csv.DictReader(open(path)))
    units = sorted({r["unit"] for r in rows})
    idx = {u: [i for i, r in enumerate(rows) if r["unit"] == u] for u in units}
    Y = np.array([[int(r[f]) for f in FAM] for r in rows])
    P = {m: np.array([[int(r[f"{m}_{f}"]) for f in FAM] for r in rows]) for m in ("rf", "rule", "zero")}
    return rows, units, idx, Y, P


def macro(Y, Pm, sel=None):
    if sel is not None:
        Y, Pm = Y[sel], Pm[sel]
    per = [f1(Y[:, k], Pm[:, k]) for k in range(len(FAM))]
    return float(np.mean(per)), per


def balanced_acc(y, p):
    pos, neg = y == 1, y == 0
    tpr = np.mean(p[pos] == 1) if pos.any() else float("nan")
    tnr = np.mean(p[neg] == 0) if neg.any() else float("nan")
    return float((tpr + tnr) / 2)


def boot_indices(units, idx, rng):
    pick = [units[rng.randrange(len(units))] for _ in units]
    return np.array([i for u in pick for i in idx[u]], dtype=int)


def analyze(pc, pr, prefix, B):
    rng = random.Random(SEED)
    res = {"B": B, "seed": SEED}
    rows, units, idx, Y, P = read_pred(pc)
    res["confirm"] = {"n_samples": len(rows), "n_units": len(units)}
    for m in ("rf", "rule", "zero"):
        mf, per = macro(Y, P[m])
        res["confirm"][m] = {"macro_f1": mf, "f1": dict(zip(FAM, per))}
    # H12 (paired bootstrap over origins)
    obs = res["confirm"]["rf"]["macro_f1"] - res["confirm"]["rule"]["macro_f1"]
    d = []
    for _ in range(B):
        s = boot_indices(units, idx, rng)
        d.append(macro(Y, P["rf"], s)[0] - macro(Y, P["rule"], s)[0])
    d = np.array(d)
    res["H12"] = {"diff": obs, "ci95": [float(np.percentile(d, 2.5)), float(np.percentile(d, 97.5))],
                  "p_one_sided": float((1 + np.sum(d <= 0)) / (B + 1))}
    # descriptive: per scenario, per-family accuracy of rf
    by = {}
    for i, r in enumerate(rows):
        by.setdefault(r["scenario"], []).append(i)
    res["confirm"]["per_scenario_rf_label_accuracy"] = {
        sc: {f: float(np.mean(P["rf"][ii, k] == Y[ii, k])) for k, f in enumerate(FAM)} for sc, ii in sorted(by.items())}
    lvl = [c for c in rows[0] if c == "meta_level"]
    if lvl:   # descriptive: rf macro-F1 by complexity level C and size level S (level string "O1/C1/S4")
        for part, pos in (("C", 1), ("S", 2)):
            g = {}
            for i, r in enumerate(rows):
                v = r["meta_level"].split("/")[pos] if r["meta_level"].count("/") == 2 else "NA"
                g.setdefault(v, []).append(i)
            res["confirm"][f"rf_macro_f1_by_{part}"] = {k: macro(Y, P["rf"], np.array(v))[0] for k, v in sorted(g.items())}
    if pr:
        rrows, runits, ridx, RY, RP = read_pred(pr)
        csel = np.array([i for i, r in enumerate(rows) if r["scenario"] in REAL15], dtype=int)
        cunits = sorted({rows[i]["unit"] for i in csel})
        cidx = {u: [i for i in csel if rows[i]["unit"] == u] for u in cunits}
        if any(r["scenario"] not in REAL15 for r in rrows):
            sys.exit("real-layer predictions contain scenarios outside the 15 shared ones")
        mc = macro(Y, P["rf"], csel)[0]; mr = macro(RY, RP["rf"])[0]
        d = []
        for _ in range(B):
            s1 = boot_indices(cunits, cidx, rng); s2 = boot_indices(runits, ridx, rng)
            d.append(macro(RY, RP["rf"], s2)[0] - macro(Y, P["rf"], s1)[0])
        d = np.array(d)
        res["real"] = {"n_samples": len(rrows), "n_units": len(runits)}
        for m in ("rf", "rule", "zero"):
            mf, per = macro(RY, RP[m])
            res["real"][m] = {"macro_f1": mf, "f1": dict(zip(FAM, per)),
                              "balanced_accuracy": {f: balanced_acc(RY[:, k], RP[m][:, k]) for k, f in enumerate(FAM)}}
        res["confirm_restricted15"] = {"n_samples": int(len(csel)), "n_units": len(cunits), "rf_macro_f1": mc,
                                       "rf_balanced_accuracy": {f: balanced_acc(Y[csel, k], P["rf"][csel, k]) for k, f in enumerate(FAM)}}
        res["H13"] = {"diff_real_minus_confirm": mr - mc,
                      "ci95": [float(np.percentile(d, 2.5)), float(np.percentile(d, 97.5))],
                      "p_one_sided": float((1 + np.sum(d >= 0)) / (B + 1))}
    json.dump(res, open(prefix + ".json", "w"), indent=1)
    print(json.dumps({k: v for k, v in res.items() if k in ("H12", "H13")}, indent=1))


if __name__ == "__main__":
    a = sys.argv[1:]
    if a[0] == "train":
        train(a[1], a[2])
    elif a[0] == "predict":
        predict(a[1], a[2], a[3])
    elif a[0] == "analyze":
        B = int(a[a.index("--B") + 1]) if "--B" in a else 10000
        a = [x for x in a if x not in ("--B", str(B))]
        if len(a) == 3:
            analyze(a[1], None, a[2], B)
        else:
            analyze(a[1], a[2], a[3], B)
    else:
        sys.exit(__doc__)
