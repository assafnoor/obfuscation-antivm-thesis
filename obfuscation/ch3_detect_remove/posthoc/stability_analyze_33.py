#!/usr/bin/env python3
"""Stability of the EA step (PREREG_3.3 Т2.11; descriptive, no test).
Compares the pred arm of the main confirm run with its repeat on the 360 EA samples of the 30 stability origins.
  - agreement of the H16 success flag (m1 and m3 <= 1.2) per sample, with a Wilson 95 % interval;
  - the same agreement at m3 <= 1.0 and m3 <= 1.5;
  - McNemar for H16 (EA_R1..EA_R4, pred vs o2; o2 from the main run, it has no EA step) on this subset, both runs;
  - descriptive: how many samples changed m3 or the number of replaced trees.
usage: stability_analyze_33.py <confirm_out.jsonl> <stability_out.jsonl> <out.json>
"""
import json, math, sys

EA_SINGLE = ("EA_R1", "EA_R2", "EA_R3", "EA_R4")


def ok(a, t):
    return bool(a and not a.get("error") and a.get("m1") and a.get("m3") is not None and a["m3"] <= t)


def wilson(k, n, z=1.959963984540054):
    if n == 0: return [None, None]
    p = k / n; d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d; h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return [round(c - h, 4), round(c + h, 4)]


def mcnemar(pairs):
    b = sum(1 for x, y in pairs if x and not y); c = sum(1 for x, y in pairs if y and not x)
    n = b + c
    p = 1.0 if n == 0 else sum(math.comb(n, i) for i in range(b, n + 1)) / 2 ** n
    return {"n": len(pairs), "pred_success": sum(x for x, _ in pairs), "o2_success": sum(y for _, y in pairs), "b": b, "c": c, "p_one_sided": p}


def main():
    main_run = {json.loads(l)["key"]: json.loads(l) for l in open(sys.argv[1])}
    rep = {json.loads(l)["key"]: json.loads(l) for l in open(sys.argv[2])}
    keys = sorted(rep)
    assert all(k in main_run for k in keys)
    out = {"n": len(keys), "origins": len({rep[k]["unit"] for k in keys})}
    for t in (1.0, 1.2, 1.5):
        agree = sum(ok(main_run[k]["pred"], t) == ok(rep[k]["pred"], t) for k in keys)
        out[f"agree_m3_le_{t}"] = {"agree": agree, "rate": round(agree / len(keys), 4), "wilson95": wilson(agree, len(keys)),
                                    "success_main": sum(ok(main_run[k]["pred"], t) for k in keys),
                                    "success_repeat": sum(ok(rep[k]["pred"], t) for k in keys)}
    sing = [k for k in keys if rep[k]["scenario"] in EA_SINGLE]
    out["H16_subset_main"] = mcnemar([(ok(main_run[k]["pred"], 1.2), ok(main_run[k]["o2"], 1.2)) for k in sing])
    out["H16_subset_repeat"] = mcnemar([(ok(rep[k]["pred"], 1.2), ok(main_run[k]["o2"], 1.2)) for k in sing])
    ea = lambda r: (r["pred"].get("steps") or {}).get("EA") or {}
    out["m3_changed"] = sum(abs((main_run[k]["pred"].get("m3") or 0) - (rep[k]["pred"].get("m3") or 0)) > 1e-12 for k in keys)
    out["replaced_changed"] = sum(ea(main_run[k]).get("replaced") != ea(rep[k]).get("replaced") for k in keys)
    out["m1_main"] = sum(bool(main_run[k]["pred"].get("m1")) for k in keys)
    out["m1_repeat"] = sum(bool(rep[k]["pred"].get("m1")) for k in keys)
    flips = [(k, round(main_run[k]["pred"]["m3"], 3), round(rep[k]["pred"]["m3"], 3)) for k in keys
             if ok(main_run[k]["pred"], 1.2) != ok(rep[k]["pred"], 1.2)]
    out["flips_at_1.2"] = flips
    json.dump(out, open(sys.argv[3], "w"), indent=1)
    print(json.dumps({k: v for k, v in out.items() if k != "flips_at_1.2"}, indent=1))
    print("flips at 1.2:", flips)


if __name__ == "__main__":
    main()
