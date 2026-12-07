#!/usr/bin/env python3
"""Т2.12 pilot (descriptive second evaluation): only arms oracle and o2 were run.
To apply the frozen removal_analyze.py / removal_xcheck.py WITHOUT changes, copy arm 'oracle' into the
field 'pred' of every row. Nothing else is changed. The outputs are descriptive only (no decisions):
'pred' in their output means 'oracle' here.
  pilot_oracle_as_pred_33.py <out.jsonl> <out_as_pred.jsonl>
"""
import json, sys
src, dst = sys.argv[1], sys.argv[2]
n = 0
with open(dst, "w") as f:
    for line in open(src):
        r = json.loads(line)
        assert "pred" not in r and "oracle" in r, r.get("key")
        r["pred"] = r["oracle"]
        f.write(json.dumps(r) + "\n"); n += 1
print("rows", n)
