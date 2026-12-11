"""Windowed behavioural features for JSONL audit logs."""
import json, math
from collections import Counter, defaultdict
from datetime import datetime, timezone, timedelta
from pathlib import Path

EVENTS = ("access_denied","sample_rejected","analysis_failed","model_integrity_failure",
"model_rollback","keystore_unlock_failed","key_destroyed","decryption_failed",
"audit_integrity_failure","circuit_opened","environment_failed","backup_failed",
"backup_verify_failed","restore_failed","health_state_changed")
CATEGORIES = ("access","input","analysis","model","crypto","audit","availability","unknown")
FEATURES = ("event_count","events_per_minute","unique_events","unique_categories",
"unique_roles","unique_resources","failure_rate","denied_rate","critical_count",
"severity_mean","event_entropy","dominant_event_share","night_ratio",
"inter_event_mean","inter_event_max","inter_event_std","same_event_run_max",
"role_switches",*(f"category__{x}" for x in CATEGORIES),*(f"event__{x}" for x in EVENTS))
META = ("window_start","actor","host")
def parse_ts(s):
    try:
        d=datetime.fromisoformat(str(s).replace("Z","+00:00"))
        return (d if d.tzinfo else d.replace(tzinfo=timezone.utc)).astimezone(timezone.utc)
    except (ValueError,TypeError): return None
def read_jsonl(path):
    with Path(path).open(encoding="utf-8") as f:
        for n,line in enumerate(f,1):
            if line.strip():
                try: x=json.loads(line)
                except json.JSONDecodeError as e: raise ValueError(f"{path}:{n}: invalid JSON") from e
                if not isinstance(x,dict): raise ValueError(f"{path}:{n}: expected object")
                yield x
def extract(records, window_minutes=5, utc_offset_hours=3):
    if not 1 <= window_minutes <= 1440: raise ValueError("invalid window_minutes")
    groups=defaultdict(list); seconds=window_minutes*60
    for r in records:
        dt=parse_ts(r.get("ts"))
        if dt is None: continue
        actor=str(r.get("actor") or "<unknown>")[:128]; host=str(r.get("host") or "<unknown>")[:255]
        bucket=int(dt.timestamp())//seconds*seconds
        groups[(actor,host,bucket)].append((dt,r))
    out=[]
    category_map={"access":"access","access_denied":"access","access_granted":"access",
    "sample_submitted":"input","sample_rejected":"input","report_sanitized":"input",
    "analysis_completed":"analysis","analysis_failed":"analysis","model_loaded":"model",
    "model_integrity_failure":"model","model_rollback":"model","training_resumed":"model",
    "key_destroyed":"crypto","key_rotated":"crypto","keystore_unlock_failed":"crypto",
    "keystore_passphrase_changed":"crypto","decryption_failed":"crypto",
    "audit_integrity_failure":"audit","audit_verified":"audit","circuit_opened":"availability",
    "environment_failed":"availability","cape_failover":"availability","backup_failed":"availability",
    "backup_verify_failed":"availability","restore_failed":"availability","health_state_changed":"availability"}
    for (actor,host,bucket),items in sorted(groups.items(),key=lambda z:z[0][2]):
        items.sort(key=lambda z:(z[0],int(z[1].get("seq") or 0)))
        ts=[x[0] for x in items]; rs=[x[1] for x in items]; names=[str(r.get("event") or "unknown")[:96] for r in rs]
        ec=Counter(names); cats=Counter(category_map.get(n,"unknown") for n in names); n=len(rs)
        outcomes=[str(r.get("outcome") or "").lower() for r in rs]
        sev=[]
        for r in rs:
            try: v=float(r.get("sev",6)); sev.append(v if math.isfinite(v) else 6)
            except (TypeError,ValueError): sev.append(6)
        gaps=[max(0,(b-a).total_seconds()) for a,b in zip(ts,ts[1:])]
        hours=[(t+timedelta(hours=utc_offset_hours)).hour for t in ts]
        run=mx=1; switches=0
        roles=[str(r.get("role") or "") for r in rs]
        for i in range(1,n):
            run=run+1 if names[i]==names[i-1] else 1; mx=max(mx,run)
            switches += roles[i]!=roles[i-1]
        resources={str(r.get("details",{}).get("resource")) for r in rs if isinstance(r.get("details"),dict) and r["details"].get("resource") is not None}
        total=sum(ec.values()); entropy=-sum((v/total)*math.log2(v/total) for v in ec.values())
        row={"window_start":datetime.fromtimestamp(bucket,timezone.utc).isoformat(),"actor":actor,"host":host,
        "event_count":n,"events_per_minute":n/window_minutes,"unique_events":len(ec),"unique_categories":len(cats),
        "unique_roles":len(set(roles)-{""}),"unique_resources":len(resources),
        "failure_rate":sum(x in ("failure","error") for x in outcomes)/n,
        "denied_rate":sum(x in ("denied","unauthorized","unauthorised") for x in outcomes)/n,
        "critical_count":sum(x<=2 for x in sev),"severity_mean":sum(sev)/n,"event_entropy":entropy,
        "dominant_event_share":max(ec.values())/n,"night_ratio":sum(h<8 or h>=20 for h in hours)/n,
        "inter_event_mean":sum(gaps)/len(gaps) if gaps else 0,
        "inter_event_max":max(gaps) if gaps else 0,
        "inter_event_std":(sum((x-sum(gaps)/len(gaps))**2 for x in gaps)/len(gaps))**.5 if gaps else 0,
        "same_event_run_max":mx,"role_switches":switches}
        for c in CATEGORIES: row["category__"+c]=cats.get(c,0)
        for e in EVENTS: row["event__"+e]=ec.get(e,0)
        out.append(row)
    return out
def extract_file(path,**kwargs): return extract(read_jsonl(path),**kwargs)
