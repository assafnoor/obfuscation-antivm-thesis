"""Deterministic synthetic audit log and labelled feature dataset."""
import csv, hashlib, hmac, json, random
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
from log_anomaly.features import extract, FEATURES, META
from log_anomaly.sequences import extract_sequence_windows, write_sequence_csv

TEST_KEY=b"antivm-log-anomaly-synthetic-only-key-do-not-use-in-production"
BASE=datetime(2026,1,5,6,0,tzinfo=timezone.utc)
NORMAL=[("access_granted","success",{"resource":"samples","action":"read"}),
("sample_submitted","success",{"file_type":"pe","size":1048576}),
("analysis_completed","success",{"verdict":"BENIGN"}),
("report_sanitized","success",{"dropped_calls":0}),
("model_loaded","success",{"signature_verified":True}),
("audit_verified","success",{"records":120})]
NORMAL_FLOWS=(
("access_granted","sample_submitted","analysis_completed","report_sanitized","model_loaded","audit_verified"),
("access_granted","sample_submitted","analysis_completed","audit_verified"),
("access_granted","analysis_completed","model_loaded","audit_verified"),
("access_granted","sample_submitted","analysis_completed","report_sanitized","audit_verified"),
)
NORMAL_BY_EVENT={event:(outcome,details) for event,outcome,details in NORMAL}
SCENARIOS=("access_denial_burst","keystore_unlock_burst","off_hours_key_change","model_integrity_incident","cape_availability_incident","critical_event_flood")
def generate(outdir,normal=300,anomalies=30,seed=42,utc_offset_hours=3):
    if normal<40 or anomalies<6: raise ValueError("need >=40 normal and >=6 anomaly windows")
    rng=random.Random(seed); out=Path(outdir); out.mkdir(parents=True,exist_ok=True)
    actors=[(f"analyst_{i:02}","analyst") for i in range(1,13)]+[(f"engineer_{i:02}","ml_engineer") for i in range(1,5)]+[("admin_01","administrator")]
    hosts=("node-01","node-02","node-03"); records=[]; labels={}
    anomaly_base=BASE+timedelta(minutes=10*normal,days=1)
    slots=[(False,"normal") for _ in range(normal)]+[(True,SCENARIOS[i%len(SCENARIOS)]) for i in range(anomalies)]
    for i,(bad,scenario) in enumerate(slots):
        actor,role=actors[i%len(actors)]; host=hosts[(i//3)%3]
        start=anomaly_base+timedelta(minutes=10*(i-normal)) if bad else BASE+timedelta(minutes=10*i)
        if scenario=="off_hours_key_change": start=start.replace(hour=(23-utc_offset_hours)%24,second=0,microsecond=0)
        if not bad:
            flow=rng.choice(NORMAL_FLOWS)
            events=[(event,NORMAL_BY_EVENT[event][0],dict(NORMAL_BY_EVENT[event][1])) for event in flow]
        elif scenario=="access_denial_burst":
            events=[("access_denied","denied",{"resource":"verdicts","action":"read"}) for _ in range(rng.randint(9,18))]
        elif scenario=="keystore_unlock_burst":
            events=[("keystore_unlock_failed","failure",{"keystore":"main"}) for _ in range(rng.randint(5,9))]
        elif scenario=="off_hours_key_change":
            events=[("key_destroyed","success",{}),("keystore_passphrase_changed","success",{}),("key_rotated","success",{})]
        elif scenario=="model_integrity_incident":
            events=[("model_integrity_failure","denied",{}),("model_rollback","success",{}),("model_integrity_failure","denied",{})]
        elif scenario=="cape_availability_incident":
            events=[("circuit_opened","failure",{}),("environment_failed","failure",{}),("cape_failover","success",{}),("health_state_changed","failure",{})]
        else:
            events=[]
            for _ in range(rng.randint(24,40)):
                e=rng.choice(("access_denied","sample_rejected","analysis_failed","decryption_failed"))
                events.append((e,"denied" if e in ("access_denied","sample_rejected") else "failure",{}))
        for j,(event,outcome,details) in enumerate(events):
            category=event.split("_")[0]
            category={"keystore":"crypto","key":"crypto","model":"model","audit":"audit","cape":"availability","circuit":"availability","environment":"availability","health":"availability","analysis":"analysis","sample":"input","report":"input","access":"access","decryption":"crypto"}.get(category,"unknown")
            sev=2 if "integrity" in event else 4 if outcome in ("denied","failure") else 6
            seconds=(min(235,int((j+1)*230/(len(events)+1))+rng.randint(0,2))
                     if not bad else min(235,j*4+rng.randint(0,2)))
            records.append({"v":2,"ts":(start+timedelta(seconds=seconds,milliseconds=j)).isoformat(timespec="milliseconds"),
            "event":event,"cat":category,"sev":sev,"outcome":outcome,"actor":actor,"role":role,"host":host,"pid":1000,"cid":f"syn-{i:06}","details":details})
        bucket=int(start.timestamp())//300*300; labels[(actor,host,bucket)]=(int(bad),scenario)
    records.sort(key=lambda r:r["ts"]); prev="0"*64; logid=hashlib.sha256(f"{seed}:{normal}:{anomalies}".encode()).hexdigest()[:32]
    def canonical(r): return json.dumps(r,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode()
    log=out/"synthetic_audit.jsonl"
    with log.open("w",encoding="utf-8") as f:
        for seq,r in enumerate(records,1):
            r.update(seq=seq,log_id=logid,seg=1,prev=prev,alg="HMAC-SHA256",kid="synthetic-only")
            digest=hmac.new(TEST_KEY,canonical(r),hashlib.sha256).hexdigest(); r["hash"]=digest; prev=digest
            f.write(canonical(r).decode()+"\n")
    rows=extract(records,utc_offset_hours=utc_offset_hours)
    for row in rows:
        bucket=int(datetime.fromisoformat(row["window_start"]).timestamp())
        row["label"],row["scenario"]=labels.get((row["actor"],row["host"],bucket),(0,"unlabelled"))
    csvpath=out/"synthetic_windows.csv"
    with csvpath.open("w",newline="",encoding="utf-8") as f:
        w=csv.DictWriter(f,fieldnames=[*META,"label","scenario",*FEATURES]); w.writeheader(); w.writerows(rows)
    sequence_rows, sequence_features = extract_sequence_windows(records)
    for row in sequence_rows:
        bucket=int(datetime.fromisoformat(row["window_start"]).timestamp())
        row["label"],row["scenario"]=labels.get((row["actor"],row["host"],bucket),(0,"unlabelled"))
    sequence_csv=out/"synthetic_sequences.csv"
    write_sequence_csv(sequence_csv,sequence_rows,sequence_features,extra_columns=("label","scenario"))
    manifest={"dataset_type":"synthetic_only","seed":seed,"records":len(records),"windows":len(rows),
    "labels":dict(Counter(str(r["label"]) for r in rows)),"scenarios":dict(Counter(r["scenario"] for r in rows)),
    "sequence_features":len(sequence_features),
    "hmac_key":"public test key in generator; never use in production"}
    (out/"manifest.json").write_text(json.dumps(manifest,indent=2),encoding="utf-8")
    return {"records":len(records),"windows":len(rows),"sequence_features":len(sequence_features),
    "label_counts":manifest["labels"],"sequence_dataset":str(sequence_csv)}
