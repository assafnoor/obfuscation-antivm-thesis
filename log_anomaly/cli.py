"""CLI: generate, prepare, train, benchmark and score audit-log windows."""
import argparse,csv,gzip,json,sys
from pathlib import Path
import numpy as np
from sklearn.metrics import precision_score,recall_score,f1_score,roc_auc_score,average_precision_score,confusion_matrix
from sklearn.model_selection import train_test_split
from sklearn.neighbors import LocalOutlierFactor
from sklearn.svm import OneClassSVM
from sklearn.preprocessing import RobustScaler
from log_anomaly.features import FEATURES,META,extract_file
from log_anomaly.model import fit,PortableIsolationForest
from log_anomaly.synthetic import generate,TEST_KEY

def read_csv(path):
    op=gzip.open if str(path).endswith(".gz") else open
    with op(path,"rt",newline="",encoding="utf-8") as f:
        reader=csv.DictReader(f)
        if not reader.fieldnames or not set(FEATURES).issubset(reader.fieldnames): raise ValueError("CSV missing required feature columns")
        rows=list(reader)
        if not rows: raise ValueError("empty feature dataset")
        return rows
def write_csv(path,rows,columns):
    p=Path(path); p.parent.mkdir(parents=True,exist_ok=True)
    with p.open("w",newline="",encoding="utf-8") as f:
        w=csv.DictWriter(f,fieldnames=columns); w.writeheader(); w.writerows(rows)
def verify_log(path,skip=False):
    if skip:return
    from security.audit import verify_chain
    try: result=verify_chain(path,keys=None)
    except TypeError: result=verify_chain(path,key=TEST_KEY)
    if not result.ok: raise ValueError("audit log integrity check failed: "+str(getattr(result,"message","invalid chain")))
def metrics(y,pred,scores):
    cm=confusion_matrix(y,pred,labels=[0,1])
    d={"precision":float(precision_score(y,pred,zero_division=0)),"recall":float(recall_score(y,pred,zero_division=0)),
    "f1":float(f1_score(y,pred,zero_division=0)),"confusion_matrix":{"tn":int(cm[0,0]),"fp":int(cm[0,1]),"fn":int(cm[1,0]),"tp":int(cm[1,1])}}
    if len(np.unique(y))==2: d.update(roc_auc=float(roc_auc_score(y,-scores)),average_precision=float(average_precision_score(y,-scores)))
    return d
def train_cmd(a):
    rows=read_csv(a.dataset); labelled="label" in rows[0]; report=None
    if labelled:
        y=np.asarray([int(r["label"]) for r in rows],dtype=np.int8)
        if set(np.unique(y))-{0,1} or min(np.bincount(y,minlength=2))<2: raise ValueError("labels must include 0 and 1")
        tr,te=train_test_split(np.arange(len(rows)),test_size=a.test_size,random_state=a.seed,stratify=y)
        baseline=[rows[i] for i in tr if y[i]==0]
        if len(baseline)<20: raise ValueError("need >=20 normal training windows")
        model=fit(baseline,a.contamination,a.trees,a.seed); test=[rows[i] for i in te]; scores=model.score(test)
        report=metrics(y[te],(scores<model.threshold).astype(int),scores)
        report.update(test_windows=len(te),test_anomalies=int(y[te].sum()))
    else: model=fit(rows,a.contamination,a.trees,a.seed)
    model.metadata.update(dataset=a.dataset,labelled_evaluation=labelled,training_mode="normal_only_holdout" if labelled else "baseline_assumed_normal")
    model.save(a.model_out)
    result={"algorithm":"IsolationForest","model":a.model_out,"training_windows":model.metadata["training_windows"],
    "threshold":model.threshold,"metrics":report,"warning":"Synthetic metrics are not real-world performance."}
    Path(a.report_out).parent.mkdir(parents=True,exist_ok=True); Path(a.report_out).write_text(json.dumps(result,indent=2),encoding="utf-8")
    print(json.dumps(result,indent=2))
def benchmark_cmd(a):
    rows=read_csv(a.dataset)
    if "label" not in rows[0]: raise ValueError("benchmark requires labels for evaluation only")
    y=np.asarray([int(r["label"]) for r in rows]); tr,te=train_test_split(np.arange(len(rows)),test_size=a.test_size,random_state=a.seed,stratify=y)
    base=[rows[i] for i in tr if y[i]==0]; test=[rows[i] for i in te]; yt=y[te]
    model=fit(base,a.contamination,a.trees,a.seed); s=model.score(test)
    result={"isolation_forest":metrics(yt,(s<model.threshold).astype(int),s)}
    x=np.asarray([[float(r.get(k,0)) for k in FEATURES] for r in base]); xt=np.asarray([[float(r.get(k,0)) for k in FEATURES] for r in test])
    scaler=RobustScaler(quantile_range=(10,90)).fit(x); x=scaler.transform(x); xt=scaler.transform(xt)
    lof=LocalOutlierFactor(n_neighbors=min(20,len(base)-1),novelty=True).fit(x); ls=lof.score_samples(x); ltest=lof.score_samples(xt); lt=np.quantile(ls,a.contamination)
    result["lof"]=metrics(yt,(ltest<lt).astype(int),ltest)
    svm=OneClassSVM(nu=a.contamination).fit(x); ss=svm.score_samples(x); st=svm.score_samples(xt); threshold=np.quantile(ss,a.contamination)
    result["one_class_svm"]=metrics(yt,(st<threshold).astype(int),st)
    report={"training_normal_windows":len(base),"test_windows":len(te),"results":result,
    "warning":"Synthetic benchmark only; do not claim real-world accuracy."}
    Path(a.report_out).parent.mkdir(parents=True,exist_ok=True); Path(a.report_out).write_text(json.dumps(report,indent=2),encoding="utf-8")
    print(json.dumps(report,indent=2))
def main():
    p=argparse.ArgumentParser(); sub=p.add_subparsers(dest="cmd",required=True)
    g=sub.add_parser("generate"); g.add_argument("--output-dir",default="data/log_anomaly/generated"); g.add_argument("--normal-windows",type=int,default=300); g.add_argument("--anomaly-windows",type=int,default=30); g.add_argument("--seed",type=int,default=42)
    pr=sub.add_parser("prepare"); pr.add_argument("--log",required=True); pr.add_argument("--output",required=True); pr.add_argument("--window-minutes",type=int,default=5); pr.add_argument("--utc-offset-hours",type=int,default=3); pr.add_argument("--skip-integrity-check",action="store_true")
    t=sub.add_parser("train"); t.add_argument("--dataset",required=True); t.add_argument("--model-out",default="models/artifacts/log_anomaly/isolation_forest.json.gz"); t.add_argument("--report-out",default="data/log_anomaly/training_report.json"); t.add_argument("--contamination",type=float,default=.02); t.add_argument("--trees",type=int,default=120); t.add_argument("--test-size",type=float,default=.25); t.add_argument("--seed",type=int,default=42)
    b=sub.add_parser("benchmark"); b.add_argument("--dataset",required=True); b.add_argument("--report-out",default="data/log_anomaly/benchmark.json"); b.add_argument("--contamination",type=float,default=.02); b.add_argument("--trees",type=int,default=120); b.add_argument("--test-size",type=float,default=.25); b.add_argument("--seed",type=int,default=42)
    s=sub.add_parser("score"); s.add_argument("--log",required=True); s.add_argument("--model",required=True); s.add_argument("--output",required=True); s.add_argument("--window-minutes",type=int,default=5); s.add_argument("--utc-offset-hours",type=int,default=3); s.add_argument("--skip-integrity-check",action="store_true")
    a=p.parse_args()
    if a.cmd=="generate": print(json.dumps(generate(a.output_dir,a.normal_windows,a.anomaly_windows,a.seed),indent=2))
    elif a.cmd=="train": train_cmd(a)
    elif a.cmd=="benchmark": benchmark_cmd(a)
    elif a.cmd in ("prepare","score"):
        verify_log(a.log,a.skip_integrity_check); rows=extract_file(a.log,window_minutes=a.window_minutes,utc_offset_hours=a.utc_offset_hours)
        if a.cmd=="prepare": write_csv(a.output,rows,[*META,*FEATURES])
        else:
            model=PortableIsolationForest.load(a.model); scores=model.score(rows)
            out=[{"window_start":r["window_start"],"actor":r["actor"],"host":r["host"],"score":float(v),"is_anomaly":bool(v<model.threshold)} for r,v in zip(rows,scores)]
            write_csv(a.output,out,["window_start","actor","host","score","is_anomaly"])
        print(json.dumps({"windows":len(rows),"output":a.output}))
if __name__=="__main__":
    try: main()
    except (OSError,ValueError,KeyError) as e: print("ERROR:",e,file=sys.stderr); raise SystemExit(2)
