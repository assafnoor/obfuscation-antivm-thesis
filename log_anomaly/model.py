"""Isolation Forest training and portable JSON inference."""
import gzip, json, math, os
from pathlib import Path
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import RobustScaler
from log_anomaly.features import FEATURES

def _avg_path(n):
    if n <= 1: return 0.0
    if n == 2: return 1.0
    return 2*(math.log(n-1)+0.5772156649)-2*(n-1)/n

class PortableIsolationForest:
    def __init__(self,p):
        self.names=tuple(p["feature_names"]); self.center=np.asarray(p["center"],float)
        self.scale=np.asarray(p["scale"],float); self.max_samples=int(p["max_samples"])
        self.threshold=float(p["threshold"]); self.trees=p["trees"]; self.metadata=p.get("metadata",{})
        if self.names != FEATURES or self.center.shape!=(len(FEATURES),) or self.scale.shape!=(len(FEATURES),):
            raise ValueError("model feature schema/dimensions mismatch")
        if not np.all(np.isfinite(self.center)) or not np.all(np.isfinite(self.scale)) or np.any(self.scale<=0):
            raise ValueError("invalid scaler values")
        if not self.trees or len(self.trees)>1000 or self.max_samples<2 or not math.isfinite(self.threshold):
            raise ValueError("invalid forest metadata")
        nodes=0
        for t in self.trees:
            a=[t[k] for k in ("left","right","feature","thresholds","samples")]
            if len({len(x) for x in a})!=1 or not t["features"]: raise ValueError("invalid tree arrays")
            n=len(a[0]); nodes+=n
            if nodes>2_000_000: raise ValueError("tree payload too large")
            for i in range(n):
                if a[0][i]==a[1][i]==-1: continue
                if not(0<=a[0][i]<n and 0<=a[1][i]<n and 0<=a[2][i]<len(t["features"])):
                    raise ValueError("invalid tree node")
    def score(self,rows):
        x=np.asarray([[float(r.get(k,0)) for k in FEATURES] for r in rows],float)
        if x.ndim!=2 or x.shape[1]!=len(FEATURES) or not np.all(np.isfinite(x)): raise ValueError("invalid feature matrix")
        x=(x-self.center)/self.scale; denom=_avg_path(self.max_samples); out=[]
        for sample in x:
            paths=0
            for t in self.trees:
                node=depth=0
                while t["left"][node]!=-1:
                    f=t["features"][t["feature"][node]]
                    node=t["left"][node] if sample[f]<=t["thresholds"][node] else t["right"][node]
                    depth+=1
                    if depth>len(t["left"]): raise ValueError("tree cycle")
                paths+=depth+_avg_path(t["samples"][node])
            out.append(-(2**(-(paths/len(self.trees))/denom)))
        return np.asarray(out)
    def predict(self,rows):
        return (self.score(rows)<self.threshold).astype(np.int8)
    def save(self,path):
        p=Path(path); p.parent.mkdir(parents=True,exist_ok=True)
        data={"version":1,"feature_names":list(self.names),"center":self.center.tolist(),"scale":self.scale.tolist(),
        "max_samples":self.max_samples,"threshold":self.threshold,"trees":self.trees,"metadata":self.metadata}
        tmp=p.with_name(p.name+".tmp"); opener=gzip.open if p.suffix==".gz" else open
        with opener(tmp,"wt",encoding="utf-8") as f: json.dump(data,f,separators=(",",":"))
        os.replace(tmp,p)
    @classmethod
    def load(cls,path):
        p=Path(path)
        if p.stat().st_size>64*1024*1024: raise ValueError("model exceeds size limit")
        opener=gzip.open if p.suffix==".gz" else open
        with opener(p,"rt",encoding="utf-8") as f: raw=f.read(64*1024*1024+1)
        if len(raw.encode())>64*1024*1024: raise ValueError("decompressed model exceeds size limit")
        data=json.loads(raw)
        if data.get("version")!=1: raise ValueError("unsupported model format")
        return cls(data)

def fit(rows,contamination=.02,trees=120,seed=42):
    if len(rows)<20 or not .0001<=contamination<=.25 or not 20<=trees<=1000:
        raise ValueError("need >=20 baseline rows, contamination in [.0001,.25], trees in [20,1000]")
    x=np.asarray([[float(r.get(k,0)) for k in FEATURES] for r in rows],float)
    if not np.all(np.isfinite(x)): raise ValueError("non-finite features")
    scaler=RobustScaler(quantile_range=(10,90)); z=scaler.fit_transform(x)
    forest=IsolationForest(n_estimators=trees,max_samples=min(256,len(rows)),contamination="auto",random_state=seed,n_jobs=-1).fit(z)
    trees_out=[]
    for est,features in zip(forest.estimators_,forest.estimators_features_):
        t=est.tree_
        trees_out.append({"features":features.astype(int).tolist(),"left":t.children_left.astype(int).tolist(),
        "right":t.children_right.astype(int).tolist(),"feature":t.feature.astype(int).tolist(),
        "thresholds":t.threshold.astype(float).tolist(),"samples":t.n_node_samples.astype(int).tolist()})
    threshold=float(np.quantile(forest.score_samples(z),contamination))
    return PortableIsolationForest({"version":1,"feature_names":list(FEATURES),"center":scaler.center_.tolist(),
    "scale":scaler.scale_.tolist(),"max_samples":int(forest.max_samples_),"threshold":threshold,
    "trees":trees_out,"metadata":{"training_windows":len(rows),"n_estimators":trees,"contamination_quantile":contamination,"seed":seed}})
