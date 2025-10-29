import joblib, os
import numpy as np
from sklearn.ensemble import IsolationForest
from datetime import datetime

MODEL_PATH = "./models/if_model.joblib"
os.makedirs("./models", exist_ok=True)

def build_features_from_events(events):
    ip_map = {}
    for e in events:
        ip = e['src_ip'] or "0.0.0.0"
        rec = ip_map.setdefault(ip, {"count":0, "users":set(), "hours":[]})
        rec["count"] += 1
        if e.get("user"):
            rec["users"].add(e["user"])
        try:
            hour = datetime.fromisoformat(str(e['ts'])).hour
        except Exception:
            hour = 0
        rec["hours"].append(hour)
    X = []
    ips = []
    for ip, r in ip_map.items():
        count = r["count"]
        uniq_users = len(r["users"]) if r["users"] else 0
        avg_hour = float(sum(r["hours"])) / len(r["hours"]) if r["hours"] else 0
        X.append([count, uniq_users, avg_hour])
        ips.append(ip)
    if len(X)==0:
        return np.array([]), []
    return np.array(X), ips

def train_if(X):
    model = IsolationForest(n_estimators=200, contamination=0.02, random_state=42)
    model.fit(X)
    joblib.dump(model, MODEL_PATH)
    return model

def load_model():
    if os.path.exists(MODEL_PATH):
        return joblib.load(MODEL_PATH)
    return None

def score_and_build(model, X, ips):
    if model is None or X.size==0:
        return []
    scores = model.decision_function(X)
    out = []
    for i, ip in enumerate(ips):
        score = -scores[i]
        severity = int(min(100, max(0, score * 50 + 20)))
        rec = {
            "id": f"{ip}-{datetime.utcnow().isoformat()}",
            "ts": datetime.utcnow(),
            "src_ip": ip,
            "description": f"Anomalous activity for {ip}",
            "severity": severity,
            "score": float(score)
        }
        out.append(rec)
    return out
