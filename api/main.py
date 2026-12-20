"""API mínima para puntuar lecturas nuevas. Entrena con datos sintéticos al primer uso."""
from functools import lru_cache

import pandas as pd
from fastapi import FastAPI
from pydantic import BaseModel, Field

from anomaly.detect import (
    SSH_FEATURES,
    TELEMETRY_FEATURES,
    fit_isolation_forest,
    fit_ssh_classifier,
    rule_predict,
    split_by_time,
    ssh_windows,
    telemetry_features,
)
from anomaly.generate import generate_ssh_logs, generate_telemetry

app = FastAPI(title="anomaly-detection-telemetry")


@lru_cache(maxsize=1)
def models():
    train, _ = split_by_time(telemetry_features(generate_telemetry()))
    return fit_isolation_forest(train), fit_ssh_classifier(ssh_windows(generate_ssh_logs()))


class Reading(BaseModel):
    temperature: float
    vibration: float
    pressure: float
    power: float
    vib_roll_std: float = 0.0
    temp_diff: float = 0.0


class SshWindow(BaseModel):
    attempts: int = Field(ge=1)
    failures: int = Field(ge=0)
    distinct_users: int = Field(ge=1)


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/score/telemetry")
def score_telemetry(r: Reading):
    model, _ = models()
    row = pd.DataFrame([r.model_dump()])[TELEMETRY_FEATURES]
    return {
        "anomaly": bool(model.predict(row)[0] == -1),
        "score": float(model.decision_function(row)[0]),
    }


@app.post("/score/ssh")
def score_ssh(w: SshWindow):
    _, clf = models()
    row = pd.DataFrame([{**w.model_dump(), "fail_ratio": min(w.failures, w.attempts) / w.attempts}])
    return {
        "attack_probability": float(clf.predict_proba(row[SSH_FEATURES])[0][1]),
        "rule_alert": bool(rule_predict(row)[0]),
    }
