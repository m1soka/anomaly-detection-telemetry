"""Detectores: Isolation Forest (telemetría) y reglas + regresión logística (SSH)."""
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import confusion_matrix, precision_score, recall_score
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

TELEMETRY_FEATURES = ["temperature", "vibration", "pressure", "power", "vib_roll_std", "temp_diff"]
SSH_FEATURES = ["attempts", "failures", "distinct_users", "fail_ratio"]


def telemetry_features(df):
    out = df.sort_values(["equipment_id", "timestamp"]).reset_index(drop=True)
    g = out.groupby("equipment_id")
    out["vib_roll_std"] = g["vibration"].transform(lambda s: s.rolling(5, min_periods=1).std()).fillna(0)
    out["temp_diff"] = g["temperature"].diff().fillna(0)
    return out


def split_by_time(df, frac=0.7):
    """Entrena con el primer tramo de cada equipo y evalúa con el último (sin mezclar el tiempo)."""
    pos = df.groupby("equipment_id").cumcount()
    cut = df.groupby("equipment_id")["timestamp"].transform("size") * frac
    return df[pos < cut], df[pos >= cut]


def fit_isolation_forest(train, contamination=0.03, seed=42):
    model = make_pipeline(
        StandardScaler(),
        IsolationForest(n_estimators=200, contamination=contamination, random_state=seed),
    )
    return model.fit(train[TELEMETRY_FEATURES])


def predict_isolation_forest(model, df):
    return (model.predict(df[TELEMETRY_FEATURES]) == -1).astype(int)


def ssh_windows(logs, window="5min"):
    df = logs.copy()
    df["window"] = df["timestamp"].dt.floor(window)
    out = (
        df.groupby(["src_ip", "window"])
        .agg(
            attempts=("success", "size"),
            failures=("success", lambda s: int((s == 0).sum())),
            distinct_users=("user", "nunique"),
            is_attack=("is_attack", "max"),
        )
        .reset_index()
    )
    out["fail_ratio"] = out["failures"] / out["attempts"]
    return out


def rule_predict(w, min_failures=8):
    burst = w["failures"] >= min_failures
    spray = (w["distinct_users"] >= 4) & (w["fail_ratio"] >= 0.8)
    return (burst | spray).astype(int).to_numpy()


def fit_ssh_classifier(train):
    clf = make_pipeline(StandardScaler(), LogisticRegression(class_weight="balanced", max_iter=1000))
    return clf.fit(train[SSH_FEATURES], train["is_attack"])


def metrics(y_true, y_pred):
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    return {
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 3),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 3),
        "tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp),
    }


def combine(rule_pred, model_pred):
    return np.maximum(rule_pred, model_pred)

