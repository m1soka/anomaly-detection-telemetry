"""Ejecuta todo el pipeline y guarda las métricas en results/results.json."""
import json
from pathlib import Path

from sklearn.model_selection import train_test_split

from .detect import (
    SSH_FEATURES,
    combine,
    fit_isolation_forest,
    fit_ssh_classifier,
    metrics,
    predict_isolation_forest,
    rule_predict,
    split_by_time,
    ssh_windows,
    telemetry_features,
)
from .generate import generate_ssh_logs, generate_telemetry


def run(seed=42, out_path="results/results.json"):
    tel = telemetry_features(generate_telemetry(seed=seed))
    train, test = split_by_time(tel)
    model = fit_isolation_forest(train, seed=seed)
    tel_m = metrics(test["is_anomaly"], predict_isolation_forest(model, test))

    windows = ssh_windows(generate_ssh_logs(seed=seed))
    tr, te = train_test_split(windows, test_size=0.3, stratify=windows["is_attack"], random_state=seed)
    rules = rule_predict(te)
    lr = fit_ssh_classifier(tr).predict(te[SSH_FEATURES])
    results = {
        "seed": seed,
        "telemetry_isolation_forest": tel_m,
        "ssh_rules": metrics(te["is_attack"], rules),
        "ssh_logistic_regression": metrics(te["is_attack"], lr),
        "ssh_combined": metrics(te["is_attack"], combine(rules, lr)),
        "sizes": {"telemetry_test_rows": len(test), "ssh_test_windows": len(te)},
    }
    path = Path(out_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(results, indent=2))
    return results


if __name__ == "__main__":
    print(json.dumps(run(), indent=2))
