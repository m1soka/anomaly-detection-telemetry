from fastapi.testclient import TestClient

from anomaly.detect import rule_predict, ssh_windows, telemetry_features
from anomaly.generate import generate_ssh_logs, generate_telemetry
from anomaly.run_pipeline import run
from api.main import app


def test_telemetry_is_reproducible():
    a = generate_telemetry(seed=1)
    b = generate_telemetry(seed=1)
    assert a.equals(b)


def test_telemetry_has_labeled_anomalies():
    df = generate_telemetry()
    assert df["is_anomaly"].sum() > 0
    assert 0.02 < df["is_anomaly"].mean() < 0.04


def test_ssh_logs_contain_attackers_and_normal_traffic():
    logs = generate_ssh_logs()
    assert logs["is_attack"].sum() > 0
    assert (logs["is_attack"] == 0).sum() > 0
    assert logs.loc[logs["is_attack"] == 1, "src_ip"].str.startswith("203.0.113.").all()


def test_features_have_expected_columns():
    df = telemetry_features(generate_telemetry())
    assert {"vib_roll_std", "temp_diff"} <= set(df.columns)
    w = ssh_windows(generate_ssh_logs())
    assert {"attempts", "failures", "distinct_users", "fail_ratio"} <= set(w.columns)


def test_rule_flags_a_burst():
    logs = generate_ssh_logs()
    w = ssh_windows(logs)
    burst = w[w["failures"] >= 10]
    assert len(burst) > 0
    assert rule_predict(burst).all()


def test_pipeline_results(tmp_path):
    res = run(out_path=str(tmp_path / "r.json"))
    assert (tmp_path / "r.json").exists()
    assert res["telemetry_isolation_forest"]["recall"] > 0.5
    assert res["ssh_combined"]["recall"] >= res["ssh_rules"]["recall"]
    assert res["ssh_logistic_regression"]["precision"] > 0.7


def test_api():
    client = TestClient(app)
    assert client.get("/health").json() == {"status": "ok"}
    normal = {"temperature": 75, "vibration": 2.0, "pressure": 5.0, "power": 120}
    odd = {"temperature": 95, "vibration": 4.5, "pressure": 3.0, "power": 150}
    assert client.post("/score/telemetry", json=normal).json()["anomaly"] is False
    assert client.post("/score/telemetry", json=odd).json()["anomaly"] is True
    attack = client.post("/score/ssh", json={"attempts": 30, "failures": 30, "distinct_users": 8}).json()
    assert attack["rule_alert"] is True and attack["attack_probability"] > 0.5
    assert client.post("/score/ssh", json={"attempts": 0, "failures": 0, "distinct_users": 1}).status_code == 422
