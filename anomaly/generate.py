"""Generadores de datos sintéticos. Este proyecto no usa datos reales."""
import numpy as np
import pandas as pd

USERS = ["alice", "bob", "carol", "dave", "erin", "frank", "grace", "heidi", "ivan", "judy"]
COMMON_ATTACK_USERS = ["root", "admin", "test", "user", "oracle", "ubuntu", "postgres", "git"]


def generate_telemetry(n_per_equipment=1500, n_equipment=4, anomaly_rate=0.03, seed=42):
    """Telemetría por minuto (temperatura, vibración, presión, consumo) con anomalías etiquetadas."""
    rng = np.random.default_rng(seed)
    n = n_per_equipment
    frames = []
    for eq in range(n_equipment):
        cycle = np.sin(2 * np.pi * np.arange(n) / 1440)
        temp = 75 + 3 * cycle + rng.normal(0, 1.5, n)
        vib = 2.0 + 0.2 * cycle + rng.normal(0, 0.25, n)
        pres = 5.0 + rng.normal(0, 0.2, n)
        power = 120 + 8 * cycle + 0.5 * (temp - 75) + rng.normal(0, 3, n)
        label = np.zeros(n, dtype=int)

        idx = rng.choice(n, int(n * anomaly_rate), replace=False)
        kinds = rng.integers(0, 3, len(idx))
        hot, vibr, drop = idx[kinds == 0], idx[kinds == 1], idx[kinds == 2]
        temp[hot] += rng.normal(8, 2, len(hot))
        power[hot] += 10
        vib[vibr] += rng.normal(1.0, 0.3, len(vibr))
        pres[drop] -= rng.normal(1.0, 0.3, len(drop))
        label[idx] = 1

        frames.append(pd.DataFrame({
            "equipment_id": f"EQ-{eq + 1:02d}",
            "timestamp": pd.date_range("2026-01-01", periods=n, freq="min"),
            "temperature": temp, "vibration": vib, "pressure": pres, "power": power,
            "is_anomaly": label,
        }))
    return pd.concat(frames, ignore_index=True)


def generate_ssh_logs(n_minutes=1440, n_normal_ips=60, n_attackers=30, seed=7):
    """Eventos de login SSH ficticios. Los atacantes usan IPs del rango de documentación 203.0.113.0/24."""
    rng = np.random.default_rng(seed)
    start = pd.Timestamp("2026-01-01")
    rows = []

    for i in range(n_normal_ips):
        ip = f"10.0.{i // 250}.{i % 250 + 1}"
        p_fail = rng.choice([0.05, 0.15, 0.35], p=[0.7, 0.2, 0.1])
        for m in rng.integers(0, n_minutes, rng.poisson(n_minutes * 0.02)):
            ts = start + pd.Timedelta(minutes=int(m))
            ok = rng.random() > p_fail
            rows.append((ts, ip, rng.choice(USERS), int(ok), 0))
            if not ok and rng.random() < 0.5:  # reintentos legítimos tras un error de tipeo
                for _ in range(rng.integers(1, 3)):
                    rows.append((ts, ip, rng.choice(USERS), int(rng.random() > p_fail), 0))

    # Usuarios legítimos que olvidan la contraseña: ráfagas de fallos de un solo usuario
    for i in range(n_normal_ips):
        if rng.random() < 0.25:
            ip = f"10.0.{i // 250}.{i % 250 + 1}"
            for _ in range(rng.integers(1, 4)):
                ts = start + pd.Timedelta(minutes=int(rng.integers(0, n_minutes)))
                user = rng.choice(USERS)
                for _ in range(rng.integers(5, 10)):
                    rows.append((ts, ip, user, 0, 0))
                rows.append((ts, ip, user, 1, 0))

    for i in range(n_attackers):
        ip = f"203.0.113.{i + 1}"
        first = int(rng.integers(0, n_minutes - 70))
        rate = int(rng.choice([1, 1, 2, 4, 8, 15]))
        duration = int(rng.integers(20, 60)) if rate == 1 else int(rng.integers(5, 30))
        for m in range(first, first + duration):
            for _ in range(rate):
                user = rng.choice(COMMON_ATTACK_USERS + USERS)
                rows.append((start + pd.Timedelta(minutes=m), ip, user, 0, 1))

    df = pd.DataFrame(rows, columns=["timestamp", "src_ip", "user", "success", "is_attack"])
    return df.sort_values("timestamp").reset_index(drop=True)
