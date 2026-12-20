"""Dashboard de Streamlit: streamlit run dashboard.py"""
import streamlit as st

from anomaly.detect import (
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
from anomaly.generate import generate_ssh_logs, generate_telemetry

st.set_page_config(page_title="Detección de anomalías", layout="wide")
st.title("Detección de anomalías (datos sintéticos)")


@st.cache_data
def telemetry():
    df = telemetry_features(generate_telemetry())
    train, _ = split_by_time(df)
    df["detected"] = predict_isolation_forest(fit_isolation_forest(train), df)
    return df


@st.cache_data
def ssh():
    w = ssh_windows(generate_ssh_logs())
    rules = rule_predict(w)
    model = fit_ssh_classifier(w).predict(w[SSH_FEATURES])
    w["alert"] = combine(rules, model)
    return w


tab_tel, tab_ssh = st.tabs(["Telemetría minera", "Eventos SSH"])

with tab_tel:
    df = telemetry()
    eq = st.selectbox("Equipo", sorted(df["equipment_id"].unique()))
    signal = st.selectbox("Señal", ["temperature", "vibration", "pressure", "power"])
    sub = df[df["equipment_id"] == eq]
    st.line_chart(sub.set_index("timestamp")[signal])
    c1, c2 = st.columns(2)
    m = metrics(sub["is_anomaly"], sub["detected"])
    c1.metric("Precisión", f"{m['precision']:.1%}")
    c2.metric("Recall", f"{m['recall']:.1%}")
    st.subheader("Alertas detectadas")
    st.dataframe(sub[sub["detected"] == 1][["timestamp", "temperature", "vibration", "pressure", "power"]])

with tab_ssh:
    w = ssh()
    m = metrics(w["is_attack"], w["alert"])
    c1, c2 = st.columns(2)
    c1.metric("Precisión", f"{m['precision']:.1%}")
    c2.metric("Recall", f"{m['recall']:.1%}")
    st.subheader("IPs con alertas")
    alerts = w[w["alert"] == 1].sort_values("failures", ascending=False)
    st.dataframe(alerts[["src_ip", "window", "attempts", "failures", "distinct_users"]])
    st.bar_chart(alerts.groupby("src_ip")["failures"].sum())

st.caption("Métricas calculadas sobre datos sintéticos; en la pestaña se evalúa sobre todo el conjunto.")
