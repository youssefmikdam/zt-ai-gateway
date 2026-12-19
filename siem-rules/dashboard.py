import json
import sys
from pathlib import Path

import altair as alt
import pandas as pd
import streamlit as st

# Reuse the real SIEM detection engine from detect.py
SIEM_DIR = Path(__file__).resolve().parent
if str(SIEM_DIR) not in sys.path:
    sys.path.insert(0, str(SIEM_DIR))
import detect as siem_detect

st.set_page_config(page_title="ZT-AI Gateway SOC Dashboard", layout="wide")
st.title("ZT-AI Gateway — SOC Security Dashboard")

log_path = st.sidebar.text_input("Chemin proxy.jsonl", "/tmp/proxy.jsonl")
only_blocked = st.sidebar.checkbox("Afficher uniquement les blocages", value=False)
st.sidebar.caption("Rafraichir: docker compose cp ai-security-proxy:/logs/proxy.jsonl /tmp/proxy.jsonl")

p = Path(log_path)
if not p.exists():
    st.error(f"Fichier introuvable: {p}")
    st.stop()

rows = []
for line in p.read_text(encoding="utf-8").splitlines():
    line = line.strip()
    if not line:
        continue
    try:
        rows.append(json.loads(line))
    except json.JSONDecodeError:
        continue

if not rows:
    st.warning("Le fichier de logs est vide.")
    st.stop()

df = pd.DataFrame(rows)
if "ts" in df.columns:
    df["time"] = pd.to_datetime(df["ts"], unit="s", errors="coerce").dt.strftime("%Y-%m-%d %H:%M:%S")
df["blocked"] = df.get("blocked", False).fillna(False).astype(bool)

# Real alerts from detect.py (single source of truth)
alerts = []
if hasattr(siem_detect, "detect_file"):
    alerts = list(siem_detect.detect_file(str(p)))
elif hasattr(siem_detect, "detect"):
    alerts = list(siem_detect.detect(str(p)))
else:
    # Fallback matching detect.py subprocess JSONL output
    import subprocess
    out = subprocess.check_output([sys.executable, str(SIEM_DIR / "detect.py"), str(p)], text=True)
    for ln in out.splitlines():
        ln = ln.strip()
        if ln.startswith("{"):
            alerts.append(json.loads(ln))

# --- KPIs ---
total = len(df)
n_blocked = int(df["blocked"].sum())
pct_blocked = (n_blocked / total * 100.0) if total else 0.0
c1, c2, c3, c4 = st.columns(4)
c1.metric("Requetes totales", total)
c2.metric("Decisions bloquees", n_blocked)
c3.metric("Taux de blocage", f"{pct_blocked:.1f}%")
c4.metric("Alertes SIEM", len(alerts))


def bar_chart(series: pd.Series, x_title: str, color: str):
    chart_df = series.reset_index()
    chart_df.columns = [x_title, "count"]
    return (
        alt.Chart(chart_df)
        .mark_bar(color=color, cornerRadiusTopLeft=4, cornerRadiusTopRight=4)
        .encode(
            x=alt.X(f"{x_title}:N", sort="-y", title=x_title, axis=alt.Axis(labelAngle=0)),
            y=alt.Y("count:Q", title="Blocages", scale=alt.Scale(domainMin=0, nice=True), axis=alt.Axis(tickMinStep=1)),
            tooltip=[x_title, "count"],
        )
        .properties(height=300)
    )


# --- Charts ---
col_l, col_r = st.columns(2)
with col_l:
    st.subheader("Blocages par MITRE ATLAS")
    m_counts = df[df["blocked"] & df["mitre_atlas"].notna()]["mitre_atlas"].value_counts()
    if not m_counts.empty:
        st.altair_chart(bar_chart(m_counts, "MITRE ATLAS", "#38bdf8"), use_container_width=True)
    else:
        st.info("Aucun blocage MITRE ATLAS.")

with col_r:
    st.subheader("Blocages par OWASP LLM")
    o_counts = df[df["blocked"] & df["owasp_llm"].notna()]["owasp_llm"].value_counts()
    if not o_counts.empty:
        st.altair_chart(bar_chart(o_counts, "OWASP LLM", "#f59e0b"), use_container_width=True)
    else:
        st.info("Aucun blocage OWASP LLM.")

# --- Alerts table ---
st.subheader("Alertes SIEM detectees")
if alerts:
    st.dataframe(pd.DataFrame(alerts), use_container_width=True)
else:
    st.success("Aucune alerte active.")

# --- Events table ---
st.subheader("Journal des decisions du Proxy")
view_df = df[df["blocked"]] if only_blocked else df
cols = [c for c in ["time", "user", "role", "endpoint", "decision", "reason", "mitre_atlas", "owasp_llm", "risk", "session_id"] if c in view_df.columns]
st.dataframe(view_df[cols].iloc[::-1], use_container_width=True)
