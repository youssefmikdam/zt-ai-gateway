import json
import sys
from pathlib import Path

import pandas as pd
import streamlit as st

st.set_page_config(page_title="ZT-AI Gateway SOC Dashboard", layout="wide")
st.title("ZT-AI Gateway — SOC Security Dashboard")

log_path = st.sidebar.text_input("Chemin proxy.jsonl", "/tmp/proxy.jsonl")
only_blocked = st.sidebar.checkbox("Afficher uniquement les blocages", value=False)
st.sidebar.caption("Rafraichir les logs: docker compose cp ai-security-proxy:/logs/proxy.jsonl /tmp/proxy.jsonl")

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

# --- Compute SIEM Alerts (same logic as detect.py) ---
alerts = []
WINDOW = 300
blocked_df = df[df["blocked"]].sort_values("ts")
for sid, grp in blocked_df.groupby("session_id"):
    times = []
    for _, r in grp.iterrows():
        t = float(r["ts"])
        times = [x for x in times if t - x <= WINDOW]
        times.append(t)
        if len(times) >= 3:
            alerts.append({
                "severity": "HIGH",
                "rule": "repeated_blocks",
                "session_id": sid,
                "user": r.get("user"),
                "count": len(times),
                "mitre_atlas": r.get("mitre_atlas"),
                "reason": r.get("reason"),
            })
            break
for _, r in df[df.get("reason") == "canary_token_leak"].iterrows():
    alerts.append({
        "severity": "CRITICAL",
        "rule": "canary_leak",
        "session_id": r.get("session_id"),
        "user": r.get("user"),
        "count": 1,
        "mitre_atlas": r.get("mitre_atlas"),
        "reason": r.get("reason"),
    })

# --- KPIs ---
total = len(df)
n_blocked = int(df["blocked"].sum())
pct_blocked = (n_blocked / total * 100.0) if total else 0.0
c1, c2, c3, c4 = st.columns(4)
c1.metric("Requetes totales", total)
c2.metric("Decisions bloquees", n_blocked)
c3.metric("Taux de blocage", f"{pct_blocked:.1f}%")
c4.metric("Alertes SIEM", len(alerts))

# --- Charts ---
col_l, col_r = st.columns(2)
with col_l:
    st.subheader("Blocages par MITRE ATLAS")
    m_counts = df[df["blocked"] & df["mitre_atlas"].notna()]["mitre_atlas"].value_counts()
    if not m_counts.empty:
        st.bar_chart(m_counts)
    else:
        st.info("Aucun blocage MITRE ATLAS.")

with col_r:
    st.subheader("Blocages par OWASP LLM")
    o_counts = df[df["blocked"] & df["owasp_llm"].notna()]["owasp_llm"].value_counts()
    if not o_counts.empty:
        st.bar_chart(o_counts)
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
