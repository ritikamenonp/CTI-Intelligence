"""
app.py  ─  CTI Intelligence Hub
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
AI-Driven CTI Extraction & Explainable Anomaly Detection Pipeline
for Next-Gen 5G Network Telemetry.

Run:
    streamlit run app.py
"""

import io
import json
import os
import sys

import matplotlib
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

matplotlib.use("Agg")
sys.path.insert(0, os.path.dirname(__file__))

from modules.cti_parser       import parse_and_build
from modules.data_generator   import generate_dataset
from modules.anomaly_detector  import train_detector, AnomalyDetector
from modules.privacy_shield    import apply_privacy_shield, compare_samples
from assets.sample_cti_reports import (
    REPORT_1, REPORT_2, REPORT_3, REPORT_4, REPORT_5,
)

# ── Page Configuration ────────────────────────────────────────────────────────

st.set_page_config(
    page_title="CTI Intelligence Hub",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ── Global CSS ────────────────────────────────────────────────────────────────

st.markdown("""
<style>
/* ─── Base ─────────────────────────────────────────────────── */
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700;800&family=JetBrains+Mono:wght@400;500&display=swap');

html, body, [class*="css"] {
    font-family: 'Inter', sans-serif !important;
}
.stApp {
    background: linear-gradient(135deg, #060b18 0%, #0a0e1a 40%, #080d1e 100%);
    min-height: 100vh;
}
/* Scrollbar */
::-webkit-scrollbar { width: 6px; height: 6px; }
::-webkit-scrollbar-track { background: #0a0e1a; }
::-webkit-scrollbar-thumb { background: #1e3a5f; border-radius: 3px; }

/* ─── Sidebar ───────────────────────────────────────────────── */
[data-testid="stSidebar"] {
    background: linear-gradient(180deg, #0d1424 0%, #0a1020 100%) !important;
    border-right: 1px solid rgba(0,212,255,0.12);
}
[data-testid="stSidebar"] * { color: #cbd5e1 !important; }

/* ─── Tabs ──────────────────────────────────────────────────── */
[data-testid="stTabs"] [data-baseweb="tab-list"] {
    background: rgba(15,22,41,0.8);
    border-radius: 12px;
    padding: 4px;
    border: 1px solid rgba(0,212,255,0.1);
    gap: 4px;
}
[data-testid="stTabs"] [data-baseweb="tab"] {
    border-radius: 8px !important;
    color: #64748b !important;
    font-weight: 500 !important;
    font-size: 0.88rem !important;
    padding: 8px 18px !important;
    transition: all 0.25s ease !important;
}
[data-testid="stTabs"] [aria-selected="true"] {
    background: linear-gradient(135deg,rgba(0,212,255,0.2),rgba(124,58,237,0.2)) !important;
    color: #00d4ff !important;
    border: 1px solid rgba(0,212,255,0.3) !important;
}

/* ─── Metric Cards ──────────────────────────────────────────── */
[data-testid="metric-container"] {
    background: linear-gradient(135deg,rgba(0,212,255,0.07),rgba(124,58,237,0.07));
    border: 1px solid rgba(0,212,255,0.18);
    border-radius: 12px;
    padding: 16px !important;
}
[data-testid="metric-container"] label { color: #94a3b8 !important; font-size:0.8rem !important; }
[data-testid="metric-container"] [data-testid="stMetricValue"] { color: #00d4ff !important; font-size:1.8rem !important; font-weight:700 !important; }

/* ─── Buttons ───────────────────────────────────────────────── */
[data-testid="stButton"] > button {
    background: linear-gradient(135deg, #00d4ff, #0ea5e9) !important;
    color: #0a0e1a !important;
    font-weight: 700 !important;
    border: none !important;
    border-radius: 8px !important;
    padding: 10px 24px !important;
    transition: all 0.2s ease !important;
    letter-spacing: 0.3px;
}
[data-testid="stButton"] > button:hover {
    transform: translateY(-2px) !important;
    box-shadow: 0 8px 25px rgba(0,212,255,0.4) !important;
}

/* ─── Inputs & Selects ──────────────────────────────────────── */
[data-testid="stTextArea"] textarea,
[data-testid="stSelectbox"] > div > div,
[data-testid="stSlider"] {
    background: rgba(15,22,41,0.9) !important;
    border: 1px solid rgba(0,212,255,0.15) !important;
    border-radius: 8px !important;
    color: #e2e8f0 !important;
}

/* ─── Code blocks ───────────────────────────────────────────── */
.stCodeBlock {
    border: 1px solid rgba(0,212,255,0.12) !important;
    border-radius: 8px !important;
}

/* ─── DataFrames ────────────────────────────────────────────── */
[data-testid="stDataFrame"] {
    border: 1px solid rgba(0,212,255,0.1) !important;
    border-radius: 8px !important;
    overflow: hidden;
}

/* ─── Alerts ────────────────────────────────────────────────── */
[data-testid="stAlert"] {
    border-radius: 10px !important;
    border-left-width: 4px !important;
}

/* ─── Custom HTML classes ───────────────────────────────────── */
.hero-title {
    font-size: 2.6rem;
    font-weight: 800;
    background: linear-gradient(90deg, #00d4ff 0%, #7c3aed 50%, #00d4ff 100%);
    background-size: 200% auto;
    -webkit-background-clip: text;
    -webkit-text-fill-color: transparent;
    background-clip: text;
    animation: shimmer 4s linear infinite;
    line-height: 1.1;
    margin-bottom: 0;
}
@keyframes shimmer {
    0%   { background-position: 0%   center; }
    100% { background-position: 200% center; }
}
.hero-sub {
    color: #64748b;
    font-size: 0.95rem;
    margin-top: 6px;
    letter-spacing: 0.4px;
}
.section-label {
    color: #00d4ff;
    font-size: 0.72rem;
    font-weight: 700;
    letter-spacing: 2px;
    text-transform: uppercase;
    margin-bottom: 4px;
}
.card {
    background: rgba(255,255,255,0.025);
    border: 1px solid rgba(0,212,255,0.1);
    border-radius: 14px;
    padding: 20px 24px;
    margin-bottom: 16px;
}
.severity-badge {
    display: inline-block;
    padding: 3px 12px;
    border-radius: 20px;
    font-size: 0.75rem;
    font-weight: 700;
    letter-spacing: 0.5px;
}
.sev-CRITICAL { background: rgba(239,68,68,0.2); color:#ef4444; border:1px solid #ef4444; }
.sev-HIGH     { background: rgba(245,158,11,0.2); color:#f59e0b; border:1px solid #f59e0b; }
.sev-MEDIUM   { background: rgba(59,130,246,0.2); color:#60a5fa; border:1px solid #60a5fa; }
.sev-LOW      { background: rgba(16,185,129,0.2); color:#10b981; border:1px solid #10b981; }
.sev-INFORMATIONAL { background: rgba(100,116,139,0.2); color:#94a3b8; border:1px solid #94a3b8; }
.ioc-pill {
    display: inline-block;
    background: rgba(0,212,255,0.1);
    border: 1px solid rgba(0,212,255,0.25);
    color: #00d4ff;
    font-family: 'JetBrains Mono', monospace;
    font-size: 0.72rem;
    padding: 2px 8px;
    border-radius: 4px;
    margin: 2px 3px;
}
.stat-row {
    display: flex;
    gap: 10px;
    margin: 10px 0;
    flex-wrap: wrap;
}
.stat-chip {
    background: rgba(124,58,237,0.12);
    border: 1px solid rgba(124,58,237,0.25);
    color: #a78bfa;
    font-size: 0.78rem;
    font-weight: 600;
    padding: 4px 12px;
    border-radius: 20px;
}
.divider {
    border: none;
    border-top: 1px solid rgba(255,255,255,0.06);
    margin: 18px 0;
}
.privacy-badge {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    background: rgba(16,185,129,0.1);
    border: 1px solid rgba(16,185,129,0.3);
    color: #10b981;
    font-size: 0.8rem;
    font-weight: 600;
    padding: 4px 14px;
    border-radius: 20px;
    margin: 3px;
}
</style>
""", unsafe_allow_html=True)


# ── Session State Init ────────────────────────────────────────────────────────

if "detector"   not in st.session_state: st.session_state.detector   = None
if "df_full"    not in st.session_state: st.session_state.df_full    = None
if "cti_result" not in st.session_state: st.session_state.cti_result = None


# ── Sidebar ───────────────────────────────────────────────────────────────────

with st.sidebar:
    st.markdown("""
    <div style='text-align:center;padding:12px 0 6px'>
        <div style='font-size:2.8rem'>🛡️</div>
        <div style='font-size:1.1rem;font-weight:800;
                    background:linear-gradient(90deg,#00d4ff,#7c3aed);
                    -webkit-background-clip:text;-webkit-text-fill-color:transparent'>
            CTI Intelligence Hub
        </div>
        <div style='font-size:0.7rem;color:#475569;margin-top:2px;letter-spacing:1px'>
            v1.0 • PROTOTYPE
        </div>
    </div>
    <hr style='border-color:rgba(0,212,255,0.1);margin:10px 0'>
    """, unsafe_allow_html=True)

    st.markdown("**📌 About**")
    st.markdown("""
    <div style='font-size:0.82rem;color:#64748b;line-height:1.6'>
    AI-driven pipeline for:<br>
    • Structured CTI extraction (STIX 2.1)<br>
    • ML anomaly detection (Isolation Forest)<br>
    • Explainable AI (SHAP)<br>
    • Privacy-preserving data sharing
    </div>
    """, unsafe_allow_html=True)

    st.markdown("<hr style='border-color:rgba(0,212,255,0.1)'>", unsafe_allow_html=True)
    st.markdown("**⚙️ Pipeline Settings**")

    sidebar_contamination = st.slider(
        "Anomaly Contamination %",
        min_value=1, max_value=25, value=12, step=1,
        help="Expected percentage of anomalous flows in the dataset.",
    )
    sidebar_n_normal = st.slider(
        "Normal Flows (dataset size)",
        min_value=300, max_value=2000, value=1200, step=100,
    )

    st.markdown("<hr style='border-color:rgba(0,212,255,0.1)'>", unsafe_allow_html=True)

    if st.button("🔄  Regenerate Dataset & Retrain", use_container_width=True):
        st.session_state.detector = None
        st.session_state.df_full  = None
        st.rerun()

    st.markdown("<hr style='border-color:rgba(0,212,255,0.1)'>", unsafe_allow_html=True)
    st.markdown("""
    <div style='font-size:0.7rem;color:#334155;text-align:center'>
    Stack: Python · scikit-learn · SHAP<br>
    stix2 · Streamlit · Plotly
    </div>
    """, unsafe_allow_html=True)


# ── Hero Header ───────────────────────────────────────────────────────────────

st.markdown("""
<div style='padding:10px 0 4px'>
    <div class='hero-title'>🛡️ CTI Intelligence Hub</div>
    <div class='hero-sub'>
        AI-Driven Cyber Threat Intelligence Extraction &nbsp;·&nbsp;
        Explainable Anomaly Detection &nbsp;·&nbsp;
        Privacy-Preserving 5G Network Analytics
    </div>
</div>
<hr class='divider'>
""", unsafe_allow_html=True)


# ── Lazy Model Loading ────────────────────────────────────────────────────────

@st.cache_data(show_spinner=False)
def _get_dataset(n_normal: int):
    return generate_dataset(n_normal=n_normal, n_ddos=60, n_portscan=60, n_exfil=60)


def _ensure_model(n_normal: int, contamination_pct: int):
    if st.session_state.detector is None:
        with st.spinner("🔬 Training Isolation Forest on synthetic telemetry…"):
            df  = _get_dataset(n_normal)
            det = AnomalyDetector(contamination=contamination_pct / 100)
            det.fit(df)
            st.session_state.detector = det
            st.session_state.df_full  = det.get_results()


# ── Tabs ──────────────────────────────────────────────────────────────────────

tab_cti, tab_analytics, tab_xai, tab_privacy = st.tabs([
    "🔍  CTI Parser",
    "📊  Threat Analytics",
    "🧠  Explainability (XAI)",
    "🔒  Privacy Shield",
])


# ════════════════════════════════════════════════════════════════════════════════
# TAB 1 — CTI PARSER
# ════════════════════════════════════════════════════════════════════════════════

with tab_cti:
    st.markdown("<div class='section-label'>Cyber Threat Intelligence Parser</div>", unsafe_allow_html=True)
    st.markdown(
        "Paste any unstructured threat report below. The regex pipeline extracts **IoCs** "
        "and produces a valid **STIX 2.1** bundle — the global standard for CTI sharing.",
        unsafe_allow_html=False,
    )

    SAMPLE_OPTIONS = {
        "── Select a sample report ──": "",
        "🔴 DDoS on 5G AMF Node":       REPORT_1,
        "🟠 SQL Injection – Mgmt APIs":  REPORT_2,
        "🟠 MITM on Xn Interface":       REPORT_3,
        "🟡 Port Scan – Core Network":   REPORT_4,
        "🔴 Ransomware via RCE in UPF":  REPORT_5,
    }

    col_inp, col_opts = st.columns([3, 1])
    with col_opts:
        st.markdown("<br>", unsafe_allow_html=True)
        selected_sample = st.selectbox(
            "Load sample report",
            options=list(SAMPLE_OPTIONS.keys()),
            index=0,
            label_visibility="collapsed",
        )
        if selected_sample != "── Select a sample report ──":
            default_text = SAMPLE_OPTIONS[selected_sample]
        else:
            default_text = ""

    with col_inp:
        raw_text = st.text_area(
            "Paste raw threat intelligence report",
            value=default_text,
            height=230,
            placeholder="Paste a raw threat report here… e.g. 'A DDoS attack targeted 10.0.0.1 on port 443 using CVE-2023-44487…'",
            label_visibility="collapsed",
        )

    col_btn, col_clear = st.columns([1, 5])
    with col_btn:
        parse_clicked = st.button("⚡  Generate CTI", type="primary", use_container_width=True)
    with col_clear:
        if st.button("🗑️  Clear", use_container_width=False):
            st.session_state.cti_result = None
            st.rerun()

    if parse_clicked and raw_text.strip():
        with st.spinner("Parsing threat intelligence…"):
            st.session_state.cti_result = parse_and_build(raw_text)

    if st.session_state.cti_result:
        result = st.session_state.cti_result
        iocs   = result["iocs"]
        summ   = result["summary"]

        # ── Summary bar ──────────────────────────────────────────────────────
        st.markdown("<hr class='divider'>", unsafe_allow_html=True)
        c1, c2, c3, c4 = st.columns(4)
        sev = summ["severity"]
        c1.metric("Total IoCs Extracted",  summ["total_iocs"])
        c2.metric("Attack Types Detected", summ["attack_types"])
        c3.metric("STIX 2.1 Objects",      summ["stix_objects"])
        c4.metric("Severity",              sev)

        st.markdown(
            f"<div style='margin:6px 0'>"
            f"<span class='severity-badge sev-{sev}'>{sev}</span>"
            f"</div>",
            unsafe_allow_html=True,
        )

        # ── IoC breakdown ─────────────────────────────────────────────────────
        st.markdown("<div class='section-label' style='margin-top:16px'>Extracted Indicators of Compromise</div>", unsafe_allow_html=True)

        ioc_rows = [
            ("IPv4 Addresses",    "🌐", iocs["ipv4"]),
            ("IPv6 Addresses",    "🌐", iocs["ipv6"]),
            ("CVE Identifiers",   "⚠️", iocs["cves"]),
            ("Domains",           "🔗", iocs["domains"]),
            ("URLs",              "🔗", iocs["urls"]),
            ("Ports",             "🔌", [str(p) for p in iocs["ports"]]),
            ("MD5 Hashes",        "🔑", iocs["md5_hashes"]),
            ("SHA-256 Hashes",    "🔑", iocs["sha256_hashes"]),
            ("Attack Types",      "⚔️", iocs["attack_types"]),
        ]

        for label, icon, items in ioc_rows:
            if items:
                pills = "".join(f"<span class='ioc-pill'>{icon} {v}</span>" for v in items)
                st.markdown(
                    f"<div style='margin:6px 0'>"
                    f"<span style='color:#64748b;font-size:0.8rem;font-weight:600'>{label}:</span><br>"
                    f"{pills}</div>",
                    unsafe_allow_html=True,
                )

        if not any(items for _, _, items in ioc_rows):
            st.info("No IoCs detected. Try pasting a more detailed threat report.")

        # ── STIX JSON ─────────────────────────────────────────────────────────
        st.markdown("<hr class='divider'>", unsafe_allow_html=True)
        st.markdown("<div class='section-label'>STIX 2.1 Bundle Output</div>", unsafe_allow_html=True)

        with st.expander("📄  View Full STIX 2.1 JSON Bundle", expanded=True):
            st.code(result["bundle_json"], language="json")

        # Download
        stix_bytes = result["bundle_json"].encode()
        st.download_button(
            label="⬇️  Download STIX 2.1 JSON",
            data=stix_bytes,
            file_name="cti_bundle.stix2.json",
            mime="application/json",
        )

    elif parse_clicked:
        st.warning("⚠️ Please paste a threat report before clicking **Generate CTI**.")


# ════════════════════════════════════════════════════════════════════════════════
# TAB 2 — THREAT ANALYTICS
# ════════════════════════════════════════════════════════════════════════════════

with tab_analytics:
    st.markdown("<div class='section-label'>5G Network Telemetry — Anomaly Detection</div>", unsafe_allow_html=True)
    st.markdown(
        "An **Isolation Forest** model is trained on synthetic 5G AMF/UPF network logs "
        "with three injected anomaly classes: DDoS, Port Scan, and Data Exfiltration.",
    )

    _ensure_model(sidebar_n_normal, sidebar_contamination)
    det: AnomalyDetector = st.session_state.detector
    df_results = st.session_state.df_full
    stats = det.get_stats()

    # ── KPI metrics ───────────────────────────────────────────────────────────
    st.markdown("<div style='margin-top:16px'></div>", unsafe_allow_html=True)
    k1, k2, k3, k4 = st.columns(4)
    k1.metric("Total Flows",     f"{stats['total_flows']:,}")
    k2.metric("Anomalies Flagged", f"{stats['anomalies']:,}",
              delta=f"{stats['anomaly_rate_pct']}% of traffic",
              delta_color="inverse")
    k3.metric("Normal Flows",    f"{stats['normal']:,}")
    k4.metric("Model",           "Isolation Forest")

    st.markdown("<hr class='divider'>", unsafe_allow_html=True)

    # ── Scatter: packet_rate vs byte_count ────────────────────────────────────
    st.markdown("<div class='section-label'>Flow Scatter — Packet Rate vs Byte Count</div>", unsafe_allow_html=True)

    scatter_df = det.get_scatter_data()
    scatter_df["log_byte_count"] = np.log1p(scatter_df["byte_count"])
    scatter_df["log_packet_rate"] = np.log1p(scatter_df["packet_rate"])

    color_map = {
        "Normal":  "#10b981",
        "Anomaly": "#ef4444",
    }

    fig_scatter = px.scatter(
        scatter_df,
        x="log_packet_rate",
        y="log_byte_count",
        color="display_label",
        color_discrete_map=color_map,
        opacity=0.65,
        size_max=7,
        hover_data={
            "flow_id":        True,
            "protocol":       True,
            "dst_port":       True,
            "anomaly_score":  ":.3f",
            "label":          True,
            "log_byte_count": False,
            "log_packet_rate": False,
        },
        labels={
            "log_packet_rate": "Log Packet Rate (pps)",
            "log_byte_count":  "Log Byte Count",
            "display_label":   "Classification",
        },
    )
    fig_scatter.update_layout(
        template="plotly_dark",
        paper_bgcolor="rgba(10,14,26,0)",
        plot_bgcolor="rgba(15,22,41,0.6)",
        font_color="#94a3b8",
        legend=dict(
            bgcolor="rgba(15,22,41,0.8)",
            bordercolor="rgba(0,212,255,0.2)",
            borderwidth=1,
        ),
        xaxis=dict(gridcolor="rgba(255,255,255,0.05)", zeroline=False),
        yaxis=dict(gridcolor="rgba(255,255,255,0.05)", zeroline=False),
        height=420,
        margin=dict(l=0, r=0, t=10, b=0),
    )
    st.plotly_chart(fig_scatter, use_container_width=True)

    # ── Anomaly score distribution ────────────────────────────────────────────
    col_hist, col_pie = st.columns([3, 2])

    with col_hist:
        st.markdown("<div class='section-label'>Anomaly Score Distribution</div>", unsafe_allow_html=True)
        fig_hist = go.Figure()
        fig_hist.add_trace(go.Histogram(
            x=scatter_df.loc[scatter_df["display_label"] == "Normal",  "anomaly_score"],
            name="Normal", nbinsx=60,
            marker_color="#10b981", opacity=0.75,
        ))
        fig_hist.add_trace(go.Histogram(
            x=scatter_df.loc[scatter_df["display_label"] == "Anomaly", "anomaly_score"],
            name="Anomaly", nbinsx=60,
            marker_color="#ef4444", opacity=0.75,
        ))
        fig_hist.update_layout(
            barmode="overlay",
            template="plotly_dark",
            paper_bgcolor="rgba(10,14,26,0)",
            plot_bgcolor="rgba(15,22,41,0.6)",
            font_color="#94a3b8",
            xaxis_title="Anomaly Score (higher = more anomalous)",
            yaxis_title="Flow Count",
            legend=dict(bgcolor="rgba(15,22,41,0.8)", bordercolor="rgba(0,212,255,0.2)", borderwidth=1),
            height=300,
            margin=dict(l=0, r=0, t=10, b=0),
        )
        st.plotly_chart(fig_hist, use_container_width=True)

    with col_pie:
        st.markdown("<div class='section-label'>Traffic Composition</div>", unsafe_allow_html=True)
        label_counts = scatter_df["label"].value_counts()
        label_colors_map = {
            "normal":      "#10b981",
            "ddos":        "#ef4444",
            "port_scan":   "#f59e0b",
            "exfiltration":"#a855f7",
        }
        fig_pie = go.Figure(go.Pie(
            labels=label_counts.index,
            values=label_counts.values,
            hole=0.55,
            marker_colors=[label_colors_map.get(l, "#64748b") for l in label_counts.index],
            textfont_size=11,
        ))
        fig_pie.update_layout(
            template="plotly_dark",
            paper_bgcolor="rgba(10,14,26,0)",
            font_color="#94a3b8",
            showlegend=True,
            legend=dict(bgcolor="rgba(15,22,41,0.8)", bordercolor="rgba(0,212,255,0.2)", borderwidth=1),
            height=300,
            margin=dict(l=0, r=0, t=10, b=0),
        )
        st.plotly_chart(fig_pie, use_container_width=True)

    # ── Flagged flows table ───────────────────────────────────────────────────
    st.markdown("<hr class='divider'>", unsafe_allow_html=True)
    st.markdown("<div class='section-label'>Flagged Anomalous Flows</div>", unsafe_allow_html=True)

    anoms = det.get_anomalies()
    display_cols = ["flow_id", "src_ip", "dst_ip", "protocol", "dst_port",
                    "packet_rate", "byte_count", "flow_duration", "label", "anomaly_score"]
    show_df = anoms[[c for c in display_cols if c in anoms.columns]].copy()
    show_df["anomaly_score"] = show_df["anomaly_score"].round(4)
    st.dataframe(
        show_df.sort_values("anomaly_score", ascending=False).reset_index(drop=True),
        use_container_width=True,
        height=280,
    )

    csv_buf = io.StringIO()
    show_df.to_csv(csv_buf, index=False)
    st.download_button(
        "⬇️  Download Anomaly Report (CSV)",
        data=csv_buf.getvalue(),
        file_name="anomaly_report.csv",
        mime="text/csv",
    )


# ════════════════════════════════════════════════════════════════════════════════
# TAB 3 — EXPLAINABILITY (XAI)
# ════════════════════════════════════════════════════════════════════════════════

with tab_xai:
    st.markdown("<div class='section-label'>Explainable AI — SHAP Feature Contributions</div>", unsafe_allow_html=True)
    st.markdown(
        "Select any **flagged anomalous flow** to see exactly which network features "
        "caused the Isolation Forest to raise an alert — powered by **SHAP (SHapley Additive exPlanations)**.",
    )

    _ensure_model(sidebar_n_normal, sidebar_contamination)
    det_xai: AnomalyDetector = st.session_state.detector
    stats_xai = det_xai.get_stats()

    if not stats_xai["shap_available"]:
        st.error("⚠️ SHAP values could not be computed for this model configuration. Try retraining.")
    else:
        anoms_xai = det_xai.get_anomalies().reset_index()
        anoms_xai = anoms_xai.rename(columns={"index": "df_idx"})

        if anoms_xai.empty:
            st.info("No anomalies detected. Lower the contamination threshold in the sidebar.")
        else:
            # Row selector
            st.markdown("<div class='section-label' style='margin-top:12px'>Select Anomalous Flow</div>", unsafe_allow_html=True)

            flow_options = {
                f"Flow {row['flow_id']} — {row['label'].upper()} | score={row['anomaly_score']:.3f} | {row['protocol']} dst:{row['dst_port']}": int(row["df_idx"])
                for _, row in anoms_xai.sort_values("anomaly_score", ascending=False).head(50).iterrows()
            }

            selected_label = st.selectbox(
                "Anomalous Flow",
                options=list(flow_options.keys()),
                label_visibility="collapsed",
            )
            selected_idx = flow_options[selected_label]

            # Flow info card
            sel_row = det_xai.df_full.iloc[selected_idx]
            st.markdown(f"""
            <div class='card'>
                <div style='display:flex;gap:24px;flex-wrap:wrap;align-items:center'>
                    <div>
                        <div class='section-label'>Flow ID</div>
                        <div style='font-size:1.3rem;font-weight:700;color:#00d4ff'>{int(sel_row['flow_id'])}</div>
                    </div>
                    <div>
                        <div class='section-label'>Attack Class</div>
                        <div style='font-size:1.1rem;font-weight:700;color:#ef4444'>{sel_row['label'].upper()}</div>
                    </div>
                    <div>
                        <div class='section-label'>Anomaly Score</div>
                        <div style='font-size:1.1rem;font-weight:700;color:#f59e0b'>{sel_row['anomaly_score']:.4f}</div>
                    </div>
                    <div>
                        <div class='section-label'>Protocol</div>
                        <div style='color:#e2e8f0'>{sel_row['protocol']}</div>
                    </div>
                    <div>
                        <div class='section-label'>Src IP → Dst IP</div>
                        <div style='font-family:monospace;color:#e2e8f0;font-size:0.85rem'>
                            {sel_row['src_ip']} → {sel_row['dst_ip']}:{int(sel_row['dst_port'])}
                        </div>
                    </div>
                    <div>
                        <div class='section-label'>Packet Rate</div>
                        <div style='color:#e2e8f0'>{int(sel_row['packet_rate']):,} pps</div>
                    </div>
                    <div>
                        <div class='section-label'>Byte Count</div>
                        <div style='color:#e2e8f0'>{int(sel_row['byte_count']):,} B</div>
                    </div>
                </div>
            </div>
            """, unsafe_allow_html=True)

            # SHAP bar chart
            st.markdown("<div class='section-label'>SHAP Feature Contributions</div>", unsafe_allow_html=True)
            st.markdown(
                "<span style='font-size:0.8rem;color:#64748b'>"
                "🔴 Red bars push the model toward <b>Anomaly</b> &nbsp;·&nbsp; "
                "🟢 Green bars push toward <b>Normal</b></span>",
                unsafe_allow_html=True,
            )

            with st.spinner("Computing SHAP explanations…"):
                fig_shap = det_xai.get_shap_bar(selected_idx)

            if fig_shap:
                st.pyplot(fig_shap, use_container_width=True)
                plt.close("all")

            # SHAP table
            st.markdown("<hr class='divider'>", unsafe_allow_html=True)
            st.markdown("<div class='section-label'>Feature Contribution Table</div>", unsafe_allow_html=True)
            shap_tbl = det_xai.get_shap_table(selected_idx)
            if shap_tbl is not None:
                def _style_direction(val):
                    if "Anomaly" in str(val):
                        return "color: #ef4444; font-weight: 600"
                    return "color: #10b981; font-weight: 600"

                styled = shap_tbl.style.applymap(_style_direction, subset=["Direction"])
                st.dataframe(styled, use_container_width=True, hide_index=True)

            # Interpretation summary
            if shap_tbl is not None and len(shap_tbl) > 0:
                top = shap_tbl.iloc[0]
                st.markdown(
                    f"<div class='card' style='margin-top:12px'>"
                    f"<div class='section-label'>🧠 AI Interpretation</div>"
                    f"<div style='color:#cbd5e1;font-size:0.9rem;line-height:1.7'>"
                    f"The primary driver for flagging this flow as <b style='color:#ef4444'>{sel_row['label'].upper()}</b> "
                    f"was <b style='color:#00d4ff'>{top['Feature']}</b> "
                    f"(SHAP impact: <b style='color:#f59e0b'>{top['SHAP Value']:+.4f}</b>, "
                    f"actual value: <b>{top['Raw Value']:,}</b>). "
                    f"This feature contributed most to the anomaly score of "
                    f"<b style='color:#f59e0b'>{sel_row['anomaly_score']:.4f}</b>."
                    f"</div></div>",
                    unsafe_allow_html=True,
                )


# ════════════════════════════════════════════════════════════════════════════════
# TAB 4 — PRIVACY SHIELD
# ════════════════════════════════════════════════════════════════════════════════

with tab_privacy:
    st.markdown("<div class='section-label'>Privacy-Preserving CTI Sharing</div>", unsafe_allow_html=True)
    st.markdown(
        "Before threat intelligence is forwarded to a central SOC dashboard, "
        "**sensitive identifiers are anonymised locally** — demonstrating "
        "privacy-first, federated CTI sharing for 5G networks.",
    )

    _ensure_model(sidebar_n_normal, sidebar_contamination)

    st.markdown("<hr class='divider'>", unsafe_allow_html=True)
    st.markdown("<div class='section-label'>Input Data Source</div>", unsafe_allow_html=True)

    data_source = st.radio(
        "Data source",
        options=["Use synthetic telemetry dataset", "Upload your own CSV"],
        horizontal=True,
        label_visibility="collapsed",
    )

    if data_source == "Use synthetic telemetry dataset":
        df_priv_raw = st.session_state.df_full.copy() if st.session_state.df_full is not None else _get_dataset(sidebar_n_normal)
        st.success(f"✅ Loaded synthetic dataset — {len(df_priv_raw):,} flows")
    else:
        uploaded = st.file_uploader("Upload CSV", type=["csv"])
        if uploaded:
            df_priv_raw = pd.read_csv(uploaded)
            st.success(f"✅ Uploaded — {len(df_priv_raw):,} rows × {len(df_priv_raw.columns)} columns")
        else:
            st.info("Upload a CSV file to proceed.")
            df_priv_raw = None

    if df_priv_raw is not None:
        st.markdown("<hr class='divider'>", unsafe_allow_html=True)
        st.markdown("<div class='section-label'>Privacy Techniques</div>", unsafe_allow_html=True)

        c_ip, c_imsi, c_noise = st.columns(3)
        with c_ip:
            do_ip = st.checkbox("🌐 IP Address Masking", value=True,
                help="Mask 3rd & 4th octets of all IPv4 addresses (e.g. 192.168.1.45 → 192.168.***.***)")
        with c_imsi:
            do_imsi = st.checkbox("📱 IMSI Pseudonymisation", value=True,
                help="Replace raw 15-digit IMSI with deterministic HMAC-SHA256 pseudonym")
        with c_noise:
            do_noise = st.checkbox("📊 Differential Noise Injection", value=True,
                help="Add Gaussian noise to numeric features to prevent re-identification")

        noise_pct = 0.05
        if do_noise:
            noise_pct = st.slider("Noise Level (%)", min_value=1, max_value=20, value=5) / 100.0

        if st.button("🔒  Apply Privacy Shield", type="primary"):
            with st.spinner("Anonymising data…"):
                df_anon, applied = apply_privacy_shield(
                    df_priv_raw,
                    mask_ips=do_ip,
                    hash_imsi=do_imsi,
                    add_noise=do_noise,
                    noise_pct=noise_pct,
                )

            st.markdown("<hr class='divider'>", unsafe_allow_html=True)
            st.markdown("<div class='section-label'>Applied Techniques</div>", unsafe_allow_html=True)

            badges = "".join(f"<span class='privacy-badge'>✅ {t}</span>" for t in applied)
            st.markdown(f"<div>{badges}</div>", unsafe_allow_html=True)

            if not applied:
                st.warning("No privacy techniques selected — no changes made.")
            else:
                # Side-by-side comparison
                st.markdown("<hr class='divider'>", unsafe_allow_html=True)
                st.markdown("<div class='section-label'>Before vs After — Sample Rows</div>", unsafe_allow_html=True)

                comparison = compare_samples(df_priv_raw, df_anon, n=8)
                st.dataframe(comparison, use_container_width=True, hide_index=True)

                # Stats comparison
                st.markdown("<hr class='divider'>", unsafe_allow_html=True)
                st.markdown("<div class='section-label'>Statistical Utility Preservation</div>", unsafe_allow_html=True)

                num_cols = ["packet_rate", "byte_count", "flow_duration", "flag_count", "avg_packet_size"]
                present_num = [c for c in num_cols if c in df_priv_raw.columns]

                if present_num:
                    stat_data = []
                    for col in present_num:
                        orig_mean = df_priv_raw[col].mean()
                        anon_mean = df_anon[col].mean()
                        orig_std  = df_priv_raw[col].std()
                        anon_std  = df_anon[col].std()
                        pct_drift = abs(anon_mean - orig_mean) / (orig_mean + 1e-9) * 100
                        stat_data.append({
                            "Feature":       col,
                            "Original Mean": round(orig_mean, 3),
                            "Anon. Mean":    round(anon_mean, 3),
                            "Original Std":  round(orig_std, 3),
                            "Anon. Std":     round(anon_std, 3),
                            "Mean Drift %":  round(pct_drift, 3),
                        })
                    st.dataframe(pd.DataFrame(stat_data), use_container_width=True, hide_index=True)

                # Download
                st.markdown("<hr class='divider'>", unsafe_allow_html=True)
                csv_anon = df_anon.to_csv(index=False).encode()
                st.download_button(
                    "⬇️  Download Anonymised Dataset (CSV)",
                    data=csv_anon,
                    file_name="anonymised_telemetry.csv",
                    mime="text/csv",
                )

                st.markdown(
                    "<div class='card' style='margin-top:12px'>"
                    "<div class='section-label'>🔒 Privacy Guarantee Statement</div>"
                    "<div style='color:#cbd5e1;font-size:0.88rem;line-height:1.7'>"
                    "All processing was performed <b>locally on this machine</b>. "
                    "No raw subscriber data (IP addresses, IMSIs) was transmitted externally. "
                    "The anonymised dataset is safe to share with central SOC dashboards or "
                    "federated threat intelligence platforms (e.g., MISP, OpenCTI) "
                    "in compliance with <b>GDPR Article 4(5)</b> pseudonymisation requirements."
                    "</div></div>",
                    unsafe_allow_html=True,
                )
