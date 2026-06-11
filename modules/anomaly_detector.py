"""
modules/anomaly_detector.py
───────────────────────────
Isolation Forest–based anomaly detection for 5G network telemetry,
augmented with SHAP (SHapley Additive exPlanations) for
explainable intelligence generation.

Flow:
  1. Load / generate the synthetic dataset.
  2. Encode categorical features.
  3. Train IsolationForest (unsupervised – labels used only for evaluation).
  4. Score every row; flag as anomaly where predict() == -1.
  5. Build SHAP TreeExplainer; expose per-row waterfall / bar charts.
"""

from __future__ import annotations

import warnings
import numpy as np
import pandas as pd
import matplotlib
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches
import shap
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import LabelEncoder

matplotlib.use("Agg")          # Non-interactive backend for Streamlit
warnings.filterwarnings("ignore")

# Columns the ML model trains on (no IPs, no IMSI, no label)
FEATURE_COLS = [
    "src_port", "dst_port", "packet_rate", "byte_count",
    "flow_duration", "flag_count", "avg_packet_size", "protocol_encoded",
]

# Human-readable display names
FEATURE_DISPLAY = {
    "src_port":        "Source Port",
    "dst_port":        "Destination Port",
    "packet_rate":     "Packet Rate (pps)",
    "byte_count":      "Byte Count",
    "flow_duration":   "Flow Duration (s)",
    "flag_count":      "Flag Count",
    "avg_packet_size": "Avg Packet Size (B)",
    "protocol_encoded":"Protocol (encoded)",
}

LABEL_COLORS = {
    "normal":      "#10b981",
    "ddos":        "#ef4444",
    "port_scan":   "#f59e0b",
    "exfiltration":"#a855f7",
}


class AnomalyDetector:
    """
    Wrapper that trains an IsolationForest and exposes SHAP explanations.
    """

    def __init__(self, contamination: float = 0.12, random_state: int = 42):
        self.contamination = contamination
        self.random_state  = random_state
        self.model         = IsolationForest(
            n_estimators=200,
            contamination=contamination,
            random_state=random_state,
            n_jobs=-1,
        )
        self.le            = LabelEncoder()
        self.df_full: pd.DataFrame | None = None
        self.X_encoded: pd.DataFrame | None = None
        self._shap_values: np.ndarray | None = None
        self._expected_value: float | None = None
        self._trained = False

    # ── Training ──────────────────────────────────────────────────────────────

    def fit(self, df: pd.DataFrame) -> "AnomalyDetector":
        """
        Encode features, train IsolationForest, compute predictions & SHAP.
        """
        self.df_full = df.copy()

        # Encode protocol
        self.le.fit(df["protocol"])
        df_enc = df.copy()
        df_enc["protocol_encoded"] = self.le.transform(df["protocol"])
        self.X_encoded = df_enc[FEATURE_COLS].copy()

        # Train
        self.model.fit(self.X_encoded)
        self._trained = True

        # Predict: -1 → anomaly, 1 → normal
        preds  = self.model.predict(self.X_encoded)
        scores = self.model.decision_function(self.X_encoded)  # higher = more normal

        self.df_full["anomaly_flag"]  = (preds == -1).astype(int)
        self.df_full["anomaly_score"] = -scores          # flip: higher = more anomalous

        # SHAP values (TreeExplainer supports IsolationForest)
        try:
            explainer = shap.TreeExplainer(self.model)
            raw = explainer.shap_values(self.X_encoded)
            # Some SHAP versions return list; take first element for IF
            if isinstance(raw, list):
                raw = raw[0]
            self._shap_values   = raw
            ev = explainer.expected_value
            self._expected_value = float(ev[0] if hasattr(ev, "__len__") else ev)
        except Exception as exc:
            warnings.warn(f"SHAP computation failed: {exc}. Falling back to feature std.")
            self._shap_values   = None
            self._expected_value = None

        return self

    # ── Results ───────────────────────────────────────────────────────────────

    def get_results(self) -> pd.DataFrame:
        """Return the full dataframe with anomaly_flag and anomaly_score appended."""
        if not self._trained:
            raise RuntimeError("Call fit() first.")
        return self.df_full

    def get_anomalies(self) -> pd.DataFrame:
        """Return only flagged rows."""
        return self.df_full[self.df_full["anomaly_flag"] == 1].copy()

    def get_stats(self) -> dict:
        total   = len(self.df_full)
        flagged = int(self.df_full["anomaly_flag"].sum())
        return {
            "total_flows":     total,
            "anomalies":       flagged,
            "normal":          total - flagged,
            "anomaly_rate_pct": round(100 * flagged / total, 2),
            "shap_available":   self._shap_values is not None,
        }

    # ── SHAP Explanations ─────────────────────────────────────────────────────

    def get_shap_bar(self, df_idx: int) -> plt.Figure | None:
        """
        Horizontal bar chart of SHAP contributions for one row.
        Red bars push toward anomaly; green bars toward normal.
        """
        if self._shap_values is None:
            return None

        sv   = self._shap_values[df_idx]
        feat = [FEATURE_DISPLAY.get(c, c) for c in FEATURE_COLS]
        val  = self.X_encoded.iloc[df_idx].values

        order = np.argsort(np.abs(sv))[::-1]
        sv_ord   = sv[order]
        feat_ord = [feat[i] for i in order]
        val_ord  = [val[i] for i in order]

        colors = ["#ef4444" if v > 0 else "#10b981" for v in sv_ord]

        fig, ax = plt.subplots(figsize=(9, 5))
        fig.patch.set_facecolor("#0f1629")
        ax.set_facecolor("#0f1629")

        bars = ax.barh(
            range(len(sv_ord)), sv_ord,
            color=colors, edgecolor="none", height=0.6,
        )

        # Value annotations
        for i, (bar, raw_v) in enumerate(zip(bars, val_ord)):
            w = bar.get_width()
            ax.text(
                w + 0.0005 * np.sign(w), i,
                f"  actual={raw_v:.2g}",
                va="center", ha="left" if w >= 0 else "right",
                color="#94a3b8", fontsize=7.5,
            )

        ax.set_yticks(range(len(feat_ord)))
        ax.set_yticklabels(feat_ord, color="#e2e8f0", fontsize=9)
        ax.set_xlabel("SHAP value  (impact on anomaly score)", color="#94a3b8")
        ax.set_title(
            f"Feature Contributions — Flow ID {self.df_full.iloc[df_idx]['flow_id']}",
            color="#00d4ff", fontsize=11, pad=12,
        )
        ax.tick_params(colors="#94a3b8")
        ax.spines[:].set_color("#1e2d4a")
        ax.axvline(0, color="#334155", linewidth=1)

        legend_elems = [
            mpatches.Patch(color="#ef4444", label="Pushes → Anomaly"),
            mpatches.Patch(color="#10b981", label="Pushes → Normal"),
        ]
        ax.legend(handles=legend_elems, facecolor="#0f1629",
                  labelcolor="#e2e8f0", fontsize=8, loc="lower right")

        plt.tight_layout()
        return fig

    def get_shap_table(self, df_idx: int) -> pd.DataFrame | None:
        """
        Return a tidy DataFrame of feature | raw_value | shap_value | direction.
        """
        if self._shap_values is None:
            return None

        sv  = self._shap_values[df_idx]
        val = self.X_encoded.iloc[df_idx].values

        rows = []
        for col, s, v in zip(FEATURE_COLS, sv, val):
            rows.append({
                "Feature":     FEATURE_DISPLAY.get(col, col),
                "Raw Value":   round(float(v), 4),
                "SHAP Value":  round(float(s), 6),
                "|Impact|":    round(abs(float(s)), 6),
                "Direction":   "▲ Anomaly" if s > 0 else "▼ Normal",
            })
        return (
            pd.DataFrame(rows)
            .sort_values("|Impact|", ascending=False)
            .reset_index(drop=True)
        )

    # ── Scatter Plot Data ─────────────────────────────────────────────────────

    def get_scatter_data(self) -> pd.DataFrame:
        """Return a DataFrame ready for Plotly scatter plotting."""
        df = self.df_full.copy()
        df["display_label"] = np.where(df["anomaly_flag"] == 1, "Anomaly", "Normal")
        return df


# ── Convenience Function ──────────────────────────────────────────────────────

def train_detector(df: pd.DataFrame) -> AnomalyDetector:
    """Create and fit an AnomalyDetector on *df*."""
    det = AnomalyDetector()
    det.fit(df)
    return det


if __name__ == "__main__":
    from modules.data_generator import generate_dataset
    df  = generate_dataset()
    det = train_detector(df)
    st  = det.get_stats()
    print(f"Stats: {st}")
    anoms = det.get_anomalies()
    print(f"First anomaly:\n{anoms.head(1).T}")
    if st["shap_available"]:
        idx = anoms.index[0]
        fig = det.get_shap_bar(idx)
        fig.savefig("shap_bar_demo.png", dpi=120)
        print("Saved shap_bar_demo.png")
