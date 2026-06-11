# 🛡️ CTI Intelligence Hub

**AI-Driven CTI Extraction & Explainable Anomaly Detection Pipeline for Next-Gen 5G Network Telemetry**

---

## 🚀 Quick Start

### 1. Install dependencies
```bash
pip install -r requirements.txt
```

### 2. Run the dashboard
```bash
streamlit run app.py
```

The app will open at `http://localhost:8501`

---

## 📁 Project Structure

```
CTI/
├── app.py                        # Main Streamlit dashboard (4 tabs)
├── requirements.txt              # Python dependencies
├── .streamlit/
│   └── config.toml               # Dark theme configuration
│
├── modules/
│   ├── cti_parser.py             # Regex IoC extractor → STIX 2.1 builder
│   ├── anomaly_detector.py       # Isolation Forest + SHAP explanations
│   ├── privacy_shield.py         # IP masking, IMSI hashing, Gaussian noise
│   └── data_generator.py         # Synthetic 5G network telemetry generator
│
└── assets/
    └── sample_cti_reports.py     # 5 pre-written 5G threat report samples
```

---

## 🧩 Features

### 🔍 Tab 1 — CTI Parser
- Paste any unstructured threat report
- Extracts: IPv4/IPv6, CVEs, MD5/SHA-256, domains, URLs, ports, attack types
- Auto-generates a **STIX 2.1 Bundle** with Indicators, AttackPatterns, Relationships & TLP markings
- Download the bundle as `.stix2.json`

### 📊 Tab 2 — Threat Analytics
- Synthetic 5G telemetry with 3 injected anomaly classes: **DDoS, Port Scan, Exfiltration**
- Interactive Plotly scatter, histogram & pie charts
- Flagged anomaly table with CSV export

### 🧠 Tab 3 — Explainability (XAI)
- Select any flagged flow — see **SHAP feature contributions**
- Red bars → push toward anomaly, Green bars → push toward normal
- Natural-language AI interpretation summary

### 🔒 Tab 4 — Privacy Shield
- **IP Masking**: last two octets hidden (`192.168.***.***`)
- **IMSI Pseudonymisation**: HMAC-SHA256 (deterministic, irreversible)
- **Differential Noise**: Gaussian perturbation on numeric features
- Before/after comparison + statistical utility preservation report

---

## 🛠️ Tech Stack

| Component       | Technology                        |
|----------------|-----------------------------------|
| Language        | Python 3.10+                      |
| CTI Standard    | STIX 2.1 (`stix2` library)        |
| ML Model        | Isolation Forest (`scikit-learn`) |
| XAI             | SHAP (`shap` library)             |
| Dashboard       | Streamlit + Plotly                |
| Data Privacy    | HMAC-SHA256 + Gaussian noise      |

---

## ⚠️ Notes

- No external API calls or paid models are used — fully offline
- The synthetic dataset is regenerated on first run (cached thereafter)
- SHAP computation adds ~5–10 seconds on first load
