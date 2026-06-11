# 🛡️ CTI Intelligence Hub

> **AI-Driven Cyber Threat Intelligence Extraction & Explainable Anomaly Detection Pipeline for Next-Gen 5G Network Telemetry**

![Python](https://img.shields.io/badge/Python-3.10%2B-blue?style=flat-square&logo=python)
![Streamlit](https://img.shields.io/badge/Streamlit-Dashboard-red?style=flat-square&logo=streamlit)
![scikit-learn](https://img.shields.io/badge/scikit--learn-IsolationForest-orange?style=flat-square&logo=scikit-learn)
![SHAP](https://img.shields.io/badge/XAI-SHAP-purple?style=flat-square)
![STIX 2.1](https://img.shields.io/badge/CTI_Standard-STIX_2.1-green?style=flat-square)
![License](https://img.shields.io/badge/License-MIT-lightgrey?style=flat-square)

---

## 📌 What is This Project?

This project is a **full-stack cybersecurity intelligence tool** built entirely in Python. It simulates how a real-world **Security Operations Centre (SOC)** or **5G telecom operator** would:

1. **Parse** raw, unstructured threat reports → and convert them into structured, globally shareable intelligence (STIX 2.1 format)
2. **Detect** suspicious/anomalous behaviour in network traffic using an unsupervised Machine Learning model
3. **Explain** *why* a network flow was flagged using Explainable AI (SHAP)
4. **Protect** sensitive subscriber data (IP addresses, IMSIs) before sharing it to a central dashboard

All of this runs on a **beautiful interactive Streamlit dashboard** — no coding required to use it.

> 💡 **No paid APIs. No model downloads. 100% free and offline.**

---

## 🖼️ Dashboard Preview

The app has **4 interactive tabs**:

| Tab | What it does |
|-----|-------------|
| 🔍 CTI Parser | Paste any threat report → get STIX 2.1 JSON + extracted IoCs |
| 📊 Threat Analytics | View ML-detected anomalies on interactive charts |
| 🧠 Explainability (XAI) | See exactly *why* each flow was flagged (SHAP bar chart) |
| 🔒 Privacy Shield | Anonymise IPs & IMSIs before sharing data |

---

## 🧠 How It Works — Simple Explanation

```
Raw Threat Report (text)
        │
        ▼
  ┌─────────────┐
  │ CTI Parser  │  ← Regex extracts IPs, CVEs, hashes, domains, attack types
  └─────────────┘
        │
        ▼
  ┌──────────────────┐
  │  STIX 2.1 Bundle │  ← Global standard JSON format for threat sharing
  └──────────────────┘

Synthetic 5G Network Logs (1380 flows)
        │
        ▼
  ┌───────────────────┐
  │ Isolation Forest  │  ← Unsupervised ML flags anomalous traffic
  └───────────────────┘
        │
        ▼
  ┌──────────────────────────┐
  │  SHAP Explainability     │  ← Shows WHICH feature caused the alert
  └──────────────────────────┘
        │
        ▼
  ┌──────────────────────────┐
  │  Privacy Shield          │  ← Masks IPs & hashes IMSIs before sharing
  └──────────────────────────┘
```

---

## 🗂️ Project Structure

```
CTI/
│
├── app.py                        ← 🚀 Main Streamlit dashboard (run this!)
├── requirements.txt              ← All Python dependencies
├── README.md                     ← You are here
├── smoke_test.py                 ← Quick test to verify all modules work
│
├── .streamlit/
│   └── config.toml               ← Dark theme configuration
│
├── modules/                      ← Core logic (backend)
│   ├── __init__.py
│   ├── cti_parser.py             ← Regex IoC extractor + STIX 2.1 builder
│   ├── anomaly_detector.py       ← Isolation Forest + SHAP explanations
│   ├── privacy_shield.py         ← IP masking, IMSI hashing, Gaussian noise
│   └── data_generator.py         ← Synthetic 5G network telemetry generator
│
└── assets/
    └── sample_cti_reports.py     ← 5 pre-written 5G threat report examples
```

---

## ⚙️ Tech Stack

| Component | Technology | Purpose |
|-----------|-----------|---------|
| Language | Python 3.10+ | Core language |
| CTI Standard | `stix2` library | STIX 2.1 threat intelligence formatting |
| ML Model | `scikit-learn` Isolation Forest | Unsupervised anomaly detection |
| Explainable AI | `shap` | Feature contribution explanations |
| Dashboard | `streamlit` + `plotly` | Interactive visual interface |
| Data Privacy | HMAC-SHA256 + Gaussian noise | Privacy-preserving data sharing |
| Data Generation | `faker` + `numpy` | Synthetic 5G telemetry simulation |

---

## 🚀 Getting Started

### Prerequisites

Make sure you have **Python 3.10 or higher** installed.

Check your version:
```bash
python --version
```

---

### Step 1 — Clone or Download the Project

**Option A — Clone via Git:**
```bash
git clone https://github.com/YOUR_USERNAME/CTI-Intelligence-Hub.git
cd CTI-Intelligence-Hub
```

**Option B — Download ZIP:**
- Click the green **Code** button on this page → **Download ZIP**
- Extract the folder → open a terminal inside it

---

### Step 2 — Install Dependencies

```bash
pip install -r requirements.txt
```

> ⏳ This may take **2–3 minutes** the first time (SHAP and numba are large packages). Just let it finish.

---

### Step 3 — Run the Dashboard

```bash
python -m streamlit run app.py
```

Your browser will automatically open at:
```
http://localhost:8501
```

> 🧠 On **first launch**, the app trains the Isolation Forest model — this takes about **10–15 seconds**. After that it's cached and instant.

---

## 🔍 Feature Deep Dive

### Tab 1 — CTI Parser

**What it does:**
Takes any unstructured threat intelligence text (like an incident report or security bulletin) and automatically extracts:

| IoC Type | Example |
|----------|---------|
| IPv4 Addresses | `192.168.1.10`, `185.234.219.21` |
| CVE IDs | `CVE-2023-44487` |
| File Hashes | MD5, SHA-256 |
| Domains | `malware.evil.ru`, `c2-server.xyz` |
| Ports | `443`, `4444`, `38412` |
| Attack Types | DDoS, SQL Injection, RCE, MITM, Ransomware... |

Then packages everything into a **STIX 2.1 Bundle** — the internationally recognised format for sharing Cyber Threat Intelligence (used by MITRE ATT&CK, MISP, OpenCTI, etc.).

**5 pre-written sample reports included:**
- 🔴 DDoS Attack on 5G AMF Node
- 🟠 SQL Injection on Network Management APIs
- 🟠 MITM Attack on Xn Interface
- 🟡 Port Scanning on Core Network
- 🔴 Ransomware via RCE in UPF Component

---

### Tab 2 — Threat Analytics

**What it does:**
Uses a **synthetic 5G network telemetry dataset** (auto-generated, ~1380 network flows) with three injected anomaly classes:

| Anomaly Class | Description |
|--------------|-------------|
| 🔴 DDoS | Extremely high packet rates (8,000–80,000 pps), short burst flows |
| 🟡 Port Scan | Many flows with tiny byte counts, sequential destination ports |
| 🟣 Data Exfiltration | Low packet rate but enormous byte transfers over unusual ports |

The **Isolation Forest** model (unsupervised ML) learns what "normal" traffic looks like and flags anything that deviates significantly.

**Charts shown:**
- Interactive scatter plot (Packet Rate vs Byte Count)
- Anomaly score distribution histogram
- Traffic composition pie chart
- Full table of all flagged anomalous flows (downloadable as CSV)

---

### Tab 3 — Explainability (XAI)

**What it does:**
This is the most important tab for demonstrating "Explainable AI". When the model flags a flow as anomalous, it doesn't just say *"this is suspicious"* — it shows **exactly which network features caused the alert**, using **SHAP (SHapley Additive exPlanations)**.

**Example output for a DDoS flow:**
- 🔴 `Packet Rate (pps)` → SHAP value: +0.45 → *"This is 60x higher than normal — primary reason for the alert"*
- 🔴 `Byte Count` → SHAP value: +0.21 → *"Unusually high volume"*
- 🟢 `Flow Duration` → SHAP value: -0.08 → *"Short duration slightly reduces suspicion"*

This mirrors what real-world **XAI-driven SOC tools** do — giving analysts a reason, not just an alert.

---

### Tab 4 — Privacy Shield

**What it does:**
Before threat intelligence is shared with a central dashboard, all sensitive identifiers are **anonymised locally** — the data never leaves your machine in raw form.

Three privacy techniques are demonstrated:

| Technique | Before | After |
|-----------|--------|-------|
| IP Masking | `192.168.100.45` | `192.168.***.***` |
| IMSI Pseudonymisation | `310150123456789` | `IMSI-A3F4B1C2D5E67890` |
| Differential Noise | `packet_rate: 1200` | `packet_rate: 1213.7` |

A **statistical utility report** also shows that the anonymised data still preserves the original distributions (mean drift < 5%), making it analytically useful even after anonymisation.

---

## 📊 Dataset Details

The synthetic dataset simulates **5G core network traffic** with these features:

| Feature | Description |
|---------|-------------|
| `src_ip` / `dst_ip` | Source and destination IP addresses |
| `imsi` | 15-digit mobile subscriber identity |
| `src_port` / `dst_port` | Network ports |
| `protocol` | TCP / UDP / ICMP / SCTP |
| `packet_rate` | Packets per second |
| `byte_count` | Total bytes in the flow |
| `flow_duration` | Duration in seconds |
| `flag_count` | TCP flag count |
| `avg_packet_size` | Average packet size in bytes |
| `label` | Ground truth (normal / ddos / port_scan / exfiltration) |

> The label column is **not used during training** (it's unsupervised). It's only used to evaluate how well the model caught the injected anomalies.

---

## 🧪 Running the Tests

To verify all modules are working correctly:

```bash
python smoke_test.py
```

Expected output:
```
============================================================
  CTI PIPELINE — MODULE SMOKE TEST
============================================================
  [PASS]  data_generator        65 rows generated successfully
  [PASS]  cti_parser            IoCs: 5, STIX objects: 9
  [PASS]  anomaly_detector      Anomalies: 32/260, SHAP: True
  [PASS]  shap_bar_chart        Figure created successfully
  [PASS]  privacy_shield        3 techniques applied

  5/5 modules passed
============================================================
```

---

## 🔐 Privacy & Security Notes

- ✅ **No external API calls** — everything runs locally on your machine
- ✅ **No paid models or subscriptions** required
- ✅ **No raw subscriber data is ever transmitted** externally
- ✅ IP anonymisation complies with **GDPR Article 4(5)** pseudonymisation requirements
- ✅ IMSI hashing uses **HMAC-SHA256** — irreversible without the secret salt

---

## 🌐 Real-World Relevance

This project demonstrates concepts used in real-world systems:

| Concept | Real-World Equivalent |
|---------|----------------------|
| STIX 2.1 output | MISP, OpenCTI, IBM QRadar threat feeds |
| Isolation Forest | Darktrace, Vectra AI, Cisco Stealthwatch |
| SHAP explanations | Splunk SOAR, Microsoft Sentinel AI |
| IMSI pseudonymisation | 3GPP TS 33.501 (5G security standards) |
| Privacy-preserving sharing | Federated CTI sharing (FIRST, FS-ISAC) |

---

## 📁 Key Files Reference

| File | What to look at |
|------|----------------|
| [`app.py`](app.py) | Full Streamlit UI — 4 tabs, all CSS styling |
| [`modules/cti_parser.py`](modules/cti_parser.py) | All regex patterns + STIX 2.1 builder logic |
| [`modules/anomaly_detector.py`](modules/anomaly_detector.py) | IsolationForest training + SHAP integration |
| [`modules/privacy_shield.py`](modules/privacy_shield.py) | IP masking, HMAC hashing, Gaussian noise |
| [`modules/data_generator.py`](modules/data_generator.py) | Synthetic 5G dataset generation logic |
| [`assets/sample_cti_reports.py`](assets/sample_cti_reports.py) | 5 realistic 5G threat report texts |

---

## 🙋 FAQ

**Q: Does this need an internet connection?**
> No. Everything runs 100% offline after the initial `pip install`.

**Q: What Python version do I need?**
> Python 3.10 or higher. Check with `python --version`.

**Q: The first launch is slow — is that normal?**
> Yes. SHAP uses Numba JIT compilation on first run (compiles once, then it's cached). Subsequent launches are fast.

**Q: Can I use a real network dataset instead of the synthetic one?**
> Yes! Drop a CSV file in the Privacy Shield tab's upload section, or modify `data_generator.py` to load your own data.

**Q: What is STIX 2.1?**
> STIX (Structured Threat Information eXpression) is the global standard format for sharing cyber threat intelligence. It's used by MITRE ATT&CK, government CERTs, and enterprise security platforms worldwide.

---

## 📜 License

This project is licensed under the **MIT License** — free to use, modify, and distribute.

---

## 🤝 Contributing

Pull requests are welcome! If you find a bug or want to add a feature:
1. Fork the repo
2. Create a branch (`git checkout -b feature/your-feature`)
3. Commit your changes (`git commit -m 'Add your feature'`)
4. Push to the branch (`git push origin feature/your-feature`)
5. Open a Pull Request

---

<div align="center">

Made with ❤️ for cybersecurity, AI, and 5G network research

**[⭐ Star this repo if you found it useful!]**

</div>
