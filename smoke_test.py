"""Quick smoke test for all CTI pipeline modules."""
import sys, traceback

PASS = "[PASS]"
FAIL = "[FAIL]"

results = []

# 1. Data Generator
try:
    from modules.data_generator import generate_dataset
    df = generate_dataset(n_normal=50, n_ddos=5, n_portscan=5, n_exfil=5)
    assert len(df) == 65, f"Expected 65 rows, got {len(df)}"
    assert "label" in df.columns
    results.append((PASS, "data_generator", f"{len(df)} rows, cols: {list(df.columns[:5])}"))
except Exception as e:
    results.append((FAIL, "data_generator", traceback.format_exc(limit=2)))

# 2. CTI Parser
try:
    from modules.cti_parser import parse_and_build
    text = "A DDoS attack hit 192.168.1.1 on port 443. CVE-2023-44487. Hash: a3f4b1c2d5e678901234567890abcdef. Domain: evil.ru"
    r = parse_and_build(text)
    assert r["iocs"]["ipv4"], "No IPs extracted"
    assert r["iocs"]["cves"], "No CVEs extracted"
    assert r["iocs"]["attack_types"], "No attack types"
    assert r["bundle_json"], "No STIX JSON"
    results.append((PASS, "cti_parser", f"IoCs: {r['summary']['total_iocs']}, STIX objects: {r['summary']['stix_objects']}"))
except Exception as e:
    results.append((FAIL, "cti_parser", traceback.format_exc(limit=2)))

# 3. Anomaly Detector
try:
    from modules.anomaly_detector import train_detector
    df2 = generate_dataset(n_normal=200, n_ddos=20, n_portscan=20, n_exfil=20)
    det = train_detector(df2)
    stats = det.get_stats()
    assert stats["anomalies"] > 0, "No anomalies detected"
    results.append((PASS, "anomaly_detector", f"Anomalies: {stats['anomalies']}/{stats['total_flows']}, SHAP: {stats['shap_available']}"))
except Exception as e:
    results.append((FAIL, "anomaly_detector", traceback.format_exc(limit=2)))

# 4. SHAP Bar Chart
try:
    anoms = det.get_anomalies()
    if len(anoms) > 0:
        idx = anoms.index[0]
        fig = det.get_shap_bar(idx)
        assert fig is not None, "SHAP bar returned None"
        results.append((PASS, "shap_bar_chart", f"Figure created for row {idx}"))
    else:
        results.append((PASS, "shap_bar_chart", "Skipped (no anomalies)"))
except Exception as e:
    results.append((FAIL, "shap_bar_chart", traceback.format_exc(limit=2)))

# 5. Privacy Shield
try:
    from modules.privacy_shield import apply_privacy_shield
    df3 = generate_dataset(n_normal=20, n_ddos=2, n_portscan=2, n_exfil=2)
    df_anon, applied = apply_privacy_shield(df3)
    assert "***" in df_anon["src_ip"].iloc[0], "IP not masked"
    assert df_anon["imsi"].iloc[0].startswith("IMSI-"), "IMSI not hashed"
    assert len(applied) == 3, f"Expected 3 techniques, got {len(applied)}"
    results.append((PASS, "privacy_shield", f"Techniques: {applied}"))
except Exception as e:
    results.append((FAIL, "privacy_shield", traceback.format_exc(limit=2)))

# Summary
print("\n" + "="*60)
print("  CTI PIPELINE — MODULE SMOKE TEST")
print("="*60)
for status, module, detail in results:
    print(f"  {status}  {module:<22}  {detail[:80]}")
print("="*60)
passed = sum(1 for s, _, _ in results if s == PASS)
print(f"\n  {passed}/{len(results)} modules passed\n")
sys.exit(0 if passed == len(results) else 1)
