"""
modules/data_generator.py
─────────────────────────
Generates a synthetic 5G network telemetry dataset simulating traffic on
a 5G core network (AMF, UPF, gNB nodes). Injects three anomaly classes:
  • DDoS  – high packet rate, large byte counts, short durations
  • Port Scan – many flows with tiny payloads, sequential dst ports
  • Data Exfiltration – low rate but enormous byte transfer, long duration
"""

import numpy as np
import pandas as pd
from faker import Faker
import os
import random

fake = Faker()
SEED = 42
rng = np.random.default_rng(SEED)
random.seed(SEED)

# ── Helpers ───────────────────────────────────────────────────────────────────

PROTOCOLS = ["TCP", "UDP", "ICMP", "SCTP"]
COMMON_PORTS = [22, 53, 80, 443, 8080, 8443, 3000, 5060, 2152, 38412]
C2_PORTS     = [4444, 6666, 8888, 9001, 1337, 31337]
HIGH_PORTS   = list(range(49152, 65535))


def _random_ip(prefix: str = "") -> str:
    if prefix:
        return f"{prefix}.{rng.integers(1, 254)}.{rng.integers(1, 254)}"
    return f"{rng.integers(10,192)}.{rng.integers(1,254)}.{rng.integers(1,254)}.{rng.integers(1,254)}"


def _random_imsi() -> str:
    """Generate a realistic 15-digit IMSI (MCC=310, MNC=150)."""
    return f"310150{rng.integers(100_000_000, 999_999_999):09d}"


def _generate_normal(n: int) -> pd.DataFrame:
    rows = []
    for _ in range(n):
        pkt_rate  = rng.integers(10, 600)
        duration  = round(float(rng.uniform(1, 60)), 3)
        avg_pkt   = rng.integers(64, 1500)
        byte_cnt  = int(pkt_rate * duration * avg_pkt)
        rows.append({
            "src_ip":        _random_ip("10.0"),
            "dst_ip":        _random_ip("172.16"),
            "imsi":          _random_imsi(),
            "src_port":      int(rng.integers(1024, 65535)),
            "dst_port":      int(random.choice(COMMON_PORTS)),
            "protocol":      random.choice(["TCP", "UDP", "SCTP"]),
            "packet_rate":   int(pkt_rate),
            "byte_count":    int(byte_cnt),
            "flow_duration": duration,
            "flag_count":    int(rng.integers(0, 6)),
            "avg_packet_size": int(avg_pkt),
            "label":         "normal",
        })
    return pd.DataFrame(rows)


def _generate_ddos(n: int) -> pd.DataFrame:
    """High packet rate, large volumes, short bursts."""
    rows = []
    target_ips = ["10.0.1.100", "10.0.1.101", "10.0.2.50"]
    for _ in range(n):
        pkt_rate  = rng.integers(8_000, 80_000)
        duration  = round(float(rng.uniform(0.05, 2.0)), 4)
        avg_pkt   = rng.integers(40, 100)     # small, many packets
        byte_cnt  = int(pkt_rate * duration * avg_pkt)
        rows.append({
            "src_ip":        _random_ip("185.234"),
            "dst_ip":        random.choice(target_ips),
            "imsi":          _random_imsi(),
            "src_port":      int(rng.integers(1024, 65535)),
            "dst_port":      random.choice([80, 443, 38412]),
            "protocol":      "UDP",
            "packet_rate":   int(pkt_rate),
            "byte_count":    int(byte_cnt),
            "flow_duration": duration,
            "flag_count":    int(rng.integers(8, 60)),
            "avg_packet_size": int(avg_pkt),
            "label":         "ddos",
        })
    return pd.DataFrame(rows)


def _generate_port_scan(n: int) -> pd.DataFrame:
    """Low byte count, tiny duration, sequential unusual ports."""
    rows = []
    for i in range(n):
        rows.append({
            "src_ip":        _random_ip("45.33"),
            "dst_ip":        _random_ip("10.0"),
            "imsi":          _random_imsi(),
            "src_port":      int(rng.integers(40000, 60000)),
            "dst_port":      int((i % 1024) + 1),   # sequential scan
            "protocol":      "TCP",
            "packet_rate":   int(rng.integers(50, 300)),
            "byte_count":    int(rng.integers(40, 200)),    # tiny payload
            "flow_duration": round(float(rng.uniform(0.001, 0.05)), 5),
            "flag_count":    int(rng.integers(1, 3)),
            "avg_packet_size": int(rng.integers(40, 80)),
            "label":         "port_scan",
        })
    return pd.DataFrame(rows)


def _generate_exfiltration(n: int) -> pd.DataFrame:
    """Low-and-slow with enormous byte transfer over unusual ports."""
    rows = []
    for _ in range(n):
        pkt_rate  = rng.integers(20, 100)
        duration  = round(float(rng.uniform(120, 900)), 2)
        avg_pkt   = rng.integers(900, 1500)
        byte_cnt  = int(pkt_rate * duration * avg_pkt)
        rows.append({
            "src_ip":        _random_ip("10.0"),
            "dst_ip":        _random_ip("198.51"),
            "imsi":          _random_imsi(),
            "src_port":      int(rng.integers(1024, 65535)),
            "dst_port":      int(random.choice(C2_PORTS)),
            "protocol":      "TCP",
            "packet_rate":   int(pkt_rate),
            "byte_count":    int(byte_cnt),
            "flow_duration": duration,
            "flag_count":    int(rng.integers(1, 4)),
            "avg_packet_size": int(avg_pkt),
            "label":         "exfiltration",
        })
    return pd.DataFrame(rows)


# ── Public API ────────────────────────────────────────────────────────────────

def generate_dataset(
    n_normal: int = 1200,
    n_ddos: int = 60,
    n_portscan: int = 60,
    n_exfil: int = 60,
    save_path: str = None,
) -> pd.DataFrame:
    """
    Generate and optionally save a synthetic network telemetry dataset.

    Returns
    -------
    pd.DataFrame  with columns:
        src_ip, dst_ip, imsi, src_port, dst_port, protocol,
        packet_rate, byte_count, flow_duration, flag_count,
        avg_packet_size, label
    """
    df = pd.concat([
        _generate_normal(n_normal),
        _generate_ddos(n_ddos),
        _generate_port_scan(n_portscan),
        _generate_exfiltration(n_exfil),
    ], ignore_index=True)

    # shuffle rows
    df = df.sample(frac=1, random_state=SEED).reset_index(drop=True)
    df.insert(0, "flow_id", range(1, len(df) + 1))

    if save_path:
        os.makedirs(os.path.dirname(save_path), exist_ok=True)
        df.to_csv(save_path, index=False)

    return df


def get_feature_columns() -> list[str]:
    """Return the numeric/encoded feature columns used for ML training."""
    return [
        "src_port", "dst_port", "packet_rate", "byte_count",
        "flow_duration", "flag_count", "avg_packet_size", "protocol_encoded",
    ]


if __name__ == "__main__":
    df = generate_dataset(save_path="data/synthetic_network_logs.csv")
    print(df.head())
    print(f"\nDataset shape: {df.shape}")
    print(f"Label distribution:\n{df['label'].value_counts()}")
