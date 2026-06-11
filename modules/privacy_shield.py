"""
modules/privacy_shield.py
─────────────────────────
Privacy-preserving data processing before threat vectors are shared
to a central dashboard.

Techniques demonstrated:
  1. IP Anonymisation   – mask the last two octets of each IPv4 address
  2. IMSI Pseudonymisation – deterministic SHA-256 HMAC (consistent pseudonym)
  3. Differential Noise   – optional Gaussian noise added to numeric features
                            simulating local differential privacy

No data ever leaves the local machine; processing is always local-first.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import os
import numpy as np
import pandas as pd

# ── Constants ─────────────────────────────────────────────────────────────────

_SALT = b"cti-privacy-shield-2024"   # static salt for demo (use env var in prod)

NUMERIC_FEATURES = [
    "packet_rate", "byte_count", "flow_duration",
    "flag_count", "avg_packet_size",
]

PRIVACY_LABELS = {
    "ip_mask":      "IP Last-Octet Masking",
    "imsi_hash":    "IMSI SHA-256 Pseudonymisation",
    "noise":        "Differential Gaussian Noise",
}


# ── IP Anonymisation ──────────────────────────────────────────────────────────

_IPV4_RE = re.compile(
    r'\b((?:\d{1,3}\.){1}(?:\d{1,3}\.))(\d{1,3})\.(\d{1,3})\b'
)


def anonymise_ip(ip: str) -> str:
    """
    Mask the 3rd and 4th octets of an IPv4 address.
    192.168.100.45  →  192.168.***.***
    """
    m = _IPV4_RE.match(ip.strip())
    if m:
        return f"{m.group(1)}***.***"
    return "***MASKED***"


def anonymise_ip_column(series: pd.Series) -> pd.Series:
    return series.apply(anonymise_ip)


# ── IMSI Pseudonymisation ─────────────────────────────────────────────────────

def pseudonymise_imsi(imsi: str, salt: bytes = _SALT) -> str:
    """
    Return a deterministic 16-char hex pseudonym using HMAC-SHA256.
    The same IMSI always maps to the same pseudonym (consistent linkability
    within a session while being irreversible without the salt).
    """
    digest = hmac.new(salt, imsi.encode(), hashlib.sha256).hexdigest()
    return f"IMSI-{digest[:16].upper()}"


def pseudonymise_imsi_column(series: pd.Series) -> pd.Series:
    return series.apply(pseudonymise_imsi)


# ── Differential Noise ────────────────────────────────────────────────────────

def add_gaussian_noise(
    df: pd.DataFrame,
    columns: list[str],
    noise_pct: float = 0.05,
    seed: int = 42,
) -> pd.DataFrame:
    """
    Add zero-mean Gaussian noise scaled to *noise_pct* of each column's std.

    Parameters
    ----------
    df        : DataFrame with numeric columns to perturb
    columns   : list of column names to perturb
    noise_pct : noise magnitude as fraction of column std (default 5%)
    seed      : random seed for reproducibility
    """
    rng  = np.random.default_rng(seed)
    df_n = df.copy()
    for col in columns:
        if col in df_n.columns and pd.api.types.is_numeric_dtype(df_n[col]):
            sigma = df_n[col].std() * noise_pct
            noise = rng.normal(0, sigma, size=len(df_n))
            df_n[col] = (df_n[col] + noise).clip(lower=0).round(4)
    return df_n


# ── Full Anonymisation Pipeline ───────────────────────────────────────────────

def apply_privacy_shield(
    df: pd.DataFrame,
    mask_ips: bool = True,
    hash_imsi: bool = True,
    add_noise: bool = True,
    noise_pct: float = 0.05,
) -> tuple[pd.DataFrame, list[str]]:
    """
    Apply selected privacy techniques to a copy of *df*.

    Returns
    -------
    (anonymised_df, list_of_applied_techniques)
    """
    df_anon  = df.copy()
    applied: list[str] = []

    if mask_ips:
        for col in ("src_ip", "dst_ip"):
            if col in df_anon.columns:
                df_anon[col] = anonymise_ip_column(df_anon[col])
        applied.append(PRIVACY_LABELS["ip_mask"])

    if hash_imsi and "imsi" in df_anon.columns:
        df_anon["imsi"] = pseudonymise_imsi_column(df_anon["imsi"])
        applied.append(PRIVACY_LABELS["imsi_hash"])

    if add_noise:
        present = [c for c in NUMERIC_FEATURES if c in df_anon.columns]
        if present:
            df_anon = add_gaussian_noise(df_anon, present, noise_pct=noise_pct)
            applied.append(PRIVACY_LABELS["noise"])

    return df_anon, applied


# ── Diff / Comparison Helper ──────────────────────────────────────────────────

def compare_samples(
    df_original: pd.DataFrame,
    df_anon: pd.DataFrame,
    n: int = 8,
) -> pd.DataFrame:
    """
    Return a side-by-side comparison of the first *n* rows from
    original vs anonymised for key columns.
    """
    cols = ["src_ip", "dst_ip", "imsi", "packet_rate", "byte_count"]
    present = [c for c in cols if c in df_original.columns]

    orig_sub = df_original[present].head(n).copy()
    anon_sub = df_anon[present].head(n).copy()

    orig_sub.columns = [f"Original: {c}" for c in orig_sub.columns]
    anon_sub.columns = [f"Anonymised: {c}" for c in anon_sub.columns]

    return pd.concat([orig_sub.reset_index(drop=True),
                      anon_sub.reset_index(drop=True)], axis=1)


if __name__ == "__main__":
    from modules.data_generator import generate_dataset
    df       = generate_dataset(n_normal=20, n_ddos=3, n_portscan=3, n_exfil=3)
    df_anon, applied = apply_privacy_shield(df)
    print("Applied:", applied)
    print(compare_samples(df, df_anon).to_string())
