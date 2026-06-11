"""
modules/cti_parser.py
─────────────────────
Regex-based Cyber Threat Intelligence parser.

Pipeline:
  1. Extract Indicators of Compromise (IoCs) using curated regex patterns.
  2. Identify attack types from keyword signatures.
  3. Package everything into a valid STIX 2.1 Bundle using the stix2 library.

No external ML model downloads required — fully offline.
"""

import re
import json
from datetime import datetime, timezone
from typing import Any

import stix2

# ── Regex Patterns ────────────────────────────────────────────────────────────

_IPV4 = re.compile(
    r'\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}'
    r'(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b'
)
_IPV6 = re.compile(
    r'\b(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}\b'
)
_CVE = re.compile(r'CVE-\d{4}-\d{4,7}', re.IGNORECASE)
_MD5 = re.compile(r'\b[a-fA-F0-9]{32}\b')
_SHA256 = re.compile(r'\b[a-fA-F0-9]{64}\b')
_URL = re.compile(r'https?://[^\s<>"{}|\\^`\[\]]+')
_DOMAIN = re.compile(
    r'\b(?!(?:\d{1,3}\.){3}\d{1,3}\b)'      # not an IP
    r'(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)'
    r'+(?:com|org|net|edu|gov|mil|io|xyz|ru|cn|uk|de|fr|info|biz)\b',
    re.IGNORECASE,
)
_PORT_EXPLICIT = re.compile(
    r'(?:port[s]?\s+(?:number[s]?\s+)?|tcp\s+port\s+|udp\s+port\s+)'
    r'(\d{1,5})',
    re.IGNORECASE,
)
_PORT_COLON = re.compile(r':\s*(\d{1,5})\b')   # e.g. 192.168.1.1:8080

# Attack type keyword signatures
_ATTACK_SIGS: dict[str, re.Pattern] = {
    "DDoS": re.compile(
        r'\b(?:ddos|distributed\s+denial[\s\-]+of[\s\-]+service|'
        r'volumetric\s+attack|flood(?:ing)?|syn\s+flood|udp\s+flood)\b',
        re.IGNORECASE,
    ),
    "DoS": re.compile(
        r'\b(?:(?<!distributed )denial[\s\-]+of[\s\-]+service|(?<!\w)dos(?!\w))\b',
        re.IGNORECASE,
    ),
    "SQL Injection": re.compile(
        r'\b(?:sql\s+injection|sqli|union[\s\-]+based|blind\s+sql)\b',
        re.IGNORECASE,
    ),
    "XSS": re.compile(
        r'\b(?:xss|cross[\s\-]+site\s+scripting|reflected\s+xss|stored\s+xss)\b',
        re.IGNORECASE,
    ),
    "RCE": re.compile(
        r'\b(?:rce|remote\s+code\s+execution|command\s+injection|'
        r'buffer\s+overflow|arbitrary\s+code)\b',
        re.IGNORECASE,
    ),
    "MITM": re.compile(
        r'\b(?:mitm|man[\s\-]+in[\s\-]+the[\s\-]+middle|'
        r'eavesdrop(?:ping)?|interception)\b',
        re.IGNORECASE,
    ),
    "Ransomware": re.compile(
        r'\b(?:ransomware|ransom\s+attack|lockbit|conti|ryuk|file\s+encryption)\b',
        re.IGNORECASE,
    ),
    "Port Scan": re.compile(
        r'\b(?:port\s+scan(?:ning)?|network\s+recon(?:naissance)?|nmap|'
        r'masscan|zmap)\b',
        re.IGNORECASE,
    ),
    "Brute Force": re.compile(
        r'\b(?:brute[\s\-]+force|password\s+spray(?:ing)?|credential\s+stuffing)\b',
        re.IGNORECASE,
    ),
    "Botnet / C2": re.compile(
        r'\b(?:botnet|c2|command[\s\-]+and[\s\-]+control|c&c|'
        r'beaconing|implant)\b',
        re.IGNORECASE,
    ),
    "Data Exfiltration": re.compile(
        r'\b(?:exfiltrat(?:ion|ing|ed)|data\s+theft|data\s+leak(?:age)?)\b',
        re.IGNORECASE,
    ),
    "Zero-Day": re.compile(
        r'\b(?:zero[\s\-]+day|0[\s\-]+day|unpatched\s+vuln)\b',
        re.IGNORECASE,
    ),
    "Phishing": re.compile(
        r'\b(?:phishing|spear[\s\-]+phishing|credential\s+harvest)\b',
        re.IGNORECASE,
    ),
}

# Severity inference heuristics
_SEV_KEYWORDS: dict[str, list[str]] = {
    "CRITICAL": ["critical", "ransomware", "lockbit", "conti", "rce", "remote code", "buffer overflow", "zero-day", "0-day"],
    "HIGH":     ["high", "sql injection", "ddos", "mitm", "man-in-the-middle", "exfiltration", "cve-202"],
    "MEDIUM":   ["medium", "port scan", "brute force", "reconnaissance"],
    "LOW":      ["low", "phishing", "xss"],
}


# ── Extraction Functions ──────────────────────────────────────────────────────

def _dedupe(lst: list) -> list:
    seen: set = set()
    out = []
    for item in lst:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


def extract_iocs(text: str) -> dict[str, Any]:
    """
    Extract all IoCs from raw threat-intel text.

    Returns a dict with keys:
        ipv4, ipv6, cves, md5_hashes, sha256_hashes,
        urls, domains, ports, attack_types, severity
    """
    ipv4    = _dedupe(_IPV4.findall(text))
    ipv6    = _dedupe(_IPV6.findall(text))
    cves    = _dedupe([m.upper() for m in _CVE.findall(text)])
    md5s    = _dedupe(_MD5.findall(text))
    sha256s = _dedupe(_SHA256.findall(text))
    urls    = _dedupe(_URL.findall(text))

    # Extract domains — exclude those already captured as IPs
    raw_domains = _dedupe(_DOMAIN.findall(text))
    url_hosts = set()
    for u in urls:
        m = re.match(r'https?://([^/:]+)', u)
        if m:
            url_hosts.add(m.group(1).lower())
    domains = [d for d in raw_domains if d.lower() not in url_hosts]

    # Port extraction (explicit mentions + colon notation)
    raw_ports: list[int] = []
    for m in _PORT_EXPLICIT.finditer(text):
        p = int(m.group(1))
        if 1 <= p <= 65535:
            raw_ports.append(p)
    for m in _PORT_COLON.finditer(text):
        p = int(m.group(1))
        if 1 <= p <= 65535:
            raw_ports.append(p)
    ports = _dedupe(raw_ports)

    # Attack type detection
    attack_types = []
    text_lower = text.lower()
    for name, pattern in _ATTACK_SIGS.items():
        if pattern.search(text):
            attack_types.append(name)

    # Severity
    severity = _infer_severity(text_lower, attack_types)

    return {
        "ipv4":          ipv4,
        "ipv6":          ipv6,
        "cves":          cves,
        "md5_hashes":    md5s,
        "sha256_hashes": sha256s,
        "urls":          urls,
        "domains":       domains,
        "ports":         ports,
        "attack_types":  attack_types,
        "severity":      severity,
    }


def _infer_severity(text_lower: str, attack_types: list[str]) -> str:
    at_lower = " ".join(attack_types).lower()
    combined = text_lower + " " + at_lower
    for level in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
        for kw in _SEV_KEYWORDS[level]:
            if kw in combined:
                return level
    return "INFORMATIONAL"


# ── STIX 2.1 Builder ──────────────────────────────────────────────────────────

def _severity_to_tlp(severity: str) -> stix2.MarkingDefinition:
    mapping = {
        "CRITICAL": stix2.TLP_RED,
        "HIGH":     stix2.TLP_RED,
        "MEDIUM":   stix2.TLP_AMBER,
        "LOW":      stix2.TLP_GREEN,
    }
    return mapping.get(severity, stix2.TLP_WHITE)


def build_stix_bundle(iocs: dict[str, Any], raw_text: str = "") -> tuple[stix2.Bundle, str]:
    """
    Convert extracted IoCs into a STIX 2.1 Bundle.

    Returns
    -------
    bundle      : stix2.Bundle object
    bundle_json : Pretty-printed JSON string
    """
    now = datetime.now(timezone.utc)
    tlp_marking = _severity_to_tlp(iocs["severity"])
    stix_objects: list[Any] = []

    # ── Identity (source organisation) ──────────────────────────────────────
    identity = stix2.Identity(
        name="CTI Intelligence Hub",
        identity_class="system",
        description="AI-Driven CTI Extraction Pipeline – Auto-generated Report",
    )
    stix_objects.append(identity)

    # ── Attack Patterns ──────────────────────────────────────────────────────
    attack_pattern_objs: list[stix2.AttackPattern] = []
    for at in iocs["attack_types"]:
        ext_refs = []
        for cve in iocs["cves"]:
            ext_refs.append(stix2.ExternalReference(
                source_name="NVD",
                external_id=cve,
                url=f"https://nvd.nist.gov/vuln/detail/{cve}",
            ))
        ap = stix2.AttackPattern(
            name=at,
            description=f"Attack technique identified: {at}",
            external_references=ext_refs if ext_refs else None,
            created_by_ref=identity.id,
            object_marking_refs=[tlp_marking.id],
        )
        attack_pattern_objs.append(ap)
        stix_objects.append(ap)

    # ── IP-Address Indicators ────────────────────────────────────────────────
    indicators: list[stix2.Indicator] = []
    for ip in iocs["ipv4"]:
        ind = stix2.Indicator(
            name=f"Malicious IPv4: {ip}",
            description=f"IPv4 address observed in threat activity",
            pattern=(
                f"[network-traffic:dst_ref.type = 'ipv4-addr' "
                f"AND network-traffic:dst_ref.value = '{ip}']"
            ),
            pattern_type="stix",
            valid_from=now,
            indicator_types=["malicious-activity"],
            created_by_ref=identity.id,
            object_marking_refs=[tlp_marking.id],
        )
        indicators.append(ind)
        stix_objects.append(ind)

    # ── Domain Indicators ────────────────────────────────────────────────────
    for domain in iocs["domains"]:
        ind = stix2.Indicator(
            name=f"Malicious Domain: {domain}",
            description="Domain observed in C2 or exfiltration activity",
            pattern=f"[domain-name:value = '{domain}']",
            pattern_type="stix",
            valid_from=now,
            indicator_types=["malicious-activity", "compromised"],
            created_by_ref=identity.id,
            object_marking_refs=[tlp_marking.id],
        )
        indicators.append(ind)
        stix_objects.append(ind)

    # ── File Hash Indicators ─────────────────────────────────────────────────
    for h in iocs["md5_hashes"]:
        ind = stix2.Indicator(
            name=f"Malicious File (MD5): {h[:16]}…",
            description="MD5 hash of malicious file observed in incident",
            pattern=f"[file:hashes.MD5 = '{h}']",
            pattern_type="stix",
            valid_from=now,
            indicator_types=["malicious-activity"],
            created_by_ref=identity.id,
            object_marking_refs=[tlp_marking.id],
        )
        indicators.append(ind)
        stix_objects.append(ind)

    for h in iocs["sha256_hashes"]:
        ind = stix2.Indicator(
            name=f"Malicious File (SHA-256): {h[:16]}…",
            description="SHA-256 hash of malicious payload",
            pattern=f"[file:hashes.'SHA-256' = '{h}']",
            pattern_type="stix",
            valid_from=now,
            indicator_types=["malicious-activity"],
            created_by_ref=identity.id,
            object_marking_refs=[tlp_marking.id],
        )
        indicators.append(ind)
        stix_objects.append(ind)

    # ── Relationships: indicator → indicates → attack_pattern ────────────────
    for ind in indicators:
        for ap in attack_pattern_objs:
            rel = stix2.Relationship(
                relationship_type="indicates",
                source_ref=ind.id,
                target_ref=ap.id,
                created_by_ref=identity.id,
                object_marking_refs=[tlp_marking.id],
            )
            stix_objects.append(rel)

    # ── Note with raw summary ────────────────────────────────────────────────
    if raw_text.strip():
        excerpt = raw_text.strip()[:500] + ("…" if len(raw_text) > 500 else "")
        note = stix2.Note(
            abstract="Raw CTI report excerpt (auto-extracted)",
            content=excerpt,
            object_refs=[identity.id],
            created_by_ref=identity.id,
            object_marking_refs=[tlp_marking.id],
        )
        stix_objects.append(note)

    # ── Bundle ───────────────────────────────────────────────────────────────
    bundle = stix2.Bundle(
        objects=stix_objects,
        allow_custom=True,
    )

    bundle_json = json.dumps(json.loads(bundle.serialize()), indent=2)
    return bundle, bundle_json


# ── High-Level Entry Point ────────────────────────────────────────────────────

def parse_and_build(raw_text: str) -> dict[str, Any]:
    """
    Full pipeline: raw threat text → IoCs dict + STIX 2.1 bundle JSON.

    Returns
    -------
    {
        "iocs":        dict of extracted IoCs,
        "bundle":      stix2.Bundle,
        "bundle_json": str (pretty JSON),
        "summary":     dict of counts,
    }
    """
    iocs        = extract_iocs(raw_text)
    bundle, bundle_json = build_stix_bundle(iocs, raw_text)

    total_iocs = (
        len(iocs["ipv4"]) + len(iocs["ipv6"]) +
        len(iocs["cves"]) + len(iocs["md5_hashes"]) +
        len(iocs["sha256_hashes"]) + len(iocs["domains"]) +
        len(iocs["urls"]) + len(iocs["ports"])
    )

    return {
        "iocs":        iocs,
        "bundle":      bundle,
        "bundle_json": bundle_json,
        "summary": {
            "total_iocs":    total_iocs,
            "attack_types":  len(iocs["attack_types"]),
            "stix_objects":  len(bundle.objects),
            "severity":      iocs["severity"],
        },
    }


if __name__ == "__main__":
    sample = """
    A DDoS attack targeted 192.168.1.10 on port 443 using CVE-2023-44487.
    C2 traffic routed through malware.evil.ru. File hash: a3f4b1c2d5e678901234567890abcdef
    """
    result = parse_and_build(sample)
    print(json.dumps(result["iocs"], indent=2))
    print(f"\nSTIX objects: {result['summary']['stix_objects']}")
