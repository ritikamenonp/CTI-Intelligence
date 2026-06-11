"""
Sample CTI Reports for demonstration purposes.
These represent realistic unstructured threat intelligence reports
targeting 5G network infrastructure.
"""

# ── REPORT 1 ──────────────────────────────────────────────────────────────────
REPORT_1 = """[CRITICAL] DDoS Attack on 5G AMF Node – Incident Report IR-2024-0041

A sustained volumetric DDoS attack was detected against our 5G Access and Mobility Management Function (AMF) node
located at 10.45.67.89 on 14 June 2024. The attack originated from a coordinated botnet spanning over 400 compromised
hosts, with primary C2 infrastructure hosted at 185.234.219.21 and 103.78.56.12.

Attack vectors included UDP flood targeting port 38412 (NGAP interface) and TCP SYN floods on port 80.
Peak traffic reached 120 Gbps with 95 million packets per second.

The exploit leveraged CVE-2023-44487 (HTTP/2 Rapid Reset Attack). Malware samples recovered from the botnet
nodes matched hashes: a3f4b1c2d5e678901234567890abcdef (MD5), and
6b86b273ff34fce19d6b804eff5a3f07a5fe2f0d8e1b2c3d4e5f6071234567890abcdef1234 (SHA-256).

Attack traffic originated from the subnet 192.168.100.0/24 and targeted the AMF FQDN: amf-node01.core5g.telco.net.

Recommended mitigations: Deploy rate-limiting on NGAP interface, null-route C2 IPs, apply patch for CVE-2023-44487.
"""

# ── REPORT 2 ──────────────────────────────────────────────────────────────────
REPORT_2 = """[HIGH] SQL Injection Campaign Against Network Management APIs – Alert NM-2024-0089

Our WAF systems flagged a SQL injection campaign targeting the network management REST APIs at 172.16.0.45
between 09:00–11:30 UTC on 2 July 2024. The attacker IP 203.0.113.77 sent over 4,000 malformed HTTP requests
to tcp port 8443 carrying UNION-based SQL payloads.

The threat actor appears affiliated with the APT group "Volt Typhoon". Domains used for staging:
malicious-staging.xyz and c2-server.ru were observed as exfiltration endpoints.

Related CVE: CVE-2024-21762 (Fortinet SQL injection bypass). File hash of dropped webshell:
d8e8fca2dc0f896fd7cb4cb0031ba249 (MD5).

Attack chain: Reconnaissance on port 443 → SQL injection on port 8443 → Webshell deployment → Data exfiltration
via port 4444 to 198.51.100.23.

Immediate actions: Block 203.0.113.77 and 198.51.100.23, rotate API credentials, patch CVE-2024-21762.
"""

# ── REPORT 3 ──────────────────────────────────────────────────────────────────
REPORT_3 = """[HIGH] Man-in-the-Middle (MITM) Attack on Xn Interface – Security Advisory SA-2024-0023

A sophisticated man-in-the-middle interception was discovered on the Xn interface between two gNB nodes
at 10.100.200.15 and 10.100.200.16. The attacker positioned a rogue device with IP 10.100.200.99 to
intercept NAS messages and harvest subscriber IMSI data.

The attack appears to exploit CVE-2021-22145 (improper TLS certificate validation). The rogue node
was first observed beaconing to 91.108.45.67:8080 (Telegram-based C2 channel) and
185.220.101.34 on port 9001 (Tor exit node used for data exfiltration).

Dropped implant hash: 5d41402abc4b2a76b9719d911017c592 (MD5).

The campaign targeted IMSI ranges 310150xxxxxxxxx suggesting focus on US subscriber data.
Cross-site scripting (XSS) payload was also delivered via a crafted OAM portal URL to pivot into
the management network on port 22 (SSH brute force attempts followed).

Mitigation: Enforce mutual TLS on Xn interface, block 91.108.45.67 and 185.220.101.34,
audit gNB certificate stores.
"""

# ── REPORT 4 ──────────────────────────────────────────────────────────────────
REPORT_4 = """[MEDIUM] Port Scanning & Reconnaissance on Core Network – Alert CN-2024-0156

Automated network scans consistent with Nmap tool signatures were detected originating from
external IP 45.33.32.156 targeting the 5G core network segment 10.0.1.0/24.

Scans covered ports 1-65535 with SYN probes, identifying open services on ports 22, 80, 443,
2152 (GTP-U), and 38412 (NGAP). Secondary scanner at 104.21.45.99 performed OS fingerprinting.

No CVE exploitation was observed at this stage. However, the scanning pattern precedes
known intrusion attempts by the "Scattered Spider" threat actor group.

Domains queried during reconnaissance: recon-tool.io and scanner.net.

Recommendation: Block 45.33.32.156 and 104.21.45.99 at perimeter, enable port-knocking on
management interfaces, review firewall rules for GTP-U port 2152.
"""

# ── REPORT 5 ──────────────────────────────────────────────────────────────────
REPORT_5 = """[CRITICAL] Ransomware Deployment via RCE in UPF Component – Incident IR-2024-0078

A remote code execution (RCE) vulnerability in the User Plane Function (UPF) component was exploited
by threat actor IP 198.199.77.188 on 28 August 2024. The exploit targeted port 8805 (PFCP interface)
using a buffer overflow attack, leveraging CVE-2024-3400 (PAN-OS command injection).

Post-exploitation activity included:
- Deployment of LockBit 3.0 ransomware via dropper at hash: 9a0364b9e99bb480dd25e1f0284c8555 (MD5)
- Lateral movement to SMF at 10.20.30.45 and PCF at 10.20.30.67 via port 3000
- Data exfiltration of 5G subscriber profiles to 162.243.75.3 on port 6881 (BitTorrent protocol misuse)
- C2 communication via 167.99.90.88 on tcp port 4444

The ransomware encrypted configuration files on the UPF, SMF, and PCF nodes rendering the 5G core
inoperable for 6 hours. Ransom demand: 12 BTC to wallet address 1A1zP1eP5QGefi2DMPTfTL5SLmv7Divf.

SHA-256 of ransomware payload: 2c624232cdd221771294dfbb310acbc8bbf7f9e5d0afe1e3e70d8a433ae6b7ee

Immediate response: Isolate UPF, SMF, PCF nodes; activate backup systems; do NOT pay ransom;
contact CISA and report to FS-ISAC.
"""
