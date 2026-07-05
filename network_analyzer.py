#!/usr/bin/env python3
"""
Network Traffic Analyzer
-------------------------
Reads a PCAP file and flags suspicious activity:
  - Port scans (many distinct destination ports from one source in a short window)
  - Suspicious / anomalous DNS queries (very long or high-entropy domain names,
    excessive NXDOMAIN responses -- classic signs of DNS tunneling)
  - Plaintext credentials in cleartext protocols (HTTP Basic Auth, FTP USER/PASS,
    Telnet, HTTP form fields containing "password")

Outputs a structured JSON report plus a human-readable summary to stdout.

Usage:
    python network_analyzer.py capture.pcap
    python network_analyzer.py capture.pcap --out report.json
"""

import argparse
import base64
import json
import math
import re
import sys
from collections import defaultdict
from datetime import datetime, timezone

from scapy.all import rdpcap, TCP, UDP, IP, DNS, DNSQR, Raw

# ---------------------------------------------------------------------------
# Tunable thresholds -- adjust these as you learn what "normal" traffic looks
# like in your test captures. Document *why* you chose these in your writeup;
# that reasoning is what a hiring manager actually wants to see.
# ---------------------------------------------------------------------------
PORT_SCAN_WINDOW_SECONDS = 10      # look at ports touched within this window
PORT_SCAN_UNIQUE_PORT_THRESHOLD = 15   # >= this many distinct dst ports = scan
DNS_LABEL_LENGTH_THRESHOLD = 50    # suspiciously long hostname
DNS_ENTROPY_THRESHOLD = 3.8        # Shannon entropy above this looks randomized
CRED_KEYWORDS = [b"password", b"passwd", b"pwd", b"user=", b"login", b"USER ", b"PASS "]


def shannon_entropy(data: str) -> float:
    """Rough measure of 'randomness' in a string -- DNS tunneling / DGA domains
    tend to look more random than normal hostnames."""
    if not data:
        return 0.0
    freq = defaultdict(int)
    for ch in data:
        freq[ch] += 1
    length = len(data)
    return -sum((count / length) * math.log2(count / length) for count in freq.values())


def detect_port_scans(packets):
    """Group TCP packets by source IP, bucket by time window, flag sources
    that touch an unusually high number of distinct destination ports."""
    findings = []
    # src_ip -> list of (timestamp, dst_port)
    activity = defaultdict(list)

    for pkt in packets:
        if IP in pkt and TCP in pkt:
            activity[pkt[IP].src].append((float(pkt.time), pkt[TCP].dport))

    for src_ip, events in activity.items():
        events.sort(key=lambda e: e[0])
        window_start = 0
        for i in range(len(events)):
            window_ports = set()
            t0 = events[i][0]
            j = i
            while j < len(events) and events[j][0] - t0 <= PORT_SCAN_WINDOW_SECONDS:
                window_ports.add(events[j][1])
                j += 1
            if len(window_ports) >= PORT_SCAN_UNIQUE_PORT_THRESHOLD:
                findings.append({
                    "type": "port_scan",
                    "source_ip": src_ip,
                    "unique_ports_touched": len(window_ports),
                    "window_seconds": PORT_SCAN_WINDOW_SECONDS,
                    "first_seen": datetime.fromtimestamp(t0, tz=timezone.utc).isoformat(),
                    "severity": "medium",
                })
                break  # one finding per source is enough for a v1 report
    return findings


def detect_dns_anomalies(packets):
    """Flag unusually long or high-entropy DNS queries, and count NXDOMAIN
    responses per source (a spike can indicate tunneling or a misbehaving/
    infected host doing domain generation algorithm (DGA) lookups)."""
    findings = []
    nxdomain_counts = defaultdict(int)

    for pkt in packets:
        if pkt.haslayer(DNS) and pkt.haslayer(DNSQR):
            qname = pkt[DNSQR].qname.decode(errors="ignore").rstrip(".")
            label = qname.split(".")[0] if qname else ""

            if len(qname) >= DNS_LABEL_LENGTH_THRESHOLD:
                findings.append({
                    "type": "suspicious_dns_query",
                    "reason": "unusually_long_hostname",
                    "query": qname,
                    "length": len(qname),
                    "severity": "medium",
                })

            entropy = shannon_entropy(label)
            if entropy >= DNS_ENTROPY_THRESHOLD and len(label) >= 12:
                findings.append({
                    "type": "suspicious_dns_query",
                    "reason": "high_entropy_label_possible_dga_or_tunneling",
                    "query": qname,
                    "entropy": round(entropy, 2),
                    "severity": "high",
                })

            # DNS rcode == 3 is NXDOMAIN
            if pkt.haslayer(DNS) and pkt[DNS].qr == 1 and pkt[DNS].rcode == 3 and IP in pkt:
                nxdomain_counts[pkt[IP].dst] += 1  # dst here = the original requester

    for src_ip, count in nxdomain_counts.items():
        if count >= 10:
            findings.append({
                "type": "excessive_nxdomain",
                "source_ip": src_ip,
                "count": count,
                "severity": "medium",
            })

    return findings


def detect_plaintext_credentials(packets):
    """Scan raw TCP payloads for common cleartext credential patterns:
    HTTP Basic Auth headers, FTP/Telnet USER/PASS commands, and form fields
    that look like login submissions."""
    findings = []

    for pkt in packets:
        if not pkt.haslayer(Raw):
            continue
        payload = bytes(pkt[Raw].load)

        # HTTP Basic Auth: "Authorization: Basic <base64>"
        m = re.search(rb"Authorization:\s*Basic\s+([A-Za-z0-9+/=]+)", payload)
        if m:
            try:
                decoded = base64.b64decode(m.group(1)).decode(errors="ignore")
            except Exception:
                decoded = "<decode_failed>"
            findings.append({
                "type": "plaintext_credentials",
                "protocol": "HTTP Basic Auth",
                "source_ip": pkt[IP].src if IP in pkt else "unknown",
                "dest_ip": pkt[IP].dst if IP in pkt else "unknown",
                "decoded_preview": decoded,
                "severity": "high",
            })
            continue

        # FTP / Telnet style plaintext auth commands
        for keyword in CRED_KEYWORDS:
            if keyword in payload:
                snippet = payload[max(0, payload.find(keyword) - 10):payload.find(keyword) + 40]
                findings.append({
                    "type": "plaintext_credentials",
                    "protocol": "FTP/Telnet/HTTP-form (heuristic match)",
                    "source_ip": pkt[IP].src if IP in pkt else "unknown",
                    "dest_ip": pkt[IP].dst if IP in pkt else "unknown",
                    "matched_keyword": keyword.decode(errors="ignore"),
                    "snippet_preview": snippet.decode(errors="ignore", ),
                    "severity": "high",
                })
                break

    return findings


SESSION_DURATION_THRESHOLD_SECONDS = 60   # sessions longer than this are notable
SESSION_PACKET_THRESHOLD = 500            # combined with duration, suggests active use, not a blip

PRIVATE_PREFIXES = ("10.", "172.16.", "172.17.", "172.18.", "172.19.", "172.2", "172.30.",
                     "172.31.", "192.168.", "127.")


def is_private_ip(ip: str) -> bool:
    return ip.startswith(PRIVATE_PREFIXES)


def detect_sustained_sessions(packets):
    """Flag long-duration, high-volume conversations between an internal host
    and a single external IP -- a signature of interactive RAT/C2 sessions
    (attacker sends a command, gets a burst back, goes idle, repeats)."""
    findings = []
    sessions = defaultdict(list)  # (internal_ip, external_ip) -> [timestamps]

    for pkt in packets:
        if IP not in pkt:
            continue
        src, dst = pkt[IP].src, pkt[IP].dst
        if is_private_ip(src) and not is_private_ip(dst):
            sessions[(src, dst)].append(float(pkt.time))
        elif is_private_ip(dst) and not is_private_ip(src):
            sessions[(dst, src)].append(float(pkt.time))

    for (internal_ip, external_ip), timestamps in sessions.items():
        if len(timestamps) < SESSION_PACKET_THRESHOLD:
            continue
        duration = max(timestamps) - min(timestamps)
        if duration >= SESSION_DURATION_THRESHOLD_SECONDS:
            findings.append({
                "type": "sustained_external_session",
                "internal_host": internal_ip,
                "external_ip": external_ip,
                "packet_count": len(timestamps),
                "duration_seconds": round(duration, 1),
                "reason": "high-volume, long-duration session -- consistent with interactive C2/RAT activity",
                "severity": "high",
            })

    return findings


def build_report(pcap_path: str) -> dict:
    packets = rdpcap(pcap_path)

    report = {
        "source_file": pcap_path,
        "generated_at": datetime.now(tz=timezone.utc).isoformat(),
        "packet_count": len(packets),
        "findings": [],
    }

    report["findings"].extend(detect_port_scans(packets))
    report["findings"].extend(detect_dns_anomalies(packets))
    report["findings"].extend(detect_plaintext_credentials(packets))
    report["findings"].extend(detect_sustained_sessions(packets))

    # simple severity rollup for the executive summary
    severity_counts = defaultdict(int)
    for f in report["findings"]:
        severity_counts[f.get("severity", "unknown")] += 1
    report["summary"] = {
        "total_findings": len(report["findings"]),
        "by_severity": dict(severity_counts),
    }

    return report


def print_human_summary(report: dict):
    print(f"\n=== Network Traffic Analysis Report ===")
    print(f"File:        {report['source_file']}")
    print(f"Packets:     {report['packet_count']}")
    print(f"Findings:    {report['summary']['total_findings']}  "
          f"(by severity: {report['summary']['by_severity']})\n")

    for f in report["findings"]:
        print(f"[{f.get('severity','?').upper():6}] {f['type']}: "
              + ", ".join(f"{k}={v}" for k, v in f.items() if k not in ("type", "severity")))
    print()


def main():
    parser = argparse.ArgumentParser(description="Analyze a PCAP file for suspicious activity.")
    parser.add_argument("pcap", help="Path to the .pcap or .pcapng file to analyze")
    parser.add_argument("--out", help="Optional path to write the JSON report", default=None)
    args = parser.parse_args()

    report = build_report(args.pcap)
    print_human_summary(report)

    if args.out:
        with open(args.out, "w") as f:
            json.dump(report, f, indent=2)
        print(f"Full JSON report written to {args.out}")


if __name__ == "__main__":
    main()
