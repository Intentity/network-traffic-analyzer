# Network Traffic Analyzer — Case Study: Xworm C2 Traffic

**Author:** Sameer Abdullah
**Sample source:** [malware-traffic-analysis.net](https://www.malware-traffic-analysis.net), post dated 2026-05-27 ("SmartApe-SG" traffic)
**Tooling:** Custom Python analyzer built on Scapy ([link to repo/network_analyzer.py])

## Summary

I built a Python tool to parse PCAP files and flag indicators of compromise
(port scans, anomalous DNS activity, plaintext credential exposure). When run
against a real Xworm malware traffic sample, the tool's initial three
detectors returned zero findings. Rather than treating that as a dead end, I
manually investigated the capture, identified the actual attacker behavior,
built a fourth detector targeting that specific pattern, and confirmed it
correctly flagged the malicious traffic.

## Environment

- macOS, Python 3.9, virtualenv
- Scapy for PCAP parsing
- Sample: `2026-05-27-part-01-SmartApe-SG-traffic.pcap` (22,585 packets)

## Step 1 — Initial automated scan

Ran the analyzer's existing detectors (port scan, DNS anomaly, plaintext
credentials) against the capture:

```
Packets:     22585
Findings:    0  (by severity: {})
```

**Why this happened:** Xworm is a Remote Access Trojan (RAT). RATs typically
don't generate noisy port scans or DNS tunneling traffic — they establish a
direct, sustained connection to a command-and-control (C2) server and
communicate over it in real time. None of my three initial detectors were
designed to catch that pattern, so a zero-finding result here was actually
informative rather than a failure: it told me the "obvious" detectors weren't
the right lens for this malware family.

## Step 2 — Manual investigation

Rather than guessing, I looked directly at IP conversation volume:

```
18846 packets   5.78.196.180  -> 10.5.27.101
 1984 packets   10.5.27.101   -> 5.78.196.180
 1231 packets   5.78.196.236  -> 10.5.27.101
  301 packets   172.67.151.107 -> 10.5.27.101
  123 packets   10.5.27.101   -> 5.78.196.236
```

`10.5.27.101` (private/internal IP) is the infected host. One external IP —
`5.78.196.180` — accounted for roughly 92% of all traffic in the capture, a
strong signal of a primary C2 channel. A second external IP, `5.78.196.236`,
showed a smaller but still significant volume, suggesting related
infrastructure. `172.67.151.107` is a Cloudflare-owned IP and was treated as
likely benign background traffic (CDN), not investigated further.

## Step 3 — Timing analysis

To understand *how* the host was communicating with `5.78.196.180`, I looked
at packet timing rather than just volume:

- Total duration: 218.2 seconds
- Median gap between packets: ~0 seconds (rapid bursts)
- Two large gaps: 74.85s and 140.22s

This pattern — bursts of rapid activity separated by idle gaps — is
consistent with an **interactive, hands-on-keyboard RAT session**: an
attacker issuing a command, receiving a burst of response traffic, then
pausing before the next command. This is distinct from both a "beacon"
(regular short check-ins) and a bulk file transfer (one continuous stream).

## Step 4 — Building a targeted detector

Based on that pattern, I added a fourth detector: `detect_sustained_sessions`.
It flags any internal host maintaining a high-volume (500+ packet), long
duration (60+ second) session with a single external IP — a signature of
active C2/RAT sessions rather than normal short-lived connections.

## Step 5 — Validation

Re-running the analyzer with the new detector:

```
Findings:    2  (by severity: {'high': 2})

[HIGH] sustained_external_session: internal_host=10.5.27.101,
  external_ip=5.78.196.236, packet_count=1354, duration_seconds=131.9

[HIGH] sustained_external_session: internal_host=10.5.27.101,
  external_ip=5.78.196.180, packet_count=20830, duration_seconds=218.2
```

Both of the suspicious external IPs identified manually in Step 2 were
correctly flagged automatically.

## Limitations / known false-positive risk

This detector uses volume + duration only — it cannot currently distinguish
malicious C2 traffic from a legitimate long-running connection (e.g., a video
call, a large file download, or a backup job), which would show a similar
packet/duration profile. In a production setting this detector would need to
be combined with additional signals (e.g., destination reputation, TLS
certificate inspection, or payload entropy) before being used for automated
blocking rather than analyst triage.

*(If you test this against a benign capture and it does/doesn't false-positive, add those results here — that's the next step to strengthen this section.)*

## Next steps

- [ ] Test detector against a benign long-session capture (e.g., a video call or large download) to characterize false-positive rate
- [ ] Cross-reference `5.78.196.180` / `5.78.196.236` against the blog post's published IOC list to confirm they match the documented C2 infrastructure
- [ ] Add destination-reputation lookup (e.g., basic VirusTotal API check) as a secondary signal

## Resume line

> Built a Python/Scapy tool to analyze packet captures for indicators of
> compromise; when initial heuristics (port scans, DNS anomalies, plaintext
> credentials) missed a real Xworm RAT sample, investigated the traffic
> manually, identified a sustained-session C2 pattern, and implemented a new
> detector that correctly flagged both malicious IPs.
