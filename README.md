# Network Traffic Analyzer — Getting Started

## 1. Set up your environment

```bash
python3 -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install scapy
```

Scapy needs `libpcap` on the system. macOS/Linux usually already have it. If you
hit an install error on Linux: `sudo apt install libpcap-dev`.

## 2. Get a sample PCAP to test against

Don't capture your own traffic yet — start with known-labeled samples so you can
verify your detections actually work:

- **malware-traffic-analysis.net** — real malware/exploit traffic captures with
  write-ups of what's inside each one (great for validating your findings against
  a known answer key)
- **Wireshark's sample captures wiki** (`wiki.wireshark.org/SampleCaptures`) — good
  for normal/benign traffic to test false-positive rates
- Your own home network — capture 60 seconds with Wireshark (`Capture > start`),
  save as `.pcap`, and run the tool against it too. Real traffic is messier than
  curated samples and will teach you a lot about tuning thresholds.

## 3. Run it

```bash
python network_analyzer.py sample.pcap
python network_analyzer.py sample.pcap --out report.json
```

## 4. What it currently detects

| Detection | How | Where to tune |
|---|---|---|
| Port scans | Counts distinct destination ports per source IP within a rolling time window | `PORT_SCAN_WINDOW_SECONDS`, `PORT_SCAN_UNIQUE_PORT_THRESHOLD` |
| Suspicious DNS | Flags very long hostnames and high-entropy labels (DGA/tunneling signs); counts NXDOMAIN spikes | `DNS_LABEL_LENGTH_THRESHOLD`, `DNS_ENTROPY_THRESHOLD` |
| Plaintext credentials | Regex/keyword match on HTTP Basic Auth, FTP/Telnet USER/PASS, form fields with "password" | `CRED_KEYWORDS` list |

## 5. Suggested next steps (roughly in order)

1. **Run it against 3-4 malware-traffic-analysis.net captures** and manually
   check: did it catch what the write-up says is in there? Note false
   positives/negatives — this becomes the "results" section of your writeup.
2. **Tune the thresholds** based on what you observe. Document *why* you picked
   final numbers — that reasoning is what makes this look like real analysis
   instead of a tutorial copy-paste.
3. **Add one more detector** to make the project distinctly yours. Good options:
   - ARP spoofing detection (duplicate IP-to-MAC mappings)
   - Beaconing detection (regular time intervals between a host and one external IP — classic C2 signature)
   - TLS/JA3 fingerprinting for known-bad clients
4. **Write the README as an incident-response artifact**, not just a code readme:
   include the scenario, what you found, what you'd do next (block IP, isolate host, etc).
5. **Push to GitHub with a clear commit history** — a hiring manager skimming your
   repo in 60 seconds should immediately see: problem, approach, results, what
   you'd improve.

## 6. Resume line (once you've run it against real captures)

> "Built a Python tool using Scapy to parse packet captures and detect indicators
> of compromise (port scans, anomalous/high-entropy DNS queries, cleartext
> credential exposure); validated against N public malware-traffic samples with
> a documented false-positive rate."

Fill in the N and the false-positive rate once you've actually tested it —
specific numbers are what separate this from every other "built a PCAP parser"
resume line.
