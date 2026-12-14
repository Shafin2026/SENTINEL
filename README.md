# SENTINEL | Network Defense & Traffic Analysis (https://sentinel-network-defense.streamlit.app/)

A reproducible, offline network-security evidence workbench built around an authorized macOS / Ubuntu virtual lab. The dashboard analyzes actual exported Wireshark/TShark, Nmap and UFW evidence collected on December 13–14, 2026, rather than a synthetic attack feed.

## Results

| TCP port | Before UFW | After UFW | Intended policy |
|---|---|---|---|
| 22 | open | open | SSH from MacBook |
| 80 | closed | filtered | Default deny |
| 443 | closed | filtered | Default deny |
| 8080 | open | open | Allow test HTTP |
| 9090 | open | filtered | Deny internal HTTP |

Three observed open ports became two (33.3% reduction across the five tested ports). A curl test returned the authorized page on 8080, while 9090 timed out. UFW recorded 41 BLOCK entries, including 28 targeting 9090; these are packet log records, not unique attacks. The 58-record post-firewall capture includes the failed host-discovery attempt and the subsequent TCP scan. Four CSV exports contain 117 records in total, not necessarily unique traffic.

## Run locally

Python 3.11–3.13 recommended. The dashboard needs no VM, live connection, or API key to inspect bundled evidence.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m unittest discover -s tests -v
python -m streamlit run app.py
```

Open http://localhost:8501. Choose a packet CSV and UFW log, compare Nmap results, explore the correlation tab, or download an investigation report.

## Architecture

```mermaid
flowchart LR
 A[MacBook: curl, Nmap, Wireshark] --> B[UTM shared network / bridge100]
 B --> C[Ubuntu: UFW]
 C -->|allow host| D[SSH 22]
 C -->|allow| E[HTTP 8080]
 C -.->|deny| F[Internal HTTP 9090]
 G[TShark CSV] --> H[Python analysis engine]
 I[UFW and Nmap exports] --> H
 H --> J[Streamlit dashboard]
```

## Repository contents

- `app.py` — six dashboard sections, charts, filters and evidence exports.
- `analyzer/` — packet, firewall and scan parsers and time-aware candidate correlation.
- `data/` — four original structured packet exports.
- `logs/` — Nmap reports and UFW journal with MAC addresses and personal paths redacted.
- `firewall/` — recorded UFW policy.
- `documentation/` — investigation report, setup and interview guide.
- `tests/` — automated parser, correlation and evidence regression tests.
- `captures/` — original PCAPNG files, kept locally and excluded from Git by default; review before publishing.

## Methodology and limitations

The firewall is a host-based control, not a routed network segmentation appliance. Shared networking is not strict isolation; no bridged access to the physical LAN was intentionally configured. Nmap labels are conventional port names rather than verified service identity. `-Pn` was needed after default host-discovery probes were filtered. The post-firewall capture excludes SSH by design. Journal timestamps are second-granularity; a matching tuple and time window only establish candidate associations. Later firewall tests may not exist in earlier packet captures. The HTTP service remains unencrypted; TLS is a proposed next step, not a completed remediation.

See [investigation report](documentation/incident_report.md), [lab setup](documentation/lab_setup.md) and [interview guide](documentation/interview_guide.md).

## Authorship and safe use

Lab implementation and evidence collection: Shafin. Dashboard and documentation developed with AI assistance. This is an educational portfolio project, not production experience or an operational intrusion detection system. Only test systems you own or have explicit permission to test. Review all evidence for private information before publishing.
