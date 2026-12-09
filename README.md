# OpenSOC-Architecture · Open-Source SIEM & SOAR Platform

[![detection-pipeline](https://github.com/danntata/opensoc-architecture/actions/workflows/detection-pipeline.yml/badge.svg)](https://github.com/danntata/opensoc-architecture/actions/workflows/detection-pipeline.yml)
![Wazuh](https://img.shields.io/badge/Wazuh-4.14-3595F9)
![Suricata](https://img.shields.io/badge/Suricata-8.0-EF7D00)
![Zeek](https://img.shields.io/badge/Zeek-8.0-1E4E79)
![Detections](https://img.shields.io/badge/expected%20detections-10%2F10-brightgreen)

A full **detection-to-response loop** built from open-source tools:
network sensors (Suricata + Zeek), a SIEM (Wazuh) with custom decoders and
rules, threat intelligence (MISP), SOAR (Shuffle playbook → DFIR-IRIS case),
forensics (Velociraptor hunts) and dashboards (Grafana).

The detection content isn't just written, it's **proven in CI**. Every push
replays a multi-stage attack through the *real* Suricata, Zeek and Wazuh
engines, asserts that each expected alert fires (and that a benign login
doesn't), then runs the SOAR playbook on the resulting alerts.

> **Professional context:** I work in security operations in a regulated
> financial-services environment. This is an independent lab rebuild of the
> architecture. All indicators are fictional and non-routable (RFC 5737
> addresses, `.example` domains), and the threat actor *DEMO-SPIDER* is invented.

---

## Problem statement

Commercial SIEM/SOAR platforms are expensive, and detection rules in many
SOCs are edited in a console with no review, no tests and no history.
Analysts then spend their time copy-pasting IPs between the SIEM, threat
intel and the case tool. This project shows that an open-source stack can:
1. Detect a realistic kill chain across network and host telemetry.
2. Enrich alerts with threat intel automatically.
3. Contain the threat and open a correlated case **without analyst toil**.
4. Treat detections as code, versioned and regression-tested.

## Architecture

```mermaid
flowchart LR
    NET[(Network traffic<br/>SPAN / TAP)] --> SUR[Suricata 8<br/>custom IDS rules]
    NET --> ZEEK[Zeek 8<br/>protocol metadata JSON]
    HOST[Hosts<br/>auth.log / Sysmon] --> WA[Wazuh agents]
    SUR -->|eve.json| WM
    ZEEK -->|rsyslog zeek-*| WM
    WA --> WM[Wazuh manager<br/>custom decoders + rules<br/>CDB threat-intel lists]
    WM <-->|custom-misp.py enrichment| MISP[(MISP<br/>DEMO-SPIDER galaxy)]
    WM -->|alerts| IDX[(Wazuh indexer<br/>OpenSearch)]
    WM -->|level ≥ 10 webhook| SH[Shuffle SOAR]
    SH -->|1. lookup| MISP
    SH -->|2. block IP, 24h TTL| FW[Firewall API]
    SH -->|3. open case + IoCs| IRIS[DFIR-IRIS]
    IRIS -.->|analyst launches hunt| VR[Velociraptor<br/>persistence hunts]
    IDX --> GF[Grafana<br/>SOC overview]
```

## The attack scenario (and what catches it)

| # | Attacker action (ATT&CK) | Telemetry | Detection | Level |
|---|---|---|---|---|
| 1 | SYN port scan of web server (T1046) | Zeek conn `REJ` ×28, Suricata | **100105** frequency correlation (15 rejects / 60 s, same source), Suricata **9000001** | 10 |
| 2 | Path traversal `../../etc/passwd` (T1190) | Zeek http, Suricata | **100106**, Suricata **9000002** | 8 / 10 |
| 3 | sqlmap SQL injection (T1190) | Zeek http user-agent, Suricata | **100107**, Suricata **9000003** | 8 / 10 |
| 4 | Failed then **successful SSH** as `alice` from attacker IP (T1078) | sshd auth.log | **100121**, **100120** (built-in 5715 + CDB list) | 8 / **13** |
| 5 | Workstation resolves C2 domain (T1071.004) | Zeek dns, Suricata | **100103** (CDB domain list), **100111** | 12 |
| 6 | HTTPS beacon to C2 (T1071.001) | Zeek conn, Suricata | **100101** (CDB IP list), **100111** | 10 / 12 |
| ✓ | Normal admin SSH login from 10.10.0.10 | sshd | **must not** trigger 100120 (negative control) | n/a |

**Then the playbook runs.** 12 alerts at level 10+ are enriched via MISP. All
of them correlate to one actor (`203.0.113.66` → **DEMO-SPIDER**), so the
playbook makes **one** firewall block and opens **one** critical IRIS case
holding all 12 alerts and 2 IoCs (the IP and the C2 domain).

## Evidence

| What | Where |
|---|---|
| Live pipeline runs (Suricata → Zeek → Wazuh → SOAR) | [Actions › detection-pipeline](https://github.com/danntata/opensoc-architecture/actions/workflows/detection-pipeline.yml), with the detection table in each run's summary |
| Detection report: 10/10 expected detections, alerts by rule | [`evidence/pipeline-run/detection-report.md`](evidence/pipeline-run/detection-report.md) |
| Every Wazuh alert with decoded fields | [`evidence/pipeline-run/wazuh-alerts.json`](evidence/pipeline-run/wazuh-alerts.json) |
| IRIS case payload created by the playbook | [`evidence/pipeline-run/iris-cases.json`](evidence/pipeline-run/iris-cases.json) |
| Firewall block issued | [`evidence/pipeline-run/firewall-blocklist.txt`](evidence/pipeline-run/firewall-blocklist.txt) |
| Raw telemetry: PCAP, Suricata EVE, Zeek logs | [`evidence/pipeline-run/`](evidence/pipeline-run/) |
| Velociraptor artifacts validated by `velociraptor artifacts verify` | CI `unit` job |

## Repository layout

```
sensors/suricata/local.rules        5 custom signatures (SID 9000001-5) with ATT&CK metadata
sensors/zeek/local.zeek             JSON logging policy
wazuh/decoders/0900-zeek_decoders.xml   custom Zeek-over-syslog decoder (parent + JSON child)
wazuh/rules/0900-opensoc_rules.xml      13 custom rules (100100-100200): TI lists, correlation, escalation
wazuh/lists/                        CDB threat-intel lists (IPs, domains)
wazuh/integrations/custom-misp.py   Wazuh → MISP enrichment integration
wazuh/ossec.conf.d/opensoc.xml      manager config: lists, log sources, MISP + Shuffle integrations
misp/                               DEMO-SPIDER event + galaxy cluster + PyMISP loader
soar/playbook.py                    SOAR playbook (reference implementation of the Shuffle workflow)
soar/SHUFFLE-WORKFLOW.md            node-by-node Shuffle build
velociraptor/artifacts/             Windows Run-key/scheduled-task + Linux persistence hunts (VQL)
grafana/                            datasource provisioning + dashboard-as-code (9 panels)
pipeline/                           PCAP generator, Zeek shipper, Wazuh rule-test harness, expectations
scripts/run-pipeline.sh             the end-to-end pipeline
tests/                              18 unit tests (playbook, MISP integration, parsers, dashboard)
```

## How to run

**The verified pipeline** (needs Docker + Python 3.11+, about 2 minutes):
```bash
pip install -r requirements.txt
bash scripts/run-pipeline.sh
pip install -r requirements-dev.txt && pytest      # unit tests
```

**The full interactive stack:** see [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).
It covers versions, official deployment repos and the wiring checklist for
Wazuh, MISP, Shuffle, IRIS, Velociraptor and Grafana (about 16 GB RAM).

## Key takeaways

- **Detection-as-code pays off immediately.** The rule test caught a real bug: rejected scan packets matched the threat-intel rule instead of the scan building block, so the correlation never fired. Explicit conditions fixed it, and the test stops it coming back.
- **Negative controls matter as much as positives.** A rule set that alerts on everything passes every positive test. The benign-login check keeps the threat-intel rule honest.
- **Correlate before you automate.** 12 alerts from one attacker should be one case and one block, not twelve. Grouping by actor IP in the playbook is what makes SOAR useful rather than noisy.
- **Put guardrails on automated containment:** a TTL on blocks, never block RFC 1918, act only on IDS-flagged intel with High/Medium confidence.
- **Two speeds of threat intel:** CDB lists for in-line matching at ingest, MISP for context and decisions.
- **Formats change between versions.** Suricata 8 logs DNS queries as an array, and Python classifies RFC 5737 documentation ranges as "private". Unit tests caught both.

See [docs/DESIGN-DECISIONS.md](docs/DESIGN-DECISIONS.md).

## Screenshots from a full deployment

The full GUI stack isn't run in CI. [`docs/screenshots/`](docs/screenshots/)
is reserved for Wazuh dashboard, Shuffle, IRIS, Velociraptor and Grafana
captures from a lab deployment.

## License

MIT
