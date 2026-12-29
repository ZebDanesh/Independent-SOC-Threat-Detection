# Independent SOC & Threat Detection Lab

**Zabihullah (Zeb) Danesh**  
Denver, Colorado, USA | Cybersecurity & Security Operations

An independent security operations portfolio case study using a reproducible offline detection and triage demonstration. The focus is on security monitoring, event correlation, investigation, evidence quality, and communicating actionable findings.

> **Status:** This is a new AI-assisted independent portfolio demonstration using fictional telemetry. The Python tests were executed during preparation; Splunk SPL examples are proposed, not run against a live SIEM. No actual incident records or restricted third-party material are included.

## Project results — synthetic offline data

![33 synthetic events, 5 candidate alerts, 18 passing unit tests](architecture/soc-results.png)

| Measurement | Result |
|---|---:|
| Synthetic events analyzed | 33 |
| Detection rules executed | 5 |
| Candidate alerts generated | 5 |
| High / medium priority candidates | 2 / 3 |
| Python unit tests passed | 18 of 18 |

These are results of an independent fictional-data exercise, **not** metrics from an actual attack or a live SOC. Candidate alerts require analyst review.

## 1. Objectives

- Correlate event timing, source, host, identity and event type using a normalized schema.
- Detect and prioritize candidate authentication, privilege, network, web and email anomalies.
- Investigate positive and negative cases while distinguishing facts from hypotheses.
- Preserve evidence references and create a structured triage report.
- Demonstrate reproducible detection logic and explain tuning and false-positive limitations.

## 2. Architecture

![SOC architecture showing the executed offline workflow and optional future live Splunk path](architecture/soc-architecture.png)

**Implemented here:** synthetic JSONL inputs → Python schema checks and sorting → five detection rules → JSON alert records and Markdown triage report.

**Conceptual future path:** collect authorized Windows/Linux, Zeek, web and email events → normalize and index telemetry in Splunk → apply verified SPL searches → analyst triage. This live SIEM path is not deployed or tested in this repository.

## 3. Project scope

This standalone implementation operates on a newly created and self-contained fictional dataset. It does not connect to a network, run a live SIEM, access real infrastructure, or perform live security testing.

| Area | Independent demonstration |
|---|---|
| SIEM and log analysis | Fictional normalized records, candidate correlation and optional SPL examples |
| Network traffic | Synthetic connection summaries and outbound-volume detection |
| Email security | Mock authentication and identity-mismatch signals |
| Security investigations | Reproducible candidate alerts, evidence references and triage playbook |

See [independent project scope](documentation/project-scope.md).

## 4. Detection engineering

| Rule | Signal | Priority in this sample |
|---|---|---|
| SOC-01 | Authentication failure burst followed by same-entity success | High |
| SOC-02 | Administrator membership change without mock approval | High |
| SOC-03 | Large outbound connection to fictional external zone | Medium |
| SOC-04 | Repeated HTTP 5xx errors from one source | Medium |
| SOC-05 | Potential email impersonation (DMARC fail + mismatch) | Medium |

Each alert references specific synthetic event IDs, timestamps, observations and a recommended triage action. Rules are intentionally simple and do not assert specific attack success or malicious intent.

- [Detection catalog and tuning limitations](detections/detection-catalog.md)
- [Optional Splunk SPL templates](detections/spl-examples.md) — untested in Splunk
- [Synthetic event schema and sample data](data/README.md)

## 5. Investigation and incident triage

The first three candidate alerts share a fictional workstation context. They justify investigation, not automatic attribution: one sign-in candidate, a separately targeted administrator-group change, and an outbound-volume candidate. The web and mail alerts remain separate until stronger evidence links them.

The analyst should validate identities, independent change authorization, destination/process context and normal activity. An authentication success is not proof of compromise; a large transfer is not proof of data theft; an HTTP 5xx response is not proof of exploitation.

- [Generated triage report](reports/triage-report.md)
- [Machine-readable alert records](reports/alerts.json)
- [Incident response playbook and correlated example timeline](documentation/incident-response-playbook.md)

## 6. Run the offline demonstration

Requires Python 3.9 or newer. No cloud account, Splunk installation, pip packages, network calls, or access to any real system is required.

From the repository root:

```bash
python3 src/analyze.py
python3 -m unittest discover -s tests -v
```

Windows alternative:

```powershell
py src/analyze.py
py -m unittest discover -s tests -v
```

Expected analyzer output:

```text
Processed 33 synthetic events; generated 5 candidate alerts.
```

The two reports are deterministic. All 18 unit tests passed during repository preparation, including rolling-window boundary checks, false-positive/near-miss examples, duplicate handling and report reproducibility. See [validation methodology](documentation/validation.md).

## 7. Tools and technologies

- **Conceptual telemetry sources:** Windows and Linux sign-in events, network flow summaries, web events and email signals.
- **Implemented independent demonstration:** Python standard library, JSON Lines, Markdown, unittest, original diagrams.
- **Optional future extension:** personal SIEM data ingestion, SPL testing, dashboards, enrichment and case management; not claimed as completed.

## 8. Repository structure

```text
README.md
CONFIDENTIALITY.md
.gitignore
architecture/
  soc-architecture.png
  soc-results.png
data/
  README.md
  events.jsonl
detections/
  detection-catalog.md
  spl-examples.md
documentation/
  project-scope.md
  incident-response-playbook.md
  validation.md
src/
  analyze.py
tests/
  test_analyze.py
reports/
  alerts.json
  triage-report.md
```

## 9. Lessons and operational limitations

- Good detections require accurate time, identity and event normalization.
- Context and evidence must be reviewed before escalating a candidate to a confirmed incident.
- Positive and negative tests help validate logic but never establish production accuracy.
- Simple thresholds require baselines, tuning, suppression and independent enrichment.
- Ethical evidence handling and confidentiality are essential to professional SOC work.

## 10. Confidentiality and responsible security

All included telemetry is newly invented and uses reserved documentation addresses, fictional entities and no raw email content. No proprietary materials, raw captures, credentials, real identities or private infrastructure identifiers are included. Review any applicable permissions or third-party restrictions before public release. Read [confidentiality and scope](CONFIDENTIALITY.md).

**Author:** Zabihullah (Zeb) Danesh  
[GitHub profile](https://github.com/ZebDanesh)
