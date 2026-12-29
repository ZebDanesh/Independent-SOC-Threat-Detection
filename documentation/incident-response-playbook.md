# Candidate triage and incident response playbook

## Purpose

This playbook is a newly written general SOC workflow for the fictional dataset. It is an illustrative investigation plan, not a record of a real incident or a live response. Any real containment must be performed by authorized personnel under approved procedures.

## Workflow

1. **Intake:** Validate source and event timestamp, record the alert ID, duplicate/correlation status and detection rationale.
2. **Scope:** Identify affected host/user/destination using authorized telemetry. Do not assume events are related merely because they occur close together.
3. **Triage:** Check detection conditions and benign alternatives. Verify identity, asset value and change context. Assign provisional priority; adjust for actual impact and confidence.
4. **Evidence:** Record event IDs, timestamps, normalized fields and relevant references. Preserve originals in an approved evidence store, not public Git. Record collector, chain of custody and hashes when authorized.
5. **Escalation:** Escalate unexplained privileged changes or suspicious sign-in activity to the appropriate owner/incident-response team. Record who approved any response.
6. **Containment/remediation/recovery:** If an incident is confirmed and the owner authorizes it, select response actions proportionate to the impact; preserve evidence, validate recovery, and document changes.
7. **Closure and improvement:** Record disposition, uncertainty, business impact, false-positive cause, tuning proposal and lessons learned.

## Example correlated timeline (synthetic only)

The offline demonstration produces a hypothetical case on lab-workstation-01. It contains a failed sign-in burst followed by a successful sign-in, a separate membership-change candidate, and a large outbound-transfer candidate within the same sample period.

| UTC time on fictional date | Event | Interpretation |
|---|---|---|
| 12:00:20–12:03:00 | ALERT-001: repeated auth failures then success | Investigate account context and successful authentication |
| 12:04:10 | ALERT-002: unverified privileged membership change | Different target user; verify actor and change authorization |
| 12:05:40 | ALERT-003: large external transfer | Verify process, approved destination, and business purpose |
| 12:07:50–12:09:11 | ALERT-004: clustered errors on separate web host | Separate candidate unless additional evidence links it |
| 12:10:00 | ALERT-005: potential email impersonation | Separate mail candidate; no evidence connects it to other alerts |

**Provisional decision:** prioritize the first two high-priority candidates and investigate the transfer as related context only if more evidence supports a link. No attack chain, compromise, data theft or successful exploitation is established.

## Analyst handoff template

- Case and alert IDs:
- Detection rule / timestamp (UTC):
- Affected assets:
- Raw evidence location (restricted, authorized):
- Observation and event references:
- Benign explanations checked:
- Impact and confidence:
- Disposition (benign / needs review / confirmed incident):
- Recommended next steps and approval owner:
- Follow-up and closure criteria:
