# Generated SOC triage summary

**Scope:** synthetic offline demonstration only; no live system was queried.

- Events processed: **33**
- Candidate alerts: **5**
- High-priority candidates: **2**
- Medium-priority candidates: **3**

| Alert | Rule | Priority | Candidate observation |
|---|---|---|---|
| ALERT-001 | SOC-01 | High | Authentication failure burst followed by success |
| ALERT-002 | SOC-02 | High | Unverified administrator-group change |
| ALERT-003 | SOC-03 | Medium | Large outbound connection |
| ALERT-004 | SOC-04 | Medium | Repeated server errors |
| ALERT-005 | SOC-05 | Medium | Potential email impersonation |

## ALERT-001 — Authentication failure burst followed by success

- **Subject:** lab-workstation-01/lab-user-01/192.0.2.10
- **UTC evidence window:** 2026-01-15T12:00:20Z – 2026-01-15T12:03:00Z
- **Event references:** EVT-001, EVT-002, EVT-003, EVT-004, EVT-005, EVT-006
- **Observation:** 5 failures at first threshold crossing within five minutes; subsequent success for the same host/user/source.
- **Recommended triage:** Verify sign-in context and approved activity; correlate endpoint and identity evidence. A success is not proof of compromise.
- **Disposition:** Candidate; not a confirmed incident.

## ALERT-002 — Unverified administrator-group change

- **Subject:** lab-workstation-01/lab-user-04
- **UTC evidence window:** 2026-01-15T12:04:10Z – 2026-01-15T12:04:10Z
- **Event references:** EVT-017
- **Observation:** Synthetic membership change has no matching approved-change annotation.
- **Recommended triage:** Verify actor, target group, independent change ticket and business authorization; escalate if unexplained.
- **Disposition:** Candidate; not a confirmed incident.

## ALERT-003 — Large outbound connection

- **Subject:** lab-workstation-01 -> 198.51.100.40
- **UTC evidence window:** 2026-01-15T12:05:40Z – 2026-01-15T12:05:40Z
- **Event references:** EVT-020
- **Observation:** 12,500,000 outbound bytes; illustrative threshold 10,000,000.
- **Recommended triage:** Check process, destination ownership, approved transfers and baseline; volume alone does not prove exfiltration.
- **Disposition:** Candidate; not a confirmed incident.

## ALERT-004 — Repeated server errors

- **Subject:** lab-web-01/203.0.113.22
- **UTC evidence window:** 2026-01-15T12:07:50Z – 2026-01-15T12:09:11Z
- **Event references:** EVT-023, EVT-024, EVT-025, EVT-026
- **Observation:** 4 HTTP 5xx responses from one source within five minutes.
- **Recommended triage:** Review application logs, deployment changes and request context; errors alone do not identify an exploit.
- **Disposition:** Candidate; not a confirmed incident.

## ALERT-005 — Potential email impersonation

- **Subject:** lab-mail-gateway
- **UTC evidence window:** 2026-01-15T12:10:00Z – 2026-01-15T12:10:00Z
- **Event references:** EVT-031
- **Observation:** Synthetic sender/claimed-domain mismatch and DMARC failure.
- **Recommended triage:** Inspect headers and legitimate sender context, preserve evidence, and avoid opening untrusted content.
- **Disposition:** Candidate; not a confirmed incident.

No remediation, blocking, isolation, or live actions were executed.
Lab priorities reflect illustrative rules, not business impact or a production severity policy.
