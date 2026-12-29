# Detection catalog

The following thresholds are illustrative and must be tuned against real, authorized baselines before deployment. Detectors return candidate alerts for analyst review, not confirmed incidents. Offline tests are repeatable and deterministic.

| Rule | Observable logic | Priority | Evidence needed to validate |
|---|---|---|---|
| SOC-01 | Five failures within an inclusive rolling 5 minutes, grouped by host, user and source; raise priority if same-key success occurs within subsequent 5 minutes | Medium / High | Identity logs, sign-in context, endpoint telemetry, known maintenance |
| SOC-02 | Normalized local administrator group addition without mock approval annotation | High | Raw event, actor/target identity, change ticket, authorization |
| SOC-03 | One connection to a mock external zone with ≥10,000,000 outbound bytes | Medium | Destination context, process, data owner, DLP/EDR and transfer baseline |
| SOC-04 | Four HTTP 5xx events in rolling 5 minutes from same source to same host | Medium | Application errors, release history, normal traffic, request metadata |
| SOC-05 | DMARC failure plus mocked sender/claimed identity mismatch | Medium | Header authentication, legitimate sender context, message provenance |

## Candidate hypotheses and limitations

- SOC-01: may be repeated user error, automation, or credential guessing; a later success merits investigation but does not prove compromise.
- SOC-02: may indicate an unapproved privilege change or a missing ticket annotation. Confirm authorization rather than assuming malicious intent.
- SOC-03: may be a legitimate transfer or a potential data-loss concern; byte count alone does not identify exfiltration.
- SOC-04: may reflect normal application failures, a bad deployment, resource pressure, or suspicious requests. Do not conclude exploitation from error codes alone.
- SOC-05: authentication failures and identity mismatch can signal impersonation, but forwarding/configuration issues can affect mail authentication.

## Model choices

The Python analyzer emits only the first threshold crossing per entity key for each burst rule in one run; this is a simplified suppression choice, so it may omit later episodes. A same-key success can increase authentication priority. Per-event rules emit one candidate per qualifying record. Duplicate IDs and invalid required fields are rejected. No live responses, global deny changes, user lockouts, or blocking actions are performed.

In a production SOC, add data-quality checks, trusted enrichment, baseline-aware thresholds, reviewed allow-lists, suppression periods, case deduplication, audit logging and explicit owner approval.

## ATT&CK context (hypotheses, not findings)

Repeated authentication failures can motivate investigation of credential-access behaviors; unauthorized membership changes can motivate investigation of persistence/privilege changes; suspicious outbound traffic can motivate investigation of exfiltration; and email impersonation can motivate a phishing investigation. No ATT&CK technique attribution is asserted from these synthetic indicators alone.
