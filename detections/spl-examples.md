# Splunk SPL query templates (optional)

These new example searches demonstrate how normalized data might be explored in Splunk. They assume the synthetic JSONL file is imported into an authorized personal instance with an index named soc_demo, JSON fields extracted and event time parsed from timestamp. Replace the index with your own authorized lab index. No real Splunk instance was accessed for this portfolio edition, so the templates are not represented as tested saved searches.

## Authentication failure candidates

```spl
index=soc_demo event_type=auth outcome=failure
| bin _time span=5m
| stats count AS failure_count values(event_id) AS evidence BY _time host user src_ip
| where failure_count >= 5
```

The fixed bins can miss bursts crossing the bucket boundary. The tested Python implementation instead uses a rolling window and separately correlates a subsequent successful sign-in.

## Privileged membership changes

```spl
index=soc_demo event_type=group_change group=local_administrators
| eval approved_norm=lower(tostring(approved_change))
| where approved_norm="false"
| table _time host actor user group event_id
```

The approval field is synthetic enrichment, not proof of an actual change ticket. Verify approval separately.

## Outbound volume candidates

```spl
index=soc_demo event_type=connection destination_zone=external
| eval bytes_out=tonumber(bytes_out)
| where bytes_out>=10000000
| table _time host src_ip dst_ip bytes_out event_id
```

Scope classification is explicitly supplied in the fictional data, not inferred from IP addresses.

## Application error burst

```spl
index=soc_demo event_type=web
| eval status=tonumber(status)
| where status>=500
| bin _time span=5m
| stats count AS errors values(event_id) AS evidence BY _time host src_ip
| where errors>=4
```

Fixed buckets differ from the Python rolling window.

## Email impersonation candidates

```spl
index=soc_demo event_type=email dmarc=fail
| eval mismatch_norm=lower(tostring(display_mismatch))
| where mismatch_norm="true"
| table _time host sender_domain claimed_domain dmarc event_id
```

The fields model header-derived data; actual email-authentication parsing and enrichment are out of scope. Treat matches as triage candidates.

## Tuning and verification

Check timestamp extraction, field typing and baseline behavior before enabling any saved search or alert. Compare with the Python output by event IDs, accounting for bucket/window and suppression differences. Run only with authorized synthetic or properly permitted data. Never import confidential or restricted materials into a public portfolio.
