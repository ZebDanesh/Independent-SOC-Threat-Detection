# Synthetic data and normalization

The JSON Lines dataset contains 33 newly invented records timestamped in UTC. It does **not** contain raw Windows, Zeek, Splunk, Linux or email logs; it represents a small normalized event schema inspired by common SOC telemetry types. No attack or network activity is generated when it is analyzed.

Addresses use documentation networks (192.0.2.0/24, 198.51.100.0/24 and 203.0.113.0/24). Domain names end in .test. The destination_zone and approved_change values are explicit mock enrichment annotations, not properties that can be inferred from those addresses or from a Windows event alone.

## Common fields

| Field | Type | Meaning |
|---|---|---|
| event_id | string | Unique synthetic event reference |
| timestamp | string | ISO-8601 timestamp with timezone |
| source | string | Fictional telemetry category |
| event_type | string | auth / group_change / connection / web / email |
| host | string | Fictional device/collector role |

## Event-specific fields

| Event type | Fields | Meaning |
|---|---|---|
| auth | user, src_ip, outcome, optional event_code | Normalized sign-in outcome; example Windows 4625 failure, 4624 success |
| group_change | actor, user, group, approved_change, optional event_code | Normalized membership event; example Windows 4732; group is a normalized role, not raw Windows name |
| connection | src_ip, dst_ip, destination_zone, bytes_out | Mock connection summary inspired by flow telemetry; bytes_out is an illustrative normalized field |
| web | src_ip, status | HTTP response status from mock application logging |
| email | sender_domain, claimed_domain, dmarc, display_mismatch | Mock header-derived/enriched values; no full email bodies or links |

display_mismatch is an illustrative comparison annotation, not a production brand-impersonation classifier. approved_change is deliberately supplied by the dataset; a real SOC should verify change authorization independently.

## Case design

The dataset contains both positive and negative examples: repeated failures followed by a success, an unverified administrator membership change, a large outbound transfer, a cluster of 5xx errors, and a mail-impersonation candidate. Near-misses include isolated failures, failures spread over time, approved changes, large internal transfers and an unknown authentication result for mail.

These records are deliberately small and balanced for explainability. They are not a representative enterprise dataset, threat-intelligence feed, or measure of real-world detector accuracy.
