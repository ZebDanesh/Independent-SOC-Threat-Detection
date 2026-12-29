"""Offline SOC triage demonstration using synthetic normalized events.

No network access, live SIEM connection, real capture, or credentials.
Python 3.9+; standard library only.
"""
import argparse
from collections import defaultdict
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path

WINDOW = timedelta(minutes=5)
AUTH_THRESHOLD = 5
WEB_THRESHOLD = 4
EGRESS_THRESHOLD = 10_000_000  # illustrative bytes, not a universal baseline
REQUIRED = {
    "auth": {"user": str, "src_ip": str, "outcome": str},
    "group_change": {"actor": str, "user": str, "group": str, "approved_change": bool},
    "connection": {"src_ip": str, "dst_ip": str, "destination_zone": str, "bytes_out": int},
    "web": {"src_ip": str, "status": int},
    "email": {"sender_domain": str, "claimed_domain": str, "dmarc": str, "display_mismatch": bool},
}


def parse_time(value):
    if not isinstance(value, str):
        raise ValueError("timestamp must be a timezone-aware ISO-8601 string")
    t = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if t.tzinfo is None:
        raise ValueError("timestamp requires a timezone")
    return t.astimezone(timezone.utc)


def validate_event(e):
    if not isinstance(e, dict):
        raise ValueError("event must be a JSON object")
    for key in ("event_id", "timestamp", "source", "event_type", "host"):
        if type(e.get(key)) is not str or not e[key].strip():
            raise ValueError(f"missing or invalid {key}")
    parse_time(e["timestamp"])
    if e["event_type"] not in REQUIRED:
        raise ValueError("unknown event_type")
    for key, kind in REQUIRED[e["event_type"]].items():
        if type(e.get(key)) is not kind:
            raise ValueError(f"missing or invalid {key}")
        if kind is str and not e[key].strip():
            raise ValueError(f"empty {key}")
    if e["event_type"] == "auth" and e["outcome"] not in ("failure", "success"):
        raise ValueError("invalid authentication outcome")
    if e["event_type"] == "connection":
        if e["bytes_out"] < 0 or e["destination_zone"] not in ("internal", "external"):
            raise ValueError("invalid connection attributes")
    if e["event_type"] == "web" and not 100 <= e["status"] <= 599:
        raise ValueError("invalid HTTP status")
    if e["event_type"] == "email" and e["dmarc"] not in ("pass", "fail", "unknown"):
        raise ValueError("invalid DMARC result")


def load_events(path):
    events, seen = [], set()
    with Path(path).open(encoding="utf-8") as f:
        for lineno, line in enumerate(f, 1):
            if not line.strip():
                continue
            try:
                e = json.loads(line)
                validate_event(e)
                if e["event_id"] in seen:
                    raise ValueError("duplicate event_id")
                seen.add(e["event_id"])
                events.append(e)
            except (ValueError, TypeError) as exc:
                raise ValueError(f"line {lineno}: {exc}") from exc
    return sorted(events, key=lambda e: (parse_time(e["timestamp"]), e["event_id"]))


def first_burst(events, minimum):
    """First threshold crossing in an inclusive rolling five-minute window."""
    left = 0
    for right, e in enumerate(events):
        now = parse_time(e["timestamp"])
        while now - parse_time(events[left]["timestamp"]) > WINDOW:
            left += 1
        if right - left + 1 >= minimum:
            return events[left:right + 1]
    return []


def alert(rule_id, severity, title, subject, events, observation, next_step):
    return {
        "rule_id": rule_id, "severity": severity, "title": title,
        "subject": subject, "start_utc": events[0]["timestamp"],
        "end_utc": events[-1]["timestamp"],
        "event_ids": [e["event_id"] for e in events],
        "observation": observation, "next_step": next_step,
    }


def detect(events):
    for e in events:
        validate_event(e)
    if len({e["event_id"] for e in events}) != len(events):
        raise ValueError("duplicate event_id")
    events = sorted(events, key=lambda e: (parse_time(e["timestamp"]), e["event_id"]))
    auth, web = defaultdict(list), defaultdict(list)
    alerts = []
    for e in events:
        kind = e["event_type"]
        if kind == "auth":
            auth[(e["host"], e["user"], e["src_ip"])].append(e)
        elif kind == "web" and e["status"] >= 500:
            web[(e["host"], e["src_ip"])].append(e)
        elif kind == "group_change" and e["group"] == "local_administrators" and not e["approved_change"]:
            alerts.append(alert("SOC-02", "high", "Unverified administrator-group change",
                f'{e["host"]}/{e["user"]}', [e],
                "Synthetic membership change has no matching approved-change annotation.",
                "Verify actor, target group, independent change ticket and business authorization; escalate if unexplained."))
        elif kind == "connection" and e["destination_zone"] == "external" and e["bytes_out"] >= EGRESS_THRESHOLD:
            alerts.append(alert("SOC-03", "medium", "Large outbound connection",
                f'{e["host"]} -> {e["dst_ip"]}', [e],
                f'{e["bytes_out"]:,} outbound bytes; illustrative threshold {EGRESS_THRESHOLD:,}.',
                "Check process, destination ownership, approved transfers and baseline; volume alone does not prove exfiltration."))
        elif kind == "email" and e["dmarc"] == "fail" and e["display_mismatch"]:
            alerts.append(alert("SOC-05", "medium", "Potential email impersonation",
                e["host"], [e],
                "Synthetic sender/claimed-domain mismatch and DMARC failure.",
                "Inspect headers and legitimate sender context, preserve evidence, and avoid opening untrusted content."))
    for key, sequence in sorted(auth.items()):
        burst = first_burst([e for e in sequence if e["outcome"] == "failure"], AUTH_THRESHOLD)
        if not burst:
            continue
        end = parse_time(burst[-1]["timestamp"])
        successes = [e for e in sequence if e["outcome"] == "success"
                     and end < parse_time(e["timestamp"]) <= end + WINDOW]
        evidence = burst + successes[:1]
        alerts.append(alert("SOC-01", "high" if successes else "medium",
            "Authentication failure burst" + (" followed by success" if successes else ""),
            "/".join(key), evidence,
            f"{len(burst)} failures at first threshold crossing within five minutes"
            + ("; subsequent success for the same host/user/source." if successes else "."),
            "Verify sign-in context and approved activity; correlate endpoint and identity evidence. A success is not proof of compromise."))
    for key, sequence in sorted(web.items()):
        burst = first_burst(sequence, WEB_THRESHOLD)
        if burst:
            alerts.append(alert("SOC-04", "medium", "Repeated server errors",
                "/".join(key), burst,
                f"{len(burst)} HTTP 5xx responses from one source within five minutes.",
                "Review application logs, deployment changes and request context; errors alone do not identify an exploit."))
    alerts.sort(key=lambda a: (parse_time(a["start_utc"]), a["rule_id"], a["subject"]))
    for i, item in enumerate(alerts, 1):
        item["alert_id"] = f"ALERT-{i:03}"
    return alerts


def render_report(events, alerts):
    counts = {s: sum(a["severity"] == s for a in alerts) for s in ("high", "medium")}
    lines = ["# Generated SOC triage summary", "",
             "**Scope:** synthetic offline demonstration only; no live system was queried.", "",
             f"- Events processed: **{len(events)}**",
             f"- Candidate alerts: **{len(alerts)}**",
             f"- High-priority candidates: **{counts['high']}**",
             f"- Medium-priority candidates: **{counts['medium']}**", "",
             "| Alert | Rule | Priority | Candidate observation |", "|---|---|---|---|"]
    for a in alerts:
        lines.append(f"| {a['alert_id']} | {a['rule_id']} | {a['severity'].title()} | {a['title']} |")
    for a in alerts:
        lines += ["", f"## {a['alert_id']} — {a['title']}", "",
                  f"- **Subject:** {a['subject']}",
                  f"- **UTC evidence window:** {a['start_utc']} – {a['end_utc']}",
                  f"- **Event references:** {', '.join(a['event_ids'])}",
                  f"- **Observation:** {a['observation']}",
                  f"- **Recommended triage:** {a['next_step']}",
                  "- **Disposition:** Candidate; not a confirmed incident."]
    lines += ["", "No remediation, blocking, isolation, or live actions were executed.",
              "Lab priorities reflect illustrative rules, not business impact or a production severity policy.", ""]
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, default=Path("data/events.jsonl"))
    parser.add_argument("--output", type=Path, default=Path("reports"))
    args = parser.parse_args()
    events = load_events(args.input)
    alerts = detect(events)
    args.output.mkdir(parents=True, exist_ok=True)
    (args.output / "alerts.json").write_text(json.dumps(alerts, indent=2) + "\n", encoding="utf-8")
    (args.output / "triage-report.md").write_text(render_report(events, alerts), encoding="utf-8")
    print(f"Processed {len(events)} synthetic events; generated {len(alerts)} candidate alerts.")


if __name__ == "__main__":
    main()
