import copy
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from src.analyze import detect, load_events, parse_time, render_report, validate_event
ROOT = Path(__file__).resolve().parents[1]
EVENTS = load_events(ROOT / "data/events.jsonl")

class SOCDetectionTests(unittest.TestCase):
    def test_reference_dataset_counts_and_order(self):
        a = detect(EVENTS)
        self.assertEqual(len(EVENTS), 33)
        self.assertEqual([x["rule_id"] for x in a], ["SOC-01", "SOC-02", "SOC-03", "SOC-04", "SOC-05"])
        self.assertEqual([x["severity"] for x in a], ["high", "high", "medium", "medium", "medium"])

    def test_shuffled_events_same_output(self):
        self.assertEqual(detect(EVENTS), detect(list(reversed(EVENTS))))

    def test_alert_evidence_resolves(self):
        ids = {e["event_id"] for e in EVENTS}
        for a in detect(EVENTS):
            self.assertTrue(set(a["event_ids"]).issubset(ids))
            self.assertLessEqual(parse_time(a["start_utc"]), parse_time(a["end_utc"]))

    def test_auth_success_raises_triage_priority(self):
        a = detect([e for e in EVENTS if e["event_type"] == "auth"])[0]
        self.assertEqual(a["severity"], "high")
        self.assertEqual(len(a["event_ids"]), 6)

    def test_auth_without_success_remains_medium(self):
        a = detect([e for e in EVENTS if e["event_type"] == "auth" and e["outcome"] == "failure"])
        self.assertEqual(len(a), 1)
        self.assertEqual(a[0]["severity"], "medium")

    def test_auth_below_threshold(self):
        self.assertEqual(detect([e for e in EVENTS if e.get("user") == "lab-user-02"]), [])

    def test_auth_outside_rolling_window(self):
        self.assertEqual(detect([e for e in EVENTS if e.get("user") == "lab-user-03"]), [])

    def test_auth_other_source_not_correlated(self):
        rows = copy.deepcopy([e for e in EVENTS if e.get("user") == "lab-user-01"])
        next(e for e in rows if e["outcome"] == "success")["src_ip"] = "192.0.2.99"
        self.assertEqual(detect(rows)[0]["severity"], "medium")

    def test_auth_inclusive_window_boundary(self):
        sample = copy.deepcopy([e for e in EVENTS if e.get("user") == "lab-user-01" and e.get("outcome") == "failure"])
        for event, seconds in zip(sample, [0, 60, 120, 180, 300]):
            event["timestamp"] = f"2026-01-15T12:{seconds // 60:02}:00Z"
        self.assertEqual(len(detect(sample)), 1)
        sample[-1]["timestamp"] = "2026-01-15T12:05:01Z"
        self.assertEqual(detect(sample), [])

    def test_approved_group_change_and_other_group_not_flagged(self):
        rows = [e for e in EVENTS if e["event_type"] == "group_change"]
        self.assertEqual([a["event_ids"] for a in detect(rows)], [["EVT-017"]])

    def test_large_internal_transfer_not_flagged(self):
        rows = [e for e in EVENTS if e["event_type"] == "connection"]
        self.assertEqual([a["event_ids"] for a in detect(rows)], [["EVT-020"]])

    def test_egress_threshold_inclusive(self):
        row = copy.deepcopy(next(e for e in EVENTS if e["event_id"] == "EVT-020"))
        row["bytes_out"] = 10_000_000
        self.assertEqual(len(detect([row])), 1)
        row["bytes_out"] -= 1
        self.assertEqual(detect([row]), [])

    def test_web_groups_sources(self):
        rows = [e for e in EVENTS if e["event_type"] == "web"]
        a = detect(rows)
        self.assertEqual(len(a), 1)
        self.assertEqual(a[0]["event_ids"], ["EVT-023", "EVT-024", "EVT-025", "EVT-026"])

    def test_email_requires_both_signals(self):
        rows = [e for e in EVENTS if e["event_type"] == "email"]
        self.assertEqual([a["event_ids"] for a in detect(rows)], [["EVT-031"]])

    def test_empty_dataset(self):
        self.assertEqual(detect([]), [])

    def test_invalid_event_rejected(self):
        broken = copy.deepcopy(EVENTS[0])
        broken["timestamp"] = "2026-01-15T12:00:00"
        with self.assertRaises(ValueError):
            validate_event(broken)
        bad_bytes = copy.deepcopy(next(e for e in EVENTS if e["event_type"] == "connection"))
        bad_bytes["bytes_out"] = -1
        with self.assertRaises(ValueError):
            validate_event(bad_bytes)

    def test_duplicate_event_rejected(self):
        with self.assertRaises(ValueError):
            detect([EVENTS[0], EVENTS[0]])
        with TemporaryDirectory() as temp:
            p = Path(temp) / "duplicate.jsonl"
            p.write_text((json.dumps(EVENTS[0]) + "\n") * 2)
            with self.assertRaisesRegex(ValueError, "line 2: duplicate event_id"):
                load_events(p)

    def test_report_is_reproducible(self):
        alerts = detect(EVENTS)
        self.assertEqual(json.loads((ROOT / "reports/alerts.json").read_text()), alerts)
        self.assertEqual((ROOT / "reports/triage-report.md").read_text(), render_report(EVENTS, alerts))

if __name__ == "__main__":
    unittest.main()
