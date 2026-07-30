from __future__ import annotations

import argparse
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import xkey_workload_trace as trace


class SummaryTests(unittest.TestCase):
    def summarize(self, records: list[dict[str, object]]) -> dict[str, object]:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "events.jsonl"
            source.write_text("".join(json.dumps(record) + "\n" for record in records), encoding="utf-8")
            output = root / "summary.json"
            result = trace.summary(argparse.Namespace(trace=str(source), output=str(output), node_id="test"))
            self.assertEqual(result, 0)
            return json.loads(output.read_text())

    def test_interning_measurements_cross_lengths_reuse_sets_and_purges(self) -> None:
        records = [
            {"at": "10", "event": "insert", "object_id_hmac": "o1", "key_id_hmac": ["a", "b"], "key_lengths_bytes": [4, 8], "key_count_input": 2, "key_count_unique": 2, "set_id_hmac": "ab"},
            {"at": "15", "event": "purge", "mode": "hard", "key_id_hmac": ["a", "c"], "key_count_unique": 2},
            {"at": "20", "event": "insert", "object_id_hmac": "o2", "key_id_hmac": ["a", "b"], "key_lengths_bytes": [4, 8], "key_count_input": 2, "key_count_unique": 2, "set_id_hmac": "ab"},
            {"at": "30", "event": "insert", "object_id_hmac": "o3", "key_id_hmac": ["a", "c"], "key_lengths_bytes": [4, 16], "key_count_input": 2, "key_count_unique": 2, "set_id_hmac": "ac"},
            {"at": "40", "event": "purge", "mode": "soft", "key_id_hmac": ["a"], "key_count_unique": 1},
            {"at": "45", "event": "insert", "object_id_hmac": "o4", "key_id_hmac": ["a"], "key_lengths_bytes": [4], "key_count_input": 1, "key_count_unique": 1, "set_id_hmac": "a"},
        ]
        summary = self.summarize(records)
        measurements = summary["interning_measurements"]

        self.assertEqual(measurements["tag_string_bytes"]["across_object_tag_references"]["value"], 48)
        self.assertEqual(measurements["tag_string_bytes"]["across_distinct_observed_tags"]["value"], 28)
        self.assertEqual(measurements["object_tag_edges"]["object_tag_pairs_across_inserts"]["value"], 7)
        self.assertEqual(measurements["object_tag_edges"]["distinct_set_tag_pairs"]["value"], 5)
        self.assertEqual(measurements["churn"]["tags"]["new_distinct_observations"]["value"], 3)
        self.assertEqual(measurements["churn"]["tags"]["returning_references"]["value"], 4)
        self.assertEqual(measurements["churn"]["tags"]["singleton_distinct_tags"]["value"], 1)
        self.assertEqual(measurements["churn"]["sets"]["returning_references"]["value"], 1)
        self.assertEqual(measurements["purge_tag_rotation"]["recurring_distinct_tags"]["value"], 1)
        self.assertEqual(measurements["purge_tag_rotation"]["rotating_single_use_distinct_tags"]["value"], 1)
        regeneration = measurements["purge_to_next_insert_seconds"]
        self.assertEqual(regeneration["observed_next_inserts"]["value"], 3)
        self.assertEqual(regeneration["distribution"]["value"]["mean"], 25 / 3)
        self.assertEqual(len(measurements["tag_length_by_observed_reuse"]["value"]), 2)
        self.assertEqual([row["tags_per_set"] for row in measurements["set_size_by_exact_set_reuse"]["value"]], [1, 2])
        self.assertNotIn("observed_live_cohort", summary)
        self.assertEqual(summary["true_live_inventory"]["availability"], "unavailable")
        self.assertEqual(summary["captured_fill_stream"]["metrics"]["fills"]["value"], 4)
        self.assertEqual(summary["coarse_relative_time_buckets"]["value"][0]["relative_hour"], 0)
        self.assertEqual(summary["unremoved_captured_inserts_at_end"]["metrics"]["objects"]["value"], 4)
        every_metric = [
            summary["event_counts"],
            summary["captured_fill_stream"]["metrics"]["fills"],
            summary["observed_removals"]["metrics"]["removals"],
            summary["unremoved_captured_inserts_at_end"]["metrics"]["objects"],
            measurements["tag_string_bytes"]["across_object_tag_references"],
            summary["purges"]["metrics"]["requests"],
        ]
        for metric in every_metric:
            self.assertEqual(set(metric), {"value", "coverage", "confidence", "error"})
            self.assertEqual(metric["confidence"]["classification"], "exact_for_included_records")
            self.assertIsNone(metric["coverage"]["population_fraction"])

    def test_fill_removal_and_end_residual_cohorts_are_separate(self) -> None:
        records = [
            {"at": "10", "event": "insert", "object_id_hmac": "o1", "key_id_hmac": ["a"], "key_lengths_bytes": [4], "key_count_input": 1, "key_count_unique": 1, "set_id_hmac": "a"},
            {"at": "20", "event": "remove", "object_id_hmac": "o1", "reason": "expiry"},
            {"at": "30", "event": "remove", "object_id_hmac": "older", "reason": "lru"},
        ]
        summary = self.summarize(records)
        self.assertEqual(summary["captured_fill_stream"]["metrics"]["fills"]["value"], 1)
        removals = summary["observed_removals"]["metrics"]
        self.assertEqual(removals["removals"]["value"], 2)
        self.assertEqual(removals["matched_to_captured_insert"]["value"], 1)
        self.assertEqual(removals["not_matched_to_captured_insert"]["value"], 1)
        self.assertEqual(removals["insert_to_removal_seconds"]["value"]["mean"], 10)
        residual = summary["unremoved_captured_inserts_at_end"]["metrics"]
        self.assertEqual(residual["objects"]["value"], 0)
        self.assertEqual(residual["tags_per_object"]["value"]["count"], 0)


if __name__ == "__main__":
    unittest.main()
