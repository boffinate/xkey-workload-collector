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
    def test_interning_measurements_cross_lengths_reuse_sets_and_purges(self) -> None:
        records = [
            {"at": "10", "event": "insert", "object_id_hmac": "o1", "key_id_hmac": ["a", "b"], "key_lengths_bytes": [4, 8], "key_count_input": 2, "key_count_unique": 2, "set_id_hmac": "ab"},
            {"at": "15", "event": "purge", "mode": "hard", "key_id_hmac": ["a", "c"], "key_count_unique": 2},
            {"at": "20", "event": "insert", "object_id_hmac": "o2", "key_id_hmac": ["a", "b"], "key_lengths_bytes": [4, 8], "key_count_input": 2, "key_count_unique": 2, "set_id_hmac": "ab"},
            {"at": "30", "event": "insert", "object_id_hmac": "o3", "key_id_hmac": ["a", "c"], "key_lengths_bytes": [4, 16], "key_count_input": 2, "key_count_unique": 2, "set_id_hmac": "ac"},
            {"at": "40", "event": "purge", "mode": "soft", "key_id_hmac": ["a"], "key_count_unique": 1},
            {"at": "45", "event": "insert", "object_id_hmac": "o4", "key_id_hmac": ["a"], "key_lengths_bytes": [4], "key_count_input": 1, "key_count_unique": 1, "set_id_hmac": "a"},
        ]
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "events.jsonl"
            source.write_text("".join(json.dumps(record) + "\n" for record in records), encoding="utf-8")
            output = root / "summary.json"
            result = trace.summary(argparse.Namespace(trace=str(source), output=str(output), node_id="test"))
            self.assertEqual(result, 0)
            measurements = json.loads(output.read_text())["interning_measurements"]

        self.assertEqual(measurements["tag_string_bytes"]["across_object_tag_references"], 48)
        self.assertEqual(measurements["tag_string_bytes"]["across_distinct_observed_tags"], 28)
        self.assertEqual(measurements["object_tag_edges"]["object_tag_pairs_across_inserts"], 7)
        self.assertEqual(measurements["object_tag_edges"]["distinct_set_tag_pairs"], 5)
        self.assertEqual(measurements["churn"]["tags"]["new_distinct_observations"], 3)
        self.assertEqual(measurements["churn"]["tags"]["returning_references"], 4)
        self.assertEqual(measurements["churn"]["tags"]["singleton_distinct_tags"], 1)
        self.assertEqual(measurements["churn"]["sets"]["returning_references"], 1)
        self.assertEqual(measurements["purge_tag_rotation"]["recurring_distinct_tags"], 1)
        self.assertEqual(measurements["purge_tag_rotation"]["rotating_single_use_distinct_tags"], 1)
        regeneration = measurements["purge_to_next_insert_seconds"]
        self.assertEqual(regeneration["observed_next_inserts"], 3)
        self.assertEqual(regeneration["distribution"]["mean"], 25 / 3)
        self.assertEqual(len(measurements["tag_length_by_observed_reuse"]), 2)
        self.assertEqual([row["tags_per_set"] for row in measurements["set_size_by_exact_set_reuse"]], [1, 2])


if __name__ == "__main__":
    unittest.main()
