from __future__ import annotations

import argparse
import gzip
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import xkey_workload_trace as trace


class CachetagModeTests(unittest.TestCase):
    def parse(self, payload: str) -> dict[str, object]:
        raw = json.dumps({"timestamp": "1000000", "side": "b", "vxid": "1", "event": payload})
        record = trace.parse_event_source(raw, b"secret", "node", "comma", "cachetag")
        self.assertIsNotNone(record)
        return record

    def test_registration_is_an_attempt_not_a_committed_fill(self) -> None:
        record = self.parse("registration_attempt 1 60 5 0 100 tag-a,tag-b")
        self.assertEqual(record["event"], "registration_attempt")
        self.assertEqual(record["registration_outcome"], "attempt_only")
        self.assertNotIn("object_id_hmac", record)
        self.assertEqual(record["key_count_unique"], 2)
        direct = self.parse("registration_attempt_direct 2 60 5 0 100 tag-a,still-one-key")
        self.assertEqual(direct["registration_operation"], "direct")
        self.assertEqual(direct["key_count_unique"], 1)

    def test_cachetag_purge_results_are_publication_outcomes_not_match_counts(self) -> None:
        accepted = self.parse("purge 1 header hard -1 tag-a,tag-b")
        self.assertIsNone(accepted["matched_objects"])
        self.assertEqual(accepted["publication_outcome"], "accepted_all")
        self.assertEqual(accepted["published_tag_count"], 2)

        partial = self.parse("purge 2 header hard -4 tag-a,tag-b")
        self.assertEqual(partial["publication_outcome"], "partial_possible")
        self.assertIsNone(partial["published_tag_count"])
        self.assertEqual((partial["published_tag_count_min"], partial["published_tag_count_max"]), (0, 1))

        direct_failure = self.parse("purge 3 direct soft -4 tag-a")
        self.assertEqual(direct_failure["publication_outcome"], "none")
        self.assertEqual(direct_failure["published_tag_count"], 0)

        direct_with_separator = self.parse("purge 4 direct hard -1 tag-a,still-one-key")
        self.assertEqual(direct_with_separator["key_count_unique"], 1)
        self.assertEqual(direct_with_separator["published_tag_count"], 1)

    def test_summary_separates_attempts_from_aggregate_committed_fills(self) -> None:
        records = [
            self.parse("registration_attempt 1 60 5 0 100 tag-a,tag-b"),
            self.parse("purge 2 header hard -1 tag-a,tag-b"),
        ]
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "events.jsonl"
            source.write_text("".join(json.dumps(record) + "\n" for record in records), encoding="utf-8")
            samples = root / "samples"
            samples.mkdir()
            start = {"CACHETAG.vcl1_tags.volatile_attached": {"value": 10}, "CACHETAG.vcl1_tags.purgemap_fellow_attr_objects_written": {"value": 5}}
            end = {"CACHETAG.vcl1_tags.volatile_attached": {"value": 13}, "CACHETAG.vcl1_tags.purgemap_fellow_attr_objects_written": {"value": 7}}
            for name, value in (("000000-start", start), ("999999-end", end)):
                with gzip.open(samples / f"{name}.json.gz", "wt", encoding="utf-8") as stream:
                    json.dump(value, stream)
            output = root / "summary.json"
            result = trace.summary(argparse.Namespace(trace=str(source), samples=str(samples), output=str(output), node_id="test", vmod="cachetag"))
            self.assertEqual(result, 0)
            summary = json.loads(output.read_text())

        self.assertNotIn("captured_fill_stream", summary)
        self.assertEqual(summary["cachetag_registration_attempts"]["metrics"]["attempts"]["value"], 1)
        commits = summary["cachetag_observable_committed_fills"]
        self.assertEqual(commits["availability"], "aggregate_only")
        self.assertEqual(commits["metrics"]["committed_fills"]["value"], 5)
        purge_metrics = summary["purges"]["metrics"]
        self.assertEqual(purge_metrics["reported_matched_objects"]["value"]["count"], 0)
        self.assertEqual(purge_metrics["cachetag_result_codes"]["value"], {"-1": 1})

    def test_generated_cachetag_vcl_uses_validated_object_and_explicit_semantics(self) -> None:
        command = [str(ROOT / "collect-xkey-workload.sh"), "--vmod", "cachetag", "--cachetag-object", "site_tags", "--print-vcl"]
        completed = subprocess.run(command, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertIn("site_tags.add_header", completed.stdout)
        self.assertIn("cachetag-workload:registration_attempt", completed.stdout)
        self.assertIn("-1 means every tag was published", completed.stdout)

        rejected = subprocess.run([str(ROOT / "collect-xkey-workload.sh"), "--vmod", "cachetag", "--cachetag-object", "tags;bad", "--print-vcl"], text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
        self.assertNotEqual(rejected.returncode, 0)
        self.assertIn("VCL identifier", rejected.stderr)


if __name__ == "__main__":
    unittest.main()
