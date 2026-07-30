from __future__ import annotations

import gzip
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REPORT = ROOT / "xkey_workload_report.py"


def metric(value: object) -> dict[str, object]:
    return {"value": value, "coverage": {}, "confidence": {}, "error": {}}


class ReportWorkflowTests(unittest.TestCase):
    def make_collection(self, root: Path) -> Path:
        collection = root / "private-report"
        collection.mkdir()
        manifest = {"schema_version": 2, "state": "complete", "vmod": "xkey", "suite": "vinyl", "node_id": "private-node", "started_at": "2026-01-01T01:02:03Z", "diagnostic_artifacts": {"event_trace": True, "tool_stderr": True}}
        summary = {
            "schema_version": 2,
            "vmod": "xkey",
            "node_id": "private-node",
            "captured_fill_stream": {"metrics": {"fills": metric(10), "tags_per_fill_after_dedupe": metric({"mean": 2})}},
            "interning_measurements": {"tag_string_bytes": {"reference_to_distinct_ratio": metric(4)}, "object_tag_edges": {"reference_to_distinct_set_edge_ratio": metric(3)}},
            "purges": {"metrics": {"requests": metric(2)}},
            "private": {"key_id_hmac": "abc"},
            "capture_quality": {"state": "complete"},
        }
        (collection / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
        (collection / "summary.json").write_text(json.dumps(summary), encoding="utf-8")
        (collection / "capture-status.json").write_text(json.dumps({"state": "complete"}), encoding="utf-8")
        samples = collection / "samples"
        samples.mkdir()
        raw_sample = {"MAIN.uptime": {"value": 10}, "BACKEND.customer.private": {"value": 9}}
        with gzip.open(samples / "000000-start.json.gz", "wt", encoding="utf-8") as stream:
            json.dump(raw_sample, stream)
        (collection / "trace").mkdir()
        (collection / "trace" / "events-000001.jsonl.gz").write_bytes(b"private")
        (collection / "diagnostics").mkdir()
        (collection / "diagnostics" / "workload.stderr").write_text("private path", encoding="utf-8")
        return collection

    def run_report(self, *arguments: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run([sys.executable, str(REPORT), *arguments], text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)

    def test_dry_run_lists_exact_allowlist_and_performs_no_collection(self) -> None:
        completed = subprocess.run([str(ROOT / "collect-xkey-workload.sh"), "--dry-run", "--vmod", "cachetag"], text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
        self.assertEqual(completed.returncode, 0, completed.stderr)
        plan = json.loads(completed.stdout)
        self.assertFalse(plan["starts_collection_processes"])
        self.assertFalse(plan["writes_files"])
        self.assertFalse(plan["network_or_upload"])
        self.assertIn("cachetag.index_memory_bytes", plan["allowlisted_counter_names"])
        self.assertIn("arbitrary_vsc_labels", plan["never_in_routine_report"])

    def test_inspect_summarize_and_redact_diagnostic_collection(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            collection = self.make_collection(root)
            inspected = self.run_report("inspect", str(collection))
            self.assertEqual(inspected.returncode, 0, inspected.stderr)
            inspection = json.loads(inspected.stdout)
            self.assertFalse(inspection["safe_to_share_as_routine_aggregate"])
            self.assertIn("diagnostic_event_trace_present", inspection["privacy_findings"])

            summarized = self.run_report("summarize", str(collection))
            self.assertEqual(summarized.returncode, 0, summarized.stderr)
            overview = json.loads(summarized.stdout)
            self.assertEqual(overview["fills"], 10)
            self.assertEqual(overview["exact_set_edge_ratio"], 3)

            redacted = root / "shareable"
            result = self.run_report("redact", str(collection), "--output", str(redacted))
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse((redacted / "trace").exists())
            self.assertFalse((redacted / "diagnostics").exists())
            combined = (redacted / "manifest.json").read_text() + (redacted / "summary.json").read_text()
            self.assertNotIn("private-node", combined)
            self.assertNotIn("_hmac", combined)
            self.assertNotIn("T01:02:03Z", combined)
            with gzip.open(redacted / "samples" / "000000-start.json.gz", "rt", encoding="utf-8") as stream:
                sample = json.load(stream)
            self.assertEqual(sample["counters"], {"main.uptime": {"value": 10}})
            redacted_inspection = self.run_report("inspect", str(redacted))
            self.assertTrue(json.loads(redacted_inspection.stdout)["safe_to_share_as_routine_aggregate"])

    def test_delete_requires_collection_manifest_and_exact_confirmation(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            collection = self.make_collection(root)
            refused = self.run_report("delete", str(collection), "--confirm", "delete:wrong")
            self.assertEqual(refused.returncode, 2)
            self.assertTrue(collection.exists())
            deleted = self.run_report("delete", str(collection), "--confirm", "delete:" + collection.name)
            self.assertEqual(deleted.returncode, 0, deleted.stderr)
            self.assertFalse(collection.exists())


if __name__ == "__main__":
    unittest.main()
