from __future__ import annotations

import argparse
import gzip
import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import xkey_workload_collector as collector


class CollectorTests(unittest.TestCase):
    def make_tool(self, directory: Path, name: str, body: str) -> Path:
        path = directory / name
        path.write_text("#!/bin/sh\nset -eu\n" + body, encoding="utf-8")
        path.chmod(0o755)
        return path

    def arguments(self, root: Path, *, duration: int = 1, max_events: int = 100) -> argparse.Namespace:
        tools = root / "tools"
        tools.mkdir()
        stat_tool = self.make_tool(tools, "vinylstat", "printf '%s\\n' '{\"MAIN.uptime\":{\"value\":1}}'\n")
        ncsa_tool = self.make_tool(tools, "vinylncsa", "printf '%s\\n' '{\"timestamp\":\"1000000\",\"side\":\"b\",\"vxid\":\"1\",\"event\":\"insert 1 60 0 0 10 tag-a\"}' '{\"timestamp\":\"2000000\",\"side\":\"b\",\"vxid\":\"2\",\"event\":\"insert 2 60 0 0 10 tag-a tag-b\"}'\nexec sleep 10\n")
        log_tool = self.make_tool(tools, "vinyllog", "printf '%s\\n' 'EXP_Expired x=1'\nexec sleep 10\n")
        key = root / "hmac.key"
        key.write_text("test-secret", encoding="utf-8")
        return argparse.Namespace(
            output=str(root / "collection"), duration=duration, interval=1, instance="",
            suite="vinyl", vmod="xkey", extended_name="Vinyl", node_id="local", separator="xkey",
            hmac_key_file=str(key), stat_command=str(stat_tool), ncsa_command=str(ncsa_tool),
            log_command=str(log_tool), events=True, max_output_bytes=1048576, max_events=max_events,
            retain_event_trace=True, retain_diagnostics=True,
            min_free_bytes=0, segment_bytes=200, event_sample_rate=1, limit_action="stop",
            max_input_line_bytes=1048576, max_log_bytes=4096, queue_records=64, stat_timeout=2.0,
        )

    def test_collection_uses_one_rotating_compressed_trace(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            result = collector.collect(self.arguments(root))
            self.assertEqual(result, 0)
            output = root / "collection"
            self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o700)
            segments = sorted((output / "trace").glob("events-*.jsonl.gz"))
            self.assertGreaterEqual(len(segments), 2)
            records = []
            for path in segments:
                with gzip.open(path, "rt", encoding="utf-8") as stream:
                    records.extend(json.loads(line) for line in stream)
            self.assertEqual({record["event"] for record in records}, {"insert", "remove"})
            status = json.loads((output / "capture-status.json").read_text())
            self.assertEqual(status["state"], "complete")
            self.assertEqual(status["counters"]["records_written"], 3)
            self.assertTrue((output / "summary.json").is_file())
            summary = json.loads((output / "summary.json").read_text())
            self.assertTrue(summary["capture_quality"]["usable_as_complete_capture"])
            manifest = json.loads((output / "manifest.json").read_text())
            self.assertEqual(manifest["state"], "complete")
            self.assertFalse((output / "COLLECTION_INCOMPLETE.txt").exists())

    def test_default_artifact_is_aggregate_allowlisted_and_ephemeral(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            args = self.arguments(root)
            args.hmac_key_file = ""
            args.retain_event_trace = False
            args.retain_diagnostics = False
            result = collector.collect(args)
            self.assertEqual(result, 0)
            output = root / "collection"
            self.assertFalse((output / "trace").exists())
            self.assertFalse((output / "diagnostics").exists())
            manifest = json.loads((output / "manifest.json").read_text())
            self.assertEqual(manifest["correlation_key_scope"], "ephemeral_single_run")
            self.assertIn("started_at_bucket", manifest)
            self.assertIn("ended_at_bucket", manifest)
            self.assertNotIn("started_at", manifest)
            self.assertNotIn("node_id", manifest)
            summary_text = (output / "summary.json").read_text()
            summary = json.loads(summary_text)
            self.assertNotIn("node_id", summary)
            self.assertNotIn("_hmac", summary_text)
            with gzip.open(output / "samples" / "000000-start.json.gz", "rt", encoding="utf-8") as stream:
                sample = json.load(stream)
            self.assertEqual(sample["counters"], {"main.uptime": {"value": 1}})

    def test_vsc_allowlist_aggregates_labels_without_retaining_them(self) -> None:
        raw = json.dumps({
            "MAIN.uptime": {"value": 10},
            "CACHETAG.vcl_customer.secret_namespace.volatile_attached": {"value": 3},
            "CACHETAG.vcl_customer.secret_namespace.index_memory_bytes": {"value": 100},
            "SMF.customer_storage.g_bytes": {"value": 200},
            "BACKEND.customer_api.happy": {"value": 7},
        }).encode()
        sanitized_text = collector.sanitize_vsc_snapshot(raw, "cachetag").decode()
        sanitized = json.loads(sanitized_text)
        self.assertEqual(sanitized["counters"]["cachetag.volatile_attached"]["value"], 3)
        self.assertEqual(sanitized["counters"]["storage.g_bytes"]["value"], 200)
        self.assertNotIn("customer", sanitized_text)
        self.assertNotIn("BACKEND", sanitized_text)

    def test_event_limit_stops_collection_and_records_unknown_tail(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            result = collector.collect(self.arguments(root, duration=5, max_events=1))
            self.assertEqual(result, 3)
            status = json.loads((root / "collection" / "capture-status.json").read_text())
            self.assertEqual(status["limit_reason"], "max_events")
            self.assertEqual(status["unobserved_after_stop"], "unknown")
            self.assertEqual(status["counters"]["records_written"], 1)

    def test_early_producer_exit_marks_every_artifact_incomplete(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            args = self.arguments(root, duration=5)
            Path(args.ncsa_command).write_text("#!/bin/sh\nexit 7\n", encoding="utf-8")
            result = collector.collect(args)
            self.assertEqual(result, 3)
            output = root / "collection"
            status = json.loads((output / "capture-status.json").read_text())
            self.assertEqual(status["state"], "incomplete")
            self.assertIn("workload", status["producers"])
            self.assertTrue(status["producers"]["workload"]["ended_early"])
            self.assertTrue((output / "COLLECTION_INCOMPLETE.txt").is_file())
            summary = json.loads((output / "summary.json").read_text())
            self.assertFalse(summary["capture_quality"]["usable_as_complete_capture"])
            manifest = json.loads((output / "manifest.json").read_text())
            self.assertEqual(manifest["state"], "incomplete")

    def test_vsl_loss_marker_stops_and_marks_capture_incomplete(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            args = self.arguments(root, duration=5)
            Path(args.ncsa_command).write_text("#!/bin/sh\nprintf '%s\\n' 'Log overrun' >&2\nexec sleep 10\n", encoding="utf-8")
            result = collector.collect(args)
            self.assertEqual(result, 3)
            status = json.loads((root / "collection" / "capture-status.json").read_text())
            self.assertEqual(status["end_reason"], "vsl_loss_marker")
            self.assertGreater(status["vsl_loss_markers"]["workload"], 0)

    def test_initial_stat_failure_finalises_manifest_as_failed(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            args = self.arguments(root)
            Path(args.stat_command).write_text("#!/bin/sh\nexit 4\n", encoding="utf-8")
            with self.assertRaisesRegex(RuntimeError, "initial stat snapshot failed"):
                collector.collect(args)
            output = root / "collection"
            manifest = json.loads((output / "manifest.json").read_text())
            self.assertEqual(manifest["state"], "failed")
            self.assertTrue((output / "COLLECTION_FAILED.txt").is_file())

    def test_existing_or_symlink_output_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            args = self.arguments(root)
            output = Path(args.output)
            output.mkdir()
            with self.assertRaisesRegex(ValueError, "already exists"):
                collector.collect(args)
            output.rmdir()
            output.symlink_to(root / "missing")
            with self.assertRaisesRegex(ValueError, "already exists"):
                collector.collect(args)

    def test_budget_rejects_low_free_space(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            budget = collector.OutputBudget(root, maximum=1000, minimum_free=900)
            usage = os.statvfs(root)
            fake = mock.Mock(free=950)
            with mock.patch.object(collector.shutil, "disk_usage", return_value=fake):
                with self.assertRaisesRegex(collector.CollectionLimit, "min_free_bytes"):
                    budget.consume(100)
            self.assertGreater(usage.f_bsize, 0)


if __name__ == "__main__":
    unittest.main()
