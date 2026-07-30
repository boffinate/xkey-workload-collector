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
            suite="vinyl", extended_name="Vinyl", node_id="local", separator="xkey",
            hmac_key_file=str(key), stat_command=str(stat_tool), ncsa_command=str(ncsa_tool),
            log_command=str(log_tool), events=True, max_output_bytes=1048576, max_events=max_events,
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
            self.assertEqual(status["counters"]["records_written"], 3)
            self.assertTrue((output / "summary.json").is_file())

    def test_event_limit_stops_collection_and_records_unknown_tail(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            result = collector.collect(self.arguments(root, duration=5, max_events=1))
            self.assertEqual(result, 3)
            status = json.loads((root / "collection" / "capture-status.json").read_text())
            self.assertEqual(status["limit_reason"], "max_events")
            self.assertEqual(status["unobserved_after_stop"], "unknown")
            self.assertEqual(status["counters"]["records_written"], 1)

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
