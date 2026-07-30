#!/usr/bin/env python3
"""Bounded supervisor for XKey/Cachetag workload collection."""

from __future__ import annotations

import argparse
import gzip
import json
import os
import queue
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

import xkey_workload_trace as trace


MAIN_COUNTERS = {
    "MAIN.uptime", "MAIN.n_object", "MAIN.n_objectcore", "MAIN.n_objecthead", "MAIN.cache_hit", "MAIN.cache_miss", "MAIN.n_lru_nuked", "MAIN.n_expired", "MAIN.s_sess", "MAIN.s_req", "MAIN.backend_req", "MAIN.fetch_failed", "MAIN.threads",
}
XKEY_COUNTERS = {"g_keys", "g_bytes", "g_hashhead_bytes", "g_ochead_bytes", "g_oclist_bytes"}
CACHETAG_COUNTERS = {
    "index_memory_bytes", "volatile_side_table_bytes", "volatile_object_table_bytes", "volatile_object_count_sidecar_bytes", "volatile_object_count_overflow_bytes", "volatile_objects", "volatile_edges", "volatile_inline_folds", "volatile_attached", "volatile_attach_failures", "parse_errors", "limit_rejections", "purgemap_entries", "purgemap_bytes", "purgemap_seq", "purgemap_prunes", "purgemap_pruned_entries", "purgemap_probe_hard_hits", "purgemap_probe_soft_hits", "purgemap_insert_probe_hits", "purgemap_fellow_attr_objects_written", "purgemap_fellow_attr_bytes_written", "purgemap_fellow_attr_absent", "purgemap_fellow_attr_invalid", "purgemap_fellow_attr_read_failures", "purgemap_volatile_fallback_attaches", "sweep_passes", "sweep_aborts", "sweep_scanned", "sweep_killed", "sweep_reduced",
}
STORAGE_COUNTERS = {"g_bytes", "g_space", "g_alloc", "g_free"}


class CollectionLimit(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class OutputBudget:
    def __init__(self, root: Path, maximum: int, minimum_free: int, final_reserve: int = 65536) -> None:
        self.root = root
        self.maximum = maximum
        self.minimum_free = minimum_free
        self.final_reserve = min(final_reserve, maximum // 4)
        self.used = 0

    def consume(self, amount: int, *, final: bool = False) -> None:
        ceiling = self.maximum if final else self.maximum - self.final_reserve
        if amount < 0 or self.used + amount > ceiling:
            raise CollectionLimit("max_output_bytes")
        free_reserve = self.minimum_free if final else self.minimum_free + self.final_reserve
        if shutil.disk_usage(self.root).free - amount < free_reserve:
            raise CollectionLimit("min_free_bytes")
        self.used += amount


def write_atomic(path: Path, data: bytes, budget: OutputBudget, *, final: bool = False) -> None:
    budget.consume(len(data), final=final)
    part = path.with_name(path.name + ".part")
    with part.open("wb") as stream:
        os.chmod(part, 0o600)
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(part, path)


class RotatingTraceWriter:
    def __init__(self, directory: Path, segment_bytes: int, budget: OutputBudget) -> None:
        self.directory = directory
        self.segment_bytes = segment_bytes
        self.budget = budget
        self.segment = 0
        self.segment_used = 0
        self.stream: gzip.GzipFile | None = None
        self.part: Path | None = None
        self.final: Path | None = None

    def _open(self) -> None:
        self.segment += 1
        self.segment_used = 0
        name = f"events-{self.segment:06d}.jsonl.gz"
        self.final = self.directory / name
        self.part = self.directory / (name + ".part")
        self.stream = gzip.open(self.part, "wb", compresslevel=6)
        os.chmod(self.part, 0o600)

    def _close(self) -> None:
        if self.stream is None or self.part is None or self.final is None:
            return
        self.stream.close()
        os.replace(self.part, self.final)
        self.stream = None
        self.part = None
        self.final = None

    def write(self, record: dict[str, Any]) -> int:
        data = (json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
        if self.stream is None:
            self._open()
        elif self.segment_used and self.segment_used + len(data) > self.segment_bytes:
            self._close()
            self._open()
        self.budget.consume(len(data))
        assert self.stream is not None
        self.stream.write(data)
        self.segment_used += len(data)
        return len(data)

    def close(self) -> None:
        self._close()


class BoundedDiagnostic:
    def __init__(self, path: Path, maximum: int, budget: OutputBudget) -> None:
        self.path = path
        self.maximum = maximum
        self.budget = budget
        self.written = 0
        self.dropped = 0
        self.loss_markers = 0
        self.lock = threading.Lock()
        self.stream = path.open("wb", buffering=0)
        os.chmod(path, 0o600)

    def write(self, data: bytes) -> None:
        with self.lock:
            lowered = data.lower()
            self.loss_markers += lowered.count(b"overrun") + lowered.count(b"abandon")
            available = max(0, self.maximum - self.written)
            kept = data[:available]
            self.dropped += len(data) - len(kept)
            if not kept:
                return
            try:
                self.budget.consume(len(kept))
            except CollectionLimit:
                self.dropped += len(kept)
                return
            self.stream.write(kept)
            self.written += len(kept)

    def close(self) -> None:
        self.stream.close()


def tool_command(tool: str, instance: str, arguments: list[str]) -> list[str]:
    command = [tool]
    if instance:
        command.extend(["-n", instance])
    command.extend(arguments)
    return command


def sanitize_vsc_snapshot(raw: bytes, vmod: str) -> bytes:
    source = json.loads(raw)
    if not isinstance(source, dict):
        raise ValueError("VSC snapshot is not a JSON object")
    counters: dict[str, float | int] = {}
    omitted = 0
    for raw_name, entry in source.items():
        name = str(raw_name)
        value = entry.get("value") if isinstance(entry, dict) else entry
        if not isinstance(value, (int, float)) or isinstance(value, bool):
            omitted += 1
            continue
        normalized: str | None = None
        if name in MAIN_COUNTERS:
            normalized = "main." + name.removeprefix("MAIN.")
        else:
            suffix = name.rsplit(".", 1)[-1]
            if vmod == "xkey" and name.startswith("XKEY.") and suffix in XKEY_COUNTERS:
                normalized = "xkey." + suffix
            elif vmod == "cachetag" and name.startswith("CACHETAG.") and suffix in CACHETAG_COUNTERS:
                normalized = "cachetag." + suffix
            elif name.split(".", 1)[0] in {"SMA", "SMF", "SMU", "BUDDY"} and suffix in STORAGE_COUNTERS:
                normalized = "storage." + suffix
        if normalized is None:
            omitted += 1
            continue
        counters[normalized] = counters.get(normalized, 0) + value
    sanitized = {"schema_version": 1, "allowlist_version": 1, "counters": {name: {"value": value} for name, value in sorted(counters.items())}, "omitted_counter_count": omitted}
    return (json.dumps(sanitized, sort_keys=True, separators=(",", ":")) + "\n").encode()


def read_stdout(stream: Any, kind: str, key: bytes, node_id: str, separator: str, vmod: str, output: queue.Queue[Any], counters: dict[str, int], lock: threading.Lock, maximum_line: int) -> None:
    while True:
        raw = stream.readline(maximum_line + 1)
        if not raw:
            break
        with lock:
            counters[f"{kind}_lines"] += 1
        if len(raw) > maximum_line and not raw.endswith(b"\n"):
            while raw and not raw.endswith(b"\n"):
                raw = stream.readline(maximum_line + 1)
            with lock:
                counters[f"{kind}_oversized"] += 1
            continue
        text = raw.decode("utf-8", "replace")
        record = trace.parse_event_source(text, key, node_id, separator, vmod) if kind == "workload" else trace.parse_removal_source(text, key, node_id)
        if record is None:
            with lock:
                counters[f"{kind}_rejected"] += 1
            continue
        try:
            output.put_nowait(record)
        except queue.Full:
            with lock:
                counters["queue_dropped"] += 1
    try:
        output.put_nowait(("eof", kind))
    except queue.Full:
        with lock:
            counters["eof_notifications_dropped"] += 1


def read_stderr(stream: Any, diagnostic: BoundedDiagnostic) -> None:
    while True:
        data = stream.readline(65536)
        if not data:
            break
        diagnostic.write(data)


def capture_stat(args: argparse.Namespace, name: str, budget: OutputBudget, diagnostic: BoundedDiagnostic) -> bool:
    command = tool_command(args.stat_command, args.instance, ["-1", "-j"])
    try:
        completed = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=args.stat_timeout, check=False)
    except (OSError, subprocess.TimeoutExpired) as error:
        diagnostic.write((str(error) + "\n").encode())
        return False
    diagnostic.write(completed.stderr)
    if completed.returncode != 0:
        return False
    try:
        sanitized = sanitize_vsc_snapshot(completed.stdout, args.vmod)
    except (json.JSONDecodeError, ValueError) as error:
        diagnostic.write((str(error) + "\n").encode())
        return False
    compressed = gzip.compress(sanitized)
    write_atomic(Path(args.output) / "samples" / f"{name}.json.gz", compressed, budget)
    return True


def stop_process(process: subprocess.Popen[bytes]) -> None:
    if process.poll() is not None:
        return
    process.terminate()
    try:
        process.wait(timeout=3)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=3)


def make_summary(output: Path, node_id: str, vmod: str, budget: OutputBudget, capture_quality: dict[str, Any]) -> None:
    with tempfile.NamedTemporaryFile(prefix="xkey-summary-", suffix=".json", dir=output.parent, delete=False) as temporary:
        temporary_path = Path(temporary.name)
    try:
        namespace = argparse.Namespace(trace=str(output / "trace"), samples=str(output / "samples"), output=str(temporary_path), node_id=node_id, vmod=vmod)
        result = trace.summary(namespace)
        if result != 0:
            raise RuntimeError("summary generation failed")
        summary = json.loads(temporary_path.read_text(encoding="utf-8"))
        summary["capture_quality"] = capture_quality
        data = (json.dumps(summary, indent=2, sort_keys=True) + "\n").encode()
        write_atomic(output / "summary.json", data, budget, final=True)
    finally:
        temporary_path.unlink(missing_ok=True)


def collect(args: argparse.Namespace) -> int:
    output = Path(args.output)
    if output.exists() or output.is_symlink():
        raise ValueError(f"output path already exists: {output}")
    budget: OutputBudget | None = None
    manifest: dict[str, Any] | None = None
    diagnostics: dict[str, BoundedDiagnostic] = {}
    writer: RotatingTraceWriter | None = None
    processes: dict[str, subprocess.Popen[bytes]] = {}
    old_umask = os.umask(0o077)
    try:
        output.mkdir(mode=0o700)
        (output / "samples").mkdir(mode=0o700)
        (output / "trace").mkdir(mode=0o700)
        (output / "diagnostics").mkdir(mode=0o700)
        budget = OutputBudget(output, args.max_output_bytes, args.min_free_bytes)
        key = trace.load_key(args.hmac_key_file) if args.hmac_key_file else secrets.token_bytes(32)
        manifest = {
            "schema_version": 2,
            "state": "running",
            "vmod": args.vmod,
            "suite": args.suite,
            "started_at_bucket": time.strftime("%Y-%m-%d", time.gmtime()),
            "correlation_key_scope": "operator_supplied" if args.hmac_key_file else "ephemeral_single_run",
            "diagnostic_artifacts": {"event_trace": args.retain_event_trace, "tool_stderr": args.retain_diagnostics},
            "limits": {
                "duration_seconds": args.duration,
                "max_output_bytes": args.max_output_bytes,
                "max_events": args.max_events,
                "min_free_bytes": args.min_free_bytes,
                "segment_bytes": args.segment_bytes,
                "event_sample_rate": args.event_sample_rate,
                "limit_action": args.limit_action,
            },
        }
        write_atomic(output / "manifest.json", (json.dumps(manifest, sort_keys=True, separators=(",", ":")) + "\n").encode(), budget)
        readme = "XKey/Cachetag workload collection\n\nsummary.json and allowlisted samples are the routine shareable aggregate report. Event traces and tool stderr exist only when explicitly retained. No cohort is live inventory.\n"
        write_atomic(output / "README.txt", readme.encode(), budget)

        diagnostics = {
            name: BoundedDiagnostic(output / "diagnostics" / f"{name}.stderr", args.max_log_bytes, budget)
            for name in ("stats", "workload", "removals")
        }
        writer = RotatingTraceWriter(output / "trace", args.segment_bytes, budget)
        records: queue.Queue[Any] = queue.Queue(maxsize=args.queue_records)
        counters = {
            "workload_lines": 0, "workload_oversized": 0, "workload_rejected": 0,
            "removals_lines": 0, "removals_oversized": 0, "removals_rejected": 0,
            "queue_dropped": 0, "sampled_out": 0, "limit_dropped": 0,
            "records_observed": 0, "records_written": 0, "vsc_samples": 0, "vsc_failures": 0,
            "eof_notifications_dropped": 0,
        }
        counters_lock = threading.Lock()
        threads: list[threading.Thread] = []
        limit_reason: str | None = None
        end_reason = "duration_completed"
        interrupted = False

        if not capture_stat(args, "000000-start", budget, diagnostics["stats"]):
            raise RuntimeError("initial stat snapshot failed")
        counters["vsc_samples"] += 1

        if args.events:
            log_label = "xkey-workload" if args.vmod == "xkey" else "cachetag-workload"
            format_string = '{"timestamp":"%{usec}t","side":"%{' + args.extended_name + ':side}x","vxid":"%{' + args.extended_name + ':vxid}x","event":"%{VCL_Log:' + log_label + '}x"}'
            producer_specs = (
                ("workload", tool_command(args.ncsa_command, args.instance, ["-c", "-b", "-j", "-F", format_string])),
                ("removals", tool_command(args.log_command, args.instance, ["-g", "raw", "-i", "ExpKill"])),
            )
            for kind, command in producer_specs:
                process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                processes[kind] = process
                assert process.stdout is not None and process.stderr is not None
                stdout_thread = threading.Thread(target=read_stdout, args=(process.stdout, kind, key, args.node_id, args.separator, args.vmod, records, counters, counters_lock, args.max_input_line_bytes), daemon=True)
                stderr_thread = threading.Thread(target=read_stderr, args=(process.stderr, diagnostics[kind]), daemon=True)
                stdout_thread.start()
                stderr_thread.start()
                threads.extend([stdout_thread, stderr_thread])

        started = time.monotonic()
        deadline = None if args.duration == 0 else started + args.duration
        next_sample = started + args.interval
        sample_number = 1
        eof_streams: set[str] = set()
        early_exit_streams: set[str] = set()
        try:
            while deadline is None or time.monotonic() < deadline:
                now = time.monotonic()
                for kind, process in processes.items():
                    if process.poll() is not None and kind not in early_exit_streams:
                        early_exit_streams.add(kind)
                        end_reason = f"{kind}_producer_exit"
                if early_exit_streams:
                    break
                if any(diagnostic.loss_markers for name, diagnostic in diagnostics.items() if name != "stats"):
                    end_reason = "vsl_loss_marker"
                    break
                if now >= next_sample:
                    try:
                        stat_captured = capture_stat(args, f"{sample_number:06d}", budget, diagnostics["stats"])
                    except CollectionLimit as error:
                        limit_reason = error.reason
                        end_reason = "limit_reached"
                        break
                    if stat_captured:
                        counters["vsc_samples"] += 1
                    else:
                        counters["vsc_failures"] += 1
                    sample_number += 1
                    next_sample += args.interval
                    continue
                timeout = min(0.25, next_sample - now, (deadline - now) if deadline is not None else 0.25)
                try:
                    item = records.get(timeout=max(0.0, timeout))
                except queue.Empty:
                    continue
                if isinstance(item, tuple) and item[0] == "eof":
                    eof_streams.add(item[1])
                    early_exit_streams.add(item[1])
                    end_reason = f"{item[1]}_producer_eof"
                    continue
                counters["records_observed"] += 1
                if (counters["records_observed"] - 1) % args.event_sample_rate:
                    counters["sampled_out"] += 1
                    continue
                if counters["records_written"] >= args.max_events:
                    counters["limit_dropped"] += 1
                    limit_reason = "max_events"
                    if args.limit_action == "stop":
                        end_reason = "limit_reached"
                        break
                    continue
                try:
                    writer.write(item)
                except CollectionLimit as error:
                    counters["limit_dropped"] += 1
                    limit_reason = error.reason
                    if args.limit_action == "stop" or error.reason == "min_free_bytes":
                        end_reason = "limit_reached"
                        break
                    continue
                counters["records_written"] += 1
        except KeyboardInterrupt:
            interrupted = True
            end_reason = "interrupted"
        finally:
            process_status: dict[str, dict[str, Any]] = {}
            for kind, process in processes.items():
                process_status[kind] = {"running_at_shutdown": process.poll() is None}
                stop_process(process)
            for thread in threads:
                thread.join(timeout=2)
            for kind, process in processes.items():
                if process.stdout is not None:
                    process.stdout.close()
                if process.stderr is not None:
                    process.stderr.close()
                process_status[kind].update({"exit_code": process.returncode, "ended_early": kind in early_exit_streams, "restarts": 0})
            while not records.empty() and limit_reason is None:
                item = records.get_nowait()
                if isinstance(item, tuple):
                    continue
                if counters["records_written"] >= args.max_events:
                    limit_reason = "max_events"
                    break
                try:
                    writer.write(item)
                except CollectionLimit as error:
                    counters["limit_dropped"] += 1
                    limit_reason = error.reason
                    break
                counters["records_written"] += 1
            writer.close()
            try:
                final_stat_captured = capture_stat(args, "999999-end", budget, diagnostics["stats"])
            except CollectionLimit as error:
                limit_reason = limit_reason or error.reason
                end_reason = "limit_reached"
                final_stat_captured = False
            if final_stat_captured:
                counters["vsc_samples"] += 1
            else:
                counters["vsc_failures"] += 1
            for diagnostic in diagnostics.values():
                diagnostic.close()

        quality_reasons: list[str] = []
        if limit_reason:
            quality_reasons.append(f"limit:{limit_reason}")
        if interrupted:
            quality_reasons.append("interrupted")
        quality_reasons.extend(f"producer_ended_early:{kind}" for kind in sorted(early_exit_streams))
        for name in ("workload_oversized", "workload_rejected", "removals_oversized", "removals_rejected", "queue_dropped", "eof_notifications_dropped", "vsc_failures"):
            if counters[name]:
                quality_reasons.append(f"{name}:{counters[name]}")
        loss_markers = {name: diagnostic.loss_markers for name, diagnostic in diagnostics.items() if diagnostic.loss_markers}
        if loss_markers:
            quality_reasons.append("vsl_loss_marker")
        diagnostic_bytes_dropped = {name: diagnostic.dropped for name, diagnostic in diagnostics.items()}
        if any(diagnostic_bytes_dropped.values()):
            quality_reasons.append("diagnostics_truncated")
        collection_state = "complete" if not quality_reasons else "incomplete"
        elapsed = time.monotonic() - started
        retention_fraction = counters["records_written"] / counters["records_observed"] if counters["records_observed"] else None
        capture_quality = {
            "state": collection_state,
            "usable_as_complete_capture": collection_state == "complete" and args.event_sample_rate == 1,
            "reasons": quality_reasons,
            "coverage": {
                "event_coverage_kind": "all_parsed_events" if args.event_sample_rate == 1 else "systematic_sample",
                "event_sample_rate": args.event_sample_rate,
                "parsed_events_observed": counters["records_observed"],
                "events_retained": counters["records_written"],
                "events_not_retained_by_sampling": counters["sampled_out"],
                "events_dropped": counters["limit_dropped"] + counters["queue_dropped"],
                "retention_fraction_of_parsed": retention_fraction,
                "unobserved_after_stop": "unknown" if collection_state == "incomplete" else 0,
                "vsc_samples": counters["vsc_samples"],
                "vsc_failures": counters["vsc_failures"],
            },
        }
        status = {
            "schema_version": 2,
            "state": collection_state,
            "end_reason": end_reason,
            "elapsed_seconds": elapsed,
            "limit_reason": limit_reason,
            "interrupted": interrupted,
            "counters": counters,
            "coverage": capture_quality["coverage"],
            "unobserved_after_stop": capture_quality["coverage"]["unobserved_after_stop"],
            "quality_reasons": quality_reasons,
            "producers": process_status,
            "vsl_loss_markers": loss_markers,
            "diagnostic_bytes_dropped": diagnostic_bytes_dropped,
            "window": {"planned_duration_seconds": args.duration, "elapsed_seconds": elapsed, "truncated": collection_state != "complete"},
        }
        write_atomic(output / "capture-status.json", (json.dumps(status, indent=2, sort_keys=True) + "\n").encode(), budget, final=True)
        make_summary(output, args.node_id, args.vmod, budget, capture_quality)
        if not args.retain_event_trace:
            for path in (output / "trace").glob("*"):
                path.unlink()
            (output / "trace").rmdir()
        if not args.retain_diagnostics:
            for path in (output / "diagnostics").glob("*"):
                path.unlink()
            (output / "diagnostics").rmdir()
        if collection_state != "complete":
            warning = "INCOMPLETE COLLECTION\n\nsummary.json is marked incomplete. Inspect capture-status.json before using its metrics.\n"
            write_atomic(output / "COLLECTION_INCOMPLETE.txt", warning.encode(), budget, final=True)
        return_code = 130 if interrupted else (3 if collection_state != "complete" else 0)
        manifest.update({
            "state": collection_state,
            "ended_at_bucket": time.strftime("%Y-%m-%d", time.gmtime()),
            "elapsed_seconds": elapsed,
            "end_reason": end_reason,
            "exit_status": return_code,
            "quality_reasons": quality_reasons,
        })
        write_atomic(output / "manifest.json", (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode(), budget, final=True)
        return return_code
    except Exception as error:
        for process in processes.values():
            stop_process(process)
        if writer is not None:
            try:
                writer.close()
            except OSError:
                pass
        for diagnostic in diagnostics.values():
            try:
                diagnostic.close()
            except OSError:
                pass
        if manifest is not None and budget is not None:
            manifest.update({"state": "failed", "ended_at_bucket": time.strftime("%Y-%m-%d", time.gmtime()), "failure": type(error).__name__})
            try:
                write_atomic(output / "manifest.json", (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode(), budget, final=True)
            except (OSError, CollectionLimit):
                pass
        if output.exists():
            try:
                (output / "COLLECTION_FAILED.txt").write_text("Collection failed; inspect diagnostics and rerun.\n", encoding="utf-8")
            except OSError:
                pass
        raise
    finally:
        os.umask(old_umask)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True)
    parser.add_argument("--duration", type=int, default=86400)
    parser.add_argument("--interval", type=int, default=60)
    parser.add_argument("--instance", default="")
    parser.add_argument("--suite", choices=("vinyl", "varnish"), required=True)
    parser.add_argument("--vmod", choices=("xkey", "cachetag"), default="xkey")
    parser.add_argument("--extended-name", required=True)
    parser.add_argument("--node-id", default="local")
    parser.add_argument("--separator", choices=("xkey", "comma", "whitespace"), default="xkey")
    parser.add_argument("--hmac-key-file")
    parser.add_argument("--stat-command", required=True)
    parser.add_argument("--ncsa-command")
    parser.add_argument("--log-command")
    parser.add_argument("--events", action=argparse.BooleanOptionalAction, default=True)
    parser.add_argument("--retain-event-trace", action="store_true")
    parser.add_argument("--retain-diagnostics", action="store_true")
    parser.add_argument("--max-output-bytes", type=int, default=2147483648)
    parser.add_argument("--max-events", type=int, default=10000000)
    parser.add_argument("--min-free-bytes", type=int, default=1073741824)
    parser.add_argument("--segment-bytes", type=int, default=67108864)
    parser.add_argument("--event-sample-rate", type=int, default=1)
    parser.add_argument("--limit-action", choices=("stop", "drop"), default="stop")
    parser.add_argument("--max-input-line-bytes", type=int, default=1048576)
    parser.add_argument("--max-log-bytes", type=int, default=1048576)
    parser.add_argument("--queue-records", type=int, default=8192)
    parser.add_argument("--stat-timeout", type=float, default=30.0)
    return parser


def main() -> int:
    args = build_parser().parse_args()
    for name in ("duration", "interval", "max_output_bytes", "max_events", "min_free_bytes", "segment_bytes", "event_sample_rate", "max_input_line_bytes", "max_log_bytes", "queue_records"):
        value = getattr(args, name)
        minimum = 0 if name in {"duration", "min_free_bytes"} else 1
        if value < minimum:
            raise ValueError(f"--{name.replace('_', '-')} must be at least {minimum}")
    if args.events and (not args.ncsa_command or not args.log_command):
        raise ValueError("event collection requires --ncsa-command and --log-command")
    return collect(args)


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, RuntimeError) as error:
        print(f"xkey_workload_collector: {error}", file=sys.stderr)
        raise SystemExit(2)
