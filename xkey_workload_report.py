#!/usr/bin/env python3
"""Inspect and manage local XKey/Cachetag workload reports. No upload support."""

from __future__ import annotations

import argparse
import gzip
import json
import os
import re
import shutil
import sys
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True

import xkey_workload_collector as collector


def load_json(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"not a JSON object: {path}")
    return value


def collection_path(raw: str) -> Path:
    path = Path(raw)
    if path.is_symlink() or not path.is_dir():
        raise ValueError(f"collection must be a real directory: {path}")
    manifest = path / "manifest.json"
    if manifest.is_symlink() or not manifest.is_file():
        raise ValueError(f"missing collection manifest: {manifest}")
    return path


def directory_size(path: Path) -> tuple[int, int]:
    files = [entry for entry in path.rglob("*") if entry.is_file() and not entry.is_symlink()]
    return len(files), sum(entry.stat().st_size for entry in files)


def normalized_counter_allowlist(vmod: str) -> set[str]:
    names = {"main." + name.removeprefix("MAIN.") for name in collector.MAIN_COUNTERS}
    names.update("storage." + name for name in collector.STORAGE_COUNTERS)
    names.update(("xkey." if vmod == "xkey" else "cachetag.") + name for name in (collector.XKEY_COUNTERS if vmod == "xkey" else collector.CACHETAG_COUNTERS))
    return names


def privacy_findings(path: Path, manifest: dict[str, Any], summary: dict[str, Any]) -> list[str]:
    findings: list[str] = []
    if (path / "trace").exists():
        findings.append("diagnostic_event_trace_present")
    if (path / "diagnostics").exists():
        findings.append("tool_diagnostics_present")
    serialized = json.dumps({"manifest": manifest, "summary": summary})
    if re.search(r'"(?:node_id|vsl_vxid|at|started_at|ended_at|[^" ]*_hmac)"', serialized):
        findings.append("identifier_or_exact_time_field_present")
    allowed = normalized_counter_allowlist(str(manifest.get("vmod", summary.get("vmod", "xkey"))))
    samples = path / "samples"
    if samples.is_dir():
        for sample in samples.glob("*.json.gz"):
            try:
                with gzip.open(sample, "rt", encoding="utf-8") as stream:
                    value = json.load(stream)
                names = set(value.get("counters", {})) if isinstance(value, dict) and isinstance(value.get("counters"), dict) else set()
                if not isinstance(value, dict) or not isinstance(value.get("counters"), dict) or not names.issubset(allowed):
                    findings.append("non_allowlisted_vsc_sample_present")
                    break
            except (OSError, json.JSONDecodeError, TypeError):
                findings.append("invalid_vsc_sample_present")
                break
    return findings


def command_dry_run(args: argparse.Namespace) -> int:
    normalized = normalized_counter_allowlist(args.vmod)
    plan = {
        "action": "dry_run_only",
        "starts_collection_processes": False,
        "writes_files": False,
        "network_or_upload": False,
        "vmod": args.vmod,
        "suite": args.suite,
        "events": args.events,
        "duration_seconds": args.duration,
        "interval_seconds": args.interval,
        "limits": {"max_output_bytes": args.max_output_bytes, "max_events": args.max_events, "min_free_bytes": args.min_free_bytes},
        "routine_artifacts": ["summary.json", "manifest.json", "capture-status.json", "README.txt", "samples/*.json.gz"],
        "diagnostic_artifacts": {"event_trace": args.retain_event_trace, "tool_stderr": args.retain_diagnostics},
        "correlation_key": "operator_supplied" if args.hmac_key_file else "ephemeral_single_run",
        "allowlisted_counter_names": sorted(normalized),
        "aggregate_metric_groups": ["fill_or_registration_shape", "tag_length_x_reuse", "set_size_x_reuse", "tag_and_set_churn", "purge_shape_and_recurrence", "purge_to_next_observation", "observed_removals", "coarse_relative_hourly_shape"],
        "never_in_routine_report": ["raw_or_pseudonymous_tags", "urls_or_cache_keys", "object_ids", "vxids", "exact_timestamps", "top_tag_ids", "arbitrary_vsc_labels", "request_headers"],
    }
    print(json.dumps(plan, indent=2, sort_keys=True))
    return 0


def command_inspect(args: argparse.Namespace) -> int:
    path = collection_path(args.collection)
    manifest = load_json(path / "manifest.json")
    status = load_json(path / "capture-status.json") if (path / "capture-status.json").is_file() else {}
    summary = load_json(path / "summary.json") if (path / "summary.json").is_file() else {}
    file_count, size = directory_size(path)
    findings = privacy_findings(path, manifest, summary)
    result = {
        "path": str(path),
        "state": manifest.get("state", status.get("state", "unknown")),
        "vmod": manifest.get("vmod", summary.get("vmod", "unknown")),
        "file_count": file_count,
        "bytes": size,
        "capture_quality": summary.get("capture_quality", {}),
        "privacy_findings": findings,
        "safe_to_share_as_routine_aggregate": not findings and manifest.get("state") == "complete",
    }
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["state"] == "complete" else 3


def metric_value(metric: Any) -> Any:
    return metric.get("value") if isinstance(metric, dict) and "value" in metric else None


def command_summarize(args: argparse.Namespace) -> int:
    path = collection_path(args.collection)
    manifest = load_json(path / "manifest.json")
    summary = load_json(path / "summary.json")
    vmod = summary.get("vmod", manifest.get("vmod", "xkey"))
    shape = summary.get("captured_fill_stream" if vmod == "xkey" else "cachetag_registration_attempts", {}).get("metrics", {})
    count_name = "fills" if vmod == "xkey" else "attempts"
    interning = summary.get("interning_measurements", {})
    purges = summary.get("purges", {}).get("metrics", {})
    commits = summary.get("cachetag_observable_committed_fills", {}).get("metrics", {})
    result = {
        "state": manifest.get("state", "unknown"),
        "vmod": vmod,
        count_name: metric_value(shape.get(count_name)),
        "tags_per_fill_or_attempt": metric_value(shape.get("tags_per_fill_after_dedupe")),
        "tag_reference_to_distinct_byte_ratio": metric_value(interning.get("tag_string_bytes", {}).get("reference_to_distinct_ratio")),
        "exact_set_edge_ratio": metric_value(interning.get("object_tag_edges", {}).get("reference_to_distinct_set_edge_ratio")),
        "purge_requests": metric_value(purges.get("requests")),
        "cachetag_committed_fills": metric_value(commits.get("committed_fills")),
        "capture_quality": summary.get("capture_quality", {}),
    }
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["state"] == "complete" else 3


PRIVATE_KEYS = {"node_id", "vsl_vxid", "vxid", "at", "timestamp", "started_at", "ended_at", "top_20_tag_fanout"}


def redact_value(value: Any) -> Any:
    if isinstance(value, dict):
        return {key: redact_value(item) for key, item in value.items() if key not in PRIVATE_KEYS and not key.endswith("_hmac")}
    if isinstance(value, list):
        return [redact_value(item) for item in value]
    return value


def safe_sample(raw: bytes, vmod: str) -> bytes:
    source = json.loads(raw)
    if isinstance(source, dict) and isinstance(source.get("counters"), dict):
        allowed = normalized_counter_allowlist(vmod)
        counters: dict[str, dict[str, float | int]] = {}
        for name, entry in source["counters"].items():
            value = entry.get("value") if isinstance(entry, dict) else None
            if str(name) in allowed and isinstance(value, (int, float)) and not isinstance(value, bool):
                counters[str(name)] = {"value": value}
        omitted = source.get("omitted_counter_count", 0)
        result = {"schema_version": 1, "allowlist_version": 1, "counters": counters, "omitted_counter_count": omitted if isinstance(omitted, int) and not isinstance(omitted, bool) else 0}
        return (json.dumps(result, sort_keys=True, separators=(",", ":")) + "\n").encode()
    return collector.sanitize_vsc_snapshot(raw, vmod)


def write_private(path: Path, data: bytes) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    path.write_bytes(data)
    path.chmod(0o600)


def command_redact(args: argparse.Namespace) -> int:
    source = collection_path(args.collection)
    destination = Path(args.output)
    if destination.exists() or destination.is_symlink():
        raise ValueError(f"redacted output already exists: {destination}")
    temporary = destination.with_name("." + destination.name + ".part")
    if temporary.exists() or temporary.is_symlink():
        raise ValueError(f"redaction staging path already exists: {temporary}")
    temporary.mkdir(mode=0o700, parents=False)
    try:
        manifest = redact_value(load_json(source / "manifest.json"))
        manifest["diagnostic_artifacts"] = {"event_trace": False, "tool_stderr": False}
        manifest["redacted_aggregate_copy"] = True
        vmod = str(manifest.get("vmod", "xkey"))
        write_private(temporary / "manifest.json", (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode())
        for name in ("summary.json", "capture-status.json"):
            if (source / name).is_symlink():
                raise ValueError(f"refusing symbolic-link artifact: {source / name}")
            if (source / name).is_file():
                value = redact_value(load_json(source / name))
                write_private(temporary / name, (json.dumps(value, indent=2, sort_keys=True) + "\n").encode())
        samples = source / "samples"
        if samples.is_symlink():
            raise ValueError(f"refusing symbolic-link sample directory: {samples}")
        if samples.is_dir():
            for path in sorted(samples.glob("*.json.gz")):
                if path.is_symlink():
                    raise ValueError(f"refusing symbolic-link sample: {path}")
                with gzip.open(path, "rb") as stream:
                    sanitized = safe_sample(stream.read(), vmod)
                write_private(temporary / "samples" / path.name, gzip.compress(sanitized))
        for name in ("COLLECTION_INCOMPLETE.txt", "COLLECTION_FAILED.txt"):
            if (source / name).is_symlink():
                raise ValueError(f"refusing symbolic-link artifact: {source / name}")
            if (source / name).is_file():
                write_private(temporary / name, (source / name).read_bytes())
        write_private(temporary / "README.txt", b"Redacted aggregate workload report. Diagnostic traces, stderr, exact timestamps, identifiers, and non-allowlisted counters were excluded. No upload was performed.\n")
        os.replace(temporary, destination)
    except Exception:
        shutil.rmtree(temporary, ignore_errors=True)
        raise
    print(json.dumps({"source": str(source), "output": str(destination), "network_or_upload": False}, indent=2, sort_keys=True))
    return 0


def command_delete(args: argparse.Namespace) -> int:
    path = collection_path(args.collection)
    expected = "delete:" + path.name
    if args.confirm != expected:
        raise ValueError(f"refusing deletion; pass --confirm {expected}")
    if path.resolve() in {Path("/"), Path.home().resolve(), Path.cwd().resolve()}:
        raise ValueError("refusing broad directory deletion")
    shutil.rmtree(path)
    print(json.dumps({"deleted": str(path), "recoverable": False}, indent=2, sort_keys=True))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    dry = commands.add_parser("dry-run", help="show the collection and privacy plan without starting anything")
    dry.add_argument("--vmod", choices=("xkey", "cachetag"), default="xkey")
    dry.add_argument("--suite", choices=("auto", "vinyl", "varnish"), default="auto")
    dry.add_argument("--duration", type=int, default=86400)
    dry.add_argument("--interval", type=int, default=60)
    dry.add_argument("--max-output-bytes", type=int, default=2147483648)
    dry.add_argument("--max-events", type=int, default=10000000)
    dry.add_argument("--min-free-bytes", type=int, default=1073741824)
    dry.add_argument("--events", action=argparse.BooleanOptionalAction, default=True)
    dry.add_argument("--retain-event-trace", action="store_true")
    dry.add_argument("--retain-diagnostics", action="store_true")
    dry.add_argument("--hmac-key-file")
    dry.set_defaults(function=command_dry_run)
    for name, function in (("inspect", command_inspect), ("summarize", command_summarize)):
        command = commands.add_parser(name)
        command.add_argument("collection")
        command.set_defaults(function=function)
    redact = commands.add_parser("redact")
    redact.add_argument("collection")
    redact.add_argument("--output", required=True)
    redact.set_defaults(function=command_redact)
    delete = commands.add_parser("delete")
    delete.add_argument("collection")
    delete.add_argument("--confirm", required=True)
    delete.set_defaults(function=command_delete)
    return parser


def main() -> int:
    args = build_parser().parse_args()
    old_umask = os.umask(0o077)
    try:
        return args.function(args)
    finally:
        os.umask(old_umask)


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, json.JSONDecodeError) as error:
        print(f"xkey_workload_report: {error}", file=sys.stderr)
        raise SystemExit(2)
