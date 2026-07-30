#!/usr/bin/env python3
"""Convert the restricted XKey workload VSL streams into a shareable HMAC trace."""

from __future__ import annotations

import argparse
import gzip
import hashlib
import hmac
import json
import re
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Any, Iterable


def load_key(path: str) -> bytes:
    key = Path(path).read_bytes().strip()
    if not key:
        raise ValueError("HMAC key file is empty")
    return key


def opaque(key: bytes, kind: str, value: str) -> str:
    data = (kind + "\0" + value).encode("utf-8", "surrogatepass")
    return hmac.new(key, data, hashlib.sha256).hexdigest()


def append_record(path: Path, record: dict[str, Any]) -> None:
    with path.open("a", encoding="utf-8") as stream:
        stream.write(json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n")
        stream.flush()


def split_tags(value: str, separator: str) -> list[str]:
    pattern = r"[,\s]+" if separator == "xkey" else r","
    return [item.strip() for item in re.split(pattern, value) if item.strip()]


def scalar(value: str) -> float | None:
    if value in {"", "-"}:
        return None
    found = re.match(r"^-?(?:\d+(?:\.\d*)?|\.\d+)", value)
    return float(found.group(0)) if found else None


def parse_event_source(raw: str, key: bytes, node_id: str, separator: str) -> dict[str, Any] | None:
    try:
        source = json.loads(raw)
    except json.JSONDecodeError:
        return None
    payload = str(source.get("event", ""))
    event, _, body = payload.partition(" ")
    common = {
        "at": source.get("timestamp") or str(time.time()),
        "node_id": node_id,
        "side": source.get("side", "-"),
        "vsl_vxid": str(source.get("vxid", "-")),
    }
    if event == "insert":
        fields = body.split(" ", 5)
        if len(fields) != 6:
            return None
        xid, ttl, grace, keep, object_bytes, tag_header = fields
        input_tags = split_tags(tag_header, separator)
        if not input_tags:
            return None
        unique_tags = list(dict.fromkeys(input_tags))
        tag_ids = [opaque(key, "tag", tag) for tag in unique_tags]
        return {
            **common,
            "event": "insert",
            "object_id_hmac": opaque(key, "object", xid),
            "object_bytes": scalar(object_bytes),
            "ttl_seconds": scalar(ttl),
            "grace_seconds": scalar(grace),
            "keep_seconds": scalar(keep),
            "key_id_hmac": tag_ids,
            "key_lengths_bytes": [len(tag.encode("utf-8", "surrogatepass")) for tag in unique_tags],
            "key_count_input": len(input_tags),
            "key_count_unique": len(unique_tags),
            "set_id_hmac": opaque(key, "set", "\0".join(sorted(tag_ids))),
        }
    if event == "purge":
        fields = body.split(" ", 3)
        if len(fields) != 4:
            return None
        xid, mode, matched, tag_header = fields
        input_tags = split_tags(tag_header, separator)
        unique_tags = list(dict.fromkeys(input_tags))
        return {
            **common,
            "event": "purge",
            "purge_id_hmac": opaque(key, "purge", xid),
            "mode": mode if mode in {"hard", "soft"} else "unknown",
            "matched_objects": scalar(matched),
            "key_id_hmac": [opaque(key, "tag", tag) for tag in unique_tags],
            "key_lengths_bytes": [len(tag.encode("utf-8", "surrogatepass")) for tag in unique_tags],
            "key_count_input": len(input_tags),
            "key_count_unique": len(unique_tags),
        }
    return None


def parse_removal_source(line: str, key: bytes, node_id: str) -> dict[str, Any] | None:
    patterns = (
        (r"EXP_Removed x=(\d+)", "removed"),
        (r"EXP_Expired x=(\d+)", "expiry"),
        (r"LRU xid=(\d+)", "lru"),
        (r"VBF_Superseded x=(\d+)", "replacement"),
    )
    for expression, reason in patterns:
        found = re.search(expression, line)
        if found:
            return {
                "at": str(time.time()),
                "event": "remove",
                "node_id": node_id,
                "object_id_hmac": opaque(key, "object", found.group(1)),
                "reason": reason,
            }
    return None


def event_trace(args: argparse.Namespace) -> int:
    key = load_key(args.hmac_key_file)
    output = Path(args.output)
    for raw in sys.stdin:
        record = parse_event_source(raw, key, args.node_id, args.separator)
        if record is None:
            continue
        append_record(output, record)
    return 0


def remove_trace(args: argparse.Namespace) -> int:
    key = load_key(args.hmac_key_file)
    output = Path(args.output)
    for line in sys.stdin:
        record = parse_removal_source(line, key, args.node_id)
        if record is not None:
            append_record(output, record)
    return 0


def quantile(values: Iterable[float], fraction: float) -> float | None:
    ordered = sorted(values)
    if not ordered:
        return None
    return ordered[int((len(ordered) - 1) * fraction)]


def distribution(values: Iterable[float]) -> dict[str, float | int | None]:
    data = list(values)
    if not data:
        return {"count": 0, "min": None, "mean": None, "p50": None, "p90": None, "p99": None, "p999": None, "max": None}
    return {
        "count": len(data), "min": min(data), "mean": sum(data) / len(data),
        "p50": quantile(data, .50), "p90": quantile(data, .90),
        "p99": quantile(data, .99), "p999": quantile(data, .999), "max": max(data),
    }


def seconds(value: Any) -> float | None:
    try:
        stamp = float(value)
    except (TypeError, ValueError):
        return None
    if stamp > 1e13:
        return stamp / 1e6
    if stamp > 1e10:
        return stamp / 1e3
    return stamp


def summary(args: argparse.Namespace) -> int:
    objects: dict[str, dict[str, Any]] = {}
    inserted_at: dict[str, float] = {}
    events: Counter[str] = Counter()
    removals: Counter[str] = Counter()
    purge_modes: Counter[str] = Counter()
    lengths: list[float] = []
    object_bytes: list[float] = []
    ttl: list[float] = []
    grace: list[float] = []
    keep: list[float] = []
    input_counts: list[float] = []
    unique_counts: list[float] = []
    purge_counts: list[float] = []
    matched: list[float] = []
    lifetimes: list[float] = []
    duplicate_tokens = 0

    trace = Path(args.trace)
    paths = sorted(trace.glob("events-*.jsonl.gz")) if trace.is_dir() else [trace]
    def trace_lines() -> Iterable[str]:
        for path in paths:
            if not path.exists():
                continue
            opener = gzip.open if path.suffix == ".gz" else open
            with opener(path, "rt", encoding="utf-8") as stream:
                yield from stream
    for raw in trace_lines():
        try:
            record = json.loads(raw)
        except json.JSONDecodeError:
            continue
        event = str(record.get("event", "unknown"))
        events[event] += 1
        if event == "insert":
            object_id = record["object_id_hmac"]
            objects[object_id] = record
            stamp = seconds(record.get("at"))
            if stamp is not None:
                inserted_at[object_id] = stamp
            lengths.extend(record.get("key_lengths_bytes", []))
            input_counts.append(record.get("key_count_input", 0))
            unique_counts.append(record.get("key_count_unique", 0))
            duplicate_tokens += record.get("key_count_input", 0) - record.get("key_count_unique", 0)
            for source, target in (("object_bytes", object_bytes), ("ttl_seconds", ttl), ("grace_seconds", grace), ("keep_seconds", keep)):
                if record.get(source) is not None:
                    target.append(record[source])
        elif event == "remove":
            object_id = record.get("object_id_hmac")
            removals[str(record.get("reason", "unknown"))] += 1
            removal_time = seconds(record.get("at"))
            if object_id in inserted_at and removal_time is not None:
                lifetimes.append(removal_time - inserted_at[object_id])
            objects.pop(object_id, None)
        elif event == "purge":
            purge_modes[str(record.get("mode", "unknown"))] += 1
            purge_counts.append(record.get("key_count_unique", 0))
            if record.get("matched_objects") is not None:
                matched.append(record["matched_objects"])

    fanout: Counter[str] = Counter()
    sets: dict[str, list[str]] = {}
    set_refs: Counter[str] = Counter()
    for record in objects.values():
        key_ids = record.get("key_id_hmac", [])
        fanout.update(key_ids)
        set_id = record.get("set_id_hmac", "")
        set_refs[set_id] += 1
        sets.setdefault(set_id, key_ids)

    fanout_values = list(fanout.values())
    result = {
        "schema_version": 1,
        "node_id": args.node_id,
        "scope": {
            "description": "Observed fill/event cohort only, not a complete live-cache inventory.",
            "limitations": [
                "Objects present before collection are invisible.",
                "XKey ExpKill rearm records can omit object XIDs, so per-object hard-purge removals are incomplete.",
                "Use samples/*.json for full VSC counter time series.",
            ],
        },
        "events": dict(events),
        "observed_live_cohort": {
            "objects": len(objects), "unique_keys": len(fanout), "pairs": sum(fanout_values),
            "tags_per_object": distribution(unique_counts),
            "objects_per_tag": distribution(fanout_values),
            "singleton_tag_count": sum(1 for value in fanout_values if value == 1),
            "top_20_tag_fanout": [{"key_id_hmac": tag, "objects": count} for tag, count in fanout.most_common(20)],
        },
        "set_reuse": {
            "distinct_sets": len(sets),
            "objects_with_shared_set": sum(count for count in set_refs.values() if count > 1),
            "pairs_if_sets_interned": sum(len(keys) for keys in sets.values()),
        },
        "input_quality": {
            "tag_lengths_bytes": distribution(lengths),
            "tags_per_insert_before_dedupe": distribution(input_counts),
            "tags_per_insert_after_dedupe": distribution(unique_counts),
            "duplicate_tag_tokens": duplicate_tokens,
        },
        "object_lifetime_inputs": {
            "object_bytes": distribution(object_bytes), "ttl_seconds": distribution(ttl),
            "grace_seconds": distribution(grace), "keep_seconds": distribution(keep),
        },
        "purges": {
            "by_mode": dict(purge_modes), "keys_per_request": distribution(purge_counts),
            "matched_objects": distribution(matched),
        },
        "removals": {"by_reason": dict(removals), "observed_edge_lifetime_seconds": distribution(lifetimes)},
    }
    Path(args.output).write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for name, function in (("events", event_trace), ("removals", remove_trace)):
        command = commands.add_parser(name)
        command.add_argument("--hmac-key-file", required=True)
        command.add_argument("--output", required=True)
        command.add_argument("--node-id", required=True)
        if name == "events":
            command.add_argument("--separator", choices=("xkey", "comma"), default="xkey")
        command.set_defaults(function=function)
    command = commands.add_parser("summary")
    command.add_argument("--trace", required=True)
    command.add_argument("--output", required=True)
    command.add_argument("--node-id", required=True)
    command.set_defaults(function=summary)
    return parser


if __name__ == "__main__":
    try:
        arguments = build_parser().parse_args()
        raise SystemExit(arguments.function(arguments))
    except (OSError, ValueError) as error:
        print("xkey_workload_trace: " + str(error), file=sys.stderr)
        raise SystemExit(2)


