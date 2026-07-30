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


def tag_length_bucket(length: int) -> str:
    for maximum in (8, 16, 32, 64, 128, 256, 512):
        if length <= maximum:
            minimum = 1 if maximum == 8 else maximum // 2 + 1
            return f"{minimum}-{maximum}"
    return "513+"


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
    stream_tag_references: Counter[str] = Counter()
    stream_tag_lengths: dict[str, int] = {}
    stream_set_references: Counter[str] = Counter()
    stream_set_sizes: dict[str, int] = {}
    new_tag_observations = 0
    returning_tag_references = 0
    new_set_observations = 0
    returning_set_references = 0
    purge_tag_references: Counter[str] = Counter()
    pending_purge: dict[str, float] = {}
    purge_to_next_insert: list[float] = []
    purge_tag_occurrences_with_time = 0
    purges_superseded_before_regeneration = 0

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
            key_ids = record.get("key_id_hmac", [])
            key_lengths = record.get("key_lengths_bytes", [])
            for index, key_id in enumerate(key_ids):
                if stream_tag_references[key_id]:
                    returning_tag_references += 1
                else:
                    new_tag_observations += 1
                stream_tag_references[key_id] += 1
                if index < len(key_lengths):
                    stream_tag_lengths.setdefault(key_id, int(key_lengths[index]))
                if stamp is not None and key_id in pending_purge and stamp >= pending_purge[key_id]:
                    purge_to_next_insert.append(stamp - pending_purge.pop(key_id))
            set_id = record.get("set_id_hmac", "")
            if set_id:
                if stream_set_references[set_id]:
                    returning_set_references += 1
                else:
                    new_set_observations += 1
                stream_set_references[set_id] += 1
                stream_set_sizes.setdefault(set_id, len(key_ids))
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
            purge_stamp = seconds(record.get("at"))
            for key_id in record.get("key_id_hmac", []):
                purge_tag_references[key_id] += 1
                if purge_stamp is not None:
                    purge_tag_occurrences_with_time += 1
                    if key_id in pending_purge:
                        purges_superseded_before_regeneration += 1
                    pending_purge[key_id] = purge_stamp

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
    length_reuse: dict[str, dict[str, Any]] = {}
    for key_id, references in stream_tag_references.items():
        bucket = tag_length_bucket(stream_tag_lengths.get(key_id, 0))
        entry = length_reuse.setdefault(bucket, {"tag_length_bucket_bytes": bucket, "distinct_tags": 0, "object_tag_references": 0, "singleton_tags": 0})
        entry["distinct_tags"] += 1
        entry["object_tag_references"] += references
        entry["singleton_tags"] += int(references == 1)
    for entry in length_reuse.values():
        entry["mean_references_per_distinct_tag"] = entry["object_tag_references"] / entry["distinct_tags"]

    set_size_reuse: dict[int, dict[str, Any]] = {}
    for set_id, references in stream_set_references.items():
        size = stream_set_sizes[set_id]
        entry = set_size_reuse.setdefault(size, {"tags_per_set": size, "distinct_sets": 0, "object_references": 0, "reused_sets": 0})
        entry["distinct_sets"] += 1
        entry["object_references"] += references
        entry["reused_sets"] += int(references > 1)
    for entry in set_size_reuse.values():
        entry["mean_references_per_distinct_set"] = entry["object_references"] / entry["distinct_sets"]

    referenced_tag_bytes = sum(stream_tag_lengths.get(key_id, 0) * references for key_id, references in stream_tag_references.items())
    distinct_tag_bytes = sum(stream_tag_lengths.values())
    object_tag_pairs = sum(stream_tag_references.values())
    distinct_set_tag_pairs = sum(stream_set_sizes.values())
    distinct_stream_tags = len(stream_tag_references)
    distinct_stream_sets = len(stream_set_references)
    recurring_purge_tags = sum(1 for references in purge_tag_references.values() if references > 1)
    rotating_purge_tags = sum(1 for references in purge_tag_references.values() if references == 1)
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
        "interning_measurements": {
            "scope": "Captured insert and purge stream; these are observed reference economics, not simultaneous live-cache memory.",
            "tag_length_by_observed_reuse": sorted(length_reuse.values(), key=lambda entry: int(entry["tag_length_bucket_bytes"].split("-")[0].rstrip("+"))),
            "set_size_by_exact_set_reuse": sorted(set_size_reuse.values(), key=lambda entry: entry["tags_per_set"]),
            "tag_string_bytes": {
                "across_object_tag_references": referenced_tag_bytes,
                "across_distinct_observed_tags": distinct_tag_bytes,
                "difference_if_distinct_tags_shared": referenced_tag_bytes - distinct_tag_bytes,
                "reference_to_distinct_ratio": referenced_tag_bytes / distinct_tag_bytes if distinct_tag_bytes else None,
            },
            "object_tag_edges": {
                "object_tag_pairs_across_inserts": object_tag_pairs,
                "distinct_set_tag_pairs": distinct_set_tag_pairs,
                "difference_if_exact_sets_shared": object_tag_pairs - distinct_set_tag_pairs,
                "reference_to_distinct_set_edge_ratio": object_tag_pairs / distinct_set_tag_pairs if distinct_set_tag_pairs else None,
            },
            "churn": {
                "tags": {
                    "new_distinct_observations": new_tag_observations,
                    "returning_references": returning_tag_references,
                    "new_fraction_of_references": new_tag_observations / object_tag_pairs if object_tag_pairs else None,
                    "singleton_distinct_tags": sum(1 for references in stream_tag_references.values() if references == 1),
                    "singleton_fraction_of_distinct_tags": sum(1 for references in stream_tag_references.values() if references == 1) / distinct_stream_tags if distinct_stream_tags else None,
                },
                "sets": {
                    "new_distinct_observations": new_set_observations,
                    "returning_references": returning_set_references,
                    "new_fraction_of_references": new_set_observations / sum(stream_set_references.values()) if stream_set_references else None,
                    "singleton_distinct_sets": sum(1 for references in stream_set_references.values() if references == 1),
                    "singleton_fraction_of_distinct_sets": sum(1 for references in stream_set_references.values() if references == 1) / distinct_stream_sets if distinct_stream_sets else None,
                },
            },
            "purge_tag_rotation": {
                "distinct_purge_tags": len(purge_tag_references),
                "recurring_distinct_tags": recurring_purge_tags,
                "rotating_single_use_distinct_tags": rotating_purge_tags,
                "recurring_tag_references": sum(references for references in purge_tag_references.values() if references > 1),
                "single_use_tag_references": rotating_purge_tags,
            },
            "purge_to_next_insert_seconds": {
                "eligible_purge_tag_occurrences": purge_tag_occurrences_with_time,
                "observed_next_inserts": len(purge_to_next_insert),
                "superseded_by_later_purge": purges_superseded_before_regeneration,
                "pending_without_later_insert_at_end": len(pending_purge),
                "distribution": distribution(purge_to_next_insert),
            },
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

