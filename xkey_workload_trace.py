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


def derived_metric(value: Any, scope: str, included_records: int, *limitations: str) -> dict[str, Any]:
    return {
        "value": value,
        "coverage": {"scope": scope, "included_records": included_records, "population_fraction": None},
        "confidence": {"classification": "exact_for_included_records", "statistical_confidence_interval": None},
        "error": {"known_numeric_error_bound_for_included_records": 0, "population_error_bound": None, "limitations": list(limitations)},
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
    removals_of_captured_inserts = 0
    unmatched_removals = 0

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
            insertion_time = inserted_at.pop(object_id, None)
            if object_id in objects:
                removals_of_captured_inserts += 1
            else:
                unmatched_removals += 1
            if insertion_time is not None and removal_time is not None:
                lifetimes.append(removal_time - insertion_time)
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
    insert_count = events["insert"]
    purge_count = events["purge"]
    removal_count = events["remove"]
    residual_tag_counts = [record.get("key_count_unique", 0) for record in objects.values()]
    fill_scope = "captured insert records"
    purge_scope = "captured purge records"
    removal_scope = "captured identifiable removal records"
    residual_scope = "captured inserts not followed by an identifiable captured removal"
    stream_scope = "captured insert and purge stream"
    result = {
        "schema_version": 2,
        "node_id": args.node_id,
        "scope": {
            "description": "Captured event-stream cohorts are reported separately. No cohort is a complete live-cache inventory.",
            "limitations": [
                "Objects present before collection are invisible.",
                "XKey ExpKill rearm records can omit object XIDs, so per-object hard-purge removals are incomplete.",
                "Population coverage and population-level error are unknown even when a metric is exact for its included records.",
                "Use samples/*.json.gz for VSC counter time series.",
            ],
        },
        "event_counts": derived_metric(dict(events), "all parsed trace records", sum(events.values()), "Counts exclude events not emitted, sampled out, dropped, or outside the collection window."),
        "captured_fill_stream": {
            "description": "All captured insert observations, including objects later removed.",
            "metrics": {
                "fills": derived_metric(insert_count, fill_scope, insert_count),
                "tag_lengths_bytes": derived_metric(distribution(lengths), fill_scope, len(lengths), "Tag lengths are included only when present in the event record."),
                "tags_per_fill_before_dedupe": derived_metric(distribution(input_counts), fill_scope, len(input_counts)),
                "tags_per_fill_after_dedupe": derived_metric(distribution(unique_counts), fill_scope, len(unique_counts)),
                "duplicate_tag_tokens": derived_metric(duplicate_tokens, fill_scope, insert_count),
                "object_bytes": derived_metric(distribution(object_bytes), fill_scope, len(object_bytes), "Object size is included only when the logged value is numeric."),
                "ttl_seconds": derived_metric(distribution(ttl), fill_scope, len(ttl), "TTL is included only when the logged value is numeric."),
                "grace_seconds": derived_metric(distribution(grace), fill_scope, len(grace), "Grace is included only when the logged value is numeric."),
                "keep_seconds": derived_metric(distribution(keep), fill_scope, len(keep), "Keep is included only when the logged value is numeric."),
            },
        },
        "observed_removals": {
            "description": "Identifiable removal records captured during the window; some cache removals cannot be linked to an object ID.",
            "metrics": {
                "removals": derived_metric(removal_count, removal_scope, removal_count, "Hard-purge rearm records may not identify every removed object."),
                "by_reason": derived_metric(dict(removals), removal_scope, removal_count, "Hard-purge rearm records may not identify every removed object."),
                "matched_to_captured_insert": derived_metric(removals_of_captured_inserts, removal_scope, removal_count, "Objects inserted before the collection window cannot be matched."),
                "not_matched_to_captured_insert": derived_metric(unmatched_removals, removal_scope, removal_count),
                "insert_to_removal_seconds": derived_metric(distribution(lifetimes), "removals matched to a captured insert", len(lifetimes), "This is a left-truncated observable edge lifetime, not the cache lifetime distribution."),
            },
        },
        "unremoved_captured_inserts_at_end": {
            "description": "Latest captured inserts without a later identifiable captured removal. This is not a live-cache inventory.",
            "metrics": {
                "objects": derived_metric(len(objects), residual_scope, len(objects), "Objects present before capture are absent and unidentified removals may remain."),
                "unique_tags": derived_metric(len(fanout), residual_scope, len(objects), "Objects present before capture are absent and unidentified removals may remain."),
                "object_tag_pairs": derived_metric(sum(fanout_values), residual_scope, len(objects), "Objects present before capture are absent and unidentified removals may remain."),
                "tags_per_object": derived_metric(distribution(residual_tag_counts), residual_scope, len(residual_tag_counts)),
                "objects_per_tag": derived_metric(distribution(fanout_values), residual_scope, len(fanout_values)),
                "singleton_tag_count": derived_metric(sum(1 for value in fanout_values if value == 1), residual_scope, len(fanout_values)),
                "top_20_tag_fanout": derived_metric([{"key_id_hmac": tag, "objects": count} for tag, count in fanout.most_common(20)], residual_scope, len(fanout_values)),
                "distinct_exact_tag_sets": derived_metric(len(sets), residual_scope, len(objects)),
                "objects_with_shared_exact_set": derived_metric(sum(count for count in set_refs.values() if count > 1), residual_scope, len(objects)),
                "set_tag_pairs_if_exact_sets_shared": derived_metric(sum(len(keys) for keys in sets.values()), residual_scope, len(sets)),
            },
        },
        "true_live_inventory": {
            "availability": "unavailable",
            "reason": "The external log stream cannot enumerate objects and object↔tag edges that existed before collection, and not every removal is identifiable.",
        },
        "interning_measurements": {
            "scope": "Captured insert and purge stream; these are observed reference economics, not simultaneous live-cache memory.",
            "tag_length_by_observed_reuse": derived_metric(sorted(length_reuse.values(), key=lambda entry: int(entry["tag_length_bucket_bytes"].split("-")[0].rstrip("+"))), fill_scope, distinct_stream_tags),
            "set_size_by_exact_set_reuse": derived_metric(sorted(set_size_reuse.values(), key=lambda entry: entry["tags_per_set"]), fill_scope, distinct_stream_sets),
            "tag_string_bytes": {
                "across_object_tag_references": derived_metric(referenced_tag_bytes, fill_scope, object_tag_pairs, "Counts string payload bytes only, not allocator or index overhead."),
                "across_distinct_observed_tags": derived_metric(distinct_tag_bytes, fill_scope, distinct_stream_tags, "Counts string payload bytes only, not allocator or index overhead."),
                "difference_if_distinct_tags_shared": derived_metric(referenced_tag_bytes - distinct_tag_bytes, fill_scope, object_tag_pairs, "This captured-stream comparison is not a simultaneous live-memory saving."),
                "reference_to_distinct_ratio": derived_metric(referenced_tag_bytes / distinct_tag_bytes if distinct_tag_bytes else None, fill_scope, object_tag_pairs, "This captured-stream ratio is not a simultaneous live-memory ratio."),
            },
            "object_tag_edges": {
                "object_tag_pairs_across_inserts": derived_metric(object_tag_pairs, fill_scope, insert_count),
                "distinct_set_tag_pairs": derived_metric(distinct_set_tag_pairs, fill_scope, distinct_stream_sets),
                "difference_if_exact_sets_shared": derived_metric(object_tag_pairs - distinct_set_tag_pairs, fill_scope, insert_count, "This captured-stream comparison is not a simultaneous live-memory saving."),
                "reference_to_distinct_set_edge_ratio": derived_metric(object_tag_pairs / distinct_set_tag_pairs if distinct_set_tag_pairs else None, fill_scope, insert_count, "This captured-stream ratio is not a simultaneous live-memory ratio."),
            },
            "churn": {
                "tags": {
                    "new_distinct_observations": derived_metric(new_tag_observations, fill_scope, object_tag_pairs),
                    "returning_references": derived_metric(returning_tag_references, fill_scope, object_tag_pairs),
                    "new_fraction_of_references": derived_metric(new_tag_observations / object_tag_pairs if object_tag_pairs else None, fill_scope, object_tag_pairs),
                    "singleton_distinct_tags": derived_metric(sum(1 for references in stream_tag_references.values() if references == 1), fill_scope, distinct_stream_tags),
                    "singleton_fraction_of_distinct_tags": derived_metric(sum(1 for references in stream_tag_references.values() if references == 1) / distinct_stream_tags if distinct_stream_tags else None, fill_scope, distinct_stream_tags),
                },
                "sets": {
                    "new_distinct_observations": derived_metric(new_set_observations, fill_scope, sum(stream_set_references.values())),
                    "returning_references": derived_metric(returning_set_references, fill_scope, sum(stream_set_references.values())),
                    "new_fraction_of_references": derived_metric(new_set_observations / sum(stream_set_references.values()) if stream_set_references else None, fill_scope, sum(stream_set_references.values())),
                    "singleton_distinct_sets": derived_metric(sum(1 for references in stream_set_references.values() if references == 1), fill_scope, distinct_stream_sets),
                    "singleton_fraction_of_distinct_sets": derived_metric(sum(1 for references in stream_set_references.values() if references == 1) / distinct_stream_sets if distinct_stream_sets else None, fill_scope, distinct_stream_sets),
                },
            },
            "purge_tag_rotation": {
                "distinct_purge_tags": derived_metric(len(purge_tag_references), purge_scope, purge_count),
                "recurring_distinct_tags": derived_metric(recurring_purge_tags, purge_scope, len(purge_tag_references)),
                "rotating_single_use_distinct_tags": derived_metric(rotating_purge_tags, purge_scope, len(purge_tag_references)),
                "recurring_tag_references": derived_metric(sum(references for references in purge_tag_references.values() if references > 1), purge_scope, sum(purge_tag_references.values())),
                "single_use_tag_references": derived_metric(rotating_purge_tags, purge_scope, sum(purge_tag_references.values())),
            },
            "purge_to_next_insert_seconds": {
                "eligible_purge_tag_occurrences": derived_metric(purge_tag_occurrences_with_time, stream_scope, sum(purge_tag_references.values()), "Requires a usable timestamp on the purge record."),
                "observed_next_inserts": derived_metric(len(purge_to_next_insert), stream_scope, purge_tag_occurrences_with_time, "Only the first later captured insert for a tag is paired."),
                "superseded_by_later_purge": derived_metric(purges_superseded_before_regeneration, stream_scope, purge_tag_occurrences_with_time),
                "pending_without_later_insert_at_end": derived_metric(len(pending_purge), stream_scope, purge_tag_occurrences_with_time),
                "distribution": derived_metric(distribution(purge_to_next_insert), stream_scope, len(purge_to_next_insert), "Only purge→next-insert edges wholly observed inside the capture window are included."),
            },
        },
        "purges": {
            "metrics": {
                "requests": derived_metric(purge_count, purge_scope, purge_count),
                "by_mode": derived_metric(dict(purge_modes), purge_scope, purge_count),
                "tags_per_request": derived_metric(distribution(purge_counts), purge_scope, len(purge_counts)),
                "reported_matched_objects": derived_metric(distribution(matched), purge_scope, len(matched), "Only module modes that report a numeric match count contribute values."),
            },
        },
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
