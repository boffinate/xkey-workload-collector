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
    pattern = r"[,\s]+" if separator == "xkey" else (r"\s+" if separator == "whitespace" else r",")
    return [item.strip() for item in re.split(pattern, value) if item.strip()]


def scalar(value: str) -> float | None:
    if value in {"", "-"}:
        return None
    found = re.match(r"^-?(?:\d+(?:\.\d*)?|\.\d+)", value)
    return float(found.group(0)) if found else None


def parse_event_source(raw: str, key: bytes, node_id: str, separator: str, vmod: str = "xkey") -> dict[str, Any] | None:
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
    if event in {"insert", "registration_attempt", "registration_attempt_direct"}:
        if event.startswith("registration_attempt") and vmod != "cachetag":
            return None
        fields = body.split(" ", 5)
        if len(fields) != 6:
            return None
        xid, ttl, grace, keep, object_bytes, tag_header = fields
        input_tags = [tag_header.strip()] if event == "registration_attempt_direct" and tag_header.strip() else split_tags(tag_header, separator)
        if not input_tags:
            return None
        unique_tags = list(dict.fromkeys(input_tags))
        tag_ids = [opaque(key, "tag", tag) for tag in unique_tags]
        record = {
            **common,
            "event": "registration_attempt" if event.startswith("registration_attempt") else event,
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
        if event == "insert":
            record["object_id_hmac"] = opaque(key, "object", xid)
        else:
            record["attempt_id_hmac"] = opaque(key, "attempt", xid)
            record["registration_outcome"] = "attempt_only"
            record["registration_operation"] = "direct" if event == "registration_attempt_direct" else "header"
        return record
    if event == "purge":
        if vmod == "cachetag":
            fields = body.split(" ", 4)
            if len(fields) != 5:
                return None
            xid, operation, mode, result_text, tag_header = fields
            if operation not in {"direct", "header"}:
                return None
        else:
            fields = body.split(" ", 3)
            if len(fields) != 4:
                return None
            xid, mode, result_text, tag_header = fields
            operation = "header"
        input_tags = [tag_header.strip()] if vmod == "cachetag" and operation == "direct" and tag_header.strip() else split_tags(tag_header, separator)
        unique_tags = list(dict.fromkeys(input_tags))
        record = {
            **common,
            "event": "purge",
            "purge_id_hmac": opaque(key, "purge", xid),
            "mode": mode if mode in {"hard", "soft"} else "unknown",
            "key_id_hmac": [opaque(key, "tag", tag) for tag in unique_tags],
            "key_lengths_bytes": [len(tag.encode("utf-8", "surrogatepass")) for tag in unique_tags],
            "key_count_input": len(input_tags),
            "key_count_unique": len(unique_tags),
        }
        result = scalar(result_text)
        if vmod != "cachetag":
            record["matched_objects"] = result
            return record
        result_code = int(result) if result is not None and result.is_integer() else None
        record.update({"purge_operation": operation, "purge_result": result_code, "matched_objects": None})
        if result_code == -1:
            record.update({"publication_outcome": "accepted_all", "published_tag_count": len(unique_tags), "published_tag_count_min": len(unique_tags), "published_tag_count_max": len(unique_tags)})
        elif result_code in {0, -2, -3} or (result_code == -4 and operation == "direct"):
            record.update({"publication_outcome": "none", "published_tag_count": 0, "published_tag_count_min": 0, "published_tag_count_max": 0})
        elif result_code == -4 and operation == "header":
            record.update({"publication_outcome": "partial_possible", "published_tag_count": None, "published_tag_count_min": 0, "published_tag_count_max": max(0, len(unique_tags) - 1)})
        else:
            record.update({"publication_outcome": "unknown", "published_tag_count": None, "published_tag_count_min": 0, "published_tag_count_max": len(unique_tags)})
        return record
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
        record = parse_event_source(raw, key, args.node_id, args.separator, args.vmod)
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


def cachetag_committed_fill_deltas(samples: str | None) -> dict[str, Any] | None:
    if not samples:
        return None
    paths = sorted(Path(samples).glob("*.json.gz"))
    suffixes = ("volatile_attached", "purgemap_fellow_attr_objects_written")
    snapshots: list[dict[str, int]] = []
    for path in paths:
        try:
            with gzip.open(path, "rt", encoding="utf-8") as stream:
                source = json.load(stream)
        except (OSError, json.JSONDecodeError):
            continue
        totals = {suffix: 0 for suffix in suffixes}
        found = False
        if isinstance(source, dict):
            counter_source = source.get("counters", source)
            for name, entry in counter_source.items():
                suffix = next((candidate for candidate in suffixes if str(name).endswith("." + candidate)), None)
                if suffix is None:
                    continue
                value = entry.get("value") if isinstance(entry, dict) else entry
                try:
                    totals[suffix] += int(value)
                    found = True
                except (TypeError, ValueError):
                    continue
        if found:
            snapshots.append(totals)
    if len(snapshots) < 2:
        return None
    deltas = {suffix: 0 for suffix in suffixes}
    resets = 0
    previous = snapshots[0]
    for current in snapshots[1:]:
        for suffix in suffixes:
            if current[suffix] >= previous[suffix]:
                deltas[suffix] += current[suffix] - previous[suffix]
            else:
                deltas[suffix] += current[suffix]
                resets += 1
        previous = current
    return {
        "sample_count": len(snapshots),
        "counter_resets_or_label_churn": resets,
        "volatile_committed_fills": deltas["volatile_attached"],
        "fellow_committed_fills": deltas["purgemap_fellow_attr_objects_written"],
        "committed_fills": sum(deltas.values()),
    }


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
    published_tag_counts: list[float] = []
    purge_results: Counter[str] = Counter()
    purge_publication_outcomes: Counter[str] = Counter()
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
    timed_events: list[tuple[float, str]] = []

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
        event_stamp = seconds(record.get("at"))
        if event_stamp is not None:
            timed_events.append((event_stamp, event))
        if event in {"insert", "registration_attempt"}:
            stamp = seconds(record.get("at"))
            if event == "insert":
                object_id = record["object_id_hmac"]
                objects[object_id] = record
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
            if record.get("purge_result") is not None:
                purge_results[str(record["purge_result"])] += 1
            if record.get("publication_outcome") is not None:
                purge_publication_outcomes[str(record["publication_outcome"])] += 1
            if record.get("published_tag_count") is not None:
                published_tag_counts.append(record["published_tag_count"])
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
    registration_attempt_count = events["registration_attempt"]
    shape_record_count = insert_count + registration_attempt_count
    purge_count = events["purge"]
    removal_count = events["remove"]
    residual_tag_counts = [record.get("key_count_unique", 0) for record in objects.values()]
    vmod = getattr(args, "vmod", "xkey")
    fill_scope = "captured insert records" if vmod == "xkey" else "captured Cachetag registration attempts"
    shape_limitations = () if vmod == "xkey" else ("An attempt can later fail, become uncacheable, or lose a commit race.",)
    purge_scope = "captured purge records"
    removal_scope = "captured identifiable removal records"
    residual_scope = "captured inserts not followed by an identifiable captured removal"
    stream_scope = "captured insert and purge stream" if vmod == "xkey" else "captured Cachetag registration-attempt and purge stream"
    regeneration_name = "purge_to_next_insert_seconds" if vmod == "xkey" else "purge_to_next_registration_attempt_seconds"
    regeneration_limitation = "Only purge→next-insert edges wholly observed inside the capture window are included." if vmod == "xkey" else "This pairs a purge with the next registration attempt, not with an observable committed fill."
    coarse_buckets: list[dict[str, int]] = []
    if timed_events:
        first_stamp = min(stamp for stamp, _ in timed_events)
        bucket_counts: dict[int, Counter[str]] = {}
        for stamp, event in timed_events:
            index = max(0, int((stamp - first_stamp) // 3600))
            bucket_counts.setdefault(index, Counter())[event] += 1
        coarse_buckets = [{"relative_hour": index, **dict(counts)} for index, counts in sorted(bucket_counts.items())]
    committed_fills = cachetag_committed_fill_deltas(getattr(args, "samples", None)) if vmod == "cachetag" else None
    cachetag_commits_section: dict[str, Any] | None = None
    if vmod == "cachetag":
        if committed_fills is None:
            cachetag_commits_section = {"availability": "unavailable", "reason": "At least two VSC samples containing Cachetag volatile_attached or purgemap_fellow_attr_objects_written counters are required."}
        else:
            commit_scope = "aggregate Cachetag committed-fill counter increments between captured VSC samples"
            cachetag_commits_section = {
                "availability": "aggregate_only",
                "description": "Successful volatile attachments plus Fellow objects written with a Cachetag attribute. These counters cannot be correlated to individual registration attempts.",
                "metrics": {
                    "committed_fills": derived_metric(committed_fills["committed_fills"], commit_scope, committed_fills["sample_count"], "Counter resets or namespace-label churn are folded into non-negative deltas and reported separately."),
                    "volatile_committed_fills": derived_metric(committed_fills["volatile_committed_fills"], commit_scope, committed_fills["sample_count"]),
                    "fellow_committed_fills": derived_metric(committed_fills["fellow_committed_fills"], commit_scope, committed_fills["sample_count"]),
                    "counter_resets_or_label_churn": derived_metric(committed_fills["counter_resets_or_label_churn"], commit_scope, committed_fills["sample_count"]),
                },
            }
    result = {
        "schema_version": 2,
        "vmod": vmod,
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
        "coarse_relative_time_buckets": derived_metric(coarse_buckets, "events with usable timestamps grouped into one-hour buckets relative to the first captured event", len(timed_events), "No exact wall-clock timestamp is retained in the aggregate report."),
        "captured_fill_stream" if vmod == "xkey" else "cachetag_registration_attempts": {
            "description": "All captured insert observations, including objects later removed." if vmod == "xkey" else "Calls logged before Cachetag add_header(); they describe intended registration sets but do not prove object commit.",
            "metrics": {
                "fills" if vmod == "xkey" else "attempts": derived_metric(shape_record_count, fill_scope, shape_record_count, *shape_limitations),
                "tag_lengths_bytes": derived_metric(distribution(lengths), fill_scope, len(lengths), "Tag lengths are included only when present in the event record."),
                "tags_per_fill_before_dedupe": derived_metric(distribution(input_counts), fill_scope, len(input_counts)),
                "tags_per_fill_after_dedupe": derived_metric(distribution(unique_counts), fill_scope, len(unique_counts)),
                "duplicate_tag_tokens": derived_metric(duplicate_tokens, fill_scope, shape_record_count),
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
            "scope": "Captured insert and purge stream; these are observed reference economics, not simultaneous live-cache memory." if vmod == "xkey" else "Captured Cachetag registration attempts and purge stream; attempts are not committed objects and these are not simultaneous live-cache memory.",
            "tag_length_by_observed_reuse": derived_metric(sorted(length_reuse.values(), key=lambda entry: int(entry["tag_length_bucket_bytes"].split("-")[0].rstrip("+"))), fill_scope, distinct_stream_tags),
            "set_size_by_exact_set_reuse": derived_metric(sorted(set_size_reuse.values(), key=lambda entry: entry["tags_per_set"]), fill_scope, distinct_stream_sets),
            "tag_string_bytes": {
                "across_object_tag_references": derived_metric(referenced_tag_bytes, fill_scope, object_tag_pairs, "Counts string payload bytes only, not allocator or index overhead."),
                "across_distinct_observed_tags": derived_metric(distinct_tag_bytes, fill_scope, distinct_stream_tags, "Counts string payload bytes only, not allocator or index overhead."),
                "difference_if_distinct_tags_shared": derived_metric(referenced_tag_bytes - distinct_tag_bytes, fill_scope, object_tag_pairs, "This captured-stream comparison is not a simultaneous live-memory saving."),
                "reference_to_distinct_ratio": derived_metric(referenced_tag_bytes / distinct_tag_bytes if distinct_tag_bytes else None, fill_scope, object_tag_pairs, "This captured-stream ratio is not a simultaneous live-memory ratio."),
            },
            "object_tag_edges": {
                "object_tag_pairs_across_inserts" if vmod == "xkey" else "attempted_object_tag_pairs": derived_metric(object_tag_pairs, fill_scope, shape_record_count, *shape_limitations),
                "distinct_set_tag_pairs": derived_metric(distinct_set_tag_pairs, fill_scope, distinct_stream_sets),
                "difference_if_exact_sets_shared": derived_metric(object_tag_pairs - distinct_set_tag_pairs, fill_scope, shape_record_count, "This captured-stream comparison is not a simultaneous live-memory saving."),
                "reference_to_distinct_set_edge_ratio": derived_metric(object_tag_pairs / distinct_set_tag_pairs if distinct_set_tag_pairs else None, fill_scope, shape_record_count, "This captured-stream ratio is not a simultaneous live-memory ratio."),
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
            regeneration_name: {
                "eligible_purge_tag_occurrences": derived_metric(purge_tag_occurrences_with_time, stream_scope, sum(purge_tag_references.values()), "Requires a usable timestamp on the purge record."),
                "observed_next_inserts": derived_metric(len(purge_to_next_insert), stream_scope, purge_tag_occurrences_with_time, "Only the first later captured insert for a tag is paired."),
                "superseded_by_later_purge": derived_metric(purges_superseded_before_regeneration, stream_scope, purge_tag_occurrences_with_time),
                "pending_without_later_insert_at_end": derived_metric(len(pending_purge), stream_scope, purge_tag_occurrences_with_time),
                "distribution": derived_metric(distribution(purge_to_next_insert), stream_scope, len(purge_to_next_insert), regeneration_limitation),
            },
        },
        "purges": {
            "metrics": {
                "requests": derived_metric(purge_count, purge_scope, purge_count),
                "by_mode": derived_metric(dict(purge_modes), purge_scope, purge_count),
                "tags_per_request": derived_metric(distribution(purge_counts), purge_scope, len(purge_counts)),
                "reported_matched_objects": derived_metric(distribution(matched), purge_scope, len(matched), "Only module modes that report a numeric match count contribute values."),
                "cachetag_result_codes": derived_metric(dict(purge_results), purge_scope, sum(purge_results.values()), "Cachetag -1 means all requested tags were published; it is never a matched-object count."),
                "cachetag_publication_outcomes": derived_metric(dict(purge_publication_outcomes), purge_scope, sum(purge_publication_outcomes.values()), "A purge_header() result of -4 can mean an unknown prefix was published before durable publication failed."),
                "cachetag_published_tags_when_known": derived_metric(distribution(published_tag_counts), purge_scope, len(published_tag_counts), "Partial purge_header() failures have unknown publication count and are excluded."),
            },
        },
    }
    if cachetag_commits_section is not None:
        result["cachetag_observable_committed_fills"] = cachetag_commits_section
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
            command.add_argument("--separator", choices=("xkey", "comma", "whitespace"), default="xkey")
            command.add_argument("--vmod", choices=("xkey", "cachetag"), default="xkey")
        command.set_defaults(function=function)
    command = commands.add_parser("summary")
    command.add_argument("--trace", required=True)
    command.add_argument("--output", required=True)
    command.add_argument("--node-id", required=True)
    command.add_argument("--vmod", choices=("xkey", "cachetag"), default="xkey")
    command.add_argument("--samples")
    command.set_defaults(function=summary)
    return parser


if __name__ == "__main__":
    try:
        arguments = build_parser().parse_args()
        raise SystemExit(arguments.function(arguments))
    except (OSError, ValueError) as error:
        print("xkey_workload_trace: " + str(error), file=sys.stderr)
        raise SystemExit(2)
