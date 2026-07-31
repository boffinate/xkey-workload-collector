# XKey and Cachetag workload collector

I'm building [Cachetag, a more memory-efficient replacement for Vinyl Cache and Varnish Cache's `xkey` VMOD](https://github.com/boffinate/libvmod-cachetag). In benchmarks so far, it uses up to 80% less memory than XKey.

The next improvements need something benchmarks can't provide: the shape of real production workloads. I need to know how many tags objects carry, how widely each tag is shared, how often sites issue broad purges, and how much memory the live index uses. Information from your cache lets me optimize design choices against your real traffic, instead of guessing from synthetic data.

If you run XKey or Cachetag, please consider collecting:

- a normal 24-hour period;
- a full week;
- a known peak, import, or deployment window.

Each view answers a different question, and all three are especially useful.

This collector is standalone. It works with Vinyl Cache's `vinylstat`, `vinylncsa`, and `vinyllog`, and with Varnish Cache's `varnishstat`, `varnishncsa`, and `varnishlog`. Use `--vmod xkey` for an existing XKey installation or `--vmod cachetag` for [Cachetag](https://github.com/boffinate/libvmod-cachetag). XKey is the default.

```mermaid
flowchart LR
    Cache["Varnish Cache or Vinyl Cache"]
    Counters["Selected VSC counter snapshots\nnames normalized, labels removed"]
    Workload["Workload events from the VCL snippet\nXKey fills or Cachetag attempts, tags, purges"]
    Removals["ExpKill events\nidentifiable expiry, LRU, replacement, and other removals"]
    Collector["Local collector\nHMACs tags and IDs, then calculates aggregates"]
    Report["Report you inspect and share\nsummary plus allowlisted counter samples\nno raw tags or object IDs"]

    Cache -->|"no VCL changes needed"| Counters
    Cache -.->|"add the small VCL snippet"| Workload
    Cache -.->|"when event collection is enabled"| Removals
    Counters --> Collector
    Workload --> Collector
    Removals --> Collector
    Collector --> Report
```

## What your collection tells me

At the interval you choose, the collector saves a compressed snapshot of selected VSC counters. It keeps the `MAIN`, XKey or Cachetag, and combined storage values that are useful for this work. It leaves out backend, storage, namespace, VCL, and other operator-chosen labels. These snapshots show how object counts, tag counts, index memory, evictions, and other counters change during the collection.

For the most useful report, add the small VCL logging snippet printed by `--print-vcl`. The collector can then record:

- the tags on each XKey cache fill or Cachetag registration attempt;
- repeated tag sets, tag lengths, and duplicate tags;
- object size, TTL, grace, and keep;
- hard and soft purge requests;
- matched-object counts from XKey or publication outcomes from Cachetag;
- identifiable expiry, LRU, replacement, and purge removals;
- for XKey, the observed time from insertion to removal.

This data answers the questions behind several possible Cachetag optimizations. The report shows whether long tags are reused enough to be worth interning, whether complete tag sets repeat, how many bytes repeated tag strings account for, and how often tags and tag sets appear only once. It also shows whether purge tags recur and, where both events were captured, how long it takes for a purged tag to appear again. For XKey that last measurement ends at the next fill; for Cachetag it ends at the next registration attempt.

Cachetag's API doesn't behave like XKey's, so the collector reports the two modes differently. In Cachetag mode, calls to `add()` and `add_header()` are registration attempts; they don't prove that an object was committed. Successful commits are reported separately using changes in the aggregate `volatile_attached` and `purgemap_fellow_attr_objects_written` counters. A Cachetag purge result of `-1` means the requested tag history was published, not that any particular number of objects matched. If `purge_header()` returns `-4`, an earlier prefix may already have succeeded, so the report marks the outcome as “partial possible” and leaves the published-tag count unknown.

## What the report cannot tell me

The collector sees tagged backend responses only while it is running. It cannot discover object-to-tag links that were already in the cache, and some removals don't expose an object ID. It therefore never presents the result as a complete live-cache inventory.

For XKey, the report keeps captured fills, observed removals, and fills with no later identifiable removal in separate groups. For Cachetag, it keeps registration attempts separate from the aggregate committed-fill counters. Every calculated result states which records it includes, what can be concluded from them, and what remains unknown.

## Safe collection and honest failures

The collection phase is designed to run unattended. One supervisor reads both logs and writes events through a single writer. It compresses and rotates trace segments, and it stops at the configured event, output, or free-disk limits.

By default, a run:

- lasts 24 hours;
- retains at most 10 million events;
- accounts for at most 2 GiB of managed output;
- keeps at least 1 GiB of disk space free;
- rotates after 64 MiB of uncompressed trace data.

Setting `--duration 0` removes only the time limit. The resource limits still apply.

When it builds the final report, the collector reads the saved events one at a time, but it still has to remember the objects, tags, and tag sets it has seen. A very large workload, especially one with many different tags, can therefore use a lot of memory during this final step. If that is likely, lower `--max-events` or increase `--event-sample-rate`.

A result directory isn't automatically proof of a complete run. The collector detects log readers that exit early, VSL overrun or abandonment messages, rejected input, queue loss, failed VSC snapshots, resource limits, interrupts, and truncated diagnostics. It records the result in `manifest.json`, `capture-status.json`, and `summary.json`. An incomplete run also contains `COLLECTION_INCOMPLETE.txt` and exits non-zero, so scripts cannot silently treat partial data as a complete collection.

The local tools cover the full report lifecycle. `--dry-run` shows the counter allowlist, principal resource limits, output files, privacy exclusions, and confirms that the collector has no network or upload step. `xkey_workload_report.py inspect` checks completeness and privacy, `summarize` prints the main results, `redact` makes an aggregate-only copy, and `delete` removes only a collection that contains a manifest and matches the exact confirmation token. Nothing uploads a report; you inspect it and decide whether to share it.

## Privacy

The VCL snippet writes raw tags only to the cache's in-memory VSL. By default, the finished report contains aggregates, normalized allowlisted counters, workload counts in relative one-hour buckets, and start and end dates rounded to the day. It does not contain URLs, raw or pseudonymous tags, object IDs, VXIDs, exact timestamps, top-tag identifiers, request headers, arbitrary VSC labels, or the HMAC key.

The collector generates its default HMAC correlation key in memory for one run, then discards it. You only need `--hmac-key-file` when you have chosen to retain diagnostic event traces and need to compare pseudonymous IDs across runs.

Two options deliberately retain more sensitive diagnostic data:

- `--retain-event-trace` keeps compressed HMAC event segments containing pseudonymous relationships, exact timestamps, VXIDs, and the diagnostic node label;
- `--retain-diagnostics` keeps stderr from the cache tools.

Treat either output as private. Neither is included in a normal shareable report.

The collector refuses to reuse an existing output path. It creates the result directory with mode `0700` and its files with mode `0600`, which prevents accidental overwrites and limits access to the collecting account.

Counter snapshots contain only fixed allowlisted names, but please inspect every report before sharing it.

## Installation

See [INSTALL.md](INSTALL.md) for prerequisites, the VCL snippet, collection examples, and the steps for inspecting and sharing a report.
