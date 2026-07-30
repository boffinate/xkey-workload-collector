# XKey and Cachetag workload collector

I'm building [an efficient replacement for Vinyl Cache/Varnish Cache's `xkey` VMOD](https://github.com/boffinate/libvmod-cachetag).

At the moment it's using up to 80% less memory than `xkey`. I've got ideas to make it even more efficient, but to choose the right ones I need to know the shape of real-world workloads like:

- how many tags objects carry
- how many objects a tag reaches
- how often broad purges occur
- and how the live index uses memory.

This collector is built to capture that information, and also captures expiry, eviction, input problems, and the mix of hard and soft purges. That lets me test optimizations against real workload shapes instead of guessing from synthetic benchmarks.

This collector is standalone and works with both command families: Vinyl Cache's `vinylstat`, `vinylncsa`, and `vinyllog`, and Varnish Cache's `varnishstat`, `varnishncsa`, and `varnishlog`. It also has explicit `--vmod xkey` and `--vmod cachetag` semantics.

The most useful workload collections you can provide are: a normal 24-hour period, a full week, and a known peak, import, or deployment window.

```mermaid
flowchart LR
    Cache["Varnish Cache or Vinyl Cache"]
    Stats["VSC counters\nMAIN.*, XKEY.*, storage, VMODs"]
    VSL["VCL workload logs\nobject XID, tags, purge result"]
    Expiry["ExpKill logs\nexpiry, LRU, replacement"]
    Collector["Collector\nHMACs tags and object IDs"]
    Trace["Shareable output\ncompressed samples and trace, summary.json"]

    Cache --> Stats --> Collector
    Cache --> VSL --> Collector
    Cache --> Expiry --> Collector
    Collector --> Trace
```

## What the script collects

At the interval you choose, the collector writes a gzip-compressed JSON VSC snapshot. It includes the cache's `MAIN.*`, `XKEY.*`, storage, and installed VMOD counters. Those snapshots show live object and key counts, index-memory gauges, eviction, and counter rates over time.

If you add the small VCL snippet shown by `--print-vcl`, the collector also records cache fills, hard and soft purge requests with their reported match counts, and `ExpKill` removals where it can identify the object. It writes these results to `summary.json`:

- tags per object and objects per tag;
- exact tag-set reuse;
- tag lengths and duplicate-token counts;
- object bytes, TTL, grace, and keep;
- keys and matched objects per purge, split by hard/soft mode;
- observable removal reasons and observed lifetimes.

For interning decisions, the summary also crosses tag length with observed reuse and set size with exact-set reuse. It compares tag-string bytes across captured references with bytes across distinct observed tags, compares all object↔tag pairs with distinct set↔tag pairs, separates new from returning tags and sets, measures singleton churn, distinguishes recurring from single-use purge tags, and reports purge-to-next-fill timing where both edges are observed.

Cachetag mode does not pretend its API is XKey-shaped. It records `add()`/`add_header()` calls as registration attempts, then reports successful committed fills separately from aggregate `volatile_attached` and `purgemap_fellow_attr_objects_written` counter deltas. Cachetag purge result `-1` means the requested tag history was published, never a matched-object count. A `purge_header()` result of `-4` is recorded as “partial possible” with an unknown published-tag count because an earlier prefix may already have succeeded.

The event trace follows tagged backend responses seen while the collector is running. The summary deliberately separates all captured fills, observed removals, and captured inserts without a later identifiable removal. It labels true live inventory as unavailable: `xkey` can't list object-to-tag links that existed before collection started, and not every removal exposes an object ID. Every derived metric carries its included-record coverage, confidence classification, error bounds, and limitations instead of implying population-wide certainty.

The collector is safe to leave unattended: one supervisor owns both log readers, serialises every event through one writer, rotates gzip-compressed trace segments, and stops at configured event, output, or free-disk limits. The defaults retain at most 10 million events, account for at most 2 GiB of managed output, keep at least 1 GiB free, and rotate after 64 MiB of uncompressed trace data. A finite 24-hour duration remains the default; `--duration 0` removes only the time limit, not the resource limits.

A finalised directory is not automatically a complete capture. The collector detects early `vinylncsa`/`vinyllog` exit, VSL overrun or abandonment diagnostics, parser rejection, queue loss, failed VSC snapshots, resource limits, interrupts, and truncated diagnostics. `manifest.json`, `capture-status.json`, and `summary.json` all carry the resulting state and coverage. An incomplete run also contains `COLLECTION_INCOMPLETE.txt` and exits non-zero, so automation cannot silently mistake a partial trace for complete evidence.

## Privacy

I take your privacy seriously. The VCL writes raw tags only to the cache's in-memory VSL. Before it writes a trace segment, the collector converts object IDs and tag strings to HMAC-SHA-256 identifiers. The result directory never contains URLs, raw tags, request headers, or the HMAC key.

The collector refuses to reuse an existing output path, creates the result directory with mode `0700`, and creates its files with mode `0600`. This prevents accidental overwrite and limits access to the collecting account.

Unless you pass `--hmac-key-file`, the collector creates and reuses a protected key at `$XDG_STATE_HOME/xkey-workload-collector/hmac.key`, or `$HOME/.local/state/xkey-workload-collector/hmac.key` when `XDG_STATE_HOME` is unset. This makes repeated runs from the same account comparable. Keep that key, or any key supplied with `--hmac-key-file`, private. Please give the VSC snapshots a final sanity check before sharing: counter names can include instance, backend, or VMOD labels chosen by the operator.

## Installation

See [INSTALL.md](INSTALL.md) for prerequisites, VCL setup, collection, and sharing instructions.
