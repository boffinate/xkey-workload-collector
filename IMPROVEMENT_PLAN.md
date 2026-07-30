# Collector improvement plan

This records the agreed improvement list for reference. The current implementation scope is items 1–6 and 8, each in its own commit. Item 7 remains recorded but is not part of this implementation pass.

## 1. Make unattended collection safe

- Hard limits for output bytes, event count, duration, and minimum free disk.
- Rotate and compress output.
- Stop or sample when limits are reached; record exactly what was dropped.
- Replace two processes appending to the same `events.jsonl` with one writer or separate streams.
- Avoid opening and flushing the file for every event.

## 2. Fail loudly when collection is incomplete

- Detect dead `vinyllog`/`vinylncsa` processes and VSL overruns.
- Record start/end status, coverage, sampling rate, dropped events, restarts, and truncated windows.
- Never produce a plausible-looking “complete” summary from a partial trace.

## 3. Add the measurements interning decisions actually require

- Tag length × observed reuse/fanout.
- Set size × exact-set reuse.
- Total referenced tag bytes versus estimated bytes across distinct tags.
- Total object↔tag pairs versus distinct `(set, tag)` pairs.
- New/returning tags, singleton rate, and tag/set churn.
- Recurring versus rotating purge tags.
- Purge-to-regeneration timing where observable.
- Current metrics are mostly separate marginal distributions, which can hide the economics.

## 4. Fix the cohort semantics

- Separate fill-stream distributions, removals observed during collection, objects still observed at the end, and true live inventory, which the collector cannot provide.
- Do not call the end-of-run residual cohort “live cache.”
- Include confidence/error and coverage fields in every derived metric.

## 5. Add a proper Cachetag mode

- Generate instrumentation for `cachetag.add*()` and `purge*()`.
- Do not interpret Cachetag’s `-1` purge result as a matched-object count.
- Track registration attempts separately from observable committed fills.
- Represent partial `purge_header()` failures honestly; externally we may only know the final result, not every published tag.

## 6. Improve privacy

- Produce aggregate reports for sharing, not event-level tag/object HMACs.
- Remove exact timestamps, VXIDs, top-tag identifiers, and arbitrary VSC labels from routine output.
- Allowlist VSC counters instead of copying every installed counter and operator-selected name.
- Use coarse time buckets and short-lived local correlation keys.
- Keep the event trace as an explicit diagnostic option, not the normal artifact.

## 7. Stream the analysis

- The current summarizer loads the entire trace, retains every observed object, builds full arrays, and sorts them.
- Replace that with bounded histograms, cardinality sketches, and uniform sampled tables.
- Publish estimator error, saturation, and invalidity rather than silently exhausting memory.

## 8. Improve operator experience

- A dry run showing exactly what will be collected.
- `systemd` service/timer examples.
- Inspect, summarize, redact, and delete commands.
- No upload initially: operators manually review and share the bounded report.

For the first Cachetag pilot, implement items 1–6 and 8. This provides safer, more private, and materially better data without committing to telemetry code inside Cachetag.
