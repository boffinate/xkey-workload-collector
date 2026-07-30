# Install and use

## Requirements

Run the collector on a host that can read the target cache instance's shared memory. You need:

- Vinyl Cache: `vinylstat`, `vinylncsa`, and `vinyllog`; or Varnish Cache: `varnishstat`, `varnishncsa`, and `varnishlog`;
- POSIX `sh`;
- Python 3 with its standard library.

Copy the whole directory to the cache host. Keep the collector and its Python helper executable:

```sh
scp -r xkey-workload-collector cache-host:/opt/
ssh cache-host 'cd /opt/xkey-workload-collector && chmod +x collect-xkey-workload.sh xkey_workload_collector.py xkey_workload_trace.py xkey_workload_report.py'
```

You don't need to install any Python packages, restart the daemon, or replace the cache module.

## Configure workload events

The collector can take VSC snapshots without any VCL changes. To collect object/tag and purge distributions as well (please!), first generate VCL logging for the header names used by the site:

```sh
cd /opt/xkey-workload-collector
./collect-xkey-workload.sh --print-vcl --tag-header xkey --purge-header xkey-purge
```

Put the insert block in `vcl_backend_response`, before the backend tag header is removed. At every existing hard or soft `xkey` purge call, use the matching example block instead, but keep the site's existing authorization checks and response handling. Use one block per call: don't add both the hard and soft examples to the same request.

For example, a site that uses `xkey` for response tags and `xkey-purge` for purge requests might add logging like this. The `acl purge` check and the response are examples only; keep the site's own access controls and purge behaviour.

```vcl
sub vcl_backend_response {
    # Log the tagged backend response before later VCL removes xkey.
    if (beresp.http.xkey) {
        std.log("xkey-workload:insert " + bereq.xid + " " + beresp.ttl + " " + beresp.grace + " " + beresp.keep + " " + beresp.http.Content-Length + " " + beresp.http.xkey);
    }

    # Existing XKey and cacheability logic stays here.
}

sub vcl_recv {
    if (req.method == "PURGE") {
        if (!(client.ip ~ purge)) {
            return (synth(403, "Not allowed"));
        }

        if (!req.http.xkey-purge) {
            return (synth(400, "Missing xkey-purge header"));
        }

        if (req.http.X-Soft-Purge == "1") {
            set req.http.XKey-Workload-Purged = xkey.softpurge(req.http.xkey-purge);
            std.log("xkey-workload:purge " + req.xid + " soft " + req.http.XKey-Workload-Purged + " " + req.http.xkey-purge);
        } else {
            set req.http.XKey-Workload-Purged = xkey.purge(req.http.xkey-purge);
            std.log("xkey-workload:purge " + req.xid + " hard " + req.http.XKey-Workload-Purged + " " + req.http.xkey-purge);
        }
        unset req.http.XKey-Workload-Purged;

        return (synth(200, "Purge accepted"));
    }
}
```

This example treats `X-Soft-Purge: 1` as a site-specific switch. If the site already chooses hard or soft purges another way, retain that choice and add the matching `std.log()` line after the existing XKey call.

Load the changed VCL as you normally would. It writes `std.log()` records and briefly uses a request header to keep the purge count for logging, then unsets it. It doesn't change cache tags, purge authorization, or return behaviour.

### Cachetag mode

For Cachetag, name the VCL namespace object and ask for Cachetag-specific instrumentation:

```sh
./collect-xkey-workload.sh --vmod cachetag --cachetag-object tags --print-vcl --tag-header xkey --purge-header xkey-purge
```

The generated blocks cover `add_header()` and `purge_header()`, with commented direct `add()` and `purge()` variants. `--separator comma` is the Cachetag default; use `--separator whitespace` when the Cachetag calls use `sep = " "`. Header names and the namespace object are validated before being interpolated into VCL.

Cachetag currently requires Vinyl Cache, so use `--suite vinyl` or leave `--suite auto` to select the Vinyl tools. The collector rejects `--vmod cachetag --suite varnish`.

Registration logging occurs immediately before `add*()` and therefore describes an attempt, not a committed cache object. `summary.json` keeps those attempts separate from successful aggregate committed-fill deltas derived from Cachetag's `volatile_attached` and `purgemap_fellow_attr_objects_written` VSC counters. The counters cannot correlate a particular attempt with a commit.

Cachetag purge results are publication outcomes: `-1` means all requested tags were published, `-2`/`-3` mean none were published, and direct `purge()` `-4` means none were published. `purge_header()` publishes sequentially, so `-4` means an unknown prefix may already be published. The collector records that case as `partial_possible`; it never treats `-1` as a matched-object count.

## Collect

When no key is supplied, the collector generates a correlation key in memory for this run only. That is the privacy-first default and is sufficient for the aggregate report.

Only use an explicit HMAC key when you have also chosen `--retain-event-trace` and need to compare pseudonymous diagnostic IDs across runs or hosts. Create the key once, copy it through the operator's normal secret-management process, and keep it private:

```sh
umask 077
openssl rand -hex 32 > /root/xkey-workload-hmac.key
```

Please, never include your key in the archive you send me!

Before starting anything, inspect the exact plan. This does not discover cache tools, start readers, or write files:

```sh
./collect-xkey-workload.sh --dry-run --vmod cachetag --duration 86400
```

The JSON lists every normalized VSC name, aggregate metric group, limit, routine/diagnostic artifact, excluded privacy field, and confirms `network_or_upload: false`.

The collector runs in the foreground until its `--duration` expires, so start each long run in a persistent session. The commands below use `tmux`; detach with `Ctrl-b d` and reconnect with `tmux attach -t SESSION`. `screen` works too. On a managed Linux host, a transient `systemd-run` service is usually a better fit than a terminal session.

### Normal 24-hour period

```sh
tmux new-session -s xkey-normal-24h 'cd /opt/xkey-workload-collector && exec ./collect-xkey-workload.sh'
```

### Full week

```sh
tmux new-session -s xkey-full-week 'cd /opt/xkey-workload-collector && exec ./collect-xkey-workload.sh --duration 604800'
```

### Known peak, import, or deployment window

Start this immediately before the event. The example collects four hours; change `14400` to cover the expected window.

```sh
tmux new-session -s xkey-event-window 'cd /opt/xkey-workload-collector && exec ./collect-xkey-workload.sh --duration 14400'
```

If both tool families are installed, choose one with `--suite vinyl` or `--suite varnish`. Use `--instance NAME` only when the cache daemon was started with a non-default `-n NAME` instance.

## Command options

| Option | What it does | Use it when |
| --- | --- | --- |
| `--output DIR` | Writes the result directory to `DIR` instead of creating a day-and-process-labelled `./xkey-workload-DATE-PID`. | You need a known destination, such as a mounted collection volume. |
| `--duration SECONDS` | Sets how long the collector runs; the default is 86,400 seconds (24 hours). `0` runs until interrupted. | You want a week (`604800`), a defined event window, or a manually stopped run. |
| `--interval SECONDS` | Sets the VSC snapshot interval; the default is 60 seconds. | You need finer-grained counter changes or want fewer snapshots for a very long run. |
| `--max-output-bytes BYTES` | Caps accounted output at 2 GiB by default. Trace records count at their uncompressed size, so compression cannot hide growth. | You need a smaller safety envelope for an unattended run. |
| `--max-events COUNT` | Processes at most 10 million retained event records by default, including the temporary records reduced into the aggregate. | You know the host has an unusually high event rate. |
| `--min-free-bytes BYTES` | Stops collection before free space falls below 1 GiB by default. | The output filesystem needs a larger reserve. |
| `--segment-bytes BYTES` | Rotates the compressed temporary or retained event trace after 64 MiB of uncompressed records by default. | You need smaller diagnostic files or bounded intermediate segments. |
| `--event-sample-rate N` | Retains one of every `N` parsed events. The default `1` keeps every event. | Full event volume is too costly and a systematic sample is sufficient. |
| `--limit-action stop\|drop` | `stop` ends the run with exit status 3 when a record or output cap is reached. `drop` keeps VSC sampling while reporting dropped events; low free space always stops writes. | You prefer continued counter sampling after the trace reaches its cap. |
| `--instance NAME` | Passes `-n NAME` to the cache tools. | The cache daemon was started with a non-default `-n NAME` instance or the host runs several instances. |
| `--suite` | Selects the command family: `auto`, `vinyl`, or `varnish`. `auto` prefers Vinyl when both are installed. | Both tool families are installed and you need to select the target explicitly. |
| `--vmod` | Selects `xkey` or `cachetag` event and purge-result semantics. The default is `xkey`. | You are collecting from Cachetag rather than XKey. |
| `--cachetag-object NAME` | Names the Cachetag namespace object used in generated VCL; the default is `tags`. | The site used another name in `new NAME = cachetag.namespace(...)`. |
| `--node-id ID` | Adds an opaque node label only to a retained diagnostic event trace; the default is `local`. | You explicitly retain and combine diagnostic traces from several nodes. |
| `--tag-header HEADER` | Names the backend response header that contains object tags; the default is `xkey`. | The site uses a different tag header, such as `X-Cache-Tags`. |
| `--purge-header HEADER` | Names the request header that contains purge tags; the default is `xkey-purge`. | The site's purge endpoint uses another header name. |
| `--separator` | Chooses `xkey` (comma or whitespace), `comma`, or `whitespace`. The mode-specific defaults are `xkey` for XKey and `comma` for Cachetag. | The site uses a non-default Cachetag `sep` or treats whitespace as part of an XKey tag. |
| `--hmac-key-file FILE` | Uses `FILE` instead of an ephemeral per-run in-memory key. | You explicitly retain diagnostic traces and need cross-run pseudonymous correlation. |
| `--retain-event-trace` | Keeps rotated HMAC event segments containing exact timestamps, VXIDs, pseudonymous tag/object relationships, and the diagnostic node label. Off by default. | You are diagnosing the collector and accept the additional privacy risk. |
| `--retain-diagnostics` | Keeps bounded tool stderr files. Off by default. | You are diagnosing cache-tool or VSL problems and will review the files locally. |
| `--no-events` | Collects VSC snapshots without reading VCL workload logs or `ExpKill` events. | You want only counter time series or need to minimise log-reader overhead. |
| `--dry-run` | Prints the resolved collection/privacy plan without finding cache tools, starting readers, or writing files. | You want to review the exact allowlist, artifacts, limits, and exclusions first. |
| `--print-vcl` | Prints the VCL logging blocks and exits without collecting data. | You are preparing the optional insert and purge event instrumentation. |
| `--help` | Prints the command help and exits. | You want a quick reminder of the available options. |

## Output and sharing

The most useful workload collections cover a normal 24-hour period, a full week, and a known peak, import, or deployment window.

The collector refuses an existing or symbolic-link output path. It creates the output directory with mode `0700` and files with mode `0600`.

The output directory contains:

- `samples/*.json.gz`: gzip-compressed snapshots containing only normalized allowlisted `main.*`, `xkey.*` or `cachetag.*`, and aggregate `storage.*` counters;
- `summary.json`: the derived distributions and caveats;
- `manifest.json` and `README.txt`: collection metadata;
- `capture-status.json`: resource-limit, quality, coverage, and stop information.

With explicit diagnostic options it can additionally contain:

- `trace/events-*.jsonl.gz` with `--retain-event-trace`;
- `diagnostics/*.stderr` with `--retain-diagnostics`.

`summary.json` keeps four different populations visibly separate: captured fills, observed removals, captured inserts without a later identifiable removal, and true live inventory (reported as unavailable). Each derived metric is a record containing `value`, `coverage`, `confidence`, and `error`; a bare count or distribution is never silently presented as population-wide truth.

Reaching a cap with the default `--limit-action stop` returns exit status 3 after finalising the trace, status, and summary. With `--limit-action drop`, the status records discarded events and the run continues to its duration unless the free-space floor is reached.

Always check `manifest.json` or `capture-status.json` before using a result. A clean run has `state: complete`. Early log-reader exit, VSL overrun/abandonment, rejected input, queue loss, failed snapshots, truncated diagnostics, interruption, or limits produce `state: incomplete`, exit status 3 (or 130 for an interrupt), and `COLLECTION_INCOMPLETE.txt`. The summary repeats its quality state, sampling rate, retention fraction, drop counts, VSC coverage, and reasons; it never presents a partial run as an unqualified complete capture. An initialization failure leaves `state: failed` and `COLLECTION_FAILED.txt`.

The default report removes exact timestamps, VXIDs, top-tag IDs, event-level HMAC IDs, arbitrary VSC names, and diagnostic files. It reports workload shape in relative one-hour buckets and start/end dates in day buckets. Inspect it before sharing anyway; do not share diagnostic artifacts or a supplied HMAC key without a separate privacy decision.

## Inspect, summarize, redact, and delete

Inspect completeness, coverage, size, and privacy findings:

```sh
./xkey_workload_report.py inspect ./xkey-workload-20260730-12345
```

Print a terse decision view with fill/attempt count, tag/set reuse ratios, purge count, Cachetag commits where available, and capture quality:

```sh
./xkey_workload_report.py summarize ./xkey-workload-20260730-12345
```

Make a new aggregate-only copy. This re-allowlists samples and removes traces, stderr, exact-time/identifier fields, and HMAC fields even when the source was a diagnostic collection:

```sh
./xkey_workload_report.py redact ./xkey-workload-20260730-12345 --output ./shareable-cachetag-report
./xkey_workload_report.py inspect ./shareable-cachetag-report
```

Deletion is intentionally guarded. The target must be a real directory with `manifest.json`, cannot be the filesystem root, home, or current directory, and requires `delete:` plus the exact basename:

```sh
./xkey_workload_report.py delete ./xkey-workload-20260730-12345 --confirm delete:xkey-workload-20260730-12345
```

Successful deletion is permanent. None of these commands uploads anything.

## Weekly systemd example

The examples in `examples/systemd/` run one bounded 24-hour Cachetag collection weekly with up to six hours of schedule jitter. Copy and review them first:

```sh
sudo install -d -m 0700 -o vinyl -g vinyl /var/lib/xkey-workload-collector
sudo install -m 0644 examples/systemd/xkey-workload-collector.service /etc/systemd/system/
sudo install -m 0644 examples/systemd/xkey-workload-collector.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now xkey-workload-collector.timer
systemctl list-timers xkey-workload-collector.timer
```

Adapt `User`, `Group`, `WorkingDirectory`, `ReadWritePaths`, tool suite, VMOD mode, and duration to the host. The service account needs read access to the target cache shared memory and write access only to the report directory. `UMask=0077`, `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome=true`, `PrivateTmp=true`, a 25-hour runtime cap, `Persistent=true`, and timer jitter are included. The timer only creates local reports; review and share them manually.
