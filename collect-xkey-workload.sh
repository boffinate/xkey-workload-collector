#!/bin/sh
# Collect privacy-preserving XKey workload data from either renamed Vinyl Cache
# tools or the original Varnish Cache tools.

set -eu

usage() {
	cat <<'EOF'
Usage: ./collect-xkey-workload.sh [options]
       ./collect-xkey-workload.sh --print-vcl [options]

Collect an aggregate XKey or Cachetag workload report. Raw URLs, raw tag
values, request headers, and the in-memory HMAC secret are never written to
the routine result directory.

Options:
  --output DIR             Result directory (default: ./xkey-workload-DATE-PID)
  --duration SECONDS       0 means run until interrupted (default: 86400)
  --interval SECONDS       VSC sampling interval (default: 60)
  --max-output-bytes BYTES Stop before managed output exceeds this (default: 2147483648)
  --max-events COUNT       Maximum retained event records (default: 10000000)
  --min-free-bytes BYTES   Stop before free disk falls below this (default: 1073741824)
  --segment-bytes BYTES    Uncompressed bytes per gzip segment (default: 67108864)
  --event-sample-rate N    Retain one of every N parsed events (default: 1)
  --limit-action stop|drop Stop or drop records after reaching a cap (default: stop)
  --instance NAME          Pass -n NAME to cache tools
  --suite auto|vinyl|varnish
                            Command family (default: auto)
  --vmod xkey|cachetag      Instrumentation semantics (default: xkey)
  --cachetag-object NAME    Cachetag namespace object in VCL (default: tags)
  --node-id ID             Opaque diagnostic-trace node identifier (default: local)
  --tag-header HEADER      Backend tag header (default: xkey)
  --purge-header HEADER    Purge request header (default: xkey-purge)
  --separator MODE          xkey, comma, or whitespace (default: xkey for xkey;
                            comma for cachetag)
  --hmac-key-file FILE     Use a private cross-run diagnostic correlation key;
                            default is an ephemeral in-memory per-run key
  --retain-event-trace     Keep HMAC event segments (privacy-sensitive diagnostic)
  --retain-diagnostics     Keep bounded tool stderr files
  --no-events              Collect VSC snapshots only
  --dry-run                Print the exact collection/privacy plan and exit
  --print-vcl              Print instrumentation to add beside XKey calls
  -h, --help               Show help

Use --print-vcl first. Its lines do not change authorization or purge
semantics: add them alongside the existing registration and purge calls.
EOF
}

die() {
	echo "collect-xkey-workload: $*" >&2
	exit 1
}

output=
duration=86400
interval=60
max_output_bytes=2147483648
max_events=10000000
min_free_bytes=1073741824
segment_bytes=67108864
event_sample_rate=1
limit_action=stop
instance=
suite=auto
vmod=xkey
cachetag_object=tags
node_id=local
tag_header=xkey
purge_header=xkey-purge
separator=
hmac_key_file=
events=1
retain_event_trace=0
retain_diagnostics=0
dry_run=0
print_vcl=0

while [ $# -gt 0 ]; do
	case $1 in
		--output|--duration|--interval|--max-output-bytes|--max-events|--min-free-bytes|--segment-bytes|--event-sample-rate|--limit-action|--instance|--suite|--vmod|--cachetag-object|--node-id|--tag-header|--purge-header|--separator|--hmac-key-file)
			[ $# -ge 2 ] || die "$1 requires a value"
			;;
	esac
	case $1 in
		--output) output=$2; shift 2 ;;
		--duration) duration=$2; shift 2 ;;
		--interval) interval=$2; shift 2 ;;
		--max-output-bytes) max_output_bytes=$2; shift 2 ;;
		--max-events) max_events=$2; shift 2 ;;
		--min-free-bytes) min_free_bytes=$2; shift 2 ;;
		--segment-bytes) segment_bytes=$2; shift 2 ;;
		--event-sample-rate) event_sample_rate=$2; shift 2 ;;
		--limit-action) limit_action=$2; shift 2 ;;
		--instance) instance=$2; shift 2 ;;
		--suite) suite=$2; shift 2 ;;
		--vmod) vmod=$2; shift 2 ;;
		--cachetag-object) cachetag_object=$2; shift 2 ;;
		--node-id) node_id=$2; shift 2 ;;
		--tag-header) tag_header=$2; shift 2 ;;
		--purge-header) purge_header=$2; shift 2 ;;
		--separator) separator=$2; shift 2 ;;
		--hmac-key-file) hmac_key_file=$2; shift 2 ;;
		--retain-event-trace) retain_event_trace=1; shift ;;
		--retain-diagnostics) retain_diagnostics=1; shift ;;
		--no-events) events=0; shift ;;
		--dry-run) dry_run=1; shift ;;
		--print-vcl) print_vcl=1; shift ;;
		-h|--help) usage; exit 0 ;;
		*) die "unknown option: $1" ;;
	esac
done

case $suite in auto|vinyl|varnish) ;; *) die "--suite must be auto, vinyl, or varnish" ;; esac
case $vmod in xkey|cachetag) ;; *) die "--vmod must be xkey or cachetag" ;; esac
[ "$vmod" != cachetag ] || [ "$suite" != varnish ] || die "cachetag mode requires Vinyl Cache tools"
if [ -z "$separator" ]; then
	case $vmod in xkey) separator=xkey ;; cachetag) separator=comma ;; esac
fi
case $separator in xkey|comma|whitespace) ;; *) die "--separator must be xkey, comma, or whitespace" ;; esac
[ "$vmod" = xkey ] || [ "$separator" != xkey ] || die "cachetag mode needs --separator comma or whitespace"
case $limit_action in stop|drop) ;; *) die "--limit-action must be stop or drop" ;; esac
case $duration in *[!0-9]*|'') die "--duration must be a non-negative integer" ;; esac
case $interval in *[!0-9]*|'') die "--interval must be a positive integer" ;; esac
[ "$interval" -gt 0 ] || die "--interval must be greater than zero"
for value in "$max_output_bytes" "$max_events" "$min_free_bytes" "$segment_bytes" "$event_sample_rate"; do
	case $value in *[!0-9]*|'') die "collection limits must be non-negative integers" ;; esac
done
[ "$max_output_bytes" -gt 0 ] || die "--max-output-bytes must be greater than zero"
[ "$max_events" -gt 0 ] || die "--max-events must be greater than zero"
[ "$segment_bytes" -gt 0 ] || die "--segment-bytes must be greater than zero"
[ "$event_sample_rate" -gt 0 ] || die "--event-sample-rate must be greater than zero"

case $tag_header in [A-Za-z0-9]*) ;; *) die "--tag-header contains characters unsafe for generated VCL" ;; esac
case $tag_header in *[!A-Za-z0-9_-]*) die "--tag-header contains characters unsafe for generated VCL" ;; esac
case $purge_header in [A-Za-z0-9]*) ;; *) die "--purge-header contains characters unsafe for generated VCL" ;; esac
case $purge_header in *[!A-Za-z0-9_-]*) die "--purge-header contains characters unsafe for generated VCL" ;; esac
case $cachetag_object in [A-Za-z_]* ) ;; *) die "--cachetag-object must be a VCL identifier" ;; esac
case $cachetag_object in *[!A-Za-z0-9_]*) die "--cachetag-object must be a VCL identifier" ;; esac
[ "$dry_run" -eq 0 ] || [ "$print_vcl" -eq 0 ] || die "--dry-run and --print-vcl are separate actions"

if [ "$print_vcl" -eq 1 ]; then
	if [ "$vmod" = cachetag ]; then
		case $separator in comma) cachetag_sep="," ;; whitespace) cachetag_sep=" " ;; esac
		cat <<EOF
# Cachetag mode. These records describe registration attempts; successful
# committed fills are counted separately from Cachetag VSC counter deltas.
# Log immediately before the existing add_header() call.
if (beresp.http.$tag_header) {
    std.log("cachetag-workload:registration_attempt " + bereq.xid + " " + beresp.ttl + " " + beresp.grace + " " + beresp.keep + " " + beresp.http.Content-Length + " " + beresp.http.$tag_header);
    $cachetag_object.add_header(beresp.http.$tag_header, sep = "$cachetag_sep");
}

# For an existing direct add(), use one record per call instead:
# std.log("cachetag-workload:registration_attempt_direct " + bereq.xid + " " + beresp.ttl + " " + beresp.grace + " " + beresp.keep + " " + beresp.http.Content-Length + " " + beresp.http.$tag_header);
# $cachetag_object.add(beresp.http.$tag_header);

# At an existing hard purge_header() call, retain authorization and response
# handling. -1 means every tag was published; it is not an object count.
set req.http.Cachetag-Workload-Result = $cachetag_object.purge_header(req.http.$purge_header, sep = "$cachetag_sep", mode = hard);
std.log("cachetag-workload:purge " + req.xid + " header hard " + req.http.Cachetag-Workload-Result + " " + req.http.$purge_header);
unset req.http.Cachetag-Workload-Result;

# Soft purge_header() equivalent:
set req.http.Cachetag-Workload-Result = $cachetag_object.purge_header(req.http.$purge_header, sep = "$cachetag_sep", mode = soft);
std.log("cachetag-workload:purge " + req.xid + " header soft " + req.http.Cachetag-Workload-Result + " " + req.http.$purge_header);
unset req.http.Cachetag-Workload-Result;

# For an existing single-tag purge(), log operation "direct" instead:
# set req.http.Cachetag-Workload-Result = $cachetag_object.purge(req.http.$purge_header, mode = hard);
# std.log("cachetag-workload:purge " + req.xid + " direct hard " + req.http.Cachetag-Workload-Result + " " + req.http.$purge_header);
# unset req.http.Cachetag-Workload-Result;
EOF
		exit 0
	fi
	cat <<EOF
# Add this in vcl_backend_response, before removing $tag_header:
if (beresp.http.$tag_header) {
    std.log("xkey-workload:insert " + bereq.xid + " " + beresp.ttl + " " + beresp.grace + " " + beresp.keep + " " + beresp.http.Content-Length + " " + beresp.http.$tag_header);
}

# At each existing hard XKey purge call, retain your authorization and response
# handling but log after the call. The temporary request header is unset before
# the request can leave VCL.
set req.http.XKey-Workload-Purged = xkey.purge(req.http.$purge_header);
std.log("xkey-workload:purge " + req.xid + " hard " + req.http.XKey-Workload-Purged + " " + req.http.$purge_header);
unset req.http.XKey-Workload-Purged;

# Soft purge equivalent:
set req.http.XKey-Workload-Purged = xkey.softpurge(req.http.$purge_header);
std.log("xkey-workload:purge " + req.xid + " soft " + req.http.XKey-Workload-Purged + " " + req.http.$purge_header);
unset req.http.XKey-Workload-Purged;
EOF
	exit 0
fi

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
helper=$script_dir/xkey_workload_trace.py
collector=$script_dir/xkey_workload_collector.py
reporter=$script_dir/xkey_workload_report.py
[ -r "$helper" ] || die "missing helper: $helper"
[ -r "$collector" ] || die "missing supervisor: $collector"
[ -r "$reporter" ] || die "missing report tool: $reporter"
command -v python3 >/dev/null 2>&1 || die "python3 is required"

if [ "$dry_run" -eq 1 ]; then
	event_arg=--events
	[ "$events" -eq 1 ] || event_arg=--no-events
	retain_event_arg=
	retain_diagnostics_arg=
	hmac_arg=
	[ "$retain_event_trace" -eq 0 ] || retain_event_arg=--retain-event-trace
	[ "$retain_diagnostics" -eq 0 ] || retain_diagnostics_arg=--retain-diagnostics
	[ -z "$hmac_key_file" ] || hmac_arg=--hmac-key-file=$hmac_key_file
	exec python3 "$reporter" dry-run --vmod "$vmod" --suite "$suite" --duration "$duration" --interval "$interval" --max-output-bytes "$max_output_bytes" --max-events "$max_events" --min-free-bytes "$min_free_bytes" "$event_arg" $retain_event_arg $retain_diagnostics_arg $hmac_arg
fi

find_command() {
	for candidate in "$@"; do
		if command -v "$candidate" >/dev/null 2>&1; then
			command -v "$candidate"
			return 0
		fi
	done
	return 1
}

case $suite in
	vinyl)
		stat_cmd=$(find_command vinylstat) || die "vinylstat is not on PATH"
		if [ "$events" -eq 1 ]; then
			ncsa_cmd=$(find_command vinylncsa) || die "vinylncsa is not on PATH"
			log_cmd=$(find_command vinyllog) || die "vinyllog is not on PATH"
		fi
		suite_name=vinyl
		extended_name=Vinyl
		;;
	varnish)
		stat_cmd=$(find_command varnishstat) || die "varnishstat is not on PATH"
		if [ "$events" -eq 1 ]; then
			ncsa_cmd=$(find_command varnishncsa) || die "varnishncsa is not on PATH"
			log_cmd=$(find_command varnishlog) || die "varnishlog is not on PATH"
		fi
		suite_name=varnish
		extended_name=Varnish
		;;
	auto)
		if stat_cmd=$(find_command vinylstat); then
			if [ "$events" -eq 1 ]; then
				ncsa_cmd=$(find_command vinylncsa) || die "vinylstat found but vinylncsa is not on PATH"
				log_cmd=$(find_command vinyllog) || die "vinylstat found but vinyllog is not on PATH"
			fi
			suite_name=vinyl
			extended_name=Vinyl
		else
			stat_cmd=$(find_command varnishstat) || die "neither vinylstat nor varnishstat is on PATH"
			if [ "$events" -eq 1 ]; then
				ncsa_cmd=$(find_command varnishncsa) || die "varnishstat found but varnishncsa is not on PATH"
				log_cmd=$(find_command varnishlog) || die "varnishstat found but varnishlog is not on PATH"
			fi
			suite_name=varnish
			extended_name=Varnish
		fi
		;;
esac

if [ -z "$output" ]; then
	output=./xkey-workload-$(date -u +%Y%m%d)-$$
fi

if [ -n "$hmac_key_file" ]; then
	[ -r "$hmac_key_file" ] || die "cannot read HMAC key file: $hmac_key_file"
	echo "collect-xkey-workload: using supplied diagnostic correlation key at $hmac_key_file" >&2
else
	echo "collect-xkey-workload: using an ephemeral in-memory correlation key" >&2
fi

retain_event_arg=
retain_diagnostics_arg=
[ "$retain_event_trace" -eq 0 ] || retain_event_arg=--retain-event-trace
[ "$retain_diagnostics" -eq 0 ] || retain_diagnostics_arg=--retain-diagnostics

if [ "$events" -eq 1 ]; then
	exec python3 "$collector" --output "$output" --duration "$duration" --interval "$interval" --instance "$instance" --suite "$suite_name" --vmod "$vmod" --extended-name "$extended_name" --node-id "$node_id" --separator "$separator" --hmac-key-file "$hmac_key_file" --stat-command "$stat_cmd" --ncsa-command "$ncsa_cmd" --log-command "$log_cmd" --events --max-output-bytes "$max_output_bytes" --max-events "$max_events" --min-free-bytes "$min_free_bytes" --segment-bytes "$segment_bytes" --event-sample-rate "$event_sample_rate" --limit-action "$limit_action" $retain_event_arg $retain_diagnostics_arg
fi
exec python3 "$collector" --output "$output" --duration "$duration" --interval "$interval" --instance "$instance" --suite "$suite_name" --vmod "$vmod" --extended-name "$extended_name" --node-id "$node_id" --separator "$separator" --hmac-key-file "$hmac_key_file" --stat-command "$stat_cmd" --no-events --max-output-bytes "$max_output_bytes" --max-events "$max_events" --min-free-bytes "$min_free_bytes" --segment-bytes "$segment_bytes" --event-sample-rate "$event_sample_rate" --limit-action "$limit_action" $retain_event_arg $retain_diagnostics_arg
