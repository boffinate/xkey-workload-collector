#!/bin/sh
# Collect privacy-preserving XKey workload data from either renamed Vinyl Cache
# tools or the original Varnish Cache tools.

set -eu

usage() {
	cat <<'EOF'
Usage: ./collect-xkey-workload.sh [options]
       ./collect-xkey-workload.sh --print-vcl [options]

Collect VSC snapshots plus an optional HMAC-anonymised XKey event trace.
Raw URLs, raw tag values, request headers, and the HMAC secret are never
written to the result directory.

Options:
  --output DIR             Result directory (default: ./xkey-workload-UTC)
  --duration SECONDS       0 means run until interrupted (default: 86400)
  --interval SECONDS       VSC sampling interval (default: 60)
  --instance NAME          Pass -n NAME to cache tools
  --suite auto|vinyl|varnish
                            Command family (default: auto)
  --node-id ID             Opaque trace node identifier (default: local)
  --tag-header HEADER      Backend tag header (default: xkey)
  --purge-header HEADER    Purge request header (default: xkey-purge)
  --separator xkey|comma   xkey means comma or whitespace (default: xkey)
  --hmac-key-file FILE     Use a private HMAC key instead of the default
                            persistent local key; it is never copied
  --no-events              Collect VSC snapshots only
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
instance=
suite=auto
node_id=local
tag_header=xkey
purge_header=xkey-purge
separator=xkey
hmac_key_file=
events=1
print_vcl=0

while [ $# -gt 0 ]; do
	case $1 in
		--output) output=$2; shift 2 ;;
		--duration) duration=$2; shift 2 ;;
		--interval) interval=$2; shift 2 ;;
		--instance) instance=$2; shift 2 ;;
		--suite) suite=$2; shift 2 ;;
		--node-id) node_id=$2; shift 2 ;;
		--tag-header) tag_header=$2; shift 2 ;;
		--purge-header) purge_header=$2; shift 2 ;;
		--separator) separator=$2; shift 2 ;;
		--hmac-key-file) hmac_key_file=$2; shift 2 ;;
		--no-events) events=0; shift ;;
		--print-vcl) print_vcl=1; shift ;;
		-h|--help) usage; exit 0 ;;
		*) die "unknown option: $1" ;;
	esac
done

case $suite in auto|vinyl|varnish) ;; *) die "--suite must be auto, vinyl, or varnish" ;; esac
case $separator in xkey|comma) ;; *) die "--separator must be xkey or comma" ;; esac
case $duration in *[!0-9]*|'') die "--duration must be a non-negative integer" ;; esac
case $interval in *[!0-9]*|'') die "--interval must be a positive integer" ;; esac
[ "$interval" -gt 0 ] || die "--interval must be greater than zero"

if [ "$print_vcl" -eq 1 ]; then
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
[ -r "$helper" ] || die "missing helper: $helper"
command -v python3 >/dev/null 2>&1 || die "python3 is required"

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
	output=./xkey-workload-$(date -u +%Y%m%dT%H%M%SZ)
fi
[ ! -e "$output" ] || die "output path already exists: $output"
mkdir -p "$output/samples"

run_stat() {
	if [ -n "$instance" ]; then "$stat_cmd" -n "$instance" -1 -j; else "$stat_cmd" -1 -j; fi
}
run_ncsa() {
	if [ -n "$instance" ]; then "$ncsa_cmd" -n "$instance" -c -b -j -F "$1"; else "$ncsa_cmd" -c -b -j -F "$1"; fi
}
run_log() {
	if [ -n "$instance" ]; then "$log_cmd" -n "$instance" -g raw -i ExpKill; else "$log_cmd" -g raw -i ExpKill; fi
}

write_hmac_key() {
	if command -v openssl >/dev/null 2>&1; then
		openssl rand -hex 32 > "$1"
	else
		od -An -N32 -tx1 /dev/urandom | tr -d ' \n' > "$1"
	fi
}

if [ -n "$hmac_key_file" ]; then
	[ -r "$hmac_key_file" ] || die "cannot read HMAC key file: $hmac_key_file"
	key_status=supplied
else
	state_home=${XDG_STATE_HOME:-${HOME:?HOME is required when --hmac-key-file is omitted}/.local/state}
	key_dir=$state_home/xkey-workload-collector
	hmac_key_file=$key_dir/hmac.key
	(umask 077 && mkdir -p "$key_dir") || die "cannot create key directory: $key_dir"
	chmod 700 "$key_dir" || die "cannot protect key directory: $key_dir"
	if [ -e "$hmac_key_file" ]; then
		[ -f "$hmac_key_file" ] && [ -r "$hmac_key_file" ] || die "default HMAC key is not a readable regular file: $hmac_key_file"
		chmod 600 "$hmac_key_file" || die "cannot protect default HMAC key: $hmac_key_file"
		key_status=reused
	else
		key_temp=$key_dir/.hmac.key.$$
		(umask 077 && write_hmac_key "$key_temp") || die "cannot create default HMAC key"
		chmod 600 "$key_temp"
		if ln "$key_temp" "$hmac_key_file" 2>/dev/null; then
			key_status=created
		else
			[ -f "$hmac_key_file" ] && [ -r "$hmac_key_file" ] || die "cannot create default HMAC key: $hmac_key_file"
			chmod 600 "$hmac_key_file" || die "cannot protect default HMAC key: $hmac_key_file"
			key_status=reused
		fi
		rm -f "$key_temp"
	fi
fi

case $key_status in
	created) echo "collect-xkey-workload: created persistent HMAC key at $hmac_key_file" >&2 ;;
	reused) echo "collect-xkey-workload: reusing persistent HMAC key at $hmac_key_file" >&2 ;;
	supplied) echo "collect-xkey-workload: using supplied HMAC key at $hmac_key_file" >&2 ;;
esac

event_pid=
removal_pid=
cleanup() {
	status=$?
	[ -z "$event_pid" ] || kill "$event_pid" 2>/dev/null || true
	[ -z "$removal_pid" ] || kill "$removal_pid" 2>/dev/null || true
	[ -z "$event_pid" ] || wait "$event_pid" 2>/dev/null || true
	[ -z "$removal_pid" ] || wait "$removal_pid" 2>/dev/null || true
	python3 "$helper" summary --trace "$output/events.jsonl" --output "$output/summary.json" --node-id "$node_id" 2>>"$output/collector.stderr" || true
	exit "$status"
}
trap cleanup 0 HUP INT TERM

printf '%s\n' \
	"XKey workload collection" \
	"" \
	"Suite: $suite_name" \
	"Node ID: $node_id" \
	"Tag header: $tag_header" \
	"Purge header: $purge_header" \
	"Separator: $separator" \
	"HMAC key source: $key_status; the key itself is not included" \
	"" \
	"samples/*.json are complete VSC snapshots (MAIN.*, XKEY.*, storage, and VMOD counters)." \
	"events.jsonl contains only HMACed IDs and numeric metadata; it is an observed fill/event cohort, not a complete live-cache inventory." \
	"The HMAC secret is intentionally absent from this directory." > "$output/README.txt"
printf '{"schema_version":1,"suite":"%s","node_id":"%s","started_at":"%s"}\n' "$suite_name" "$node_id" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > "$output/manifest.json"

run_stat > "$output/samples/000000-start.json" 2>>"$output/collector.stderr" || die "initial stat snapshot failed"

if [ "$events" -eq 1 ]; then
	format=$(printf '{"timestamp":"%%{usec}t","side":"%%{%s:side}x","vxid":"%%{%s:vxid}x","event":"%%{VCL_Log:xkey-workload}x"}' "$extended_name" "$extended_name")
	run_ncsa "$format" 2>>"$output/collector.stderr" | python3 "$helper" events --hmac-key-file "$hmac_key_file" --output "$output/events.jsonl" --node-id "$node_id" --separator "$separator" 2>>"$output/collector.stderr" &
	event_pid=$!
	run_log 2>>"$output/collector.stderr" | python3 "$helper" removals --hmac-key-file "$hmac_key_file" --output "$output/events.jsonl" --node-id "$node_id" 2>>"$output/collector.stderr" &
	removal_pid=$!
fi

sample=1
elapsed=0
while [ "$duration" -eq 0 ] || [ "$elapsed" -lt "$duration" ]; do
	sleep "$interval"
	elapsed=$((elapsed + interval))
	name=$(printf '%06d' "$sample")
	run_stat > "$output/samples/$name.json" 2>>"$output/collector.stderr" || true
	sample=$((sample + 1))
done
run_stat > "$output/samples/999999-end.json" 2>>"$output/collector.stderr" || true
