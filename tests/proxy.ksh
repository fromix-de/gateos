#!/bin/ksh
# Controlled HTTP origin serves a single marker line at /check. Use fresh names.
set -eu
[[ $# = 4 && $2 != "$3" ]] || { echo "usage: $0 proxy allowed blocked marker" >&2; exit 2; }
[[ -n $1 && $1 != *[!0-9.]* && -n $4 ]] || exit 2
for h in "$2" "$3"; do
	[[ -n $h && $h != *[!a-zA-Z0-9.-]* ]] || exit 2
	reply=$(printf 'GET http://%s/check HTTP/1.0\r\nHost: %s\r\nCache-Control: no-cache\r\n\r\n' "$h" "$h" |
	    nc -4 -n -w 45 "$1" 3128) || exit 1
	print -r -- "$reply" | awk -v ok="$([[ $h = "$2" ]] && echo 1 || echo 0)" -v marker="$4" '
		{ sub(/\r$/, "") }
		NR == 1 { status = $2 }
		!body && $1 == "X-Squid-Error:" && $2 == "ERR_ACCESS_DENIED" { denied = 1 }
		body && $0 == marker { found = 1 }
		!length { body = 1 }
		END {
			print status
			if (ok ? status != 200 || !found || denied : status != 403 || !denied || found) exit 1
		}'
done
