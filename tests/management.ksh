#!/bin/ksh
# Isolated OpenBSD helper with both IPv4 sources. TCP only, no authentication.
set -eu
export LC_ALL=C
[[ $# = 3 && $2 != "$3" ]] || { echo "usage: $0 destination allowed blocked" >&2; exit 2; }
for ip in "$@"; do
	[[ -n $ip && $ip != *[!0-9.]* ]] || exit 2
done
for port in 22 8443; do
	nc -4 -nz -w 3 -s "$2" "$1" "$port" || { echo "$port positive failed" >&2; exit 1; }
	if msg=$(nc -4 -nzv -w 3 -s "$3" "$1" "$port" 2>&1); then
		echo "$port unexpected access" >&2
		exit 1
	fi
	# A missing source address, refused connection or bad route proves no drop.
	[[ $msg = *"Operation timed out" ]] || { echo "$port inconclusive" >&2; exit 1; }
	echo "$port allowed / timeout"
done
