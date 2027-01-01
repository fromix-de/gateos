#!/bin/sh
#
# Builds the tests of all Go modules of the workspace for OpenBSD/amd64 and
# packs them with the files they read. Runs where the products are built, so
# that the tests also cover code that only exists on OpenBSD.
#
#	sh gateos/tests/openbsd-tests.sh [module ...]
#
# Result: gateos/test/out/openbsd-tests.tgz. On OpenBSD, as a regular user:
#
#	tar -xzf openbsd-tests.tgz && ksh openbsd-tests/run.ksh
#
# run.ksh changes nothing outside its directory and TMPDIR. It lists the
# packages and ends with status 1 if one fails; logs are in openbsd-tests/log.

set -eu
root=$(cd -- "$(dirname -- "$0")/../.." && pwd)
out=$root/gateos/test/out
dir=$out/openbsd-tests
[ $# -gt 0 ] || set -- libgate gateos patchgate sysloggate

rm -rf "$dir"
mkdir -p "$dir/src" "$dir/bin"
cd "$root"
export GOOS=openbsd GOARCH=amd64 CGO_ENABLED=0
: >"$dir/packages"
for module in libgate gateos patchgate sysloggate; do
	# The files of the working tree without what git ignores: tests of one
	# module read files of another one.
	(cd "$module" && git ls-files -co --exclude-standard -z |
		while IFS= read -r -d '' f; do [ ! -f "$f" ] || printf '%s\0' "$f"; done |
		tar --null -T - -cf -) | (mkdir "$dir/src/$module" && cd "$dir/src/$module" && tar -xf -)
done
for module; do
	(cd "$module" && go list -f '{{if or .TestGoFiles .XTestGoFiles}}{{.Name}}{{"\t"}}{{.ImportPath}}{{end}}' ./...) |
		sed '/^$/d' >"$dir/list"
	# Only packages with tests: their programs are named after the last element
	# of the path, which others may share.
	(cd "$module" && cut -f 2 "$dir/list" | xargs go test -trimpath -ldflags='-s -w' -c -o "$dir/bin/$module/")
	while IFS="$(printf '\t')" read -r _ path; do
		sub=${path#github.com/fromix-de/"$module"}
		printf '%s\t%s\n' "$module$sub" "$module/$(basename "$path").test" >>"$dir/packages"
	done <"$dir/list"
done
rm "$dir/list"
cat >"$dir/run.ksh" <<'RUN'
#!/bin/ksh
# Runs the tests packed by gateos/tests/openbsd-tests.sh.
cd -- "$(dirname -- "$0")" || exit 1
[[ $(uname -s) == OpenBSD ]] || { print -u2 "run.ksh: needs OpenBSD"; exit 1; }
(($(id -u) != 0)) || { print -u2 "run.ksh: run it as a regular user"; exit 1; }
base=$PWD failed=0 count=0
mkdir -p log
chmod -R u+x bin # lost when packed on Windows
while IFS='	' read -r dir bin; do
	log=$base/log/$(print -r -- "$dir" | tr / _).log
	((count += 1))
	if (cd "src/$dir" && "$base/bin/$bin" -test.timeout 5m) >"$log" 2>&1 </dev/null; then
		printf '%-6s %s\n' ok "$dir"
	else
		((failed += 1))
		printf '%-6s %s\n' FAILED "$dir"
		grep -E '^ *--- FAIL|^panic:|^ +[a-z_]+\.go:[0-9]+:' "$log" | head -n 20
	fi
done <packages
print "$count packages, $failed failed"
((failed == 0))
RUN
tar -czf "$out/openbsd-tests.tgz" -C "$out" openbsd-tests
rm -rf "$dir"
echo "$out/openbsd-tests.tgz"
