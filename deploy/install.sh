#!/bin/ksh
#
# Updates gateOS on an installed appliance: gatectl, its manual page, the
# scripts and the templates of the configuration. Runs as root from the
# unpacked, verified package; gatectl update product does both.
#
# The packet filter files follow the new templates only where they hold no
# local changes. A file with local changes stays as it is; the new version is
# written next to it as <file>.gateos-new. The previous files are saved to
# /var/backups/gateos first.

set -eu
umask 022
PATH=/bin:/sbin:/usr/bin:/usr/sbin
export PATH

HERE=$(cd "$(dirname "$0")" && pwd)
TREE=$HERE/system
GATECTL=/usr/local/sbin/gatectl
MAN=/usr/local/man
BACKUP_DIR=/var/backups/gateos

fail() {
	echo "install.sh: $*" >&2
	exit 1
}

step() {
	echo "==> $*"
}

[ "$(id -u)" = 0 ] || fail "run as root"
[ "$(uname -s) $(uname -r) $(uname -m)" = "OpenBSD 8.0 amd64" ] ||
	fail "requires OpenBSD 8.0 amd64"
[ -f /usr/local/libexec/gateos/lib.sh ] && [ -d /etc/gateos/templates ] ||
	fail "this is not a gateOS appliance"
[ -f "$HERE/VERSION" ] && [ -f "$TREE$GATECTL" ] || fail "incomplete package"
VERSION=$(cat "$HERE/VERSION")
[ "$("$TREE$GATECTL" version)" = "$VERSION" ] || fail "gatectl has another version than the package"

step "backup of the installed files"
install -d -o root -g wheel -m 0700 "$BACKUP_DIR"
BACKUP=$BACKUP_DIR/gateos-$(date +%Y%m%d-%H%M%S).tgz
set --
for path in etc/gateos etc/pf.conf etc/pf.d etc/rc.local \
    usr/local/sbin/gatectl usr/local/sbin/gateos-config \
    usr/local/sbin/gateos-access usr/local/libexec/gateos \
    usr/local/man/man8/gatectl.8; do
	[ -e "/$path" ] && set -- "$@" "$path"
done
# Its name says that it is complete: gatectl restores what it finds there.
if ! (umask 077 && tar -czf "$BACKUP.partial" -C / "$@"); then
	rm -f "$BACKUP.partial"
	fail "backup failed, nothing changed"
fi
mv "$BACKUP.partial" "$BACKUP"
echo "    $BACKUP"

# The new rules may need new destinations; they are written first.
step "packet filter"
"$TREE$GATECTL" sync
"$TREE$GATECTL" _templates

step "files"
(cd "$TREE" && find . -type d ! -name . | sed 's,^\./,,') | while read -r dir; do
	case $dir in etc/gateos/extensions/*) continue ;; esac
	[ -d "/$dir" ] || install -d -o root -g wheel -m 755 "/$dir"
done
(cd "$TREE" && find . -type f | sed 's,^\./,,') | while read -r file; do
	case $file in
	usr/local/sbin/* | usr/local/libexec/gateos/firstboot) mode=555 ;;
	usr/local/*) mode=444 ;;
	etc/signify/*)
		# A key that is already trusted is never replaced.
		[ -e "/$file" ] && continue
		mode=444
		;;
	etc/gateos/extensions/*)
		# The package holds the templates of every profile.
		profile=${file#etc/gateos/extensions/}
		[ -d "/etc/gateos/extensions/${profile%%/*}" ] || continue
		mode=644
		;;
	*) mode=644 ;;
	esac
	install -S -o root -g wheel -m "$mode" "$TREE/$file" "/$file"
done

# A power failure now must not leave damaged programs.
sync

step "start of the system"
"$GATECTL" _startup
makewhatis "$MAN" || true

echo "gateOS $VERSION installed"
