# --- Installed system --------------------------------------------------------

# system_prepare copies the gateOS system files from the installation medium
# to the installed system and writes the configuration files.
system_prepare() {
	print "gateOS: preparing the system"
	medium_copy gateos/system $TARGET || return 1
	print -r -- "BRAND=$(shell_quote "$BRAND")" >$TARGET$CONF_ETC/brand &&
		conf_install || return 1
}

# system_configure lets gateos-config configure the installed system and
# installs the extensions; then gateos-config renders once more, so that
# the templates take precedence over files the extensions wrote.
system_configure() {
	print "gateOS: configuring the system"
	GATEOS_INSTALLING=yes chroot $TARGET /usr/local/sbin/gateos-config install &&
		extensions_install &&
		GATEOS_INSTALLING=yes chroot $TARGET /usr/local/sbin/gateos-config render
}

# system_flush writes everything to the disk: once the screen says that the
# installation is complete, somebody may switch the computer off instead of
# restarting it. Unlike sync(8), the change to read-only waits for the end.
system_flush() {
	typeset _dev _on _dir _rest
	print "gateOS: writing the data to the disk"
	mount >/tmp/mounted || return 1
	while read _dev _on _dir _rest; do
		[[ $_dir == $TARGET || $_dir == $TARGET/* ]] || continue
		mount -urf $_dir || return 1
	done </tmp/mounted
}

# medium_copy <directory on the medium> <target> copies a directory tree of
# the installation medium, keeping owners and modes. A read error of the
# medium counts like one of the disk.
medium_copy() {
	typeset _dev=${MEDIUM:-$MEDIUM_CD} _rc
	mount -r /dev/${_dev}a /mnt2 || return 1
	(set -o pipefail; (cd /mnt2/$1 && tar -cf - .) | (cd $2 && tar -xpf -))
	_rc=$?
	umount /mnt2
	return $_rc
}
