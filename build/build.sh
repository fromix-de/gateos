#!/bin/ksh
#
# Builds the gateOS installation media on OpenBSD: an ISO image and a USB
# image, both booting by BIOS and UEFI. Follows src/distrib/amd64/ramdisk_cd
# and src/distrib/amd64/iso of OpenBSD. Runs as a regular user; privileged
# steps use doas.
#
#	ksh build/build.sh [fetch | ramdisk | media | all]
#	ksh build/build.sh release <version>
#	ksh build/build.sh package <version>
#
#	fetch    download the sets of this release and verify them with signify,
#	         and the packages of the extensions with their dependencies
#	ramdisk  build bsd.rd with the gateOS files in its ramdisk
#	media    build the ISO and the USB image from the sets and bsd.rd
#	offline-iso  verify staged sets, then build the development ISO only
#	all      all of the above (default)
#   release  build the product ISO, sources and license notes.
#   package  build the update package of gateOS: gatectl, scripts and templates.
# Run on OpenBSD 8.0 amd64 with the verified product bundle and its
# SHA256 file in build/bundles. No product code is compiled here.
# WORKDIR defaults to ~/gateos-build. MIRROR defaults to /etc/installurl.

set -eu
umask 022

OSREV=$(uname -r)
OSrev=$(echo "$OSREV" | tr -d .)
ARCH=$(uname -m)
REPO=$(cd -- "$(dirname -- "$0")/.." && pwd)
WORKDIR=${WORKDIR:-$HOME/gateos-build}
MIRROR=${MIRROR:-$(sed -n '/^[^#]/{p;q;}' /etc/installurl)}
DIST=$WORKDIR/dist/$OSREV/$ARCH
PKGDIST=$WORKDIR/dist/$OSREV/packages/$ARCH
PKGMIRROR=$MIRROR/$OSREV/packages/$ARCH
STABLEMIRROR=$MIRROR/$OSREV/packages-stable/$ARCH
PORTSCVS=${PORTSCVS:-anoncvs@anoncvs.eu.openbsd.org:/cvs}
WORK=$WORKDIR/work
OUT=$WORKDIR/out
PUBKEY=/etc/signify/openbsd-$OSrev-base.pub
# Mirror of the source files (distfiles) of the ports.
DISTFILES=https://ftp.openbsd.org/pub/OpenBSD/distfiles
# Profile of the medium (profiles/README.md); gateos has no product.
PRODUCT=${PRODUCT:-gateos}
[[ $PRODUCT == +([a-z]) ]] || { echo "Invalid PRODUCT" >&2; exit 1; }
PROFILE=$REPO/profiles/$PRODUCT
[[ $OSREV == 8.0 && $ARCH == amd64 ]] || { echo "Expected OpenBSD 8.0 amd64" >&2; exit 1; }
if [[ ! -f $PROFILE/extension.conf ]] ||
    [[ $PRODUCT != gateos && ! -f $PROFILE/install ]]; then
	echo "Unknown or incomplete profile $PRODUCT" >&2
	exit 1
fi
IMAGE_VERSION=dev
# Name shown by the installer and the access notes; name and labels of the
# media. "release" sets the version.
BRAND=$(TITLE=; . "$PROFILE/extension.conf"; echo "$TITLE")
MEDIA_NAME=$PRODUCT-install$OSrev
MEDIA_LABEL="$BRAND $OSREV $ARCH Install CD"
# Directory with the bundles of the extensions, built by the product build.
BUNDLES=$REPO/build/bundles
# Packages of the medium, one list for each profile.
PACKAGES_LIST=$PKGDIST/packages.$PRODUCT.list

# Only the sets the installer installs (answers.sh: "-all bsd* base* man*").
# install.sub asks for confirmation without INSTALL.$ARCH and installs
# BUILDINFO as /var/db/installed.BUILDINFO.
SETS="BUILDINFO INSTALL.$ARCH bsd bsd.mp bsd.rd base$OSrev.tgz man$OSrev.tgz"
# The gateOS installer on the media. The sets stay exactly as released,
# with SHA256.sig, so that install.sub verifies every set it installs with
# the signify key of OpenBSD; the modified bsd.rd therefore lives outside
# the sets directory.
RAMDISK=gateos/bsd.rd
EFIBOOT="/usr/mdec/BOOTX64.EFI /usr/mdec/BOOTIA32.EFI"
MSDOSSIZE=960		# sectors of the EFI system partition of the USB image
EFICDBOOTSIZE=350K	# size of the EFI boot image of the ISO

# Attached vnd devices and mount points, released by cleanup.
VNDS=""
MOUNTS=""

step() {
	echo "==> $*"
}

# vnd_attach <file> attaches the file to a free vnd device and sets VND.
vnd_attach() {
	VND=$(doas vnconfig -v "$1")
	VNDS="$VND $VNDS"
}

vnd_detach() {
	doas vnconfig -u "$1"
	VNDS=$(echo " $VNDS " | sed "s| $1 | |")
}

# mount_at <dir> <mount arguments> mounts and remembers the mount point.
mount_at() {
	typeset _dir=$1
	shift
	doas mount "$@" "$_dir"
	MOUNTS="$_dir $MOUNTS"
}

unmount() {
	doas umount "$1"
	MOUNTS=$(echo " $MOUNTS " | sed "s| $1 | |")
}

cleanup() {
	typeset _m _v
	set +e
	for _m in $MOUNTS; do
		doas umount "$_m"
	done
	for _v in $VNDS; do
		doas vnconfig -u "$_v"
	done
}

# copy_tree <from> <to> copies a directory tree as root, keeping owners,
# modes, hard links and device nodes.
copy_tree() {
	(set -o pipefail; doas tar -C "$1" -cf - . | doas tar -C "$2" -xpf -)
}

# fetch downloads missing sets and verifies all of them against the signed
# SHA256.sig of the release.
fetch() {
	typeset _f
	step "fetch sets of OpenBSD $OSREV/$ARCH"
	mkdir -p "$DIST"
	cd "$DIST"
	ftp -V -o SHA256.sig "$MIRROR/$OSREV/$ARCH/SHA256.sig"
	for _f in $SETS; do
		if [[ ! -f $_f ]]; then
			ftp -V -o "$_f.part" "$MIRROR/$OSREV/$ARCH/$_f"
			mv "$_f.part" "$_f"
		fi
	done
	signify -C -p "$PUBKEY" -x SHA256.sig $SETS
	cd "$REPO"
}

# extension_value <directory> <variable> prints a variable of an
# extension.conf.
extension_value() {
	(eval "$2="; . "$1/extension.conf"; eval "echo \$$2")
}

# has_product succeeds if the medium contains a product.
has_product() {
	[[ $PRODUCT != gateos ]]
}

# fetch_packages downloads the packages named in PACKAGES of the profile,
# their dependencies and quirks, which pkg_add looks for first. Packages with
# corrections since the release (packages-stable) take precedence. The list of
# the packages for the media is written to PACKAGES_LIST; pkg_add verifies
# their signatures during the installation.
fetch_packages() {
	typeset _stem _file
	step "fetch packages"
	mkdir -p "$PKGDIST"
	ftp -V -o "$PKGDIST/index.txt" "$PKGMIRROR/index.txt"
	ftp -V -o "$PKGDIST/stable.txt" "$STABLEMIRROR/index.txt"
	: >"$PACKAGES_LIST"
	has_product || return 0
	for _stem in quirks $(extension_value "$PROFILE" PACKAGES); do
		_file=$(awk -v stem="$_stem" '$NF ~ "^" stem "-[0-9][^-]*\\.tgz$" { print $NF }' \
			"$PKGDIST/index.txt")
		if [[ -z $_file ]]; then
			echo "build.sh: package $_stem not found" >&2
			return 1
		fi
		fetch_package "${_file%.tgz}"
	done
	sort -u -o "$PACKAGES_LIST" "$PACKAGES_LIST"
}

# stable_package <name> prints the corrected package that replaces a package
# of the release, or nothing. Of several versions (e.g. of python) the newest
# one of the same branch is taken, otherwise the newest one. Runs in $( ), so
# pipefail stays local: an error must not end in the package of the release.
stable_package() {
	typeset _stem=${1%-*} _version=${1##*-} _found
	set -o pipefail
	_version=${_version%%p[0-9]*}
	_found=$(awk -v stem="$_stem-" 'index($NF, stem) == 1 &&
	    substr($NF, length(stem) + 1) ~ /^[0-9][^-]*\.tgz$/ { print $NF }' \
	    "$PKGDIST/stable.txt" | sort -V)
	print -r -- "$_found" | awk -v branch="$_stem-${_version%.*}." '
	    { last = $0 } index($0, branch) == 1 { same = $0 }
	    END { if (same) last = same; sub(/\.tgz$/, "", last); print last }'
}

# fetch_package <name> downloads a package, or the corrected one that
# replaces it, and, recursively, its dependencies.
fetch_package() {
	typeset _dep _name _from=$STABLEMIRROR
	_name=$(stable_package "$1")
	if [[ -z $_name ]]; then
		_name=$1 _from=$PKGMIRROR
	fi
	if grep -qxF "$_name.tgz" "$PACKAGES_LIST"; then
		return 0
	fi
	if [[ ! -f $PKGDIST/$_name.tgz ]]; then
		ftp -V -o "$PKGDIST/$_name.tgz.part" "$_from/$_name.tgz"
		mv "$PKGDIST/$_name.tgz.part" "$PKGDIST/$_name.tgz"
	fi
	echo "$_name.tgz" >>"$PACKAGES_LIST"
	for _dep in $(pkg_info -f "$PKGDIST/$_name.tgz" | sed -n 's/^@depend .*:\([^:]*\)$/\1/p'); do
		fetch_package "$_dep"
	done
}

# install_script <source> <target> installs a shell script into the ramdisk
# without comment lines, like the SCRIPT keyword of
# src/distrib/miniroot/list2sh.awk. The console of the installer shows
# ISO-8859-1, so UTF-8 text is converted; a character outside ISO-8859-1
# fails the build.
install_script() {
	sed -e '/^[ 	]*#[ 	].*$/d' -e '/^[ 	]*#$/d' <"$1" | latin1 >"$WORK/script.tmp"
	doas install -o root -g wheel -m 644 "$WORK/script.tmp" "$2"
	rm "$WORK/script.tmp"
}

# latin1 converts UTF-8 from standard input to ISO-8859-1, the character set
# of the console; a character outside ISO-8859-1 fails the build.
latin1() {
	perl -MEncode -e 'local $/; print encode("iso-8859-1",
	    decode("UTF-8", <STDIN>, Encode::FB_CROAK), Encode::FB_CROAK)'
}

# install_file <mode> <source> <target> [latin1] installs a file of the
# system tree, owned by root:wheel, without carriage returns; with latin1
# converted for the console.
install_file() {
	if [[ ${4:-} == latin1 ]]; then
		tr -d '\r' <"$2" | latin1 >"$WORK/file.tmp"
	else
		tr -d '\r' <"$2" >"$WORK/file.tmp"
	fi
	doas install -o root -g wheel -m "$1" "$WORK/file.tmp" "$3"
	rm "$WORK/file.tmp"
}

# install_dir <dir> ... creates directories of the system tree.
install_dir() {
	doas install -d -o root -g wheel -m 755 "$@"
}

# install_templates <source> <dir> copies the template directory <source> to
# <dir>/templates and lists the files in <dir>/templates.list for
# gateos-config.
install_templates() {
	typeset _src=$1 _dst=$2 _f
	[[ -d $_src ]] || return 0
	(cd "$_src" && find . -type f | sed 's,^\./,,' | sort) >"$WORK/templates.list"
	while read -r _f; do
		install_dir "$(dirname "$_dst/templates/$_f")"
		install_file 644 "$_src/$_f" "$_dst/templates/$_f"
	done <"$WORK/templates.list"
	install_file 644 "$WORK/templates.list" "$_dst/templates.list"
	rm "$WORK/templates.list"
}

# install_extensions <dir> copies extension.conf and the install script of
# the profile to <dir>/extensions/<name> of the ramdisk.
install_extensions() {
	doas mkdir -p "$1/extensions/$PRODUCT"
	install_script "$PROFILE/extension.conf" "$1/extensions/$PRODUCT/extension.conf"
	has_product || return 0
	install_script "$PROFILE/install" "$1/extensions/$PRODUCT/install"
}

# stage_system <dir> <profile> ... writes the system tree with the templates
# of the profiles to <dir>: the files the installer copies to the installed
# system, owned by root:wheel with their final modes. Scripts keep their
# comments for review on the system.
stage_system() {
	typeset _root=$1 _src=$REPO/system _p _name _f _etc=$1/etc/gateos
	shift
	set -A _profiles -- "$@"
	set -- "$_root"
	install_dir "$1" "$1/usr" "$1/usr/local" "$1/usr/local/sbin" \
		"$1/usr/local/libexec" "$1/usr/local/libexec/gateos" "$1/etc" \
		"$1/etc/rc.d" "$_etc" "$_etc/extensions"
	for _f in gateos-config gateos-access; do
		install_file 555 "$_src/usr/local/sbin/$_f" "$1/usr/local/sbin/$_f"
	done
	# The system command gatectl is part of every medium. Binary commands
	# must bypass install_file, which strips carriage returns.
	_f=gatectl
	if [[ ! -f $BUNDLES/$_f || -L $BUNDLES/$_f ]]; then
		echo "$BUNDLES/$_f fehlt" >&2
		exit 1
	fi
	(cd "$BUNDLES" && sha256 -C "$_f.sha256" "$_f") || exit 1
	doas install -o root -g wheel -m 555 "$BUNDLES/$_f" "$1/usr/local/sbin/$_f"
	cmp "$BUNDLES/$_f" "$1/usr/local/sbin/$_f" || exit 1
	install_dir "$1/usr/local/man" "$1/usr/local/man/man8"
	install_file 444 "$_src/usr/local/man/man8/gatectl.8" \
		"$1/usr/local/man/man8/gatectl.8"
	# Public keys of the signed updates, see gatectl update.
	# A version without them could never be updated.
	set -A _keys -- "$REPO/keys/fromix-gateos-1.pub"
	has_product && _keys[1]=$BUNDLES/fromix-$PRODUCT-1.pub
	for _f in "${_keys[@]}"; do
		if [[ -f $_f && ! -L $_f ]]; then
			install_dir "$1/etc/signify"
			install_file 444 "$_f" "$1/etc/signify/${_f##*/}"
		elif [[ $IMAGE_VERSION == dev* ]]; then
			echo "Hinweis: $_f fehlt, Aktualisierungen erst nach Installation des Schlüssels" >&2
		else
			echo "build.sh: $_f is missing" >&2
			exit 1
		fi
	done
	print -r -- "$IMAGE_VERSION" >"$WORK/version"
	install_file 644 "$WORK/version" "$_etc/version"
	install_file 444 "$_src/usr/local/libexec/gateos/lib.sh" \
		"$1/usr/local/libexec/gateos/lib.sh"
	install_file 555 "$_src/usr/local/libexec/gateos/firstboot" \
		"$1/usr/local/libexec/gateos/firstboot"
	for _f in "$_src"/etc/gateos/access* "$_src"/etc/gateos/reboot.*; do
		install_file 644 "$_f" "$_etc/${_f##*/}" latin1
	done
	install_templates "$REPO/templates" "$_etc"
	for _name in "${_profiles[@]}"; do
		_p=$REPO/profiles/$_name
		install_dir "$_etc/extensions/$_name"
		for _f in "$_p"/access.*; do
			[[ -f $_f ]] || continue
			install_file 644 "$_f" "$_etc/extensions/$_name/${_f##*/}" latin1
		done
		install_templates "$_p/templates" "$_etc/extensions/$_name"
	done
}

# install_size prints the size in KB of the installed kernels and sets;
# the installer shows the progress of the set installation against it.
install_size() {
	typeset _bytes _f
	_bytes=$(for _f in base man; do gzip -l "$DIST/$_f$OSrev.tgz"; done |
		awk '$2 ~ /^[0-9]+$/ { s += $2 } END { print s }')
	_bytes=$((_bytes + $(stat -f %z "$DIST/bsd" "$DIST/bsd.mp" "$DIST/bsd.rd" |
		awk '{ s += $1 } END { print s }')))
	echo $((_bytes / 1024))
}

# ramdisk unpacks the ramdisk of the release's bsd.rd, adds the gateOS
# files and writes $WORK/bsd.rd.
ramdisk() {
	typeset _dir=$WORK/ramdisk _f
	step "ramdisk"
	doas rm -rf "$_dir"
	mkdir -p "$_dir/mnt"
	gzip -dc "$DIST/bsd.rd" >"$_dir/bsd.rd"
	rdsetroot -x "$_dir/bsd.rd" "$_dir/mr.fs"

	vnd_attach "$_dir/mr.fs"
	mount_at "$_dir/mnt" -r "/dev/${VND}a"
	doas mkdir -m 755 "$_dir/mr.fs.d"
	copy_tree "$_dir/mnt" "$_dir/mr.fs.d"
	unmount "$_dir/mnt"
	vnd_detach "$VND"

	install_script "$REPO/ramdisk/dot.profile" "$_dir/mr.fs.d/.profile"
	doas mkdir -m 755 "$_dir/mr.fs.d/gateos"
	for _f in "$REPO"/ramdisk/gateos/*; do
		install_script "$_f" "$_dir/mr.fs.d/gateos/${_f##*/}"
	done
	install_script "$REPO/system/usr/local/libexec/gateos/lib.sh" \
		"$_dir/mr.fs.d/gateos/lib.sh"
	install_extensions "$_dir/mr.fs.d/gateos"
	echo "BRAND='$BRAND $IMAGE_VERSION'" >"$WORK/brand"
	doas install -m 644 "$WORK/brand" "$_dir/mr.fs.d/gateos/brand"
	install_size >"$WORK/install.size"
	doas install -m 644 "$WORK/install.size" "$_dir/mr.fs.d/gateos/install.size"

	# Same file system parameters as src/distrib/amd64/ramdisk_cd; the
	# disktab entry rdrootb fixes the size to that of the kernel's ramdisk.
	doas makefs -o disklabel=rdrootb,minfree=0,density=4096 \
		"$_dir/mr.fs.new" "$_dir/mr.fs.d"
	doas chown "$(id -un)" "$_dir/mr.fs.new"
	rdsetroot "$_dir/bsd.rd" "$_dir/mr.fs.new"

	vnd_attach "$_dir/mr.fs.new"
	mount_at "$_dir/mnt" -r "/dev/${VND}a"
	echo "ramdisk: $(df -k "$_dir/mnt" | awk 'NR == 2 { print $4 }') KB free"
	unmount "$_dir/mnt"
	vnd_detach "$VND"

	gzip -9cn "$_dir/bsd.rd" >"$WORK/bsd.rd"
	doas rm -rf "$_dir"
}

# stage_tree assembles the contents shared by the ISO and the USB image.
# The sets and SHA256.sig are hard links into $DIST, unchanged; the boot
# loader starts the gateOS installer from $RAMDISK (boot.conf).
stage_tree() {
	typeset _tree=$WORK/tree _sets=$WORK/tree/$OSREV/$ARCH _f
	step "media contents"
	doas rm -rf "$_tree"
	mkdir -p "$_tree/etc" "$_sets" "$_tree/${RAMDISK%/*}"
	echo "set image /$RAMDISK" >"$_tree/etc/boot.conf"
	for _f in SHA256.sig $SETS; do
		ln "$DIST/$_f" "$_sets/$_f"
	done
	cp "$WORK/bsd.rd" "$_tree/$RAMDISK"
	stage_extensions "$_tree/gateos"
	stage_system "$_tree/gateos/system" "$PRODUCT"
}

# stage_extensions <dir> adds the packages and the bundle of the product:
# <dir>/packages and <dir>/extensions/<name>. The bundle is verified with its
# .sha256 file first.
stage_extensions() {
	typeset _f _bundle=$PRODUCT-openbsd-amd64.tar.gz
	has_product || return 0
	mkdir -p "$1/packages" "$1/extensions/$PRODUCT"
	while read -r _f; do
		ln "$PKGDIST/$_f" "$1/packages/$_f"
	done <"$PACKAGES_LIST"
	bundle_verify "$_bundle" || return 1
	cp "$BUNDLES/$_bundle" "$1/extensions/$PRODUCT/"
}

# versions_verify checks that the product and gatectl on the medium have the
# version of the medium. Without a product its version is that of gatectl.
versions_verify() {
	if has_product; then
		bundle_verify "$PRODUCT-openbsd-amd64.tar.gz"
		return
	fi
	(cd "$BUNDLES" && sha256 -C gatectl.sha256 gatectl) || return 1
	[[ $(tr -d '\r' <"$BUNDLES/gatectl.version") == "$IMAGE_VERSION" ]] || {
		echo "gatectl has another version than $IMAGE_VERSION" >&2
		return 1
	}
}

# bundle_verify <bundle> checks that the bundle and its .sha256 file are in
# $BUNDLES and that the checksum and embedded version match.
bundle_verify() {
	typeset _f
	for _f in "$1" "$1.sha256"; do
		if [[ ! -f $BUNDLES/$_f ]]; then
			echo "build.sh: $BUNDLES/$_f is missing (the product build)" >&2
			return 1
		fi
	done
	if ! (cd "$BUNDLES" && sha256 -C "$1.sha256" "$1"); then
		echo "build.sh: checksum mismatch: $BUNDLES/$1" >&2
		return 1
	fi
	typeset _tmp _entry=$PRODUCT-openbsd-amd64/VERSION _bundle=$1
	_tmp=$(mktemp -d /tmp/gateos-version.XXXXXXXX) || return 1
	if ! (cd "$_tmp" && tar -xzf "$BUNDLES/$_bundle" "$_entry" &&
	    [[ -f $_entry && ! -L $_entry ]] &&
	    print -r -- "$IMAGE_VERSION" | cmp -s - "$_entry"); then
		rm -rf "$_tmp"
		echo "Package version differs from requested ISO version" >&2
		return 1
	fi
	rm -rf "$_tmp"
}

# build_img writes the USB image: an EFI system partition and an ffs
# partition with the boot loader, bsd.rd and the sets.
build_img() {
	typeset _img=$OUT/$MEDIA_NAME.img _mnt=$WORK/mnt _kb _fssize
	step "USB image"
	mkdir -p "$OUT" "$_mnt"
	# Contents plus 10 % and 32 MB reserve, in sectors of 512 bytes.
	_kb=$(du -sk "$WORK/tree" | awk '{ print $1 }')
	_fssize=$(( (_kb * 11 / 10 + 32768) * 2 ))

	rm -f "$_img"
	dd if=/dev/zero of="$_img" bs=512 count=$((_fssize + MSDOSSIZE))
	vnd_attach "$_img"
	doas fdisk -yi -l "$_fssize" -b "$MSDOSSIZE" -f /usr/mdec/mbr "$VND"
	echo '/ *' | doas disklabel -wAT- "$VND"

	doas newfs -t msdos "/dev/r${VND}i"
	mount_at "$_mnt" "/dev/${VND}i"
	doas mkdir -p "$_mnt/efi/boot"
	doas cp $EFIBOOT "$_mnt/efi/boot"
	unmount "$_mnt"

	doas newfs -O 1 -m 0 -o space -i 524288 -c "$_fssize" "/dev/r${VND}a"
	mount_at "$_mnt" "/dev/${VND}a"
	doas objcopy -S -R .comment /usr/mdec/boot "$_mnt/boot"
	doas installboot -v -r "$_mnt" "$VND" /usr/mdec/biosboot "$_mnt/boot"
	doas install -c -m 555 -o root -g wheel "$WORK/bsd.rd" "$_mnt/bsd"
	doas ln "$_mnt/bsd" "$_mnt/bsd.rd"
	copy_tree "$WORK/tree" "$_mnt"
	doas chown -R root:wheel "$_mnt/etc" "$_mnt/$OSREV" "$_mnt/gateos"
	df -h "$_mnt"
	unmount "$_mnt"
	vnd_detach "$VND"
}

# build_iso writes the ISO image with El Torito boot images for BIOS (cdbr)
# and UEFI (eficdboot).
build_iso() {
	typeset _cd=$WORK/cd _efi=$WORK/eficdboot.d _sets
	_sets=$_cd/$OSREV/$ARCH
	step "ISO image"
	mkdir -p "$OUT"
	doas rm -rf "$_cd"
	rm -rf "$_efi" "$WORK/eficdboot"
	mkdir -p "$_efi/efi/boot" "$_cd"
	cp $EFIBOOT "$_efi/efi/boot"
	makefs -t msdos -o create_size=$EFICDBOOTSIZE "$WORK/eficdboot" "$_efi"

	# As root, so that the system tree keeps owner root:wheel; mkhybrid -R
	# records owners and modes, the installer restores them.
	(cd "$WORK/tree" && doas pax -rwl -pe . "$_cd")
	doas cp /usr/mdec/cdbr /usr/mdec/cdboot "$WORK/eficdboot" "$_sets"
	mkhybrid -a -R -L -l -d -D -N -o "$OUT/$MEDIA_NAME.iso" \
	    -A "$MEDIA_LABEL" -V "$(echo "$MEDIA_LABEL" | cut -c 1-32)" \
	    -b "$OSREV/$ARCH/cdbr" -c "$OSREV/$ARCH/boot.catalog" \
	    -e "$OSREV/$ARCH/eficdboot" \
	    "$_cd"
	doas rm -rf "$_cd"
	rm -rf "$_efi" "$WORK/eficdboot"
}

media() {
	stage_tree
	build_img
	build_iso
	(cd "$OUT" && sha256 -h SHA256 $MEDIA_NAME.iso $MEDIA_NAME.img)
	ls -l "$OUT"
}

trap cleanup EXIT
mkdir -p "$WORK"
# fetch_ports downloads the ports tree of this release and verifies it.
fetch_ports() {
	typeset _dir=$WORKDIR/dist/$OSREV
	step "fetch ports tree of OpenBSD $OSREV"
	(
		cd "$_dir"
		ftp -V -o SHA256.sig "$MIRROR/$OSREV/SHA256.sig"
		[[ -f ports.tar.gz ]] ||
			ftp -V -o ports.tar.gz "$MIRROR/$OSREV/ports.tar.gz"
		signify -C -p "$PUBKEY" -x SHA256.sig ports.tar.gz
	)
}

# package_port <package file> prints the port directory of a package.
package_port() {
	pkg_info -f "$PKGDIST/$1" | sed -n 's/^@comment pkgpath=\([^, ]*\).*/\1/p'
}

# package_license <port directory> prints the license of a port: the comment
# in front of PERMIT_PACKAGE in its Makefile.
package_license() {
	sed -n '/^PERMIT_PACKAGE[[:space:]]*=/{x;s/^#[[:space:]]*//p;};h' \
		"$WORK/sources/ports/$1/Makefile"
}

# sources <archive> writes the source archive of the packages: their port
# directories of this release and their distfiles, each verified against
# the distinfo of the signed ports tree.
sources() {
	typeset _src=$WORK/$MEDIA_NAME-sources _f _port _sum _file _want
	step "source archive"
	rm -rf "$_src"
	mkdir -p "$_src/distfiles"
	while read -r _f; do
		_port=$(package_port "$_f")
		(cd "$_src" && tar -xzf "$WORKDIR/dist/$OSREV/ports.tar.gz" "ports/$_port")
		# A corrected package has been built from the stable branch.
		if grep -q " $_f\$" "$PKGDIST/stable.txt"; then
			rm -rf "$_src/ports/$_port"
			(cd "$_src" && cvs -qd "$PORTSCVS" checkout -P \
			    -rOPENBSD_$(print $OSREV | tr . _) "ports/$_port" </dev/null)
		fi
		[[ -f $_src/ports/$_port/distinfo ]] || continue
		sed -n 's/^SHA256 (\(.*\)) = \(.*\)$/\1 \2/p' \
		    "$_src/ports/$_port/distinfo" | while read -r _file _want; do
			mkdir -p "$_src/distfiles/$(dirname "$_file")"
			ftp -V -o "$_src/distfiles/$_file" "$DISTFILES/$_file"
			_sum=$(sha256 -b -q "$_src/distfiles/$_file")
			if [[ $_sum != "$_want" ]]; then
				echo "build.sh: checksum mismatch: $_file" >&2
				return 1
			fi
		done
	done <"$PACKAGES_LIST"
	find "$_src/ports" -type d -name CVS -prune -exec rm -rf {} +
	cp "$REPO/build/SOURCES.txt" "$_src/README"
	tar -czf "$1" -C "$WORK" "${_src##*/}"
	rm -rf "$_src"
}

# bill <version> <file> writes the bill of materials of the medium: the sets,
# the packages, gatectl and the program of the product.
bill() {
	typeset _dir=$WORK/bill _f _sets=
	step "bill of materials"
	(cd "$BUNDLES" && sha256 -C sbom.sha256 sbom) || return 1
	rm -rf "$_dir"
	mkdir -p "$_dir"
	install -m 755 "$BUNDLES/sbom" "$_dir/sbom"
	for _f in $SETS; do
		_sets="$_sets $DIST/$_f"
	done
	set -- "$1" "$2" -program "gateOS=$BUNDLES/gatectl"
	if has_product; then
		tar -xzf "$BUNDLES/$PRODUCT-openbsd-amd64.tar.gz" -C "$_dir"
		set -- "$@" -program \
		    "$BRAND=$_dir/$PRODUCT-openbsd-amd64/$PRODUCT"
	fi
	_f=$1
	typeset _file=$2
	shift 2
	"$_dir/sbom" medium -name "$BRAND medium" -version "$_f" \
	    -release "$OSREV" -out "$_file" -packages "$PACKAGES_LIST" \
	    "$@" $_sets || return 1
	rm -rf "$_dir"
}

# release_notes <version> prints the license section of the release notes.
release_notes() {
	typeset _f _port _name _version
	cat <<-EOT
	## Installation image

	\`$MEDIA_NAME.iso\` installs a complete $BRAND appliance based on
	OpenBSD $OSREV ($ARCH): base system, the components below and $BRAND $1.
	Boot it on hardware or in a virtual machine (BIOS and UEFI).
	The installation runs offline from the image.

	Checksums: see \`SHA256\`.

	### Licenses and sources

	The image contains third-party software under its own licenses:

	| Component | Version | License |
	|---|---|---|
	| OpenBSD base system | $OSREV | ISC, BSD and others |
	EOT
	while read -r _f; do
		_port=$(package_port "$_f")
		_name=${_f%.tgz}
		_version=${_name##*-}
		_name=${_name%-*}
		echo "| $_name | $_version | $(package_license "$_port") |"
	done <"$PACKAGES_LIST"
	has_product && cat <<-EOT

	The complete corresponding source code of these packages, with the
	OpenBSD port files and patches of OpenBSD $OSREV, is attached as
	\`$MEDIA_NAME-sources.tar.gz\`.
	EOT
	cat <<-EOT

	The source code of the OpenBSD $OSREV base system is published by the
	OpenBSD project:
	$MIRROR/$OSREV/

	$BRAND is not affiliated with or endorsed by the OpenBSD project.
	EOT
}

# release <version> builds the ISO image of the profile, the source archive
# of its packages and the release notes in $OUT/release, with the bundles of
# the product build -Version <version>.
release() {
 case $1 in
   ""|[!0-9]*|*[!0-9a-zA-Z._+-]*) echo "Invalid version" >&2; exit 2;;
 esac
 IMAGE_VERSION=$1
 typeset _out
 versions_verify || return 1
	MEDIA_NAME=$PRODUCT-$1-$ARCH
	MEDIA_LABEL="$BRAND $1 Installation (based on OpenBSD $OSREV $ARCH)"
	fetch
	fetch_packages
	has_product && fetch_ports
	ramdisk
	stage_tree
	build_iso
	_out=$OUT/release
	rm -rf "$_out"
	mkdir -p "$_out"
	mv "$OUT/$MEDIA_NAME.iso" "$_out/"
	has_product && sources "$_out/$MEDIA_NAME-sources.tar.gz"
	bill "$1" "$_out/$MEDIA_NAME.cdx.json"
	release_notes "$1" >"$_out/RELEASE-NOTES.md"
	(cd "$_out" && sha256 -h SHA256 $MEDIA_NAME*)
	ls -l "$_out"
}

# package <version> builds the signed update of gateOS itself in
# $OUT/package: the tree the installer copies, with deploy/install.sh. The
# checksum list is signed offline.
package() {
	typeset _name=gateos-openbsd-amd64 _out=$OUT/package _dir=$WORK/package _notes _profile _all=
	case $1 in
	""|[!0-9a-z]*|*[!0-9a-zA-Z._+-]*) echo "Invalid version" >&2; exit 2;;
	esac
	IMAGE_VERSION=$1
	_notes=$REPO/release-notes/$1.md
	if [[ $1 != dev* ]] && ! grep -q 'nicht mit dem OpenBSD-Projekt verbunden' "$_notes"; then
		echo "build.sh: $_notes is missing or lacks the statement on the OpenBSD project" >&2
		exit 1
	fi
	step "package"
	doas rm -rf "$_dir"
	mkdir -p "$_dir/$_name"
	# One package for every system: install.sh takes only the templates of the
	# profile it finds. The product brings its own key.
	for _profile in "$REPO"/profiles/*/extension.conf; do
		_profile=${_profile%/extension.conf}
		_all="$_all ${_profile##*/}"
	done
	PRODUCT=gateos stage_system "$_dir/$_name/system" $_all
	if [[ $("$_dir/$_name/system/usr/local/sbin/gatectl" version) != "$1" ]]; then
		echo "build.sh: gatectl has another version than $1" >&2
		exit 1
	fi
	install -m 555 "$REPO/deploy/install.sh" "$_dir/$_name/install.sh"
	print -r -- "$1" >"$_dir/$_name/VERSION"
	[[ ! -f $_notes ]] || cp "$_notes" "$_dir/$_name/RELEASE-NOTES.md"
	rm -rf "$_out"
	mkdir -p "$_out"
	tar -czf "$_out/$_name.tar.gz" -C "$_dir" "$_name"
	cp "$_dir/$_name/VERSION" "$_out/"
	(cd "$_out" && sha256 -h SHA256 "$_name.tar.gz" VERSION)
	doas rm -rf "$_dir"
	ls -l "$_out"
}

case ${1:-all} in
offline-iso)
	versions_verify || exit 1
	(cd "$DIST" && signify -C -p "$PUBKEY" -x SHA256.sig $SETS) || exit 1
	has_product || : >"$PACKAGES_LIST"
	for pkg in $(extension_value "$PROFILE" PACKAGES); do
		grep -Eq "^$pkg-[0-9].*\.tgz\$" "$PACKAGES_LIST" || {
			echo "Package $pkg is missing in $PACKAGES_LIST" >&2
			exit 1
		}
	done
	while IFS= read -r pkg; do
		case $pkg in
		*[!a-zA-Z0-9._+-]*|'') exit 1;;
		esac
		[[ -f $PKGDIST/$pkg && ! -L $PKGDIST/$pkg ]] || exit 1
	done <"$PACKAGES_LIST"
	ramdisk
	stage_tree
	build_iso
	(cd "$OUT" && sha256 "$MEDIA_NAME.iso");;
fetch)		fetch; fetch_packages;;
ramdisk)	ramdisk;;
media)		media;;
all)		fetch; fetch_packages; ramdisk; media;;
release)	(($# == 2)) || { echo "usage: build.sh release <version>" >&2; exit 2; }
		release "$2";;
package)	(($# == 2)) || { echo "usage: build.sh package <version>" >&2; exit 2; }
		package "$2";;
*)		echo "usage: build.sh [fetch | ramdisk | media | offline-iso | all | release <version> | package <version>]" >&2
		exit 2;;
esac
