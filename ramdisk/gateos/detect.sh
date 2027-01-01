# Hardware detection of the gateOS installer.
#
# GATEOS_TEST=1 leaves the network and the disks unchanged: no mounts and
# no DHCP, so that the installer can be tried on a running system.

# dev_make <disk> creates the device nodes of a disk unless they exist.
dev_make() {
	[[ -c /dev/r${1}c ]] && return
	(cd /dev && sh MAKEDEV "$1" >/dev/null 2>&1)
}

# memory_mb prints the physical memory in MB. The sysctl of the ramdisk
# does not know hw.physmem, so it is taken from the last boot in dmesg.
memory_mb() {
	dmesg | sed -n 's/^real mem = [0-9]* (\([0-9]*\)MB)$/\1/p' | sed -n '$p'
}

# hosts_prepare creates the minimal hosts file of the installer. In the
# ramdisk /etc/hosts links to /tmp/i/hosts, which install.sub writes only
# later; ifconfig fails while the file is missing. install.sub overwrites
# it with the same content.
hosts_prepare() {
	[[ -L /etc/hosts && ! -e /etc/hosts ]] || return 0
	mkdir -p /tmp/i
	print "127.0.0.1\tlocalhost" >/tmp/i/hosts
	print "::1\t\tlocalhost" >>/tmp/i/hosts
}

# disk_names prints the disks (sd, wd) known to the kernel.
disk_names() {
	typeset _d
	for _d in $(sysctl -n hw.disknames | sed 's/,/ /g'); do
		_d=${_d%%:*}
		[[ $_d == @(sd|wd)+([0-9]) ]] && echo $_d
	done
}

# disk_gb <disk> prints the size of the disk in whole GB.
disk_gb() {
	dev_make $1
	set -- $(disklabel -d $1 2>/dev/null |
		sed -n 's/^bytes\/sector: //p;s/^total sectors: //p')
	if (($# == 2)); then
		echo $(($1 * $2 / 1073741824))
	else
		echo 0
	fi
}

# disk_model <disk> prints the description of the disk from dmesg.
disk_model() {
	dmesg | sed -n "/^$1 at /h;\${g;s/^.*<\\(.*\\)>.*\$/\\1/p;}" |
		sed 's/, *$//;s/,  */ /g'
}

# cd_names prints the CD drives known to the kernel.
cd_names() {
	typeset _d
	for _d in $(sysctl -n hw.disknames | sed 's/,/ /g'); do
		_d=${_d%%:*}
		[[ $_d == cd+([0-9]) ]] && echo $_d
	done
}

# is_medium <device> succeeds if partition a of the device holds the sets
# of this installation, i.e. it is the installation medium.
is_medium() {
	typeset _found=1
	[[ ${GATEOS_TEST:-0} == 1 ]] && return 1
	dev_make $1
	mount -r /dev/${1}a /mnt2 >/dev/null 2>&1 || return 1
	[[ -f /mnt2/$VNAME/$ARCH/base$VERSION.tgz ]] && _found=0
	umount /mnt2
	return $_found
}

# nic_names prints the physical network interfaces.
nic_names() {
	typeset _if _clones=" $(ifconfig -C) "
	for _if in $(ifconfig 2>/dev/null | sed '/^[a-z]/!d;s/:.*//'); do
		[[ $_clones == *" ${_if%%+([0-9])} "* ]] || echo $_if
	done
}

# nic_link <if> prints "active", "no carrier" or nothing.
nic_link() {
	ifconfig $1 2>/dev/null | sed -n 's/^[[:space:]]*status: //p'
}

nic_lladdr() {
	ifconfig $1 2>/dev/null | sed -n 's/^[[:space:]]*lladdr //p'
}

# nic_inet <if> prints the first IPv4 address of the interface.
nic_inet() {
	ifconfig $1 2>/dev/null |
		sed -n 's/^[[:space:]]*inet \([0-9.]*\) .*/\1/p' | sed -n 1p
}

# nic_model <if> prints the description of the network card from dmesg.
# Cards on a bus such as virtio have it at the parent device; without one,
# the name of the driver is printed.
nic_model() {
	typeset _m _parent
	_m=$(dev_description $1)
	if [[ -z $_m ]]; then
		_parent=$(dmesg | sed -n "/^$1 at /{s/^$1 at \\([a-z]*[0-9]*\\).*/\\1/p;q;}")
		[[ -n $_parent ]] && _m=$(dev_description $_parent)
	fi
	print -r -- "${_m:-${1%%+([0-9])}}"
}

# dev_description <dev> prints the quoted description of a device in dmesg.
dev_description() {
	dmesg | sed -n "/^$1 at /{s/^[^\"]*\"\\([^\"]*\\)\".*/\\1/p;q;}"
}

# dhcp_start <if> requests an address by DHCP; dhcpleased runs in the
# installer already.
dhcp_start() {
	[[ ${GATEOS_TEST:-0} == 1 ]] && return
	ifconfig $1 inet autoconf up >/dev/null 2>&1
}

# aggr_create <aggr if> <MAC address> <network card>... creates a link
# aggregation (LACP) of network cards and brings all of them up. The address
# has to be set before the first card joins.
aggr_create() {
	typeset _aggr=$1 _if
	[[ ${GATEOS_TEST:-0} == 1 ]] && return
	ifconfig $_aggr create >/dev/null 2>&1 &&
		ifconfig $_aggr lladdr $2 >/dev/null 2>&1 || return 1
	shift 2
	for _if; do
		ifconfig $_if up >/dev/null 2>&1 &&
			ifconfig $_aggr trunkport $_if >/dev/null 2>&1 || return 1
	done
	ifconfig $_aggr up >/dev/null 2>&1
}

# vlan_create <vlan if> <network card> <VLAN ID> creates a VLAN interface
# on a network card and brings the card up.
vlan_create() {
	[[ ${GATEOS_TEST:-0} == 1 ]] && return
	ifconfig $1 create >/dev/null 2>&1 &&
		ifconfig $1 parent $2 vnetid $3 >/dev/null 2>&1 &&
		ifconfig $2 up >/dev/null 2>&1
}

# if_destroy <if> removes a VLAN interface or a link aggregation; the
# network cards of an aggregation get their own MAC address back.
if_destroy() {
	[[ ${GATEOS_TEST:-0} == 1 ]] && return
	ifconfig $1 destroy >/dev/null 2>&1
}

# dhcp_nameservers <if> prints the name servers received by DHCP on the
# interface, one per line. resolvd(8) notes them with the interface in
# resolv.conf; the ramdisk has no dhcpleasectl(8).
dhcp_nameservers() {
	sed -n "s/^nameserver \([0-9.]*\) # resolvd: $1\$/\1/p" \
	    "${RESOLV_CONF:-/etc/resolv.conf}" 2>/dev/null
}

# dhcp_stop <if> ends DHCP and removes the address again.
dhcp_stop() {
	[[ ${GATEOS_TEST:-0} == 1 ]] && return
	ifconfig $1 inet -autoconf delete down >/dev/null 2>&1
}
