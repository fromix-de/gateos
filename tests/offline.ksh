#!/bin/ksh
# Run as a regular user in a terminal of the disposable OpenBSD build VM only.
set -eu
[[ $(uname -r) == 8.0 && $(uname -m) == amd64 && $(id -u) != 0 ]] || exit 1
[ -t 0 ] || { print -u2 'the screens of the installer need a terminal'; exit 1; }
cd "$(dirname "$0")/.."
export MIRROR=https://cdn.openbsd.org/pub/OpenBSD
export GATEOS_LIB=$PWD/system/usr/local/libexec/gateos/lib.sh
unset GATEOS_INSTALLING
tmp=$(mktemp -d /tmp/gateos-check.XXXXXXXX)
trap 'rm -rf "$tmp"' EXIT
for f in build/build.sh ramdisk/gateos/*.sh ramdisk/gateos/setup \
    profiles/*/install system/usr/local/sbin/* "$GATEOS_LIB"; do
	ksh -n "$f"
done
(
	. "$GATEOS_LIB"
	for acl in 'fd00:0:0:1::/64' '10.0.0.0/24, FD00::7' '2001:db8::/32' '192.0.2.0/24' '192.0.2.2' '192.0.2.2/32' '192.0.2.128/25, 203.0.113.8' \
	    '0.0.0.0/0' '128.0.0.0/1' '255.255.255.254/31'; do
		is_acl "$acl" || { echo "valid ACL rejected: $acl"; exit 1; }
	done
	for acl in '' '*' '192.0.2.2/24' '192.0.2.0/33' '192.0.2.01' '4294967296.0.0.0' \
	    '192.0.2.0/24, 203.0.113.9/31' '192.0.2.1/0' '192.0.2.1/24/32' '::/0' '::1' 'fe80::1' \
	    'fd00::1/64' 'ff02::1' 'fd00::/129' '::ffff:192.0.2.1' 'fd00:::1' '1::2::3' '1:2:3:4:5:6:7' \
	    '1:2:3:4:5:6:7:8:9' '1:2:3:4:5:6:7::8:9' ':1::2' 'fd00::1:' '12345::1' '64:ff9b::/16'; do
		if is_acl "$acl"; then echo "invalid ACL accepted: $acl"; exit 1; fi
	done
	while read long short; do
		[[ $(ipv6_short "$long") == "$short" ]] ||
			{ echo "$long: $(ipv6_short "$long"), not $short"; exit 1; }
	done <<-EOF
	FD00:0:0:01::0010 fd00:0:0:1::10
	2001:db8:0:0:1:0:0:1 2001:db8::1:0:0:1
	2001:0db8:0000:0000:0000:0000:0000:0000 2001:db8::
	1:0:3:4:5:6:7:8 1:0:3:4:5:6:7:8
	1:0:0:4:0:0:0:8 1:0:0:4::8
	:: ::
	::1 ::1
	0:0:3:4:5:6:7:8 ::3:4:5:6:7:8
	1:2:3:4:5:6:0:0 1:2:3:4:5:6::
	1::3:4:5:6:7:8 1:0:3:4:5:6:7:8
	EOF
	[[ $(ipv6_network fd00:1:2:abcd:1::1 60) == fd00:1:2:abc0:: &&
	    $(ipv6_network fd00::ffff 121) == fd00::ff80 &&
	    $(ipv6_network fd00::1:2 128) == fd00::1:2 ]] || { echo ipv6_network; exit 1; }
	[[ $(acl_pf '10.0.0.0/24 FD00:0:0:1::/64,2001:DB8:0::7') == \
	    '10.0.0.0/24, fd00:0:0:1::/64, 2001:db8::7' ]] || { echo acl_pf; exit 1; }
	is_host6 fd00::1 64 && is_gateway6 fe80::1 fd00::2 64 && is_gateway6 fd00::1 fd00::2 64 &&
	    is_proxy '[fd00::1]:3128' && is_proxy 'u:p@[fd00::1]' && is_proxy 192.0.2.1:80 || exit 1
	if is_host6 fd00:: 64 || is_gateway6 fd00:0:0:1::1 fd00::2 64 || is_gateway6 fd00::2 fd00::2 64 ||
	    is_proxy fd00::1:3128 || is_proxy '[fd00::1]3128' || is_proxy '[fd00::1]:0' || is_proxy '[192.0.2.1]:80'; then
		echo "invalid IPv6 value accepted"; exit 1
	fi
)
(
	. ./ramdisk/gateos/ui.sh
	ui_init >/dev/null
	# Dialogs are drawn with blanks: no line drawing characters.
	ui_box 3 "$PCOL" 4 "$PW" Test >"$tmp/box"
	grep -Fq Test "$tmp/box"
	if grep -Fq "$ESC(0" "$tmp/box"; then exit 1; fi
	. ./ramdisk/gateos/progress.sh
	INSTALL_LOG=$tmp/progress
	print -r -- "Verifying 0% mark${CR}Verifying 50%${CR}Verifying 100%$CR" >"$INSTALL_LOG"
	print -r -- "next${TAB}set" >>"$INSTALL_LOG"
	[[ $(log_lines) == "$(print 'Verifying 100%'; print 'next set')" ]]
	. ./ramdisk/gateos/detect.sh
	RESOLV_CONF=$tmp/resolv
	{
		print 'nameserver 192.0.2.10 # resolvd: vio2'
		print 'nameserver 192.0.2.11 # resolvd: vio0'
		print 'nameserver 192.0.2.12 # resolvd: vio0'
		print 'nameserver 192.0.2.13'
	} >"$RESOLV_CONF"
	[[ $(echo $(dhcp_nameservers vio0)) == '192.0.2.11 192.0.2.12' ]]
	[[ -z $(dhcp_nameservers vio1) ]]
	# Exercise the real summary rendering without running the setup entry point.
	sed -n '/^summary_system() {$/,/^}$/p; /^summary_line() {$/,/^}$/p' \
	    ramdisk/gateos/setup >"$tmp/summary"
	(
		. "$tmp/summary"
		ui_screen() { :; }
		ui_footer() { :; }
		ui_wait() { :; }
		disk_line() { :; }
		step_label() { :; }
		proxy_display() { print -r -- "$1"; }
		extension_has_parent() { :; }
		extension_parent_label() { print parent; }
		EXTENSION_NAME[0]=patchgate EXTENSION_SEL[0]=1
		EXTENSION_PARENT[0]=http://192.0.2.20:3128
		MODE=single TARGET_I=0 SYS_HOST=host SYS_DOMAIN=example.org
		SYS_TZ=UTC SYS_NTP= SYS_PROXY= ADMIN_USER=admin
		SYS_DNS_RDOMAIN0='192.0.2.10 192.0.2.11'
		SYS_DNS_RDOMAIN1='203.0.113.12 203.0.113.13'
		for lang in de en; do
			. "./ramdisk/gateos/text.$lang"
			summary_system >"$tmp/view"
			grep -Fq "$SYS_DNS_RDOMAIN0" "$tmp/view"
			grep -Fq "$SYS_DNS_RDOMAIN1" "$tmp/view"
			grep -Fq "${EXTENSION_PARENT[0]}" "$tmp/view"
		done
	)
	# Feed the real key decoder consecutive escape sequences from a file.
	# Bound the number of reads even if a decoder regression swallows Enter.
	stty() { reads=$((reads + 1)); ((reads < 64)) || exit 1; }
	reads=0
	left="${ESC}[D" right="${ESC}[C" delete="${ESC}[3~"
	edit() {
		reads=0
		print -rn -- "$2$CR$ESC" >"$tmp/keys"
		ui_input 5 5 "${4:-40}" "$1" "${5:-0}" <"$tmp/keys" >"$tmp/display" || exit 1
		[[ $INPUT == "$3" ]] || exit 1
	}
	edit 192.0.2.15 "$left$left$left${BS}33" 192.0.33.15
	edit 192.0.2.15 "$left$left$left$left${delete}7" 192.0.7.15
	edit ab "$left$left$left$BS$right-$right$right$delete" a-b
	edit abc "${left}X" abc 4
	edit 'a*?b' "${left}X" 'a*?Xb' 40 1
	if grep -Fq 'X' "$tmp/display"; then exit 1; fi
	print -rn -- "$ESC" >"$tmp/keys"
	if ui_input 5 5 40 abc <"$tmp/keys" >/dev/null; then exit 1; fi
)
# The network screen with real keys: a link aggregation of two cards and a
# VLAN on it carry the roles; node.conf and the files of the system follow.
(
	mkdir "$tmp/installer" "$tmp/conf" "$tmp/root" "$tmp/root/etc"
	cp ramdisk/gateos/* "$GATEOS_LIB" "$tmp/installer/"
	sed '$d' ramdisk/gateos/setup >"$tmp/installer/setup"
	GATEOS=$tmp/installer GATEOS_TEST=1
	. "$GATEOS/setup"
	. "$GATEOS/text.en"
	set +eu
	CONF_DIR=$tmp/conf
	nic_names() { print em0 em1 em2 em3; }
	nic_link() { print active; }
	nic_inet() { :; }
	nic_model() { print Test; }
	nic_lladdr() { print 00:00:5e:00:53:0${1#em}; }
	ui_text() { :; }
	ui_screen() { :; }
	ui_footer() { :; }
	ui_form() { FORM_VALUE[0]=30; ${FORM_CHECK[0]} 30; }
	disk_names() { :; }
	cd_names() { :; }
	hosts_prepare() { :; }
	ui_key() {
		KEY=${KEYS%% *} KEYS=${KEYS#* }
		[[ $KEY != space ]] || KEY=" "
		[[ $KEY != "" ]] || bad "keys used up: ${NIC_NAME[*]}: ${NIC_ROLE[*]}"
	}
	bad() { echo "installer: $*"; exit 1; }
	STEP=1 STEPS=1 NET_SEL=0
	detect_hardware
	[[ "$(print ${NIC_ROLE[*]})" == "mgmt int ext none" ]] || bad "roles ${NIC_ROLE[*]}"
	# em2 (ext) and em3 become aggr0, which keeps ext; one card is refused.
	# VLAN 30 on it takes int from em1; the aggregation stays until its VLAN
	# is gone.
	KEYS="down down b enter down space enter + right right up - up left left enter "
	assign_roles || bad "not accepted"
	[[ "$(print ${NIC_NAME[*]})" == "em0 em1 aggr0 vlan30" ]] || bad "rows ${NIC_NAME[*]}"
	[[ "$(print ${NIC_ROLE[*]})" == "mgmt none ext int" ]] || bad "roles ${NIC_ROLE[*]}"
	[[ ${NIC_PORTS[2]} == "em2 em3" && ${NIC_PARENT[3]} == aggr0 ]] || bad "ports"
	LANG_CODE=en KEYBOARD=us TARGET_I=0 DISK_NAME[0]=sd0 SYS_HOST=gate SYS_DOMAIN=example.org
	SYS_DNS_RDOMAIN0=192.0.2.53 SYS_DNS_RDOMAIN1=203.0.113.53 SYS_NTP= SYS_TZ=UTC SYS_PROXY=
	ADMIN_USER=admin ACL_MGMT=192.0.2.0/24
	i=0
	while ((i < 4)); do
		NIC_MODE[i]=static NIC_PREFIX[i]=24 NIC_IP[i]=10.0.$i.5
		((i += 1))
	done
	NIC_GW[2]=10.0.2.1
	NIC_IP6[0]=fd00:0:0:1::5/64 NIC_GW6[0]=fd00:0:0:1::1
	NIC_IP6[2]=fd00:0:0:2::5/64 NIC_GW6[2]=fe80::1
	conf_build && conf_check || bad "configuration"
	cat "$tmp/conf/node.conf" >"$tmp/node"
	grep -qx "AGGR_0='em2 em3'" "$tmp/node" &&
	    grep -qx "AGGR_0_LLADDR='00:00:5e:00:53:02'" "$tmp/node" &&
	    grep -qx "NET_INT_IF='aggr0'" "$tmp/node" &&
	    grep -qx "NET_EXT_IF='aggr0'" "$tmp/node" || { cat "$tmp/node"; bad node.conf; }
	# Everything returns when the aggregation is removed.
	NET_SEL=3 KEYS="- - esc "
	assign_roles
	[[ "$(print ${NIC_NAME[*]})" == "em0 em1 em2 em3" && "$(print ${NIC_PORTS[*]})" == "" ]] || bad "removed: ${NIC_NAME[*]}"

	sed -n '/^render_network() {$/,/^}$/p; /^network_dhcp() {$/,/^}$/p; /^aggr_lines() {$/,/^}$/p
	    /^hostname_if() {$/,/^}$/p; /^card_groups() {$/,/^}$/p
	    /^card_gateway6() {$/,/^}$/p' system/usr/local/sbin/gateos-config >"$tmp/render"
	. "$tmp/render"
	MARK="# mark" ROOT=$tmp/root
	put() { cat >"$ROOT$1"; }
	remove_written() { rm -f "$ROOT$1"; }
	render_network || bad render
	[[ "$(cat "$ROOT/etc/hostname.aggr0")" == "# mark
rdomain 1
group EXT
lladdr 00:00:5e:00:53:02
trunkport em2
trunkport em3
inet 10.0.2.5/24
inet6 fd00:0:0:2::5/64
up
!route -T 1 -qn add -inet default 10.0.2.1
!route -T 1 -qn add -inet6 default fe80::1%aggr0" ]] || { cat "$ROOT/etc/hostname.aggr0"; bad aggr0; }
	[[ "$(cat "$ROOT/etc/hostname.vlan30")" == "# mark
rdomain 1
group INT
parent aggr0 vnetid 30
inet 10.0.3.5/24
up" ]] || { cat "$ROOT/etc/hostname.vlan30"; bad vlan30; }
	[[ "$(cat "$ROOT/etc/hostname.em3")" == "# mark
up" && ! -e $ROOT/etc/hostname.em1 ]] || bad members
	[[ "$(cat "$ROOT/etc/mygate")" == "# mark
fd00:0:0:1::1" ]] || bad mygate
	# Only VLANs on the aggregation: it is up without an address.
	NET_EXT_IF=em1
	render_network && conf_check || bad "VLAN only"
	[[ "$(sed -n '$p' "$ROOT/etc/hostname.aggr0")" == up ]] || bad "aggr0 is not up"
	if grep -q inet "$ROOT/etc/hostname.aggr0"; then bad "address without a role"; fi
	refuse() { if conf_check 2>/dev/null; then bad "accepted: $1"; fi; }
	NET_MGMT_IF=em2; refuse "role on a network card of the aggregation"; NET_MGMT_IF=em0
	AGGR_1="em3" AGGR_1_LLADDR=00:00:5e:00:53:03; refuse "card in two aggregations"
	AGGR_1= AGGR_1_LLADDR=
	AGGR_0_LLADDR=01:00:5e:00:53:02; refuse "multicast address"
	AGGR_0_LLADDR=00:00:5e:00:53:02 AGGR_0="em2 vlan7"; refuse "VLAN in an aggregation"
	AGGR_0=; refuse "aggregation without cards"
	AGGR_0="em2 em3"; conf_check || bad "restored"
	NET_EXT_GW6=fd00:0:0:3::1; refuse "IPv6 gateway of another network"; NET_EXT_GW6=
	NET_EXT_IP6_1=FD00:0:0:2::5; refuse "long form"; NET_EXT_IP6_1=fd00:0:0:2::5
	NET_EXT_PREFIX6=48; refuse "short prefix"; NET_EXT_PREFIX6=64
	NET_EXT_IP6_1=; refuse "prefix without address"; NET_EXT_IP6_1=fd00:0:0:2::5
	DNS_SERVERS_RDOMAIN1="203.0.113.53 fd00::53"; conf_check || bad "IPv6 name server"
) || exit 1
mkdir -p "$tmp/etc"
print local >"$tmp/etc/pf.conf"
for action in install render reload; do
	if ksh system/usr/local/sbin/gateos-config -r "$tmp" "$action" >"$tmp/log" 2>&1; then
		exit 1
	fi
	grep -Eq 'Initial installation only|usage: gateos-config' "$tmp/log"
	[[ $(cat "$tmp/etc/pf.conf") == local ]]
done
# Every profile is found by the installer, and nothing else is.
(
	. "$GATEOS_LIB"
	GATEOS=$tmp
	. ./ramdisk/gateos/extensions.sh
	for p in profiles/*/extension.conf; do
		name=${p%/extension.conf} name=${name##*/}
		EXTENSIONS_DIR=$tmp/detect
		rm -rf "$EXTENSIONS_DIR"
		mkdir -p "$EXTENSIONS_DIR/$name"
		cp "$p" "$EXTENSIONS_DIR/$name/"
		if [[ $name != gateos ]]; then
			if extensions_detect; then echo "product without install accepted"; exit 1; fi
			cp "profiles/$name/install" "$EXTENSIONS_DIR/$name/"
		fi
		extensions_detect && [[ ${EXTENSION_NAME[0]} == "$name" ]] || exit 1
		if [[ $name == gateos ]]; then ! has_product; else has_product; fi || exit 1
		mkdir -p "$EXTENSIONS_DIR/other"
		cp "$p" "$EXTENSIONS_DIR/other/"
		if extensions_detect; then echo "two profiles accepted"; exit 1; fi
	done
)
mkdir -p "$tmp/build/bundles"
cp build/build.sh "$tmp/build/"
cp -R profiles "$tmp/"
cd "$tmp/build/bundles"
product=nothing
reject() {
	if PRODUCT=$product WORKDIR=$tmp/work ksh ../build.sh offline-iso >"$tmp/log" 2>&1; then
		exit 1
	fi
	grep -Fq "$1" "$tmp/log" || { cat "$tmp/log"; exit 1; }
}
reject 'Unknown or incomplete profile'
product=patchgate
name=$product-openbsd-amd64
reject 'is missing'
mkdir "$name"
print wrong >"$name/VERSION"
tar -czf "$name.tar.gz" "$name/VERSION"
sha256 "$name.tar.gz" >"$name.tar.gz.sha256"
reject 'Package version differs'
print broken >>"$name.tar.gz"
reject 'checksum mismatch'
product=gateos
print binary >gatectl
sha256 gatectl >gatectl.sha256
print 1.0 >gatectl.version
reject 'gatectl has another version'
print 'Offline preflight passed'
