# Input checks of the gateOS installer. Each check_* function is used as
# FORM_CHECK of ui_form: it gets the input, fails with CHECK_ERROR set. The
# format rules are the is_* functions of lib.sh, which conf_check uses as
# well.

check_ipv4() {
	CHECK_ERROR=$T_ERR_IPV4
	is_ipv4 "$1"
}

check_ipv4_optional() {
	[[ -z $1 ]] && return 0
	check_ipv4 "$1"
}

# check_ipv6_card: nothing, or the IPv6 address of a card with its prefix.
check_ipv6_card() {
	CHECK_ERROR=$T_ERR_IPV6
	[[ -z $1 ]] && return 0
	[[ $1 == *:*/+([0-9]) ]] && is_prefix6 "${1#*/}" && is_host6 "${1%/*}" ${1#*/}
}

# check_ipv6_gateway: nothing, or a router in the network of the IPv6 address
# in the preceding field.
check_ipv6_gateway() {
	typeset _card=${FORM_VALUE[FORM_INDEX - 1]}
	CHECK_ERROR=$T_ERR_GW6
	[[ -z $1 ]] && return 0
	[[ -n $_card ]] && is_gateway6 "$1" "${_card%/*}" ${_card#*/}
}

check_prefix() {
	CHECK_ERROR=$T_ERR_PREFIX
	is_prefix "$1"
}

check_hostname() {
	CHECK_ERROR=$T_ERR_HOST
	is_hostname "$1"
}

check_domain() {
	CHECK_ERROR=$T_ERR_DOMAIN
	is_domain "$1"
}

# check_vlan: VLAN ID of 1 to 4094 that no row of the network table uses.
check_vlan() {
	typeset _i=0
	CHECK_ERROR=$T_ERR_VLAN
	is_number "$1" 1 4094 || return 1
	CHECK_ERROR=$T_ERR_VLAN_USED
	while ((_i < ${#NIC_NAME[*]})); do
		[[ ${NIC_VLAN[_i]} == "$1" ]] && return 1
		((_i += 1))
	done
}

check_dns() {
	CHECK_ERROR=$T_ERR_DNS
	is_ip_list "$1"
}

# check_dns_required: at least one name server, needed with routing
# domain 1 (lib.sh conf_check).
check_dns_required() {
	CHECK_ERROR=$T_ERR_DNS
	[[ -n $1 ]] && is_ip_list "$1"
}

check_proxy() {
	CHECK_ERROR=$T_ERR_PROXY
	[[ -z $1 ]] || is_proxy "$1"
}

# check_parent accepts a parent proxy of an extension: the form of the HTTP
# proxy, without the characters Squid's configuration can not take in the
# login (", #, %, backslash).
check_parent() {
	CHECK_ERROR=$T_ERR_PROXY
	[[ -z $1 ]] && return 0
	[[ $1 != *[\"#%\\]* ]] || return 1
	is_proxy "$1"
}

check_acl() {
	CHECK_ERROR=$T_ERR_ACL
	is_acl "$1"
}

check_ntp() {
	CHECK_ERROR=$T_ERR_NTP
	is_ntp_list "$1"
}

# check_timezone <zone> looks the zone up in the list of the ramdisk; on a
# running system in the zoneinfo directory.
check_timezone() {
	CHECK_ERROR=$T_ERR_TZ
	[[ $1 == +([A-Za-z0-9/_+-]) && $1 != */ && $1 != *..* ]] || return 1
	if [[ -f /var/tzlist ]]; then
		grep -qx -- "$1" /var/tzlist
	else
		[[ -f /usr/share/zoneinfo/$1 ]]
	fi
}

check_user() {
	CHECK_ERROR=$T_ERR_USER
	is_user "$1"
}

check_password() {
	CHECK_ERROR=$T_ERR_PASS
	((${#1} >= MIN_PASSWORD))
}

# check_password_repeat compares with the password in the preceding field
# of the form.
check_password_repeat() {
	CHECK_ERROR=$T_ERR_PASS2
	[[ $1 == "${FORM_VALUE[FORM_INDEX - 1]}" ]]
}

# check_code <code> accepts a pairing code of gatectl: 12 characters without
# 0, 1, I and O; blanks and hyphens are ignored.
check_code() {
	typeset _code
	CHECK_ERROR=$T_ERR_CODE
	_code=$(print -r -- "$1" | sed 's/[- ]//g')
	((${#_code} == 12)) && [[ $_code == +([2-9A-HJ-NP-Za-hj-np-z]) ]]
}
