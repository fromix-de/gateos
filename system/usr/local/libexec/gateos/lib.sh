# Functions shared by the installer and gateos-config: the configuration
# files of a gateOS system and the values derived from them.
#
# /etc/gateos/system.conf holds the configuration, /etc/gateos/node.conf
# what depends on the hardware and the place (network cards, language). Both
# consist of lines NAME='value' with the names listed in conf_name; a value
# never contains a single quote. The second node of a pair gets its
# system.conf from the first one (gatectl ha).
#
# A network card has a card role: mgmt, int, ext, svc (internal and
# external) or all (every role). CARDS lists the card roles in use; the
# values of a card are NET_<CARD>_<FIELD>:
#	MODE	static or dhcp
#	IP_1	address
#	PREFIX	prefix length
#	GW	gateway (optional)
#	IP6_1	IPv6 address beside the IPv4 one (optional; only with static)
#	PREFIX6	its prefix length, 64-128
#	GW6	IPv6 gateway (optional); a link-local one without the interface
#	VLAN	VLAN ID (802.1Q, 1-4094); empty for an untagged card
#	IF	name of the network card on this node (node.conf); with a VLAN
#		the parent of the VLAN interface vlan<VLAN>
# A card role is thus a network card or a VLAN on one. Several card roles
# may share a network card, if at most one of them is untagged.
#
# IF may also be a link aggregation aggr<n> (IEEE 802.1AX, LACP) of network
# cards that carry nothing else, both described in node.conf:
#	AGGR_<n>	names of its network cards
#	AGGR_<n>_LLADDR	MAC address: that of its first network card. Without
#		it aggr(4) would take a new random address at every start.
#
# CRON_1 to CRON_99 are cron jobs of root: five time
# fields of crontab(5) and an absolute command (see is_cron_job).

# conf_name <system|node> <name> succeeds for the names system.conf or
# node.conf may set.
conf_name() {
	case $1:$2 in
	system:@(GATEOS_CONF|HOSTNAME_1|DOMAIN|NTP_SERVERS))
		return 0;;
	system:@(DNS_SERVERS_RDOMAIN[01]|TIMEZONE|HTTP_PROXY|ADMIN_USER|ADMIN_HASH))
		return 0;;
	system:@(EXTENSIONS|CARDS))
		return 0;;
	system:+([A-Z0-9])_ACL)
		return 0;;
	system:CRON_@([1-9]|[1-9][0-9]))
		return 0;;
	system:NET_@(MGMT|INT|EXT|SVC|ALL)_@(MODE|IP_1|PREFIX|GW|IP6_1|PREFIX6|GW6|VLAN))
		return 0;;
	node:@(LANGUAGE|KEYBOARD|ROOT_DISK))
		return 0;;
	node:NET_@(MGMT|INT|EXT|SVC|ALL)_IF)
		return 0;;
	node:AGGR_[0-9]|node:AGGR_[0-9]_LLADDR)
		return 0;;
	esac
	return 1
}

# conf_valid <file> <system|node> checks the syntax of a configuration file
# before it is read by the shell: comments, empty lines and NAME='value'
# with a name of this file only, so that system.conf from the other node of
# a pair cannot set values of this node. Errors go to standard error.
conf_valid() {
	typeset _line _n=0
	[[ -f $1 ]] || { print -u2 -- "$1: missing"; return 1; }
	while IFS= read -r _line; do
		((_n += 1))
		case $_line in
		""|"#"*)
			continue;;
		+([A-Z0-9_])=\'*([!\'])\')
			conf_name $2 "${_line%%=*}" && continue;;
		esac
		print -u2 -- "$1:$_n: invalid line"
		return 1
	done <"$1"
}

# conf_load <system.conf> <node.conf> checks and reads both files.
conf_load() {
	conf_valid "$1" system && conf_valid "$2" node || return 1
	. "$1"
	. "$2"
}

# conf_fail <text> reports an invalid value and fails.
conf_fail() {
	print -u2 -- "gateOS: invalid configuration: $*"
	return 1
}

# conf_check checks the values read by conf_load, before any of them is
# used in an expression or a file: formats and the card roles. Errors go to
# standard error.
conf_check() {
	typeset _card _seen= _role
	[[ ${GATEOS_CONF:-} == 1 ]] || conf_fail "GATEOS_CONF" || return
	is_hostname "${HOSTNAME_1:-}" || conf_fail "HOSTNAME_1" || return
	[[ -z ${DOMAIN:-} ]] || is_domain "$DOMAIN" || conf_fail "DOMAIN" || return
	is_ip_list "${DNS_SERVERS_RDOMAIN0:-}" ||
		conf_fail "DNS_SERVERS_RDOMAIN0" || return
	is_ip_list "${DNS_SERVERS_RDOMAIN1:-}" ||
		conf_fail "DNS_SERVERS_RDOMAIN1" || return
	is_ntp_list "${NTP_SERVERS:-}" || conf_fail "NTP_SERVERS" || return
	conf_check_cron || return
	[[ ${TIMEZONE:-} == +([A-Za-z0-9/_+-]) && $TIMEZONE != *..* ]] ||
		conf_fail "TIMEZONE" || return
	[[ -z ${HTTP_PROXY:-} ]] || is_proxy "$HTTP_PROXY" ||
		conf_fail "HTTP_PROXY" || return
	is_user "${ADMIN_USER:-}" || conf_fail "ADMIN_USER" || return
	# Only until the accounts exist (gateos-config install).
	[[ -z ${ADMIN_HASH:-} || $ADMIN_HASH == \$2[ab]\$[0-9][0-9]\$+([./A-Za-z0-9]) &&
		${#ADMIN_HASH} -eq 60 ]] || conf_fail "ADMIN_HASH" || return
	[[ ${EXTENSIONS:-} == *([a-z0-9 ]) ]] || conf_fail "EXTENSIONS" || return
	[[ ${LANGUAGE:-} == @(de|en) ]] || conf_fail "LANGUAGE" || return
	[[ ${KEYBOARD:-} == +([a-z.]) ]] || conf_fail "KEYBOARD" || return
	[[ ${ROOT_DISK:-} == +([a-z])+([0-9]) ]] || conf_fail "ROOT_DISK" || return
	for _card in ${CARDS:-}; do
		[[ $_card == @(mgmt|int|ext|svc|all) && " $_seen " != *" $_card "* ]] ||
			conf_fail "CARDS" || return
		_seen="$_seen $_card"
		conf_check_card $_card || return
	done
	for _role in MGMT INT EXT; do
		[[ -n $(card_of $_role) ]] || conf_fail "no card for $_role" || return
	done
	conf_check_vlans || return
	conf_check_aggrs || return
	conf_check_acls || return
	# With a service routing domain each domain needs its own name servers
	# (see dns_servers).
	if rdomain1_used; then
		[[ -n ${DNS_SERVERS_RDOMAIN0:-} ]] ||
			conf_fail "DNS_SERVERS_RDOMAIN0" || return
		[[ -n ${DNS_SERVERS_RDOMAIN1:-} ]] ||
			conf_fail "DNS_SERVERS_RDOMAIN1" || return
	elif [[ -n ${DNS_SERVERS_RDOMAIN1:-} ]]; then
		conf_fail "DNS_SERVERS_RDOMAIN1 without routing domain 1" || return
	fi
}

# conf_check_card <card> checks the values of one card.
conf_check_card() {
	typeset _mode
	[[ $(card_var $1 IF) == +([a-z])+([0-9]) ]] || conf_fail "$1: IF" || return
	[[ -z $(card_var $1 VLAN) ]] || is_number "$(card_var $1 VLAN)" 1 4094 ||
		conf_fail "$1: VLAN" || return
	_mode=$(card_var $1 MODE)
	if [[ $_mode == dhcp ]]; then
		[[ -z $(card_var $1 IP6_1) ]] || conf_fail "$1: IP6_1 with dhcp"
		return
	fi
	[[ $_mode == static ]] || conf_fail "$1: MODE" || return
	is_prefix "$(card_var $1 PREFIX)" || conf_fail "$1: PREFIX" || return
	is_ipv4 "$(card_var $1 IP_1)" || conf_fail "$1: IP_1" || return
	[[ -z $(card_var $1 GW) ]] || is_ipv4 "$(card_var $1 GW)" ||
		conf_fail "$1: GW" || return
	conf_check_network $1 IP_1 && conf_check_card6 $1
}

# conf_check_card6 <card> checks the IPv6 values of one card. They are in the
# form gatectl(8) writes.
conf_check_card6() {
	typeset _ip _prefix _gw
	_ip=$(card_var $1 IP6_1)
	_prefix=$(card_var $1 PREFIX6)
	_gw=$(card_var $1 GW6)
	if [[ -z $_ip ]]; then
		[[ -z $_prefix$_gw ]] || conf_fail "$1: IP6_1 is missing"
		return
	fi
	is_prefix6 "$_prefix" || conf_fail "$1: PREFIX6" || return
	is_host6 "$_ip" "$_prefix" && [[ $(ipv6_short "$_ip") == "$_ip" ]] ||
		conf_fail "$1: IP6_1" || return
	[[ -z $_gw ]] && return
	is_gateway6 "$_gw" "$_ip" "$_prefix" &&
		[[ $(ipv6_short "$_gw") == "$_gw" ]] || conf_fail "$1: GW6"
}

# conf_check_vlans checks the cards that share a network card: each VLAN
# ID is used once (it names the interface vlan<ID>), and a network card
# carries at most one untagged card role.
conf_check_vlans() {
	typeset _card _vlan _vlans= _untagged=
	for _card in $CARDS; do
		_vlan=$(card_var $_card VLAN)
		if [[ -n $_vlan ]]; then
			[[ " $_vlans " != *" $_vlan "* ]] ||
				conf_fail "$_card: VLAN $_vlan used twice" || return
			_vlans="$_vlans $_vlan"
		else
			[[ " $_untagged " != *" $(card_var $_card IF) "* ]] ||
				conf_fail "$_card: $(card_var $_card IF) untagged twice" ||
				return
			_untagged="$_untagged $(card_var $_card IF)"
		fi
	done
}

# conf_check_aggrs checks the link aggregations: their network cards exist
# once and carry no card role, and every aggregation a card uses is there.
conf_check_aggrs() {
	typeset _aggr _if _card _used= _members=
	for _card in $CARDS; do
		_used="$_used $(card_var $_card IF)"
	done
	for _aggr in $(aggrs); do
		is_lladdr "$(aggr_var $_aggr LLADDR)" ||
			conf_fail "$_aggr: LLADDR" || return
		for _if in $(aggr_var $_aggr); do
			[[ $_if == +([a-z])+([0-9]) && $_if != @(aggr|vlan)* ]] ||
				conf_fail "$_aggr: $_if" || return
			[[ " $_used $_members " != *" $_if "* ]] ||
				conf_fail "$_aggr: $_if is used twice" || return
			_members="$_members $_if"
		done
	done
	for _if in $_used; do
		[[ $_if != aggr* || " $(print $(aggrs)) " == *" $_if "* ]] ||
			conf_fail "$_if: no network cards" || return
	done
}

# conf_check_network <card> <field> ... checks that the addresses of a card
# differ and that they and the gateway are in the network of IP_1.
conf_check_network() {
	typeset _card=$1 _net _field _value _seen=
	shift
	_net=$(int_ipv4 $(($(ipv4_int $(card_var $_card IP_1)) &
	    $(prefix_mask $(card_var $_card PREFIX)))))/$(card_var $_card PREFIX)
	for _field in "$@" GW; do
		_value=$(card_var $_card $_field)
		[[ -n $_value ]] || continue
		[[ " $_seen " != *" $_value "* ]] ||
			conf_fail "$_card: $_field equals another address" || return
		_seen="$_seen $_value"
		ipv4_in_network $_value $_net ||
			conf_fail "$_card: $_field outside $_net" || return
	done
}

# conf_check_acls checks the access lists (MGMT_ACL and <EXTENSION>_ACL).
conf_check_acls() {
	typeset _name
	for _name in $(set | sed -n 's/^\([A-Z0-9]*_ACL\)=.*/\1/p'); do
		eval is_acl "\"\${$_name}\"" || conf_fail "$_name" || return
	done
}

# conf_line <name> <value> prints an assignment for a configuration file;
# a value with a single quote or a line break is refused.
conf_line() {
	case $2 in
	*\'*|*"
"*)	print -u2 -- "gateOS: invalid value of $1"
		return 1;;
	esac
	print -r -- "$1='$2'"
}

# card_var <card> <field> prints NET_<CARD>_<FIELD>.
card_var() {
	typeset -u _card=$1
	eval print -r -- "\"\${NET_${_card}_$2:-}\""
}

# card_if <card> prints the interface of a card: vlan<VLAN> for a VLAN,
# otherwise the network card.
card_if() {
	typeset _vlan
	_vlan=$(card_var $1 VLAN)
	if [[ -n $_vlan ]]; then
		print vlan$_vlan
	else
		card_var $1 IF
	fi
}

# aggrs prints the link aggregations of this node, one per line.
aggrs() {
	typeset _i=0
	while ((_i < 10)); do
		[[ -n $(aggr_var aggr$_i) ]] && print aggr$_i
		((_i += 1))
	done
	return 0
}

# aggr_var <aggr> [LLADDR] prints the network cards of a link aggregation or
# its MAC address.
aggr_var() {
	eval print -r -- "\"\${AGGR_${1#aggr}${2:+_$2}:-}\""
}

# card_of <MGMT|INT|EXT> prints the card role that serves a role.
card_of() {
	typeset _card
	for _card in $CARDS; do
		case $1:$_card in
		MGMT:@(mgmt|all)|INT:@(int|svc|all)|EXT:@(ext|svc|all))
			print $_card
			return;;
		esac
	done
	return 0
}

# card_rdomain <card> prints the routing domain of a card: the service
# cards are in routing domain 1, unless one card carries all roles.
card_rdomain() {
	case $1 in
	int|ext|svc)	print 1;;
	*)		print 0;;
	esac
}

# card_ip <card> prints the address of a card.
card_ip() {
	card_var $1 IP_1
}

# role_network <MGMT|INT|EXT> prints the network of the card of a role as
# address/prefix; nothing without a card or with DHCP.
role_network() {
	typeset _card _prefix
	_card=$(card_of $1)
	[[ -n $_card && $(card_var $_card MODE) == static ]] || return 0
	_prefix=$(card_var $_card PREFIX)
	print $(int_ipv4 $(($(ipv4_int $(card_ip $_card)) &
	    $(prefix_mask $_prefix))))/$_prefix
}

# internet_rdomain prints the routing domain with the way to the internet:
# 0 if the management card has a gateway or uses DHCP, otherwise the domain
# of the external card.
internet_rdomain() {
	typeset _card
	_card=$(card_of MGMT)
	if [[ -n $_card ]] && [[ $(card_var $_card MODE) == dhcp ||
	    -n $(card_var $_card GW) ]]; then
		print 0
		return
	fi
	_card=$(card_of EXT)
	if [[ -n $_card ]]; then
		card_rdomain $_card
	else
		print 0
	fi
}

# rdomain1_used succeeds if a card is in the routing domain of the
# services (1).
rdomain1_used() {
	typeset _card
	for _card in ${CARDS:-}; do
		[[ $(card_rdomain $_card) == 1 ]] && return 0
	done
	return 1
}

# dns_servers <rdomain> prints the name servers reached from a routing
# domain: /etc/resolv.conf is shared by all domains, so each domain has a
# local resolver on its own 127.0.0.1 that forwards to these servers.
dns_servers() {
	if (($1 == 0)); then
		print -r -- "${DNS_SERVERS_RDOMAIN0:-}"
	else
		print -r -- "${DNS_SERVERS_RDOMAIN1:-}"
	fi
}

# ntp_rdomain prints the routing domain of ntpd: 0 if all given NTP servers
# are addresses in the management network, otherwise the domain with the
# way to the internet.
ntp_rdomain() {
	typeset _server _network
	_network=$(role_network MGMT)
	if [[ -n ${NTP_SERVERS:-} && -n $_network ]]; then
		for _server in $NTP_SERVERS; do
			# Neither a name nor an IPv6 address is in it.
			ipv4_in_network $_server $_network || {
				internet_rdomain
				return
			}
		done
		print 0
		return
	fi
	internet_rdomain
}

# update_rdomain prints the routing domain of fw_update, syspatch and
# pkg_add: 0 with an HTTP proxy, which is reached from the management
# network, otherwise the domain with the way to the internet.
update_rdomain() {
	if [[ -n ${HTTP_PROXY:-} ]]; then
		print 0
	else
		internet_rdomain
	fi
}

# --- Checks of values: shared by the input checks of the installer and
# conf_check. Each succeeds for a valid value.

# is_ipv4 <address>: dotted IPv4 address without leading zeros.
is_ipv4() {
	typeset IFS=. _octet
	[[ $1 == +([0-9]).+([0-9]).+([0-9]).+([0-9]) ]] || return 1
	set -- $1
	for _octet; do
		[[ $_octet == 0?* || ${#_octet} -gt 3 ]] && return 1
		((_octet <= 255)) || return 1
	done
}

# is_number <value> <min> <max>: decimal number in the range.
is_number() {
	[[ $1 == [1-9]*([0-9]) || $1 == 0 ]] && ((${#1} <= 6)) &&
		(($1 >= $2 && $1 <= $3))
}

# is_lladdr <address>: MAC address of a single station (not multicast).
is_lladdr() {
	typeset _h='[0-9a-f]'
	[[ $1 == $_h[02468ace]:$_h$_h:$_h$_h:$_h$_h:$_h$_h:$_h$_h &&
		$1 != 00:00:00:00:00:00 ]]
}

# is_prefix <length>: prefix length of 1 to 32.
is_prefix() {
	is_number "$1" 1 32
}

is_hostname() {
	[[ $1 == [a-z0-9]*([a-z0-9-]) && ${#1} -le 63 ]]
}

is_domain() {
	[[ $1 == [a-z0-9]*([a-z0-9.-]) && $1 != *..* && $1 != *. &&
		${#1} -le 253 ]]
}

is_user() {
	[[ $1 == [a-z]*([a-z0-9_-]) && ${#1} -le 31 ]]
}

# is_ip <address>: IPv4 address, or IPv6 address of a host that needs no
# interface with it.
is_ip() {
	is_ipv4 "$1" || is_unicast6 "$1"
}

# is_ip_list <list>: none, one or more IP addresses separated by blanks.
is_ip_list() {
	typeset _address
	for _address in $1; do
		is_ip "$_address" || return 1
	done
}

# ipv6_groups <address> prints the eight groups of an IPv6 address in lower
# case without leading zeros; fails for anything else, also for the forms
# with an embedded IPv4 address.
ipv6_groups() {
	typeset -l _address=$1
	typeset _head _tail= _group _count=0 _zeros= _out= IFS=:
	[[ $_address == *:*:* && $_address != *[!0-9a-f:]* && ${#_address} -le 39 &&
		$_address != *:::* && $_address != *::*::* &&
		$_address != :[!:]* && $_address != *[!:]: ]] || return 1
	_head=$_address
	if [[ $_address == *::* ]]; then
		_head=${_address%%::*} _tail=${_address#*::} _zeros=1
	fi
	set -- $_head $_tail
	_count=$#
	if [[ -n $_zeros ]]; then
		((_count <= 7)) || return 1
	else
		((_count == 8)) || return 1
	fi
	for _group in $_head; do
		((${#_group} <= 4)) || return 1
		_out="$_out ${_group##+(0)}."
	done
	while [[ -n $_zeros ]] && ((_count < 8)); do
		_out="$_out ."
		((_count += 1))
	done
	for _group in $_tail; do
		((${#_group} <= 4)) || return 1
		_out="$_out ${_group##+(0)}."
	done
	# A dot ends each group here, so that one of zeros is not lost.
	print -r -- "$_out" | sed -e 's/ \./ 0/g' -e 's/\.//g' -e 's/^ //'
}

# ipv6_short <address> prints an IPv6 address in the short form of RFC 5952,
# which gatectl(8) and pf(4) use: "::" stands for the longest row of at least
# two groups of zeros, the first one of equal rows.
ipv6_short() {
	typeset _groups _i=0 _run=0 _best=1 _at=-1 _out=
	_groups=$(ipv6_groups "$1") || return 1
	set -A _g -- $_groups
	while ((_i < 8)); do
		if [[ ${_g[_i]} == 0 ]]; then
			((_run += 1))
			if ((_run > _best)); then
				_best=$_run _at=$((_i - _run + 1))
			fi
		else
			_run=0
		fi
		((_i += 1))
	done
	_i=0
	while ((_i < 8)); do
		if ((_i == _at)); then
			_out=$_out::
			((_i += _best))
			continue
		fi
		[[ -z $_out || $_out == *: ]] || _out=$_out:
		_out=$_out${_g[_i]}
		((_i += 1))
	done
	unset _g
	print -r -- "$_out"
}

# ipv6_network <address> <prefix> prints the address of the network.
ipv6_network() {
	typeset _groups _group _bits=$2 _out=
	_groups=$(ipv6_groups "$1") || return 1
	for _group in $_groups; do
		if ((_bits <= 0)); then
			_group=0
		elif ((_bits < 16)); then
			_group=$(hex $((16#$_group & (16#ffff << (16 - _bits)) & 16#ffff)))
		fi
		_out=$_out${_out:+:}$_group
		_bits=$((_bits - 16)) # as an expression 0 would count as a failure
	done
	ipv6_short "$_out"
}

# hex <number> prints a number in hexadecimal form.
hex() {
	typeset -i16 _number=$1
	print -r -- "${_number#16#}"
}

# is_unicast6 <address>: IPv6 address of a host, not a link-local one.
is_unicast6() {
	typeset _short
	_short=$(ipv6_short "$1") || return 1
	case $_short in
	::|::1|::ffff:*|ff[0-9a-f][0-9a-f]:*|fe[89ab][0-9a-f]:*)
		return 1;;
	esac
}

# is_linklocal6 <address>: link-local IPv6 address, without the interface.
is_linklocal6() {
	typeset _short
	_short=$(ipv6_short "$1") || return 1
	[[ $_short == fe[89ab][0-9a-f]:* ]]
}

# is_prefix6 <length>: prefix length of 64 to 128.
is_prefix6() {
	is_number "$1" 64 128
}

# is_host6 <address> <prefix>: address of a card, not that of its network.
is_host6() {
	is_unicast6 "$1" || return 1
	(($2 >= 127)) || [[ $(ipv6_network "$1" $2) != "$(ipv6_short "$1")" ]]
}

# is_gateway6 <gateway> <address> <prefix>: router in the network of a card.
is_gateway6() {
	is_linklocal6 "$1" && return
	is_unicast6 "$1" && [[ $(ipv6_short "$1") != "$(ipv6_short "$2")" &&
		$(ipv6_network "$1" $3) == "$(ipv6_network "$2" $3)" ]]
}

# is_ntp_list <list>: none, one or more IP addresses or host names.
is_ntp_list() {
	typeset _server
	for _server in $1; do
		is_ip "$_server" || is_domain "$_server" || return 1
	done
}

# cron_jobs prints the cron jobs CRON_1 to CRON_99, one per line in the
# order of their numbers.
cron_jobs() {
	typeset _i=1 _job
	while ((_i < 100)); do
		eval "_job=\${CRON_$_i:-}"
		[[ -n $_job ]] && print -r -- "$_job"
		((_i += 1))
	done
}

# conf_check_cron checks every cron job.
conf_check_cron() {
	typeset _job
	while IFS= read -r _job; do
		[[ -z $_job ]] || is_cron_job "$_job" ||
			conf_fail "cron job \"$_job\"" || return
	done <<-EOF
	$(cron_jobs)
	EOF
}

# is_cron_job <job>: five time fields of crontab(5) (digits and "*", "/",
# ",", "-") and an absolute command with arguments. The command may not
# hold characters that cron or the shell interpret ("%" is a newline for
# cron; no quotes, variables, wildcards, redirections or command chains).
is_cron_job() {
	typeset _field _n=0
	set -f
	set -- $1
	set +f
	(($# >= 6)) || return 1
	while ((_n < 5)); do
		[[ $1 == +([0-9*/,-]) ]] || return 1
		shift
		((_n += 1))
	done
	[[ $1 == /+([A-Za-z0-9_./:=,@+-]) ]] || return 1
	shift
	for _field; do
		[[ $_field == +([A-Za-z0-9_./:=,@+-]) ]] || return 1
	done
}

# is_proxy <proxy>: [user:password@]host[:port]; host is an IPv4 address,
# an IPv6 address in brackets or a host name. User and password must not contain "@", "/", a blank or a
# single quote.
is_proxy() {
	typeset _host=${1##*@} _credentials= _port
	[[ $1 == *@* ]] && _credentials=${1%@*}
	[[ $_credentials != *[@/\ \']* ]] || return 1
	[[ -z $_credentials || $_credentials == ?*:?* ]] || return 1
	if [[ $_host == \[*\]* ]]; then
		_port=${_host##*\]}
		_host=${_host%\]*}
		_host=${_host#\[}
		is_unicast6 "$_host" && [[ $(ipv6_short "$_host") == "$_host" ]] || return 1
		[[ -z $_port ]] && return
		[[ $_port == :* ]] && is_number "${_port#:}" 1 65535
		return
	fi
	if [[ $_host == *:* ]]; then
		_port=${_host##*:}
		_host=${_host%:*}
		is_number "$_port" 1 65535 || return 1
	fi
	is_ipv4 "$_host" || is_domain "$_host"
}

# is_acl <list>: IP addresses and networks (address/prefix), separated by
# blanks or commas; at least one.
is_acl() {
	typeset _entry _count=0 _address _prefix _mask
	# Reject shell patterns before splitting the list.
	[[ $1 != *[!0-9A-Fa-f:.,/\ ]* ]] || return 1
	for _entry in $(acl_list "$1"); do
		_address=${_entry%/*}
		if [[ $_entry == *:* ]]; then
			is_unicast6 "$_address" || return 1
			if [[ $_entry == */* ]]; then
				_prefix=${_entry#*/}
				is_number "$_prefix" 1 128 || return 1
				[[ $(ipv6_network "$_address" $_prefix) == "$(ipv6_short "$_address")" ]] ||
					return 1
			fi
			((_count += 1))
			continue
		fi
		is_ipv4 "$_address" || return 1
		if [[ $_entry == */* ]]; then
			_prefix=${_entry#*/}
			is_number "$_prefix" 0 32 || return 1
			# Never silently widen a host address to the enclosing network.
			if [[ $_prefix == 0 ]]; then
				[[ $_address == 0.0.0.0 ]] || return 1
			else
				_mask=$(prefix_mask "$_prefix")
				[[ $(int_ipv4 $(($(ipv4_int "$_address") & _mask))) == "$_address" ]] || return 1
			fi
		fi
		((_count += 1))
	done
	((_count > 0))
}

# acl_list <list> prints the entries of an access list separated by blanks;
# the input may separate them by blanks or commas.
acl_list() {
	print -r -- "$1" | sed 's/,/ /g'
}

# acl_pf <list> prints the entries separated by commas, as in a PF table, and
# IPv6 addresses in their short form.
acl_pf() {
	typeset _entry _out= _bits
	for _entry in $(acl_list "$1"); do
		if [[ $_entry == *:* ]]; then
			_bits=
			[[ $_entry == */* ]] && _bits=/${_entry#*/}
			_entry=$(ipv6_short "${_entry%/*}")$_bits
		fi
		_out="$_out${_out:+, }$_entry"
	done
	print -r -- "$_out"
}

# ipv4_int <address> prints the address as a number.
ipv4_int() {
	typeset IFS=.
	set -- $1
	print $((($1 << 24) + ($2 << 16) + ($3 << 8) + $4))
}

# int_ipv4 <number> prints the number as a dotted address.
int_ipv4() {
	print $((($1 >> 24) & 255)).$((($1 >> 16) & 255)).$((($1 >> 8) & 255)).$(($1 & 255))
}

# prefix_mask <length> prints the netmask of a prefix length as a number.
prefix_mask() {
	print $(((16#ffffffff << (32 - $1)) & 16#ffffffff))
}

# ipv4_in_network <address> <network/prefix> succeeds if the IPv4 address
# lies in the network.
ipv4_in_network() {
	typeset _mask
	is_ipv4 "$1" || return 1
	_mask=$(prefix_mask ${2#*/})
	(($(($(ipv4_int $1) & _mask)) == $(($(ipv4_int ${2%/*}) & _mask))))
}

# shell_quote <value> prints the value in single quotes for the shell.
shell_quote() {
	print -r -- "'$(print -r -- "$1" | sed "s/'/'\\\\''/g")'"
}
