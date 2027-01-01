# Configuration files of the installed system (system.conf, node.conf; see
# lib.sh) from the inputs of the installer. conf_build writes them to
# CONF_DIR and reads them, so that the installer derives values with the
# same functions as gateos-config on the installed system.

CONF_DIR=/tmp/gateos-conf
CONF_ETC=/etc/gateos
# conf_build writes and reads system.conf and node.conf.
conf_build() {
	mkdir -p $CONF_DIR || return 1
	conf_system >$CONF_DIR/system.conf || return 1
	conf_node >$CONF_DIR/node.conf || return 1
	unset $(set | sed -nE 's/^((NET|AGGR)_[A-Z0-9_]*)=.*/\1/p')
	conf_load $CONF_DIR/system.conf $CONF_DIR/node.conf
}

# conf_install copies the configuration files to the installed system;
# readable by root only: system.conf holds the password hash until the accounts
# exist, and the password of the HTTP proxy. A second node
# also gets the order for the pairing at its first start (gatectl boot).
conf_install() {
	typeset _f
	mkdir -p $TARGET$CONF_ETC || return 1
	for _f in system.conf node.conf; do
		[[ -f $CONF_DIR/$_f ]] || continue
		cp $CONF_DIR/$_f $TARGET$CONF_ETC/$_f &&
			chmod 600 $TARGET$CONF_ETC/$_f || return 1
	done
	[[ $MODE == second ]] || return 0
	(
		umask 077
		{
			conf_line LINK "$JOIN_LINK" &&
			conf_line ADDRESS "$JOIN_FIRST" &&
			conf_line CODE "$JOIN_CODE"
		} >$TARGET$CONF_ETC/pair-join
	) || return 1
	[[ -n $JOIN_LINK ]] || return 0
	# The addresses between the nodes are those of gatectl ha.
	print "inet 169.254.7.2/30\nup" >$TARGET/etc/hostname.$JOIN_LINK &&
		chmod 640 $TARGET/etc/hostname.$JOIN_LINK
}

# conf_system prints system.conf from the inputs.
conf_system() {
	typeset _i=0
	conf_line GATEOS_CONF 1 &&
	conf_line HOSTNAME_1 "$SYS_HOST" &&
	conf_line DOMAIN "$SYS_DOMAIN" &&
	conf_line DNS_SERVERS_RDOMAIN0 "$SYS_DNS_RDOMAIN0" &&
	conf_line DNS_SERVERS_RDOMAIN1 "${SYS_DNS_RDOMAIN1:-}" &&
	conf_line NTP_SERVERS "$SYS_NTP" &&
	conf_line TIMEZONE "$SYS_TZ" &&
	conf_line HTTP_PROXY "$SYS_PROXY" &&
	conf_line ADMIN_USER "${ADMIN_USER:-}" &&
	conf_line ADMIN_HASH "${ADMIN_HASH:-}" &&
	conf_line EXTENSIONS "$(print $(extensions_selected))" &&
	conf_line MGMT_ACL "${ACL_MGMT:-}" &&
	conf_extension_acls &&
	conf_line CARDS "$(conf_cards)" || return 1
	while ((_i < ${#NIC_NAME[*]})); do
		[[ ${NIC_ROLE[_i]} == @(none|sync) ]] || conf_card $_i || return 1
		((_i += 1))
	done
}

# conf_extension_acls prints <EXTENSION>_ACL for each selected extension with
# an access list.
conf_extension_acls() {
	typeset _i=0
	typeset -u _name
	while ((_i < ${#EXTENSION_NAME[*]})); do
		if ((${EXTENSION_SEL[_i]} == 1)) && extension_has_acl $_i; then
			_name=${EXTENSION_NAME[_i]}
			conf_line ${_name}_ACL "${EXTENSION_ACL[_i]:-}" || return 1
		fi
		((_i += 1))
	done
}

# conf_cards prints the card roles in use, in the order of the cards, without
# the card between the nodes of a pair.
conf_cards() {
	typeset _i=0 _cards=
	while ((_i < ${#NIC_NAME[*]})); do
		[[ ${NIC_ROLE[_i]} == @(none|sync) ]] || _cards="$_cards ${NIC_ROLE[_i]}"
		((_i += 1))
	done
	print -r -- ${_cards# }
}

# conf_card <index> prints the VLAN ID and the address values of a card.
conf_card() {
	typeset -u _card=${NIC_ROLE[$1]}
	typeset _n=NET_$_card
	conf_line ${_n}_VLAN "${NIC_VLAN[$1]:-}" &&
	conf_line ${_n}_MODE "${NIC_MODE[$1]}" || return 1
	[[ ${NIC_MODE[$1]} == static ]] || return 0
	conf_line ${_n}_IP_1 "${NIC_IP[$1]}" &&
	conf_line ${_n}_PREFIX "${NIC_PREFIX[$1]}" &&
	conf_line ${_n}_GW "${NIC_GW[$1]:-}" || return 1
	[[ -n ${NIC_IP6[$1]:-} ]] || return 0
	conf_line ${_n}_IP6_1 "${NIC_IP6[$1]%/*}" &&
	conf_line ${_n}_PREFIX6 "${NIC_IP6[$1]#*/}" &&
	conf_line ${_n}_GW6 "${NIC_GW6[$1]:-}"
}

# conf_node prints node.conf: language, keyboard, root disk, the names of
# the network cards (for a VLAN its network card) and the link aggregations.
conf_node() {
	typeset _i=0
	typeset -u _card
	conf_line LANGUAGE "$LANG_CODE" &&
	conf_line KEYBOARD "$KEYBOARD" &&
	conf_line ROOT_DISK "${DISK_NAME[TARGET_I]}" || return 1
	while ((_i < ${#NIC_NAME[*]})); do
		if [[ ${NIC_ROLE[_i]} != @(none|sync) ]]; then
			_card=${NIC_ROLE[_i]}
			conf_line NET_${_card}_IF \
			    "${NIC_PARENT[_i]:-${NIC_NAME[_i]}}" || return 1
		fi
		if [[ -n ${NIC_PORTS[_i]:-} ]]; then
			_card=${NIC_NAME[_i]#aggr}
			conf_line AGGR_$_card "${NIC_PORTS[_i]}" &&
			conf_line AGGR_${_card}_LLADDR "${NIC_MAC[_i]}" ||
				return 1
		fi
		((_i += 1))
	done
}
