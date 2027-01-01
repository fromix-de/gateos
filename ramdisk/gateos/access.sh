# Access notes at the end of the installation: how the services of the
# installed system are reached. gateos-config has written the notes to the
# installed system; gateos-access of the installed system prints them with
# the addresses from the configuration, as it does at each boot.

# access_show <row> shows the notes below the progress bar and sets
# ACCESS_ROW to the next free row. A card with DHCP shows the address it had
# during the installation, or a placeholder.
access_show() {
	typeset _r=$1 _line
	# Not a pipe: ksh would run the loop in a subshell and lose the row.
	access_notes >/tmp/access.notes
	while IFS= read -r _line; do
		((_r < ROW_PHASE + LOG_LINES)) || break
		ui_text $_r $IC $IW "$_line"
		((_r += 1))
	done </tmp/access.notes
	ACCESS_ROW=$_r
}

# access_lists <row> shows the permitted sources below the notes, as far as
# they fit above the result line of install_end.
access_lists() {
	typeset _r=$1 _i=0 _last=$((ROW_PHASE + LOG_LINES))
	((_r + 1 <= _last)) || return
	ui_text $_r $IC $IW "$T_ACC_TITLE"
	summary_access $((_r + 1)) "$T_ACC_MGMT" "$ACL_MGMT"
	((_r += 2))
	while ((_i < ${#EXTENSION_NAME[*]} && _r <= _last)); do
		if ((${EXTENSION_SEL[_i]} == 1)) && extension_has_acl $_i; then
			summary_access $_r "$(extension_acl_label $_i)" \
			    "${EXTENSION_ACL[_i]}"
			((_r += 1))
		fi
		((_i += 1))
	done
}

# access_dhcp succeeds if a card with a role uses DHCP.
access_dhcp() {
	typeset _i=0
	while ((_i < ${#NIC_NAME[*]})); do
		[[ ${NIC_ROLE[_i]} != none && ${NIC_MODE[_i]:-} == dhcp ]] &&
			return 0
		((_i += 1))
	done
	return 1
}

# access_notes prints the notes of the installed system.
access_notes() {
	MGMT_IP=$(access_address MGMT) INT_IP=$(access_address INT) \
	    EXT_IP=$(access_address EXT) GATEOS_ETC=$TARGET$CONF_ETC ACCESS_BODY=1 \
	    ksh $TARGET/usr/local/sbin/gateos-access
}

# access_address <role> prints the address under which a role is reached:
# that of its card, the DHCP placeholder or "-" without a card.
access_address() {
	typeset _card
	typeset _i
	_card=$(card_of $1)
	if [[ -z $_card ]]; then
		print -- -
	elif [[ $(card_var $_card MODE) == dhcp ]]; then
		_i=$(nic_of $_card)
		if [[ -n $_i && -n ${NIC_ADDR[_i]:-} ]]; then
			print -r -- "${NIC_ADDR[_i]}"
		else
			print -r -- "$T_ACCESS_DHCP"
		fi
	else
		card_ip $_card
	fi
}
