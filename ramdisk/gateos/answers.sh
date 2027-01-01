# Response file of the gateOS installer for install.sub (autoinstall(8)).
# Questions with a suitable default of install.sub are not answered.
#
# install.sub only installs the base system: gateos-config sets the password
# of root and creates the administrator afterwards, from the hash in
# system.conf. Until then root has a locked password (13 asterisks, which
# install.sub keeps unchanged).

# answers_write <file> writes the response file from the inputs of the
# installer.
answers_write() {
	(
		umask 077
		{
			answers_system
			answers_disk
			answers_sets
		} >"$1"
	)
}

# answers_system: install.sub writes the DNS servers to /etc/resolv.conf of
# the installer, replacing the one of install_network; therefore the
# servers of the routing domain of the updates, which fw_update uses during
# the installation. The installed system gets its resolv.conf from
# gateos-config.
answers_system() {
	typeset _dns=
	# A second node has placeholders instead of name servers.
	[[ $MODE == second ]] || _dns=$(dns_servers $(update_rdomain))
	cat <<EOF
Choose your keyboard layout = $KEYBOARD
System hostname = $SYS_HOST
Network interface to configure = done
Default IPv4 route = none
DNS domain name = ${SYS_DOMAIN:-my.domain}
DNS nameservers = ${_dns:-none}
Password for root account = *************
Start sshd(8) by default = yes
Do you expect to run the X Window System = no
Setup a user = no
Allow root ssh login = no
What timezone are you in = $SYS_TZ
EOF
}

answers_disk() {
	cat <<EOF
Which disk is the root disk = ${DISK_NAME[TARGET_I]}
Encrypt the root disk = no
URL to autopartitioning template for disklabel = file:$GATEOS/disklabel.template
EOF
}

# answers_sets selects the sets on the installation medium: the kernels,
# the base set and the manual pages. The medium carries the signed SHA256.sig of the release;
# install.sub verifies each set against it. There is deliberately no answer
# to "Continue without verification", so a set that fails the check
# aborts the installation.
answers_sets() {
	if [[ -n $MEDIUM_CD ]]; then
		print "Location of sets = $MEDIUM_CD"
	else
		print "Location of sets = disk"
		print "Is the disk partition already mounted = no"
		print "Which disk contains the install media = $MEDIUM"
	fi
	cat <<EOF
Pathname to the sets = $VNAME/$ARCH
Set name(s) = -all bsd* base* man*
EOF
}
