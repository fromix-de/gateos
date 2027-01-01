# Extensions. build.sh copies extension.conf and the install script of the
# profile of the medium (profiles/<name> of the repository) to
# $GATEOS/extensions/<name>, its templates and access notes into the system
# tree and the packages and bundles to /gateos on the installation medium.
# Every medium has exactly one profile; gateos is the one without a product.

EXTENSIONS_DIR=$GATEOS/extensions
# Working directory of the extension installation inside the installed
# system.
EXTENSION_STAGE=/tmp/gateos

# extension_value <extension> <variable> prints a variable of extension.conf.
extension_value() {
	(eval "$2="; . $EXTENSIONS_DIR/$1/extension.conf; eval "print -r -- \"\$$2\"")
}

# extensions_detect finds the profile of the medium. Every profile except
# gateos has to bring its install script.
extensions_detect() {
	typeset _name
	set -- "$EXTENSIONS_DIR"/*/extension.conf
	[[ $# == 1 && -f $1 ]] || return 1
	_name=${1%/extension.conf}
	_name=${_name##*/}
	[[ $_name == +([a-z]) ]] || return 1
	[[ $_name == gateos || -f $EXTENSIONS_DIR/$_name/install ]] || return 1
	EXTENSION_NAME[0]=$_name
	EXTENSION_TITLE[0]=$(extension_value $_name TITLE)
	EXTENSION_SEL[0]=1
	[[ -n ${EXTENSION_TITLE[0]} ]]
}

# has_product succeeds if the medium contains a product.
has_product() {
	[[ ${EXTENSION_NAME[0]} != gateos ]]
}

# extensions_selected prints the names of the selected extensions.
extensions_selected() {
	typeset _i=0
	while ((_i < ${#EXTENSION_NAME[*]})); do
		((${EXTENSION_SEL[_i]} == 1)) && print -n "${EXTENSION_NAME[_i]} "
		((_i += 1))
	done
}

# extension_has_acl <index> succeeds if the extension has an access list for
# its services (ACL_ROLE in extension.conf).
extension_has_acl() {
	[[ -n $(extension_value ${EXTENSION_NAME[$1]} ACL_ROLE) ]]
}

# extension_acl_label <index> prints the label of the access list of an
# extension in the language of the installer.
extension_acl_label() {
	print -r -- "${EXTENSION_TITLE[$1]} $(extension_value ${EXTENSION_NAME[$1]} ACL_LABEL_$LANG_CODE)"
}

# extension_has_parent <index> succeeds if the extension asks a parent
# proxy (PARENT_LABEL in extension.conf).
extension_has_parent() {
	[[ -n $(extension_value ${EXTENSION_NAME[$1]} PARENT_LABEL_$LANG_CODE) ]]
}

# extension_parent_label <index> prints the label of the parent proxy field.
extension_parent_label() {
	extension_value ${EXTENSION_NAME[$1]} PARENT_LABEL_$LANG_CODE
}

# extension_acl_default <index> prints the network of the role named by
# ACL_ROLE, if it has a static address.
extension_acl_default() {
	role_network $(extension_value ${EXTENSION_NAME[$1]} ACL_ROLE)
}

# extensions_install installs the product of system.conf (EXTENSIONS) into
# the installed system; a missing product stops installation. The medium
# provides packages and bundles; the install script of each extension runs
# in a chroot of the installed system with the template variables
# (gateos-config vars) and the password hash of the administrator in
# $EXTENSION_STAGE. The stage is removed afterwards, also on failure.
extensions_install() {
	typeset _extension _stage=$TARGET$EXTENSION_STAGE _rc=0
	[[ -n ${EXTENSIONS:-} && $EXTENSIONS == "${EXTENSION_NAME[0]}" ]] || return 1
	has_product || return 0
	print "gateOS: installing extensions"
	rm -rf $_stage
	mkdir -p $_stage/extensions || return 1
	# Libraries of packages, as rc(8) does it at each start: without the hints
	# programs of the packages do not run in the chroot. pkg_add updates them.
	mkdir -p $TARGET/usr/local/lib
	chroot $TARGET /sbin/ldconfig /usr/local/lib || return 1
	if extensions_stage $_stage; then
		for _extension in $EXTENSIONS; do
			print "gateOS: extension $_extension"
			# The ramdisk allows 128 MB per process, too little for
			# pkg_add with many packages: take the value of the
			# installed system for root (class daemon of login.conf).
			(ulimit -d 4194304 && exec chroot $TARGET /bin/ksh \
			    $EXTENSION_STAGE/extensions/$_extension/install) || { _rc=1; break; }
		done
	else
		_rc=1
	fi
	rm -rf $_stage
	return $_rc
}

# extensions_stage <dir> fills the stage: packages and bundles from the
# medium, extension.conf and install script from the ramdisk, the variables,
# the password hash and the parent proxies. An extension that this medium does
# not contain ends the installation.
extensions_stage() {
	typeset _dir=$1 _extension _dev=${MEDIUM:-$MEDIUM_CD} _rc
	for _extension in $EXTENSIONS; do
		[[ -f $EXTENSIONS_DIR/$_extension/install ]] && continue
		print "gateOS: extension $_extension is not on this installation medium"
		return 1
	done
	mount -r /dev/${_dev}a /mnt2 || return 1
	cp -R /mnt2/gateos/packages /mnt2/gateos/extensions $_dir/
	_rc=$?
	umount /mnt2
	((_rc == 0)) || return 1
	for _extension in $EXTENSIONS; do
		mkdir -p $_dir/extensions/$_extension &&
			cp $EXTENSIONS_DIR/$_extension/extension.conf \
			    $EXTENSIONS_DIR/$_extension/install $_dir/extensions/$_extension/ ||
			return 1
	done
	chroot $TARGET /usr/local/sbin/gateos-config vars >$_dir/variables ||
		return 1
	(umask 077; print -r -- "$ADMIN_HASH" >$_dir/admin.hash)
	extensions_stage_parents $_dir
}

# extensions_stage_parents <dir> writes the parent proxy of each selected
# extension that asks one into parent.proxy of its stage, readable by root
# only: it may contain a password.
extensions_stage_parents() {
	typeset _i=0
	while ((_i < ${#EXTENSION_NAME[*]})); do
		if ((${EXTENSION_SEL[_i]} == 1)) && [[ -n ${EXTENSION_PARENT[_i]:-} ]]; then
			(umask 077; print -r -- "${EXTENSION_PARENT[_i]}" \
			    >$1/extensions/${EXTENSION_NAME[_i]}/parent.proxy) || return 1
		fi
		((_i += 1))
	done
}
