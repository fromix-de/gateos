# Progress display of the installation: phase, progress bar and elapsed
# time. The space bar switches between this view and the last lines of the
# installation log.
#
# The phases follow messages of install.sub and of gateOS in the log.
# The set phase has two parts: while install.sub verifies the checksums of
# the sets, the progress follows the meter of the base set in the log;
# once files arrive below /mnt, it follows the space used there against the
# size of kernels and base set, which build.sh writes to install.size.

set -A PHASE_MARK -- "Which disk is the root disk" "Let's install the sets" \
	"Saving configuration files" "Making all device nodes" \
	"Relinking to create unique kernel" "CONGRATULATIONS" \
	"gateOS: installing extensions"
set -A PHASE_FROM -- 0 2 10 82 84 88 94 96
set -A PHASE_TO -- 2 10 82 84 88 94 96 99
PHASE_SETS=2
# End of the verification part of the set phase, in percent.
PHASE_VERIFIED=25
ROW_PHASE=7
ROW_BAR=9
set -A SPINNER -- '|' '/' '-' '\'

# install_watch <pid> shows the progress until the process ends.
install_watch() {
	typeset _pid=$1 _log=0 _tick=0
	while kill -0 $_pid 2>/dev/null; do
		if ((_log)); then
			install_log $ROW_PHASE
		else
			progress_draw $(install_phase) $_tick
		fi
		progress_footer "$T_KEYS_PROGRESS"
		ui_key 10
		((_tick += 1))
		if [[ $KEY == " " ]]; then
			((_log = 1 - _log))
			progress_clear
		fi
	done
	progress_clear
}

# install_phase prints the index of the last phase reached.
install_phase() {
	typeset _i=${#PHASE_MARK[*]}
	while ((_i > 0)); do
		grep -qF -- "${PHASE_MARK[_i - 1]}" $INSTALL_LOG 2>/dev/null &&
			break
		((_i -= 1))
	done
	echo $_i
}

# install_percent <phase> prints the progress in percent.
install_percent() {
	typeset _from=${PHASE_FROM[$1]} _to=${PHASE_TO[$1]} _size _used _meter
	if (($1 != PHASE_SETS)); then
		echo $_from
		return
	fi
	_size=$(<$GATEOS/install.size)
	_used=$(mnt_used_kb)
	((_used > _size)) && _used=$_size
	# New file systems use a few MB already; the sets have not arrived
	# while less than 5 % of their size is used.
	_meter=$(set_meter)
	if ((_meter < 100 && _used * 20 < _size)); then
		echo $((_from + (PHASE_VERIFIED - _from) * _meter / 100))
		return
	fi
	echo $((PHASE_VERIFIED + (_to - PHASE_VERIFIED - 1) * _used / _size))
}

# set_meter prints the last percentage of the meter "Verifying base<rev>.tgz"
# in the installation log; 0 without one.
set_meter() {
	typeset _pct
	_pct=$(grep -o 'Verifying[[:space:]]*base[0-9]*\.tgz[[:space:]]*[0-9]*%' \
	    $INSTALL_LOG 2>/dev/null | sed -n '$s/.*[^0-9]\([0-9]*\)%$/\1/p')
	echo ${_pct:-0}
}

# mnt_used_kb prints the space in KB used by the file systems below /mnt.
mnt_used_kb() {
	df -k 2>/dev/null | {
		typeset _fs _blocks _used _avail _cap _mp _sum=0
		while read _fs _blocks _used _avail _cap _mp; do
			[[ $_mp == /mnt?(/*) ]] && ((_sum += _used))
		done
		echo $_sum
	}
}

# progress_draw <phase> [tick] shows phase, spinner and progress bar.
progress_draw() {
	typeset _text _spin=
	eval _text=\$T_PHASE_$1
	[[ -n ${2:-} ]] && _spin="  ${SPINNER[$2 % 4]}"
	ui_text $ROW_PHASE $IC $IW "$_text$_spin" "$C_TITLE"
	progress_bar $(install_percent $1)
}

# progress_bar <percent> draws the bar with the percentage behind it.
progress_bar() {
	typeset _w=$((IW - 7)) _filled
	typeset -R3 _pct=$1
	_filled=$((_w * $1 / 100))
	ui_at $ROW_BAR $IC
	ui_out "$C_BAR$(ui_spaces $_filled)$C_TRACK$(
		ui_spaces $((_w - _filled)))$C_TEXT  $_pct %$C_RESET"
}

# progress_footer <keys> shows the keys and the elapsed time from
# INSTALL_START to now or, once set, to INSTALL_END.
progress_footer() {
	typeset -Z2 _m _s
	ELAPSED_SECONDS=$((${INSTALL_END:-$SECONDS} - INSTALL_START))
	_m=$((ELAPSED_SECONDS / 60))
	_s=$((ELAPSED_SECONDS % 60))
	ui_footer "$1    $T_ELAPSED $_m:$_s"
}

progress_clear() {
	typeset _r=$ROW_PHASE
	while ((_r < ROW_PHASE + LOG_LINES)); do
		ui_text $_r $IC $IW ""
		((_r += 1))
	done
}

# progress_done shows the completed progress bar.
progress_done() {
	ui_text $ROW_PHASE $IC $IW "$T_PHASE_DONE" "$C_TITLE"
	progress_bar 100
}

# install_log_tail shows the last lines of the installation log.
install_log_tail() {
	install_log $ROW_PHASE
}

# log_view shows the whole installation log, starting at its end. Up/Down
# and Page Up/Down scroll; Space or Esc return.
log_view() {
	typeset _rows=$((ROWS - 6)) _total _top _last
	_total=$(sed -n '$=' $INSTALL_LOG 2>/dev/null)
	_total=${_total:-0}
	_last=$((_total - _rows + 1))
	((_last < 1)) && _last=1
	_top=$_last
	ui_screen "$INSTALL_LOG" "$(step_label)"
	while :; do
		log_page $_top $_rows
		ui_footer "$T_KEYS_LOG    $_top-$((_top + _rows - 1 > _total ? _total : _top + _rows - 1)) / $_total"
		ui_key
		case $KEY in
		up)		((_top -= 1));;
		down)		((_top += 1));;
		pgup)		((_top -= _rows));;
		pgdown)		((_top += _rows));;
		" "|esc)	return;;
		esac
		((_top < 1)) && _top=1
		((_top > _last)) && _top=$_last
	done
}

# The set installer redraws progress on one line. Keep the latest update
# instead of joining all percentages and displaying only the initial 0%.
log_lines() {
	sed -e "s/$CR\$//" -e "s/^.*$CR//" -e "s/$TAB/ /g" "$INSTALL_LOG" 2>/dev/null
}

# log_page <first line> <rows> shows a page of the installation log; empty
# lines fill a page after the end of the log.
log_page() {
	typeset _r=4 _line _i=0
	{
		log_lines |
			sed -n "$1,$(($1 + $2 - 1))p"
		while ((_i < $2)); do
			print
			((_i += 1))
		done
	} | sed -n "1,$2p" | while IFS= read -r _line; do
		ui_text $_r $IC $IW "$_line"
		((_r += 1))
	done
}

# install_log <row> shows the last lines of the installation log.
install_log() {
	typeset _r=$1 _line
	log_lines |
	sed -e :a -e '$q;N;'$((LOG_LINES + 1))',$D;ba' |
	while IFS= read -r _line; do
		ui_text $_r $IC $IW "$_line"
		((_r += 1))
	done
}
