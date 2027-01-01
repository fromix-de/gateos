# Text user interface of the gateOS installer: colours and keys via
# ANSI/VT100 control sequences. Uses only ksh built-ins and stty, dd and sed,
# which the installation ramdisk provides; there is no printf.
#
# Screens have no frames: header and footer bars, a bold title and indented
# content. Dialogs are outlined with coloured blanks. Both work on BIOS, EFI
# and serial consoles alike, unlike line drawing characters.
#
# The console shows ISO-8859-1; build.sh converts the texts. ui_width also
# counts UTF-8 correctly, for trying the installer in a UTF-8 terminal.

ESC=$(print -n '\0033')
CR=$(print -n '\r')
TAB=$(print -n '\t')
DEL=$(print -n '\0177')
BS=$(print -n '\0010')
UTF8_CONT=$(print -n '[\0200-\0277]')
UTF8_CHAR=$(print -n '([\0001-\0177]|[\0300-\0377][\0200-\0277]*)')

C_RESET="$ESC[0m"
C_BAR="$ESC[0;30;46m"
C_DIALOG="$ESC[0;30;46m"
C_DIALOG_ERR="$ESC[1;37;41m"
C_TRACK="$ESC[0;30;44m"
C_TITLE="$ESC[1;37m"
C_TEXT="$ESC[0;37m"
C_LABEL="$ESC[0;36m"
C_SEL="$ESC[0;30;47m"
C_OK="$ESC[1;32m"
C_WARN="$ESC[1;33m"
C_ERR="$ESC[1;31m"

# ui_init saves the terminal state, determines the screen size and the
# panel geometry and hides the cursor.
ui_init() {
	UI_STTY=$(stty -g)
	set -- $(stty size 2>/dev/null)
	ROWS=${1:-24} COLS=${2:-80}
	((ROWS < 24)) && ROWS=24
	((COLS < 80)) && COLS=80
	PW=76
	PCOL=$(((COLS - PW) / 2 + 1))
	IC=$((PCOL + 2))
	IW=$((PW - 4))
	ui_out "$ESC[?25l"
}

# ui_restore returns the terminal to the state saved by ui_init.
ui_restore() {
	stty "$UI_STTY"
	ui_out "$C_RESET$ESC[?25h$ESC[2J$ESC[H"
}

# ui_out <text> writes text without interpreting it and without newline.
ui_out() {
	print -rn -- "$1"
}

ui_at() {
	ui_out "$ESC[$1;$2H"
}

# ui_spaces <count> prints count blanks.
ui_spaces() {
	(($1 > 0)) || return 0
	typeset -L$1 _s=
	ui_out "$_s"
}

# ui_repeat <char> <count> prints the character count times.
ui_repeat() {
	ui_spaces $2 | sed "s/ /$1/g"
}

# ui_width <text> sets W to the number of characters (not bytes) of text.
ui_width() {
	typeset _s
	_s=$(print -r -- "$1" | sed "s/$UTF8_CONT//g")
	W=${#_s}
}

# ui_pad <width> <text> prints text and blanks up to width characters.
ui_pad() {
	ui_width "$2"
	ui_out "$2"
	ui_spaces $(($1 - W))
}

# ui_fmt <template> <value...> replaces %1, %2, ... in the template.
ui_fmt() {
	typeset _t=$1 _i=1
	shift
	while (($# > 0)); do
		_t=$(print -r -- "$_t" | sed "s|%$_i|$1|")
		((_i += 1))
		shift
	done
	print -r -- "$_t"
}

# ui_text <row> <col> <width> <text> [colour] prints text padded or cut to
# width.
ui_text() {
	typeset _t=$4
	ui_width "$_t"
	if ((W > $3)); then
		_t=$(print -r -- "$_t" | sed -E "s/^(${UTF8_CHAR}{$3}).*/\\1/")
	fi
	ui_at "$1" "$2"
	ui_out "${5:-$C_TEXT}"
	ui_pad "$3" "$_t"
	ui_out "$C_RESET"
}

# ui_box <row> <col> <height> <width> [title] [colour] draws a dialog: a
# title bar and an outline of blanks in the background colour, with the
# inside cleared.
ui_box() {
	typeset _r=$1 _c=$2 _h=$3 _w=$4 _blank _i=1 _bg=${6:-$C_DIALOG}
	_blank=$(ui_spaces $((_w - 2)))
	ui_text $_r $_c $_w " ${5:-}" "$_bg"
	while ((_i < _h - 1)); do
		ui_at $((_r + _i)) $_c
		ui_out "$_bg $C_RESET$_blank$_bg $C_RESET"
		((_i += 1))
	done
	ui_text $((_r + _h - 1)) $_c $_w "" "$_bg"
}

# ui_center <row> <col> <width> <text> [colour] prints text centred.
ui_center() {
	ui_width "$4"
	ui_text "$1" $(($2 + ($3 - W) / 2)) $W "$4" "${5:-$C_TEXT}"
}

# ui_confirm <title> <question> <no> <yes> shows a dialog in the middle of
# the screen with two buttons; "no" is preselected. Succeeds on "yes".
ui_confirm() {
	typeset _w=60 _h=8 _r _c _sel=0 _no _yes
	_r=$(((ROWS - _h) / 2))
	_c=$(((COLS - _w) / 2 + 1))
	ui_box $_r $_c $_h $_w "$1" "$C_DIALOG_ERR"
	ui_center $((_r + 2)) $_c $_w "$2" "$C_ERR"
	while :; do
		_no=$C_TEXT _yes=$C_TEXT
		if ((_sel == 0)); then _no=$C_SEL; else _yes=$C_SEL; fi
		ui_text $((_r + 5)) $((_c + 8)) 16 "   $3" "$_no"
		ui_text $((_r + 5)) $((_c + _w - 26)) 18 "   $4" "$_yes"
		ui_key
		case $KEY in
		left|right)	((_sel = 1 - _sel));;
		enter)		return $((1 - _sel));;
		esc)		return 1;;
		esac
	done
}

# ui_input <row> <col> <width> <default> [secret] edits one line and leaves
# it in INPUT; with secret=1 the input is shown as asterisks. Accepts
# printable ASCII characters. Enter and Down return 0, Esc returns 1, Up
# returns 2 with the input in INPUT. The first key clears the row
# UI_ERROR_ROW, so that an error message does not outlive the next edit.
ui_input() {
	typeset _r=$1 _c=$2 _w=$3 _secret=${5:-0} _shown _left=$4 _right=
	ui_out "$ESC[?25h"
	while :; do
		_shown=$_left$_right
		((_secret == 1)) && _shown=$(ui_repeat '*' ${#_shown})
		ui_text $_r $_c $_w "$_shown" "$C_SEL"
		ui_at $_r $((_c + ${#_left}))
		ui_key
		if [[ -n $KEY && -n ${UI_ERROR_ROW:-} ]]; then
			ui_text $UI_ERROR_ROW $IC $IW ""
			UI_ERROR_ROW=
		fi
		case $KEY in
		enter|down)	INPUT=$_left$_right; break;;
		up)		INPUT=$_left$_right
				ui_out "$ESC[?25l"
				return 2;;
		esc)		ui_out "$ESC[?25l"
				return 1;;
		left)		_right=${_left#"${_left%?}"}$_right
				_left=${_left%?};;
		right)		_left=$_left${_right%"${_right#?}"}
				_right=${_right#?};;
		backspace)	_left=${_left%?};;
		delete)		_right=${_right#?};;
		*)		[[ $KEY == [\ -~] ]] && ((${#_left} + ${#_right} < _w - 1)) &&
				    _left=$_left$KEY;;
		esac
	done
	ui_out "$ESC[?25l"
}

# ui_form_reset clears the fields of the previous form.
ui_form_reset() {
	unset FORM_LABEL FORM_VALUE FORM_SECRET FORM_CHECK FORM_FROM
}

# ui_form <row> edits the fields FORM_LABEL, FORM_VALUE, FORM_SECRET and
# FORM_CHECK one after the other. FORM_CHECK names a function that checks
# the input and sets CHECK_ERROR when it fails; FORM_INDEX is the index of
# the field it checks. FORM_FROM gives an empty field the value of another
# field (its index) when the field is entered. Esc and Up go back one
# field and keep the input of the field left; Esc in the first field makes
# ui_form return 1.
ui_form() {
	typeset _r=$1 _i=0 _n=${#FORM_LABEL[*]} _error= _start _ret
	while ((_i < _n)); do
		ui_text $((_r + _i)) $IC 24 "${FORM_LABEL[_i]}" "$C_LABEL"
		ui_form_value $_r $_i
		((_i += 1))
	done
	_i=0
	_start=${FORM_VALUE[0]}
	while ((_i < _n)); do
		ui_text $((_r + _n + 1)) $IC $IW "$_error" "$C_ERR"
		UI_ERROR_ROW=
		[[ -n $_error ]] && UI_ERROR_ROW=$((_r + _n + 1))
		ui_input $((_r + _i)) $((IC + 24)) 40 "$_start" \
		    ${FORM_SECRET[_i]:-0}
		_ret=$?
		if ((_ret != 0)); then
			((_ret == 2)) && FORM_VALUE[_i]=$INPUT
			ui_form_value $_r $_i
			_error=
			if ((_i == 0)); then
				((_ret == 1)) && return 1
				_start=${FORM_VALUE[0]}
				continue
			fi
			((_i -= 1))
			_start=${FORM_VALUE[_i]}
			continue
		fi
		FORM_INDEX=$_i
		if [[ -n ${FORM_CHECK[_i]:-} ]] && ! ${FORM_CHECK[_i]} "$INPUT"; then
			_error=$CHECK_ERROR
			_start=$INPUT
			continue
		fi
		FORM_VALUE[_i]=$INPUT
		_error=
		ui_form_value $_r $_i
		((_i += 1))
		_start=${FORM_VALUE[_i]:-}
		if [[ -z $_start && -n ${FORM_FROM[_i]:-} ]]; then
			_start=${FORM_VALUE[FORM_FROM[_i]]}
		fi
	done
	return 0
}

# ui_form_value <row> <index> shows the value of a form field.
ui_form_value() {
	typeset _v=${FORM_VALUE[$2]}
	[[ ${FORM_SECRET[$2]:-0} == 1 ]] && _v=$(ui_repeat '*' ${#_v})
	ui_text $(($1 + $2)) $((IC + 24)) 40 "$_v"
}

# ui_screen <title> <step> clears the screen and draws the header bar and
# the title. The body starts at row 5.
ui_screen() {
	ui_out "$C_RESET$ESC[2J"
	ui_text 1 1 $COLS " $T_HEADER" "$C_BAR"
	ui_width "$2"
	ui_at 1 $((COLS - W - 1))
	ui_out "$C_BAR$2$C_RESET"
	ui_text 3 $IC $IW "$1" "$C_TITLE"
}

# ui_footer <text> shows the key help in the bottom bar. The last column
# stays empty so that the terminal does not scroll.
ui_footer() {
	ui_text $ROWS 1 $((COLS - 1)) " $1" "$C_BAR"
}

# ui_key [tenths] reads one key into KEY: up, down, left, right, pgup,
# pgdown, enter, esc, backspace, delete or a character. KEY is empty when no
# key was pressed in time.
ui_key() {
	typeset _c _min=1 _time=0 _seq
	if ((${1:-0} > 0)); then
		_min=0 _time=$1
	fi
	stty -icanon -echo -icrnl min $_min time $_time
	_c=$(dd bs=1 count=1 2>/dev/null)
	case $_c in
	"")	KEY=;;
	"$CR")	KEY=enter;;
	"$DEL"|"$BS")
		KEY=backspace;;
	"$ESC")
		stty min 0 time 1
		# Stop at the final byte, leaving repeated arrows and typed text queued.
		_seq=$(dd bs=1 count=1 2>/dev/null)
		if [[ $_seq == '[' || $_seq == O ]]; then
			while ((${#_seq} < 8)); do
				_c=$(dd bs=1 count=1 2>/dev/null)
				[[ -n $_c ]] || break
				_seq=$_seq$_c
				[[ $_c == [0-9] || $_c == ';' ]] || break
			done
		fi
		case $_seq in
		*A)	KEY=up;;
		*B)	KEY=down;;
		*C)	KEY=right;;
		*D)	KEY=left;;
		"[3~")	KEY=delete;;
		*5~)	KEY=pgup;;
		*6~)	KEY=pgdown;;
		*)	KEY=esc;;
		esac;;
	*)	KEY=$_c;;
	esac
}

# ui_wait waits for Enter (returns 0) or Esc (returns 1).
ui_wait() {
	while :; do
		ui_key
		case $KEY in
		enter)	return 0;;
		esc)	return 1;;
		esac
	done
}

# ui_wait_esc waits for Esc.
ui_wait_esc() {
	while ui_key; [[ $KEY != esc ]]; do :; done
}

# ui_menu <row> <col> <width> lets the user choose one of MENU_ITEMS,
# starting at MENU_SEL, and leaves the choice in MENU_SEL. Returns 1 on Esc.
ui_menu() {
	typeset _r=$1 _c=$2 _w=$3 _i _colour
	while :; do
		_i=0
		while ((_i < ${#MENU_ITEMS[*]})); do
			_colour=$C_TEXT
			((_i == MENU_SEL)) && _colour=$C_SEL
			ui_text $((_r + _i)) $_c $_w " ${MENU_ITEMS[_i]}" "$_colour"
			((_i += 1))
		done
		ui_key
		case $KEY in
		up)	((MENU_SEL > 0)) && ((MENU_SEL -= 1));;
		down)	((MENU_SEL < ${#MENU_ITEMS[*]} - 1)) && ((MENU_SEL += 1));;
		enter)	return 0;;
		esc)	return 1;;
		esac
	done
}
