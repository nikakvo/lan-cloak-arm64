#!/system/bin/sh
# service.sh - the watchdog.
#
# The DHCP guard (lanc-bpf watch) reacts to Wi-Fi events by itself. The
# watchdog keeps everything in line with the settings: the guard runs (on
# the right interface, with the right flags), the firewall rules are there
# (netd or another module may flush or reorder OUTPUT), the status file is
# right, the logs stay small.
#
# It sleeps until something happens (up to 1.0-r4 it checked everything
# every 20 s). Every event is a line in one FIFO, and the loop waits in a
# single "read" on it (a shell builtin, no program runs):
#   inotifyd     settings.conf; the module switched off, on or removed in the
#                root manager; the lock file every iptables command opens (our
#                rules may have been changed)
#   ip monitor   Wi-Fi connected, disconnected, another address
#   ctl.sh       "look": the WebUI is open and wants fresh numbers
# After an iptables command only a quick look compares the module's rules;
# a full pass comes with the other events, and every FULL s to be safe.
# Every TICK s the shell itself (no program) looks whether the guard still
# runs. Where the events do not work, a full pass every TICK s as before.

MODDIR=${0%/*}
. "$MODDIR/sh/common.sh"
. "$MODDIR/sh/dhcp.sh"
. "$MODDIR/sh/announce.sh"
. "$MODDIR/sh/sync.sh"

mkdir -p "$STATE_DIR" "$LOGS_DIR"
conf_init

# One watchdog only
_old=$(wd_pid)
if [ -n "$_old" ] && [ "$_old" != "$$" ]; then
  log_warn "watchdog already running (pid $_old) - not starting another"
  exit 0
fi
echo "$$" > "$WD_PIDFILE"

NEVER=2000000000            # mksh counts in 32 bits
FULL=${LANC_FULL:-900}      # s: a full pass although nothing was reported
BEAT=50                     # s: the status file is confirmed ("updated"); the
                            # siblings call it stale at 60 s
XTLOCK="${LANC_XTLOCK:-/system/etc/xtables.lock}"
[ -f "$XTLOCK" ] || XTLOCK=""
TAB=$(printf '\t')

at_most() { eval "[ \"\$$1\" -le \"$2\" ] || $1=$2"; }   # bring a deadline forward

# ── Event sources ────────────────────────────────────────────────────────────
FIFO_OK=0; EV_OK=""
LOCK_OK=0                   # 1 = the iptables lock file has reported
INO_PID=""; INO_N=0; INO_TRIES=0; INO_AT=0
MON_PID=""; MON_N=0; MON_TRIES=0; MON_AT=0

INO_BIN=""
if [ -n "$LANC_INOTIFYD" ]; then INO_BIN=$LANC_INOTIFYD
elif [ -n "$BB" ] && "$BB" --list 2>/dev/null | grep -qx inotifyd; then INO_BIN="$BB inotifyd"
elif [ -x /system/bin/inotifyd ]; then INO_BIN=/system/bin/inotifyd; fi
# (the full path: busybox has an "ip" without "monitor")
IP_BIN=${LANC_IP:-/system/bin/ip}
[ -x "$IP_BIN" ] || IP_BIN=""

# feed <I|M> <number> <command...>: runs it with its output into the FIFO, in
# a subshell that writes "EXIT <I|M><number> #E" when it ends -> FEED_PID
feed() {
  _ft_t=$1$2; shift 2
  (
    # stopped just while the program starts (_c not known yet): noted in _q
    _c=""; _q=""
    trap '_q=1; [ -z "$_c" ] || { kill "$_c" 2>/dev/null; exit 0; }' TERM INT
    trap - EXIT HUP
    "$@" >&3 2>/dev/null </dev/null &
    _c=$!
    [ -z "$_q" ] || { kill "$_c" 2>/dev/null; exit 0; }
    echo "$_c" >> "$FEEDS_FILE"
    wait "$_c"
    echo "EXIT $_ft_t #E" >&3
  ) &
  FEED_PID=$!
  echo "$FEED_PID" >> "$FEEDS_FILE"
}
# Helpers left by a watchdog that was killed, not stopped. Android gives the
# number of an ended process to another program: ask who it is now.
feeds_clean() {
  if [ -f "$FEEDS_FILE" ]; then
    while read -r _fc_p; do
      [ -n "$_fc_p" ] && [ "$_fc_p" != "$$" ] || continue
      if is_watchdog "$_fc_p"; then kill "$_fc_p" 2>/dev/null; continue; fi
      case "$(tr '\0' ' ' 2>/dev/null < "/proc/$_fc_p/cmdline")" in
        # (busybox cuts its own arguments at the ":")
        *"inotifyd - $DATA_DIR"[:\ ]* | "$IP_BIN monitor link address ") kill "$_fc_p" 2>/dev/null ;;
      esac
    done < "$FEEDS_FILE"
  fi
  rm -f "$FEEDS_FILE" "$EV_OK_FILE"
  unset _fc_p
}

# (Re)start what is not running: three times, then again after FULL s.
feeds_check() {
  if [ "$FIFO_OK" = 1 ]; then
    if [ -z "$INO_PID" ] && [ -n "$INO_BIN" ]; then
      [ $((NOW - INO_AT)) -ge "$FULL" ] && INO_TRIES=0
      if [ "$INO_TRIES" -lt 3 ]; then
        INO_TRIES=$((INO_TRIES + 1)); INO_AT=$NOW; INO_N=$((INO_N + 1)); LOCK_OK=0
        # shellcheck disable=SC2086 # a program and its applet name
        feed I "$INO_N" $INO_BIN - "$DATA_DIR:wy" "$MODDIR:nd" ${XTLOCK:+"$XTLOCK:0w"}
        INO_PID=$FEED_PID
        sleep 0.3 2>/dev/null || sleep 1
        if kill -0 "$INO_PID" 2>/dev/null; then
          # what changed before it listened; and one iptables question, to see
          # whether the lock file reports on this phone
          at_most LOOK_AT $((NOW + 2))
          [ -z "$XTLOCK" ] || iptables -S "$C_OUT" >/dev/null 2>&1
        else INO_PID=""; fi
      fi
    fi
    if [ -n "$MON_PID" ] && [ "$MON_FOR" != "$W_IF" ]; then stop_child "$MON_PID"; MON_PID=""; MON_TRIES=0; fi
    if [ -z "$MON_PID" ] && [ -n "$IP_BIN" ]; then
      [ $((NOW - MON_AT)) -ge "$FULL" ] && MON_TRIES=0
      if [ "$MON_TRIES" -lt 3 ]; then
        MON_TRIES=$((MON_TRIES + 1)); MON_AT=$NOW; MON_N=$((MON_N + 1)); MON_FOR=$W_IF
        feed M "$MON_N" "$IP_BIN" monitor link address
        MON_PID=$FEED_PID
        sleep 0.3 2>/dev/null || sleep 1
        if kill -0 "$MON_PID" 2>/dev/null; then at_most LOOK_AT $((NOW + 2)); else MON_PID=""; fi
      fi
    fi
  fi
  _fk_was=$EV_OK
  if [ -n "$INO_PID" ] && [ -n "$MON_PID" ]; then EV_OK=1; else EV_OK=0; fi
  if [ "$EV_OK" != "$_fk_was" ]; then
    if [ "$EV_OK" = 1 ]; then : > "$EV_OK_FILE"
    else rm -f "$EV_OK_FILE"; log_warn "events unavailable - checking every ${TICK}s"; fi
  fi
  unset _fk_was
}

# ── What a line means ────────────────────────────────────────────────────────
# Look when it has been quiet for <n> s, at the latest 6 s after the first event
soon() {
  [ "$EV_FIRST" != 0 ] || EV_FIRST=$NOW
  SOON_AT=$((NOW + $1))
  [ "$SOON_AT" -le $((EV_FIRST + 6)) ] || SOON_AT=$((EV_FIRST + 6))
}
# Someone used iptables (often only a question): compare soon. Each
# comparison doubles the wait before the next one, up to TICK s (2 s while
# the phone starts); 30 quiet seconds reset it.
need_fw() {
  [ $((NOW - L_EV)) -ge 30 ] && L_GAP=1
  L_EV=$NOW
  _nf_x=$((L_LAST + L_GAP)); [ "$_nf_x" -gt "$NOW" ] || _nf_x=$((NOW + 1))
  at_most FW_AT "$_nf_x"
}
# busybox "read" drops what it had when its time runs out in the middle of a
# line: a line can lack its beginning. So files are known by the line's END.
on_event() {
  case "$1" in
    "EXIT I$INO_N #E") INO_PID=""; LOOK_AT=0; log_warn "file events stopped - starting them again" ;;
    "EXIT M$MON_N #E") MON_PID=""; LOOK_AT=0; log_warn "network events stopped - starting them again" ;;
    *"#E") : ;;                                    # one that was replaced
    look | ook | ok | k) LOOK_AT=0 ;;
    *xtables.lock | *s.lock) LOCK_OK=1; need_fw ;;
    *"$TAB"settings.conf | *.conf) soon 1 ;;
    *"$TAB"disable | *"$TAB"remove) LOOK_AT=0 ;;
    *"$TAB"*) : ;;                                 # our own files
    *"$W_IF"*" inet "* | *inet*" $W_IF"*) soon 1; LATER_AT=$((NOW + 15)) ;;
    *"$W_IF"*)
      # Android writes such lines also when nothing changed
      wifi_state_get "$W_IF"
      [ "$W_STATE" = "$W_SEEN" ] || { W_SEEN=$W_STATE; soon 2; LATER_AT=$((NOW + 15)); } ;;
  esac
}
# wait_event <seconds>: until a line comes or the time is over. After a line
# whatever follows within 0.2 s is taken too.
wait_event() {
  _t0=$NOW
  if [ "$FIFO_OK" = 0 ]; then sleep "$1"; mono_set; return; fi
  _l=""; _r=1
  # shellcheck disable=SC3045
  read -r -t "$1" _l <&3 2>/dev/null && _r=0
  mono_set
  if [ "$_r" != 0 ] && [ -z "$_l" ]; then
    # a read that comes back at once without a line must not become a busy loop
    [ "$NOW" -gt "$_t0" ] || sleep 1
    return
  fi
  on_event "$_l"
  _i=0
  # shellcheck disable=SC3045
  while [ "$_i" -lt 50 ] && read -r -t 0.2 _l <&3 2>/dev/null; do on_event "$_l"; _i=$((_i + 1)); done
  mono_set
}

# ── The passes ───────────────────────────────────────────────────────────────
do_look() {
  LOOK_AT=$NEVER; SOON_AT=$NEVER; EV_FIRST=0
  # Reboot / power off: netd and iptables are going away - nothing to keep
  if shutting_down; then
    log_info "phone is shutting down - watchdog stops"
    exit 0
  fi
  [ "$NOW" -lt "$LATER_AT" ] || LATER_AT=$NEVER
  if [ "$NOW" -ge "$FULL_AT" ]; then
    tz_update; log_trim; log_trim "$GUARD_LOG"
  fi
  FULL_AT=$((NOW + FULL))
  lanc_lock
  if module_off; then
    # turned off / marked for removal in the root manager: undo at once
    if [ "$_was_off" != 1 ]; then
      lanc_teardown
      log_info "module disabled in the root manager - DHCP guard and rules removed"
      _was_off=1
    fi
  else
    [ "$_was_off" = 1 ] && log_info "module enabled again in the root manager"
    _was_off=0
  fi
  lanc_sync
  lanc_unlock
  mono_set
  echo "$P_NOW" > "$TICK_FILE"; echo "$P_NOW" > "$PASS_FILE"
  BEAT_AT=$((NOW + BEAT)); L_LAST=$NOW; FW_AT=$NEVER
  wifi_state_get "$W_IF"; W_SEEN=$W_STATE
  # repaired: is it right now? unreadable or failed: again soon
  case "$A_STATE" in
    keep | error) at_most LOOK_AT $((NOW + TICK)) ;;
    *) [ -z "$A_PROBLEM" ] || at_most FW_AT $((NOW + 2)) ;;
  esac
  [ "$D_STATE" = error ] && at_most LOOK_AT $((NOW + GUARD_RETRY))
  feeds_check
  # while the phone starts (wifi.interface may be set late), or without events
  if [ "$EV_OK" != 1 ]; then
    if [ $((NOW - STARTED)) -lt "$BOOT_FAST" ]; then at_most LOOK_AT $((NOW + TICK_BOOT)); else at_most LOOK_AT $((NOW + TICK)); fi
  elif [ $((NOW - STARTED)) -lt "$BOOT_FAST" ]; then at_most LOOK_AT $((NOW + TICK)); fi
  [ "$LOCK_OK" = 1 ] || at_most FW_AT $((NOW + TICK))
}

# After an iptables command of anyone: are the module's rules as they must
# be? The shell compares the text of iptables-save itself, no grep or sed.
fw_same() { # <4|6> <chain> <expected rules>: 0 = yes, or the table cannot be read now
  if [ "$1" = 6 ]; then _fs_b=$IPTS6_BIN; else _fs_b=$IPTS4_BIN; fi
  [ -n "$_fs_b" ] || return 1
  _fs_d=$("$_fs_b" -t filter 2>/dev/null)
  case "$_fs_d" in *"$NL:OUTPUT "*) ;; *) at_most FW_AT $((NOW + TICK)); return 0 ;; esac
  # Our rules as one block, nothing before or after it in the chain, and one
  # jump, for the right interface. Only "case": cutting the text with ${x%%y}
  # takes this shell many times longer.
  case "$_fs_d" in *"$NL$3$NL"*) ;; *) return 1 ;; esac
  case "$_fs_d" in *"$NL-A $2 "*"$NL$3$NL"* | *"$NL$3$NL-A $2 "*) return 1 ;; esac
  case "$_fs_d" in *"$NL-A OUTPUT -o $W_IF -j $2$NL"*) ;; *) return 1 ;; esac
  case "$_fs_d" in *" -j $2$NL"*" -j $2$NL"*) return 1 ;; esac
  return 0
}
fw_look() {
  FW_AT=$NEVER; L_LAST=$NOW
  L_GAP=$((L_GAP * 2))
  _fw_m=$TICK; [ $((NOW - STARTED)) -ge "$BOOT_FAST" ] || _fw_m=$TICK_BOOT
  [ "$L_GAP" -le "$_fw_m" ] || L_GAP=$_fw_m
  case "$A_STATE" in
    on)
      if ! fw_same 4 "$C_OUT" "$A_E4" || { [ "$A_V6" = 1 ] && ! fw_same 6 "$C_OUT6" "$A_E6"; }; then
        # netd in the middle of its own work, or a real change: the pass decides
        LOOK_AT=0; L_GAP=1
      fi ;;
  esac
  [ "$LOCK_OK" = 1 ] || at_most FW_AT $((NOW + TICK))
  unset _fs_b _fs_d _fw_m
}

# Every TICK s, without any program: does the guard still run?
guard_look() {
  GUARD_AT=$((NOW + TICK))
  [ "$_was_off" != 1 ] && [ "$D_STATE" != off ] && [ "$D_STATE" != error ] || return 0
  guard_pid_get || LOOK_AT=0
}

# ── Loop ─────────────────────────────────────────────────────────────────────
_wd_end() {
  read -r _lo 2>/dev/null < "$LOCK_DIR/pid" && [ "$_lo" = "$$" ] && lanc_unlock
  stop_child "$INO_PID"; stop_child "$MON_PID"
  feeds_clean
  read -r _lo 2>/dev/null < "$WD_PIDFILE" && [ "$_lo" = "$$" ] && rm -f "$WD_PIDFILE"
}
trap '_wd_end' EXIT
trap 'log_info "watchdog stopped"; exit 0' TERM INT HUP

mono_set
STARTED=$NOW
feeds_clean
rm -f "$EV_FIFO"
if mkfifo -m 600 "$EV_FIFO" 2>/dev/null; then exec 3<>"$EV_FIFO"; FIFO_OK=1   # read+write: never blocks, never ends
else log_warn "no event pipe - checking every ${TICK}s"; fi
log_info "watchdog started (pid $$)"

_was_off=""; D_STATE=""; A_STATE=""; W_SEEN=""; MON_FOR=""
LOOK_AT=0; SOON_AT=$NEVER; LATER_AT=$NEVER; FW_AT=$NEVER; FULL_AT=0; BEAT_AT=$NEVER; GUARD_AT=$((NOW + TICK))
EV_FIRST=0; L_EV=0; L_LAST=0; L_GAP=1
while :; do
  mono_set
  if [ "$NOW" -ge "$LOOK_AT" ] || [ "$NOW" -ge "$SOON_AT" ] || [ "$NOW" -ge "$LATER_AT" ] || [ "$NOW" -ge "$FULL_AT" ]; then
    do_look
  elif [ "$NOW" -ge "$FW_AT" ]; then fw_look
  elif [ "$NOW" -ge "$GUARD_AT" ]; then guard_look
  elif [ "$NOW" -ge "$BEAT_AT" ]; then
    BEAT_AT=$((NOW + BEAT)); status_beat
  else
    _next=$((NOW + TICK))
    for _x in "$LOOK_AT" "$SOON_AT" "$LATER_AT" "$FULL_AT" "$FW_AT" "$GUARD_AT" "$BEAT_AT"; do
      [ "$_x" -lt "$_next" ] && _next=$_x
    done
    wait_event $((_next - NOW))
  fi
done
