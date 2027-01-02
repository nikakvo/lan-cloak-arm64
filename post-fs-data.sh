#!/system/bin/sh
# post-fs-data.sh - early boot, before Wi-Fi starts.
# Clears the previous boot's runtime state, sets the firewall rules (kept by
# the watchdog, service.sh, after netd has set up its chains) and starts the
# DHCP guard as early as Android allows it: the first DHCP request after boot
# must already be clean. The guard waits for the Wi-Fi interface by itself.
MODDIR=${0%/*}
[ -f "$MODDIR/sh/common.sh" ] || exit 0
. "$MODDIR/sh/common.sh"
. "$MODDIR/sh/dhcp.sh"
. "$MODDIR/sh/announce.sh"
. "$MODDIR/sh/sync.sh"

# Started by this script itself, see the end
if [ "$1" = wait-bpf ]; then
  _n=0
  while ! bpf_ready; do
    _n=$((_n + 1))
    [ "$_n" -lt 1200 ] || { log_warn "Android's eBPF loader did not finish - the watchdog starts the DHCP guard later"; exit 0; }
    sleep 0.1 2>/dev/null || sleep 1
  done
  module_off && exit 0
  lanc_lock
  lanc_sync
  lanc_unlock
  exit 0
fi

mkdir -p "$STATE_DIR" "$LOGS_DIR" "$BACKUP_DIR"
chmod 700 "$DATA_DIR" 2>/dev/null
rm -rf "$LOCK_DIR"
rm -f "$WD_PIDFILE" "$TICK_FILE" "$STATUS_FILE" "$SINCE_FILE" "$GUARD_PIDFILE" "$GUARD_FAIL" \
      "$IPT_WAIT_FILE" "$IPTR_WAIT_FILE" "$STATE_DIR/applied" "$PASS_FILE" "$EV_OK_FILE" "$FEEDS_FILE" "$EV_FIFO" "$TZ_FILE" "$STATE_DIR/devname"
# temp files of a writer killed between write and rename (at a shutdown):
# a new boot has new pids, so nothing else would ever remove them
rm -f "$STATUS_FILE".tmp.* "$MODPROP".tmp.* "$CONF.tmp" 2>/dev/null
# 1.0-r1 and older wrote everything with umask 0 (0666)
chmod 0644 "$MODPROP" "$CONF" "$LOG" "$GUARD_LOG" 2>/dev/null
conf_init
log_trim
log_trim "$GUARD_LOG"
log_info "boot: $(sed -n 's/^version=//p' "$MODPROP" 2>/dev/null), Wi-Fi interface $(wifi_iface)"
module_off && exit 0
lanc_lock
lanc_sync
lanc_unlock
[ "$D_EARLY" = 1 ] || exit 0
# The guard may not load its eBPF program yet (bpf_ready in sh/dhcp.sh), and
# Android waits for this script: wait in the background, and start the guard
# in the moment Android's loader is done - still long before Wi-Fi.
# (A process of its own, not a subshell: the lock holds the owner's pid.)
if [ -n "$BB" ]; then "$BB" sh "$MODDIR/post-fs-data.sh" wait-bpf </dev/null >/dev/null 2>&1 &
else sh "$MODDIR/post-fs-data.sh" wait-bpf </dev/null >/dev/null 2>&1 & fi
exit 0
