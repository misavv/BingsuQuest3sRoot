#!/system/bin/sh
#
# q3s_payload.sh
#
# Runs as real uid 0 through:
#   asuid 0 /system/bin/sh /data/local/tmp/q3s_payload.sh
# after bingsu_chain.sh verifies the three credential fields.
#
# What this script does:
#   1. Write proof of uid 0 and start q3s_rootd (a small fallback root agent).
#   2. Change ro.secure to 0 in the live property area (runtime only).
#   3. Restart adbd through init so the new adbd stays uid 0.
#
# The host script waits for ADB to reconnect and checks `adb shell whoami`.
# Nothing here writes to a partition. A reboot clears all of it.

LOG=/data/local/tmp/q3s_root_proof.log
TMP=/data/local/tmp

# ---------------------------------------------------------------------------
# 1. Save proof of our credentials before touching anything else.
# ---------------------------------------------------------------------------
{
	echo "Q3S_ROOT_PAYLOAD_START $(date)"
	id
	grep -E '^(Uid|Gid|Cap|NoNewPrivs|Seccomp):' /proc/self/status
	echo "selinux=$(getenforce)"
	echo "boot_id=$(cat /proc/sys/kernel/random/boot_id)"
} > "$LOG" 2>&1
chmod 0666 "$LOG" 2>/dev/null

# ---------------------------------------------------------------------------
# 2. Start the optional root socket daemon. This is only a safety net for
#    debugging or recovery if adbd root does not come up right away.
# ---------------------------------------------------------------------------
"$TMP/q3s_rootd" >/dev/null 2>&1
sleep 1
if [ -S "$TMP/q3s_rootd.sock" ]; then
	echo "ROOTD_SOCKET=up" >> "$LOG"
else
	echo "ROOTD_SOCKET=missing" >> "$LOG"
fi

# ---------------------------------------------------------------------------
# 3. Patch ro.secure in the live property area.
#
# Android 14 adbd calls should_drop_privileges() at startup. On this user
# build ro.secure is "1", so adbd normally drops itself to uid 2000 (shell).
# init refuses setprop on ro.* properties, so q3s_adbprop flips the one-byte
# value "1" to "0" directly in /dev/__properties__.
#
# Fallback: if ro.secure cannot be patched, ro.debuggable=1 together with
# service.adb.root=1 also makes should_drop_privileges() return false.
# ---------------------------------------------------------------------------
if [ -x "$TMP/q3s_adbprop" ]; then
	"$TMP/q3s_adbprop" ro.secure 0 >> "$LOG" 2>&1
	if [ "$(getprop ro.secure)" != "0" ]; then
		"$TMP/q3s_adbprop" ro.debuggable 1 >> "$LOG" 2>&1
	fi
fi
chmod 0666 "$LOG" 2>/dev/null

# Mark the boot as adb-root. adbd reads this together with ro.debuggable on
# the fallback path, and init may use the property trigger to restart adbd.
setprop service.adb.root 1 2>> "$LOG"
echo "ADB_PROPS ro.secure=$(getprop ro.secure) ro.debuggable=$(getprop ro.debuggable) service.adb.root=$(getprop service.adb.root)" >> "$LOG"
chmod 0666 "$LOG" 2>/dev/null

# ---------------------------------------------------------------------------
# 4. Restart adbd through init.
#
# This kills the host's current ADB transport. That is fine: this script was
# launched by the holder, which was already reparented to init, so it keeps
# running. The host reconnects when the new adbd opens the USB function.
# ---------------------------------------------------------------------------
setprop ctl.restart adbd 2>> "$LOG"
sleep 2

# If init did not bring adbd back yet, ask it to start the service once.
pid=$(pidof adbd 2>/dev/null)
pid=${pid%% *}
if [ -z "$pid" ]; then
	setprop ctl.start adbd 2>> "$LOG"
	sleep 2
	pid=$(pidof adbd 2>/dev/null)
	pid=${pid%% *}
fi

# Read the uid of the running adbd to see whether the restart took effect.
uid=""
if [ -n "$pid" ]; then
	uid=$(sed -n 's/^Uid:[[:space:]]*\([0-9]*\).*/\1/p' "/proc/$pid/status" 2>/dev/null)
fi

# ctl.restart sometimes leaves the old shell-uid adbd in place. If that
# happens, do a full stop/start and read the uid again.
if [ -n "$uid" ] && [ "$uid" != "0" ]; then
	setprop ctl.stop adbd 2>> "$LOG"
	sleep 1
	setprop ctl.start adbd 2>> "$LOG"
	sleep 2
	pid=$(pidof adbd 2>/dev/null)
	pid=${pid%% *}
	if [ -n "$pid" ]; then
		uid=$(sed -n 's/^Uid:[[:space:]]*\([0-9]*\).*/\1/p' "/proc/$pid/status" 2>/dev/null)
	fi
fi
echo "ADBD pid=$pid uid=$uid" >> "$LOG"

# Last resort: if init's adbd is crash-looping (for example because the
# service passes an unusable --root_seclabel on this firmware), stop the
# service and run the same stock binary directly as uid 0 without that
# argument. ro.secure is 0, so the direct process also skips the privilege
# drop and stays root while SELinux is permissive.
if [ -z "$pid" ]; then
	setprop ctl.stop adbd 2>> "$LOG"
	sleep 1
	ADBD=/apex/com.android.adbd/bin/adbd
	[ -x "$ADBD" ] || ADBD=/system/bin/adbd
	if [ -x "$ADBD" ]; then
		cd /
		setsid "$ADBD" >/dev/null 2>&1 </dev/null &
		sleep 2
		pid=$(pidof adbd 2>/dev/null)
		pid=${pid%% *}
		uid=""
		[ -n "$pid" ] && uid=$(sed -n 's/^Uid:[[:space:]]*\([0-9]*\).*/\1/p' "/proc/$pid/status" 2>/dev/null)
	fi
	echo "ADBD_FALLBACK pid=$pid uid=$uid" >> "$LOG"
fi

chmod 0666 "$LOG" 2>/dev/null
echo "Q3S_ROOT_PAYLOAD_DONE" >> "$LOG"
chmod 0666 "$LOG" 2>/dev/null
