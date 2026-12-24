#!/system/bin/sh
#
# q3s_cleanup.sh
#
# Stop leftover race/gate helper processes from an earlier attempt before a new
# cycle starts. The bracket in the pkill pattern ([.] / [_] / [y] / [d]) keeps
# pkill -f from matching this script's own command line.
#
# Note: this kills the credential holder too. The host script only calls this
# when it has already checked that no holder is alive, because a partial cred
# needs a reboot, not a restart.
pkill -f 'bingsu_gate[.]sh' 2>/dev/null
pkill -f 'q3s_uar_exp[_]' 2>/dev/null
pkill -f 'bingsu_keepbus[y]' 2>/dev/null
pkill -f 'q3s_bingsu_hol[d]' 2>/dev/null

# Give the killed processes a moment to exit, then show what is left.
sleep 1
echo "--- remaining ---"
ps -A -o PID,NAME,ARGS 2>/dev/null | grep -E 'keepbusy|uar_exp|bingsu' | grep -v grep
echo "clean_done"
