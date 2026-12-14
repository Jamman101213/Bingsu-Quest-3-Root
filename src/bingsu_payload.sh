#!/system/bin/sh
# Bingsu -> Lantern payload bridge.  The holder execs this after the cred
# has all eight IDs at 0 and the cap fields have been written.
echo "BINGSU_PAYLOAD_START $(date)"
echo "--- identity ---"
id
echo "--- capabilities before Lantern ---"
grep -E 'Cap|NoNewPrivs|Seccomp' /proc/self/status
echo "--- selinux ---"
getenforce
echo "--- lantern session ---"
sh /data/local/tmp/session.sh
rc=$?
echo "SESSION_RC=$rc"
echo "--- capabilities after Lantern ---"
grep -E 'Cap|NoNewPrivs|Seccomp' /proc/self/status
echo "BINGSU_PAYLOAD_DONE rc=$rc"
