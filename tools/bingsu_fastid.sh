#!/system/bin/sh
# Diagnostic payload for the Bingsu fast-release proof.
# Executed by bingsu_hold_fast via: asuid 0 /system/bin/sh <this file>
echo "FASTID uid=$(id -u) euid=$(id -u) context=$(id -Z 2>/dev/null)"
id
grep -E '^(Uid|Gid|CapInh|CapPrm|CapEff|CapBnd|CapAmb|NoNewPrivs|Seccomp):' /proc/self/status
