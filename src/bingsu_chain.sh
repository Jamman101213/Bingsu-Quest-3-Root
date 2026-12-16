#!/system/bin/sh
# One-boot cred chain after SELinux is Permissive and bingsu_hold_fast is
# already running.  Writes the three fast-path fields in order, verifying each
# on-device, then touches the holder marker so it execs asuid 0.
#
# usage: bingsu_chain.sh EUID_TARGET SEC_TARGET CAP_TARGET DTOR HOLDER PID [PORT_BASE] [PER_FIELD_MAX]
TMP=/data/local/tmp
EUID_T="$1"
SEC_T="$2"
CAP_T="$3"
DTOR="$4"
HOLDER="$5"
PORT="${6:-53500}"
MAX="${7:-64}"
CHAIN="$TMP/chain.status"
BOOT=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null)

: > "$CHAIN"
# Liveness marker: the first gate can run for minutes before it reports, and
# callers (the HorizonX app) must be able to tell "started" from "never ran".
echo "CHAIN_START boot=$BOOT holder=$HOLDER" >> "$CHAIN"

step() {
	name="$1"
	tgt="$2"
	val="$3"
	field="$4"
	max="$5"
	st="$TMP/g_${name}.status"
	lg="$TMP/g_${name}.log"
	echo "CHAIN_STEP $name start" >> "$CHAIN"
	# Only the EUID step uses a 50 ms pre-sleep to cut ~0.95 s of dead time
	# per attempt; securebits and cap_bset keep the proven 1 s pre-sleep.
	sleep_us=1000000
	[ "$name" = "euid" ] && sleep_us=50000
	"$TMP/bingsu_gate.sh" "$tgt" "$val" "$DTOR" "$HOLDER" "$field" "$max" \
		"$st" "$lg" "$sleep_us" "$PORT" 4096 620 150 0 80 0 0
	rc=$?
	s=$(cat "$st" 2>/dev/null)
	echo "$name rc=$rc $s" >> "$CHAIN"
	case "$s" in
	GATE_DONE*ok*) return 0 ;;
	*) return 1 ;;
	esac
}

if [ "$(cat /proc/sys/kernel/random/boot_id 2>/dev/null)" != "$BOOT" ]; then
	echo "ABORT reboot" >> "$CHAIN"
	exit 3
fi
if [ ! -d "/proc/$HOLDER" ]; then
	echo "ABORT holder-gone" >> "$CHAIN"
	exit 2
fi
if [ "$(getenforce 2>/dev/null)" != "Permissive" ]; then
	echo "ABORT selinux-enforcing" >> "$CHAIN"
	exit 4
fi

step euid "$EUID_T" 2000 euid "$MAX" || exit 1
PORT=$((PORT + 2000))
step sec "$SEC_T" 47 securebits "$MAX" || exit 1
PORT=$((PORT + 2000))
step cap "$CAP_T" 193 capbnd "$MAX" || exit 1

# Re-read all three fields immediately before releasing: the holder execs
# exactly once, so a partially written cred must never get the marker.
u=$(sed -n 's/^Uid:[[:space:]]*\([0-9]*\)[[:space:]]*\([0-9]*\).*/\2/p' "/proc/$HOLDER/status" 2>/dev/null)
b=$(sed -n 's/^CapBnd:[[:space:]]*\([0-9a-fA-F]*\).*/\1/p' "/proc/$HOLDER/status" 2>/dev/null)
if [ "$u" != "0" ] || [ "$(cat "$TMP/bingsu_securebits" 2>/dev/null)" != "0" ] || \
   { [ "$b" != "00000000ffffffff" ] && [ "$b" != "ffffffff" ]; }; then
	echo "ABORT final-verify euid=$u capbnd=$b" >> "$CHAIN"
	exit 5
fi

# All three fields verified: let the holder release through asuid 0.
touch "$TMP/bingsu_go"
echo "CHAIN_ALL_OK" >> "$CHAIN"
exit 0
