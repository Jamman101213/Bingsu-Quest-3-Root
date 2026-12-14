/* euidtest: simulate the Bingsu fast-path credential state and verify that
 * an exec with only euid 0 (real/saved still 2000) and securebits 0 gains
 * full capabilities from the bounding set, then that asuid 0 can normalize
 * the remaining IDs.
 *
 * Run as root (e.g. su -c /data/local/tmp/euidtest).  Test only; no kernel
 * write.  The process drops to real uid 2000 / euid 0 before exec.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <linux/capability.h>

static void show(const char *tag)
{
    FILE *f = fopen("/proc/self/status", "r");
    char line[256];
    long sb = prctl(PR_GET_SECUREBITS, 0, 0, 0, 0);

    printf("%s uid=%d euid=%d gid=%d egid=%d securebits=%ld\n",
           tag, (int)getuid(), (int)geteuid(), (int)getgid(), (int)getegid(), sb);
    if (!f) {
        perror("open status");
        return;
    }
    while (fgets(line, sizeof line, f)) {
        if (!strncmp(line, "Uid:", 4) || !strncmp(line, "Gid:", 4) ||
            !strncmp(line, "Cap", 3) || !strncmp(line, "NoNewPrivs:", 11))
            fputs(line, stdout);
    }
    fclose(f);
}

int main(void)
{
    struct __user_cap_header_struct hdr = {
        .version = _LINUX_CAPABILITY_VERSION_3,
        .pid = 0,
    };
    struct __user_cap_data_struct data[2] = {{0}};

    setvbuf(stdout, NULL, _IONBF, 0);
    show("START");

    /* This process is root. Make the credential look like the holder after
     * the single euid write: real/saved stay at the shell UID, euid is 0. */
    if (setresgid(2000, 2000, 2000))
        perror("setresgid");
    if (setresuid(2000, 0, 2000))
        perror("setresuid");
    if (prctl(PR_SET_SECUREBITS, 0, 0, 0, 0))
        perror("PR_SET_SECUREBITS");
    /* Drop all process capabilities; the bounding set is untouched. */
    if (syscall(SYS_capset, &hdr, data))
        perror("capset");
    show("PRE-EXEC");

    /* Execute asuid directly: a plain /system/bin/sh drops euid back to
     * the real UID on startup, which loses the privileged-root exec. */
    execl("/data/local/tmp/asuid", "asuid", "0", "/system/bin/sh", "-c",
          "echo AFTER-EXEC; id; grep -E '^(Uid|Gid|Cap[A-Za-z]*|NoNewPrivs):' /proc/self/status",
          (char *)NULL);
    perror("execl asuid");
    return 1;
}
