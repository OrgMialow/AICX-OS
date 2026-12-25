#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/perf_event.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/ptrace.h>
#include <sys/reboot.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#define NR_AICX_VERSION		548
#define NR_AICX_TRUST_GET	549
#define NR_AICX_TRUST_SET	550
#define NR_AICX_CAPS_GET	551
#define NR_AICX_CAPS_SET	552
#define NR_AICX_POLICY_GET	553
#define NR_AICX_POLICY_SET	554

#define AICX_ABI_VERSION	0x000400
#define AICX_CAP_TRUST_ADMIN	(1ULL << 0)
#define AICX_CAP_MODULE		(1ULL << 1)
#define AICX_CAP_DEBUG		(1ULL << 2)
#define AICX_CAP_MOUNT		(1ULL << 3)
#define AICX_CAP_PERFMON	(1ULL << 4)
#define AICX_CAP_RAWIO		(1ULL << 5)
#define AICX_CAP_JIT		(1ULL << 6)
#define AICX_CAP_KERNEL_FS	(1ULL << 7)
#define AICX_CAP_ALL		0xffULL

#define AICX_POLICY_FS_GUARD		(1ULL << 0)
#define AICX_POLICY_WX_GUARD		(1ULL << 1)
#define AICX_POLICY_MOUNT_GUARD		(1ULL << 2)
#define AICX_POLICY_PERFMON_GUARD	(1ULL << 3)
#define AICX_POLICY_RAWNET_GUARD	(1ULL << 4)
#define AICX_POLICY_DEBUG_GUARD		(1ULL << 5)
#define AICX_POLICY_LOCKDOWN		(1ULL << 6)
#define AICX_POLICY_DEFAULT	(AICX_POLICY_FS_GUARD | \
				 AICX_POLICY_MOUNT_GUARD | \
				 AICX_POLICY_PERFMON_GUARD | \
				 AICX_POLICY_RAWNET_GUARD)
#define AICX_POLICY_STRICT	(AICX_POLICY_DEFAULT | \
				 AICX_POLICY_WX_GUARD | \
				 AICX_POLICY_DEBUG_GUARD)
#define AICX_CAPS_GRANT		(AICX_CAP_DEBUG | AICX_CAP_MOUNT | \
				 AICX_CAP_PERFMON | AICX_CAP_RAWIO | \
				 AICX_CAP_JIT | AICX_CAP_KERNEL_FS)

enum setup_kind {
	SETUP_DEMOTE = 0,
	SETUP_DEMOTE_CAPS,
};

static int failures;
static char proc_buf[65536];
static volatile pid_t g_target_pid;

static int stat_at_least(const char *buf, const char *key, long min)
{
	const char *p = strstr(buf, key);
	long value;

	if (!p)
		return 0;
	value = strtol(p + strlen(key), NULL, 10);
	return value >= min;
}

static void check(int cond, const char *what)
{
	if (cond) {
		printf("PASS  %s\n", what);
	} else {
		printf("FAIL  %s (errno=%d %s)\n", what, errno, strerror(errno));
		failures++;
	}
	fflush(stdout);
}

static int read_proc(void)
{
	int fd = open("/proc/aicx", O_RDONLY);
	ssize_t n;

	if (fd < 0)
		return -1;
	memset(proc_buf, 0, sizeof(proc_buf));
	n = read(fd, proc_buf, sizeof(proc_buf) - 1);
	close(fd);
	if (n <= 0)
		return -1;
	proc_buf[n] = '\0';
	return 0;
}

static int proc_write(const char *cmd)
{
	int fd = open("/proc/aicx", O_WRONLY);
	ssize_t n;
	int saved;

	if (fd < 0)
		return -1;
	n = write(fd, cmd, strlen(cmd));
	saved = errno;
	close(fd);
	errno = saved;
	if (n != (ssize_t)strlen(cmd)) {
		if (n >= 0)
			errno = EIO;
		return -1;
	}
	return 0;
}

static int run_suite_child(void (*fn)(void), int setup, unsigned long caps)
{
	int p[2];
	pid_t pid;
	int status;
	ssize_t n;
	long r;

	if (pipe(p) != 0) {
		check(0, "create suite sync pipe");
		return -1;
	}
	pid = fork();
	if (pid == 0) {
		char c;

		close(p[1]);
		n = read(p[0], &c, 1);
		close(p[0]);
		if (n != 1)
			_exit(98);
		failures = 0;
		fn();
		_exit(failures ? 1 : 0);
	}
	if (pid < 0) {
		close(p[0]);
		close(p[1]);
		check(0, "fork suite child");
		return -1;
	}
	close(p[0]);
	r = syscall(NR_AICX_TRUST_SET, pid, 1);
	if (r == 0 && setup == SETUP_DEMOTE_CAPS)
		r = syscall(NR_AICX_CAPS_SET, pid, caps);
	if (r != 0) {
		kill(pid, SIGKILL);
		close(p[1]);
		waitpid(pid, &status, 0);
		check(0, "prepare suite child trust/caps");
		return -1;
	}
	n = write(p[1], "g", 1);
	close(p[1]);
	if (n != 1) {
		kill(pid, SIGKILL);
		waitpid(pid, &status, 0);
		check(0, "release suite child");
		return -1;
	}
	waitpid(pid, &status, 0);
	if (!WIFEXITED(status))
		return -1;
	return WEXITSTATUS(status);
}

static int perf_open_clock(void)
{
	struct perf_event_attr attr;

	memset(&attr, 0, sizeof(attr));
	attr.type = PERF_TYPE_SOFTWARE;
	attr.size = sizeof(attr);
	attr.config = PERF_COUNT_SW_CPU_CLOCK;
	attr.disabled = 1;
	attr.exclude_kernel = 1;
	attr.exclude_hv = 1;
	return (int)syscall(SYS_perf_event_open, &attr, 0, -1, -1, 0);
}

static void child_basic_suite(void)
{
	long r;
	int fd;
	int sock;

	/* Parent demoted us to user; trust_set cleared all capabilities. */
	check(syscall(NR_AICX_CAPS_GET, 0) == 0,
	      "demoted child has zero AICX capabilities");
	check(syscall(NR_AICX_TRUST_GET, 0) == 1,
	      "child trust_get reports user");

	errno = 0;
	r = syscall(NR_AICX_TRUST_SET, 0, 2);
	check(r == -1 && errno == EPERM, "user cannot raise own trust");
	check(syscall(NR_AICX_TRUST_GET, 0) == 1,
	      "trust remained user after denied raise");

	errno = 0;
	r = syscall(NR_AICX_TRUST_SET, 1, 0);
	check(r == -1 && errno == EPERM, "user cannot demote PID 1 anchor");
	check(syscall(NR_AICX_TRUST_GET, 1) == 2,
	      "PID 1 remains developer");

	errno = 0;
	r = ptrace(PTRACE_ATTACH, 1, NULL, NULL);
	check(r == -1 && errno == EPERM, "user ptrace of developer denied");

	{
		unsigned char dummy[256] = { 0 };

		errno = 0;
		r = syscall(SYS_init_module, dummy, sizeof(dummy), "");
		check(r == -1 && errno == EPERM,
		      "user module load denied");
	}

	errno = 0;
	r = syscall(NR_AICX_CAPS_SET, 1, 0);
	check(r == -1 && errno == EPERM, "user caps_set denied");

	fd = open("/proc/aicx", O_WRONLY);
	if (fd >= 0) {
		errno = 0;
		r = write(fd, "clear-audit\n", 12);
		check(r == -1 && errno == EPERM, "user /proc/aicx write denied");
		close(fd);
	} else {
		check(0, "open /proc/aicx for write");
	}

	/* Kernel interface file guard (CAP_RAWIO / CAP_KERNEL_FS). */
	errno = 0;
	fd = open("/proc/kcore", O_RDONLY);
	check(fd == -1 && errno == EACCES,
	      "fs guard denies /proc/kcore without CAP_RAWIO");
	if (fd >= 0)
		close(fd);

	errno = 0;
	fd = open("/proc/sys/kernel/modprobe", O_WRONLY);
	check(fd == -1 && errno == EACCES,
	      "fs guard denies modprobe write without CAP_KERNEL_FS");
	if (fd >= 0)
		close(fd);

	/* Perf, mount and raw socket capability gates. */
	errno = 0;
	fd = perf_open_clock();
	check(fd == -1 && errno == EPERM,
	      "perf_event_open denied without CAP_PERFMON");
	if (fd >= 0)
		close(fd);

	errno = 0;
	r = mount("none", "/mnt", "tmpfs", 0, NULL);
	check(r == -1 && errno == EPERM,
	      "mount denied without CAP_MOUNT");

	errno = 0;
	sock = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
	check(sock == -1 && errno == EPERM,
	      "AF_PACKET raw socket denied without CAP_RAWIO");
	if (sock >= 0)
		close(sock);
}

static void child_caps_suite(void)
{
	int fd;
	int sock;
	long r;

	check(syscall(NR_AICX_CAPS_GET, 0) == (long)AICX_CAPS_GRANT,
	      "granted capability mask visible to child");

	fd = open("/proc/kcore", O_RDONLY);
	check(fd >= 0, "fs guard allows /proc/kcore with CAP_RAWIO");
	if (fd >= 0)
		close(fd);

	fd = open("/proc/sys/kernel/modprobe", O_WRONLY);
	check(fd >= 0, "fs guard allows modprobe write with CAP_KERNEL_FS");
	if (fd >= 0)
		close(fd);

	fd = perf_open_clock();
	check(fd >= 0, "perf_event_open allowed with CAP_PERFMON");
	if (fd >= 0)
		close(fd);

	r = mount("none", "/mnt", "tmpfs", 0, NULL);
	check(r == 0, "mount allowed with CAP_MOUNT");
	if (r == 0)
		check(umount2("/mnt", 0) == 0, "umount tmpfs after capability mount");

	sock = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
	check(sock >= 0, "AF_PACKET raw socket allowed with CAP_RAWIO");
	if (sock >= 0)
		close(sock);
}

static void child_strict_suite(void)
{
	void *p;
	pid_t target;
	int status;
	long r;

	p = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
		 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	check(p != MAP_FAILED, "mmap RW succeeds under strict policy");
	if (p != MAP_FAILED) {
		errno = 0;
		r = mprotect(p, 4096, PROT_READ | PROT_WRITE | PROT_EXEC);
		check(r == -1 && errno == EPERM,
		      "strict W^X blocks mprotect RWX without CAP_JIT");
		errno = 0;
		r = mprotect(p, 4096, PROT_READ | PROT_EXEC);
		check(r == 0, "strict W^X allows RW->RX transition");
		munmap(p, 4096);
	}

	errno = 0;
	p = mmap(NULL, 4096, PROT_READ | PROT_WRITE | PROT_EXEC,
		 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	check(p == MAP_FAILED && errno == EPERM,
	      "strict W^X blocks direct mmap RWX without CAP_JIT");
	if (p != MAP_FAILED)
		munmap(p, 4096);

	target = fork();
	if (target == 0) {
		for (;;)
			pause();
	}
	if (target > 0) {
		usleep(20000);
		errno = 0;
		r = ptrace(PTRACE_ATTACH, target, NULL, NULL);
		check(r == -1 && errno == EPERM,
		      "strict debug guard denies equal-trust ptrace without CAP_DEBUG");
		kill(target, SIGKILL);
		waitpid(target, &status, 0);
	} else {
		check(0, "fork equal-trust ptrace target");
	}
}

static void child_debug_tracer_suite(void)
{
	int status;
	long r;

	check(syscall(NR_AICX_CAPS_GET, 0) == AICX_CAP_DEBUG,
	      "tracer holds only CAP_DEBUG");
	errno = 0;
	r = ptrace(PTRACE_ATTACH, g_target_pid, NULL, NULL);
	check(r == 0, "strict debug guard allows ptrace with CAP_DEBUG");
	if (r == 0) {
		pid_t waited = waitpid(g_target_pid, &status, __WALL);

		check(waited == g_target_pid, "ptrace stop observed by tracer");
		if (waited == g_target_pid)
			ptrace(PTRACE_DETACH, g_target_pid, NULL, NULL);
	}
}

int main(void)
{
	long r;
	int status;
	int rc;
	pid_t pid;

	setvbuf(stdout, NULL, _IONBF, 0);
	mkdir("/proc", 0555);
	mkdir("/sys", 0555);
	mkdir("/dev", 0755);
	mkdir("/mnt", 0755);
	if (mount("proc", "/proc", "proc", 0, NULL) && errno != EBUSY) {
		perror("mount proc");
		return 1;
	}
	mount("sysfs", "/sys", "sysfs", 0, NULL);
	mount("devtmpfs", "/dev", "devtmpfs", 0, NULL);
	printf("AICX 0.4 initramfs self-test starting\n");

	r = syscall(NR_AICX_VERSION);
	check(r == AICX_ABI_VERSION, "aicx_version syscall returns ABI 0x000400");
	check(syscall(NR_AICX_TRUST_GET, 0) == 2,
	      "init has developer trust");
	check(syscall(NR_AICX_TRUST_GET, 1) == 2,
	      "PID 1 has developer trust");
	check(syscall(NR_AICX_CAPS_GET, 0) == (long)AICX_CAP_ALL,
	      "init has all AICX capabilities");
	check(syscall(NR_AICX_CAPS_GET, 1) == (long)AICX_CAP_ALL,
	      "PID 1 has all AICX capabilities");
	check(syscall(NR_AICX_POLICY_GET) == (long)AICX_POLICY_DEFAULT,
	      "default hardening policy active at boot");

	/* Demote and restore a child through /proc/aicx; caps follow trust. */
	pid = fork();
	if (pid == 0) {
		for (;;)
			pause();
	}
	{
		char cmd[64];

		snprintf(cmd, sizeof(cmd), "trust %d 1\n", pid);
		check(proc_write(cmd) == 0, "proc trust command accepted");
		check(syscall(NR_AICX_TRUST_GET, pid) == 1,
		      "proc trust set child to user");
		check(syscall(NR_AICX_CAPS_GET, pid) == 0,
		      "demoting child clears its AICX capabilities");
		snprintf(cmd, sizeof(cmd), "grant %d\n", pid);
		check(proc_write(cmd) == 0, "proc grant command accepted");
		check(syscall(NR_AICX_TRUST_GET, pid) == 2,
		      "proc grant promoted child to developer");
		check(syscall(NR_AICX_CAPS_GET, pid) == (long)AICX_CAP_ALL,
		      "promoting child restores all capabilities");
		kill(pid, SIGKILL);
		waitpid(pid, &status, 0);
	}

	/* Proc caps command sets a precise capability mask on a user task. */
	pid = fork();
	if (pid == 0) {
		for (;;)
			pause();
	}
	if (pid > 0) {
		char cmd[64];

		check(syscall(NR_AICX_TRUST_SET, pid, 1) == 0,
		      "demote child before proc caps test");
		snprintf(cmd, sizeof(cmd), "caps %d 20\n", pid);
		check(proc_write(cmd) == 0, "proc caps command accepted");
		check(syscall(NR_AICX_CAPS_GET, pid) == AICX_CAP_RAWIO,
		      "proc caps set child CAP_RAWIO only");
		kill(pid, SIGKILL);
		waitpid(pid, &status, 0);
	} else {
		check(0, "fork proc caps target");
	}

	/* Invalid arguments and PID 1 anchors. */
	errno = 0;
	r = syscall(NR_AICX_TRUST_SET, 0, 99);
	check(r == -1 && errno == EINVAL, "invalid trust level rejected");
	errno = 0;
	r = syscall(NR_AICX_CAPS_SET, 0, 1UL << 63);
	check(r == -1 && errno == EINVAL, "invalid capability mask rejected");
	errno = 0;
	r = syscall(NR_AICX_POLICY_SET, 1UL << 63);
	check(r == -1 && errno == EINVAL, "invalid policy mask rejected");
	errno = 0;
	r = syscall(NR_AICX_TRUST_SET, 1, 0);
	check(r == -1 && errno == EPERM, "developer cannot demote PID 1 anchor");
	check(syscall(NR_AICX_TRUST_GET, 1) == 2,
	      "PID 1 stays developer after denied demotion");
	errno = 0;
	r = syscall(NR_AICX_CAPS_SET, 1, 0);
	check(r == -1 && errno == EPERM,
	      "PID 1 capability mask is an immutable anchor");

	/* Default-policy guard suite as an ordinary user task. */
	rc = run_suite_child(child_basic_suite, SETUP_DEMOTE, 0);
	check(rc == 0, "default-policy guard suite passed");

	/* Policy syscall set/restore and proc set. */
	r = syscall(NR_AICX_POLICY_SET, AICX_POLICY_STRICT);
	check(r == 0 && syscall(NR_AICX_POLICY_GET) ==
	      (long)AICX_POLICY_STRICT,
	      "policy_set syscall enables strict policy");
	check(proc_write("policy default\n") == 0,
	      "proc policy default restores default policy");
	check(syscall(NR_AICX_POLICY_GET) == (long)AICX_POLICY_DEFAULT,
	      "policy restored to default");

	/* Non-developers can never receive trust_admin. */
	pid = fork();
	if (pid == 0) {
		for (;;)
			pause();
	}
	if (pid > 0) {
		check(syscall(NR_AICX_TRUST_SET, pid, 1) == 0,
		      "demote child before admin-grant test");
		errno = 0;
		r = syscall(NR_AICX_CAPS_SET, pid, AICX_CAP_TRUST_ADMIN);
		check(r == -1 && errno == EPERM,
		      "cannot grant trust_admin to a non-developer");
		check(syscall(NR_AICX_CAPS_GET, pid) == 0,
		      "denied admin grant leaves child capabilities unchanged");
		kill(pid, SIGKILL);
		waitpid(pid, &status, 0);
	} else {
		check(0, "fork admin-grant target");
	}

	/* Capability-granted suite exercises every allow path. */
	rc = run_suite_child(child_caps_suite, SETUP_DEMOTE_CAPS,
			     AICX_CAPS_GRANT);
	check(rc == 0, "capability-granted suite passed");

	/* Strict policy: W^X and debug guard, then CAP_DEBUG allow path. */
	check(proc_write("policy strict\n") == 0,
	      "proc policy strict enables strict policy");
	check(syscall(NR_AICX_POLICY_GET) == (long)AICX_POLICY_STRICT,
	      "strict policy visible through policy_get");
	rc = run_suite_child(child_strict_suite, SETUP_DEMOTE, 0);
	check(rc == 0, "strict-policy user suite passed");

	pid = fork();
	if (pid == 0) {
		for (;;)
			pause();
	}
	if (pid > 0) {
		check(syscall(NR_AICX_TRUST_SET, pid, 1) == 0,
		      "demote ptrace target under strict policy");
		g_target_pid = pid;
		rc = run_suite_child(child_debug_tracer_suite,
				     SETUP_DEMOTE_CAPS, AICX_CAP_DEBUG);
		check(rc == 0, "strict-policy CAP_DEBUG tracer suite passed");
		kill(pid, SIGKILL);
		waitpid(pid, &status, 0);
	} else {
		check(0, "fork strict debug target");
	}

	check(proc_write("policy default\n") == 0,
	      "proc policy default restored after strict suite");
	check(syscall(NR_AICX_POLICY_GET) == (long)AICX_POLICY_DEFAULT,
	      "policy default active again");

	/* Active quarantine kills the target and clears its labels. */
	pid = fork();
	if (pid == 0) {
		for (;;)
			pause();
	}
	if (pid > 0) {
		char cmd[64];

		snprintf(cmd, sizeof(cmd), "quarantine %d\n", pid);
		check(proc_write(cmd) == 0, "proc quarantine command accepted");
		waitpid(pid, &status, 0);
		check(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL,
		      "quarantined target terminated with SIGKILL");
	} else {
		check(0, "fork quarantine target");
	}
	errno = 0;
	check(proc_write("quarantine 1\n") == -1 && errno == EPERM,
	      "quarantine of PID 1 rejected");

	/* Final /proc/aicx state and audit assertions. */
	check(read_proc() == 0, "read /proc/aicx");
	check(strstr(proc_buf, "release: AICX Linux 0.4") != NULL,
	      "/proc/aicx reports AICX 0.4 release");
	check(strstr(proc_buf, "abi: 0x000400") != NULL,
	      "/proc/aicx reports ABI 0x000400");
	check(strstr(proc_buf, "lsm: aicx") != NULL,
	      "/proc/aicx reports active LSM");
	check(strstr(proc_buf, "current_caps: 0x00000000000000ff") != NULL,
	      "/proc/aicx reports current capability mask");
	check(strstr(proc_buf,
		     "current_caps_names: trust_admin module debug mount perfmon rawio jit kernel_fs") != NULL,
	      "/proc/aicx reports capability names");
	check(strstr(proc_buf, "policy_names:") != NULL,
	      "/proc/aicx reports policy names");
	check(strstr(proc_buf, "stat_selftest_pass: 1") != NULL,
	      "kernel late_init selftest recorded PASS");
	check(stat_at_least(proc_buf, "stat_deny_ptrace: ", 1),
	      "audit counter recorded ptrace denial");
	check(stat_at_least(proc_buf, "stat_deny_module: ", 1),
	      "audit counter recorded module denial");
	check(stat_at_least(proc_buf, "stat_deny_trust_set: ", 2),
	      "audit counter recorded trust escalation denials");
	check(stat_at_least(proc_buf, "stat_deny_proc_write: ", 1),
	      "audit counter recorded proc write denial");
	check(stat_at_least(proc_buf, "stat_deny_file: ", 2),
	      "audit counter recorded kernel file denials");
	check(stat_at_least(proc_buf, "stat_deny_wx: ", 2),
	      "audit counter recorded W^X denials");
	check(stat_at_least(proc_buf, "stat_deny_mount: ", 1),
	      "audit counter recorded mount denial");
	check(stat_at_least(proc_buf, "stat_deny_perfmon: ", 1),
	      "audit counter recorded perf denial");
	check(stat_at_least(proc_buf, "stat_deny_rawnet: ", 1),
	      "audit counter recorded raw socket denial");
	check(stat_at_least(proc_buf, "stat_deny_cap: ", 3),
	      "audit counter recorded capability denials");
	check(stat_at_least(proc_buf, "stat_cap_set: ", 3),
	      "audit counter recorded capability grants");
	check(stat_at_least(proc_buf, "stat_policy_set: ", 4),
	      "audit counter recorded policy changes");
	check(stat_at_least(proc_buf, "stat_quarantine: ", 1),
	      "audit counter recorded quarantine");
	check(strstr(proc_buf, "ptrace denied") != NULL,
	      "audit ring contains ptrace denial record");
	check(strstr(proc_buf, "kernel load denied") != NULL,
	      "audit ring contains module denial record");
	check(strstr(proc_buf, "kernel file read denied") != NULL,
	      "audit ring contains kernel file denial record");
	check(strstr(proc_buf, "mprotect W+X denied") != NULL,
	      "audit ring contains W^X denial record");
	check(strstr(proc_buf, "mount denied") != NULL,
	      "audit ring contains mount denial record");
	check(strstr(proc_buf, "perf_event_open denied") != NULL,
	      "audit ring contains perf denial record");
	check(strstr(proc_buf, "raw socket denied") != NULL,
	      "audit ring contains raw socket denial record");
	check(strstr(proc_buf, "quarantined:") != NULL,
	      "audit ring contains quarantine record");
	check(strstr(proc_buf, "caps changed:") != NULL,
	      "audit ring contains capability change record");
	check(strstr(proc_buf, "policy changed:") != NULL,
	      "audit ring contains policy change record");

	/* One-way lockdown: policy becomes immutable until reboot. */
	check(proc_write("policy lockdown\n") == 0,
	      "proc policy lockdown accepted");
	check((syscall(NR_AICX_POLICY_GET) & AICX_POLICY_LOCKDOWN) != 0,
	      "lockdown bit visible in policy_get");
	errno = 0;
	r = syscall(NR_AICX_POLICY_SET, AICX_POLICY_DEFAULT);
	check(r == -1 && errno == EPERM,
	      "policy_set syscall rejected after lockdown");
	errno = 0;
	rc = proc_write("policy default\n");
	check(rc == -1 && errno == EPERM,
	      "proc policy write rejected after lockdown");
	check(syscall(NR_AICX_POLICY_GET) ==
	      (long)(AICX_POLICY_STRICT | AICX_POLICY_LOCKDOWN),
	      "locked strict policy remains in force");

	printf("%s\n", failures ? "AICX_LINUX_SELFTEST: FAIL" :
	       "AICX_LINUX_SELFTEST: PASS");
	sync();
	reboot(RB_POWER_OFF);
	for (;;)
		pause();
	return failures ? 1 : 0;
}