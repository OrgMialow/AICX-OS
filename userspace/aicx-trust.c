#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

#define NR_AICX_VERSION		548
#define NR_AICX_TRUST_GET	549
#define NR_AICX_TRUST_SET	550
#define NR_AICX_CAPS_GET	551
#define NR_AICX_CAPS_SET	552
#define NR_AICX_POLICY_GET	553
#define NR_AICX_POLICY_SET	554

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

static const struct {
	const char *name;
	unsigned long long bit;
} cap_defs[] = {
	{ "trust_admin", AICX_CAP_TRUST_ADMIN },
	{ "admin", AICX_CAP_TRUST_ADMIN },
	{ "module", AICX_CAP_MODULE },
	{ "debug", AICX_CAP_DEBUG },
	{ "mount", AICX_CAP_MOUNT },
	{ "perfmon", AICX_CAP_PERFMON },
	{ "rawio", AICX_CAP_RAWIO },
	{ "jit", AICX_CAP_JIT },
	{ "kernel_fs", AICX_CAP_KERNEL_FS },
};

static const char *trust_name(long level)
{
	switch (level) {
	case 0: return "untrusted";
	case 1: return "user";
	case 2: return "developer";
	default: return "invalid";
	}
}

static int parse_level(const char *s)
{
	if (!s)
		return -1;
	if (!strcmp(s, "0") || !strcmp(s, "untrusted"))
		return 0;
	if (!strcmp(s, "1") || !strcmp(s, "user"))
		return 1;
	if (!strcmp(s, "2") || !strcmp(s, "developer") || !strcmp(s, "dev"))
		return 2;
	return -1;
}

static int parse_caps(const char *spec, unsigned long long *out)
{
	char buf[256];
	char *save = NULL;
	char *tok;
	unsigned long long mask = 0;
	char *end = NULL;

	if (!spec || !*spec)
		return -1;
	if (!strncmp(spec, "0x", 2) || !strncmp(spec, "0X", 2)) {
		mask = strtoull(spec, &end, 16);
		if (end && *end == '\0') {
			*out = mask;
			return 0;
		}
		return -1;
	}
	if (!strcmp(spec, "all")) {
		*out = AICX_CAP_ALL;
		return 0;
	}
	if (!strcmp(spec, "none")) {
		*out = 0;
		return 0;
	}
	snprintf(buf, sizeof(buf), "%s", spec);
	for (tok = strtok_r(buf, ",+", &save); tok; tok = strtok_r(NULL, ",+", &save)) {
		size_t i;
		int found = 0;

		for (i = 0; i < sizeof(cap_defs) / sizeof(cap_defs[0]); i++) {
			if (!strcmp(tok, cap_defs[i].name)) {
				mask |= cap_defs[i].bit;
				found = 1;
				break;
			}
		}
		if (!found)
			return -1;
	}
	*out = mask;
	return 0;
}

static void format_caps(unsigned long long mask, char *buf, size_t size)
{
	size_t i;
	size_t used = 0;

	buf[0] = '\0';
	for (i = 0; i < sizeof(cap_defs) / sizeof(cap_defs[0]); i++) {
		if (!strcmp(cap_defs[i].name, "admin"))
			continue;
		if (mask & cap_defs[i].bit) {
			int n = snprintf(buf + used, size - used, "%s%s",
					 used ? "," : "", cap_defs[i].name);
			if (n < 0 || (size_t)n >= size - used)
				return;
			used += (size_t)n;
		}
	}
	if (!used)
		snprintf(buf, size, "none");
}

static void format_policy(unsigned long long mask, char *buf, size_t size)
{
	static const struct {
		const char *name;
		unsigned long long bit;
	} defs[] = {
		{ "fs_guard", AICX_POLICY_FS_GUARD },
		{ "wx_guard", AICX_POLICY_WX_GUARD },
		{ "mount_guard", AICX_POLICY_MOUNT_GUARD },
		{ "perfmon_guard", AICX_POLICY_PERFMON_GUARD },
		{ "rawnet_guard", AICX_POLICY_RAWNET_GUARD },
		{ "debug_guard", AICX_POLICY_DEBUG_GUARD },
		{ "lockdown", AICX_POLICY_LOCKDOWN },
	};
	size_t i;
	size_t used = 0;

	buf[0] = '\0';
	for (i = 0; i < sizeof(defs) / sizeof(defs[0]); i++) {
		if (mask & defs[i].bit) {
			int n = snprintf(buf + used, size - used, "%s%s",
					 used ? "," : "", defs[i].name);
			if (n < 0 || (size_t)n >= size - used)
				return;
			used += (size_t)n;
		}
	}
	if (!used)
		snprintf(buf, size, "none");
}

static int dump_proc(const char *prefix)
{
	FILE *f = fopen("/proc/aicx", "r");
	char line[512];
	int shown = 0;

	if (!f) {
		perror("/proc/aicx");
		return 1;
	}
	while (fgets(line, sizeof(line), f)) {
		if (!prefix || !strncmp(line, prefix, strlen(prefix))) {
			fputs(line, stdout);
			shown++;
		}
	}
	fclose(f);
	return shown ? 0 : 1;
}

static int proc_write_cmd(const char *cmd)
{
	int fd = open("/proc/aicx", O_WRONLY);
	ssize_t n;
	int saved;

	if (fd < 0) {
		perror("/proc/aicx");
		return 1;
	}
	n = write(fd, cmd, strlen(cmd));
	saved = errno;
	close(fd);
	errno = saved;
	if (n != (ssize_t)strlen(cmd)) {
		fprintf(stderr, "aicx-trust: /proc/aicx command failed: %s\n",
			strerror(errno));
		return 1;
	}
	return 0;
}

static int show_caps(pid_t pid)
{
	long rc = syscall(NR_AICX_CAPS_GET, pid);
	char buf[256];

	if (rc < 0) {
		fprintf(stderr, "aicx-trust: caps %d 失败: %s\n", pid,
			strerror(errno));
		return 1;
	}
	format_caps((unsigned long long)rc, buf, sizeof(buf));
	printf("pid=%d caps=0x%016lx (%s)\n",
	       pid ? pid : (pid_t)getpid(), (unsigned long)rc, buf);
	return 0;
}

static int show_policy(void)
{
	long rc = syscall(NR_AICX_POLICY_GET);
	char buf[256];

	if (rc < 0) {
		fprintf(stderr, "aicx-trust: policy_get 失败: %s\n",
			strerror(errno));
		return 1;
	}
	format_policy((unsigned long long)rc, buf, sizeof(buf));
	printf("policy=0x%016lx (%s)\n", (unsigned long)rc, buf);
	return 0;
}

int main(int argc, char **argv)
{
	long rc;

	if (argc < 2 || !strcmp(argv[1], "help") || !strcmp(argv[1], "-h")) {
		printf("用法: aicx-trust <command> [args]\n"
		       "  version                    查询 AICX 内核 ABI 版本\n"
		       "  get [pid]                  查询进程信任级别（默认当前进程）\n"
		       "  set <pid> <level>          设置信任级别 0/1/2 或 untrusted/user/developer\n"
		       "  grant|demote|revoke <pid>  设为 developer / user / untrusted\n"
		       "  caps [pid]                 查看进程 AICX 能力掩码\n"
		       "  caps <pid> <spec>          设置能力掩码（十六进制或 debug,mount,rawio 等）\n"
		       "  policy                     查看 AICX 全局防护策略\n"
		       "  policy <off|default|strict|lockdown|0x掩码>  设置防护策略\n"
		       "  quarantine <pid>           隔离并终止目标进程（仅 developer）\n"
		       "  status                     查看 /proc/aicx 全部状态\n"
		       "  audit                      查看 AICX 审计记录\n"
		       "  clear-audit                清空审计环（仅 developer）\n"
		       "能力: trust_admin module debug mount perfmon rawio jit kernel_fs\n");
		return 0;
	}
	if (!strcmp(argv[1], "version")) {
		rc = syscall(NR_AICX_VERSION);
		printf("AICX kernel ABI 0x%06lx (%s)\n", rc,
		       rc == 0x400 ? "0.4.0" : "unknown");
		return rc == 0x400 ? 0 : 1;
	}
	if (!strcmp(argv[1], "status"))
		return dump_proc(NULL);
	if (!strcmp(argv[1], "audit"))
		return dump_proc("audit");
	if (!strcmp(argv[1], "clear-audit"))
		return proc_write_cmd("clear-audit\n");
	if (!strcmp(argv[1], "get")) {
		pid_t pid = argc >= 3 ? atoi(argv[2]) : 0;
		rc = syscall(NR_AICX_TRUST_GET, pid);
		if (rc < 0) {
			fprintf(stderr, "aicx-trust: get %d 失败: %s\n", pid, strerror(errno));
			return 1;
		}
		printf("pid=%d trust=%ld (%s)\n", pid ? pid : (pid_t)getpid(), rc, trust_name(rc));
		return 0;
	}
	if (!strcmp(argv[1], "set") || !strcmp(argv[1], "grant") ||
	    !strcmp(argv[1], "demote") || !strcmp(argv[1], "revoke")) {
		pid_t pid;
		int level;
		if (argc < 3) {
			fprintf(stderr, "aicx-trust: 缺少 pid\n");
			return 2;
		}
		pid = atoi(argv[2]);
		if (!strcmp(argv[1], "set")) {
			if (argc < 4) {
				fprintf(stderr, "aicx-trust: set 需要 level\n");
				return 2;
			}
			level = parse_level(argv[3]);
		} else if (!strcmp(argv[1], "grant")) {
			level = 2;
		} else if (!strcmp(argv[1], "demote")) {
			level = 1;
		} else {
			level = 0;
		}
		if (level < 0) {
			fprintf(stderr, "aicx-trust: 非法信任级别\n");
			return 2;
		}
		rc = syscall(NR_AICX_TRUST_SET, pid, level);
		if (rc < 0) {
			fprintf(stderr, "aicx-trust: 设置 pid=%d 为 %s 失败: %s\n",
				pid, trust_name(level), strerror(errno));
			return 1;
		}
		printf("pid=%d trust=%s (%d)\n", pid, trust_name(level), level);
		return 0;
	}
	if (!strcmp(argv[1], "caps")) {
		pid_t pid;
		unsigned long long mask;
		char buf[256];
		char cmd[128];

		if (argc < 3)
			return show_caps(0);
		pid = atoi(argv[2]);
		if (argc < 4)
			return show_caps(pid);
		if (parse_caps(argv[3], &mask)) {
			fprintf(stderr, "aicx-trust: 非法能力掩码 %s\n", argv[3]);
			return 2;
		}
		rc = syscall(NR_AICX_CAPS_SET, pid, (unsigned long)mask);
		if (rc < 0) {
			fprintf(stderr, "aicx-trust: 设置 caps 失败: %s\n",
				strerror(errno));
			return 1;
		}
		format_caps(mask, buf, sizeof(buf));
		printf("pid=%d caps=0x%016llx (%s)\n", pid, mask, buf);
		(void)cmd;
		return 0;
	}
	if (!strcmp(argv[1], "policy")) {
		unsigned long long mask;
		char buf[256];
		char arg[64];

		if (argc < 3)
			return show_policy();
		if (!strcmp(argv[2], "off") || !strcmp(argv[2], "none")) {
			mask = 0;
		} else if (!strcmp(argv[2], "default")) {
			mask = AICX_POLICY_DEFAULT;
		} else if (!strcmp(argv[2], "strict")) {
			mask = AICX_POLICY_STRICT;
		} else if (!strcmp(argv[2], "lockdown")) {
			rc = syscall(NR_AICX_POLICY_GET);
			if (rc < 0)
				return 1;
			mask = (unsigned long long)rc | AICX_POLICY_LOCKDOWN;
		} else {
			char *end = NULL;

			mask = strtoull(argv[2], &end, 0);
			if (!end || *end != '\0') {
				fprintf(stderr, "aicx-trust: 非法策略 %s\n", argv[2]);
				return 2;
			}
		}
		(void)arg;
		rc = syscall(NR_AICX_POLICY_SET, (unsigned long)mask);
		if (rc < 0) {
			fprintf(stderr, "aicx-trust: 设置 policy 失败: %s\n",
				strerror(errno));
			return 1;
		}
		format_policy(mask, buf, sizeof(buf));
		printf("policy=0x%016llx (%s)\n", mask, buf);
		return 0;
	}
	if (!strcmp(argv[1], "quarantine")) {
		char cmd[64];
		pid_t pid;

		if (argc < 3) {
			fprintf(stderr, "aicx-trust: quarantine 需要 pid\n");
			return 2;
		}
		pid = atoi(argv[2]);
		snprintf(cmd, sizeof(cmd), "quarantine %d\n", pid);
		return proc_write_cmd(cmd);
	}
	fprintf(stderr, "aicx-trust: 未知命令 %s\n", argv[1]);
	return 2;
}