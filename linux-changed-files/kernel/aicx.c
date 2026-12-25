// SPDX-License-Identifier: GPL-2.0-only
/*
 * AICX kernel control plane: /proc/aicx, audit ring, AICX syscalls.
 *
 * AICX 0.4 extends the 0.3 trust layer with a per-task capability mask,
 * switchable hardening policy, W^X enforcement, kernel file/interface
 * guards, perf/raw-socket gates and an active quarantine operation.
 */
#include <linux/aicx.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/uaccess.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/errno.h>
#include <linux/spinlock.h>
#include <linux/timekeeping.h>
#include <linux/syscalls.h>
#include <linux/sched/signal.h>
#include <linux/sched/task.h>
#include <linux/pid.h>
#include <linux/cred.h>
#include <linux/fs.h>

#define AICX_AUDIT_RING_SIZE	64
#define AICX_AUDIT_MSG_LEN	160

struct aicx_audit_entry {
	u64 seq;
	u64 ts_ns;
	u32 pid;
	u8 trust;
	u8 event;
	u16 reserved;
	char msg[AICX_AUDIT_MSG_LEN];
};

static atomic_long_t aicx_stats[AICX_STAT_MAX];
static DEFINE_SPINLOCK(aicx_audit_lock);
static struct aicx_audit_entry aicx_audit_ring[AICX_AUDIT_RING_SIZE];
static u64 aicx_audit_seq;

static const char * const aicx_stat_names[AICX_STAT_MAX] = {
	[AICX_STAT_ALLOW] = "allow",
	[AICX_STAT_DENY_PTRACE] = "deny_ptrace",
	[AICX_STAT_DENY_MODULE] = "deny_module",
	[AICX_STAT_DENY_PROC_WRITE] = "deny_proc_write",
	[AICX_STAT_DENY_TRUST_SET] = "deny_trust_set",
	[AICX_STAT_TRUST_SET] = "trust_set",
	[AICX_STAT_EXEC_DEVELOPER] = "exec_developer",
	[AICX_STAT_EXEC_USER] = "exec_user",
	[AICX_STAT_EXEC_UNTRUSTED] = "exec_untrusted",
	[AICX_STAT_PROC_READS] = "proc_reads",
	[AICX_STAT_SELFTEST_PASS] = "selftest_pass",
	[AICX_STAT_SELFTEST_FAIL] = "selftest_fail",
	[AICX_STAT_DENY_FILE] = "deny_file",
	[AICX_STAT_DENY_WX] = "deny_wx",
	[AICX_STAT_DENY_MOUNT] = "deny_mount",
	[AICX_STAT_DENY_PERFMON] = "deny_perfmon",
	[AICX_STAT_DENY_RAWNET] = "deny_rawnet",
	[AICX_STAT_DENY_CAP] = "deny_cap",
	[AICX_STAT_CAP_SET] = "cap_set",
	[AICX_STAT_POLICY_SET] = "policy_set",
	[AICX_STAT_QUARANTINE] = "quarantine",
};

void aicx_stat_inc(enum aicx_stat_id id)
{
	if ((unsigned int)id < AICX_STAT_MAX)
		atomic_long_inc(&aicx_stats[id]);
}

unsigned long aicx_stat_read(enum aicx_stat_id id)
{
	if ((unsigned int)id >= AICX_STAT_MAX)
		return 0;
	return (unsigned long)atomic_long_read(&aicx_stats[id]);
}

void aicx_audit(enum aicx_audit_event event, const struct task_struct *task,
		const char *fmt, ...)
{
	struct aicx_audit_entry *entry;
	unsigned long flags;
	va_list args;
	u64 seq;

	spin_lock_irqsave(&aicx_audit_lock, flags);
	seq = aicx_audit_seq++;
	entry = &aicx_audit_ring[seq % AICX_AUDIT_RING_SIZE];
	entry->seq = seq;
	entry->ts_ns = ktime_get_ns();
	entry->pid = task ? task_pid_nr((struct task_struct *)task) : 0;
	entry->trust = task ? (u8)aicx_task_trust(task) : 0;
	entry->event = (u8)event;
	va_start(args, fmt);
	vsnprintf(entry->msg, sizeof(entry->msg), fmt, args);
	va_end(args);
	spin_unlock_irqrestore(&aicx_audit_lock, flags);
}

unsigned int aicx_audit_count(void)
{
	return (unsigned int)min_t(u64, aicx_audit_seq, AICX_AUDIT_RING_SIZE);
}

int aicx_audit_dump(struct seq_file *m)
{
	unsigned long flags;
	u64 seq;
	u64 i;

	spin_lock_irqsave(&aicx_audit_lock, flags);
	seq = aicx_audit_seq;
	for (i = 0; i < min_t(u64, seq, AICX_AUDIT_RING_SIZE); i++) {
		struct aicx_audit_entry *e =
			&aicx_audit_ring[(seq - min_t(u64, seq,
						      AICX_AUDIT_RING_SIZE) + i) %
					 AICX_AUDIT_RING_SIZE];

		seq_printf(m,
			   "audit: seq=%llu ns=%llu pid=%u event=%u trust=%u %s\n",
			   e->seq, e->ts_ns, e->pid, e->event, e->trust,
			   e->msg);
	}
	spin_unlock_irqrestore(&aicx_audit_lock, flags);
	return 0;
}

static bool aicx_caller_admin(void)
{
	return aicx_is_developer(current) &&
	       aicx_task_has_cap(current, AICX_CAP_TRUST_ADMIN);
}

static int aicx_do_trust(pid_t pid, int level, const char *src, bool from_proc)
{
	struct task_struct *task;
	int old;
	int rc;

	if (level < AICX_TRUST_UNTRUSTED || level > AICX_TRUST_MAX)
		return -EINVAL;
	if (pid == 0) {
		get_task_struct(current);
		task = current;
	} else {
		task = find_get_task_by_vpid(pid);
	}
	if (!task)
		return -ESRCH;
	if (pid == 1 && level != AICX_TRUST_DEVELOPER) {
		aicx_stat_inc(AICX_STAT_DENY_TRUST_SET);
		aicx_audit(AICX_EVT_DENY_PROC, current,
			   "trust denied: PID 1 anchor cannot be demoted by pid=%d via %s",
			   task_pid_nr(current), src);
		put_task_struct(task);
		return -EPERM;
	}
	old = aicx_task_trust(task);
	rc = aicx_task_set_trust(task, level);
	if (rc) {
		put_task_struct(task);
		return rc;
	}
	aicx_stat_inc(AICX_STAT_TRUST_SET);
	aicx_audit(AICX_EVT_TRUST_SET, current,
		   "trust changed: target=%d old=%s new=%s by=%d via %s",
		   task_pid_nr(task), aicx_trust_name(old),
		   aicx_trust_name(level), task_pid_nr(current), src);
	if (from_proc)
		aicx_stat_inc(AICX_STAT_ALLOW);
	put_task_struct(task);
	return 0;
}

static int aicx_do_caps(pid_t pid, u64 caps, const char *src)
{
	struct task_struct *task;
	u64 old;
	int rc;

	if (caps & ~AICX_CAP_ALL)
		return -EINVAL;
	if (pid == 0) {
		get_task_struct(current);
		task = current;
	} else {
		task = find_get_task_by_vpid(pid);
	}
	if (!task)
		return -ESRCH;
	if (pid == 1 && caps != AICX_CAP_ALL) {
		aicx_stat_inc(AICX_STAT_DENY_CAP);
		aicx_audit(AICX_EVT_DENY_CAP, current,
			   "caps denied: PID 1 anchor capabilities are locked (by pid=%d via %s)",
			   task_pid_nr(current), src);
		put_task_struct(task);
		return -EPERM;
	}
	if (aicx_task_trust(task) != AICX_TRUST_DEVELOPER &&
	    (caps & AICX_CAP_TRUST_ADMIN)) {
		aicx_stat_inc(AICX_STAT_DENY_CAP);
		aicx_audit(AICX_EVT_DENY_CAP, current,
			   "caps denied: cannot grant trust_admin to non-developer target=%d by=%d",
			   task_pid_nr(task), task_pid_nr(current));
		put_task_struct(task);
		return -EPERM;
	}
	old = aicx_task_caps(task);
	rc = aicx_task_set_caps(task, caps);
	if (rc) {
		put_task_struct(task);
		return rc;
	}
	aicx_stat_inc(AICX_STAT_CAP_SET);
	aicx_audit(AICX_EVT_CAP_SET, current,
		   "caps changed: target=%d old=0x%llx new=0x%llx by=%d via %s",
		   task_pid_nr(task), old, caps, task_pid_nr(current), src);
	put_task_struct(task);
	return 0;
}

static int aicx_do_policy(u64 policy, const char *src)
{
	u64 old = aicx_policy_get();
	int rc;

	if (policy & ~AICX_POLICY_ALL)
		return -EINVAL;
	if ((old & AICX_POLICY_LOCKDOWN) && policy != old) {
		aicx_audit(AICX_EVT_DENY_PROC, current,
			   "policy denied: lockdown active, pid=%d tried 0x%llx via %s",
			   task_pid_nr(current), policy, src);
		return -EPERM;
	}
	rc = aicx_policy_set(policy);
	if (rc)
		return rc;
	aicx_stat_inc(AICX_STAT_POLICY_SET);
	aicx_audit(AICX_EVT_POLICY_SET, current,
		   "policy changed: 0x%llx -> 0x%llx by=%d via %s",
		   old, policy, task_pid_nr(current), src);
	return 0;
}

static int aicx_do_quarantine(pid_t pid, const char *src)
{
	struct task_struct *task;
	int rc;

	if (pid <= 1 || pid == task_pid_nr(current))
		return -EPERM;
	task = find_get_task_by_vpid(pid);
	if (!task)
		return -ESRCH;
	rc = aicx_task_set_trust(task, AICX_TRUST_UNTRUSTED);
	if (!rc)
		rc = aicx_task_set_caps(task, 0);
	if (!rc) {
		aicx_stat_inc(AICX_STAT_QUARANTINE);
		aicx_audit(AICX_EVT_QUARANTINE, current,
			   "quarantined: target=%d trust=untrusted caps=0 by=%d via %s",
			   task_pid_nr(task), task_pid_nr(current), src);
		send_sig(SIGKILL, task, 0);
	}
	put_task_struct(task);
	return rc;
}

static int aicx_parse_u64_hex(const char *s, u64 *out)
{
	unsigned long long v;
	int rc;

	if (!s)
		return -EINVAL;
	rc = kstrtoull(s, 16, &v);
	if (rc)
		return rc;
	*out = (u64)v;
	return 0;
}

static int aicx_parse_policy_arg(const char *arg, u64 *out)
{
	if (!arg)
		return -EINVAL;
	if (!strcmp(arg, "off") || !strcmp(arg, "none")) {
		*out = 0;
		return 0;
	}
	if (!strcmp(arg, "default")) {
		*out = AICX_POLICY_DEFAULT;
		return 0;
	}
	if (!strcmp(arg, "strict")) {
		*out = AICX_POLICY_STRICT;
		return 0;
	}
	if (!strcmp(arg, "lockdown")) {
		*out = AICX_POLICY_STRICT | AICX_POLICY_LOCKDOWN;
		return 0;
	}
	return aicx_parse_u64_hex(arg, out);
}

static void aicx_show_cap_names(struct seq_file *m, u64 caps)
{
	seq_puts(m, "current_caps_names:");
	if (caps & AICX_CAP_TRUST_ADMIN)
		seq_puts(m, " trust_admin");
	if (caps & AICX_CAP_MODULE)
		seq_puts(m, " module");
	if (caps & AICX_CAP_DEBUG)
		seq_puts(m, " debug");
	if (caps & AICX_CAP_MOUNT)
		seq_puts(m, " mount");
	if (caps & AICX_CAP_PERFMON)
		seq_puts(m, " perfmon");
	if (caps & AICX_CAP_RAWIO)
		seq_puts(m, " rawio");
	if (caps & AICX_CAP_JIT)
		seq_puts(m, " jit");
	if (caps & AICX_CAP_KERNEL_FS)
		seq_puts(m, " kernel_fs");
	if (!caps)
		seq_puts(m, " none");
	seq_putc(m, '\n');
}

static void aicx_show_policy_names(struct seq_file *m, u64 policy)
{
	seq_puts(m, "policy_names:");
	if (policy & AICX_POLICY_FS_GUARD)
		seq_puts(m, " fs_guard");
	if (policy & AICX_POLICY_WX_GUARD)
		seq_puts(m, " wx_guard");
	if (policy & AICX_POLICY_MOUNT_GUARD)
		seq_puts(m, " mount_guard");
	if (policy & AICX_POLICY_PERFMON_GUARD)
		seq_puts(m, " perfmon_guard");
	if (policy & AICX_POLICY_RAWNET_GUARD)
		seq_puts(m, " rawnet_guard");
	if (policy & AICX_POLICY_DEBUG_GUARD)
		seq_puts(m, " debug_guard");
	if (policy & AICX_POLICY_LOCKDOWN)
		seq_puts(m, " lockdown");
	if (!policy)
		seq_puts(m, " none");
	seq_putc(m, '\n');
}

static int aicx_proc_show(struct seq_file *m, void *v)
{
	int trust = aicx_task_trust(current);
	u64 caps = aicx_task_caps(current);
	u64 policy = aicx_policy_get();
	int i;

	(void)v;
	aicx_stat_inc(AICX_STAT_PROC_READS);
	seq_printf(m, "release: %s\n", AICX_RELEASE_NAME);
	seq_printf(m, "abi: 0x%06x\n", AICX_ABI_VERSION);
	seq_puts(m, "lsm: aicx\n");
	seq_printf(m, "current_trust: %d\n", trust);
	seq_printf(m, "current_trust_name: %s\n", aicx_trust_name(trust));
	seq_printf(m, "current_caps: 0x%016llx\n", caps);
	aicx_show_cap_names(m, caps);
	seq_printf(m, "policy: 0x%016llx\n", policy);
	aicx_show_policy_names(m, policy);
	for (i = 0; i < AICX_STAT_MAX; i++)
		seq_printf(m, "stat_%s: %lu\n", aicx_stat_names[i],
			   aicx_stat_read(i));
	seq_printf(m, "audit_count: %u\n", aicx_audit_count());
	aicx_audit_dump(m);
	return 0;
}

static int aicx_proc_open(struct inode *inode, struct file *file)
{
	return single_open(file, aicx_proc_show, NULL);
}

static ssize_t aicx_proc_write(struct file *file, const char __user *ubuf,
			       size_t count, loff_t *ppos)
{
	char buf[192];
	char *p;
	char *cmd;
	char *arg1;
	char *arg2;
	long rc = 0;

	(void)file;
	(void)ppos;
	if (count == 0 || count >= sizeof(buf))
		return -EINVAL;
	if (copy_from_user(buf, ubuf, count))
		return -EFAULT;
	buf[count] = '\0';
	p = strim(buf);
	if (!p || !*p)
		return -EINVAL;
	cmd = strsep(&p, " \t");
	arg1 = strsep(&p, " \t");
	arg2 = strsep(&p, " \t");
	if (!aicx_caller_admin()) {
		aicx_stat_inc(AICX_STAT_DENY_PROC_WRITE);
		aicx_audit(AICX_EVT_DENY_PROC, current,
			   "proc write denied: pid=%d trust=%s cmd=%s",
			   task_pid_nr(current),
			   aicx_trust_name(aicx_task_trust(current)),
			   cmd ? cmd : "?");
		return -EPERM;
	}
	if (!strcmp(cmd, "trust")) {
		int level;

		if (!arg1 || !arg2)
			return -EINVAL;
		level = aicx_trust_parse(arg2);
		if (level < 0)
			return -EINVAL;
		rc = aicx_do_trust(simple_strtol(arg1, NULL, 10), level,
				   "proc", true);
	} else if (!strcmp(cmd, "grant")) {
		if (!arg1)
			return -EINVAL;
		rc = aicx_do_trust(simple_strtol(arg1, NULL, 10),
				   AICX_TRUST_DEVELOPER, "proc", true);
	} else if (!strcmp(cmd, "demote")) {
		if (!arg1)
			return -EINVAL;
		rc = aicx_do_trust(simple_strtol(arg1, NULL, 10),
				   AICX_TRUST_USER, "proc", true);
	} else if (!strcmp(cmd, "revoke")) {
		if (!arg1)
			return -EINVAL;
		rc = aicx_do_trust(simple_strtol(arg1, NULL, 10),
				   AICX_TRUST_UNTRUSTED, "proc", true);
	} else if (!strcmp(cmd, "caps")) {
		u64 caps;

		if (!arg1 || !arg2)
			return -EINVAL;
		rc = aicx_parse_u64_hex(arg2, &caps);
		if (!rc)
			rc = aicx_do_caps(simple_strtol(arg1, NULL, 10), caps,
					  "proc");
	} else if (!strcmp(cmd, "policy")) {
		u64 policy;

		rc = aicx_parse_policy_arg(arg1, &policy);
		if (!rc)
			rc = aicx_do_policy(policy, "proc");
	} else if (!strcmp(cmd, "quarantine")) {
		if (!arg1)
			return -EINVAL;
		rc = aicx_do_quarantine(simple_strtol(arg1, NULL, 10), "proc");
	} else if (!strcmp(cmd, "clear-audit")) {
		unsigned long flags;

		spin_lock_irqsave(&aicx_audit_lock, flags);
		memset(aicx_audit_ring, 0, sizeof(aicx_audit_ring));
		aicx_audit_seq = 0;
		spin_unlock_irqrestore(&aicx_audit_lock, flags);
		rc = 0;
	} else {
		rc = -EINVAL;
	}
	if (rc < 0)
		return rc;
	return count;
}

static const struct proc_ops aicx_proc_ops = {
	.proc_open = aicx_proc_open,
	.proc_read = seq_read,
	.proc_write = aicx_proc_write,
	.proc_lseek = seq_lseek,
	.proc_release = single_release,
};

SYSCALL_DEFINE0(aicx_version)
{
	return AICX_ABI_VERSION;
}

SYSCALL_DEFINE1(aicx_trust_get, pid_t, pid)
{
	struct task_struct *task;
	int level;

	if (pid == 0)
		return aicx_task_trust(current);
	task = find_get_task_by_vpid(pid);
	if (!task)
		return -ESRCH;
	level = aicx_task_trust(task);
	put_task_struct(task);
	return level;
}

SYSCALL_DEFINE2(aicx_trust_set, pid_t, pid, int, level)
{
	if (level < AICX_TRUST_UNTRUSTED || level > AICX_TRUST_MAX)
		return -EINVAL;
	if (!aicx_caller_admin()) {
		aicx_stat_inc(AICX_STAT_DENY_TRUST_SET);
		aicx_audit(AICX_EVT_DENY_PROC, current,
			   "trust denied: pid=%d trust=%s tried level=%d",
			   task_pid_nr(current),
			   aicx_trust_name(aicx_task_trust(current)), level);
		return -EPERM;
	}
	return aicx_do_trust(pid, level, "syscall", false);
}

SYSCALL_DEFINE1(aicx_caps_get, pid_t, pid)
{
	struct task_struct *task;
	u64 caps;

	if (pid == 0)
		return (long)aicx_task_caps(current);
	task = find_get_task_by_vpid(pid);
	if (!task)
		return -ESRCH;
	caps = aicx_task_caps(task);
	put_task_struct(task);
	return (long)caps;
}

SYSCALL_DEFINE2(aicx_caps_set, pid_t, pid, unsigned long, caps)
{
	if (caps & ~AICX_CAP_ALL)
		return -EINVAL;
	if (!aicx_caller_admin()) {
		aicx_stat_inc(AICX_STAT_DENY_CAP);
		aicx_audit(AICX_EVT_DENY_CAP, current,
			   "caps denied: pid=%d trust=%s tried set=0x%lx",
			   task_pid_nr(current),
			   aicx_trust_name(aicx_task_trust(current)),
			   caps);
		return -EPERM;
	}
	return aicx_do_caps(pid, (u64)caps, "syscall");
}

SYSCALL_DEFINE0(aicx_policy_get)
{
	return (long)aicx_policy_get();
}

SYSCALL_DEFINE1(aicx_policy_set, unsigned long, policy)
{
	if (policy & ~AICX_POLICY_ALL)
		return -EINVAL;
	if (!aicx_caller_admin()) {
		aicx_audit(AICX_EVT_DENY_PROC, current,
			   "policy denied: pid=%d trust=%s tried set=0x%lx",
			   task_pid_nr(current),
			   aicx_trust_name(aicx_task_trust(current)),
			   policy);
		return -EPERM;
	}
	return aicx_do_policy((u64)policy, "syscall");
}

int aicx_lsm_selftest(void)
{
	bool ok = true;

	ok &= AICX_ABI_VERSION == 0x000400;
	ok &= aicx_trust_parse("untrusted") == AICX_TRUST_UNTRUSTED;
	ok &= aicx_trust_parse("user") == AICX_TRUST_USER;
	ok &= aicx_trust_parse("developer") == AICX_TRUST_DEVELOPER;
	ok &= strcmp(aicx_trust_name(AICX_TRUST_USER), "user") == 0;
	ok &= aicx_is_developer(current);
	ok &= aicx_task_has_cap(current, AICX_CAP_TRUST_ADMIN);
	ok &= aicx_task_has_cap(current, AICX_CAP_MODULE);
	ok &= aicx_task_has_cap(current, AICX_CAP_JIT);
	ok &= aicx_task_has_cap(current, AICX_CAP_KERNEL_FS);
	ok &= aicx_policy_get() == AICX_POLICY_DEFAULT;
	ok &= (AICX_POLICY_DEFAULT & AICX_POLICY_LOCKDOWN) == 0;
	ok &= (AICX_POLICY_STRICT & AICX_POLICY_WX_GUARD) != 0;
	ok &= (AICX_POLICY_STRICT & AICX_POLICY_DEBUG_GUARD) != 0;
	aicx_stat_inc(ok ? AICX_STAT_SELFTEST_PASS : AICX_STAT_SELFTEST_FAIL);
	if (ok)
		pr_info("AICX_SELFTEST: PASS\n");
	else
		pr_err("AICX_SELFTEST: FAIL\n");
	return ok ? 0 : -1;
}
late_initcall(aicx_lsm_selftest);

static int __init aicx_proc_init(void)
{
	if (!proc_create("aicx", 0644, NULL, &aicx_proc_ops)) {
		pr_err("AICX: failed to create /proc/aicx\n");
		return -ENOMEM;
	}
	pr_info("AICX: /proc/aicx ready, release=%s abi=0x%06x\n",
		AICX_RELEASE_NAME, AICX_ABI_VERSION);
	return 0;
}
late_initcall(aicx_proc_init);