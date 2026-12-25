// SPDX-License-Identifier: GPL-2.0-only
/*
 * AICX Linux Security Module 0.4 (Bastion)
 *
 * Trust + capability model:
 *   - every task has a trust level (untrusted < user < developer);
 *   - every task additionally carries a 64-bit AICX capability mask;
 *   - global policy bits gate optional hardening hooks so the developer can
 *     choose between the desktop default and a strict W^X/lockdown profile.
 *
 * Enforced surfaces:
 *   ptrace, kernel module/kexec loading, mount/remount/pivot_root, perf
 *   events, raw sockets, W^X memory mappings, and sensitive procfs/sysfs/dev
 *   kernel control files.  All denials feed the /proc/aicx counters and the
 *   in-kernel audit ring.
 */
#include <linux/lsm_hooks.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/init.h>
#include <linux/cred.h>
#include <linux/atomic.h>
#include <linux/fs.h>
#include <linux/dcache.h>
#include <linux/mman.h>
#include <linux/net.h>
#include <linux/socket.h>
#include <linux/binfmts.h>
#include <linux/kernel_read_file.h>
#include <linux/perf_event.h>
#include <linux/aicx.h>

struct aicx_task_security {
	u8 trust;
	u8 reserved[7];
	u64 caps;
};

static struct lsm_blob_sizes aicx_blob_sizes __ro_after_init = {
	.lbs_task = sizeof(struct aicx_task_security),
};

static atomic64_t aicx_policy = ATOMIC64_INIT(AICX_POLICY_DEFAULT);

static inline struct aicx_task_security *aicx_cred(const struct task_struct *task)
{
	return task->security + aicx_blob_sizes.lbs_task;
}

const char *aicx_trust_name(int level)
{
	switch (level) {
	case AICX_TRUST_UNTRUSTED:
		return "untrusted";
	case AICX_TRUST_USER:
		return "user";
	case AICX_TRUST_DEVELOPER:
		return "developer";
	default:
		return "invalid";
	}
}

int aicx_trust_parse(const char *name)
{
	if (!name)
		return -EINVAL;
	if (!strcmp(name, "0") || !strcmp(name, "untrusted"))
		return AICX_TRUST_UNTRUSTED;
	if (!strcmp(name, "1") || !strcmp(name, "user"))
		return AICX_TRUST_USER;
	if (!strcmp(name, "2") || !strcmp(name, "developer") ||
	    !strcmp(name, "dev"))
		return AICX_TRUST_DEVELOPER;
	return -EINVAL;
}

int aicx_task_trust(const struct task_struct *task)
{
	struct aicx_task_security *sec;

	if (!task || !task->security)
		return AICX_TRUST_UNTRUSTED;
	sec = aicx_cred(task);
	return READ_ONCE(sec->trust);
}

bool aicx_is_developer(const struct task_struct *task)
{
	return aicx_task_trust(task) >= AICX_TRUST_DEVELOPER;
}

u64 aicx_task_caps(const struct task_struct *task)
{
	struct aicx_task_security *sec;

	if (!task || !task->security)
		return 0;
	sec = aicx_cred(task);
	return READ_ONCE(sec->caps);
}

bool aicx_task_has_cap(const struct task_struct *task, u64 cap)
{
	return (aicx_task_caps(task) & cap) == cap && cap != 0;
}

int aicx_task_set_caps(struct task_struct *task, u64 caps)
{
	struct aicx_task_security *sec;

	if (!task || !task->security)
		return -EINVAL;
	if (caps & ~AICX_CAP_ALL)
		return -EINVAL;
	sec = aicx_cred(task);
	WRITE_ONCE(sec->caps, caps);
	return 0;
}

int aicx_task_set_trust(struct task_struct *task, int level)
{
	struct aicx_task_security *sec;

	if (!task || !task->security)
		return -EINVAL;
	if (level < AICX_TRUST_UNTRUSTED || level > AICX_TRUST_MAX)
		return -EINVAL;
	sec = aicx_cred(task);
	WRITE_ONCE(sec->trust, (u8)level);
	if (level == AICX_TRUST_DEVELOPER)
		WRITE_ONCE(sec->caps, AICX_CAP_ALL);
	else
		WRITE_ONCE(sec->caps, 0);
	return 0;
}

const char *aicx_cap_name(u64 cap)
{
	switch (cap) {
	case AICX_CAP_TRUST_ADMIN:
		return "trust_admin";
	case AICX_CAP_MODULE:
		return "module";
	case AICX_CAP_DEBUG:
		return "debug";
	case AICX_CAP_MOUNT:
		return "mount";
	case AICX_CAP_PERFMON:
		return "perfmon";
	case AICX_CAP_RAWIO:
		return "rawio";
	case AICX_CAP_JIT:
		return "jit";
	case AICX_CAP_KERNEL_FS:
		return "kernel_fs";
	default:
		return "unknown";
	}
}

u64 aicx_policy_get(void)
{
	return (u64)atomic64_read(&aicx_policy);
}

bool aicx_policy_locked(void)
{
	return (aicx_policy_get() & AICX_POLICY_LOCKDOWN) != 0;
}

int aicx_policy_set(u64 policy)
{
	u64 old = aicx_policy_get();

	if (policy & ~AICX_POLICY_ALL)
		return -EINVAL;
	if ((old & AICX_POLICY_LOCKDOWN) && policy != old)
		return -EPERM;
	atomic64_set(&aicx_policy, (s64)policy);
	return 0;
}

static bool aicx_dentry_eq(const struct dentry *d, const char *name)
{
	size_t len = strlen(name);

	return d && d->d_name.len == len &&
	       memcmp(d->d_name.name, name, len) == 0;
}

static bool aicx_file_on_fs(const struct file *file, const char *fsname)
{
	struct super_block *sb;

	if (!file || !file->f_path.mnt)
		return false;
	sb = file->f_path.mnt->mnt_sb;
	if (!sb || !sb->s_type || !sb->s_type->name)
		return false;
	return strcmp(sb->s_type->name, fsname) == 0;
}

static int aicx_cap_deny(u64 cap, enum aicx_stat_id stat,
			 enum aicx_audit_event evt, const char *op)
{
	aicx_stat_inc(stat);
	aicx_audit(evt, current,
		   "%s denied: pid=%d trust=%s missing_cap=%s",
		   op, task_pid_nr(current),
		   aicx_trust_name(aicx_task_trust(current)),
		   aicx_cap_name(cap));
	return -EPERM;
}

static int aicx_file_deny(const struct dentry *d, u64 cap, const char *op)
{
	aicx_stat_inc(AICX_STAT_DENY_FILE);
	aicx_audit(AICX_EVT_DENY_FILE, current,
		   "%s denied: pid=%d trust=%s missing_cap=%s file=%.*s",
		   op, task_pid_nr(current),
		   aicx_trust_name(aicx_task_trust(current)),
		   aicx_cap_name(cap), (int)d->d_name.len, d->d_name.name);
	return -EACCES;
}

static int aicx_task_alloc(struct task_struct *task, unsigned long clone_flags)
{
	struct aicx_task_security *sec = aicx_cred(task);
	struct aicx_task_security *parent = aicx_cred(current);

	(void)clone_flags;
	if (task->flags & PF_KTHREAD) {
		sec->trust = AICX_TRUST_DEVELOPER;
		sec->caps = AICX_CAP_ALL;
		return 0;
	}
	sec->trust = parent->trust;
	sec->caps = parent->caps;
	return 0;
}

static void aicx_bprm_committed_creds(struct linux_binprm *bprm)
{
	struct aicx_task_security *sec = aicx_cred(current);
	u8 prior = sec->trust;

	(void)bprm;
	if (prior == AICX_TRUST_UNTRUSTED) {
		sec->trust = AICX_TRUST_UNTRUSTED;
		sec->caps = 0;
		aicx_stat_inc(AICX_STAT_EXEC_UNTRUSTED);
		return;
	}
	if (task_pid_nr(current) == 1 || uid_eq(current_euid(), GLOBAL_ROOT_UID)) {
		sec->trust = AICX_TRUST_DEVELOPER;
		sec->caps = AICX_CAP_ALL;
		aicx_stat_inc(AICX_STAT_EXEC_DEVELOPER);
		return;
	}
	sec->trust = AICX_TRUST_USER;
	sec->caps = 0;
	aicx_stat_inc(AICX_STAT_EXEC_USER);
}

static int aicx_ptrace_access_check(struct task_struct *child,
				    unsigned int mode)
{
	u8 cur_trust = aicx_task_trust(current);
	u8 child_trust = aicx_task_trust(child);
	bool debug_required = (aicx_policy_get() & AICX_POLICY_DEBUG_GUARD) != 0;

	(void)mode;
	if (cur_trust < child_trust)
		return -EPERM;
	if (debug_required &&
	    !aicx_task_has_cap(current, AICX_CAP_DEBUG))
		return aicx_cap_deny(AICX_CAP_DEBUG, AICX_STAT_DENY_PTRACE,
				     AICX_EVT_DENY_PTRACE, "ptrace");
	aicx_stat_inc(AICX_STAT_ALLOW);
	return 0;
}

static int aicx_ptrace_traceme(struct task_struct *parent)
{
	u8 cur_trust = aicx_task_trust(current);
	u8 parent_trust = aicx_task_trust(parent);
	bool debug_required = (aicx_policy_get() & AICX_POLICY_DEBUG_GUARD) != 0;

	if (cur_trust > parent_trust)
		return -EPERM;
	if (debug_required &&
	    !aicx_task_has_cap(parent, AICX_CAP_DEBUG))
		return aicx_cap_deny(AICX_CAP_DEBUG, AICX_STAT_DENY_PTRACE,
				     AICX_EVT_DENY_PTRACE, "ptrace_traceme");
	aicx_stat_inc(AICX_STAT_ALLOW);
	return 0;
}

static bool aicx_module_id(enum kernel_read_file_id id)
{
	return id == READING_MODULE || id == READING_KEXEC_IMAGE ||
	       id == READING_KEXEC_INITRAMFS;
}

static int aicx_kernel_read_file(struct file *file,
				 enum kernel_read_file_id id,
				 bool contents)
{
	(void)file;
	(void)contents;
	if (!aicx_module_id(id))
		return 0;
	if (aicx_is_developer(current) &&
	    aicx_task_has_cap(current, AICX_CAP_MODULE)) {
		aicx_stat_inc(AICX_STAT_ALLOW);
		return 0;
	}
	aicx_stat_inc(AICX_STAT_DENY_MODULE);
	aicx_audit(AICX_EVT_DENY_MODULE, current,
		   "kernel read denied: pid=%d id=%u trust=%s",
		   task_pid_nr(current), (unsigned int)id,
		   aicx_trust_name(aicx_task_trust(current)));
	return -EPERM;
}

static int aicx_kernel_load_data(enum kernel_load_data_id id, bool contents)
{
	(void)contents;
	if (!aicx_module_id((enum kernel_read_file_id)id))
		return 0;
	if (aicx_is_developer(current) &&
	    aicx_task_has_cap(current, AICX_CAP_MODULE)) {
		aicx_stat_inc(AICX_STAT_ALLOW);
		return 0;
	}
	aicx_stat_inc(AICX_STAT_DENY_MODULE);
	aicx_audit(AICX_EVT_DENY_MODULE, current,
		   "kernel load denied: pid=%d id=%u trust=%s",
		   task_pid_nr(current), (unsigned int)id,
		   aicx_trust_name(aicx_task_trust(current)));
	return -EPERM;
}

static int aicx_mount_guard(const char *op)
{
	if (!(aicx_policy_get() & AICX_POLICY_MOUNT_GUARD))
		return 0;
	if (aicx_task_has_cap(current, AICX_CAP_MOUNT)) {
		aicx_stat_inc(AICX_STAT_ALLOW);
		return 0;
	}
	return aicx_cap_deny(AICX_CAP_MOUNT, AICX_STAT_DENY_MOUNT,
			     AICX_EVT_DENY_MOUNT, op);
}

static int aicx_sb_mount(const char *dev_name, const struct path *path,
			 const char *type, unsigned long flags, void *data)
{
	(void)dev_name;
	(void)path;
	(void)type;
	(void)flags;
	(void)data;
	return aicx_mount_guard("mount");
}

static int aicx_sb_remount(struct super_block *sb, void *mnt_opts)
{
	(void)sb;
	(void)mnt_opts;
	return aicx_mount_guard("remount");
}

static int aicx_sb_pivotroot(const struct path *old_path,
			     const struct path *new_path)
{
	(void)old_path;
	(void)new_path;
	return aicx_mount_guard("pivot_root");
}

static int aicx_wx_guard(unsigned long prot, const char *op)
{
	if (!(aicx_policy_get() & AICX_POLICY_WX_GUARD))
		return 0;
	if (!(prot & PROT_EXEC) || !(prot & PROT_WRITE))
		return 0;
	if (aicx_task_has_cap(current, AICX_CAP_JIT)) {
		aicx_stat_inc(AICX_STAT_ALLOW);
		return 0;
	}
	aicx_stat_inc(AICX_STAT_DENY_WX);
	aicx_audit(AICX_EVT_DENY_WX, current,
		   "%s denied: pid=%d trust=%s missing_cap=jit prot=0x%lx",
		   op, task_pid_nr(current),
		   aicx_trust_name(aicx_task_trust(current)), prot);
	return -EPERM;
}

static int aicx_mmap_file(struct file *file, unsigned long reqprot,
			  unsigned long prot, unsigned long flags)
{
	(void)file;
	(void)reqprot;
	(void)flags;
	return aicx_wx_guard(prot, "mmap W+X");
}

static int aicx_file_mprotect(struct vm_area_struct *vma,
			      unsigned long reqprot, unsigned long prot)
{
	(void)vma;
	(void)reqprot;
	return aicx_wx_guard(prot, "mprotect W+X");
}

static bool aicx_read_fs_guard_file(const struct dentry *d, bool procfs,
				    bool devtmpfs)
{
	if (procfs)
		return aicx_dentry_eq(d, "kcore") ||
		       aicx_dentry_eq(d, "kmsg");
	if (devtmpfs)
		return aicx_dentry_eq(d, "mem") ||
		       aicx_dentry_eq(d, "kmem") ||
		       aicx_dentry_eq(d, "kmsg");
	return false;
}

static bool aicx_write_fs_guard_file(const struct dentry *d, bool procfs,
				     bool sysfs)
{
	if (procfs)
		return aicx_dentry_eq(d, "modprobe") ||
		       aicx_dentry_eq(d, "sysrq-trigger") ||
		       aicx_dentry_eq(d, "core_pattern");
	if (sysfs)
		return aicx_dentry_eq(d, "uevent_helper");
	return false;
}

static int aicx_file_open(struct file *file)
{
	const struct dentry *d;
	bool procfs, sysfs, devtmpfs;
	bool sensitive_read;
	bool sensitive_write;

	if (!(aicx_policy_get() & AICX_POLICY_FS_GUARD))
		return 0;
	if (!file || !file->f_path.dentry)
		return 0;
	d = file->f_path.dentry;
	procfs = aicx_file_on_fs(file, "proc");
	sysfs = aicx_file_on_fs(file, "sysfs");
	devtmpfs = aicx_file_on_fs(file, "devtmpfs");
	if (!procfs && !sysfs && !devtmpfs)
		return 0;
	sensitive_read = aicx_read_fs_guard_file(d, procfs, devtmpfs);
	sensitive_write = (file->f_mode & FMODE_WRITE) &&
			  aicx_write_fs_guard_file(d, procfs, sysfs);
	if (sensitive_read && !aicx_task_has_cap(current, AICX_CAP_RAWIO))
		return aicx_file_deny(d, AICX_CAP_RAWIO, "kernel file read");
	if (sensitive_write &&
	    !aicx_task_has_cap(current, AICX_CAP_KERNEL_FS)) {
		aicx_audit(AICX_EVT_DENY_FILE, current,
			   "kernel control file write denied: pid=%d trust=%s missing_cap=%s file=%.*s",
			   task_pid_nr(current),
			   aicx_trust_name(aicx_task_trust(current)),
			   aicx_cap_name(AICX_CAP_KERNEL_FS),
			   (int)d->d_name.len, d->d_name.name);
		aicx_stat_inc(AICX_STAT_DENY_FILE);
		return -EACCES;
	}
	if (sensitive_read || sensitive_write)
		aicx_stat_inc(AICX_STAT_ALLOW);
	return 0;
}

static int aicx_perf_event_open(struct perf_event_attr *attr, int type)
{
	(void)attr;
	(void)type;
	if (!(aicx_policy_get() & AICX_POLICY_PERFMON_GUARD))
		return 0;
	if (aicx_task_has_cap(current, AICX_CAP_PERFMON)) {
		aicx_stat_inc(AICX_STAT_ALLOW);
		return 0;
	}
	return aicx_cap_deny(AICX_CAP_PERFMON, AICX_STAT_DENY_PERFMON,
			     AICX_EVT_DENY_PERFMON, "perf_event_open");
}

static int aicx_socket_create(int family, int type, int protocol, int kern)
{
	(void)protocol;
	if (kern)
		return 0;
	if (!(aicx_policy_get() & AICX_POLICY_RAWNET_GUARD))
		return 0;
	if (family != AF_PACKET && (type & SOCK_TYPE_MASK) != SOCK_RAW)
		return 0;
	if (aicx_task_has_cap(current, AICX_CAP_RAWIO)) {
		aicx_stat_inc(AICX_STAT_ALLOW);
		return 0;
	}
	return aicx_cap_deny(AICX_CAP_RAWIO, AICX_STAT_DENY_RAWNET,
			     AICX_EVT_DENY_RAWNET, "raw socket");
}

static struct security_hook_list aicx_hooks[] __ro_after_init = {
	LSM_HOOK_INIT(task_alloc, aicx_task_alloc),
	LSM_HOOK_INIT(bprm_committed_creds, aicx_bprm_committed_creds),
	LSM_HOOK_INIT(ptrace_access_check, aicx_ptrace_access_check),
	LSM_HOOK_INIT(ptrace_traceme, aicx_ptrace_traceme),
	LSM_HOOK_INIT(kernel_read_file, aicx_kernel_read_file),
	LSM_HOOK_INIT(kernel_load_data, aicx_kernel_load_data),
	LSM_HOOK_INIT(sb_mount, aicx_sb_mount),
	LSM_HOOK_INIT(sb_remount, aicx_sb_remount),
	LSM_HOOK_INIT(sb_pivotroot, aicx_sb_pivotroot),
	LSM_HOOK_INIT(mmap_file, aicx_mmap_file),
	LSM_HOOK_INIT(file_mprotect, aicx_file_mprotect),
	LSM_HOOK_INIT(file_open, aicx_file_open),
	LSM_HOOK_INIT(perf_event_open, aicx_perf_event_open),
	LSM_HOOK_INIT(socket_create, aicx_socket_create),
};

static int __init aicx_lsm_init(void)
{
	struct aicx_task_security *sec;

	security_add_hooks(aicx_hooks, ARRAY_SIZE(aicx_hooks), "aicx");
	sec = aicx_cred(current);
	sec->trust = AICX_TRUST_DEVELOPER;
	sec->caps = AICX_CAP_ALL;
	pr_info("AICX: LSM 0.4 (Bastion) initialized, policy=0x%llx\n",
		aicx_policy_get());
	return 0;
}

DEFINE_LSM(aicx) = {
	.name = "aicx",
	.init = aicx_lsm_init,
	.blobs = &aicx_blob_sizes,
};