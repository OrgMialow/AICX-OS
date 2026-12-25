/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * AICX Linux kernel extensions.
 *
 * AICX adds an object-trust and capability layer on top of the standard
 * Linux permission model.  Every task carries a trust level plus a 64-bit
 * AICX capability mask.  The aicx LSM uses those labels to constrain
 * ptrace, kernel module/kexec loading, mounts, perf events, raw sockets,
 * W^X memory mappings and sensitive kernel control files.
 *
 * State is exposed through /proc/aicx and seven custom syscalls in the
 * 548..554 range.
 */
#ifndef _LINUX_AICX_H
#define _LINUX_AICX_H

#include <linux/types.h>
#include <linux/sched.h>

struct seq_file;

#define AICX_ABI_VERSION	0x000400
#define AICX_RELEASE_NAME	"AICX Linux 0.4"
#define AICX_SYSCALL_VERSION	548
#define AICX_SYSCALL_TRUST_GET	549
#define AICX_SYSCALL_TRUST_SET	550
#define AICX_SYSCALL_CAPS_GET	551
#define AICX_SYSCALL_CAPS_SET	552
#define AICX_SYSCALL_POLICY_GET	553
#define AICX_SYSCALL_POLICY_SET	554

#define AICX_TRUST_UNTRUSTED	0
#define AICX_TRUST_USER		1
#define AICX_TRUST_DEVELOPER	2
#define AICX_TRUST_MAX		AICX_TRUST_DEVELOPER

/* Per-task AICX capabilities. */
#define AICX_CAP_TRUST_ADMIN	(1ULL << 0)
#define AICX_CAP_MODULE		(1ULL << 1)
#define AICX_CAP_DEBUG		(1ULL << 2)
#define AICX_CAP_MOUNT		(1ULL << 3)
#define AICX_CAP_PERFMON	(1ULL << 4)
#define AICX_CAP_RAWIO		(1ULL << 5)
#define AICX_CAP_JIT		(1ULL << 6)
#define AICX_CAP_KERNEL_FS	(1ULL << 7)
#define AICX_CAP_ALL		(AICX_CAP_TRUST_ADMIN | AICX_CAP_MODULE | \
				 AICX_CAP_DEBUG | AICX_CAP_MOUNT | \
				 AICX_CAP_PERFMON | AICX_CAP_RAWIO | \
				 AICX_CAP_JIT | AICX_CAP_KERNEL_FS)

/* Global AICX policy flags. */
#define AICX_POLICY_FS_GUARD		(1ULL << 0)
#define AICX_POLICY_WX_GUARD		(1ULL << 1)
#define AICX_POLICY_MOUNT_GUARD		(1ULL << 2)
#define AICX_POLICY_PERFMON_GUARD	(1ULL << 3)
#define AICX_POLICY_RAWNET_GUARD	(1ULL << 4)
#define AICX_POLICY_DEBUG_GUARD		(1ULL << 5)
#define AICX_POLICY_LOCKDOWN		(1ULL << 6)
#define AICX_POLICY_ALL		(AICX_POLICY_FS_GUARD | AICX_POLICY_WX_GUARD | \
				 AICX_POLICY_MOUNT_GUARD | \
				 AICX_POLICY_PERFMON_GUARD | \
				 AICX_POLICY_RAWNET_GUARD | \
				 AICX_POLICY_DEBUG_GUARD | \
				 AICX_POLICY_LOCKDOWN)
#define AICX_POLICY_DEFAULT	(AICX_POLICY_FS_GUARD | \
				 AICX_POLICY_MOUNT_GUARD | \
				 AICX_POLICY_PERFMON_GUARD | \
				 AICX_POLICY_RAWNET_GUARD)
#define AICX_POLICY_STRICT	(AICX_POLICY_DEFAULT | AICX_POLICY_WX_GUARD | \
				 AICX_POLICY_DEBUG_GUARD)

/* Counters exposed in /proc/aicx */
enum aicx_stat_id {
	AICX_STAT_ALLOW = 0,
	AICX_STAT_DENY_PTRACE,
	AICX_STAT_DENY_MODULE,
	AICX_STAT_DENY_PROC_WRITE,
	AICX_STAT_DENY_TRUST_SET,
	AICX_STAT_TRUST_SET,
	AICX_STAT_EXEC_DEVELOPER,
	AICX_STAT_EXEC_USER,
	AICX_STAT_EXEC_UNTRUSTED,
	AICX_STAT_PROC_READS,
	AICX_STAT_SELFTEST_PASS,
	AICX_STAT_SELFTEST_FAIL,
	AICX_STAT_DENY_FILE,
	AICX_STAT_DENY_WX,
	AICX_STAT_DENY_MOUNT,
	AICX_STAT_DENY_PERFMON,
	AICX_STAT_DENY_RAWNET,
	AICX_STAT_DENY_CAP,
	AICX_STAT_CAP_SET,
	AICX_STAT_POLICY_SET,
	AICX_STAT_QUARANTINE,
	AICX_STAT_MAX,
};

/* Audit events */
enum aicx_audit_event {
	AICX_EVT_TRUST_SET = 1,
	AICX_EVT_DENY_PTRACE = 2,
	AICX_EVT_DENY_MODULE = 3,
	AICX_EVT_DENY_PROC = 4,
	AICX_EVT_POLICY_LOAD = 5,
	AICX_EVT_DENY_CAP = 6,
	AICX_EVT_DENY_FILE = 7,
	AICX_EVT_DENY_WX = 8,
	AICX_EVT_DENY_MOUNT = 9,
	AICX_EVT_DENY_PERFMON = 10,
	AICX_EVT_DENY_RAWNET = 11,
	AICX_EVT_CAP_SET = 12,
	AICX_EVT_POLICY_SET = 13,
	AICX_EVT_QUARANTINE = 14,
};

#ifdef CONFIG_SECURITY_AICX
const char *aicx_trust_name(int level);
int aicx_trust_parse(const char *name);
int aicx_task_trust(const struct task_struct *task);
int aicx_task_set_trust(struct task_struct *task, int level);
bool aicx_is_developer(const struct task_struct *task);
u64 aicx_task_caps(const struct task_struct *task);
int aicx_task_set_caps(struct task_struct *task, u64 caps);
bool aicx_task_has_cap(const struct task_struct *task, u64 cap);
const char *aicx_cap_name(u64 cap);
u64 aicx_policy_get(void);
int aicx_policy_set(u64 policy);
bool aicx_policy_locked(void);
void aicx_audit(enum aicx_audit_event event, const struct task_struct *task,
		const char *fmt, ...) __printf(3, 4);
void aicx_stat_inc(enum aicx_stat_id id);
unsigned long aicx_stat_read(enum aicx_stat_id id);
int aicx_lsm_selftest(void);
unsigned int aicx_audit_count(void);
int aicx_audit_dump(struct seq_file *m);
#else
static inline const char *aicx_trust_name(int level) { return "disabled"; }
static inline int aicx_trust_parse(const char *name) { return -EINVAL; }
static inline int aicx_task_trust(const struct task_struct *task) { return -ENOSYS; }
static inline int aicx_task_set_trust(struct task_struct *task, int level) { return -ENOSYS; }
static inline bool aicx_is_developer(const struct task_struct *task) { return false; }
static inline u64 aicx_task_caps(const struct task_struct *task) { return 0; }
static inline int aicx_task_set_caps(struct task_struct *task, u64 caps) { return -ENOSYS; }
static inline bool aicx_task_has_cap(const struct task_struct *task, u64 cap) { return false; }
static inline const char *aicx_cap_name(u64 cap) { return "disabled"; }
static inline u64 aicx_policy_get(void) { return 0; }
static inline int aicx_policy_set(u64 policy) { return -ENOSYS; }
static inline bool aicx_policy_locked(void) { return true; }
static inline void aicx_audit(enum aicx_audit_event event,
			      const struct task_struct *task, const char *fmt, ...) { }
static inline void aicx_stat_inc(enum aicx_stat_id id) { }
static inline unsigned long aicx_stat_read(enum aicx_stat_id id) { return 0; }
static inline int aicx_lsm_selftest(void) { return 0; }
static inline unsigned int aicx_audit_count(void) { return 0; }
static inline int aicx_audit_dump(struct seq_file *m) { return 0; }
#endif

#endif /* _LINUX_AICX_H */