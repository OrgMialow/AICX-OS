AICX OS 0.4 (Bastion) — Trust + Capability Kernel
=================================================
Kernel: AICX Linux 6.6.70-aicx0.4 (clean-room patch set on Linux 6.6 LTS)
  - AICX LSM: per-task trust levels (untrusted/user/developer)
  - AICX capabilities: trust_admin, module, debug, mount, perfmon, rawio,
    jit, kernel_fs (64-bit per-task mask, inherited on fork, reset on exec)
  - AICX policy: fs_guard, wx_guard, mount_guard, perfmon_guard,
    rawnet_guard, debug_guard and one-way lockdown
  - Hardening hooks: ptrace, module/kexec loading, mount/remount/pivot_root,
    perf_event_open, raw sockets, W^X mappings, and kernel control files
    (/proc/kcore, /dev/mem, /dev/kmsg, modprobe, sysrq-trigger, ...)
  - Active response: quarantine <pid> revokes trust/capabilities and kills
  - /proc/aicx: trust/caps/policy state, counters and 64-entry audit ring
  - AICX syscalls: 548 version, 549 trust_get, 550 trust_set,
    551 caps_get, 552 caps_set, 553 policy_get, 554 policy_set
  - Default policy is desktop-friendly; `policy strict` adds W^X and
    CAP_DEBUG-only ptrace; `policy lockdown` makes policy immutable
Userspace: AICX desktop, AICX Browser, Control Center, VCT, developer tools.
Default user: aicx   password: aicx   (sudo without password)
Command line:
  aicx status                   show OS + AICX kernel/caps/policy state
  aicx trust version            query AICX kernel ABI (0.4.0)
  aicx trust get [pid]          query task trust
  aicx trust caps [pid]         show AICX capability mask
  sudo aicx trust caps <pid> debug,mount   grant selected capabilities
  aicx trust policy             show global hardening policy
  sudo aicx trust policy strict enable W^X + strict debug guard
  sudo aicx trust policy lockdown          lock policy until reboot
  sudo aicx trust quarantine <pid>         kill and mark untrusted
  sudo aicx trust grant <pid>              promote a task to developer
  sudo aicx trust demote <pid>             lower a task to user
  aicx trust audit              show AICX audit records
  aicx shield                   same as: aicx trust
  cat /proc/aicx                full kernel trust/caps/policy/audit state