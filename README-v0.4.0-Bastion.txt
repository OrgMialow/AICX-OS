AICX OS 0.4 (Bastion / AICX Linux 6.6.70-aicx0.4) — 深度修改 Linux 能力内核版
========================================================================

一、本版是什么
  AICX OS 0.4（代号 Bastion）在 AICX OS 0.3 信任层基础上，把「每任务能力掩码」和
  「可切换的全局防护策略」真正落到 Linux 6.6.70 内核源码里，形成可审计、可主动响应的
  能力内核；用户态桌面、AICX Browser、控制中心、开发工具链与 0.3 桌面布局保持不变。
  截图：docs/aicx-v0.4-desktop.png（本地 VMware 实拍桌面）

二、镜像与文件
  AICX-OS-v0.4.0-Bastion.vmdk              VMware 虚拟磁盘（4096 MiB IDE，BIOS/SYSLINUX 启动）
  AICX-OS-v0.4.0-Bastion.vmx               对应 VMware 配置（2 vCPU / 1536 MB / 串口日志）
  AICX-OS-v0.4.0-Bastion-VMware-kit.zip    精简 VMware 套件（VMX + 文档 + 测试报告 + 补丁 + 实拍图）
  AICX-OS-v0.4.0-Bastion-source.tar.gz     内核补丁、修改后的内核源码文件、内核配置、用户态工具源码、
                                           自测程序、构建脚本与镜像组装脚本
  AICX-Linux-0.4-linux-6.6.70.patch        相对 Linux 6.6.70 官方源码的统一补丁（12 个文件，1743 行）
  aicx-v04-v03.patch / .patch.gz           0.3 基线 VMDK → 0.4 的 64 KiB raw-grain 增量补丁
                                           （929 个 grain，未压缩 60,890,389 字节，gzip 13,382,804 字节）

三、0.4 内核级改动（Linux 6.6.70 → 6.6.70-aicx0.4）
  1. 版本与配置
     · 顶层 Makefile: EXTRAVERSION = -aicx0.4，uname 显示 6.6.70-aicx0.4
     · arch/x86/configs/aicx_defconfig 与构建配置同步；CONFIG_SECURITY_AICX=y、
       CONFIG_LSM="aicx"，保留 DRM_VMWGFX / DRM_BOCHS 以支持 VMware 桌面加速
       （为缩短内核编译时间关闭了不需要的 CONFIG_DRM_I915）
  2. 每任务能力掩码（include/linux/aicx.h，157 行）
     · 8 个 64 位能力位：trust_admin(bit0)、module(bit1)、debug(bit2)、mount(bit3)、
       perfmon(bit4)、rawio(bit5)、jit(bit6)、kernel_fs(bit7)，CAP_ALL=0xff
     · 全局策略位：fs_guard(bit0)、wx_guard(bit1)、mount_guard(bit2)、perfmon_guard(bit3)、
       rawnet_guard(bit4)、debug_guard(bit5)、lockdown(bit6)
     · DEFAULT=0x1d（fs_guard + mount_guard + perfmon_guard + rawnet_guard）
       STRICT=0x3f（在 DEFAULT 上增加 W^X 与 debug_guard）
  3. AICX LSM 强制点（security/aicx/aicx_lsm.c，547 行）
     · 每任务 blob 同时保存 trust 与 64 位 caps；fork 继承父任务；
       内核线程默认 developer + CAP_ALL
     · exec 提交凭据：保持未受信任务为 untrusted；PID 1 或 euid 0 设为 developer + CAP_ALL；
       普通进程设为 user + 0（能力清零，需要时由 developer 显式授予）
     · ptrace_access_check / ptrace_traceme：低信任任务不能追踪高信任任务；
       strict 的 debug_guard 更进一步，无 CAP_DEBUG 时连同信任级别 ptrace 也被拒绝
     · kernel_read_file / kernel_load_data：模块与内核镜像读取需要 module 能力
     · file_open / mmap_file / file_mprotect：fs_guard 拦截 /proc/kcore、/dev/mem、/dev/kmsg、
       modprobe、sysrq-trigger、uevent_helper 等内核接口（需要 kernel_fs / rawio）；
       wx_guard 拦截同时可写可执行的映射与 mprotect（JIT 需要 CAP_JIT）
     · security_sb_mount / sb_remount / sb_pivotroot：需要 CAP_MOUNT
     · perf_event_open：需要 CAP_PERFMON；socket_create(AF_PACKET 等 raw socket)：需要 CAP_RAWIO
  4. AICX 内核控制面（kernel/aicx.c，609 行；include/linux/aicx.h）
     · ABI 0x000400；x86_64 系统调用 548..554 共 7 个：
       548 aicx_version()、549 aicx_trust_get(pid)、550 aicx_trust_set(pid, level)、
       551 aicx_caps_get(pid)、552 aicx_caps_set(pid, caps)、
       553 aicx_policy_get()、554 aicx_policy_set(policy)
       （其中 551..554 为 0.4 新增的 4 个系统调用）
     · /proc/aicx：release/abi/lsm/current_pid/current_trust/current_caps/policy、
       全部统计计数、audit_count、最近 64 条审计环
     · 写命令：trust <pid> <level>、grant/demote/revoke <pid>、caps <pid> <mask>、
       policy <off|default|strict|lockdown|0xmask>、quarantine <pid>、clear-audit
     · 权限约束：仅 developer 且有 trust_admin 能力可写；PID 1 锚点不可降级、
       能力掩码锁定为 CAP_ALL；非 developer 不能被授予 trust_admin；lockdown 后策略只读
     · 主动响应 quarantine：撤销目标 trust/caps、发送 SIGKILL 并写入审计；拒绝隔离 PID 1
  5. 用户态与自测
     · tools/aicx-trust.c（406 行）重新编译到 overlay/usr/bin/aicx-trust（21 KiB），支持
       version/get/set/grant/demote/revoke/caps/policy/quarantine/status/audit/clear-audit
     · overlay 的 os-release/issue/banner/README 与 aicx-kernel-report 已更新为 0.4
     · tests/aicx-linux/aicx_init.c（663 行）initramfs 自测：105 项断言全部 PASS
     · 本地 Windows VMware 实拍验证：冷启动进入 AICX OS 0.4 桌面，串口输出完整 0.4 报告

四、VMware 启动方法
  1. 新建虚拟机：Linux x86_64 / 其他 64 位，内存 ≥ 1536 MB，2 核，BIOS 启动
  2. 硬盘选择「使用现有虚拟磁盘」，选中 AICX-OS-v0.4.0-Bastion.vmdk（IDE、保持现有格式）
  3. 移除安装光盘；开机自动进入 AICX OS 0.4 桌面；用户名 aicx，密码 aicx（sudo 免密）
  4. 串口关键输出：Linux version 6.6.70-aicx0.4、Welcome to AICX OS 0.4 (Bastion)!、
     AICX_KERNEL_REPORT_BEGIN ... AICX_KERNEL_REPORT_END
  5. 如已有 0.3 的本地 VMDK，可不用重新传整盘：把 aicx-v04-v03.patch 写入 0.3 VMDK 对应
     929 个 raw grain 即可升级（详见 docs/TEST-REPORT-v0.4.0.txt）

五、在系统内验证
  aicx-trust version              → AICX kernel ABI 0x000400 (0.4.0)
  aicx-trust get 1                → PID 1 = developer
  aicx-trust caps 1               → caps=0x00000000000000ff
  aicx-trust policy               → policy=0x000000000000001d (fs_guard,mount_guard,perfmon_guard,rawnet_guard)
  aicx-trust status               → /proc/aicx 完整状态
  aicx-trust audit                → 64 条审计环
  sudo aicx-trust policy strict   → 启用 W^X + 严格调试防护（0x3f）
  sudo aicx-trust policy lockdown → 锁定策略直到重启
  sudo aicx-trust caps <pid> debug,mount → 给指定进程授予能力
  sudo aicx-trust quarantine <pid> → 撤销权限并 SIGKILL 隔离目标
  cat /proc/aicx                  → 查看内核实时状态
  cat /var/log/aicx-kernel.log    → 查看开机自动生成的内核报告

六、已知限制（如实说明）
  · BIOS + SYSLINUX 引导，尚未接入 UEFI/GRUB；磁盘为 IDE 模式
  · 根文件系统沿用 0.2/0.3 的 ext4 用户态，仅替换内核与 0.4 用户态组件
  · 本版内置测试 VMX 未配置网卡（ethernet0.present=FALSE），因此开机日志中
    systemd-networkd 失败与网络无关；默认 rawnet_guard 会拦截无 CAP_RAWIO 的 raw socket，
    后续版本联网时需通过 aicx-trust caps 给网络服务显式授予 CAP_RAWIO
  · 信任级别/能力基于 LSM 钩子与每任务凭据，属于单机内核级访问控制原型，
    不等同于完整安全认证体系；root/developer 仍是最高权限主体
  · 内核补丁相对 Linux 6.6.70 官方源码涉及 12 个文件；源码包提供补丁、修改后文件与配置，
    不含约 1.5 GB 的完整官方内核树
