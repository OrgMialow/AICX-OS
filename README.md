# AICX OS 0.4 (Bastion) — 当前主线

> **下载**：[GitHub Releases v0.4.0](https://github.com/OrgMialow/AICX-OS/releases/tag/v0.4.0)
> 包含完整 VMware 系统镜像、源代码 ZIP、精简 VMware 套件和 Linux 6.6.70 内核补丁。

当前交付版本是 **AICX OS 0.4（Bastion，AICX Linux 6.6.70-aicx0.4）**：在 0.3 信任层的基础上，将每任务能力掩码与可切换全局防护策略落到 Linux 6.6.70 内核源码，形成可审计、可主动响应的能力内核：

- 每任务 64 位能力掩码：`trust_admin`、`module`、`debug`、`mount`、`perfmon`、`rawio`、`jit`、`kernel_fs`（`CAP_ALL=0xff`）。
- 全局策略位：`fs_guard`、`wx_guard`、`mount_guard`、`perfmon_guard`、`rawnet_guard`、`debug_guard`、`lockdown`；默认 `0x1d`，strict `0x3f`。
- LSM 强制点：ptrace / 严格调试防护、模块与内核镜像读取、W^X 映射、`/proc/kcore` 等内核接口、mount/remount/pivot_root、`perf_event_open`、AF_PACKET raw socket。
- 7 个 AICX 系统调用（548..554，0.4 新增 551..554）：version / trust_get / trust_set / caps_get / caps_set / policy_get / policy_set。
- `/proc/aicx` 控制面：trust/grant/demote/revoke/caps/policy/quarantine/clear-audit、统计计数与 64 条审计环；`quarantine` 主动撤销权限并 SIGKILL。
- `aicx-trust` 用户态工具、开机内核报告与系统文案均更新到 0.4；内核 late_initcall 自测与 QEMU initramfs 自测共 105 项断言全部 PASS。
- 已在本地 Windows VMware Workstation 冷启动验证 0.4 桌面，并生成 0.3→0.4 增量补丁（929 个 64 KiB grain）。

交付文件位于 `build/`：`AICX-OS-v0.4.0-Bastion.vmdk`、`AICX-OS-v0.4.0-Bastion.vmx`、`AICX-OS-v0.4.0-Bastion-VMware-kit.zip`、`AICX-OS-v0.4.0-Bastion-source.tar.gz`、`AICX-Linux-0.4-linux-6.6.70.patch`、`aicx-v04-v03.patch(.gz)`；说明见 `build/README-v0.4.0-Bastion.txt`，测试见 `docs/TEST-REPORT-v0.4.0.txt`。

以下为早期 v0.1.0 自研内核演示镜像说明，保留作为历史记录。

# AICX OS v0.1.0

从零自研的 x86_64 极客终端操作系统演示镜像，BIOS 启动，深色 VGA 终端。

![AICX OS v0.1 截图](docs/aicx-v0.1-screen.png)

## 已包含

- 自写 MBR 引导程序（INT 13h CHS 读取 62 扇区，兼容 VMware BIOS）
- 16 位实模式 → 32 位保护模式 → 64 位长模式切换
- 自建 4 级页表，2 MiB 大页映射前 1 GiB
- GDT / IDT / 8259 PIC / PIT 100 Hz / PS-2 键盘中断
- 深色 VGA 80x25 终端：蓝色状态栏、绿色 `aicx>` 提示符、自动滚动、光标跟随
- 串口 COM1 调试输出
- 内置 Shell 命令：`help`、`clear`、`echo`、`mem`、`time`、`uid`、`ip`、`vct`、`ver`、`reboot`

VCT v0.2 加密协议规范与测试代码在 `../vct-os`，AICX 0.2 接入 e1000 网卡驱动后启用真实加密通信。

## VMware 启动方法

使用 VMware Workstation / VMware Player：

1. 新建虚拟机 → 选择“稍后安装操作系统”。
2. 客户机系统类型选择 **其他 / Other 64-bit**（或 Linux x86_64）。
3. 内存设置 **64 MB** 或更高。
4. 硬盘选择 **使用现有虚拟磁盘**，选中交付的 `AICX-OS-v0.1.0.vmdk`（保持现有格式）。
5. 确认虚拟机固件为 **BIOS**（不要选 UEFI）。
6. 移除光盘或保持空光盘，开机。
7. 进入终端后点击虚拟机窗口获取键盘焦点，输入 `help` 回车。

> 已在本机 VMware Workstation 26 实测通过（`AICX OS v0.1.0` 深色终端成功启动）。若 VMware 卡在 `loading kernel...`，请确认使用本版本镜像（CHS 引导 + 16 位 GDT 描述符加载）。

## 本地构建

依赖：`gcc`、`binutils`、`qemu-system-x86`、`qemu-utils`、`python3`。

```bash
make          # 生成 build/aicx-v0.1.0.img 和 AICX-OS-v0.1.0.vmdk
make test     # QEMU 自动启动 + 模拟 PS/2 键盘 + Shell 命令测试
```

## 当前限制

- 仅支持 BIOS MBR 启动，不支持 UEFI。
- 当前为 VGA 文本终端，尚未升级到图形帧缓冲字体渲染。
- v0.1 未包含磁盘文件系统、用户态 ELF 加载器、网卡驱动；网络加密通信在 AICX 0.2 接入 VCT v0.2。