# AICX 开发者工作区

欢迎使用 AICX OS 0.2（Nexus）开发者工作区。这个系统为开发者而生，内置以下离线工具链：

- GCC / G++ 12.2：C / C++ 编译
- GNU Make 4.3：构建工程
- Git 2.39：版本控制
- Python 3.11 + pip：脚本与包管理
- GDB 13.1 / strace 6.1：调试与系统调用跟踪

## 快速开始

```bash
cd /home/aicx/dev
make run                 # 编译并运行 C 示例
python3 hello.py         # 运行 Python 示例
./hello                  # 运行已编译的 C 示例
git --version            # 检查 Git
aicx devcheck            # 图形化自检窗口（桌面会话）
```

## 说明

- 桌面快捷键 `Alt+D` 打开开发者终端。
- 设置中心 → 开发者工具 可查看工具链状态、打开工作区与运行自检。
- 本目录位于 `/home/aicx/dev`，可自行创建项目。
