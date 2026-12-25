#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/../.."
KERNEL=${KBUILD_OUT:-/tmp/aicx-kbuild}/arch/x86/boot/bzImage
[ -f "$KERNEL" ] || KERNEL=work/vmlinuz-aicx
INIT=work/aicx-linux-init
[ -f "$KERNEL" ] || { echo "missing $KERNEL"; exit 1; }
[ -x "$INIT" ] || gcc -static -O2 -Wall -o "$INIT" tests/aicx-linux/aicx_init.c
rm -rf work/aicx-initramfs && mkdir -p work/aicx-initramfs/{proc,sys,dev}
cp "$INIT" work/aicx-initramfs/init
(cd work/aicx-initramfs && find . -print0 | cpio --null -ov --format=newc 2>/dev/null | gzip -9 > ../aicx-linux-initrd.cpio.gz)
QEMU=${QEMU:-}
if [ -z "$QEMU" ]; then
  if command -v qemu-system-x86_64 >/dev/null 2>&1; then QEMU=$(command -v qemu-system-x86_64); else QEMU=/tmp/qemu-root/usr/bin/qemu-system-x86_64; fi
fi
export LD_LIBRARY_PATH=/tmp/qemu-root/lib/x86_64-linux-gnu:/tmp/qemu-root/usr/lib/x86_64-linux-gnu:${LD_LIBRARY_PATH:-}
export QEMU_MODULE_DIR=/tmp/qemu-root/usr/lib/x86_64-linux-gnu/qemu
LOG=work/aicx-linux-selftest.log
rm -f "$LOG"
timeout 45 "$QEMU" -L /tmp/qemu-root/usr/share/qemu -accel tcg -machine q35 \
  -kernel "$KERNEL" -initrd work/aicx-linux-initrd.cpio.gz \
  -append "console=ttyS0 rdinit=/init panic=-1 selftest=1" \
  -m 512M -smp 2 -display none -serial file:"$LOG" -monitor none -no-reboot -net none || true
cat "$LOG"
grep -q "AICX_LINUX_SELFTEST: PASS" "$LOG"
