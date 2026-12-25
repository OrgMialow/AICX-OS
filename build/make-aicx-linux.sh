#!/bin/bash
# AICX OS 0.4 (Bastion): build the AICX-modified Linux 6.6.70 kernel,
# run the initramfs trust/capability/policy self-test, and stage artifacts.
set -euo pipefail
cd "$(dirname "$0")/.."
SRC=linux-6.6.70
OUT=${KBUILD_OUT:-$PWD/work/kbuild-v0.4}
LOG=${KBUILD_LOG:-/tmp/aicx-kbuild.log}
CONFIG_SRC=${KBUILD_CONFIG:-work/config-6.6.70-aicx0.4}

echo "[1/5] build AICX Linux kernel (6.6.70-aicx0.4)"
mkdir -p "$OUT"
if [ ! -f "$OUT/.config" ]; then
  cp "$CONFIG_SRC" "$OUT/.config"
  make -C "$SRC" O="$OUT" olddefconfig >/dev/null
fi
make -C "$SRC" O="$OUT" -j"$(nproc)" bzImage >"$LOG" 2>&1 || { tail -60 "$LOG"; exit 1; }
cp "$OUT/arch/x86/boot/bzImage" work/vmlinuz-aicx
ls -lh work/vmlinuz-aicx

echo "[2/5] build AICX userland tools"
gcc -O2 -Wall -Wextra -o overlay/usr/bin/aicx-trust tools/aicx-trust.c
ls -lh overlay/usr/bin/aicx-trust

echo "[3/5] build initramfs self-test init"
gcc -static -O2 -Wall -Wextra -o work/aicx-linux-init tests/aicx-linux/aicx_init.c

echo "[4/5] run AICX Linux QEMU self-test"
QEMU=${QEMU:-$(command -v qemu-system-x86_64 || true)}
if [ -z "$QEMU" ]; then
  echo "qemu-system-x86_64 not found" >&2
  exit 1
fi
rm -rf work/aicx-initramfs && mkdir -p work/aicx-initramfs/{proc,sys,dev,mnt}
cp work/aicx-linux-init work/aicx-initramfs/init
(cd work/aicx-initramfs && find . -print0 | cpio --null -ov --format=newc 2>/dev/null | gzip -9 > ../aicx-linux-initrd.cpio.gz)
SELFTEST_LOG=work/aicx-linux-selftest.log
rm -f "$SELFTEST_LOG"
timeout 90 "$QEMU" -accel tcg -machine q35 \
  -kernel work/vmlinuz-aicx -initrd work/aicx-linux-initrd.cpio.gz \
  -append "console=ttyS0 rdinit=/init panic=-1" \
  -m 512M -smp 2 -display none -serial file:"$SELFTEST_LOG" -monitor none -no-reboot -net none || true
grep -q "AICX_LINUX_SELFTEST: PASS" "$SELFTEST_LOG" || { tail -100 "$SELFTEST_LOG"; exit 1; }
echo "AICX initramfs self-test PASS"

echo "[5/5] stage boot kernel + syslinux config"
cp work/vmlinuz-aicx work/vmlinuz-aicx.stage
ls -lh work/vmlinuz-aicx build/make-aicx-linux.sh