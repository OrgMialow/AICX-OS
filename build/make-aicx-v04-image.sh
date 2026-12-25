#!/bin/bash
# AICX OS 0.4 (Bastion) VM image + raw-grain delta patch builder.
# Keeps the proven 0.3 disk layout (64 MiB FAT32 boot + 4031 MiB ext4 root)
# and injects the 0.4 kernel/userland so existing local VMware installations
# can be upgraded with a small grain patch instead of a multi-GB transfer.
set -euo pipefail
cd "$(dirname "$0")/.."
WORK=work
BUILD=build
BASE_RAW="$WORK/aicx-nexus-v03.raw"
BASE_ROOTFS="$WORK/rootfs-new.ext4"
NEW_RAW="$WORK/aicx-nexus-v04.raw"
ROOTFS="$WORK/rootfs-v04.ext4"
BOOT_IMG="$WORK/boot-v04.fat"
D=/usr/sbin/debugfs

[ -f "$WORK/vmlinuz-aicx" ] || { echo "missing work/vmlinuz-aicx; run make-aicx-linux.sh first" >&2; exit 1; }
[ -f "$BASE_RAW" ] || { echo "missing baseline raw $BASE_RAW" >&2; exit 1; }
[ -f "$BASE_ROOTFS" ] || { echo "missing baseline rootfs $BASE_ROOTFS" >&2; exit 1; }

echo "[1/6] inject AICX 0.4 overlay files into rootfs copy"
cp -f "$BASE_ROOTFS" "$ROOTFS"
inject() {
  local src="$1" dst="$2" mode="$3"
  $D -w -R "rm $dst" "$ROOTFS" >/dev/null 2>&1 || true
  $D -w -R "write $src $dst" "$ROOTFS" >/dev/null 2>&1
  $D -w -R "set_inode_field $dst mode $mode" "$ROOTFS" >/dev/null 2>&1
  $D -w -R "set_inode_field $dst uid 0" "$ROOTFS" >/dev/null 2>&1
  $D -w -R "set_inode_field $dst gid 0" "$ROOTFS" >/dev/null 2>&1
  echo "  injected $dst"
}
inject overlay/usr/bin/aicx /usr/bin/aicx 0100755
inject overlay/usr/bin/aicx-trust /usr/bin/aicx-trust 0100755
inject overlay/usr/bin/aicx-kernel-report /usr/bin/aicx-kernel-report 0100755
inject overlay/etc/os-release /etc/os-release 0100644
inject overlay/etc/issue /etc/issue 0100644
inject overlay/etc/aicx/README.txt /etc/aicx/README.txt 0100644
inject overlay/etc/aicx/banner /etc/aicx/banner 0100644
inject overlay/etc/systemd/system/aicx-kernel-report.service /etc/systemd/system/aicx-kernel-report.service 0100644
$D -w -R "rm /etc/systemd/system/multi-user.target.wants/aicx-kernel-report.service" "$ROOTFS" >/dev/null 2>&1 || true
$D -w -R "symlink /etc/systemd/system/multi-user.target.wants/aicx-kernel-report.service /etc/systemd/system/aicx-kernel-report.service" "$ROOTFS" >/dev/null 2>&1 || true
e2fsck -fn "$ROOTFS" >/tmp/aicx-v04-e2fsck.log 2>&1 || { tail -20 /tmp/aicx-v04-e2fsck.log; exit 1; }
echo "  e2fsck: clean"

echo "[2/6] build 64 MiB FAT32 boot image with AICX 0.4 kernel"
cp -f "$WORK/kbuild-v0.4/System.map" "$WORK/System.map-6.6.70-aicx0.4"
rm -f "$BOOT_IMG"
truncate -s 64M "$BOOT_IMG"
mkfs.vfat -F 32 -n AICXBOOT "$BOOT_IMG" >/dev/null
syslinux -i "$BOOT_IMG"
cat > "$WORK/syslinux-v04.cfg" <<'EOF'
DEFAULT aicx
PROMPT 0
TIMEOUT 1
LABEL aicx
  KERNEL /vmlinuz
  APPEND root=/dev/sda2 rootwait rw loglevel=5 lsm=aicx console=tty0 console=ttyS0,115200
EOF
mcopy -o -i "$BOOT_IMG" "$WORK/vmlinuz-aicx" ::/vmlinuz
mcopy -o -i "$BOOT_IMG" "$WORK/config-6.6.70-aicx0.4" ::/config-6.6.70-aicx0.4
mcopy -o -i "$BOOT_IMG" "$WORK/System.map-6.6.70-aicx0.4" ::/System.map-6.6.70-aicx0.4
mcopy -o -i "$BOOT_IMG" "$WORK/syslinux-v04.cfg" ::/syslinux.cfg
mcopy -o -i "$BOOT_IMG" /usr/lib/syslinux/modules/bios/ldlinux.c32 ::/ldlinux.c32
echo "  boot image: $(du -h "$BOOT_IMG" | cut -f1)"

echo "[3/6] assemble AICX 0.4 raw disk over the 0.3 baseline"
cp -f "$BASE_RAW" "$NEW_RAW"
dd if="$BOOT_IMG" of="$NEW_RAW" bs=1M seek=1 conv=notrunc status=none
dd if="$ROOTFS" of="$NEW_RAW" bs=1M seek=65 conv=notrunc status=none
ls -lh "$NEW_RAW"

echo "[4/6] convert raw disk to monolithicSparse VMware VMDK"
rm -f "$BUILD/AICX-OS-v0.4.0-Bastion.vmdk" /tmp/AICX-OS-v0.4.0-Bastion.vmdk
qemu-img convert -f raw -O vmdk -o subformat=monolithicSparse "$NEW_RAW" /tmp/AICX-OS-v0.4.0-Bastion.vmdk
cp -f /tmp/AICX-OS-v0.4.0-Bastion.vmdk "$BUILD/AICX-OS-v0.4.0-Bastion.vmdk"
rm -f /tmp/AICX-OS-v0.4.0-Bastion.vmdk
qemu-img info "$BUILD/AICX-OS-v0.4.0-Bastion.vmdk" | sed -n '1,8p'
ls -lh "$BUILD/AICX-OS-v0.4.0-Bastion.vmdk"

echo "[5/6] build raw-grain delta patch (0.3 baseline -> 0.4)"
python3 - "$BASE_RAW" "$NEW_RAW" "$WORK/aicx-v04-v03.patch" <<'PY'
import sys, struct, gzip, os
base, new, out = sys.argv[1:4]
G = 65536
changed = []
n = 0
with open(base, 'rb') as a, open(new, 'rb') as b:
    idx = 0
    while True:
        ca = a.read(G)
        cb = b.read(G)
        if not ca and not cb:
            break
        if len(ca) != len(cb):
            raise SystemExit('raw size mismatch at grain %d' % idx)
        if ca != cb:
            changed.append((idx, cb))
        idx += 1
        n += len(ca)
print('raw bytes:', n, 'grains:', idx, 'changed:', len(changed))
with open(out, 'wb') as f:
    f.write(b'AICPATCH2')
    f.write(struct.pack('<I', len(changed)))
    for idx, data in changed:
        f.write(struct.pack('<II', idx, len(data)))
        f.write(data)
with open(out, 'rb') as fi, gzip.open(out + '.gz', 'wb', compresslevel=9) as fo:
    while True:
        chunk = fi.read(1 << 20)
        if not chunk:
            break
        fo.write(chunk)
print('patch raw:', os.path.getsize(out), 'gz:', os.path.getsize(out + '.gz'))
PY
ls -lh "$WORK/aicx-v04-v03.patch" "$WORK/aicx-v04-v03.patch.gz"

echo "[6/6] done"