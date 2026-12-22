#!/bin/bash
# run as root in the guest: gsetup.sh fresh|existing
/sbin/modprobe dm-log-writes
if [ "$1" = existing ]; then fsck.ext4 -fy /dev/vdb; echo "fsck_exit=$?"; fi
SZ=$(blockdev --getsz /dev/vdb)
dmsetup create logw --table "0 $SZ log-writes /dev/vdb /dev/vdc" || exit 1
mkdir -p /srv
if [ "$1" = fresh ]; then mkfs.ext4 -q -F /dev/mapper/logw; fi
mount /dev/mapper/logw /srv || { echo MOUNT_FAILED; exit 1; }
chown gv /srv 2>/dev/null
dmsetup message logw 0 mark mounted
echo mounted
