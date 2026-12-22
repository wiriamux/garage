#!/bin/bash
# cluster_boot.sh N IMAGE : boot node N on a replayed data disk, repair its file system, mount it logged, start garage
V=${VMDIR:-$(cd "$(dirname "$0")" && pwd)}
cd $V
n=$1
[ -f run/n$n.pid ] && kill -9 $(cat run/n$n.pid) 2>/dev/null; sleep 1
rm -f run/data$n.img run/log$n.img
cp -c "$2" run/data$n.img || cp "$2" run/data$n.img
qemu-img create -q -f raw run/log$n.img 6G
./vmctl.sh boot $n
for t in $(seq 1 60); do ./vmctl.sh ssh $n true 2>/dev/null && break; sleep 2; done
./vmctl.sh scp $n gsetup.sh gv@127.0.0.1:/tmp/ >/dev/null
./vmctl.sh ssh $n 'sudo modprobe dm-log-writes; sudo fsck.ext4 -fy /dev/vdb 2>&1 | tail -2; echo fsck_exit=${PIPESTATUS[0]}; sync'
cp -c run/data$n.img run/base-n$n.img 2>/dev/null || cp run/data$n.img run/base-n$n.img
./vmctl.sh ssh $n 'sudo bash /tmp/gsetup.sh prechecked 2>&1 | tail -3'
./vmctl.sh ssh $n '(nohup /home/gv/garage -c /home/gv/garage.toml server > /home/gv/garage.log 2>&1 &); true'
