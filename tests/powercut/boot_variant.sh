#!/bin/bash
# boot_variant.sh IMAGE : boot VM 1 on a replayed data disk, fsck, mount, start garage, wait for S3
V=${VMDIR:-$(cd "$(dirname "$0")" && pwd)}
cd $V
[ -f run/n1.pid ] && kill -9 $(cat run/n1.pid) 2>/dev/null; sleep 1
rm -f run/data1.img run/log1.img
cp -c "$1" run/data1.img || cp "$1" run/data1.img
qemu-img create -q -f raw run/log1.img 6G
./vmctl.sh boot 1
for t in $(seq 1 60); do ./vmctl.sh ssh 1 true 2>/dev/null && break; sleep 2; done
./vmctl.sh scp 1 gsetup.sh gv@127.0.0.1:/tmp/ >/dev/null
./vmctl.sh ssh 1 'sudo modprobe dm-log-writes; sudo fsck.ext4 -fy /dev/vdb 2>&1 | tail -3; echo fsck_exit=${PIPESTATUS[0]}; sync' 
# the disk as it is after the repair and before any write is logged: the base which a later replay starts from
cp -c run/data1.img run/base-current.img 2>/dev/null || cp run/data1.img run/base-current.img
./vmctl.sh ssh 1 'sudo bash /tmp/gsetup.sh prechecked 2>&1 | tail -12'
./vmctl.sh ssh 1 '(nohup /home/gv/garage -c /home/gv/garage.toml server > /home/gv/garage.log 2>&1 &); true'
for t in $(seq 1 90); do
  S3KEY=$S3KEY S3SEC=$S3SEC python3 -I -c "
import sys; sys.path.insert(0,'.')
import s3
st,_=s3.req('GET',3911,'/bucket1/hello.txt',timeout=5)
sys.exit(0 if st==200 else 1)" && { echo "s3 up after ~$((t*2))s"; exit 0; }
  sleep 2
done
echo "S3 NOT UP"; ./vmctl.sh ssh 1 'tail -8 /home/gv/garage.log | cut -c1-240'
exit 1
