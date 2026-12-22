#!/bin/bash
# usage: cluster_up.sh wal1|cluster ; fresh cluster of three VMs: zero data and log disks, mkfs on the logged device, garage started with the WAL on
V=${VMDIR:-$(cd "$(dirname "$0")" && pwd)}
cd $V
MODE=${1:-cluster}
if [ $MODE = wal1 ]; then NODES="1"; RF=1; EXTRA="[wal]\nenabled = true\ngroup_commit_max_delay_ms = 1\n"; else NODES="1 2 3"; RF=3; EXTRA=""; fi
SECRET=$(printf '%064d' 7 | tr 0 a)
for i in 1 2 3; do
  [ -f run/n$i.pid ] && kill -9 $(cat run/n$i.pid) 2>/dev/null
done
sleep 1
for i in $NODES; do
  rm -f run/data$i.img run/log$i.img
  qemu-img create -q -f raw run/data$i.img 3G
  qemu-img create -q -f raw run/log$i.img 6G
  ./vmctl.sh boot $i
done
for i in $NODES; do
  for t in $(seq 1 40); do ./vmctl.sh ssh $i true 2>/dev/null && break; sleep 2; done
  ./vmctl.sh scp $i garage gsetup.sh gv@127.0.0.1:/tmp/ >/dev/null
  cat > run/garage$i.toml <<CFG
metadata_dir = "/srv/meta"
data_dir = "/srv/data"
db_engine = "lmdb"
replication_factor = $RF
metadata_fsync = true
data_fsync = true
consistency_mode = "consistent"
rpc_bind_addr = "0.0.0.0:3901"
rpc_public_addr = "10.0.2.2:390$i"
rpc_secret = "$SECRET"
$(printf "$EXTRA")
[s3_api]
s3_region = "garage"
api_bind_addr = "0.0.0.0:3900"
root_domain = ".s3.garage"
[admin]
api_bind_addr = "0.0.0.0:3903"
admin_token = "vmadmintoken"
CFG
  ./vmctl.sh scp $i run/garage$i.toml gv@127.0.0.1:/tmp/garage.toml >/dev/null
  ./vmctl.sh ssh $i 'sudo bash /tmp/gsetup.sh fresh && mkdir -p /srv/meta /srv/data && cp /tmp/garage /home/gv/garage && chmod +x /home/gv/garage && cp /tmp/garage.toml /home/gv/garage.toml'
done
echo up
