#!/bin/bash
# cluster_cut.sh TAG SECS KILL SURVIVE : three nodes (replication 3, bucket1 with erasure coding 2+1), a writer on node 1,
# a power cut on KILL nodes ("all" or a node number list like "2" or "1 3"), replay with SURVIVE of the unflushed writes
# kept, boot, then every acknowledged object must read back from every node
V=${VMDIR:-$(cd "$(dirname "$0")" && pwd)}
cd $V
TAG=$1; SECS=$2; KILL=${3:-all}; SURV=${4:-0.5}
[ "$KILL" = all ] && KILL="1 2 3"
G=/home/gv/garage
if [ "${FRESH:-1}" = 1 ]; then
  ./cluster_up.sh cluster > run/cluster-up-$TAG.log 2>&1 || { echo "cluster_up failed"; exit 1; }
  for i in 1 2 3; do ./vmctl.sh ssh $i '(nohup /home/gv/garage -c /home/gv/garage.toml server > /home/gv/garage.log 2>&1 &); true'; done
  sleep 6
  IDS=""; for i in 1 2 3; do IDS="$IDS $(./vmctl.sh ssh $i "$G -c /home/gv/garage.toml node id -q 2>/dev/null | cut -d@ -f1")"; done
  set -- $IDS
  ./vmctl.sh ssh 1 "$G -c /home/gv/garage.toml node connect $2@10.0.2.2:3902; $G -c /home/gv/garage.toml node connect $3@10.0.2.2:3903" 
  sleep 4
  C="$G -c /home/gv/garage.toml"
  ./vmctl.sh ssh 1 "$C layout assign -z dc1 -c 1G $1; $C layout assign -z dc2 -c 1G $2; $C layout assign -z dc3 -c 1G $3" | tail -1
  for t in $(seq 1 40); do ./vmctl.sh ssh 1 "$C layout config --erasure-coding 2+1" 2>&1 | grep -q "staged" && break; sleep 3; done
  ./vmctl.sh ssh 1 "$C layout apply --version 1" | tail -2
  sleep 10
  ./vmctl.sh ssh 1 "$G -c /home/gv/garage.toml bucket create bucket1; $G -c /home/gv/garage.toml key create powerkey" > run/key-$TAG.txt
  KID=$(awk '/Key ID/{print $NF}' run/key-$TAG.txt); KSEC=$(awk '/Secret key/{print $NF}' run/key-$TAG.txt)
  ./vmctl.sh ssh 1 "$C bucket allow --read --write --owner bucket1 --key powerkey" | tail -1
  for t in $(seq 1 20); do ./vmctl.sh ssh 1 "$C bucket set-storage bucket1 --storage-policy erasure:2+1,1024" 2>&1 | grep -q Error || { echo "erasure coding on"; break; }; sleep 3; done
  echo "export S3KEY=$KID S3SEC=$KSEC" > run/cluster-env.sh
fi
. run/cluster-env.sh
python3 -I -c "
import sys; sys.path.insert(0,'.')
import s3; print('put', s3.req('PUT',3911,'/bucket1/hello.txt',b'hello')[0])"
rm -f run/cledger-$TAG.txt
python3 -I hostwriter.py 0 $SECS 3911 > run/cledger-$TAG.txt 2>/dev/null &
W=$!
sleep $((SECS / 2)); sleep 1
for i in $KILL; do kill -9 $(cat run/n$i.pid) & done; wait $(for i in $KILL; do :; done) 2>/dev/null
kill $W 2>/dev/null; sleep 1
echo "acknowledged before the cut: $(grep -c ^ACK run/cledger-$TAG.txt)"
for i in $KILL; do
  cp run/log$i.img run/clog-$TAG-n$i.img
  # the base of a fresh node is a zero disk (mkfs is in the log)
  rm -f run/cvar-$TAG-n$i.img
  if [ "${FRESH:-1}" = 1 ]; then qemu-img create -q -f raw run/cvar-$TAG-n$i.img 3G
  else cp -c run/base-n$i.img run/cvar-$TAG-n$i.img 2>/dev/null || cp run/base-n$i.img run/cvar-$TAG-n$i.img; fi
  python3 -I replay.py run/clog-$TAG-n$i.img run/cvar-$TAG-n$i.img --cut all --survive $SURV --seed $RANDOM --torn | tail -1
done
for i in $KILL; do ./cluster_boot.sh $i run/cvar-$TAG-n$i.img 2>&1 | grep -E "fsck_exit|mounted|FAILED"; done
# the nodes find each other again (the operator, or bootstrap_peers, would do this)
C="$G -c /home/gv/garage.toml"
ID2=$(./vmctl.sh ssh 2 "$C node id -q 2>/dev/null | cut -d@ -f1"); ID3=$(./vmctl.sh ssh 3 "$C node id -q 2>/dev/null | cut -d@ -f1")
./vmctl.sh ssh 1 "$C node connect $ID2@10.0.2.2:3902; $C node connect $ID3@10.0.2.2:3903" | tail -2
sleep 20
for p in 3911 3912 3913; do echo "node port $p:"; python3 -I verify.py run/cledger-$TAG.txt -1 $p 2>&1 | tail -4; done
