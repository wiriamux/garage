#!/bin/bash
# one power cut on the single node (WAL on): write, cut, replay variants, boot each, verify the ledger
# usage: powercut1.sh TAG SECONDS_OF_WRITING
V=${VMDIR:-$(cd "$(dirname "$0")" && pwd)}
cd $V
TAG=$1; SECS=${2:-12}
export S3KEY="${S3KEY:?set S3KEY}" S3SEC="${S3SEC:?set S3SEC}"
L=run/ledger-$TAG.txt; : > $L
[ -f run/base.img ] || { echo "no run/base.img"; exit 1; }
# the writer runs in the guest; the host keeps what it reports
./vmctl.sh ssh 1 "S3KEY=$S3KEY S3SEC=$S3SEC python3 /home/gv/gwriter.py ${START:-0} 600" > $L 2>/dev/null &
WPID=$!
sleep $SECS
kill -9 $(cat run/n1.pid)     # the power cut
sleep 1; kill $WPID 2>/dev/null
N=$(grep -c '^ACK' $L); echo "== $TAG: acknowledged before the cut (seen by host): $N"
cp run/log1.img run/log-$TAG.img; cp -c run/data1.img run/data-after-$TAG.img 2>/dev/null || true
MARK=$(python3 -I replay.py run/log-$TAG.img --list-marks | awk '/ack_/{print $2}' | tail -1)
echo "last ack mark in the log: $MARK (host saw $((N-1)))"
run_variant() {  # name, replay args..., upto
  name=$1; upto=$2; shift 2
  cp -c run/base.img run/var-$TAG-$name.img 2>/dev/null || cp run/base.img run/var-$TAG-$name.img
  echo "-- variant $name: replay $*"
  python3 -I replay.py run/log-$TAG.img run/var-$TAG-$name.img "$@"
  ./boot_variant.sh run/var-$TAG-$name.img 2>&1 | tail -14
  python3 -I verify.py $L $upto 3911
  ./vmctl.sh ssh 1 'grep -i -E "error|corrupt|wal|recover|replay" /home/gv/garage.log | head -6 | cut -c1-220'
}
H=$((N-1))
run_variant dropall   -1 --cut all --survive 0
run_variant keepall   -1 --cut all --survive 1.0
run_variant half1     -1 --cut all --survive 0.5 --seed 1 --torn
run_variant half2     -1 --cut all --survive 0.5 --seed 2 --torn
MID=$((H/2)); run_variant markmid $MID --cut-mark ack_$MID --survive 0.5 --seed 3 --torn
