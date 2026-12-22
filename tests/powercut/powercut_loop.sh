#!/bin/bash
# repeated power cuts of the single node (WAL on). usage: powercut_loop.sh TAG CYCLES BASEIMG FIRSTNEW LEDGER
# BASEIMG: the disk image the running VM was booted on (its log starts there); FIRSTNEW: next object index;
# LEDGER: acknowledged objects so far (all must always read back)
V=${VMDIR:-$(cd "$(dirname "$0")" && pwd)}
cd $V
TAG=$1; CYCLES=$2; BASE=$3; NEXT=$4; LEDGER=$5
export S3KEY="${S3KEY:?set S3KEY}" S3SEC="${S3SEC:?set S3SEC}"
cp "$LEDGER" run/ledger-$TAG.txt; L=run/ledger-$TAG.txt
RANDOM=$$
for c in $(seq 1 $CYCLES); do
  case $((RANDOM % 5)) in 0) SECS=$((70 + RANDOM % 30));; 1|2) SECS=$((3 + RANDOM % 6));; *) SECS=$((8 + RANDOM % 20));; esac
  C=$TAG-c$c
  ./vmctl.sh ssh 1 "S3KEY=$S3KEY S3SEC=$S3SEC python3 /home/gv/gwriter.py $NEXT 600" >> $L 2>/dev/null &
  WPID=$!
  sleep $SECS
  kill -9 $(cat run/n1.pid); sleep 1; kill $WPID 2>/dev/null
  cp run/log1.img run/log-$C.img
  LASTACK=$(python3 -I replay.py run/log-$C.img --list-marks | awk '/ack_/{print $2}' | tail -1 | sed 's/ack_//')
  [ -z "$LASTACK" ] && LASTACK=$((NEXT-1))
  # what the cut can be: the end of the log, or right after a chosen acknowledgement
  MODE=$((RANDOM % 3)); SURV=$(python3 -I -c "import random;print(random.choice([0,0.25,0.5,0.75,1.0]))"); SEED=$RANDOM
  if [ $MODE = 0 ] && [ $LASTACK -gt $NEXT ]; then
     CUTJ=$((NEXT + RANDOM % (LASTACK - NEXT + 1))); CUTARGS="--cut-mark ack_$CUTJ"; UPTO=$CUTJ
  else CUTARGS="--cut all"; UPTO=$LASTACK; fi
  rm -f run/var-$C.img; cp -c $BASE run/var-$C.img 2>/dev/null || cp $BASE run/var-$C.img
  R=$(python3 -I replay.py run/log-$C.img run/var-$C.img $CUTARGS --survive $SURV --seed $SEED --torn)
  B=$(./boot_variant.sh run/var-$C.img 2>&1 | grep -E "fsck_exit|s3 up|NOT UP|MOUNT_FAILED" | tr '\n' ' ')
  # the ledger: everything up to UPTO must exist
  awk -v u=$UPTO '$1=="ACK" && $2<=u' $L > run/ledger-$C.txt
  V1=$(python3 -I verify.py run/ledger-$C.txt -1 3911 2>&1 | tail -4 | tr '\n' ' ')
  echo "cycle $C secs=$SECS acked_to=$LASTACK cut=[$CUTARGS] survive=$SURV seed=$SEED | $B| $V1"
  case "$V1" in *"lost=0 corrupt=0"*) ;; *) echo "FAILURE in $C: artifacts kept: run/log-$C.img run/var-$C.img run/ledger-$C.txt"; exit 2;; esac
  cp run/ledger-$C.txt $L
  NEXT=$((UPTO + 1)); cp -c run/base-current.img run/base-$C.img 2>/dev/null || cp run/base-current.img run/base-$C.img; BASE=run/base-$C.img
  # drop old artifacts, keep the last cycle
  [ $c -gt 2 ] && rm -f run/log-$TAG-c$((c-2)).img run/var-$TAG-c$((c-2)).img
done
echo "all $CYCLES cycles passed"
