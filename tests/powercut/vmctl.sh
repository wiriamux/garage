#!/bin/bash
# usage: vmctl.sh create N | boot N | kill N | ssh N cmd... | scp N src dst
V=${VMDIR:-$(cd "$(dirname "$0")" && pwd)}
cd $V
cmd=$1; n=$2; shift 2
case $cmd in
create)
  mkdir -p run
  qemu-img create -q -f qcow2 -b $V/img/debian-12-genericcloud-arm64.qcow2 -F qcow2 run/n$n.qcow2 6G
  cp /opt/homebrew/share/qemu/edk2-aarch64-vars.fd run/vars$n.fd
  qemu-img create -q -f raw run/data$n.img 3G
  qemu-img create -q -f raw run/log$n.img 6G
  mkdir -p seed$n
  printf 'instance-id: gvm-%s\nlocal-hostname: gvm%s\n' $n $n > seed$n/meta-data
  sed "s/^/ /;s/^ //" seed/user-data > seed$n/user-data
  rm -f seed$n.iso; hdiutil makehybrid -quiet -iso -joliet -default-volume-name cidata -o seed$n.iso seed$n ;;
boot)
  rm -f run/n$n.mon
  nohup qemu-system-aarch64 -machine virt -accel hvf -cpu host -smp 2 -m 1024 \
   -drive if=pflash,format=raw,readonly=on,file=/opt/homebrew/share/qemu/edk2-aarch64-code.fd \
   -drive if=pflash,format=raw,file=run/vars$n.fd \
   -drive file=run/n$n.qcow2,if=virtio,format=qcow2 \
   -drive file=run/data$n.img,if=virtio,format=raw,cache=writeback \
   -drive file=run/log$n.img,if=virtio,format=raw,cache=writeback \
   -drive file=seed$n.iso,if=virtio,media=cdrom,format=raw,readonly=on \
   -netdev user,id=n0,hostfwd=tcp:127.0.0.1:$((2200+n))-:22,hostfwd=tcp:127.0.0.1:$((3900+n))-:3901,hostfwd=tcp:127.0.0.1:$((3910+n))-:3900,hostfwd=tcp:127.0.0.1:$((3920+n))-:3903 \
   -device virtio-net-pci,netdev=n0 -display none -serial file:run/n$n.console -monitor unix:run/n$n.mon,server,nowait -pidfile run/n$n.pid > run/n$n.out 2>&1 &
  ;;
kill) kill -9 $(cat run/n$n.pid) ;;
ssh) exec ssh -i id_vm -p $((2200+n)) -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=5 gv@127.0.0.1 "$@" ;;
scp) exec scp -i id_vm -P $((2200+n)) -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR "$@" ;;
esac
