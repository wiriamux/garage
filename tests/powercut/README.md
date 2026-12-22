# Power-cut harness (QEMU, Linux arm64 guests)

Runs Garage with the WAL in a small Linux VM, records every write and flush of its data disk with the kernel's
`dm-log-writes`, hard-kills QEMU (a power cut for the guest), rebuilds from the log the disk a real power cut could
have left (`replay.py`: everything before the last flush is kept; each unflushed write survives by chance, torn
or not), boots the node on it and checks that every acknowledged object reads back byte-exact.

Not covered: a drive which lies about flushing, and the root disk (not logged). A test on real hardware is still
needed (`docs/CODE_INCOMPLETE.md`).

Needs: QEMU with HVF, a Debian genericcloud arm64 image, a cloud-init seed, an SSH key, and a Linux arm64
`garage` built with `--features fjall,acid-wal`. `VMDIR` is the working directory (default: this one); set
`S3KEY` and `S3SEC` to the test key of the node. See the scripts: `vmctl.sh`, `cluster_up.sh wal1`,
`powercut_loop.sh TAG CYCLES BASEIMG FIRSTNEW LEDGER`. Results so far: 5 variants of one cut and 12 random cuts
(2,131 acknowledged objects, 0 lost, 0 corrupt).

## Three nodes (`cluster_up.sh cluster`, `cluster_cut.sh TAG SECS KILL SURVIVE`)

Three VMs, replication factor 3, one zone each, erasure coding 2+1 on `bucket1`, a writer on the host through node 1.
`KILL` is `all` or the nodes to cut. Set `FRESH=0` to reuse a running cluster. Results (2026-12-22): replicated
bucket, all three cut: 206 of 206 acknowledged objects read back from every node; erasure coded, all three cut:
279 of 279 (278 shard files per node); erasure coded, node 2 only cut mid-write: 165 of 165 from every node. A
resync queue of one entry per block stays for ten minutes after writes (the garbage-collection delay) and then
drains; the nodes must be told to find each other again after a boot (`node connect`) because the script boots
them without `bootstrap_peers`.
