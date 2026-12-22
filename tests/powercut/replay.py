#!/usr/bin/env python3 -I
"""Replay a dm-log-writes log onto a disk image, as a power cut would leave it.

usage: replay.py LOG OUT --cut N [--seed S] [--torn]
  LOG   the log device (raw file)       OUT  the disk image to write (raw file, zero filled to size)
  --cut N      the cut falls after log entry N (entries counted from 0); "all" replays everything
  --seed S     choose which writes since the last flush survive (default: none survive beyond it)
  --survive P  probability (0..1) that each unflushed write survives (default 0.5)
  --torn       a surviving unflushed write may be cut short at a sector boundary
Everything before the last flush (or FUA write) at or before the cut is kept; between that flush and the cut,
each write survives by chance. Prints the entry counts used.
"""
import argparse, os, random, struct, sys

MAGIC = 0x6A736677736872
FLUSH, FUA, DISCARD, MARK = 1, 2, 4, 8

def entries(f):
    f.seek(0)
    sb = f.read(512)
    magic, version, nr, sectorsize = struct.unpack_from("<QQQI", sb, 0)
    nr = 1 << 60  # the count in the superblock is only updated now and then
    if magic != MAGIC:
        sys.exit("not a dm-log-writes log (magic %x)" % magic)
    pos = sectorsize
    out = []
    zeros = 0
    while True:
        f.seek(pos)
        hdr = f.read(32)
        if len(hdr) < 32:
            break
        sector, nsec, flags, dlen = struct.unpack("<QQQQ", hdr)
        if nsec == 0 and flags == 0 and dlen == 0 and sector == 0:
            zeros += 1
            if zeros >= 64:
                break
            pos += sectorsize
            continue
        zeros = 0
        if len(out) >= nr:
            break
        data_pos = pos + sectorsize
        if flags & MARK:
            nbytes = 0   # the name of the mark sits in the entry's own sector
        elif flags & DISCARD:
            nbytes = 0
        else:
            nbytes = nsec * sectorsize
        # data takes whole sectors after the entry's sector
        dsecs = (nbytes + sectorsize - 1) // sectorsize
        name = None
        if flags & MARK:
            f.seek(pos + 32)
            name = f.read(dlen).decode(errors="replace")
        out.append((sector, nsec, flags, nbytes, data_pos, name))
        pos = data_pos + dsecs * sectorsize
    return sectorsize, out

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("log"); ap.add_argument("out", nargs="?")
    ap.add_argument("--cut", default="all")
    ap.add_argument("--cut-mark", default=None, help="cut right after the mark with this name")
    ap.add_argument("--list-marks", action="store_true")
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--survive", type=float, default=0.5)
    ap.add_argument("--torn", action="store_true")
    a = ap.parse_args()
    rnd = random.Random(a.seed)
    with open(a.log, "rb") as lf, open(a.out or os.devnull, "r+b") as of:
        ss, ents = entries(lf)
        if a.list_marks:
            for i, e in enumerate(ents):
                if e[5] is not None:
                    print(i, e[5])
            return
        if a.cut_mark is not None:
            idx = [i for i, e in enumerate(ents) if e[5] == a.cut_mark]
            if not idx:
                sys.exit("no such mark")
            cut = idx[0] + 1
        else:
            cut = len(ents) if a.cut == "all" else min(int(a.cut) + 1, len(ents))
        # the last barrier at or before the cut: a flush entry, or a write with FUA
        barrier = 0
        for i in range(cut):
            # a flush entry makes everything BEFORE it durable; a FUA write is durable itself
            if ents[i][2] & FUA:
                barrier = i + 1
            elif ents[i][2] & FLUSH:
                barrier = i
        kept = lost = 0
        for i in range(cut):
            sector, nsec, flags, dlen, dpos, _name = ents[i]
            if flags & MARK:
                continue
            if flags & DISCARD:
                if i < barrier or rnd.random() <= a.survive:
                    off, left = sector * ss, nsec * ss
                    of.seek(0, 2)
                    size = of.tell()
                    left = max(0, min(left, size - off))
                    of.seek(off)
                    while left > 0:
                        n = min(left, 1 << 20)
                        of.write(bytes(n))
                        left -= n
                continue
            if dlen == 0:
                continue
            if i >= barrier:
                if rnd.random() > a.survive:
                    lost += 1
                    continue
                if a.torn and dlen > ss and rnd.random() < 0.5:
                    dlen = rnd.randint(1, dlen // ss - 1) * ss
            lf.seek(dpos)
            of.seek(sector * ss)
            of.write(lf.read(dlen))
            kept += 1
        print("entries=%d cut=%d barrier=%d written=%d unflushed_dropped=%d" % (len(ents), cut, barrier, kept, lost))

main()
