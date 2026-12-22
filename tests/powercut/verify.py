import hashlib, sys, os
sys.path.insert(0, ".")
import s3
ledger, upto = sys.argv[1], int(sys.argv[2])   # check entries 0..upto (inclusive); upto -1 = all
port = int(sys.argv[3]) if len(sys.argv) > 3 else 3911
n = ok = lost = bad = 0
for line in open(ledger):
    p = line.split()
    if not p or p[0] != "ACK": continue
    i, size, sha = int(p[1]), int(p[2]), p[3]
    if upto >= 0 and i > upto: continue
    n += 1
    st, body = s3.req("GET", port, "/bucket1/obj%06d" % i, timeout=60)
    if st == 200 and hashlib.sha256(body).hexdigest() == sha: ok += 1
    elif st == 200: bad += 1; print("CORRUPT", i, len(body), size)
    else: lost += 1; print("LOST", i, st)
print("checked=%d ok=%d lost=%d corrupt=%d" % (n, ok, lost, bad))
