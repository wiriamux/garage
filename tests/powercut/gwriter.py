import hashlib, subprocess, sys, time, os
sys.path.insert(0, "/home/gv")
import s3
start = int(sys.argv[1]); secs = float(sys.argv[2])
def content(i):
    size = [3000, 40000, 200000, 1800000][i % 4]
    out = bytearray(); c = 0
    while len(out) < size:
        out += hashlib.sha256(b"%d:%d" % (i, c)).digest(); c += 1
    return bytes(out[:size])
t0 = time.time(); i = start
while time.time() - t0 < secs:
    d = content(i)
    st, _ = s3.req("PUT", 3900, "/bucket1/obj%06d" % i, d, timeout=60)
    if st == 200:
        subprocess.run(["sudo", "dmsetup", "message", "logw", "0", "mark", "ack_%d" % i], check=False)
        print("ACK", i, len(d), hashlib.sha256(d).hexdigest(), flush=True)
        i += 1
    else:
        print("FAIL", i, st, flush=True); time.sleep(0.2)
