# hostwriter.py START SECS PORT : writes obj%06d (sizes 3000/40000/200000/1.8 MB) through S3 on PORT and prints
# "ACK i size sha" only when the node has answered 200
import hashlib, sys, time
sys.path.insert(0, ".")
import s3
start = int(sys.argv[1]); secs = float(sys.argv[2]); port = int(sys.argv[3])
def content(i):
    size = [3000, 40000, 200000, 1800000][i % 4]
    out = bytearray(); c = 0
    while len(out) < size:
        out += hashlib.sha256(b"%d:%d" % (i, c)).digest(); c += 1
    return bytes(out[:size])
t0 = time.time(); i = start
while time.time() - t0 < secs:
    d = content(i)
    st, _ = s3.req("PUT", port, "/bucket1/obj%06d" % i, d, timeout=60)
    if st == 200:
        print("ACK", i, len(d), hashlib.sha256(d).hexdigest(), flush=True); i += 1
    else:
        print("FAIL", i, st, flush=True); time.sleep(0.3)
