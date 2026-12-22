import hashlib, hmac, datetime, urllib.request, urllib.error, sys, os, json
KEY=os.environ.get("S3KEY"); SEC=os.environ.get("S3SEC"); REGION="garage"
def _sign(k,m): return hmac.new(k,m.encode(),hashlib.sha256).digest()
def req(method, port, path, body=b"", timeout=30):
    host="127.0.0.1:%d"%port
    now=datetime.datetime.now(datetime.timezone.utc); amz=now.strftime("%Y%m%dT%H%M%SZ"); day=now.strftime("%Y%m%d")
    ph=hashlib.sha256(body).hexdigest()
    hdrs={"host":host,"x-amz-content-sha256":ph,"x-amz-date":amz}
    sh=";".join(sorted(hdrs)); ch="".join("%s:%s\n"%(k,hdrs[k]) for k in sorted(hdrs))
    cr="\n".join([method,path,"",ch,sh,ph])
    scope="%s/%s/s3/aws4_request"%(day,REGION)
    sts="\n".join(["AWS4-HMAC-SHA256",amz,scope,hashlib.sha256(cr.encode()).hexdigest()])
    k=_sign(_sign(_sign(_sign(("AWS4"+SEC).encode(),day),REGION),"s3"),"aws4_request")
    sig=hmac.new(k,sts.encode(),hashlib.sha256).hexdigest()
    h={"x-amz-content-sha256":ph,"x-amz-date":amz,"Authorization":"AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s"%(KEY,scope,sh,sig)}
    r=urllib.request.Request("http://"+host+path,data=body if method in("PUT","POST") else None,method=method,headers=h)
    try:
        with urllib.request.urlopen(r,timeout=timeout) as resp: return resp.status, resp.read()
    except urllib.error.HTTPError as e: return e.code, e.read()
    except Exception as e: return 0, str(e).encode()
