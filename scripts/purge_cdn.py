"""Purge after confirmed publication and check bytes, without printing content."""
from pathlib import Path
import hashlib,json,time,urllib.request,urllib.error,sys
PURGE="https://purge.jsdelivr.net/gh/bobritogusingo-del/Premium@main/Sub"
CDN="https://fastly.jsdelivr.net/gh/bobritogusingo-del/Premium@main/Sub"
RAW="https://raw.githubusercontent.com/bobritogusingo-del/Premium/main/Sub"
expected=hashlib.sha256(Path("Sub").read_bytes()).digest()
def matches(url):
    with urllib.request.urlopen(url,timeout=25) as r:
        return hashlib.sha256(r.read(16*1024*1024+1)).digest()==expected
try:
    if not matches(RAW): raise ValueError("published RAW mismatch")
    with urllib.request.urlopen(urllib.request.Request(PURGE,method="POST"),timeout=25) as r:
        reply=json.loads(r.read(1024*1024))
        status=reply.get("status")
        if status!="finished": raise ValueError("purge not confirmed")
    for i in range(5):
        if matches(CDN):
            print("CDN purge confirmed; bytes match published Sub"); sys.exit(0)
        time.sleep(8)
    print("Purge requested; CDN still differs from published Sub"); sys.exit(1)
except Exception as e:
    print("CDN verification failed separately:",type(e).__name__); sys.exit(1)
