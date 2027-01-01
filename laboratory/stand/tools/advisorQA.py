from pathlib import Path
import sys,time,threading,os
lab,code=map(Path,sys.argv[1:])
sys.path.insert(0,str(code))
from server import Loopback, HOST
from engine import verified_cpu
flag=lab/'qa'/'end'
flag.parent.mkdir(exist_ok=True)
if flag.exists():
    assert flag.is_file() and flag.read_bytes()==b"done"
    flag.unlink()
with verified_cpu(lab/'media') as cpu:
    with Loopback(("127.0.0.1",8846),cpu) as server:
        server.timeout=.75
        print("Ready",HOST,os.getpid(),flush=True)
        end=time.monotonic()+4200
        while not flag.exists() and time.monotonic()<end:
            server.handle_request()
print("Closed",flush=True)
