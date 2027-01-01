"""Local QA only. Guest secret via terminal, never passed in a process argument."""
import os,sys,getpass,ctypes as C,shlex,subprocess,time
from pathlib import Path
base=Path(__file__).parent
lib=Path(r'C:\Program Files\VMware\VMware Workstation')
dll=os.add_dll_directory(str(lib))
v=C.CDLL(str(lib/'vix.dll'))
handle=C.c_int
v.VixJob_Wait.restype=C.c_uint64
v.Vix_GetErrorText.restype=C.c_char_p
v.Vix_GetErrorText.argtypes=[C.c_uint64,C.c_char_p]
def wait(j,r=0,timeout=130):
    h=handle()
    try:
        e=v.VixJob_Wait(j,3010,C.byref(h),0) if r==1 else v.VixJob_Wait(j,3018,C.byref(h),0) if r==2 else v.VixJob_Wait(j,0)
        if e:raise RuntimeError((e,v.Vix_GetErrorText(e,None).decode(errors='replace')))
        return h.value
    finally:v.Vix_ReleaseHandle(j)
def session(name):
    h=wait(v.VixHost_Connect(-1,3,None,0,None,None,0,0,None,None),1)
    print('VIX HOST OK',flush=True)
    f=base/name/'soc.vmx'
    assert f.is_file() and f.parent.parent==base
    guest=wait(v.VixVM_Open(h,str(f).encode(),None,None),1)
    print('VIX VM OK',flush=True)
    wait(v.VixVM_WaitForToolsInGuest(guest,50,None,None))
    user='labuser' if name in ('xp','w10','w7clone') else 'socqa'
    pw=getpass.getpass('Guest > ') if user=='labuser' else (base/'private'/('os-'+name)).read_text()
    wait(v.VixVM_LoginInGuest(guest,user.encode(),pw.encode(),0,None,None))
    del pw
    print('VIX Guest authorized',flush=True)
    try:
        for line in sys.argv[2:]:
            if line=='xpclock' and name in ('xp','w7clone'):
                import datetime
                local=datetime.datetime.now(datetime.timezone.utc)+datetime.timedelta(minutes=180)
                line='cmd:time '+local.strftime('%H:%M:%S')
            if line=='retire-test-key':
                assert name in ('w7clone','xp','w10')
                wait(v.VixVM_DeleteFileInGuest(guest,b'C:\\SocQA\\client.keys',None,None))
            elif line.startswith('put:'):
                src,dst=line[4:].split('|')
                wait(v.VixVM_CopyFileFromHostToGuest(guest,str(Path(src).resolve()).encode(),dst.encode(),0,0,None,None))
            elif line.startswith('get:'):
                src,dst=line[4:].split('|')
                wait(v.VixVM_CopyFileFromGuestToHost(guest,src.encode(),str(Path(dst).resolve()).encode(),0,0,None,None))
            elif line.startswith('cmd:'):
                rc=wait(v.VixVM_RunProgramInGuest(guest,b'C:\\Windows\\System32\\cmd.exe',('/d /c '+line[4:]).encode(),0,0,None,None),2)
                print('Guest process result',rc,flush=True)
                if rc!=0:sys.exit(1)
            else:raise ValueError('opcode')
            print('DONE',line[:3],flush=True)
    finally:
        wait(v.VixVM_LogoutFromGuest(guest,None,None))
        v.Vix_ReleaseHandle(guest)
        v.VixHost_Disconnect(h)
if __name__=='__main__':
    if sys.argv[1]=='probe':
        h=wait(v.VixHost_Connect(-1,3,None,0,None,None,0,0,None,None),1)
        print('VixHost_Connect:',h>0)
        v.VixHost_Disconnect(h)
    else:session(sys.argv[1])
