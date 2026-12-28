Option Explicit
' Only used after a new installation, never for an existing agent.
Dim fso, wmi, svc, i, path, retried, ready
Set fso = CreateObject("Scripting.FileSystemObject")
Set wmi = GetObject("winmgmts:{impersonationLevel=impersonate}!\\.\root\cimv2")
path = WScript.Arguments(0)
retried = False
ready = False
For i = 1 To 65
    WScript.Sleep 2000
    Set svc = wmi.Get("Win32_Service.Name='WazuhSvc'")
    If i >= 3 And svc.State = "Stopped" And Not retried Then
        ' Windows XP can report a successful start and stop during the first initialization.
        retried = True
        If svc.StartService() <> 0 Then WScript.Quit 36
    End If
    If svc.State = "Running" And fso.FileExists(path & "\client.keys") Then
        If fso.GetFile(path & "\client.keys").Size > 0 And Connected(path & "\ossec.log") Then
            ready = True
            Exit For
        End If
    End If
Next
If Not ready Then
    WScript.Echo "Connection not confirmed in 130 seconds. Check the agent log and the manager."
    WScript.Quit 37
End If
If fso.FileExists(path & "\authd.pass") Then fso.DeleteFile path & "\authd.pass", False
WScript.Echo "Wazuh connected. The temporary registration secret has been retired on the agent."
WScript.Quit 0

Function Connected(file)
    Dim h, line
    On Error Resume Next
    Connected = False
    If Not fso.FileExists(file) Then Exit Function
    Set h = fso.OpenTextFile(file, 1, False)
    If Err.Number <> 0 Then Exit Function
    Do Until h.AtEndOfStream Or Err.Number <> 0
        line = h.ReadLine()
        If InStr(line, "(4102): Connected to the server") > 0 Then Connected = True
        If InStr(line, "(4101):") > 0 Then Connected = False
    Loop
    h.Close
    On Error GoTo 0
End Function
