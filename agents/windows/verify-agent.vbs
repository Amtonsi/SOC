Option Explicit
' Only used after a new installation, never for an existing agent.
Dim fso, wmi, svc, i, path, retried, ready
Set fso = CreateObject("Scripting.FileSystemObject")
If WScript.Arguments.Count <> 1 Then WScript.Quit 38
If LCase(WScript.Arguments(0)) = "/usb-log" Then
    PrepareUsbLogs
    WScript.Quit 0
End If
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
    WScript.Echo "Connection or USB log reader not confirmed in 130 seconds. Check the agent log and the manager."
    WScript.Quit 37
End If
If fso.FileExists(path & "\authd.pass") Then fso.DeleteFile path & "\authd.pass", False
WScript.Echo "Wazuh connected. The temporary registration secret has been retired on the agent."
WScript.Quit 0

Function Connected(file)
    Dim h, line, connectedNow, observing
    On Error Resume Next
    Connected = False
    connectedNow = False
    observing = False
    If Not fso.FileExists(file) Then Exit Function
    Set h = fso.OpenTextFile(file, 1, False)
    If Err.Number <> 0 Then Exit Function
    Do Until h.AtEndOfStream Or Err.Number <> 0
        line = h.ReadLine()
        If InStr(line, "(4102): Connected to the server") > 0 Then connectedNow = True
        If InStr(line, "(4101):") > 0 Then connectedNow = False
        If InStr(line, "(1950): Analyzing file:") > 0 And InStr(LCase(line), "\siem-audit\usb\logs\usb-storage-") > 0 Then observing = True
    Loop
    If Err.Number = 0 Then Connected = connectedNow And observing
    h.Close
    On Error GoTo 0
End Function

' Pre-open only empty files for the daily collector. Include the next UTC day in case
' the first enrollment crosses midnight. Do not synthesize device or readiness events.
Sub PrepareUsbLogs()
    Dim folder, clock, utcDate, offset, current, stamp, file, handle
    folder = "C:\SIEM-Audit\USB\logs"
    If Not fso.FolderExists(folder) Then WScript.Quit 39
    If (fso.GetFolder(folder).Attributes And 1024) <> 0 Then WScript.Quit 39
    Set clock = CreateObject("WbemScripting.SWbemDateTime")
    clock.SetVarDate Now(), True
    utcDate = clock.GetVarDate(False)
    For offset = 0 To 1
        current = DateAdd("d", offset, utcDate)
        stamp = Year(current) & "-" & Right("0" & Month(current), 2) & "-" & Right("0" & DatePart("d", current), 2)
        file = fso.BuildPath(folder, "usb-storage-" & stamp & ".jsonl")
        If Not fso.FileExists(file) Then
            Set handle = fso.CreateTextFile(file, False, False)
            handle.Close
        End If
    Next
End Sub
