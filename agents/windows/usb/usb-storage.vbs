Option Explicit

Const PollMilliseconds = 5000
Const GapSeconds = 30

Dim fso, logFolder, utcClock, onceOnly
Set fso = CreateObject("Scripting.FileSystemObject")
Set utcClock = CreateObject("WbemScripting.SWbemDateTime")
logFolder = fso.BuildPath(fso.GetParentFolderName(WScript.ScriptFullName), "logs")
onceOnly = False
If WScript.Arguments.Count > 0 Then
    If WScript.Arguments.Count <> 1 Or LCase(WScript.Arguments(0)) <> "/once" Then
        WScript.Echo "Usage: cscript //nologo usb-storage.vbs [/once]"
        WScript.Quit 2
    End If
    onceOnly = True
End If
If Not fso.FolderExists(logFolder) Then fso.CreateFolder logFolder

Dim heartbeat, initialUntil, previous, current, deviceId, inGap, utcNow, lastSample, stamp, elapsed, action
Set previous = Nothing
inGap = False
Do
    Set current = TrySnapshot()
    utcClock.SetVarDate Now(), True
    utcNow = utcClock.GetVarDate(False)
    stamp = IsoUtc(utcNow)
    If Not IsEmpty(lastSample) And Not inGap Then
        elapsed = DateDiff("s", lastSample, utcNow)
        If elapsed > GapSeconds Or elapsed < 0 Then
            WriteEvent stamp, "collector_gap", "", "", "sampling_interval"
            inGap = True
        End If
    End If
    lastSample = utcNow

    If current Is Nothing Then
        If Not inGap Then WriteEvent stamp, "collector_gap", "", "", "disk_query"
        inGap = True
        If onceOnly Then WScript.Quit 1
    Else
        If previous Is Nothing Or inGap Then
            WriteEvent stamp, "collector_ready", "", "", ""
            heartbeat = utcNow
            If previous Is Nothing Then
                initialUntil = DateAdd("s", 120, utcNow)
            ElseIf initialUntil < DateAdd("s", 30, utcNow) Then
                initialUntil = DateAdd("s", 30, utcNow)
            End If
            action = "present_on_start"
            If inGap Then action = "present_after_gap"
            For Each deviceId In current.Keys
                WriteEvent stamp, action, deviceId, current(deviceId), ""
            Next
        Else
            For Each deviceId In current.Keys
                If Not previous.Exists(deviceId) Then
                    ' WMI may expose a previously inserted disk after the first successful query.
                    If utcNow < initialUntil Then
                        WriteEvent stamp, action, deviceId, current(deviceId), "initial_enumeration"
                    Else
                        WriteEvent stamp, "connected", deviceId, current(deviceId), ""
                    End If
                ElseIf Join(current(deviceId), vbTab) <> Join(previous(deviceId), vbTab) Then
                    WriteEvent stamp, "metadata", deviceId, current(deviceId), ""
                End If
            Next
            For Each deviceId In previous.Keys
                If Not current.Exists(deviceId) Then
                    WriteEvent stamp, "disconnected", deviceId, previous(deviceId), ""
                End If
            Next
        End If
        If DateDiff("s", heartbeat, utcNow) >= 300 Then
            WriteEvent stamp, "collector_heartbeat", "", "", "observing"
            heartbeat = utcNow
        End If
        Set previous = current
        inGap = False
        If onceOnly Then WScript.Quit 0
    End If
    WScript.Sleep PollMilliseconds
Loop

Function TrySnapshot()
    ' Catch errors from the whole enumeration, discarding even a partially read set.
    On Error Resume Next
    Set TrySnapshot = Nothing
    Set TrySnapshot = ReadDevices()
    On Error GoTo 0
End Function

Function ReadDevices()
    Dim devices, service, rows, disk, id, bus, model, diskCount
    Set devices = CreateObject("Scripting.Dictionary")
    devices.CompareMode = vbTextCompare
    Set service = GetObject("winmgmts:{impersonationLevel=impersonate}!\\.\root\cimv2")
    Set rows = service.ExecQuery("SELECT * FROM Win32_DiskDrive", "WQL", 48)
    diskCount = 0
    For Each disk In rows
        diskCount = diskCount + 1
        id = TextValue(disk.PNPDeviceID)
        bus = UCase(TextValue(disk.InterfaceType))
        If bus = "USB" Or UCase(Left(id, 8)) = "USBSTOR\" Then
            If id = "" Then Err.Raise vbObjectError + 1, "ReadDevices", "Missing USB disk ID"
            model = TextValue(disk.Model)
            devices.Add id, Array(model, ReadSerial(disk), ReadDrives(service, disk))
        ElseIf bus = "" Then
            Err.Raise vbObjectError + 2, "ReadDevices", "Unknown disk interface"
        End If
    Next
    ' These workstations boot from disk. An empty provider response is not a safe delta.
    If diskCount = 0 Then Err.Raise vbObjectError + 3, "ReadDevices", "No physical disks returned"
    Set ReadDevices = devices
End Function

Function ReadDrives(ByVal service, ByVal disk)
    Dim partitions, volumes, part, volume, value, result
    ReadDrives = ""
    result = ""
    On Error Resume Next
    Set partitions = service.ExecQuery("ASSOCIATORS OF {" & disk.Path_.RelPath & "} WHERE AssocClass=Win32_DiskDriveToDiskPartition")
    For Each part In partitions
        Set volumes = service.ExecQuery("ASSOCIATORS OF {" & part.Path_.RelPath & "} WHERE AssocClass=Win32_LogicalDiskToPartition")
        For Each volume In volumes
            value = UCase(TextValue(volume.DeviceID))
            If Len(value) = 2 And Right(value,1) = ":" Then
                If Len(result) > 0 Then result = result & ","
                result = result & JsonString(value)
            End If
        Next
    Next
    If Err.Number = 0 Then ReadDrives = result
    Err.Clear
    On Error GoTo 0
End Function

Function ReadSerial(ByVal disk)
    On Error Resume Next
    ReadSerial = ""
    ReadSerial = TextValue(disk.SerialNumber)
    Err.Clear
    On Error GoTo 0
End Function

Function TextValue(ByVal value)
    TextValue = ""
    If Not IsNull(value) Then TextValue = Trim(CStr(value))
End Function

Function IsoUtc(ByVal value)
    IsoUtc = Year(value) & "-" & Padded(Month(value)) & "-" & Padded(Day(value)) & _
        "T" & Padded(Hour(value)) & ":" & Padded(Minute(value)) & ":" & Padded(Second(value)) & "Z"
End Function

Function Padded(ByVal number)
    Padded = Right("0" & CStr(number), 2)
End Function

Function JsonString(ByVal value)
    Dim result, pos, ch, code
    result = Chr(34)
    For pos = 1 To Len(value)
        ch = Mid(value, pos, 1)
        code = AscW(ch)
        If code = 34 Or code = 92 Then
            result = result & "\" & ch
        ElseIf code >= 32 And code <= 126 Then
            result = result & ch
        Else
            result = result & "\u" & Right("0000" & Hex(code), 4)
        End If
    Next
    JsonString = result & Chr(34)
End Function

Sub WriteEvent(ByVal observed, ByVal kind, ByVal id, ByVal model, ByVal reason)
    Dim line, path, stream
    line = "{""usb_storage"":{""source"":""usb_storage_v1"",""action"":" & JsonString(kind) & _
        ",""observed_at"":" & JsonString(observed)
    If id <> "" Then line = line & ",""device_id"":" & JsonString(id)
    If IsArray(model) Then
        If model(0) <> "" Then line = line & ",""model"":" & JsonString(model(0))
        If model(1) <> "" Then line = line & ",""serial"":" & JsonString(model(1))
        If model(2) <> "" Or kind = "metadata" Then line = line & ",""drives"":[" & model(2) & "]"
    End If
    If reason <> "" Then line = line & ",""reason"":" & JsonString(reason)
    path = fso.BuildPath(logFolder, "usb-storage-" & Left(observed, 10) & ".jsonl")
    Set stream = fso.OpenTextFile(path, 8, True, 0)
    stream.WriteLine line & "}}"
    stream.Close
End Sub
