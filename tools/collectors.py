"""Deterministic, encoding-preserving deltas to the upstream endpoint collectors."""

from pathlib import Path


def adapt(path: Path, data: bytes) -> bytes:
    if path.name not in (
        "collect-password-audit.ps1",
        "collect-password-audit-xp.vbs",
        "usb-storage.ps1",
        "usb-storage.vbs",
        "install-task.ps1",
        "usb_storage_rules.xml",
    ):
        return data
    encoding = (
        "utf-16"
        if data.startswith(b"\xff\xfe")
        else "utf-8-sig"
        if data.startswith(b"\xef\xbb\xbf")
        else "utf-8"
    )
    text = data.decode(encoding)
    crlf = "\r\n" in text
    text = text.replace("\r\n", "\n")

    def sub(before, after):
        nonlocal text
        if text.count(before) != 1:
            raise ValueError("upstream changed " + path.name + " " + before[:50])
        text = text.replace(before, after)

    if path.name == "install-task.ps1":
        sub("-ExecutionPolicy Bypass", "-ExecutionPolicy RemoteSigned")
    elif path.name == "collect-password-audit.ps1":
        sub("    $row.enabled =", "    $row.locked = ($User.Flags -band 16) -ne 0\n    $row.enabled =")
    elif path.name == "collect-password-audit-xp.vbs":
        sub(
            '  If fOk Then text = text & ",""never_expires""',
            '  If fOk Then text = text & ",""locked"":" & Bool((CLng(localFlags) And 16) <> 0)\n  If fOk Then text = text & ",""never_expires""',
        )
        sub("Dim threshold, runId, observed,", "Dim policyFields, threshold, runId, observed,")
        sub(
            "enumerationComplete = True\nOn Error Resume Next",
            "policyFields = LocalPolicyJson()\nenumerationComplete = True\nOn Error Resume Next",
        )
        sub(
            '''  ' Локальную максимальную длительность в XP-адаптере не определяем.
  ' Не подменяем неизвестное значение нулём или признаком бессрочности.
  Header = Header & ",""policy_read_status"":""not_collected"""''',
            "  Header = Header & policyFields",
        )
        sub(
            "Function Header(kind)",
            r'''Function LocalPolicyJson()
  Dim helper, task, re, value, parts, n, result
  LocalPolicyJson = ",""policy_read_status"":""not_collected"""
  helper = rootDir & "\SOC-ReadPolicy.exe"
  If Not fs.FileExists(helper) Then Exit Function
  LocalPolicyJson = ",""policy_read_status"":""error"""
  On Error Resume Next
  Set task = sh.Exec(Chr(34) & helper & Chr(34))
  If Err.Number <> 0 Then Err.Clear : Exit Function
  For n = 1 To 100
    If task.Status <> 0 Then Exit For
    WScript.Sleep 50
  Next
  If task.Status = 0 Then task.Terminate : Exit Function
  If task.ExitCode <> 0 Then Exit Function
  value = Trim(task.StdOut.ReadLine())
  If Err.Number <> 0 Then Err.Clear : Exit Function
  On Error GoTo 0
  Set re = New RegExp
  re.Pattern = "^1 [0-9]{1,10} [0-9]{1,10} [0-9]{1,5} [0-9]{1,5}$"
  If Not re.Test(value) Then Exit Function
  parts = Split(value, " ")
  If CDbl(parts(1)) > CDbl("4294967295") Or CDbl(parts(2)) > CDbl("4294967295") Then Exit Function
  result = ",""policy_read_status"":""ok"",""policy_max_age_unlimited"":" & Bool(parts(1) = "4294967295")
  If parts(1) <> "4294967295" Then result = result & ",""policy_max_age_seconds"":" & parts(1)
  result = result & ",""policy_min_age_seconds"":" & parts(2)
  result = result & ",""policy_min_length"":" & parts(3)
  LocalPolicyJson = result & ",""policy_history_length"":" & parts(4)
End Function

Function Header(kind)''',
        )
    elif path.name == "usb-storage.ps1":
        sub(
            "            if (-not $previous.ContainsKey($id)) { Write-Observation 'connected' $current[$id] }",
            """            if (-not $previous.ContainsKey($id)) {
                # Storage providers enumerate startup devices asynchronously.
                if ($observed -lt $initialUntil) { Write-Observation $action $current[$id] 'initial_enumeration' }
                else { Write-Observation 'connected' $current[$id] }
            }
            elseif (($previous[$id].Drives -join ',') -ne ($current[$id].Drives -join ',') -or
                    $previous[$id].Serial -ne $current[$id].Serial) {
                Write-Observation 'metadata' $current[$id]
            }""",
        )
        sub(
            "        if ($Device.Model)",
            """        if ($Device.Serial) { $entry.serial = $Device.Serial }
        if ($Device.Drives) { $entry.drives = @($Device.Drives) }
        if ($Device.Model)""",
        )
        sub("PNPDeviceID, Model -ErrorAction", "PNPDeviceID, Model, SerialNumber -ErrorAction")
        sub(
            "        $snapshot.Add($id, [pscustomobject]@{ Id = $id; Model = $drive.Model })",
            r"""        $letters = @()
        try {
            $letters = @(Get-Partition -DiskNumber $number -ErrorAction Stop | ForEach-Object {
                if ([string]$_.DriveLetter -match '^[a-zA-Z]$') { ([string]$_.DriveLetter).ToUpperInvariant() + ':' }
            })
        } catch {
            # Missing mount details do not establish a disconnection.
            $letters = @()
        }
        if ((Get-UsbDiskPaths)[$number] -ne $before[$number]) { throw 'USB disk changed during partition query.' }
        $snapshot.Add($id, [pscustomobject]@{ Id = $id; Model = $drive.Model
            Serial = ([string]$drive.SerialNumber).Trim(); Drives = $letters })""",
        )
    elif path.name == "usb-storage.vbs":
        sub("SELECT PNPDeviceID, InterfaceType, Model FROM Win32_DiskDrive", "SELECT * FROM Win32_DiskDrive")
        sub(
            "devices.Add id, model", "devices.Add id, Array(model, ReadSerial(disk), ReadDrives(service, disk))"
        )
        sub(
            "Function TextValue(ByVal value)",
            r"""Function ReadDrives(ByVal service, ByVal disk)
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

Function TextValue(ByVal value)""",
        )
        sub(
            '                    WriteEvent stamp, "connected", deviceId, current(deviceId), ""',
            '''                    ' WMI may expose a previously inserted disk after the first successful query.
                    If utcNow < initialUntil Then
                        WriteEvent stamp, action, deviceId, current(deviceId), "initial_enumeration"
                    Else
                        WriteEvent stamp, "connected", deviceId, current(deviceId), ""
                    End If
                ElseIf Join(current(deviceId), vbTab) <> Join(previous(deviceId), vbTab) Then
                    WriteEvent stamp, "metadata", deviceId, current(deviceId), ""''',
        )
        sub(
            "Function TextValue(ByVal value)",
            """Function ReadSerial(ByVal disk)
    On Error Resume Next
    ReadSerial = ""
    ReadSerial = TextValue(disk.SerialNumber)
    Err.Clear
    On Error GoTo 0
End Function

Function TextValue(ByVal value)""",
        )
        sub(
            '    If model <> "" Then line = line & ",""model"":" & JsonString(model)',
            """    If IsArray(model) Then
        If model(0) <> "" Then line = line & ",""model"":" & JsonString(model(0))
        If model(1) <> "" Then line = line & ",""serial"":" & JsonString(model(1))
        If model(2) <> "" Or kind = "metadata" Then line = line & ",""drives"":[" & model(2) & "]"
    End If""",
        )
    if path.name == "usb-storage.ps1":
        sub("$lastGood = $null", "$lastGood = $null\n$heartbeat = $null")
        sub(
            "        Write-Observation 'collector_ready' $null $status",
            "        Write-Observation 'collector_ready' $null $status\n        $heartbeat = $observed\n        if ($null -eq $previous) { $initialUntil = $observed.AddSeconds(120) }\n        elseif ($initialUntil -lt $observed.AddSeconds(30)) { $initialUntil = $observed.AddSeconds(30) }",
        )
        sub(
            "    $previous = $current",
            """    if (($observed - $heartbeat).TotalSeconds -ge 300) {
        Write-Observation 'collector_heartbeat' $null 'observing'
        $heartbeat = $observed
    }
    $previous = $current""",
        )
        sub(
            "($observed - $lastGood).TotalSeconds -gt 30",
            "([Math]::Abs(($observed - $lastGood).TotalSeconds) -gt 30)",
        )
    elif path.name == "usb-storage.vbs":
        sub("Dim previous, current", "Dim heartbeat, initialUntil, previous, current")
        sub(
            '            action = "present_on_start"',
            '            heartbeat = utcNow\n            If previous Is Nothing Then\n                initialUntil = DateAdd("s", 120, utcNow)\n            ElseIf initialUntil < DateAdd("s", 30, utcNow) Then\n                initialUntil = DateAdd("s", 30, utcNow)\n            End If\n            action = "present_on_start"',
        )
        sub(
            "        Set previous = current",
            """        If DateDiff("s", heartbeat, utcNow) >= 300 Then
            WriteEvent stamp, "collector_heartbeat", "", "", "observing"
            heartbeat = utcNow
        End If
        Set previous = current""",
        )
    elif path.name == "usb_storage_rules.xml":
        sub(
            "present_after_gap|collector_ready)",
            "present_after_gap|collector_ready|collector_heartbeat|metadata)",
        )
    if crlf:
        text = text.replace("\n", "\r\n")
    return text.encode(encoding)


if __name__ == "__main__":
    for path in (Path(__file__).resolve().parents[1] / "agents/windows").rglob("*"):
        if path.is_file() and path.name in (
            "collect-password-audit.ps1",
            "collect-password-audit-xp.vbs",
            "usb-storage.ps1",
            "usb-storage.vbs",
            "install-task.ps1",
            "usb_storage_rules.xml",
        ):
            path.write_bytes(adapt(path, path.read_bytes()))
