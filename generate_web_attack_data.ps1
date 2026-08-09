$outputFile = "C:\Users\a.atef\.gemini\antigravity\scratch\splunk-lab\splunk_apps\lab_config\data\web_telemetry.json"
$startDate = (Get-Date).AddDays(-1)

function Get-IsoTime {
    param([datetime]$dt)
    return $dt.ToString("yyyy-MM-ddTHH:mm:ss.fffZ")
}

$events = @()
$attackStart = $startDate.AddHours(2)

# Apache Access Logs - Attempted Command Injection
$events += @{
    "time" = (Get-IsoTime $attackStart)
    "sourcetype" = "windows_apache_access"
    "host" = "web-srv-01"
    "clientip" = "203.0.113.55"
    "uri_path" = "/cgi-bin/hello.bat"
    "uri_query" = "?cmd=cmd.exe /c whoami"
    "status" = 500
}
$events += @{
    "time" = (Get-IsoTime $attackStart.AddSeconds(5))
    "sourcetype" = "windows_apache_access"
    "host" = "web-srv-01"
    "clientip" = "203.0.113.55"
    "uri_path" = "/cgi-bin/hello.bat"
    "uri_query" = "?cmd=powershell -EncodedCommand VABoAGkAcwAgAGkAcwAgAG4AbwB3ACAATQBpAG4AZQAhACAATQBVAEEASABBAEEASABBAEEA"
    "status" = 500
}
$events += @{
    "time" = (Get-IsoTime $attackStart.AddSeconds(10))
    "sourcetype" = "windows_apache_access"
    "host" = "web-srv-01"
    "clientip" = "203.0.113.55"
    "uri_path" = "/cgi-bin/hello.bat"
    "uri_query" = "?cmd=powershell Invoke-Expression"
    "status" = 500
}

# Apache Error Logs
$events += @{
    "time" = (Get-IsoTime $attackStart)
    "sourcetype" = "windows_apache_error"
    "host" = "web-srv-01"
    "message" = "Internal Server Error: Execution of cmd.exe failed or timed out."
}
$events += @{
    "time" = (Get-IsoTime $attackStart.AddSeconds(5))
    "sourcetype" = "windows_apache_error"
    "host" = "web-srv-01"
    "message" = "Internal Server Error: Execution of powershell failed or timed out."
}

# Sysmon Logs - httpd.exe spawns cmd.exe (Successful execution later)
$events += @{
    "time" = (Get-IsoTime $attackStart.AddMinutes(1))
    "sourcetype" = "windows_sysmon"
    "source" = "WinEventLog:Sysmon"
    "EventCode" = 1
    "ParentImage" = "C:\Apache24\bin\httpd.exe"
    "Image" = "C:\Windows\System32\cmd.exe"
    "CommandLine" = "cmd.exe /c whoami"
    "Computer" = "web-srv-01"
}

# Reconnaissance execution (whoami.exe)
$events += @{
    "time" = (Get-IsoTime $attackStart.AddMinutes(1).AddSeconds(1))
    "sourcetype" = "windows_sysmon"
    "source" = "WinEventLog:Sysmon"
    "EventCode" = 1
    "ParentImage" = "C:\Windows\System32\cmd.exe"
    "Image" = "C:\Windows\System32\whoami.exe"
    "CommandLine" = "whoami"
    "Computer" = "web-srv-01"
}

# Sysmon Logs - encoded powershell command
$events += @{
    "time" = (Get-IsoTime $attackStart.AddMinutes(2))
    "sourcetype" = "windows_sysmon"
    "source" = "WinEventLog:Sysmon"
    "EventCode" = 1
    "ParentImage" = "C:\Apache24\bin\httpd.exe"
    "Image" = "C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
    "CommandLine" = "powershell -EncodedCommand VABoAGkAcwAgAGkAcwAgAG4AbwB3ACAATQBpAG4AZQAhACAATQBVAEEASABBAEEASABBAEEA"
    "Computer" = "web-srv-01"
}

# Sort and output
$events = $events | Sort-Object time
$events | ForEach-Object { ConvertTo-Json -InputObject $_ -Compress -Depth 10 } | Out-File -FilePath $outputFile -Encoding utf8
