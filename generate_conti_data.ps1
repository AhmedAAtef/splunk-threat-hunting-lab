$outputFile = "C:\Users\a.atef\.gemini\antigravity\scratch\splunk-lab\splunk_apps\lab_config\data\conti_telemetry.json"
$startDate = (Get-Date).AddDays(-2)

function Get-IsoTime {
    param([datetime]$dt)
    return $dt.ToString("yyyy-MM-ddTHH:mm:ss.fffZ")
}

$events = @()
$attackStart = $startDate.AddHours(5)

# 1. Exploitation & CVEs (IIS Log)
$events += @{
    "time" = (Get-IsoTime $attackStart)
    "sourcetype" = "iis"
    "source" = "C:\inetpub\logs\LogFiles\W3SVC1\u_ex210809.log"
    "c-ip" = "198.51.100.12"
    "cs-method" = "GET"
    "cs-uri-stem" = "/autodiscover/autodiscover.json"
    "cs-uri-query" = "@foo.com/owa/&Email=autodiscover/autodiscover.json%3F@foo.com"
    "cs-user-agent" = "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"
    "sc-status" = 200
    "cs-host" = "exchange.usabank.local"
}
# IPS log indicating the CVEs
$events += @{
    "time" = (Get-IsoTime $attackStart)
    "sourcetype" = "suricata"
    "source" = "/var/log/suricata/eve.json"
    "event_type" = "alert"
    "src_ip" = "198.51.100.12"
    "dest_ip" = "192.168.1.50"
    "alert" = @{
        "signature" = "ET EXPLOIT Microsoft Exchange ProxyShell Possible RCE"
        "category" = "Attempted Administrator Privilege Gain"
        "severity" = 1
        "cve" = @("CVE-2021-31207", "CVE-2021-34473", "CVE-2021-34523")
    }
}

# 2. Web Shell Deployed (Sysmon Event 11)
$shellPath = "C:\inetpub\wwwroot\aspnet_client\shell.aspx"
$events += @{
    "time" = (Get-IsoTime $attackStart.AddMinutes(2))
    "sourcetype" = "XmlWinEventLog:Sysmon"
    "source" = "WinEventLog:Sysmon"
    "EventCode" = 11
    "TargetFilename" = $shellPath
    "Image" = "C:\Windows\System32\inetsrv\w3wp.exe"
    "Computer" = "EXCH-01"
}

# 3. Command Line executing the Web Shell (Sysmon Event 1)
$webShellCmd = "cmd.exe /c `"whoami`""
$events += @{
    "time" = (Get-IsoTime $attackStart.AddMinutes(3))
    "sourcetype" = "XmlWinEventLog:Sysmon"
    "source" = "WinEventLog:Sysmon"
    "EventCode" = 1
    "ParentImage" = "C:\Windows\System32\inetsrv\w3wp.exe"
    "Image" = "C:\Windows\System32\cmd.exe"
    "CommandLine" = $webShellCmd
    "User" = "NT AUTHORITY\SYSTEM"
    "Computer" = "EXCH-01"
}

# 4. Command to add new user
$events += @{
    "time" = (Get-IsoTime $attackStart.AddMinutes(15))
    "sourcetype" = "XmlWinEventLog:Sysmon"
    "source" = "WinEventLog:Sysmon"
    "EventCode" = 1
    "ParentImage" = "C:\Windows\System32\cmd.exe"
    "Image" = "C:\Windows\System32\net.exe"
    "CommandLine" = "net user backupadmin Password123 /add"
    "User" = "NT AUTHORITY\SYSTEM"
    "Computer" = "EXCH-01"
}

# 5. Process for getting system hashes (ntdsutil.exe)
$events += @{
    "time" = (Get-IsoTime $attackStart.AddMinutes(20))
    "sourcetype" = "XmlWinEventLog:Sysmon"
    "source" = "WinEventLog:Sysmon"
    "EventCode" = 1
    "ParentImage" = "C:\Windows\System32\cmd.exe"
    "Image" = "C:\Windows\System32\ntdsutil.exe"
    "CommandLine" = "ntdsutil.exe `"ac i ntds`" `"ifm`" `"create full c:\temp`" q q"
    "User" = "NT AUTHORITY\SYSTEM"
    "Computer" = "EXCH-01"
}

# 6. Ransomware Location & File Creation (Event 11)
$events += @{
    "time" = (Get-IsoTime $attackStart.AddMinutes(45))
    "sourcetype" = "XmlWinEventLog:Sysmon"
    "source" = "WinEventLog:Sysmon"
    "EventCode" = 11
    "TargetFilename" = "C:\Users\Administrator\Documents\conti.exe"
    "Image" = "C:\Windows\System32\cmd.exe"
    "Computer" = "EXCH-01"
}

# Ransomware Execution (Event 1)
$events += @{
    "time" = (Get-IsoTime $attackStart.AddMinutes(46))
    "sourcetype" = "XmlWinEventLog:Sysmon"
    "source" = "WinEventLog:Sysmon"
    "EventCode" = 1
    "ParentImage" = "C:\Windows\System32\cmd.exe"
    "Image" = "C:\Users\Administrator\Documents\conti.exe"
    "CommandLine" = "C:\Users\Administrator\Documents\conti.exe -m local"
    "Hashes" = "MD5=9094943fbe0cc0ee80287413d3301a21,SHA256=1234567890abcdef"
    "User" = "NT AUTHORITY\SYSTEM"
    "Computer" = "EXCH-01"
}

# 7. Process Migration (Sysmon Event 8 - CreateRemoteThread or Event 10)
$events += @{
    "time" = (Get-IsoTime $attackStart.AddMinutes(47))
    "sourcetype" = "XmlWinEventLog:Sysmon"
    "source" = "WinEventLog:Sysmon"
    "EventCode" = 8
    "SourceImage" = "C:\Users\Administrator\Documents\conti.exe"
    "TargetImage" = "C:\Windows\System32\lsass.exe"
    "Computer" = "EXCH-01"
}

# 8. File saved to multiple locations (readme.txt)
$paths = @("C:\Users\Administrator\Desktop", "C:\Users\Administrator\Documents", "C:\Windows\Temp", "C:\Program Files", "C:\inetpub\wwwroot")
foreach ($p in $paths) {
    $events += @{
        "time" = (Get-IsoTime $attackStart.AddMinutes(48))
        "sourcetype" = "XmlWinEventLog:Sysmon"
        "source" = "WinEventLog:Sysmon"
        "EventCode" = 11
        "TargetFilename" = "$p\readme.txt"
        "Image" = "C:\Windows\System32\lsass.exe"
        "Computer" = "EXCH-01"
    }
}

# Sort and output
$events = $events | Sort-Object time
$events | ForEach-Object { ConvertTo-Json -InputObject $_ -Compress -Depth 10 } | Out-File -FilePath $outputFile -Encoding utf8
