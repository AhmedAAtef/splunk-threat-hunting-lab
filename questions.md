# USABank Incident - Analyst Questions

Your mission is to investigate the security breach at USABank using Splunk. Analyze the provided logs (`usabank_telemetry.json`) which contain Windows Security, Sysmon, Firewall, and Application logs.

## Phase 1: Initial Access & Execution
1. **The Phish:** The attack started with a spearphishing email. Look at the Sysmon logs (`EventCode=1`). What is the exact filename of the malicious attachment that the employee downloaded and executed?
2. **The Payload Execution:** The attacker used a Living-off-the-Land binary to download the next stage payload. Still looking at Sysmon `EventCode=1`, what is the `CommandLine` used to download `update.exe`?
3. **Obfuscation Analysis:** The attacker ran a Base64 encoded PowerShell command shortly after. Find the encoded command. What is the exact name of the field containing it, and what is the decoded command?

## Phase 2: Persistence & Command and Control
4. **Persistence:** The attacker ensured they would maintain access even if the computer rebooted. Look for registry modifications (Sysmon `EventCode=13`). What is the full path of the `TargetObject` registry key created for persistence?
5. **C2 Beaconing:** By analyzing the `firewall_traffic` logs, identify the C2 beaconing behavior originating from the compromised workstation (`192.168.1.105`). What is the IP address of the primary Command and Control (C2) server?
6. **Beaconing Analysis (Splunk Stats):** Using Splunk commands (like `stats` or `transaction` or `streamstats`), calculate the average time interval (in minutes) between the connections to the attacker's C2 IP address. 

## Phase 3: Privilege Escalation & Lateral Movement
7. **Credential Theft:** The attacker escalated privileges by dumping credentials from memory. What Sysmon Event Code and `TargetImage` indicate this credential dumping (process access) occurred against the Local Security Authority Subsystem Service?
8. **Logon Type Forensics:** When the attacker moved laterally to the IT Jump Server (`SRV-JUMP-01`), a Windows Security event (`EventCode=4624`) was generated. What was the `Logon Type` integer recorded in this event, and what does this specific Logon Type tell you about *how* the attacker connected?
9. **SMB Share Access:** To transfer their tools laterally, the attacker accessed an administrative share on the Jump Server. Looking at Windows Event Code `5140`, what was the `RelativeTargetName` of the file they transferred?

## Phase 4: The Heist & Exfiltration
10. **Action on Objectives:** Look at the custom `usabank_app_audit` logs during the time of the heist. The attacker accessed the banking database. What specific `target_account` number was targeted in the fraudulent transaction?
11. **Web Telemetry:** In that same banking app log, what specific `HTTP Method`, `URI Endpoint`, and `User-Agent` string were recorded during the fraudulent transaction?
12. **Exfiltration:** The attacker stole sensitive customer data before leaving. By looking at the firewall logs shortly after the heist, what was the destination IP address used for exfiltration, and exactly how many `bytes_out` were transferred?

***

# TryHackMe Bonus Scenario 1: Conti Ransomware
An Exchange server was compromised with ransomware. Use Splunk to investigate how the attackers compromised the server.

1. Can you identify the location of the ransomware?
2. What is the Sysmon event ID for the related file creation event?
3. Can you find the MD5 hash of the ransomware?
4. What file was saved to multiple folder locations?
5. What was the command the attacker used to add a new user to the compromised system?
6. The attacker migrated the process for better persistence. What is the migrated process image (executable), and what is the original process image (executable) when the attacker got on the system?
7. The attacker also retrieved the system hashes. What is the process image used for getting the system hashes?
8. What is the web shell the exploit deployed to the system?
9. What is the command line that executed this web shell?
10. What three CVEs did this exploit leverage? Provide the answer in ascending order.

***

# TryHackMe Bonus Scenario 2: Web Attack Forensics - Drone Alone
Explore web attack forensics using Splunk to uncover an attack against a web application.

1. What is the reconnaissance executable file name?
2. What executable did the attacker attempt to run through the command injection?
