# 🛡️ USABank Splunk SOC Threat Hunting Lab

> «اللَّهُمَّ انْفَعْنَا بِمَا عَلَّمْتَنَا، وَعَلِّمْنَا مَا يَنْفَعُنَا، وَزِدْنَا عِلْمًا»<br>
> إن كان هناك توفيق وتمام فمن الله وحده، وإن كان هناك تقصير فمني ومن الشيطان.

![Docker](https://img.shields.io/badge/DOCKER-2496ED?style=for-the-badge&logo=docker&logoColor=white)
![Splunk](https://img.shields.io/badge/SPLUNK-000000?style=for-the-badge&logo=splunk&logoColor=white)
![Python](https://img.shields.io/badge/PYTHON-3776AB?style=for-the-badge&logo=python&logoColor=white)
![WSL 2](https://img.shields.io/badge/WSL_2-0078D4?style=for-the-badge&logo=windows&logoColor=white)
![Threat Hunting](https://img.shields.io/badge/THREAT_HUNTING-5c5c5c?style=for-the-badge)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE_ATT%26CK-EF4444?style=for-the-badge)

> **Advanced Threat Hunting Lab** — Simulate real-world APT attacks, ransomware incidents, and web exploits using Splunk Enterprise.

**Created by:** Ahmed Atef &nbsp;|&nbsp; [LinkedIn](https://www.linkedin.com/in/ahmedatefmabed/) &nbsp;|&nbsp; 📞 01029928316

---

## 🎯 Overview

This is a **fully self-contained, Docker-based Splunk lab** designed for cybersecurity students, SOC analysts, and threat hunters. It features **3 advanced attack scenarios** with **24 CTF-style questions** that require deep knowledge of Splunk, Windows event logs, Sysmon, and network forensics.

### Attack Scenarios

| # | Scenario | Difficulty | Questions | MITRE Techniques |
|---|----------|------------|-----------|-----------------|
| 1 | 🏦 USABank APT Heist | ⭐⭐⭐⭐⭐ | 12 | T1566, T1059, T1003, T1071, T1021 |
| 2 | 🔒 Conti Ransomware (Exchange) | ⭐⭐⭐⭐ | 10 | T1190, T1505, T1486, T1003, T1136 |
| 3 | 🌐 Web Attack Forensics (CGI) | ⭐⭐⭐ | 2 | T1190, T1059, T1033 |

---

## 🚀 Quick Start

### Prerequisites

- [Docker Desktop](https://www.docker.com/products/docker-desktop/) (Windows/Mac/Linux)
- 4GB RAM minimum available for Docker
- Python 3 (for regenerating data — optional)

### Step 1: Clone the Repository

```bash
git clone https://github.com/YOUR_USERNAME/splunk-soc-lab.git
cd splunk-soc-lab
```

### Step 2: Generate the Lab Data

```bash
# Generate all three scenario datasets
powershell -ExecutionPolicy Bypass -File generate_attack_data2.ps1
powershell -ExecutionPolicy Bypass -File generate_conti_data.ps1
powershell -ExecutionPolicy Bypass -File generate_web_attack_data.ps1
```

### Step 3: Start the Lab

```bash
docker-compose up -d
```

> ⏳ First startup takes 2–3 minutes for Splunk to initialize.

### Step 4: Open the Lab Portal

Open `index.html` in your browser — this is your CTF challenge portal with all 24 questions.

### Step 5: Open Splunk

| Field | Value |
|-------|-------|
| URL | http://localhost:8000 |
| Username | `admin` |
| Password | `SplunkLab123!` |

> **Important:** In Splunk's Search & Reporting, set the time range to **"All time"** before running queries.

---

## 📁 Lab Structure

```
splunk-lab/
├── 📄 index.html                    # CTF Challenge Portal (open this!)
├── 🐳 docker-compose.yml            # Splunk Enterprise container
├── 🐍 generate_attack_data2.ps1     # USABank APT data generator
├── 🐍 generate_conti_data.ps1       # Conti Ransomware data generator
├── 🐍 generate_web_attack_data.ps1  # Web Attack data generator
├── 📋 questions.md                  # Plain text questions
├── 📖 README.md                     # This file
└── splunk_apps/
    └── lab_config/
        ├── data/                    # Generated JSON log files (gitignored)
        └── local/
            ├── inputs.conf          # Splunk data monitor config
            └── data/ui/
                ├── views/           # SOC Dashboard XML
                └── nav/             # Navigation config
```

---

## 🔍 Lab Data Sources

| Source Type | Description | Scenario |
|-------------|-------------|----------|
| `XmlWinEventLog:Sysmon` | Process creation, registry, file, network events | All |
| `XmlWinEventLog:Security` | Authentication, logon, share access events | Task 1 & 2 |
| `firewall_traffic` | Fortigate-style network flow logs | Task 1 |
| `usabank_app_audit` | Custom banking application API logs | Task 1 |
| `iis` | IIS web server access logs | Task 2 |
| `suricata` | IPS/IDS alerts with CVE references | Task 2 |
| `windows_apache_access` | Apache access logs with CGI injection | Task 3 |
| `windows_apache_error` | Apache error logs (500 errors) | Task 3 |
| `windows_sysmon` | Sysmon logs for web server host | Task 3 |

---

## 📊 Key Splunk Queries to Get Started

```spl
# See all data sources
index=main | stats count by sourcetype

# USABank Heist — Find initial access
index=main sourcetype="XmlWinEventLog:Sysmon" EventCode=1 Image="*certutil*"

# Conti — Find file creations by IIS worker
index=main EventCode=11 Image="*w3wp*"

# Web Attack — Find command injection attempts
index=main sourcetype=windows_apache_access | table _time, clientip, uri_query, status
```

---

## 🏆 Questions Summary

### Task 1: USABank APT Heist
1. What is the filename of the malicious attachment?
2. What LoTL binary was abused for download?
3. What Splunk field holds the Base64 encoded command?
4. What registry key was used for persistence?
5. What is the C2 server IP?
6. What is the average beacon interval (seconds)?
7. What Sysmon Event Code and process indicate LSASS dumping?
8. What Security Event Code and Logon Type show lateral movement?
9. What file was transferred via admin share (Event 5140)?
10. What bank account was targeted in the fraudulent transfer?
11. What User-Agent string was used by the attacker's script?
12. What is the exfiltration destination IP and bytes transferred?

### Task 2: Conti Ransomware
13. Where is the ransomware binary located?
14. What Sysmon Event ID tracks file creation?
15. What is the MD5 hash of the ransomware?
16. What file was dropped in multiple folders (ransom note)?
17. What command added a backdoor user account?
18. What are the Source and Target images for process migration (Event 8)?
19. What tool extracted system hashes (NTDS)?
20. What web shell filename was deployed?
21. What command line ran the web shell via IIS?
22. What three CVEs did ProxyShell exploit (ascending)?

### Task 3: Web Attack Forensics
23. What reconnaissance executable was run after code execution?
24. What executable was injected via the CGI command injection?

---

## 🗺️ MITRE ATT&CK Coverage

| Technique ID | Name | Scenario |
|---|---|---|
| T1566.001 | Spearphishing Attachment | Task 1 |
| T1105 | Ingress Tool Transfer | Task 1 |
| T1059.001 | PowerShell | Task 1 |
| T1547.001 | Registry Run Keys | Task 1 |
| T1071.001 | Web Protocols (C2) | Task 1 |
| T1003.001 | LSASS Memory | Task 1 |
| T1021.002 | SMB/Windows Admin Shares | Task 1 |
| T1190 | Exploit Public-Facing Application | Task 2 & 3 |
| T1505.003 | Web Shell | Task 2 |
| T1003.003 | NTDS | Task 2 |
| T1136.001 | Local Account Creation | Task 2 |
| T1055 | Process Injection | Task 2 |
| T1486 | Data Encrypted for Impact | Task 2 |
| T1033 | System Owner/User Discovery | Task 3 |

---

## 🔐 Instructor Notes

The lab includes a **password-protected answer key** (`admin_answers.html`) accessible via the **"Instructor / Admin"** button on the challenge portal.

**Admin Password:** (Provided by Instructor)

> ⚠️ The `admin_answers.html` and `answers.md` files are in `.gitignore`. Do not publish them publicly.

---

## 🧰 Tech Stack

- **Splunk Enterprise** — Log analysis and SIEM
- **Docker Desktop** — Container orchestration
- **PowerShell** — Data generation scripts
- **Custom XML Dashboard** — Pre-built SOC dashboard
- **HTML/CSS/JS** — Interactive CTF portal

---

## 📝 License

This lab is created for **educational purposes only**. All scenarios and data are entirely simulated. No real systems, credentials, or organizations are represented.

---

*⭐ If you found this lab useful, please star the repository and share it with your security community!*
