# Endpoint Detection & Incident Simulation Lab: Wazuh SIEM & Sysmon

An end-to-end local SIEM and endpoint telemetry lab built using **Wazuh v4.14.11**, **Windows Event Channels**, **File Integrity Monitoring (FIM)**, and **Microsoft Sysmon**. This repository documents adversary emulation mapped to **MITRE ATT&CK**, detection validation, and structured SOC log triage.

![Wazuh Threat Hunting Overview](screenshots/01-threat-hunting-overview.png)
*Wazuh SIEM alerts firing on live endpoint simulations (`Wazuh-okta`), capturing Windows Security, FIM, and Sysmon behavioral telemetry.*

---

## Lab Architecture

| Component | Specification | Role |
| :--- | :--- | :--- |
| **Hypervisor** | VMware Workstation Pro | Host virtualization running an isolated NAT subnet (`192.168.76.0/24`) |
| **SIEM Server** | Wazuh Server `v4.14.11` (Amazon Linux 2023) | Central log ingestion, rule engine, and dashboard (`192.168.76.128`) |
| **Monitored Endpoint** | Windows 11 Host (`Wazuh-okta`) | Target endpoint for adversary simulation and telemetry collection |
| **Telemetry Engine** | Windows Event Channels & Sysmon `v15.22` | Deep process creation, command-line auditing, and real-time FIM |

---

## Results & Detection Summary

> Full exported event dataset: [`logs/wazuh-events-sample.csv`](logs/wazuh-events-sample.csv). All detections were validated against native and Sysmon rulesets on a local workstation environment.

| Metric | Value |
| :--- | :--- |
| **Total Events Ingested** | `1,264` events across active test window |
| **Attack Scenarios Simulated** | `3` (Account Persistence, Fileless PowerShell, Malware Dropper) |
| **Detected Scenarios** | `3 / 3` (100% triggered expected high/critical rules) |
| **MITRE ATT&CK Techniques Covered** | `T1136.001`, `T1098`, `T1059.001`, `T1204` |
| **False Positives Triaged** | `1` (`Rule ID 92058` — Windows Compatibility Database) |
| **Endpoint Agent Monitored** | `Wazuh-okta` (Windows 11) |

---

## Telemetry Configuration (`configs/agent.conf`)

Centralized log collection was pushed via Wazuh Endpoint Group Management to capture core Windows channels, Defender alerts, Sysmon events, and real-time directory changes:

```xml
<agent_config>
  <localfile>
    <location>Security</location>
    <log_format>eventchannel</log_format>
  </localfile>
  <localfile>
    <location>System</location>
    <log_format>eventchannel</log_format>
  </localfile>
  <localfile>
    <location>Application</location>
    <log_format>eventchannel</log_format>
  </localfile>
  <localfile>
    <location>Microsoft-Windows-Windows Defender/Operational</location>
    <log_format>eventchannel</log_format>
  </localfile>
  <localfile>
    <location>Microsoft-Windows-Sysmon/Operational</location>
    <log_format>eventchannel</log_format>
  </localfile>
  <syscheck>
    <disabled>no</disabled>
    <directories check_all="yes" realtime="yes" report_changes="yes">C:\Users\user\Downloads</directories>
  </syscheck>
</agent_config>
```

### Sysmon Deployment & Teardown Commands

```powershell
# Install Sysmon64 with SwiftOnSecurity baseline configuration
Invoke-WebRequest -Uri "[https://download.sysinternals.com/files/Sysmon.zip](https://download.sysinternals.com/files/Sysmon.zip)" -OutFile "$env:TEMP\Sysmon.zip"
Expand-Archive -Path "$env:TEMP\Sysmon.zip" -DestinationPath "$env:TEMP\Sysmon" -Force
Invoke-WebRequest -Uri "[https://raw.githubusercontent.com/SwiftOnSecurity/sysmon-config/master/sysmonconfig-export.xml](https://raw.githubusercontent.com/SwiftOnSecurity/sysmon-config/master/sysmonconfig-export.xml)" -OutFile "$env:TEMP\Sysmon\sysmonconfig.xml"
& "$env:TEMP\Sysmon\Sysmon64.exe" -accepteula -i "$env:TEMP\Sysmon\sysmonconfig.xml"
Restart-Service WazuhSvc

# Post-lab service unload to conserve workstation resources
& "$env:TEMP\Sysmon\Sysmon64.exe" -u force
Stop-Service WazuhSvc
```

---

## Adversary Emulation & Detection Evidence

### 1. Account Persistence & Privilege Escalation (`T1136.001`, `T1098`)
```powershell
net user hsupport Passw0rd2026@ /add
net localgroup administrators hsupport /add
net user hsupport /delete
```
* **Triggered Rules:** `Rule ID 60109` (Level 8 — *User account enabled or created*) & `Rule ID 60154` (Level 12 — *Administrators Group Changed*).
* **Note:** Replaced `!` with `@` in the password string to prevent PowerShell argument truncation in `net user`.

![Account Persistence Detection](screenshots/02-account-persistence.png)
*SIEM alert evidence showing local account creation (`60109`), privilege escalation (`60154`), and security log clearing (`63103`).*

### 2. Fileless PowerShell Execution (`T1059.001`)
```powershell
powershell.exe -nop -w hidden -c "Write-Host 'Testing Fileless Detection'"
```
* **Triggered Rules:** `Rule ID 92027` (Level 4 — *Powershell process spawned powershell instance*), `Rule ID 92201` (Level 9 — *Scripting file created under Temp/User folder*), and `Rule ID 92031` (Level 3 — *Discovery activity executed*).

![Fileless PowerShell Detection](screenshots/03-fileless-powershell.png)
*Sysmon behavioral telemetry detecting hidden-window PowerShell child process execution (`92027`) and temporary script artifacts (`92201`).*

### 3. Malware Dropper & FIM Verification (`T1204`)
* **Triggered Rules:** `Rule ID 92213` (Level 15 — *Executable file dropped in folder commonly used by malware*) & `Rule ID 550` / `553` / `554` (Real-time FIM alerts on `C:\Users\user\Downloads`).

![Malware Dropper and FIM Detection](screenshots/04-malware-drop-fim.png)
*Critical Sysmon detection (`92213`) paired with real-time File Integrity Monitoring alerts (`550`, `553`, `554`) in `C:\Users\user\Downloads`.*

---

## Log Triage & Mitigations

* **Noise Filtering:** Applied `rule.level >= 7` in Threat Hunting to filter out baseline Windows Registry noise (`Rule IDs 750–752`, `594`).
* **False Positive Classification:** Verified `Rule ID 92058` (*Application Compatibility Database launched*, Level 12) as benign Windows compatibility activity rather than malicious shim persistence.
* **Hardening Recommendations:** Enable PowerShell Script Block Logging (`Event ID 4104`), enforce Constrained Language Mode, and restrict local `Administrators` group modifications.
