> Referencia — contenido estable, no se mantiene activamente. Para material actualizado, ver [btl1-field-notes](https://github.com/Nervi0z/btl1-field-notes).

<div align="center">
  <img src="./assets/img/header.svg" alt="splunk-blueteam" width="100%"/>
</div>

---

SPL reference and detection query library for SOC analysts working with Splunk. Covers the search pipeline from basics to threat hunting, with ready-to-use queries organized by attack scenario.

Built for Tier 1 and Tier 2 analysts who need to move fast during investigations and build detection logic that actually fires on real attacks.

---

## Contents

- [How SPL Works](#how-spl-works)
- [SPL Quick Reference](#spl-quick-reference)
- [Core Commands](#core-commands)
- [Time and Filtering](#time-and-filtering)
- [Aggregation and Statistics](#aggregation-and-statistics)
- [Detection Queries by Scenario](#detection-queries-by-scenario)
- [Threat Hunting Queries](#threat-hunting-queries)
- [Field Extraction and Enrichment](#field-extraction-and-enrichment)
- [Performance Tips](#performance-tips)
- [Resources](#resources)

---

## How SPL Works

Splunk processes queries left to right through a pipeline. Each `|` (pipe) passes results to the next command.

```
search terms → | command1 → | command2 → | command3 → results
```

The first part (before the first `|`) is always a search — it filters raw events. Everything after `|` transforms or presents results.

```spl
index="security" EventCode=4625
| stats count by Account_Name
| sort - count
| head 10
```

This query: finds failed logon events → counts by account → sorts descending → shows top 10.

**The three phases of any SPL query:**

1. **Search** — filter events from the index (`index=`, `sourcetype=`, field values, keywords)
2. **Transform** — aggregate, compute, reshape (`stats`, `eval`, `timechart`, `rex`)
3. **Present** — format output (`table`, `sort`, `head`, `rename`)

---

## SPL Quick Reference

**The commands you'll use 80% of the time:**

| Command | What it does | Example |
|---------|-------------|---------|
| `index=` | Select data source | `index="wineventlog"` |
| `sourcetype=` | Filter by data type | `sourcetype="cisco:asa"` |
| `\| stats count by X` | Count events grouped by field | `\| stats count by src_ip` |
| `\| stats dc(X) by Y` | Count distinct values of X per Y | `\| stats dc(dest_port) by src_ip` |
| `\| timechart span=1h count` | Events over time | `\| timechart span=1h count by action` |
| `\| sort - count` | Sort descending by count | `\| sort - count` |
| `\| head 20` | Show first N results | `\| head 20` |
| `\| table X Y Z` | Select fields to display | `\| table _time src_ip dest_ip action` |
| `\| eval X=...` | Compute new field | `\| eval severity=if(count>100,"high","low")` |
| `\| where X>Y` | Filter after transformation | `\| where count > 50` |
| `\| rename X as Y` | Rename a field | `\| rename Account_Name as user` |
| `\| dedup X` | Remove duplicate values | `\| dedup src_ip` |
| `\| top limit=10 X` | Most frequent values | `\| top limit=10 user_agent` |

---

## Core Commands

### Searching events

```spl
index="wineventlog"
index="security" sourcetype="WinEventLog:Security"
index="firewall" action=blocked
host="srv-dc01" EventCode=4625
"failed password" source="/var/log/auth.log"
```

Multiple values for a field use `OR` or parentheses:

```spl
index="security" (EventCode=4624 OR EventCode=4625 OR EventCode=4634)
```

Wildcard matching:

```spl
index="proxy" uri="*.exe" OR uri="*.ps1" OR uri="*.bat"
src_ip="10.0.0.*"
Account_Name!="*$"   -- exclude machine accounts
```

### Keyword search in raw events

```spl
index="security" "privilege escalation"
index="web" "cmd.exe" OR "powershell.exe"
index="mail" "phishing" OR "malware" OR ".exe attachment"
```

---

## Time and Filtering

Always specify a time range. Unbounded searches are slow and expensive.

**Relative time (most common):**
```spl
index="security" earliest=-24h latest=now
index="security" earliest=-7d@d latest=@d
index="security" earliest=-1h@h latest=@h
```

**Absolute time:**
```spl
index="security" earliest="2024-12-01T00:00:00" latest="2024-12-01T23:59:59"
```

**Time modifiers explained:**
- `@h` = snap to the start of the current hour
- `@d` = snap to the start of the current day
- `-24h` = 24 hours ago
- `-7d@d` = start of 7 days ago

**Filtering results after transformation:**

```spl
| where count > 100
| where src_ip != "10.0.0.1"
| where isnotnull(user)
| where match(process_name, "(?i)powershell|cmd|wscript")
```

---

## Aggregation and Statistics

### `stats` — the workhorse command

```spl
-- Count events by field
| stats count by src_ip

-- Multiple aggregations
| stats count, dc(dest_port) as unique_ports, values(dest_port) as ports by src_ip

-- Count and earliest/latest timestamp
| stats count, min(_time) as first_seen, max(_time) as last_seen by Account_Name

-- Sum and average
| stats sum(bytes) as total_bytes, avg(bytes) as avg_bytes by host

-- All distinct values as a list
| stats values(src_ip) as source_ips by user
```

### `timechart` — events over time

```spl
-- Event count per hour
| timechart span=1h count

-- Count by category over time
| timechart span=1h count by action

-- Average bytes per hour by host
| timechart span=1h avg(bytes) by host

-- Limit to top N series
| timechart span=1h count by src_ip limit=5
```

### `eval` — compute new fields

```spl
-- Classify severity
| eval severity=if(count>500,"critical", if(count>100,"high","medium"))

-- Combine fields
| eval src_dest=src_ip + " -> " + dest_ip

-- Convert bytes to MB
| eval size_mb=round(bytes/1024/1024, 2)

-- Extract hour from timestamp
| eval hour=strftime(_time, "%H")

-- Detect executable extensions
| eval is_exe=if(match(uri, "(?i)\.(exe|ps1|bat|vbs|js|hta)$"), "yes", "no")
```

### `rex` — extract fields with regex

```spl
-- Extract an IP from a raw message field
| rex field=_raw "src=(?P<src_ip>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})"

-- Extract username from Windows event message
| rex field=Message "Account Name:\s+(?P<username>\S+)"

-- Extract command line arguments
| rex field=CommandLine "(?P<base_cmd>[^\s]+)\s+(?P<args>.*)"
```

---

## Detection Queries by Scenario

Ready-to-use queries for common SOC detection scenarios. Adjust index names and thresholds to your environment.

### Authentication — Brute Force and Credential Attacks

**Failed logons by account (Windows EventCode 4625):**
```spl
index="security" sourcetype="WinEventLog:Security" EventCode=4625
    Account_Name!="*$"
| stats count by Account_Name, Logon_Type, Workstation_Name
| sort - count
| where count > 10
```

**Brute force: many accounts from one source:**
```spl
index="security" sourcetype="WinEventLog:Security" EventCode=4625 earliest=-1h
| stats dc(Account_Name) as unique_accounts, count by Source_Network_Address
| where unique_accounts > 5
| sort - unique_accounts
```

**Successful logon after multiple failures (potential successful brute force):**
```spl
index="security" sourcetype="WinEventLog:Security" (EventCode=4625 OR EventCode=4624) earliest=-1h
| stats count(eval(EventCode=4625)) as failures,
        count(eval(EventCode=4624)) as successes
        by Account_Name
| where failures > 10 AND successes > 0
| eval ratio=round(failures/successes, 1)
| sort - failures
```

**Account lockouts (EventCode 4740):**
```spl
index="security" sourcetype="WinEventLog:Security" EventCode=4740 earliest=-24h
| stats count by Account_Name, Subject_Account_Name
| sort - count
```

**Logons outside business hours:**
```spl
index="security" sourcetype="WinEventLog:Security" EventCode=4624 Logon_Type=10 earliest=-24h
| eval hour=strftime(_time, "%H")
| where hour < "08" OR hour > "18"
| table _time, Account_Name, Source_Network_Address, hour
| sort - _time
```

---

### Lateral Movement

**RDP connections (EventCode 4624, Logon_Type=10):**
```spl
index="security" sourcetype="WinEventLog:Security" EventCode=4624 Logon_Type=10 earliest=-24h
| stats count, values(Source_Network_Address) as sources by Account_Name, host
| where count > 3
```

**PsExec or remote service installation (EventCode 7045):**
```spl
index="wineventlog" sourcetype="WinEventLog:System" EventCode=7045 earliest=-24h
| table _time, host, ServiceName, ImagePath, ServiceType
| where match(ServiceName, "(?i)psexec|remcom|paexec")
    OR match(ImagePath, "(?i)\\\\admin\$|\\\\c\$|\\\\ipc\$")
```

**Pass-the-Hash indicator (EventCode 4624, Logon_Type=3, NTLM):**
```spl
index="security" sourcetype="WinEventLog:Security" EventCode=4624
    Logon_Type=3 Authentication_Package=NTLM earliest=-1h
    Account_Name!="*$" Account_Name!="ANONYMOUS LOGON"
| stats count by Account_Name, Source_Network_Address, host
| sort - count
```

**SMB access to admin shares (EventCode 5140):**
```spl
index="security" sourcetype="WinEventLog:Security" EventCode=5140 earliest=-24h
    (Share_Name="\\\\*\\ADMIN$" OR Share_Name="\\\\*\\C$" OR Share_Name="\\\\*\\IPC$")
| stats count by Account_Name, Source_Network_Address, Share_Name, host
| sort - count
```

---

### Persistence

**Scheduled task creation (EventCode 4698):**
```spl
index="security" sourcetype="WinEventLog:Security" EventCode=4698 earliest=-24h
| table _time, host, Account_Name, TaskName, TaskContent
| sort - _time
```

**New service installed (EventCode 7045):**
```spl
index="wineventlog" sourcetype="WinEventLog:System" EventCode=7045 earliest=-24h
| table _time, host, ServiceName, ImagePath, AccountName
| sort - _time
```

**Registry run key modification (Sysmon EventCode 13):**
```spl
index="sysmon" EventCode=13 earliest=-24h
    (TargetObject="*\\CurrentVersion\\Run*" OR TargetObject="*\\CurrentVersion\\RunOnce*")
| table _time, host, User, TargetObject, Details
| sort - _time
```

---

### Process Execution and Living-off-the-Land

**Suspicious PowerShell execution (Sysmon EventCode 1):**
```spl
index="sysmon" EventCode=1 earliest=-24h
    Image="*\\powershell.exe"
| where match(CommandLine, "(?i)encodedcommand|bypass|hidden|downloadstring|invoke-expression|iex|webclient|downloadfile|base64")
| table _time, host, User, CommandLine, ParentImage
| sort - _time
```

**LOLBins — living off the land binaries:**
```spl
index="sysmon" EventCode=1 earliest=-24h
| where match(Image, "(?i)certutil|mshta|wscript|cscript|regsvr32|rundll32|msiexec|installutil|msbuild")
| table _time, host, User, Image, CommandLine, ParentImage
| sort - _time
```

**PowerShell script block logging (EventCode 4104):**
```spl
index="powershell" sourcetype="WinEventLog:Microsoft-Windows-PowerShell/Operational"
    EventCode=4104 earliest=-24h
| where match(ScriptBlockText, "(?i)invoke-mimikatz|invoke-shellcode|downloadstring|net\.webclient|new-object.*webclient|convertto-securestring|start-bitstransfer")
| table _time, host, UserID, ScriptBlockText
| sort - _time
```

---

### Network — Firewall and Proxy

**Top blocked source IPs:**
```spl
index="firewall" action=blocked earliest=-24h
| stats count by src_ip
| sort - count
| head 20
```

**High connection volume (possible C2 beaconing):**
```spl
index="firewall" earliest=-1h
| stats count by src_ip, dest_ip, dest_port
| where count > 200
| sort - count
```

**DNS queries to suspicious TLDs:**
```spl
index="dns" earliest=-24h
| rex field=query "\.(?P<tld>[^.]+)$"
| where match(tld, "(?i)^(tk|ml|ga|cf|gq|pw|xyz|top|cc|ru)$")
| stats count, dc(query) as unique_domains by src_ip, tld
| sort - count
```

**Large outbound data transfer:**
```spl
index="proxy" earliest=-24h
| stats sum(bytes_out) as total_out by src_ip, dest_host
| eval total_mb=round(total_out/1024/1024, 1)
| where total_mb > 100
| sort - total_mb
```

**Connections to rare external IPs (anomaly):**
```spl
index="firewall" action=allowed dest_ip!="10.*" dest_ip!="192.168.*" dest_ip!="172.16.*" earliest=-1h
| stats count by src_ip, dest_ip, dest_port
| where count < 3
| sort - _time
```

---

## Threat Hunting Queries

Hypothesis-driven searches for attackers who haven't triggered alerts.

**Hunt: Kerberoasting (4769, RC4 cipher):**
```spl
index="security" sourcetype="WinEventLog:Security" EventCode=4769 earliest=-24h
    Ticket_Encryption_Type=0x17
    Service_Name!="*$"
| stats count by Account_Name, Service_Name, Client_Address
| sort - count
```

**Hunt: Beaconing — regular intervals to external IP:**
```spl
index="proxy" earliest=-6h dest_ip!="10.*" dest_ip!="192.168.*"
| stats count, avg(eval(floor(_time/300)*300)) as bucket_avg by src_ip, dest_ip
| where count > 20
| eval regularity=round(bucket_avg, 0)
| sort - count
```

**Hunt: Credential dumping (LSASS access, Sysmon 10):**
```spl
index="sysmon" EventCode=10 earliest=-24h
    TargetImage="*\\lsass.exe"
| where NOT match(SourceImage, "(?i)svchost|MsMpEng|WerFault|taskmgr|csrss")
| table _time, host, SourceImage, SourceUser, GrantedAccess
| sort - _time
```

**Hunt: Unusual parent-child process relationships:**
```spl
index="sysmon" EventCode=1 earliest=-24h
| where match(ParentImage, "(?i)winword|excel|outlook|powerpnt|acrord32|chrome|firefox")
    AND match(Image, "(?i)cmd|powershell|wscript|cscript|mshta|certutil")
| table _time, host, User, ParentImage, Image, CommandLine
| sort - _time
```

**Hunt: New user accounts created (EventCode 4720):**
```spl
index="security" sourcetype="WinEventLog:Security" EventCode=4720 earliest=-7d
| table _time, host, Subject_Account_Name, Target_Account_Name
| sort - _time
```

---

## Field Extraction and Enrichment

**`lookup` — enrich with external data:**
```spl
index="firewall"
| lookup threat_intel_ips src_ip OUTPUT threat_level, threat_type
| where isnotnull(threat_level)
| table _time, src_ip, dest_ip, threat_level, threat_type
```

**`inputlookup` — search a lookup table directly:**
```spl
| inputlookup threat_intel_ips
| where threat_level="critical"
```

**`iplocation` — add geo data to IPs:**
```spl
index="firewall" action=allowed earliest=-24h dest_ip!="10.*"
| iplocation dest_ip
| stats count by dest_ip, Country, City
| sort - count
```

**`transaction` — group related events:**
```spl
index="security" sourcetype="WinEventLog:Security" (EventCode=4624 OR EventCode=4634)
    Account_Name!="*$"
| transaction Account_Name, host startswith=EventCode=4624 endswith=EventCode=4634 maxspan=8h
| eval session_duration=round(duration/60, 1)
| table _time, Account_Name, host, session_duration
| sort - session_duration
```

---

## Performance Tips

Always filter first, transform later. The earlier you narrow down events, the faster the query.

```spl
-- Slow: transforms all events then filters
index="security" | stats count by user | where count > 100

-- Fast: filter before transforming
index="security" EventCode=4625 | stats count by user | where count > 100
```

Use `index=` and `sourcetype=` in every query — never search across all indexes.

Specify a time range. Default is 24h, but queries without explicit time are unpredictable.

For debugging, add `| head 100` before expensive commands to test on a sample:
```spl
index="security" EventCode=4625
| head 100
| stats count by Account_Name
```

Use `_time` instead of converting timestamps when possible — it's the native Splunk time field and is always indexed.

---

## Resources

- [Splunk SPL Documentation](https://docs.splunk.com/Documentation/Splunk/latest/SearchReference/WhatsInThisManual)
- [Splunk Security Essentials](https://splunkbase.splunk.com/app/3435/) — free app with detection content
- [Boss of the SOC (BOTS)](https://github.com/splunk/botsv3) — Splunk CTF dataset for practice
- [TryHackMe — Splunk Rooms](https://tryhackme.com/hacktivities?tab=search&search=splunk)
- [Splunk Community](https://community.splunk.com/)

---

## Contributing

Open an issue to suggest new detection queries, corrections, or additional scenarios. Pull requests welcome.

See [CONTRIBUTING.md](CONTRIBUTING.md) for the process.

---

License: [MIT](LICENSE)
