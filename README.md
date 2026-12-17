
# 🛡️ Aurora Retail Group
## Security Incident Investigation | SOC Analyst Case Study

<p align="center">
  <img src="https://img.shields.io/badge/SOC-Blue%20Team-0A66C2?style=for-the-badge" />
  <img src="https://img.shields.io/badge/SIEM-Splunk-65A637?style=for-the-badge&logo=splunk&logoColor=white" />
  <img src="https://img.shields.io/badge/Network%20Analysis-Zeek-4B8BBE?style=for-the-badge" />
  <img src="https://img.shields.io/badge/Platform-TryHackMe-212C42?style=for-the-badge&logo=tryhackme&logoColor=white" />
</p>

<p align="center">
  <b>Threat Detection | Windows Event Analysis | Service Account Investigation | Lateral Movement</b>
</p>

---

## 📌 01. Project Overview

This project documents a security investigation conducted in a simulated enterprise environment involving **Aurora Retail Group**.

The investigation starts with a potentially compromised web application service account and follows its activity across multiple systems using Splunk.

The objective was to identify suspicious authentication patterns, investigate Windows Security events, analyze privileged group membership changes, and correlate endpoint activity with network telemetry.

Using Splunk as the primary SIEM platform, I investigated different log sources to reconstruct a possible attack sequence.

The investigation focused on:

- Suspicious HTTP POST requests targeting the customer portal.
- Windows authentication activity involving a service account.
- Batch logon events.
- Changes to privileged security group membership.
- Network and Remote Interactive logons.
- RDP activity identified through Zeek.
- Network connection metadata and transferred bytes.

**The main goal was to understand how an apparently legitimate service account could potentially be abused to access internal resources.**

> ⚠️ This is a simulated investigation performed in a cybersecurity training environment. Specific challenge answers and solution flags are intentionally excluded.

---

## 🎯 02. Investigation Objectives

The investigation was structured around the following security questions:

| Area | Objective |
|---|---|
| Web Application | Identify unusual HTTP requests |
| Authentication | Investigate service account logons |
| Windows Security | Analyze successful authentication events |
| Batch Logon | Identify non-interactive batch activity |
| Privilege Changes | Investigate security group membership modifications |
| Remote Access | Identify network and remote-interactive sessions |
| Network Monitoring | Correlate RDP activity using Zeek |
| Data Transfer | Examine network traffic volume |
| Incident Response | Reconstruct the possible attack sequence |

---

## 🏢 03. Initial Scenario — Service Account Investigation

The starting point of the investigation was a service account associated with the company's web application.

A service account normally performs specific application-related operations. Unexpected authentication activity or access to resources outside its normal scope can represent an important security indicator.

### Potential indicators of compromise

- Access occurring at unusual times.
- Authentication from unexpected IP addresses.
- Account usage for operations outside its normal purpose.
- Unusual requests targeting the customer portal.
- Suspicious activity on internal endpoints.
- Network connections to unusual external destinations.

### Initial investigative hypothesis

The investigation considered whether suspicious web application activity could be related to subsequent misuse of the service account.

Rather than assuming that the account was compromised, I used available logs to investigate its authentication history, permissions, and network activity.

---

# 🔍 04. Investigation Process

## Phase 1 — Web Application Analysis

The first step was reviewing web logs to identify an unusual HTTP POST request associated with the beginning of the incident.

I examined the HTTP request details, focusing on:

| Field | Purpose |
|---|---|
| Timestamp | Establish when the request occurred |
| HTTP Method | Identify the type of request |
| URI Path | Understand which application resource was accessed |
| Source IP | Identify the requesting client |
| Destination IP | Identify the web server |
| User-Agent | Understand which client generated the request |
| HTTP Status | Review the server response |

### Investigation approach

I identified the suspicious POST event and examined its client details.

The objective was to establish the relationship between the requesting system and the public-facing web server before moving to Windows authentication logs.

**Security relevance:** an unusual HTTP request does not automatically indicate exploitation. It provides an investigative starting point that must be correlated with other evidence.

---

## Phase 2 — Windows Security Log Analysis

After reviewing the web activity, I moved to Windows Security logs.

The relevant Splunk source was:

`XmlWinEventLog:Security`

This sourcetype contains Windows Security auditing events and is particularly useful for investigating authentication, account activity, and privilege changes.

### Windows Event IDs reviewed

| Event ID | Description | Investigative relevance |
|---|---|---|
| 4624 | Successful logon | Identify successful authentication |
| 4625 | Failed logon | Investigate failed authentication |
| 4672 | Special privileges assigned | Review privileged sessions |
| 4688 | Process creation | Investigate process execution, when auditing is enabled |
| 4728 | Member added to a security-enabled global group | Investigate group membership changes |

### Time range configuration

I narrowed the time range to the period surrounding the suspicious web activity.

This allowed me to focus on the authentication events immediately preceding the initial suspicious request.

**Why this matters:** filtering by time and host reduces unrelated events and makes it easier to correlate activity across different log sources.

---

## Phase 3 — Batch Logon Investigation

The next step was identifying successful logons associated with batch execution on the web server.

### Windows Event ID 4624

Event ID 4624 records successful Windows logons.

I filtered the Security logs by:

- Windows Security sourcetype.
- Relevant web server hostname.
- EventCode 4624.
- LogonType 4.

### Original SPL Query

```spl
index=* sourcetype="XmlWinEventLog:Security" host="AUR-WEB01.aurora.local" EventCode=4624
| reverse
| search LogonType=4
```

### Understanding Windows Logon Types

| Logon Type | Description |
|---|---|
| 2 | Interactive |
| 3 | Network |
| 4 | Batch |
| 5 | Service |
| 7 | Unlock |
| 10 | Remote Interactive |

A Batch Logon is commonly associated with scheduled tasks or processes running without direct interactive user involvement.

### What I investigated

- Which account performed the batch logon?
- Which host recorded the event?
- When did the authentication occur?
- Was the activity consistent with the expected purpose of the service account?

This step helped establish a baseline for the subsequent authentication investigation.

### 📸 Evidence 01 — Windows Batch Logon

![Windows Batch Logon Investigation](images/01-windows-batch-logon.png)

---

## Phase 4 — Privileged Group Membership Investigation

After examining authentication activity, I investigated a Windows Security event associated with a change in global security group membership.

### Windows Event ID 4728

Event ID 4728 records when a member is added to a security-enabled global group.

This is particularly relevant when investigating possible privilege escalation.

### Original SPL Query

```spl
index=* sourcetype="XmlWinEventLog:Security" EventCode=4728 *4728*
```

### Fields examined in the Windows Event

I inspected the raw XML event to understand the different identities involved in the operation.

| XML Field | Meaning |
|---|---|
| SubjectUserName | User who performed the change |
| SubjectDomainName | Domain of the initiating user |
| MemberName | Account added to the group |
| TargetUserName | Group receiving the new member |
| TargetDomainName | Domain of the target group |
| TimeCreated | Timestamp of the operation |
| Computer | System recording the event |

### Investigative approach

The analysis focused on three main questions:

1. Who initiated the group membership modification?
2. Which account was added?
3. Which security group received the new member?

The event was recorded by the Domain Controller.

I compared its timestamp with the suspicious web activity and the previously identified authentication events.

### Security relevance

Adding a service account to an administrative group can significantly increase its access privileges.

However, a group membership change alone does not establish malicious privilege escalation.

The event must be evaluated against authorized administrative activity and the account's expected permissions.

### 📸 Evidence 02 — Privileged Group Membership

![Windows Group Membership Investigation](images/02-privileged-group-membership.png)

---

## Phase 5 — Network and Remote Interactive Authentication

After identifying the group membership change, I expanded the investigation to examine successful logons associated with network and remote-interactive sessions.

The objective was to understand whether the service account was being used to access additional internal systems.

### Original SPL Query

```spl
index=* sourcetype="XmlWinEventLog:Security" EventCode=4624
| search LogonType=3 OR LogonType=10
| table _time host TargetUserName LogonType IpAddress
| sort _time
```

### Logon Types investigated

| Logon Type | Description | Security relevance |
|---|---|---|
| 3 | Network | Access to network resources |
| 10 | Remote Interactive | Remote Desktop sessions |

### Why these events matter

A Network Logon can indicate access to remote network resources.

A Remote Interactive Logon is associated with remote interactive access, including RDP.

By examining the account, host, timestamp, and IP address, I could investigate how the account was being used after the earlier authentication and group membership events.

### Fields extracted

- `_time`
- `host`
- `TargetUserName`
- `LogonType`
- `IpAddress`

The `table` command was used to organize the relevant information, while `sort _time` helped reconstruct the chronological sequence.

### 📸 Evidence 03 — Network and Remote Interactive Logons

![Network and Remote Interactive Logons](images/03-network-remote-logons.png)

---

## Phase 6 — RDP Investigation with Zeek

After identifying remote-interactive authentication activity in Windows Security logs, I moved to Zeek telemetry to investigate the associated network connection.

The relevant sourcetype was:

`zeek:rdp`

Zeek provides network-level visibility that can complement Windows authentication logs.

### Investigation objectives

- Identify the source system.
- Identify the destination system.
- Review the RDP connection.
- Examine the account associated with the session.
- Correlate the network event with Windows authentication timestamps.

### RDP event analysis

The Zeek RDP event provided additional context about the remote session, including:

| Information | Purpose |
|---|---|
| Timestamp | Correlate the connection with other events |
| Source IP | Identify the initiating system |
| Source Port | Identify the originating port |
| Destination IP | Identify the remote system |
| Destination Port | Identify the RDP service |
| Username | Identify the associated account |
| Encryption | Review encryption information |
| Authentication method | Examine authentication metadata |

The destination port associated with RDP is TCP 3389.

### Why correlate Windows and Zeek?

Windows Security logs help identify authentication events, while Zeek provides network-level information about the connection.

Using both sources provides a more complete understanding of remote access activity.

---

## Phase 7 — Network Connection Analysis

The final technical stage focused on the connection metadata using Zeek's `conn` logs.

The objective was to investigate the communication between the systems identified during the RDP analysis.

### Sourcetype

`zeek:conn`

### Original SPL Query

```spl
index=network sourcetype="zeek:conn" "10.81.112.251" "10.81.73.36"
| table _time dest dest_port src src_port orig_bytes resp_bytes
| sort _time
```

### Fields investigated

| Field | Description |
|---|---|
| `_time` | Connection timestamp |
| `src` | Source IP address |
| `src_port` | Source port |
| `dest` | Destination IP address |
| `dest_port` | Destination port |
| `orig_bytes` | Bytes sent by the connection originator |
| `resp_bytes` | Bytes sent by the connection responder |

### Understanding directional traffic

Two important fields in this investigation were:

**orig_bytes**

Represents the number of bytes sent by the connection originator.

**resp_bytes**

Represents the number of bytes sent by the connection responder.

These values help determine the amount of data exchanged during a connection.

### Important analytical distinction

A high number of response bytes does not automatically demonstrate data exfiltration.

The byte count only describes network traffic volume in one direction.

To confirm possible exfiltration, additional evidence would be required, such as:

- Destination reputation.
- Protocol and application context.
- Evidence of sensitive file access.
- Proxy and firewall logs.
- Data transfer patterns.
- Comparison with normal network activity.

### 📸 Evidence 04 — Zeek Connection Analysis

![Zeek Network Connection Analysis](images/04-zeek-network-traffic.png)

---

# 🕒 05. Incident Timeline

After examining the different data sources, I organized the events chronologically.

The following timeline summarizes the investigative sequence observed in the lab.

**Date: 11 August 2026**

| Time (UTC) | Event | Data Source |
|---|---|---|
| 09:15:28 | Batch logon activity | Windows Security |
| 09:16:13 | Suspicious HTTP POST request | Web Logs |
| 09:16:43 | RDP network activity | Zeek RDP |
| 09:16:43 | Global security group membership change | Windows Security |

The close timing between these events made correlation important.

However, chronological proximity does not independently prove that one event caused another.

---

# 🧩 06. Possible Attack Chain

Based on the investigative hypotheses and collected telemetry, I considered the following possible attack sequence.

```text
                  CUSTOMER PORTAL
                        |
                        v
              Suspicious HTTP Request
                        |
                        v
               WEB APPLICATION SERVER
                        |
                        v
              SERVICE ACCOUNT ACTIVITY
                        |
                        v
                BATCH AUTHENTICATION
                        |
                        v
             PRIVILEGED GROUP CHANGE
                        |
                        v
              INTERNAL REMOTE ACCESS
                        |
                        v
                  RDP CONNECTION
                        |
                        v
               NETWORK DATA EXCHANGE
                        |
                        v
               FURTHER INVESTIGATION
```

### Potential attack stages

**1. Initial Access**

An attacker may interact with the public-facing customer portal, potentially exploiting an application vulnerability.

**2. Code Execution**

A vulnerable application could potentially allow unauthorized command execution on the web server.

**3. Credential Access**

An attacker may attempt to obtain stored credentials, passwords, or authentication tokens.

**4. Privilege Escalation**

Compromised credentials or unauthorized group membership changes could provide additional privileges.

**5. Lateral Movement**

The attacker may use the obtained access to connect to internal systems, including file servers.

**6. Data Collection and Exfiltration**

An attacker may collect sensitive information and attempt to transfer it to an external destination.

> These stages represent a possible attack scenario. The collected evidence does not independently confirm every stage.

---

# 📋 07. The 4 Ws — Incident Summary

| Question | Investigation Context |
|---|---|
| WHO? | Web application service account and the user involved in the group membership modification |
| WHAT? | Suspicious HTTP activity, successful authentication, group membership change and remote access |
| WHEN? | 11 August 2026 |
| WHERE? | Web server, Domain Controller and internal file server |

### Systems involved

| System | Role |
|---|---|
| AUR-WEB01 | Web server |
| AUR-DC01 | Domain Controller |
| AUR-FS01 | File server |
| AUR-SIM01 | System associated with Zeek RDP telemetry |

This mapping helped organize the investigation and understand which systems generated the relevant evidence.

---

# 🔬 08. Key Technical Findings

The investigation demonstrated how different event sources can be used together.

| Evidence | Security Meaning |
|---|---|
| HTTP POST | Investigate unusual web application requests |
| Event ID 4624 / Logon Type 4 | Investigate batch authentication |
| Event ID 4728 | Investigate global security group changes |
| Event ID 4624 / Logon Type 3 | Investigate network authentication |
| Event ID 4624 / Logon Type 10 | Investigate remote-interactive authentication |
| Zeek `rdp` | Examine RDP network activity |
| Zeek `conn` | Analyze connection metadata and data volume |

---

# 📝 09. Incident Assessment & Conclusion

The investigation identified a sequence of suspicious activities involving a web application service account.

By combining web logs, Windows Security events, and Zeek network telemetry, I was able to examine:

- Unusual requests targeting the customer portal.
- Batch authentication activity.
- Changes to global security group membership.
- Subsequent network and remote-interactive logons.
- RDP activity between internal systems.
- Network traffic exchanged during the connection.

The overall sequence may be consistent with service account abuse, privilege escalation, and lateral movement.

However, the collected evidence does not independently establish a confirmed compromise or prove that sensitive information was exfiltrated.

Further investigation would be necessary to validate the legitimacy of the group membership change, inspect endpoint activity, and determine whether sensitive data was accessed or transferred.

**The key takeaway:** effective SOC investigation requires correlating multiple sources of telemetry and distinguishing confirmed observations from hypotheses.

---

# 🧠 10. What I Learned

During this investigation, I developed practical experience with:

### Splunk & SPL
- Searching Windows Security and network indexes.
- Filtering events by Event ID.
- Working with sourcetypes.
- Extracting and displaying relevant fields.
- Sorting events chronologically.
- Narrowing investigations using time ranges.

### Windows Security
- Understanding successful and failed logons.
- Identifying Batch Logon activity.
- Differentiating Network and Remote Interactive authentication.
- Investigating privileged group membership modifications.
- Understanding the relevance of Event IDs 4624, 4625, 4672, 4688 and 4728.

### Network Analysis
- Working with Zeek RDP logs.
- Investigating internal network connections.
- Understanding source and destination IP addresses.
- Reviewing network ports.
- Interpreting orig_bytes and resp_bytes.

### SOC Investigation
- Building an investigative hypothesis.
- Correlating events across multiple systems.
- Reconstructing an incident timeline.
- Identifying possible lateral movement.
- Distinguishing suspicious activity from confirmed compromise.
- Producing an evidence-based incident assessment.

---

## 🏁 Final Takeaway

This project helped me understand how a SOC analyst can investigate suspicious service account activity by combining SIEM searches, Windows Security auditing, and network telemetry.

Instead of relying on a single alert or event, I followed the activity across different systems to build a broader picture of what may have happened.

**From authentication logs to network correlation — every event contributes to the investigation.**

---

## ⚖️ Disclaimer

This project is based on a simulated TryHackMe training environment and is intended for educational and portfolio purposes only.

No real organization, production infrastructure, credentials, or customer data are represented.

---

<p align="center">
  <b>🔐 Blue Team | SOC Analyst | Threat Detection | Incident Investigation</b>
  <br><br>
  <i>Investigate the evidence. Correlate the events. Understand the attack.</i>
</p>

