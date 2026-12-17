
# 🛡️ Aurora Retail Group
## Security Incident Investigation | SOC Analyst Portfolio

<p align="center">
  <img src="https://img.shields.io/badge/Focus-SOC%20Analysis-0A66C2?style=for-the-badge&logo=securityscorecard&logoColor=white" />
  <img src="https://img.shields.io/badge/SIEM-Splunk-65A637?style=for-the-badge&logo=splunk&logoColor=white" />
  <img src="https://img.shields.io/badge/Network%20Analysis-Zeek-4B8BBE?style=for-the-badge" />
  <img src="https://img.shields.io/badge/Platform-TryHackMe-212C42?style=for-the-badge&logo=tryhackme&logoColor=white" />
</p>

<p align="center">
  <b>Blue Team | Threat Detection | Windows Event Analysis | Incident Response</b>
</p>

---

## 📌 Project Overview

This project documents a simulated security incident investigation involving **Aurora Retail Group**, an enterprise environment where suspicious activity potentially affects a web application service account.

The investigation focuses on identifying unusual authentication activity, analyzing Windows Security Events, investigating privileged group membership changes, and correlating endpoint activity with network telemetry.

The main objective was to investigate a potential attack chain using **Splunk as the SIEM platform**, applying SPL queries to identify suspicious patterns and correlate events from multiple data sources.

Rather than relying on isolated alerts, this investigation follows a structured SOC workflow based on evidence collection, event correlation, timeline reconstruction, and analytical validation.

> ⚠️ This is a simulated educational investigation. It does not represent a real security incident.

---

## 🎯 Investigation Objectives

- 🔍 Identify suspicious HTTP activity involving the public-facing web application.
- 🖥️ Investigate Windows Security authentication events.
- 🔐 Analyze service account activity and unusual logon patterns.
- 👥 Identify potentially unauthorized privileged group membership changes.
- 🌐 Investigate network connections between internal systems.
- 📡 Analyze RDP activity using Zeek telemetry.
- 📊 Correlate events from different data sources using Splunk.
- 🕒 Reconstruct a chronological incident timeline.
- 📝 Produce an evidence-based incident assessment.

---

## 🏢 Scenario Description

Aurora Retail Group operates a customer-facing web portal connected to an internal Windows infrastructure.

The investigation uses a service account associated with the web application as the primary investigative pivot.

Several suspicious activities are considered during the investigation:

| Area | Investigative Focus |
|---|---|
| Web Application | Unusual HTTP requests and application activity |
| Authentication | Unexpected service account logons |
| Windows Security | Successful logons and security events |
| Privilege Management | Changes to privileged security groups |
| Remote Access | Network and remote-interactive sessions |
| Network Traffic | Connections between internal systems |
| Data Transfer | Analysis of network traffic volume |

The investigation explores whether these activities could be related to service account abuse, privilege escalation, or lateral movement.

---

## 🛠️ Tools & Technologies

<p align="center">
  <img src="https://img.shields.io/badge/Splunk-SIEM-65A637?style=flat-square&logo=splunk&logoColor=white" />
  <img src="https://img.shields.io/badge/Windows-Security%20Logs-0078D4?style=flat-square&logo=windows&logoColor=white" />
  <img src="https://img.shields.io/badge/Zeek-Network%20Monitoring-4B8BBE?style=flat-square" />
  <img src="https://img.shields.io/badge/SPL-Search%20Language-orange?style=flat-square" />
  <img src="https://img.shields.io/badge/TryHackMe-Lab-red?style=flat-square&logo=tryhackme&logoColor=white" />
</p>

| Technology | Purpose |
|---|---|
| Splunk Enterprise | SIEM searches, event correlation and investigation |
| SPL | Search Processing Language |
| Windows Event Logs | Authentication and security monitoring |
| XmlWinEventLog:Security | Windows Security event analysis |
| Zeek | Network connection and RDP analysis |
| TryHackMe | Simulated cybersecurity investigation environment |

---

# 🔎 Investigation Process

## 1. Web Application Investigation

The first stage focused on identifying unusual HTTP activity involving the customer-facing web application.

I reviewed web traffic logs and filtered HTTP POST requests to identify potentially suspicious application interactions.

### Investigation goals

- Identify unusual HTTP methods.
- Review requested URI paths.
- Examine source and destination IP addresses.
- Identify the client responsible for the request.
- Correlate web activity with subsequent endpoint events.

### Example SPL Query

```spl
index=web sourcetype="<WEB_LOG_SOURCE>"
method="POST"
| table _time src_ip dest_ip method uri_path status user_agent
| sort 0 _time
```

**Skills demonstrated:**

- HTTP log analysis
- Suspicious request identification
- Source IP investigation
- Web-to-endpoint event correlation

---

## 2. Windows Authentication Analysis

The next stage involved investigating Windows Security logs to understand how the service account was being used.

I selected the relevant Windows Security data source and examined successful authentication events.

### Windows Event ID 4624

Event ID **4624** records a successful logon.

An important part of the investigation was understanding the different Windows Logon Types.

| Logon Type | Description |
|---|---|
| 2 | Interactive |
| 3 | Network |
| 4 | Batch |
| 5 | Service |
| 7 | Unlock |
| 10 | Remote Interactive |
| 11 | Cached Interactive |

Understanding these values is essential when investigating service accounts and identifying potentially unusual authentication behavior.

### Example SPL Query

```spl
index=* sourcetype="XmlWinEventLog:Security"
EventCode=4624
| table _time host TargetUserName LogonType IpAddress
| sort 0 _time
```

### Filtering Network and Remote Interactive Logons

```spl
index=* sourcetype="XmlWinEventLog:Security"
EventCode=4624
| search LogonType=3 OR LogonType=10
| table _time host TargetUserName LogonType IpAddress
| sort 0 _time
```

### Investigative Approach

I focused on:

- Identifying successful logons.
- Understanding the account involved.
- Differentiating network and remote-interactive authentication.
- Reviewing source IP addresses.
- Comparing authentication activity across systems.
- Identifying patterns that could indicate unauthorized account usage.

### 📸 Evidence — Windows Authentication

![Windows Batch Logon Investigation](images/01-windows-batch-logon-investigation.webp)

---

## 3. Privilege Escalation Investigation

An important stage of the investigation was reviewing changes to Windows security group membership.

### Windows Event ID 4728

Event ID **4728** records the addition of a member to a security-enabled global group.

This event is particularly relevant when investigating:

- Unexpected privilege changes.
- Suspicious administrative activity.
- Service account abuse.
- Potential privilege escalation.

### Example SPL Query

```spl
index=* sourcetype="XmlWinEventLog:Security"
EventCode=4728
| table _time host SubjectUserName TargetUserName MemberName TargetDomainName
| sort 0 _time
```

### What I investigated

I examined the following fields:

| Field | Investigative Purpose |
|---|---|
| SubjectUserName | Account performing the change |
| MemberName | Account being added |
| TargetUserName | Security group receiving the member |
| TargetDomainName | Domain associated with the group |
| _time | Timestamp of the event |
| host | System recording the event |

The objective was to understand who initiated the change, which account was affected, and whether the activity was consistent with authorized administration.

### 📸 Evidence — Group Membership Investigation

![Windows Privilege Escalation Investigation](images/02-privileged-group-membership-investigation.webp)

---

## 4. Post-Authentication Investigation

After identifying relevant authentication activity and reviewing group membership changes, I expanded the investigation to understand how the account was being used across the internal environment.

The focus was on identifying successful network and remote-interactive logons.

### Example SPL Query

```spl
index=* sourcetype="XmlWinEventLog:Security"
EventCode=4624
| search LogonType=3 OR LogonType=10
| table _time host TargetUserName LogonType IpAddress
| sort 0 _time
```

### Investigative Objectives

- Identify systems accessed by the account.
- Review remote authentication activity.
- Compare authentication timestamps.
- Identify source and destination relationships.
- Investigate potential lateral movement.

A successful remote logon alone does not prove malicious activity. It must be evaluated against the expected behavior of the account and the environment.

### 📸 Evidence — Authentication Activity

![Network and Remote Interactive Logons](images/03-network-and-remote-interactive-logons.webp)

---

## 5. Network Traffic Analysis with Zeek

To investigate the network activity further, I used Zeek telemetry indexed in Splunk.

The objective was to correlate authentication activity with actual network connections between internal systems.

### Zeek Connection Logs

The `zeek:conn` data source provides useful metadata about network connections, including:

- Source IP address
- Destination IP address
- Source port
- Destination port
- Connection timestamp
- Original bytes
- Response bytes

### Example SPL Query

```spl
index=network sourcetype="zeek:conn"
"<SOURCE_IP>" "<DESTINATION_IP>"
| table _time src dest src_port dest_port orig_bytes resp_bytes
| sort 0 _time
```

### RDP Investigation

Remote Desktop Protocol activity can also be investigated using Zeek RDP logs.

```spl
index=network sourcetype="zeek:rdp"
| table _time id.orig_h id.resp_h user auth_success
| sort 0 _time
```

*Note: Field names may vary depending on the Zeek version and Splunk field extractions. I verify the available fields before using them in an investigation.*

---

## 6. Network Data Transfer Analysis

Another important part of the investigation was understanding how much data was exchanged during network connections.

I examined two important Zeek fields:

| Field | Meaning |
|---|---|
| orig_bytes | Data sent by the connection originator |
| resp_bytes | Data sent by the connection responder |

These fields help analysts understand the direction and volume of network traffic.

### Important Security Consideration

A large amount of transferred data does not automatically indicate data exfiltration.

To establish possible exfiltration, additional evidence would be required, including:

- Destination reputation.
- Network traffic patterns.
- Protocol analysis.
- Access to sensitive files.
- Proxy and firewall telemetry.
- Comparison with normal network behavior.

This distinction is important when producing accurate SOC reports.

### 📸 Evidence — Zeek Network Analysis

![Zeek Network Traffic Investigation](images/04-zeek-network-traffic-analysis.webp)

---

# 🧩 Incident Correlation

One of the main objectives was to correlate multiple independent data sources instead of investigating each event in isolation.

The investigation considered the following potential sequence:

```text
          PUBLIC WEB APPLICATION
                    |
                    v
          Suspicious HTTP Activity
                    |
                    v
           SERVICE ACCOUNT
                    |
                    v
         Windows Authentication
                    |
                    v
       Privileged Group Investigation
                    |
                    v
          Internal Remote Access
                    |
                    v
            Network Analysis
                    |
                    v
          Incident Assessment
```

This sequence represents an investigative hypothesis. The chronological proximity of events does not, by itself, establish causation.

---

# 🕒 Timeline Reconstruction

I used timestamps from different log sources to reconstruct the sequence of activity.

| Investigation Stage | Data Source | Purpose |
|---|---|---|
| Initial activity | Web Logs | Identify suspicious HTTP requests |
| Authentication | Windows Security | Investigate successful logons |
| Privilege changes | Windows Security | Review group membership modifications |
| Remote access | Windows Security / Zeek | Investigate remote sessions |
| Network activity | Zeek | Correlate source and destination systems |
| Final assessment | Splunk | Combine evidence and document findings |

When correlating events, timestamps must be normalized to a common timezone and potential differences between system clocks must be considered.

---

# 📊 Key Windows Security Events

| Event ID | Description | Security Relevance |
|---|---|---|
| 4624 | Successful logon | Authentication monitoring |
| 4625 | Failed logon | Brute-force and authentication investigation |
| 4672 | Special privileges assigned | Privileged session monitoring |
| 4688 | Process creation | Endpoint activity investigation |
| 4728 | Member added to global security group | Privilege and group membership monitoring |

These events provide useful visibility into authentication, account activity, and changes to Windows security configuration.

---

# 📝 Incident Assessment

The investigation demonstrates how suspicious activity involving a web application service account can be examined across multiple telemetry sources.

The analysis focused on:

- Unusual web application requests.
- Windows authentication activity.
- Service account behavior.
- Privileged group membership changes.
- Network and remote-interactive logons.
- Internal network connections.
- Directional data transfer metrics.

### Analytical Limitations

It is important to distinguish between observed events and confirmed malicious activity.

| Observation | What it establishes | What it does not establish |
|---|---|---|
| Successful logon | Authentication was recorded | Account compromise |
| Group membership change | A membership modification occurred | Unauthorized privilege escalation |
| Remote-interactive logon | A remote session was recorded | Malicious lateral movement |
| Network data transfer | Bytes were exchanged | Data exfiltration |

The collected telemetry can support hypotheses of service account abuse, privilege escalation, and lateral movement.

However, additional endpoint, application, and network evidence would be required to confirm compromise or data exfiltration.

---

# 🚀 Skills Demonstrated

<p align="center">
  <img src="https://img.shields.io/badge/SIEM-Splunk-65A637?style=flat-square" />
  <img src="https://img.shields.io/badge/Query-SPL-orange?style=flat-square" />
  <img src="https://img.shields.io/badge/Windows-Event%20Analysis-0078D4?style=flat-square" />
  <img src="https://img.shields.io/badge/Network-Zeek-blue?style=flat-square" />
  <img src="https://img.shields.io/badge/Blue%20Team-Threat%20Detection-0A66C2?style=flat-square" />
</p>

- SIEM investigation using Splunk.
- SPL query development and optimization.
- Windows Security Event Log analysis.
- Authentication and Logon Type investigation.
- Service account monitoring.
- Privileged group membership analysis.
- Potential privilege escalation investigation.
- Network connection analysis using Zeek.
- RDP telemetry investigation.
- Cross-source event correlation.
- Incident timeline reconstruction.
- Evidence-based security reporting.
- Critical assessment of security findings.

---

# 🎓 What I Learned

This investigation helped me develop a better understanding of how SOC analysts investigate suspicious activity across multiple layers of an enterprise environment.

In particular, I learned the importance of:

1. Starting with a clear investigative hypothesis.
2. Selecting the correct log sources and time ranges.
3. Using Windows Event IDs to investigate authentication and privilege changes.
4. Understanding the difference between Windows Logon Types.
5. Correlating endpoint activity with network telemetry.
6. Using Zeek to investigate connection metadata.
7. Reconstructing an incident timeline.
8. Avoiding unsupported conclusions when interpreting security events.

The most important takeaway is that effective incident investigation requires correlation and context, not simply identifying individual suspicious events.

---

## ⚖️ Disclaimer

This project is based on a simulated cybersecurity training environment.

It is intended exclusively for educational purposes and as a demonstration of practical SOC investigation skills.

No real organization, production infrastructure, credentials, or customer data are represented.

---

<p align="center">
  <b>🔐 Blue Team | SOC Analysis | Continuous Learning</b>
  <br>
  <i>Learning to detect, investigate, correlate, and respond.</i>
</p>
