
# Splunk SIEM Fundamentals & Ransomware Log Investigation


# 1. Aim

The objective of this practical is to learn how to work practically with Splunk as a SIEM solution. This practical is concerned with performing searches and analyses on security logs and then using the information to investigate a web attack as well as Conti ransomware attack.

# 2. Objectives

By completing these practicals, I aimed to:

1. Learn the functionality of Splunk and its use as a SIEM tool.
2. Use Splunk Search & Reporting and review available log data.
3. Use SPL to query and analyze security events.
4. Locate any suspicious IP addresses and unusual Web activity.
5. Study the method of attacks including automated SQL injection and path traversal.
6. Analyze firewall logs to determine any communication with attackers' infrastructure.
7. Analyze a case of ransomware based on Sysmon, Windows and IIS logs.
8. Determine IOCs such as file paths, hashes, command strings and Web shells.
9. Combine multiple log data to determine the attack scenario.
10. Explain the results of security analysis.

# 3. What I Understood (Pre-Lab Summary)

## 3.1 What is Splunk / a SIEM, and why does it matter here?

Splunk is a platform that allows security and IT teams to collect, search and analyse machine-generated data such as logs. As a SIEM, it can bring security information together and help analysts identify unusual activity and investigate incidents.

For these practicals, Splunk is useful because the evidence of the simulated attacks is contained within different log sources. By searching and correlating these events, I can move from an initial suspicion to specific evidence about what the attacker did.

## 3.2 What is the scenario in each lab?

### Lab 1 — Splunk Basics: “Did you SIEM?”

The first lab involves investigating suspicious activity against the Best Festival Company (TBFC). The investigation uses web traffic and firewall logs to identify the suspected attacker, establish the main attack period, identify attack techniques and determine whether data was transferred from a compromised server to the attacker's infrastructure.

### Lab 2 — Conti Ransomware Investigation

The second lab investigates a simulated Conti ransomware incident affecting an Exchange server. Employees are unable to access Outlook, the Exchange administrator cannot access the Exchange Admin Center, and suspicious `readme.txt` files are found on the server. Splunk is used to investigate the activity and identify evidence left by the attacker.

## 3.3 What is Conti ransomware, in brief?

Conti was a ransomware operation associated with attacks in which attackers compromised systems and encrypted files for extortion. In this practical, the focus is on identifying the evidence left behind during a simulated compromise using Splunk logs.


# Procedure - Lab 1: Splunk Basics (“Did you SIEM?”)

The first practical focused on investigating suspicious web activity using Splunk. I used the Search & Reporting interface to examine web traffic and firewall logs. SPL searches were used to filter relevant events and identify evidence related to the simulated attack.

## 5.1 Identifying the Attacker IP Address

I first examined web traffic for requests that did not appear to originate from common web browsers. Browser user agents such as Mozilla, Chrome, Safari and Firefox were excluded so that unusual automated traffic could be investigated.

```spl
sourcetype=web_traffic user_agent!=*Mozilla* user_agent!=*Chrome* user_agent!=*Safari* user_agent!=*Firefox* | stats count by client_ip | sort -count
```

The search grouped the suspicious requests by `client_ip` and sorted them according to the number of requests. The IP address with the highest number of suspicious requests was:

```text
198.51.100.55
```

This address was therefore identified as the primary source of the suspicious traffic.

**Screenshot 1:**  

![alt text](screenshots/fig1.png)

## 5.2 Determining the Peak Traffic Day

I then analysed the web events over time to determine when the largest volume of activity occurred.

```spl
sourcetype=web_traffic | timechart span=1d count | sort -count
```

The highest volume of web activity occurred on:

```text
2025-10-12
```

This date represents the main period of activity identified in the web traffic logs.

**Screenshot 2:**  

![alt text](screenshots/fig2.png)

## 5.3 Counting Havij Activity

The investigation then focused on automated SQL injection activity. The web logs contained a `user_agent` value associated with the Havij SQL injection tool.

```spl
sourcetype=web_traffic user_agent="*Havij*" | stats count
```

The search returned:

```text
993 events
```

This indicates extensive Havij-related activity during the investigation period.

**Screenshot 3:**  

![alt text](screenshots/fig3.png)

## 5.4 Identifying Path Traversal Attempts

I next searched for evidence of directory traversal. Path traversal attempts commonly contain sequences such as `../..`.

```spl
sourcetype=web_traffic path="*..\/..\/*" | stats count
```

The search identified:

```text
658 attempts
```

This showed that directory traversal was another technique used during the simulated attack.

**Screenshot 4:**  

![alt text](screenshots/fig4.png)

## 5.5 Investigating C2 Communication and Data Transfer

The final stage involved examining firewall logs. The investigation focused on traffic from the compromised server:

```text
10.10.1.5
```

to the attacker/C2 address:

```text
198.51.100.55
```

I used the following search:

```spl
sourcetype=firewall_logs src_ip="10.10.1.5" dest_ip="198.51.100.55" action="ALLOWED" | stats sum(bytes_transferred)
```

The result was:

```text
126167 bytes
```

This is approximately 123 KB of data transferred from the compromised server to the attacker's C2 infrastructure.

**Screenshot 5:**  

![alt text](screenshots/fig5.png)

And i completed the lab.

![alt text](screenshots/fig6.png)

# Procedure — Lab 2: Conti Ransomware Investigation

The second practical involved investigating a simulated Conti ransomware incident. The investigation used Splunk to identify the ransomware, examine its file activity, trace attacker commands and processes, locate a web shell and identify the vulnerabilities associated with the exploit.

## 6.1 Identifying the Ransomware Location

I started by investigating file creation events in the Sysmon logs. Sysmon Event ID 11 was relevant because it records file creation activity.

After examining the `Image` field, I found a suspicious `cmd.exe` executable in an unusual location:

```text
C:\Users\Administrator\Documents\cmd.exe
```

The location was suspicious because the executable was stored in the Administrator's Documents directory rather than its normal Windows system directory.

**Screenshot 6:**  
![alt text](screenshots/Lab2-fig1.png)


## 6.2 Identifying the Sysmon Event ID

The Sysmon event associated with the file creation was:

```text
Event ID 11
```

Event ID 11 represents a **File Create** event and was used to investigate the suspicious executable.



## 6.3 Finding the Ransomware MD5 Hash

After locating the suspicious executable, I examined its event fields and searched for the MD5 value.

The hash identified was:

```text
290C7DFB01E50CEA9E19DA81A781AF2C
```

This value can be used as an indicator of compromise when searching for the same file elsewhere.

**Screenshot 7:**  
![alt text](screenshots/Lab2-fig2.png)

## 6.4 Identifying the Repeatedly Saved File

I filtered the file creation events associated with the suspicious executable and examined the `TargetFileName` field.

The file found in multiple folder locations was:

```text
readme.txt
```

The repeated presence of this file was consistent with the ransomware scenario because the file represented the ransom note.

**Screenshot 8:**  
![alt text](screenshots/Lab2-fig3.png)

## 6.5 Identifying the New-User Command

I investigated the `CommandLine` field to identify commands used by the attacker to create an additional account.

The command found in the logs was:

```text
net user /add securityninja hardToHack123$
```

This command creates a local account named `securityninja`. Creating an additional account can give an attacker another method of accessing the compromised system.

**Screenshot 9:**  
![alt text](screenshots/Lab2-fig4.png)

## 6.6 Investigating Process Migration

The investigation then examined Sysmon Event ID 8, which records CreateRemoteThread activity. This was used to investigate process migration.

The migrated process image was:

```text
C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
```

The original process image was:

```text
C:\Windows\System32\wbem\unsecapp.exe
```

This provided evidence of process manipulation after the attacker gained access to the system.

**Screenshot 10:**  
![alt text](screenshots/Lab2-fig5.png)

## 6.7 Identifying the Process Used for System Hashes

Further examination of the process activity identified:

```text
C:\Windows\System32\lsass.exe
```

LSASS is a legitimate Windows process involved in authentication and credential handling. Its involvement was therefore important during the investigation of the attack.


## 6.8 Identifying the Web Shell

The investigation was then moved to the IIS logs to examine suspicious web activity. I filtered the relevant events and looked for `.aspx` resources in the `cs_uri_stem` field.

A suspicious ASP.NET file was identified:

```text
i3gfPctK1c2x.aspx
```

This file was identified as the web shell deployed during the attack.



## 6.9 Identifying the Web Shell Command Line

After finding the web shell, I searched for events associated with the filename and examined the `CommandLine` field.

The command line identified was:

```text
attrib.exe -r \\win-aoqkg2as2q7.bellybear.local\C$\Program Files\Microsoft\Exchange Server\V15\FrontEnd\HttpProxy\owa\auth\i3gfPctK1c2x.aspx
```

This command removed the read-only attribute from the suspicious `.aspx` file located within the Exchange web directory.

**Screenshot 11:**  
![alt text](screenshots/Lab2-fig6.png)

## 6.10 Identifying the CVEs

The final investigation task was to identify the three CVEs associated with the exploit.

The three vulnerabilities identified were:

```text
CVE-2020-0796
CVE-2018-13374
CVE-2018-13379
```


#  Questions

## 1. What is the difference between an index, a sourcetype, and a field in Splunk?

The **index** is where the indexed events are stored. The **sourcetype** indicates the format of the data in an event. The **field** is one piece of data that is parsed from an event.

For instance, `index=main` tells us the index being queried, `web_traffic` may tell us the format of the web log file, and fields like `client_ip`, `user_agent` and `CommandLine` include specific data in an event.

## 2. What does the pipe (`|`) operator do in SPL, and why is it central to how Splunk searches work?
The piping operator takes the result of one SPL command and gives it as an input to another command. This helps in constructing a search query in a modular way.

For instance:

```spl
sourcetype=web_traffic | stats count by client_ip
```

Here, the former part retrieves the web traffic events, whereas the `stats` command operates on the latter.

The pipe is crucial as it helps combine multiple commands like filter, count, sort, stats and visualization commands.

## 3. What is the purpose of the “Interesting Fields” panel, and how did it help you during this investigation?

The Interesting Fields panel highlights those fields which can be useful or common within the events received. This was very helpful to know about the important things without having to look at each event individually.

In the course of my investigation, certain fields like `client_ip`, `user_agent`, `Image`, `TargetFileName` and `CommandLine` proved to be very useful.

## 4. Why is choosing the correct time range important in Splunk, and what could go wrong if it's set incorrectly?

Time duration sets out the events that are considered in the search. The choice of an insufficient time period will result in the exclusion of vital evidence from consideration and an incomplete attack timeline.

At the same time, too wide of a time duration will provide irrelevant information and make the process of analysis even harder.

In the case of the initial analysis performed in these labs, choosing the time period "All time" allowed including all the available evidence.

## 5. How would you make a search you wrote today reusable as an alert that fires automatically in the future?

The SPL search will be saved as an alert in Splunk as a scheduled alert. The time period and frequency of such searches can be specified. Also, one can set a condition for triggering the alert.

As an illustration, a search for finding suspicious requests can be scheduled to run periodically and trigger an alert based on some threshold value of matching events.

## 6. Why did the analyst pivot from Sysmon logs to IIS logs (and back) during the investigation? What does each log source tell you that the other doesn't?

The analyst switched from Sysmon to IIS logs since they offer two separate sets of evidence.

Firstly, Sysmon gives details of endpoint behavior in the form of process execution, files creation, executable locations, hashes and commands line executed.

IIS logs give details of incoming requests made to the web server. They enabled the detection of suspicious web requests and the `aspx` web shell used.

Using both helped link web-based activity with direct activity on the compromised Windows server.

## 7. Why do attackers use process migration/injection (e.g. into a legitimate process) instead of just running their tools directly?

The use of process migration or process injection will enable the attacks to hide their operations as part of the system activities. It will enable them to operate using the legitimate process so that their activities blend with the system activities.

It will also enable the attackers to carry out their activities using processes with access privileges. The process migration activities in this investigation gave indications of the attackers' post-compromise activities.


# 8. Conclusion

This practical was aimed at providing practical experience in applying Splunk for security monitoring and investigating security incidents.

In Lab 1, I investigated web traffic and firewall logs to find out the IP address of the suspected attacker, the main day when the attack took place, SQL injection attacks caused by Havij, path traversal and communication between the hacked server and the C2 address.

Lab 2 offered a deeper investigation of ransomware attack. After analyzing Sysmon logs and IIS-related data, I managed to detect the location of the suspicious ransomware and its MD5, `readme.txt` files, a user account created by the attacker, migration of processes, interaction with LSASS and ASP.NET web shell. I also identified three CVEs related to the exploited exploit.

In general, it can be said that conducting an investigation successfully depends not only on one event, but on analyzing several different evidences, since one log entry does not help in this process.


