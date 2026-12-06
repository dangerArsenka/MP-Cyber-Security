# Challenge of the Week 9: Northwind Before the Holidays

## Scenario

Northwind Health is a fictional 120-person US healthcare SaaS company that stores electronic protected health information (ePHI) for approximately 400 clinics. This challenge investigates a threat-intelligence advisory about a phishing campaign targeting US healthcare organizations and delivering information-stealing malware.

**Task:** Triage nine indicator hits from the previous 14 days, identify the incidents requiring action, assess failed controls, develop a behaviour-based hunt, and provide a concise manager update.

> **Training note:** Northwind Health, its staff, vendors, domains, IP addresses and file hashes are fictional and used for training only.

---

## 1. Triage all nine hits

| # | Classification | Evidence |
|:-:|:--------------:|:---------|
| 1 | **False positive** | The DNS lookup originated from `NW-TIP-01`, Northwind's threat-intelligence platform, shortly after the advisory arrived. This is consistent with automated IOC enrichment, not an employee endpoint contacting the C2 domain. |
| 2 | **False positive** | The lookup also originated from `NW-TIP-01` as part of automated advisory enrichment, rather than from an employee workstation. |
| 3 | **False positive** | `192.0.2.80` is a shared CDN address. The 4,812 connections came from 61 laptops and involved ordinary websites; none of the requests referenced an advisory domain. |
| 4 | **Real - act now** | A phishing email containing the lookalike Northwind portal domain was delivered to 14 mailboxes, mostly in Billing. Thirteen copies remain in inboxes, leaving employees exposed to the malicious link. |
| 5 | **Real - act now** | K. Osei loaded the phishing login page and submitted the form using `POST /login`. The subsequent redirect to the legitimate portal does not undo the credential submission and the credentials may have been stolen. |
| 6 | **Real - act now** | K. Osei had a successful portal sign-in from a commercial VPN IP rather than her usual Ohio location. MFA was satisfied by an approved push, making this suspicious when correlated with the phishing interaction in previous hit. |
| 7 | **Blocked** | EDR quarantined `InvoiceViewer.exe` before it ran on `NW-LT-0522`. The available evidence indicates that execution was prevented. |
| 8 | **Real - act now** | `NW-LT-0440` has made recurring HTTPS connections to the known C2 domain and IP every 300 seconds since 27 November with 813 connections so far and activity still ongoing. EDR has raised no alert. |
| 9 | **Blocked** | The email sandbox opened the attachment in an isolated environment, classified it as malicious and observed connections to the C2 indicators. This is sandbox analysis, not evidence that the attachment executed on an employee endpoint. |

> **Summary:** 4 real hits requiring action, 2 blocked hits and 3 false positives. Hits 5 and 6 should be correlated as one suspected account-compromise incident.

---

## 2. Today's top three priorities

### Priority 1 - Active C2 communication on `NW-LT-0440`

- **Evidence:** The endpoint has communicated with known C2 infrastructure every 300 seconds since 27 November. There have been 813 connections - activity is ongoing and EDR has not alerted.
- **First containment step:** Isolate `NW-LT-0440` from the network using EDR and save available forensic evidence.
- **Next actions:** Identify the process responsible for the connections; collect process, network, file and persistence evidence; assess possible access to browser credentials, cookies and other sensitive data; search for similar behaviour on other endpoints.

### Priority 2 - Suspected compromise of K. Osei's account

- **Evidence:** K. Osei submitted credentials to the phishing page, followed by a successful sign-in from a commercial VPN IP and an approved MFA push. Her normal sign-in location is Ohio.
- **First containment step:** Revoke active sessions and refresh tokens, temporarily block or disable the account during investigation.
- **Next actions:** Reset the password; review authentication, session and portal activity; investigate what was actually done from her account, what data was accessed and possibly exported; contact K. Osei through a verified channel and review/re-register her MFA method if appropriate.

### Priority 3 - Phishing email delivered to 14 mailboxes

- **Evidence:** The phishing email reached 14 mailboxes, mostly in Billing and 13 of them remain in inboxes.
- **First containment step:** Quarantine or delete all identified copies from employee mailboxes + block the sender.
- **Next actions:** Search mailboxes for the same sender, subject, URL and attachment; block the malicious domain on email gateway and web-proxy levels; identify recipients who clicked the link or submitted credentials, downloaded or executed the malicious attachments.

---

## 3. What failed?

### Control failure 1 - Phishing / Proxy protection

- **Evidence:** The email gateway delivered a phishing email containing a malicious lookalike portal URL to 14 mailboxes, with 13 copies still present. The web proxy also allowed the user to access the phishing website and submit user's credentials.
- **Assessment:** Email security controls failed to quarantine the phishing message before it reached employees. Additionally, web proxy controls did not prevent access to the malicious website, allowing the user to submit credentials.
- **Improvements:** The identified IOCs could have been added to both systems. The email gateway could have quarantined messages containing the malicious URL, while the web proxy could have blocked access to the phishing domain.

### Control failure 2 - EDR behavioral detection and monitoring

- **Evidence:** `NW-LT-0440` has made 813 recurring HTTPS connections to known C2 infrastructure at 300-second intervals, but EDR has raised no alert.
- **Assessment:** Endpoint detection did not identify or alert on suspicious recurring outbound communication. This may indicate a behavioral-detection or configuration gap that requires investigation/tunning.
- **Improvements:** Implement behavioral detections for periodic outbound connections, especially when they originate from unusual processes or endpoints and occur at regular intervals.

### Why would searching only for the advisory's file hash miss hit 8?

A SHA-256 hash identifies a particular file version. Hit 8 is evidence of network behaviour: recurring HTTPS connections every 300 seconds to C2 infrastructure. The endpoint may be running a modified malware version with a different hash, but with the same behaviour. A search for the original hash would not necessarily find it, so behavioral detection is needed in addition to file-hash matching.

---

## 4. The hunt - detect a new malware version without its hash, domain or IP

### Hypothesis

> An infected endpoint may run an unusual or previously unseen process that repeatedly initiates outbound HTTPS connections at approximately 300-second intervals. The process may also originate from a user-writable directory(Downloads, Temp, etc).

### Hunt logic

1. Collect endpoint network-connection telemetry and process execution events.
2. Group outbound HTTPS connections by endpoint, user and originating process.
3. Identify processes making repeated connections at approximately 300-second intervals over an extended period.
4. Prioritise processes running from Downloads, Temp or other user-writable locations and processes that are unsigned, uncommon or newly observed.
5. Correlate the network activity with process creation, parent-child process relationships.
6. Investigate endpoints where multiple aspects occur together; no need to treat periodic HTTPS traffic alone as proof of malware.

### Expected false positives and how to reduce them

**Expected false positives:** EDR agents, software update services, backup agents, monitoring tools and other similar applications may make regular HTTPS connections.

**Reducing false positives:**

- Validate and allowlist approved, signed enterprise applications where appropriate.
- Exclude known legitimate update and monitoring services only after validation.

> Periodic HTTPS traffic alone is not a malware verdict. Periodic HTTPS combined with suspicious process execution and/or credential-access behaviour has a much higher investigation priority.

---

## 5. Manager update

> I investigated all nine IOC hits: 3 were false positives, 2 were successfully contained and 4 require immediate action.  
> The highest priority is `NW-LT-0440`, which is actively connecting to known C2 infrastructure every 300 seconds without triggering EDR alerts.  
> K. Osei's credentials may have been compromised through phishing, followed by a suspicious successful VPN login with MFA approval.  
> The phishing email also reached 14 mailboxes, with 13 copies still present; immediate mailbox quarantine is required - account/session containment is also required if the users interacted with malicious links/attachments in the emails.  
> I recommend investigating the EDR detection gap and Phishing incidents, while implementing continuous behavioral hunting for periodic HTTPS connections.

---

## 6. Bonus - MFA fatigue

The most likely explanation is that an attacker obtained K. Osei's password, potentially through the phishing page and attempted to sign in. The authentication system sent an MFA push notification to her phone and she approved it, possibly believing it was legitimate or attempting to dismiss an unexpected prompt. The attacker then completed the sign-in. K. Osei may say she did not initiate a sign-in herself: approving an MFA prompt does not mean she initiated the underlying authentication.

This is consistent with an MFA-push abuse scenario, potentially MFA fatigue (push bombing), but the available evidence shows only one approved push. The logs would need to be checked for repeated prompts before concluding that MFA fatigue specifically occurred.

**Setting that would have helped prevent it:** Number matching makes blind approval of push notifications harder by requiring the user to enter or select a number displayed during sign-in.

Resource, where I've read about the MFA Fatigue - <https://deertech.com/mfa-is-necessary-not-sufficient/>
</param>