# Northwind Health — Challenge of the Week 8: The Rule That Cried Wolf

> **Path:** SOC  
> **Focus:** Grouping noisy alerts, identifying suspicious activity, and tuning a detection rule without losing visibility.  
> **Scenario date:** 23 November 2026  
> **Log period:** Monday, 16 November – Sunday, 22 November 2026  
> **Timezone:** GMT  
> **Environment:** Fictional training scenario

## Executive summary

The `LARGE-UPLOAD-01` detection rule generated 24 alerts in one week because it alerts whenever an internal host sends more than 500 MB to an external destination within one hour.

Grouping the alerts by source host and destination produces **9 distinct activity groups**. Of these, **7 groups (21 alerts)** match the approved destinations and expected business activity described in the scenario. Two groups require investigation:

1. `NW-RPT-01` → `198.51.100.77`: an unusual 1,420 MB transfer from a reporting server whose historical internet traffic was less than 5 MB per day.
2. `NW-LT-0447` → `drive.freefilebox.example`: two large transfers to an unapproved personal file-sharing service by a Finance employee who had gave notice.

The recommended tuning is to retain the 500 MB threshold and suppress only well-defined, expected business activity using multiple conditions (source, destination, process/account, role and schedule). Under the supplied data, this would suppress 21 alerts and retain 3 for investigation.

---

# 1. Challenge brief

## Challenge of the Week 8: Northwind Cleans Up

Northwind Health is a 120-person US healthcare SaaS company that stores patient data (ePHI) for around 400 clinics.

The challenge focuses on internal security risks: a detection rule that has become noisy and is being ignored, policies that are not followed, unapproved applications, and a deployment that is about to go live.

### How the challenge works

1. Complete the work using the information provided in the challenge. No lab or deployment is required.
2. Submit the answer as a reply in the challenge thread by the stated deadline.
3. Review two other submissions against the rubric and provide one sentence of feedback for each.
4. Compare the submission with the model answer when it is published.

### Scoring rubric

Each category is scored from 1 to 5:

- **Accuracy:** Did the analysis identify what actually matters?
- **Reasoning:** Did it explain why, rather than only what?
- **Communication:** Could a busy manager understand the result in 60 seconds?

> Northwind Health, its staff, vendors, domains and IP addresses are fictional and used for training only.

## SOC challenge: The Rule That Cried Wolf

**Skill tested:** Grouping noisy alerts, finding the ones that matter, and tuning a detection rule without making the environment blind.

### Ticket from the manager

> "Our 'large upload' rule fired 24 times last week, and the team has started ignoring it. I think that's dangerous. Can you go through last week's alerts, tell me which ones matter, and fix the rule so it's useful again without making us blind?"

### Detection rule in scope

**Rule name:** `LARGE-UPLOAD-01`

**Current logic:** Alert when any internal host sends **more than 500 MB** to an external destination within one hour.

### Known environment context

#### Approved destinations

| Destination | Approved purpose |
|---|---|
| `backup.vaultly.example` | Backup |
| `registry.buildhub.example` | Software build images |
| `video.clipshare.example` | Webinar videos — Marketing only |
| `demo.webconf.example` | Customer demo recordings — Sales |
| `payroll.paywise.example` | Payroll |
| `git.codehost.example` | Source code |
| `sftp.clinicgroup-a.example` | Weekly billing export every Friday at 06:00, change ticket `CHG-4388` |

Additional facts:

- `drive.freefilebox.example` is a personal file-sharing site and is **not approved**.
- `198.51.100.77` belongs to a hosting provider. Northwind has no contract with it.
- The nightly backup normally sends about 40 GB at around 02:00 every night.
- `NW-RPT-01` is an internal reporting server. Over the last 90 days it has sent less than 5 MB a day to the internet, only to the operating-system update server. It has **no EDR agent**.
- HR says `a.novak` (Finance) gave notice on Monday, 16 November. Their last day is Friday, 27 November.

---

# 2. Original alert data

The following table reproduces the 24 alerts provided in the challenge. Times are in GMT.

| # | Day, time | Source host | Role | Destination | MB sent | Context from the logs |
|---:|---|---|---|---|---:|---|
| 1 | Mon 16 02:12 | NW-BKP01 | Backup server | `backup.vaultly.example` | 39,800 | Process: vaultly-agent, scheduled job |
| 2 | Mon 16 10:14 | NW-CI01 | Build server | `registry.buildhub.example` | 820 | Account: svc-ci, process: docker push |
| 3 | Mon 16 13:20 | NW-MAC-0212 | Marketing laptop | `video.clipshare.example` | 1,150 | Browser, user t.brooks |
| 4 | Mon 16 17:02 | NW-HR-APP | HR app server | `payroll.paywise.example` | 580 | Account: svc-payroll, scheduled job |
| 5 | Tue 17 02:12 | NW-BKP01 | Backup server | `backup.vaultly.example` | 40,450 | Process: vaultly-agent, scheduled job |
| 6 | Tue 17 14:30 | NW-CI01 | Build server | `registry.buildhub.example` | 905 | Account: svc-ci, process: docker push |
| 7 | Tue 17 15:10 | NW-MAC-0212 | Marketing laptop | `video.clipshare.example` | 1,350 | Browser, user t.brooks |
| 8 | Tue 17 16:20 | NW-DEV-0931 | Developer laptop | `git.codehost.example` | 612 | git push, user r.cho |
| 9 | Wed 18 02:12 | NW-BKP01 | Backup server | `backup.vaultly.example` | 41,200 | Process: vaultly-agent, scheduled job |
| 10 | Wed 18 10:02 | NW-LT-0215 | Sales laptop | `demo.webconf.example` | 610 | Browser, user m.dube |
| 11 | Wed 18 11:05 | NW-CI01 | Build server | `registry.buildhub.example` | 870 | Account: svc-ci, process: docker push |
| 12 | Wed 18 16:42 | NW-CI01 | Build server | `registry.buildhub.example` | 940 | Account: svc-ci, process: docker push |
| 13 | Wed 18 22:41 | NW-LT-0447 | Finance laptop | `drive.freefilebox.example` | 2,140 | Browser, user a.novak, home internet connection |
| 14 | Thu 19 11:40 | NW-MAC-0212 | Marketing laptop | `video.clipshare.example` | 2,210 | Browser, user t.brooks |
| 15 | Thu 19 15:20 | NW-CI01 | Build server | `registry.buildhub.example` | 880 | Account: svc-ci, process: docker push |
| 16 | Thu 19 23:05 | NW-LT-0447 | Finance laptop | `drive.freefilebox.example` | 1,960 | Browser, user a.novak, home internet connection |
| 17 | Fri 20 02:12 | NW-BKP01 | Backup server | `backup.vaultly.example` | 40,100 | Process: vaultly-agent, scheduled job |
| 18 | Fri 20 06:04 | NW-APP-03 | Billing app server | `sftp.clinicgroup-a.example` | 640 | Account: svc-export, SFTP |
| 19 | Fri 20 09:55 | NW-CI01 | Build server | `registry.buildhub.example` | 910 | Account: svc-ci, process: docker push |
| 20 | Fri 20 10:01 | NW-LT-0215 | Sales laptop | `demo.webconf.example` | 640 | Browser, user m.dube |
| 21 | Fri 20 14:05 | NW-MAC-0212 | Marketing laptop | `video.clipshare.example` | 1,780 | Browser, user t.brooks |
| 22 | Sat 21 02:12 | NW-BKP01 | Backup server | `backup.vaultly.example` | 41,900 | Process: vaultly-agent, scheduled job |
| 23 | Sat 21 04:20 | NW-RPT-01 | Reporting server | `198.51.100.77` | 1,420 | Process unknown (no EDR agent), no signed-in user |
| 24 | Sun 22 02:12 | NW-BKP01 | Backup server | `backup.vaultly.example` | 38,700 | Process: vaultly-agent, scheduled job |

---

# 3. Deliverable 1 — Group the alerts

The alerts were grouped by the combination of **Source host + Destination**. Repeated alerts with the same source and destination are treated as one activity group with a count showing how many times the activity appeared.

| Source host | Destination | Alert count | Classification | Evidence |
|---|---|---:|---|---|
| `NW-BKP01` | `backup.vaultly.example` | 6 | **Benign** | Approved backup destination. The backup server transferred approximately 40 GB around 02:00 using the expected `vaultly-agent` process. |
| `NW-CI01` | `registry.buildhub.example` | 6 | **Benign** | Approved software registry. The build server used the `docker push` process to upload build images. |
| `NW-MAC-0212` | `video.clipshare.example` | 4 | **Benign** | Approved destination for Marketing webinar videos. The source is a Marketing laptop. |
| `NW-HR-APP` | `payroll.paywise.example` | 1 | **Benign** | Approved payroll destination. The transfer used the expected `svc-payroll` account. |
| `NW-DEV-0931` | `git.codehost.example` | 1 | **Benign** | Approved source code repository. The developer laptop performed a `git push` - doesn't look suspicious  |
| `NW-LT-0215` | `demo.webconf.example` | 2 | **Benign** | Approved destination for Sales demo recordings. The source is a Sales laptop. |
| `NW-LT-0447` | `drive.freefilebox.example` | 2 | **Investigate** | The destination is an unapproved personal file-sharing service. The Finance user `a.novak` had submitted the notice previously. Two transfers of 2,140 MB and 1,960 MB occurred outside working hours. |
| `NW-APP-03` | `sftp.clinicgroup-a.example` | 1 | **Benign** | Approved destination for the weekly billing export. The transfer occurred Friday at 06:04 using `svc-export`, consistent with the 06:00 schedule and change ticket `CHG-4388`. |
| `NW-RPT-01` | `198.51.100.77` | 1 | **Investigate** | The reporting server historically sent less than 5 MB per day to the internet, only to its OS update server. It suddenly transferred 1,420 MB to an unapproved external IP. The process is unknown, no user was signed, so this activity looks suspicious. |

**Group count check:**

- 9 unique source-host/destination groups.
- 7 benign groups containing 21 alerts.
- 2 investigate groups containing 3 alerts.
- Total: 24 alerts.

---

# 4. Deliverable 2 — Investigation priorities

The two groups I would investigate first are `NW-RPT-01` and `NW-LT-0447`.

## Priority 1 — `NW-RPT-01` → `198.51.100.77`

### Why this is a priority

- The reporting server sent 1,420 MB to an external hosting-provider IP with which Northwind has no contract.
- Its historical baseline for internet traffic was less than 5 MB per day over the previous 90 days.
- The process responsible for the transfer is unknown.
- No user was signed in.
- The server has no EDR agent, reducing actual visibility.

This is a significant deviation from the server's normal behaviour. It could indicate unauthorized data transfer, malware activity or another unexpected process. The available evidence does not yet prove data exfiltration, so we should still treat it as potential security incident

### First checks

I would first review proxy and network traffic logs around the transfer time to identify the connection details. Also the user, who initiated this activity must be identified, so I would probably check the logs on the server itself, not using the EDR as we don't have one on it. If DLP is available, I would use it to determine whether any sensitive data may have been transferred.

## Priority 2 — `NW-LT-0447` → `drive.freefilebox.example`

### Why this is a priority

- `drive.freefilebox.example` is a personal file-sharing service and is not approved by Northwind.
- The source is a Finance laptop, and the activity is associated with user `a.novak`.
- HR confirmed that the employee submitted his notice on Monday, 16 November with a last working day of Friday, 27 November.
- Two large transfers occurred after the notice outside normal working hours

The combination of an unapproved personal file-sharing destination, large transfers, non-working hours and the leaving employee raises the risk of insider-related data exfiltration. However, the logs do not identify the contents of the transferred files, so this remains a suspicion rather than a confirmed incident as the user can export personally-related files, which don't posses any risk to company.

### First checks

If available, I would review DLP logs to identify which files or data were uploaded and whether they contained any financial/sensitive information, which belongs to the company. I would also examine endpoint activity logs to determine which files the user accessed before the transfers.

---

# 5. Deliverable 3 — Tune `LARGE-UPLOAD-01`

## Proposed rule logic

I would keep the original detection threshold:

> Alert when an internal host sends more than 500 MB to an external destination within one hour.

I would then introduce **narrow, context-based exceptions** for verified business activity. An exception should match the expected combination of source host or role, destination, process or account, and schedule. It should not be based on the destination alone - a set of several arguments is required as I mentioned previously.

### Proposed exceptions

| Expected activity | Conditions required for suppression |
|---|---|
| Nightly backup | Source `NW-BKP01`, destination `backup.vaultly.example`, expected `vaultly-agent` process and scheduled backup around 02:00. |
| Software image uploads | Source `NW-CI01`, destination `registry.buildhub.example`, process `docker push`. |
| Marketing webinar uploads | Marketing-managed source devices, destination `video.clipshare.example`. |
| Payroll processing | Source `NW-HR-APP`, destination `payroll.paywise.example`, account `svc-payroll` and scheduled job. |
| Source code uploads | Approved developer source device, destination `git.codehost.example` and expected `git push` activity. |
| Sales demo recordings | Sales-managed source devices, destination `demo.webconf.example`. |
| Weekly billing export | Source `NW-APP-03`, destination `sftp.clinicgroup-a.example`, account `svc-export`, SFTP activity around Friday 06:00 associated with change ticket `CHG-4388`. |

### Conditions that must still alert

- Any transfer to `drive.freefilebox.example`, because it is not an approved destination.
- Any transfer from `NW-RPT-01` to `198.51.100.77`, because the destination is not approved and the activity is far outside the server's historical baseline.
- Activity to an approved destination when the source, process, account, role or schedule does not match the approved pattern.
- New or unknown external destinations that exceed the threshold.

## Expected alert volume after tuning

Based on the 24 supplied alerts and the proposed exceptions:

| Result | Alerts |
|---|---:|
| Expected business activity suppressed | 21 |
| Alerts retained for investigation | 3 |
| Original alerts | 24 |

The three retained alerts are:

- Alert #13 — `NW-LT-0447` → `drive.freefilebox.example`
- Alert #16 — `NW-LT-0447` → `drive.freefilebox.example`
- Alert #23 — `NW-RPT-01` → `198.51.100.77`

## Why simply increasing the threshold would not work

Increasing the threshold would reduce noise, but it would also hide potentially malicious transfers.

The backup transfers range from **38,700 MB to 41,900 MB**, while the two suspicious Finance transfers are **2,140 MB and 1,960 MB** and the Reporting Server transfer is **1,420 MB**.

If the threshold were raised above 41,900 MB to stop the recurring backup alerts, the rule would no longer detect the suspicious Finance and Reporting Server transfers. Even a much smaller increase could suppress other potentially important transfers.

Therefore, the better solution is to retain the 500 MB threshold and exclude only known, validated business activity using specific contextual conditions. This reduces false positives without losing visibility into unexpected transfers.

---

# 6. Deliverable 4 — Blind spot

The tuned rule could miss **low-and-slow data exfiltration**.

For example, an attacker could transfer 400 MB every hour to an external destination. Each individual transfer would remain below the 500 MB threshold, so the rule would not trigger.

### Compensating control

I would probably recommend data-transfer monitoring over longer periods e.g as 12/24 hours in order to identify unusual upload volumes from a source host. This provides an additional layer of detection for activity that stays below the hourly threshold.

---

# 7. Bonus — Missing expected alert

The expected nightly backup transfer from `NW-BKP01` is missing on **Thursday, 19 November, around 02:00 GMT**.

### Evidence

The table contains backup alerts for:

- Monday, 16 November — 39,800 MB
- Tuesday, 17 November — 40,450 MB
- Wednesday, 18 November — 41,200 MB
- Friday, 20 November — 40,100 MB
- Saturday, 21 November — 41,900 MB
- Sunday, 22 November — 38,700 MB

There is no corresponding backup alert for Thursday, 19 November around 02:00, despite the scenario stating that the nightly backup normally sends approximately 40 GB every night.

### What could this mean?

I have several possible explanations:

1. The scheduled backup job did not run or failed.
2. The backup completed, but the network transfer failed.
4. The relevant network logs were not collected.
5. The detection rule or its data source failed to generate the expected alert.

The missing alert doesn't prove that the backup itself failed. It indicates that expected activity is absent from the alert data and needs validation.