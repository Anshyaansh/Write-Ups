# 🐙 Kraken — HTB Sherlock DFIR & Malware-Triage Write-Up

> **Scenario:** the SOC caught an emerging RAT variant early, before its C2 channel was fully established. Rapid containment stopped exfiltration. A forensic triage was then run to analyse persistence and C2 infrastructure and to extract IOCs for the threat-intel platform.
> **Evidence:** `Kraken.zip` → `Evidence.ad1` (AccessData logical image of a Windows 10 host, NTFS `C:\`, user `Administrator`).
> **Objective:** reconstruct the infection from one image — execution → dropped scripts → in-memory loaders → RAT → persistence → C2 — **without executing anything**.
> **Platform / difficulty:** Hack The Box Sherlocks · Medium · DFIR + malware analysis.

![Kraken solved](screenshots/28-solved-kraken.png)

Every task below has the same structure so you can reuse it as a mini-playbook:

| Block | What it gives you |
|---|---|
| **Answer** | the flag / value |
| **Evidence** | screenshot from my analysis (all images are in [`screenshots/`](screenshots/)) |
| **Concept** | why the artifact exists and what it proves |
| **Manual method** | how to find it with nothing but a viewer and a text editor |
| **FLARE VM tool** | the quickest tooling on a Windows 10 FLARE VM |
| **Pattern** | what to recognise next time |

---

## 📑 Table of contents

- [1. 🌐 Environment & evidence](#1--environment--evidence)
- [2. 🛠️ Analysis setup & time handling](#2--analysis-setup--time-handling)
- [3. 🧭 Attack summary](#3--attack-summary)
- [4. 🔍 Execution and first drops (Tasks 1–4)](#4--execution-and-first-drops-tasks-14)
- [5. 🧩 Deobfuscating the loader](#5--deobfuscating-the-loader)
- [6. 🔐 The loader and the encrypted payload (Tasks 5–8)](#6--the-loader-and-the-encrypted-payload-tasks-58)
- [7. 🧪 Static analysis of the RAT (Tasks 9–11)](#7--static-analysis-of-the-rat-tasks-911)
- [8. 📌 Persistence (Task 12)](#8--persistence-task-12)
- [9. 🕒 Master timeline (UTC)](#9--master-timeline-utc)
- [10. 🧾 IOCs](#10--iocs)
- [11. 🎯 MITRE ATT&CK mapping](#11--mitre-attck-mapping)
- [12. 🛡️ Detections & lessons learned](#12--detections--lessons-learned)
- [13. ⚠️ Limitations](#13--limitations)
- [14. ✅ Quick answer sheet](#14--quick-answer-sheet)
- [15. 📚 References](#15--references)

---

## 1. 🌐 Environment & evidence

| Item | Value |
|---|---|
| Evidence file | `Evidence.ad1` (inside `Kraken.zip`, password `hacktheblue`, 272 MB) |
| Image type | AccessData logical image (AD1), one NTFS volume (`C:\`) |
| User profile | `C:\Users\Administrator` |
| Collection scope | user profile, Windows folder, ProgramData, `$Recycle.Bin`, `$Extend` |
| Attack window | **2025-06-13, 14:43:27 – 14:43:41 UTC** |

### Artifacts that mattered
`Recent` shortcuts (`.lnk`) • file-system timestamps (Created / Modified / Accessed) • `%TEMP%` • user profile root • Startup folder • and three batch files that carried everything else.

---

## 2. 🛠️ Analysis setup & time handling

**Windows 10 FLARE VM toolbox used**

| Task | Tool | Typical command / action |
|---|---|---|
| Browse the AD1 image read-only | **FTK Imager** | *File → Add Evidence Item → Image File* |
| Timeline of the file system | **MFTECmd** + **Timeline Explorer** | `MFTECmd.exe -f '$MFT' --csv out --csvf mft.csv` |
| Parse a shortcut | **LECmd** | `LECmd.exe -f .\Conf.js.lnk` |
| Read the obfuscated batch | **Notepad++** (word wrap off) | search for lines starting `:::` and `:: ` |
| Decode / decrypt layers | **CyberChef** | *From Base64 → Decode text (UTF-16LE)*, *AES Decrypt → Gunzip* |
| Scripted decoding | **Python 3** + `pycryptodome` | script in [section 5](#5--deobfuscating-the-loader) |
| Identify files | **Detect It Easy (DIE)** | open the file, read detections |
| Read .NET code | **dnSpy / dnSpyEx** | `Ctrl+Shift+K` search, *Analyze → Used By*, Resources node |
| Strings | Sysinternals **strings** | `strings.exe -n 5 .\payload.exe` |
| Hashing / reputation | `Get-FileHash`, **VirusTotal** | `Get-FileHash <file> -Algorithm SHA1` |

> ⚠️ **Safety:** revert to a clean snapshot, use a Host-Only or disconnected network, exclude your working folder in Defender (decoded payloads *will* be flagged) and **never double-click anything from the image**. Every step in this write-up only *reads and decodes*.

### ⏱️ Time handling — read this before comparing screenshots

* **FTK Imager shows UTC.** The `Conf.js.lnk` row shows `13-06-2025 14:43:27`, and that is the value the room accepts.
* **Windows Explorer on my analysis VM shows local time (UTC+05:30).** The same Startup file shows **20:13** there, which is 14:43 + 5:30. See [Task 12](#8--persistence-task-12).
* FTK's File List prints dates as **DD-MM-YYYY**, so `13-06-2025` is 13 June 2025.

> **Pattern:** *Before you write a time in a report, find out which time zone the tool is displaying.* A 5:30 drift is the most common reason an answer is "almost right".

---

## 3. 🧭 Attack summary

```
 User opens Conf.js  (Recent\Conf.js.lnk written 14:43:27)
   │
   ▼
 %TEMP%\temp_993805.bat                               14:43:28   first dropped file
   │  copies itself
   ▼
 C:\Users\Administrator\dwm.bat                       14:43:29   look-alike of dwm.exe
   │  hidden PowerShell (base64 + junk "zxa" markers)
   ├─► AMSI / ETW patch  →  B8 00 00 00 00 C3          (scanner always returns 0)
   └─► reads the "::" line of dwm.bat
          ├─► asm0.exe  (.NET stub, empty Main)          decoy
          └─► asm1.exe  (.NET loader)
                 └─► resource  xxxxxxxxxxxxxxxxxxxxxxxxxxxx.exe   (AES-CBC + GZip)
                        └─► MasonClient1.exe (RAT) run from memory
                               ├─► mutex stored in  Territories
                               └─► C2  apostlejob3.duckdns.org:2468  (107.172.232.84)
 %APPDATA%\...\Startup\5c74.bat                       14:43:41   persistence
```

### Full incident narrative

At about **14:36 UTC on 13 June 2025** the user browsed book-themed content (`The_Art_Of_War.pdf.lnk`) and the Downloads folder, and a VMware drag-and-drop staging folder was created in their Temp folder — consistent with a file being moved into the VM. At **14:43:27** the user opened **`Conf.js`**, a script run by Windows Script Host; Windows recorded the open in `Recent\Conf.js.lnk`. One second later a 103 KB batch file, **`temp_993805.bat`**, appeared in `%TEMP%`, and at 14:43:29 it copied itself to **`C:\Users\Administrator\dwm.bat`**, named like the legitimate Desktop Window Manager process. The batch is hidden behind thousands of undefined `%variables%`; once they are stripped it launches a hidden PowerShell that first **patches the AMSI scanner in memory** (`B8 00 00 00 00 C3`, i.e. `mov eax,0 ; ret`) so later stages are not inspected. It then reads its own comment lines, which contain **two AES-CBC + GZip .NET assemblies**: an empty decoy (`asm0.exe`) and a loader (`asm1.exe`). The loader contains an **embedded, encrypted resource** that it decrypts with its own AES key and runs via `Assembly.Load` — a **VB.NET RAT** (`MasonClient1.exe` on VirusTotal) configured for **`apostlejob3.duckdns.org:2468`**. At **14:43:41** a third identical copy, **`5c74.bat`**, was written to the **Startup** folder for persistence. The scenario says containment came before communication was fully established, so no data theft is confirmed.

---

## 4. 🔍 Execution and first drops (Tasks 1–4)

### Task 1 — When was the malicious file executed?
**Answer:** `2025-06-13 14:43:27`

![Recent folder with Conf.js.lnk](screenshots/01-task1-recent-folder-conf-js-lnk.png)
*`Users\Administrator\AppData\Roaming\Microsoft\Windows\Recent` — `Conf.js.lnk` created and modified `13-06-2025 14:43:27`. The hex pane shows the shortcut's target, pointing into the Downloads folder.*

* **Concept:** when a user opens a file by double-click, Windows automatically creates a shortcut to it in the user's `Recent` folder. That `.lnk` is stamped at the moment of opening, which makes it a dependable execution artifact (alongside Jump Lists, Prefetch and UserAssist). Neighbouring shortcuts give context: `The_Art_Of_War.pdf.lnk` (14:36:41) and `Downloads.lnk` (14:36:43).
* **Manual method:** in FTK Imager open `Users\Administrator\AppData\Roaming\Microsoft\Windows\Recent`, click the **`Recent`** folder itself (not a sub-folder) so its files fill the File List, and read the *Date Created* of `Conf.js.lnk`.
* **FLARE VM tool:** FTK Imager for the listing; `LECmd.exe -f .\Conf.js.lnk` for the parsed target and times; MFTECmd + Timeline Explorer to place it in a full timeline.
* **Pattern:** *"When did the user run it?"* → `Recent\*.lnk`, Jump Lists (`AutomaticDestinations`), Prefetch, UserAssist.

> ℹ️ `Conf.js` itself was **not** recovered from the image, so the first stage is established from the traces it left.

---

### Task 2 — What is the first file dropped by the malicious file?
**Answer:** `temp_993805.bat`

![Temp folder with temp_993805.bat](screenshots/02-task2-temp-folder-temp-993805-bat.png)
*`Users\Administrator\AppData\Local\Temp` — `temp_993805.bat`, 103,413 bytes, created `14:43:28`, one second after execution.*

* **Concept:** malware prefers `%TEMP%` because every user can write there and it is full of noise. After an anchor time, look at what appears in the following seconds.
* **Manual method:** open the `Temp` folder, sort by **Date Created**, and look for files born right after 14:43:27. Everything else is January 2025 base-image content or later activity.
* **FLARE VM tool:** MFTECmd on `$MFT`, then sort `Created0x10` in Timeline Explorer for the 14:43:27–14:43:41 window.
* **Pattern:** *the first new file in `%TEMP%` / `%APPDATA%` after the execution timestamp is usually the dropped stage.*

---

### Task 3 — What 6-byte sequence patches the security function?
**Answer:** `0xB8,0x0,0x00,0x00,0x00,0xC3`

![Obfuscated batch with the ::: line](screenshots/03-task3-batch-obfuscation-comment-lines.png)
*Notepad++ on the batch file: junk `%variable%` assignments, with the `:::` comment line (highlighted) holding a base64 payload.*

![CyberChef decoding the ::: line](screenshots/04-task3-cyberchef-base64-utf16le-decode.png)
*CyberChef — **From Base64 → Decode text (UTF-16LE)** turns the 22,462-character line into a PowerShell function called `Invoke-SystemMaintenance`.*

![Patch bytes highlighted](screenshots/05-task3-amsi-patch-bytes-highlighted.png)
*The patch bytes in the decoded script.*

![Patch code context](screenshots/06-task3-amsi-patch-code-context.png)
*Context: the script builds API names from fragments, finds the scanner routine through AMSI's internal structures and makes it writable with `VirtualProtect`.*

```powershell
$optimizationData = [byte[]](0xb8,0x0,0x00,0x00,0x00,0xC3)
```

* **Concept:** AMSI lets Defender inspect PowerShell and script content at runtime. Overwriting a function's start with `mov eax, 0 ; ret` (`B8 00 00 00 00 C3`) makes it return 0 immediately, so the scanner never actually scans. API names are split (`'Virt' + 'ualProtec' + 't'`, `'ker{0}.dll' -f 'nel32'`) to dodge string signatures. The same stage also contains logic to blind event tracing (ETW).
* **Manual method:** in the batch file, `::` starts a comment, so `cmd.exe` ignores lines beginning `:::` / `:: ` — which makes them perfect hiding places. Copy the `:::` line, base64-decode it and read it as UTF-16LE (the encoding PowerShell uses for encoded scripts), then search the text for `byte[]`.
* **FLARE VM tool:** Notepad++ (word wrap off) + CyberChef recipe *From Base64 → Decode text (UTF-16LE)*.
* **Pattern:** *a base64 blob in a batch comment that decodes to PowerShell with split-up API names and `VirtualProtect` is a defence-evasion stub.* Look for `B8 00 00 00 00 C3` (or `31 C0 C3`).

---

### Task 4 — Which file drops the second-stage PE files?
**Answer:** `dwm.bat`

![dwm.bat in the profile root](screenshots/07-task4-dwm-bat-in-user-profile.png)
*`Users\Administrator` — `dwm.bat`, 103,413 bytes, created `14:43:29`, last accessed `14:43:44`.*

![Three identical hashes](screenshots/08-task4-md5-three-identical-batch-files.png)
*`Get-FileHash -Algorithm MD5` — `5c74.bat`, `dwm.bat` and `temp_993805.bat` share one hash: `E418687E6EC9AEB05EDE6BF976A658F3`. (My Windows username is blurred.)*

* **Concept:** `dwm.bat` imitates the legitimate Windows process **dwm.exe**. The batch copies itself there, and the later PowerShell stage is hard-coded to read its payload from that exact path, so `dwm.bat` is the working copy that carries and drops the second-stage PEs. Identical hashes in three locations mean you only have to decode **one** file.
* **Manual method:** open `Users\Administrator`, find `dwm.bat`, then export it and its two siblings and hash them.
* **FLARE VM tool:** `Get-FileHash .\*.bat -Algorithm MD5`.
* **Pattern:** *a script in an odd place (the profile root) whose name copies a system binary is a masquerade (T1036.005).* Matching hashes reveal the working copy and the persistence copy.

---

## 5. 🧩 Deobfuscating the loader

Tasks 5–8 need the payloads hidden inside the batch file. The obfuscation is layered but shallow:

1. **Junk variables.** Thousands of `%name%` tokens are never defined, so `cmd` expands them to nothing. Strip them and the real `set` statements appear.
2. **Fragmented command.** The real command is a set of base64 fragments, joined in order by one long line near the end of the file.
3. **PowerShell stage.** The joined command is `powershell -noprofile -windowstyle hidden` running a base64 payload with junk `zxa` markers inserted.
4. **Cleaned stage-1 script.** After removing `zxa`, it holds an AES key and IV, builds the path `C:\Users\<current user>\dwm.bat`, reads the `:: ` line, splits it on a backslash, decrypts each half (AES-CBC, then GZip) and loads the result with `Assembly.Load`.

I repeated those steps with a short Python script. It reads and decodes only — nothing is executed.

```python
import re, base64, gzip, hashlib
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad

d  = open(r'dwm.bat','rb').read().decode('latin1')
ls = d.split('\r\n')

# 1) remove junk %var% noise and collect the base64 fragments
strip = lambda s: re.sub(r'%[A-Za-z0-9_]+%','',s)
frag, order = {}, None
for l in ls:
    if re.fullmatch(r'(%[A-Za-z0-9_]+%)+', l) and len(l) > 500:
        order = re.findall(r'%([A-Za-z0-9_]+)%', l); break
    m = re.match(r'^!\w+! "([A-Za-z0-9_]+)=(.*)"\s*$', strip(l))
    if m: frag[m.group(1)] = m.group(2)

# 2) rebuild the PowerShell command, decode it, remove the 'zxa' junk
cmd = ''.join(frag[n] for n in order)
b64 = re.search(r"FromBase64String\('([^']+)'\)", cmd).group(1)
ps  = base64.b64decode(b64).decode().replace('zxa','')
open(r'stage2.ps1','w').write(ps)          # for your write-up
key, iv = [base64.b64decode(x) for x in re.findall(
    r"\.(?:Key|IV)=\[System\.Convert\]::FromBase64String\('([^']+)'\)", ps)]

# 3) decrypt the two blobs on the ':: ' line (separated by a backslash)
blob = [l for l in ls if l.startswith(':: ')][0][3:].strip().split('\\')
for i, p in enumerate(blob):
    raw = base64.b64decode(p + '=' * (-len(p) % 4))
    pe  = gzip.decompress(unpad(AES.new(key, AES.MODE_CBC, iv).decrypt(raw), 16))
    open(rf'asm{i}.exe','wb').write(pe)
    print(f'asm{i}.exe', len(pe), 'bytes  SHA1', hashlib.sha1(pe).hexdigest())
```

![The decoding script](screenshots/09-decode-python-script.png)

![Script output](screenshots/10-decode-script-output-hashes.png)

```
asm0.exe 4096 bytes   SHA1 339e27243df24f2b8979e78711e396698f4f47cc
asm1.exe 31232 bytes  SHA1 0c4236fd5a8b2cd632da0c1e06444e0a95bb7cd3
```

Stage-1 key / IV (they only unwrap the two assemblies): `ImocNEnUZbHBmaXIBtoy7X3HCr9QsCDJAUlkq43qYFg=` / `WCpQVGqc+E4SNHfKYV5jVQ==`.

> **Pattern:** *obfuscation is layers, not magic. Peel one layer, ask "what is this output — script, PE or data?", then choose the next step.*

---

## 6. 🔐 The loader and the encrypted payload (Tasks 5–8)

### Task 5 — SHA-1 of the PE that is not malicious on its own
**Answer:** `339e27243df24f2b8979e78711e396698f4f47cc`

![DIE on asm0 and asm1](screenshots/11-task5-die-asm0-vs-asm1.png)
*Detect It Easy — both are .NET PE32; only `asm1.exe` (right) gets the heuristic* Cryptor: Generic [Assembly invoke + AesManaged + GZipStream].

![asm0 in dnSpy](screenshots/12-task5-dnspy-asm0-empty-main.png)
*dnSpy — `xxxxguddma` → `PHANTOM` → `Program` → `Main()` has an **empty body**.*

![SHA-1 of asm0](screenshots/13-task5-sha1-asm0.png)

| | |
|---|---|
| SHA-1 | `339e27243df24f2b8979e78711e396698f4f47cc` |
| SHA-256 | `8fa3103bcd5d7d097dddcd0b1d56614b9787a019cfad2af0b5e24cd7f4b49e7a` |

* **Concept:** a dropper can ship an empty decoy next to the real loader. Hash the **decoded** file, never the base64 text.
* **Manual method:** decode both blobs, open each in a .NET decompiler and compare method bodies. `asm0.exe`'s only method is empty (its IL is a single `ret`).
* **FLARE VM tool:** the Python script above (or CyberChef *From Base64 → AES Decrypt → Gunzip*), then DIE + dnSpy, then `Get-FileHash .\asm0.exe -Algorithm SHA1`.
* **Pattern:** *of two payloads, the one with an empty `Main` is the decoy.* DIE's "anomalous build info" appears on both, so DIE alone is only a hint.

---

### Task 6 — Name of the encrypted file injected into memory
**Answer:** `xxxxxxxxxxxxxxxxxxxxxxxxxxxx.exe` (28 × `x` + `.exe`)

![Embedded resource in dnSpy](screenshots/14-task6-dnspy-embedded-resource.png)
*`asm1.exe` (assembly `uapnaeviuv`) → **Resources** → a 21,152-byte embedded resource. The loader type beside it lists `AddDefenderExclusionWMI`, `installstartup_function_name`, `isstartup_function_name`, `isadmin_function_name`, `killnonelevatedbatinstances_function_name`, `VirtualProtect`, `LoadLibrary`, `GetProcAddress`.*

* **Concept:** `asm1.exe` is the third-stage loader. It downloads nothing — the RAT is stored inside it as an **embedded resource**, encrypted and compressed.
* **Manual method:** open `asm1.exe` in dnSpy, expand the module's **Resources** node and read the resource name. Right-click → **Save** exports it as `res_enc.bin`.
* **FLARE VM tool:** dnSpy; or Python:
  ```python
  import dnfile
  pe = dnfile.dnPE('asm1.exe')
  for r in pe.net.resources:
      print(str(r.name), len(r.data)); open('res_enc.bin','wb').write(r.data)
  ```
* **Pattern:** *in .NET loaders, check **Resources** first.* One large resource with a meaningless name plus `GetManifestResourceStream`, `AesManaged` and `GZipStream` means an embedded encrypted payload.

---

### Task 7 — AES key and IV used before memory injection
**Answer:** `ALWIGeOnxudniHR2K4CNZmnaEZffXt6zKsRFoAM2/mA=,JXYbOTuuz3cErOl30kAKhw==`

![Key and IV in dnSpy](screenshots/15-task7-dnspy-aes-key-iv.png)
*The loader's `Main`: the resource is decrypted with two `Convert.FromBase64String(...)` literals (red box) and then run with `Assembly.Load(array4).EntryPoint`. Analyzer on the left: `AesManaged` → *Used By* → the decrypt helper.*

* **Concept:** AES is symmetric, so the loader must carry its own key and IV. Here they are hard-coded base64 strings. The key is 44 base64 characters (32 bytes, AES-256) and the IV is 24 characters (16 bytes). `Assembly.Load(...).EntryPoint` runs the decrypted program **straight from memory**.
* **Manual method:** in dnSpy, right-click `AesManaged` → **Analyze → Used By**, open the caller in `Main` and read the two string literals next to the resource name.
* **FLARE VM tool:** dnSpy (`Ctrl+Shift+K` → `FromBase64String`).
* **Pattern:** *`FromBase64String` constants next to `AesManaged` / `CreateDecryptor` are a hard-coded key and IV.* Do not mix this pair up with the stage-1 pair (`ImocNEn…`), which only unwraps the two assemblies.

---

### Task 8 — SHA-1 of the file after decryption
**Answer:** `052c0687f023564a3c31fb652bea3405341272cb`

![CyberChef AES Decrypt and Gunzip](screenshots/16-task8-cyberchef-aes-gunzip-detect-pe.png)
*CyberChef: **AES Decrypt** (Key and IV as Base64, CBC, Raw in / Raw out) → **Gunzip** → **Detect File Type** = Windows PE.*

![Saving payload.exe](screenshots/17-task8-cyberchef-save-payload-exe.png)
*The output starts with `MZ`; saved as `payload.exe` (49,664 bytes).*

![DIE on payload.exe](screenshots/18-task8-die-payload-vbnet.png)
*DIE: 48.50 KiB, 32-bit, **VB.NET** GUI executable, "obfuscation: modified managed EP", compile timestamp 2025-05-26 (timestamps can be forged — informational only).*

![SHA-1 of payload.exe](screenshots/19-task8-sha1-payload.png)

| | |
|---|---|
| SHA-1 | `052c0687f023564a3c31fb652bea3405341272cb` |
| MD5 | `c5be1875f77324d8c7978a1faa94b264` |
| SHA-256 | `9d86ea12e0643cd79f6f97202716d6e7b2a0f2dc81b9255719bb5ca7aaeebd12` |

* **Concept:** hash the executable that actually runs, because that is what threat intel and AV see.
* **Manual method:** decrypt `res_enc.bin` with the Task 7 key and IV, GZip-decompress, confirm it starts with `MZ`, then hash it.
* **FLARE VM tool:** CyberChef (above), or in Python:
  ```python
  import base64, gzip, hashlib
  from Crypto.Cipher import AES
  from Crypto.Util.Padding import unpad
  key = base64.b64decode('ALWIGeOnxudniHR2K4CNZmnaEZffXt6zKsRFoAM2/mA=')
  iv  = base64.b64decode('JXYbOTuuz3cErOl30kAKhw==')
  pe  = gzip.decompress(unpad(AES.new(key, AES.MODE_CBC, iv).decrypt(open('res_enc.bin','rb').read()), 16))
  open('payload.exe','wb').write(pe); print(hashlib.sha1(pe).hexdigest())
  ```
* **Pattern:** *a wrong key gives garbage or a padding error; the right one gives `MZ`.*

> ℹ️ The AES step alone yields a GZip stream (SHA-1 `2c60d5b8e1fdb41e64ffabff100ea430d7364ff2`). The fully decoded PE above is the one the later tasks analyse and the one I submitted.

---

## 7. 🧪 Static analysis of the RAT (Tasks 9–11)

### Task 9 — The user-agent string for a mobile device
**Answer:** `Mozilla/5.0 (iPhone; CPU iPhone OS 11_4_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/11.0 Mobile/15E148 Safari/604.1`

![User-agent strings](screenshots/20-task9-user-agent-strings.png)
*`strings.exe -n 5 .\payload.exe | Select-String -Pattern "Mozilla"` — Firefox 66 on Windows 7, **Safari on an iPhone**, Chrome 60 on Windows 10.*

* **Concept:** RATs hard-code several user agents so their HTTP traffic blends in. .NET stores string literals as UTF-16 in the metadata `#US` heap; Sysinternals `strings` finds both ASCII and Unicode.
* **Manual method:** run `strings` on the decrypted PE and filter for `Mozilla`, then pick the one containing `iPhone … Mobile`.
* **FLARE VM tool:** `strings.exe -n 5 .\payload.exe | Select-String -Pattern "Mozilla"`; dnSpy search (`Ctrl+Shift+K` → `iPhone`) shows where it is used.
* **Pattern:** *three UAs in a beacon = rotation.*

![FLOSS limitation](screenshots/21-lesson-floss-no-dotnet-support.png)
*Lesson: FLOSS warned that .NET string extraction is not supported and that it does not deobfuscate .NET strings. `strings` and dnSpy are the right fallbacks for managed code.*

---

### Task 10 — Which variable stores the mutex object?
**Answer:** `Territories`

![Mutex field in dnSpy](screenshots/22-task10-mutex-field-territories.png)
*dnSpy field list: `Destinations` is a `static readonly string` (the mutex name, `qziZscwy2GgmPKEf`) and `Territories` is declared `public static Mutex Territories;` — the mutex **object**.*

* **Concept:** a **mutex** lets malware make sure only one copy runs. `new Mutex(false, Destinations, out createdNew)` stores into `Territories`; if `createdNew` is false another copy is already running and this one exits.
* **Manual method:** in dnSpy search for `Mutex`, open the method that constructs it and note which field the result is stored in.
* **FLARE VM tool:** dnSpy — right-click `Mutex..ctor` → **Analyze → Used By**.
* **Pattern:** *names in this sample are random English words, so rely on the **type** (`Mutex`) and where the constructor's result is stored, not on the name.*

---

### Task 11 — IP address and port the C2 connects to
**Answer:** `107.172.232.84:2468`

![VirusTotal detections](screenshots/23-task11-virustotal-detections.png)
*VirusTotal for SHA-256 `9d86ea12…`: 57 / 69 vendors flag it; file name `MasonClient1.exe`; labels include Neptune RAT, Zilla and XWorm-family.*

![VirusTotal names](screenshots/24-task11-virustotal-names.png)
*The same sample has been submitted under names such as `MasonClient1.exe`, `NeptuneRAT.exe` and `final_rat.exe`.*

![Sandbox C2 traffic](screenshots/25-task11-virustotal-c2-traffic.png)
*Behaviour tab → IP traffic: `TCP 107.172.232.84:2468 (apostlejob3.duckdns.org)`.*

* **Concept:** the binary stores a dynamic-DNS **domain and port**, not an IP. The IP is whatever DNS returned at the time, so it is not in the disk image — sandbox telemetry for the same hash fills the gap. The domain and port come from the binary (`apostlejob3.duckdns.org`, `2468`); the IP comes from the sandbox.
* **Manual method:** search the binary's strings for the domain and port, then look the domain / hash up in a sandbox or passive-DNS source.
* **FLARE VM tool:** dnSpy / `strings` for the config; VirusTotal (*Behavior → IP traffic*, *Relations → Resolutions*). To confirm dynamically, detonate only in an isolated VM with FakeNet-NG.
* **Pattern:** *a DuckDNS name plus a non-standard port is a classic RAT C2 shape.* Family names overlap across RAT builders (Neptune, Mason, Zilla, XWorm-family), so report the **behaviour and IOCs**, not just the label. Public analysis of the same campaign lists the same hashes and C2 (see [References](#15--references)).

---

## 8. 📌 Persistence (Task 12)

### Task 12 — Full path of the persistence file
**Answer:** `C:\Users\Administrator\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\5c74.bat`

![Startup folder in FTK Imager](screenshots/26-task12-startup-folder-ftk.png)
*FTK Imager: `…\Start Menu\Programs\Startup` contains `5c74.bat` (103,413 bytes, created `14:43:41`) next to the default `desktop.ini`.*

![Startup folder in Explorer](screenshots/27-task12-startup-folder-explorer-local-time.png)
*The same folder in Windows Explorer shows **20:13** (local UTC+05:30) = 14:43 UTC.*

* **Concept:** anything in a user's **Startup** folder runs at every logon (T1547.001). It needs no admin rights and survives reboots. The loader's `installstartup_function_name` / `isstartup_function_name` methods are the code behind this.
* **Manual method:** browse `…\Start Menu\Programs\Startup` and look for anything besides `desktop.ini`; hash it against the known batch file.
* **FLARE VM tool:** FTK Imager; `Get-FileHash` to prove it is byte-identical to `dwm.bat`.
* **Pattern:** *check Startup folders, Run / RunOnce keys, scheduled tasks and services — in that order of effort.*

---

## 9. 🕒 Master timeline (UTC)

> All times are **UTC** on **2025-06-13** (FTK Imager display). Explorer on my VM showed local UTC+05:30.

| UTC time | Event | Source |
|---|---|---|
| 14:36:28 | VMware drag-and-drop staging folder created under the user's Temp | Temp listing |
| 14:36:41 | `The_Art_Of_War.pdf.lnk` created in Recent | Recent listing |
| 14:36:43 | `Downloads.lnk` created in Recent | Recent listing |
| **14:43:27** | **`Conf.js.lnk` (and its Jump List) written — `Conf.js` opened** | **Recent listing** |
| 14:43:28 | `temp_993805.bat` created in `%LOCALAPPDATA%\Temp` | Temp listing |
| 14:43:29 | `dwm.bat` created in the profile root | Profile listing |
| 14:43:29 – 14:43:4x | hidden PowerShell: AMSI patch → two assemblies loaded → RAT decrypted and run | decoded batch |
| 14:43:41 | `5c74.bat` created in the Startup folder | Startup listing |
| 14:43:44 / 14:43:49 | last access of `dwm.bat` / `5c74.bat` | file listings |

> The whole chain from first execution to persistence took about **14 seconds**.

---

## 10. 🧾 IOCs

| Type | Value |
|---|---|
| Batch loader (MD5) | `e418687e6ec9aeb05ede6bf976a658f3` |
| File paths | `%LOCALAPPDATA%\Temp\temp_993805.bat`, `%USERPROFILE%\dwm.bat`, `%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup\5c74.bat` |
| Stub PE `asm0.exe` | SHA-1 `339e27243df24f2b8979e78711e396698f4f47cc` · SHA-256 `8fa3103bcd5d7d097dddcd0b1d56614b9787a019cfad2af0b5e24cd7f4b49e7a` |
| Loader PE `asm1.exe` | SHA-1 `0c4236fd5a8b2cd632da0c1e06444e0a95bb7cd3` · SHA-256 `3d8c31a68e3fab61212af7ebb3024c5ab079cd205a9297333824f342113b6058` |
| RAT PE (`MasonClient1.exe`) | SHA-1 `052c0687f023564a3c31fb652bea3405341272cb` · MD5 `c5be1875f77324d8c7978a1faa94b264` · SHA-256 `9d86ea12e0643cd79f6f97202716d6e7b2a0f2dc81b9255719bb5ca7aaeebd12` |
| Embedded resource | `xxxxxxxxxxxxxxxxxxxxxxxxxxxx.exe` (21,152 bytes) |
| Stage-1 AES key / IV | `ImocNEnUZbHBmaXIBtoy7X3HCr9QsCDJAUlkq43qYFg=` / `WCpQVGqc+E4SNHfKYV5jVQ==` |
| Stage-3 AES key / IV | `ALWIGeOnxudniHR2K4CNZmnaEZffXt6zKsRFoAM2/mA=` / `JXYbOTuuz3cErOl30kAKhw==` |
| Mutex name / variable | `qziZscwy2GgmPKEf` / `Territories` |
| C2 | `apostlejob3.duckdns.org` → `107.172.232.84:2468` |
| User agents | Firefox 66 (Win 7), iPhone Safari (iOS 11.4.1), Chrome 60 (Win 10) |

---

## 11. 🎯 MITRE ATT&CK mapping

| Tactic | Technique | Evidence |
|---|---|---|
| Execution | T1204.002 User Execution: Malicious File | user opened `Conf.js` |
| Execution | T1059.001 / T1059.003 PowerShell, Windows Command Shell | batch → hidden PowerShell |
| Defense Evasion | T1027, T1140 Obfuscated Files, Deobfuscate/Decode | junk variables, base64, AES + GZip |
| Defense Evasion | T1036.005 Match Legitimate Name | `dwm.bat` |
| Defense Evasion | T1562.001 Impair Defenses | AMSI patch; `AddDefenderExclusionWMI` in the loader |
| Defense Evasion | T1562.006 Indicator Blocking | ETW patching logic |
| Defense Evasion | T1620 Reflective Code Loading | `Assembly.Load` from memory |
| Persistence | T1547.001 Startup Folder | `5c74.bat` |
| Command & Control | T1568, T1571 Dynamic Resolution, Non-Standard Port | DuckDNS on port 2468 |

---

## 12. 🛡️ Detections & lessons learned

**What would have exposed or stopped this earlier**
1. **Process creation:** `powershell.exe` with `-windowstyle hidden` / `-noprofile` launched from a `.bat` — especially one living in `%TEMP%` or the profile root.
2. **File creation:** a `.bat` in a Startup folder, or batch files with identical hashes in several locations (Sysmon Event ID 11).
3. **Defender tampering:** configuration changes and new exclusions (Microsoft-Windows-Windows Defender/Operational, Event ID 5007).
4. **Network:** DNS queries and connections to `*.duckdns.org`, particularly on non-standard ports (Sysmon Event ID 22 / 3).
5. **Memory:** the named mutex `qziZscwy2GgmPKEf` (Volatility `mutantscan` / handles) and a .NET assembly loaded from a byte array inside a PowerShell host.
6. **Hash hunting:** the three PE hashes and the batch MD5 above.

**Response checklist:** isolate the host, block the domain and IP, remove `5c74.bat` and `dwm.bat`, search the estate for the hashes and the mutex, review Defender exclusions and re-image where the loader executed.

**Analyst takeaways**
* One anchor timestamp (`Conf.js.lnk`) unlocks half the case — build the timeline around it.
* **Hash first, analyse once:** three batch files were one script.
* Know your tool's limits: **FLOSS skips .NET strings**; `strings` and dnSpy do not.
* Always state which **time zone** a tool shows.
* Static analysis alone recovered the keys, hashes, mutex and C2 configuration.

---

## 13. ⚠️ Limitations

* `Conf.js` was not present in the image, so the initial script is inferred from its artifacts.
* The C2 **IP** comes from sandbox telemetry and public reporting, not from the disk image.
* This was **static analysis only**: capabilities such as the Defender exclusion and Startup installation are read from the loader's code, not observed running.
* Family naming varies between vendors (Neptune, Mason, Zilla, XWorm-family); the behaviours and IOCs matter more than the label.

---

## 14. ✅ Quick answer sheet

| Task | Answer |
|---|---|
| 1 | `2025-06-13 14:43:27` |
| 2 | `temp_993805.bat` |
| 3 | `0xB8,0x0,0x00,0x00,0x00,0xC3` |
| 4 | `dwm.bat` |
| 5 | `339e27243df24f2b8979e78711e396698f4f47cc` |
| 6 | `xxxxxxxxxxxxxxxxxxxxxxxxxxxx.exe` |
| 7 | `ALWIGeOnxudniHR2K4CNZmnaEZffXt6zKsRFoAM2/mA=,JXYbOTuuz3cErOl30kAKhw==` |
| 8 | `052c0687f023564a3c31fb652bea3405341272cb` |
| 9 | `Mozilla/5.0 (iPhone; CPU iPhone OS 11_4_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/11.0 Mobile/15E148 Safari/604.1` |
| 10 | `Territories` |
| 11 | `107.172.232.84:2468` |
| 12 | `C:\Users\Administrator\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\5c74.bat` |

---

## 15. 📚 References

* Hack The Box — *Kraken* Sherlock.
* Gurucul Threat Research — *Neptune RAT (Mason RAT) Version 5.3 Spread Through JS Files* (13 June 2025): <https://community.gurucul.com/articles/ThreatResearch/Neptune-RAT-Mason-RAT-Version-5-3-13-6-2025>
* MITRE ATT&CK — T1204.002, T1059, T1027, T1140, T1036.005, T1562, T1620, T1547.001, T1568, T1571.
* Tools — FTK Imager, CyberChef (GCHQ), Detect It Easy, dnSpy / dnSpyEx, Sysinternals Strings, Eric Zimmerman's tools (MFTECmd, LECmd, Timeline Explorer), VirusTotal.

---

*Written after the room retired. If it helped, a ⭐ on the repo is appreciated.*
