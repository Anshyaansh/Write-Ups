# TCS HackQuest Season 11 — Round 1 Writeup

![Let's go](gifs/01-intro-dino.gif)

> **Event:** TCS HackQuest Season 11, Round 1 | **Format:** Jeopardy-style CTF, 10 AM to 4 PM (reporting until 6 PM)
> **Challenges:** 15 total, **10 solved**
> **Categories hit:** crypto, forensics, web, reverse engineering, DFIR
> **Tools used:** CyberChef, Wireshark, Ghidra, Burp Suite, Notepad++, objdump/nm, openssl, exiftool, binwalk, HxD, Python, PowerShell

## A quick note before you read this

This is a personal writeup put together after the contest, from my own notes and screenshots. Round 1 had 15 challenges and I cleared 10 of them inside the contest window — the other 5 aren't covered here since I didn't get flags for them. Everything below is written the way I actually worked through each challenge, including the wrong turns, not a cleaned-up "perfect solve."

One challenge (Secret Kickoff) has a small asterisk next to it — see that section for why.

![More challenges, more challenges](gifs/03-more-challenges.gif)

---

## Table of contents

1. [Identity Leak](#1-identity-leak) — crypto / PKI
2. [Click Bait](#2-click-bait) — social engineering / script analysis
3. [Spin Your Luck](#3-spin-your-luck) — web / client-side logic
4. [Ink Doesn't Lie](#4-ink-doesnt-lie) — forensics / JWT
5. [Murphy's Echoes](#5-murphys-echoes) — network forensics
6. [The Forgotten Agent](#6-the-forgotten-agent) — DFIR / log correlation
7. [Blank Signature](#7-blank-signature) — web / JWT auth bypass
8. [Cipher Spice](#8-cipher-spice) — reverse engineering
9. [Built Different](#9-built-different) — steganography
10. [Secret Kickoff](#10-secret-kickoff) — cryptography
11. [Flag summary](#flag-summary)
12. [Notes and limitations](#notes-and-limitations)

---

## Dashboard

This is what the challenge board looked like at the start — 15 challenges, point values from 100 to 500.

![Challenge dashboard](screenshots/00-dashboard-overview.png)

---

## 1. Identity Leak

**Category:** Crypto / PKI · **Points:** 100

**Files given:** two `.pem` files, no other hints.

![Folder with cert and key files](screenshots/01-identity-leak-files.png)

First thing I did was figure out what I was actually looking at, since the filenames don't say. `cat`-ing both and running `openssl x509` on the first one confirmed it: one is a certificate, the other is its private key.

![cat on both files + openssl x509 start](screenshots/02-identity-leak-cert-key-cat.png)

A plain `-in cert.pem` dump doesn't show much, so I reran it with `-text -noout` to get the full decoded certificate. Buried in the X509v3 extensions was a `Netscape Comment` field — not something you'd normally see in a cert, and definitely not something openssl puts there by default. That's the giveaway.

![Full certificate dump with Netscape Comment field](screenshots/03-identity-leak-cert-full-text.png)

The comment field held a Base64 string. Dropped it into CyberChef with a plain `From Base64` and got the flag straight out.

![CyberChef Base64 decode showing the flag](screenshots/04-identity-leak-cyberchef-flag.png)

**Flag:** `HQ11{519f2daf785f96ddc6eef631edf7a9d3}`

---

## 2. Click Bait

**Category:** Social engineering / script analysis · **Points:** 100

This one hands you a small website bundle: `index.html`, `note.txt`, `style.css`, `Verification_Tool.ps1`.

![Click Bait files](screenshots/05-clickbait-files.png)

`note.txt` turned out to be an analyst's log, written like an incident report. It described a classic **ClickFix** attack — a fake "Verify you are human" page that tricks the victim into pasting a PowerShell one-liner into the Run dialog themselves. The note also confirmed the malware's logic was left intact on purpose, for analysis.

![note.txt — analyst log describing the ClickFix attack](screenshots/06-clickbait-note.png)

`index.html` backed this up: a fake captcha page, and a script that silently copies a PowerShell stager to the clipboard the moment you click the checkbox.

![index.html with the clipboard-hijack stager](screenshots/07-clickbait-index-html.png)

The stager calls out to `Verification_Tool.ps1`, so that's where the real logic lives. Inside it: a Base64 blob (`encData`) and a key split into two halves — one half (`$s6f`) is sitting right there in the script, the other half gets pulled from a `x-content-hash` header on a live request to `style.css`.

![Verification_Tool.ps1 — enc blob and split key](screenshots/08-clickbait-verification-ps1.png)

I jotted down the key-combining logic so I wouldn't lose track of it:

![Note on how the two key halves combine](screenshots/09-clickbait-key-note.png)

Sure enough, `style.css` had the second half sitting in a comment at the top (`x-content-hash`), also Base64.

![style.css with the x-content-hash comment](screenshots/10-clickbait-style-css.png)

Decoded both halves in CyberChef and concatenated them, which gave the real XOR key: `595c7a46`.

![CyberChef decoding both key halves to 595c7a46](screenshots/11-clickbait-cyberchef-key.png)

Fed `encData` through From Base64 + XOR with that key, and it unpacked into the verification script's real output — including the flag.

![CyberChef decrypting encData, revealing the flag](screenshots/12-clickbait-cyberchef-flag.png)

**Flag:** `HQ11{cf6429be1bebe13eae623ca65c821456}`

---

## 3. Spin Your Luck

**Category:** Web / client-side logic · **Points:** 100

A "lucky wheel" web game, with a Grand Jackpot segment that supposedly pays out if you land on it.

![Spin the Wheel game UI](screenshots/13-spinluck-game-ui.png)

I spun it a bunch of times by hand first, out of curiosity more than strategy. It never landed on the jackpot — always one segment short, like clockwork. That's not random bad luck, that's a rigged wheel.

Viewed the page source and found a script tag pointing at `/js/wheel.js`.

![Page source referencing wheel.js](screenshots/14-spinluck-view-source.png)

Opened it up and the whole thing is sitting in client-side JavaScript: `WHEEL_SEGMENTS` (payouts and weights per segment) and `WHEEL_CONFIG`. The config has `jackpotEnabled: false` — a hardcoded kill switch — plus a `nearMissProbability` that forces the wheel to fake a close call instead of actually landing on jackpot.

![wheel.js source with WHEEL_SEGMENTS and WHEEL_CONFIG](screenshots/15-spinluck-wheel-js.png)

Since all of this runs client-side, nothing stops you from just overwriting it in the console before spinning: flip `jackpotEnabled` to `true`, zero out `nearMissProbability`, and push the jackpot segment's weight way up so the random roll basically has to land there.

![Browser console with the patched WHEEL_CONFIG](screenshots/16-spinluck-console-edit.png)

Spun again, and this time it landed on Grand Jackpot for real.

![Grand Jackpot popup with the flag](screenshots/17-spinluck-jackpot-flag.png)

**Flag:** `HQ11{e655c7247d9e916647944bc5850e2120}`

---

## 4. Ink Doesn't Lie

**Category:** Forensics / JWT · **Points:** 300 (estimate)

Given a cache export full of key-value pairs, mostly `session:<id>` keys with `seal:v1:...` values.

![Cache export dump](screenshots/18-inkdoesntlie-cache-export.png)

One entry stood out from the rest: a key literally named `keyring:jwt-hs256`. That's a strong hint the sealed values are JWTs signed with HMAC-SHA256.

![keyring:jwt-hs256 entry](screenshots/19-inkdoesntlie-keyring-entry.png)

Every JWT starts with the same header once Base64-encoded, so I looked up what that encoding actually is for `{"alg":"HS256","typ":"JWT"}` and confirmed it matched the shared prefix across the sealed values.

![Confirming the standard JWT header encoding](screenshots/20-inkdoesntlie-jwt-header-search.png)

With that confirmed, I ran one of the tokens through CyberChef: Base64 decode, XOR against the known header bytes to recover the keystream, then flipped it back from hex. This is basically a known-plaintext attack against whatever's "sealing" the value.

![CyberChef recipe: Base64, XOR, To Hex, From Hex](screenshots/21-inkdoesntlie-cyberchef-recipe.png)

Added a JWT Decode step after that to read the payloads directly.

![JWT Decode output sample](screenshots/22-inkdoesntlie-jwt-decode-sample.png)

There were several sealed values sharing the same key prefix, so I used Notepad++'s Find/Mark to flag every match in the exported file — five in total.

![Notepad++ Mark dialog, 5 matches](screenshots/23-inkdoesntlie-mark-5-matches.png)

Ran all five through the same decode. Four were ordinary user sessions. The fifth belonged to a service account (`svc-vault`, role `service`), and its payload carried the flag directly in a `secret` field.

![Final decoded JWT payload with the secret field](screenshots/24-inkdoesntlie-final-flag.png)

**Flag:** `HQ11{a6059966b3837274be4b94fd69f8e4ba}`

---

## 5. Murphy's Echoes

**Category:** Network forensics · **Points:** 300

A `.pcap` file, no other context. Standard move: start broad in Wireshark, then narrow down.

**Protocol Hierarchy** (`Statistics → Protocol Hierarchy`) showed DNS making up the bulk of the traffic, with a little ICMP mixed in.

![Protocol Hierarchy Statistics](screenshots/25-murphys-protocol-hierarchy.png)

**Conversations** (`Statistics → Conversations → IPv4`) narrowed it to two hosts talking to each other.

![IPv4 conversations tab](screenshots/26-murphys-conversations.png)

Filtering on `dns` showed a stream of TXT record lookups against what looks like a C2-style domain pattern (`*.tesseract.relay`).

![DNS-filtered traffic](screenshots/27-murphys-dns-filter.png)

There was also a UDP stream on port 5001. Filtering `udp.port == 5001` and following the stream revealed a plaintext, almost comedic "automated status report" from something calling itself a Tesseract Relay.

![UDP stream — status report text](screenshots/28-murphys-udp-status-report.png)

The real payload, though, was hiding in IP fragmentation. Filtering `ip.flags.mf == 1` pulled out a long run of fragmented ICMP packets.

![Fragmented packets filtered](screenshots/29-murphys-fragments-filter.png)

To reconstruct the data, I added two custom columns — `ip.id` and `ip.frag_offset` — and sorted by offset ascending, which put the fragments back in the order they were meant to be read.

![Fragments sorted by offset](screenshots/30-murphys-sorted-offsets.png)

Took the sorted offset values as decimal byte values and ran them through CyberChef's `From Decimal`, which spat the flag straight out.

![CyberChef From Decimal decode with the flag](screenshots/31-murphys-cyberchef-flag.png)

**Flag:** `HQ11{a1e4d27be443c2bb89ce5c9904591403}`

---

## 6. The Forgotten Agent

**Category:** DFIR / AI platform log correlation · **Points:** 500

![Climbing through this one](gifs/02-rope-climb.gif)

This was the most involved challenge of the round — a full evidence package: `01_endpoint`, `02_network`, `03_ai_platform`, `04_threat_model`, `05_identity`, plus a README.

![Evidence folders](screenshots/32-forgottenagent-folders.png)

The README laid out the scenario (a compromised dev workstation that led into an AI agent platform breach) and, more usefully, the exact flag format:

```
HQ11{<initial_pid>:<agent_id>:<trust_boundary>:<secret_value>}
```

![README with the briefing and flag format](screenshots/33-forgottenagent-readme.png)

So this is really four mini-puzzles chained together. I worked through them one at a time.

**Part 1 — initial PID.** Filtered `process_events.jsonl` for unsigned processes and got a short, obvious chain: `powershell.exe` (PID **44818**) spawned by `chrome.exe`, which then spawned `msupdate_check.exe`.

![Process events showing PID 44818](screenshots/34-forgottenagent-initial-pid.png)

Pulling the full command line for that PID showed a hidden, encoded PowerShell download-and-run command.

![Full malicious command line](screenshots/35-forgottenagent-malicious-commandline.png)

Decoding it in CyberChef confirmed it downloads and silently installs `msupdate_check.msi`.

![CyberChef decode of the malicious command](screenshots/36-forgottenagent-cyberchef-decode.png)

Cross-referenced that against `browser_downloads.json` to confirm the same file showed up there too, downloaded from a lookalike domain.

![browser_downloads.json entries](screenshots/37-forgottenagent-browser-downloads.png)

**Part 2 — agent ID.** Chasing the process chain further (`msupdate_check.exe` → `certutil.exe` → outbound traffic to an external IP) and cross-referencing DNS logs, a recovered token file, and `agent_run_history.jsonl` filtered by that external caller IP led to a single matching run: `agent_id: AG-03`.

![Agent run history showing AG-03](screenshots/38-forgottenagent-agent-id.png)

**Part 3 — trust boundary.** Took that run ID into `tool_call_records.jsonl` and found the tool calls it made — all of them crossing `trust_boundary_crossed: TB-2`. Cross-checked that label against `trust_boundary_legend.txt`, which confirmed TB-2 is the boundary between the tool-execution layer and the internal secrets service.

![Tool call records and trust boundary legend](screenshots/39-forgottenagent-trust-boundary.png)

**Part 4 — secret value.** Searched `vault_audit.log` for the matching request ID and found the actual secret that got read during the breach: `MSK-2024-PROD-4d714eb0`.

![Vault audit log with the secret value](screenshots/40-forgottenagent-vault-secret.png)

Put all four pieces together into the format from the README.

**Flag:** `HQ11{44818:AG-03:TB-2:MSK-2024-PROD-4d714eb0}`

---

## 7. Blank Signature

**Category:** Web / JWT auth bypass · **Points:** ~300

A neon "cyberpunk" themed login page.

![Login page](screenshots/41-blanksig-login-page.png)

Tried obviously-fake credentials (`test:test`) first just to see what happens. It failed, but the alert told me to check the browser console for demo credentials — which is a strange thing for a login page to say unless it's part of the challenge.

![Failed login, pointing to the console](screenshots/42-blanksig-failed-login-hint.png)

Console had them waiting: username `cyberpunk`, password `edgerunners`.

![Console showing the demo credentials](screenshots/43-blanksig-console-creds.png)

Logged in with those and landed on a page confirming I was a "common user" — plus a not-so-subtle hint that something strange happens if you inspect the auth token, and a nudge about checking cookies.

![Logged in as common user, with hints](screenshots/44-blanksig-common-user-hint.png)

Opened Burp, flipped through the HTTP history, and sent the `GET /private` request over to Repeater.

![Burp HTTP history](screenshots/45-blanksig-burp-get-private.png)

In Repeater's JWT tab, I changed the `username` and `role` claims in the payload to `admin` / `admin`.

![JWT payload edited to admin](screenshots/46-blanksig-jwt-admin-edit.png)

Sent it. The backend wasn't actually verifying the signature, just decoding the payload — so it accepted the forged token and handed back the admin page, flag included.

![Response showing the admin page and the flag](screenshots/47-blanksig-flag-response.png)

**Flag:** `HQ11{8051e66c0f6f6c609bdf21079e2ff21e}`

---

## 8. Cipher Spice

**Category:** Reverse engineering · **Points:** ~300

A stripped ELF binary and a `solve.py` placeholder (empty, mine to fill in).

![Cipher Spice files](screenshots/48-cipherspice-files.png)

Confirmed it's a 64-bit, dynamically linked, stripped PIE executable. `nm` and `objdump` still showed symbol names for `main` and a function called `spice_cipher`, since the binary wasn't fully stripped of everything.

![nm and objdump locating main / spice_cipher](screenshots/49-cipherspice-nm-objdump.png)

Dumped the `.rodata` section directly and could already read the program's prompt strings in plain text — "Enter the flag," "Incorrect flag," "Correct flag. Submit it to the CTF platform."

![.rodata dump](screenshots/50-cipherspice-rodata-dump.png)

Opened it in Ghidra for the real logic. `main` reads up to 38 characters of input, runs each byte through `spice_cipher`, and ORs the result against a comparison with a hardcoded `TARGET_BYTES` array — if every byte matches, you win.

![Ghidra decompiled main](screenshots/51-cipherspice-ghidra-main.png)

`spice_cipher` itself just rotates the input byte left by 1 bit, then XORs it with `0x7F`. Both of those operations are trivially reversible.

![Ghidra decompiled spice_cipher and rotate_left](screenshots/52-cipherspice-ghidra-spicecipher.png)

So the actual flag is just `TARGET_BYTES` run through the inverse transform: XOR with `0x7F` first, then rotate right by 1. Wrote a short script to read `TARGET_BYTES` straight out of the binary and apply that.

```python
data = open('cipherspice_EEF2e39E8F', 'rb').read()[0x2020:0x2020+38]

flag = ''
for b in data:
    b = (b >> 1) | ((b & 1) << 7)   # rotate right by 1
    b = b ^ 0x7F                    # XOR with 0x7F
    flag += chr(b)

print("[+] Recovered flag:", flag)
```

Running it printed the flag directly.

![Script run showing the recovered flag](screenshots/53-cipherspice-solve-script.png)

**Flag:** `HQ11{7b2ad9e2d8fc4546659f15a9a786776f}`

---

## 9. Built Different

**Category:** Steganography / forensics · **Points:** ~300

Just one file: a JPEG.

![File explorer with the single JPEG](screenshots/54-builtdiff-folder.png)

`file` and `exiftool` both said it was an ordinary JPEG with standard metadata — nothing jumped out. A `strings` pass on the default settings showed a weirdly repeating alphabet-like pattern buried in the output, which doesn't look like normal compressed image data.

![file + exiftool + strings output](screenshots/55-builtdiff-file-exiftool-strings.png)

Re-ran `strings` with a longer minimum length (`-n 10`) to cut the noise down to the genuinely odd stuff.

![strings -n 10 output](screenshots/56-builtdiff-strings-n10.png)

`binwalk` confirmed the file structure was a normal JPEG/TIFF layout with nothing extra appended at the end — so whatever's hidden is inside the existing structure, not bolted on afterward.

![binwalk output](screenshots/57-builtdiff-binwalk.png)

Dumped the raw header with `xxd` to look for anything unusual near the EXIF marker.

![xxd header dump](screenshots/58-builtdiff-xxd-header.png)

Opened it in a hex editor side by side with the actual rendered image — the picture displayed completely normally, which ruled out anything visible in the pixel data itself.

![Hex editor view next to the rendered image](screenshots/59-builtdiff-hxd-hex.png)

Based on where the odd bytes sat, I patched two bytes at a specific offset and wrote the result out as a new file.

```python
d = bytearray(open('d4Cd7bcf98.jpg','rb').read())
d[211:213] = (2000).to_bytes(2,'big')
open('new.jpg', 'wb').write(d)
```

![Python patch creating new.jpg](screenshots/60-builtdiff-python-patch.png)

Opening `new.jpg` revealed the flag directly in the image.

![new.jpg showing the flag](screenshots/61-builtdiff-flag.png)

**Flag:** `HQ11{4e791f196673528ee00980892cf44361}`

---

## 10. Secret Kickoff

**Category:** Cryptography · **Points:** ~100

> **A note on this one before the writeup:** my working notes from the contest contain a full step-by-step derivation that lands on `PALETEALSEDIMENTARYMOUNTAIN`. That derivation was wrong — it's a dead end I went down while trying things, not the actual solve. The platform's own confirmation screen (below) shows the real accepted answer was **"GENTLE TEAL ALPINE CANYON"**. I'm not going to reproduce the wrong math here since it would just be misleading; this section describes the approach at the level that's actually accurate.

After registering an account and logging in, the challenge describes two kids, Aarav and Vivaan, who invented a custom cipher to hide their football meeting spot from their parents and used it over email.

![Registration page](screenshots/62-secretkickoff-register.png)

![Login page](screenshots/63-secretkickoff-login.png)

A mailbox export was provided as the challenge artifact. Inside it, the ciphertext sat in the last email: 27 small decimal numbers (things like `0.962`, `0.385`, `0.808` ...).

![Challenge page with the download artifact](screenshots/64-secretkickoff-download-artifact.png)

The general idea, from the hints given in the challenge, was:

- "Give them the breadth of an entire alphabet" → each decimal is a fraction of 26 (the alphabet size), so multiply by 26.
- "Numbers fall awkwardly between places" → the results land just off whole numbers, so round them, then map the result to a letter.
- From there, the numbers alone don't read as English, so there's a second layer on top (a positional/shift-based cipher) that needs to be brute-forced to find the one offset that produces real words.

Working through that process and submitting the recovered phrase gave the correct answer and the flag.

![Correct answer confirmation with the flag](screenshots/65-secretkickoff-flag.png)

**Flag:** `HQ11{d0f5293a0fef9af8aff9f4bf65c72643}`

---

## Flag summary

| # | Challenge | Category | Flag |
|---|---|---|---|
| 1 | Identity Leak | Crypto / PKI | `HQ11{519f2daf785f96ddc6eef631edf7a9d3}` |
| 2 | Click Bait | Social engineering | `HQ11{cf6429be1bebe13eae623ca65c821456}` |
| 3 | Spin Your Luck | Web | `HQ11{e655c7247d9e916647944bc5850e2120}` |
| 4 | Ink Doesn't Lie | Forensics / JWT | `HQ11{a6059966b3837274be4b94fd69f8e4ba}` |
| 5 | Murphy's Echoes | Network forensics | `HQ11{a1e4d27be443c2bb89ce5c9904591403}` |
| 6 | The Forgotten Agent | DFIR | `HQ11{44818:AG-03:TB-2:MSK-2024-PROD-4d714eb0}` |
| 7 | Blank Signature | Web / JWT | `HQ11{8051e66c0f6f6c609bdf21079e2ff21e}` |
| 8 | Cipher Spice | Reverse engineering | `HQ11{7b2ad9e2d8fc4546659f15a9a786776f}` |
| 9 | Built Different | Steganography | `HQ11{4e791f196673528ee00980892cf44361}` |
| 10 | Secret Kickoff | Cryptography | `HQ11{d0f5293a0fef9af8aff9f4bf65c72643}` |

---

## Notes and limitations

- Round 1 had 15 challenges; this writeup only covers the 10 I actually got flags for. The remaining 5 aren't included since I don't have a complete, verified solve for them.
- Secret Kickoff's full worked math isn't reproduced here — see the note in that section.
- A couple of point values above are estimates where my notes didn't capture the exact score for a challenge.
- Screenshots are trimmed to the steps that actually mattered. A few redundant/duplicate captures from the original session were left out to keep this readable.

![That's a wrap](gifs/04-facepalm-closing.gif)
