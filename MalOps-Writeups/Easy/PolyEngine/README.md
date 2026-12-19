# PolyEngine: MalOps Writeup

> **Platform:** MalOps (Hunt.io) | **Category:** Stealer | **Difficulty:** Easy | **Tool:** IDA Pro
> **Sample:** `sample.bin`, a 49 KB x64 PE (polymorphic dropper) | **Questions:** 36 (360 pts)

## Scenario

A dropper protects its payload with a custom polymorphic engine. On each generation the engine re-encrypts the payload with a fresh key and rewrites the decryptor stub: register allocation is permuted, junk instructions are injected, and the loader entry point shifts, while the decrypted payload stays byte-identical. The task is to reverse the engine and recover what does **not** change between generations: the hashing seed, the container layout, the key derivation, the evasion logic, and finally the stage-2 payload.

![Challenge page](screenshots/01-setup-challenge-page.png)

![Lab files extracted on the FLARE VM](screenshots/02-setup-lab-files.png)

What the sample turned out to be, in one paragraph: a loader that hides every import behind API hashing, carries its payload in an `RT_RCDATA` resource wrapped in four layers (letter-substitution encoding, XTEA in counter mode, a small per-byte decryptor stub, LZNT1 compression), applies a signature-only DLL policy, burns 17 minutes in an API-hammering loop, runs a set of sandbox checks, spoofs its PEB, blinds ETW, reflectively loads a 24 KB second-stage PE, and that second stage downloads and launches `agent.exe` from a Netlify-hosted URL.

---

## Table of contents

- [Methodology](#methodology)
- [Core concepts](#core-concepts)
- [Reference tables](#reference-tables) (trailer layout, API hashes, evasion flag bits)
- **Part A, Triage and API hashing:** [Q1](#q1--sha256-of-the-sample) 路 [Q2](#q2--api-hashing-seed)
- **Part B, The encoded payload container:** [Q3](#q3--size-of-the-allocated-buffer) 路 [Q4](#q4--salt-for-the-substitution-alphabet) 路 [Q5](#q5--the-substitution-alphabet)
- **Part C, Mitigation policy and evasion:** [Q6](#q6--signature-policy) 路 [Q7](#q7--storesignedonly) 路 [Q8](#q8--microsoftsignedonly) 路 [Q9](#q9--sandbox-evasion-technique) 路 [Q10](#q10--delay-interval) 路 [Q11](#q11--time-source-api) 路 [Q12](#q12--apis-in-the-evasion-loop) 路 [Q13](#q13--evasion-flag-value) 路 [Q14](#q14--semaphore-name) 路 [Q15](#q15--sleep-forwarding-threshold) 路 [Q16](#q16--minimum-uptime) 路 [Q17](#q17--minimum-cpu-cores) 路 [Q18](#q18--screen-width-threshold) 路 [Q19](#q19--registry-key-for-recent-files)
- **Part D, Unpacking:** [Q20](#q20--decryption-key) 路 [Q21](#q21--spoofed-peb-members) 路 [Q22](#q22--spoofed-path) 路 [Q23](#q23--patched-api) 路 [Q24](#q24--patch-instructions) 路 [Q25](#q25--compression-format) 路 [Q26](#q26--jump-into-the-unpacked-code)
- **Part E, Stage 2:** [Q27](#q27--url-splitting-api) 路 [Q28](#q28--randomness-api) 路 [Q29](#q29--drop-directory) 路 [Q30](#q30--url-decryption-key) 路 [Q31](#q31--full-url) 路 [Q32](#q32--user-agent) 路 [Q33](#q33--winhttp-access-type) 路 [Q34](#q34--accepted-http-status-codes) 路 [Q35](#q35--process-creation-flag) 路 [Q36](#q36--malware-type)
- [Putting it together: execution chain](#putting-it-together-execution-chain)
- [Answer summary](#answer-summary)
- [Indicators of compromise](#indicators-of-compromise)
- [Detection ideas](#detection-ideas)
- [Notes and limitations](#notes-and-limitations)
- [Mistakes and gotchas](#mistakes-and-gotchas)

---

## Methodology

I did not run the sample at any point. Everything is static analysis plus a small Python re-implementation of the unpacker. Each answer was reached by following the code from a known starting point:

1. **Triage.** File type, hash, imports and strings. Only six `kernel32` imports and almost no readable strings point to API hashing.
2. **Find the hash resolver** by following the DLL-name strings (`ntdll.dll`, `kernel32.dll`, ...) to the code that reads them. That is `sub_140002F2C`, and it exposes the seed.
3. **Name the hash table.** I computed the hash of candidate API names with the same algorithm and matched them against the constants. After renaming the globals (`N`), every `X` (cross-reference) on a hash tells you where that API is used.
4. **Read `start` top to bottom** (entry point `0x140002B70`). The order of its calls is the order of the challenge questions.
5. **Follow each call into its function**, then check numbers in the disassembly as well as the decompiler (sizes, immediates, offsets).
6. **Read values from the file** in HxD when the decompiler only shows a variable, and decode hidden strings with CyberChef.
7. **Reproduce the unpacking** with `polyengine_unpack.py` (included in this folder) to get the second stage, then analyse it in a second IDA instance.

### IDA shortcuts used

| Key | Use |
| --- | --- |
| `Shift+F12` | Strings window |
| `F5` / `Tab` | Decompile / switch pseudocode and disassembly |
| `X` | Cross-references |
| `G` | Jump to address or name |
| `N` | Rename |
| `H` | Switch a constant between decimal and hex |
| `;` | Add a comment |

---

## Core concepts

**API hashing.** The sample imports no useful APIs. At runtime it finds a DLL by walking the loaded-module list and finds a function by walking that DLL's export table, comparing a hash of each name against a stored constant. Here the hash is `h = h*33 + c`, starting from a custom seed. Module names are hashed as upper-case UTF-16, function names as plain ASCII.

**Signed constants.** IDA prints many hash constants as negative decimal numbers (`dword_1400077E4 = -1190610922`). Treat them as 32-bit values: `-1190610922 & 0xFFFFFFFF = 0xB908B816`, or press `H` on the number.

**Config trailer.** The payload sits in an `RT_RCDATA` resource (id 26018, `0x65A2`). The last `0x118` bytes of that resource are a trailer holding the salt, sizes, decoy names and the evasion flags. The loader finds it by scanning backwards for a dword that equals the XOR of four earlier dwords.

**Four payload layers.** (1) Two letters from a 16-letter custom alphabet encode one byte. (2) The result is decrypted with XTEA in counter mode. (3) A small decryptor stub (the polymorphic part) removes a last byte-wise transform. (4) LZNT1 decompression yields a PE. Each layer is reversible, which is why the unpacking could be reproduced without running anything.

**Pointer arithmetic in the decompiler.** `*(v28 - 62)` on a `_DWORD *` means `-62 * 4 = -0xF8` bytes. Always convert, and cross-check against the assembly.

**Flag bitmask.** The trailer holds one flags dword. In the evasion dispatcher a **set bit disables** the matching technique, so `0x4012A` leaves almost everything enabled.

**PEB and `RTL_USER_PROCESS_PARAMETERS`.** The PEB (`gs:[0x60]` on x64) points to the process parameters, which hold the image path and command line that tools display. Rewriting them makes the process look like something else.

**ETW.** User-mode event providers deliver events through `EtwEventWrite`. Overwriting its first bytes with `xor eax, eax; ret` makes it report success and send nothing.

---

## Reference tables

### Trailer layout (resource offset from the start of the last `0x118` bytes)

The trailer starts at file offset `0xBD34` of `sample.bin` (`.rsrc` raw offset `0x6400` + `0xA0` into the section + `0x5894` into the resource).

| Offset | Size | Content | Value in this sample |
| --- | --- | --- | --- |
| `+0x00` | 16 | salt (alphabet seed and key-derivation input) | `d7f2e6e6078b5f7554bd845b91eddb54` |
| `+0x10` | 3 | selector bytes used when preparing memory for the stub | `00 01 02` |
| `+0x14` | 4 | decompressed payload size | `0x5E00` (24064) |
| `+0x18` | 4 | decryptor stub length | `0x45` (69) |
| `+0x1C` | 4 | encoded payload size | `0x2C4A` (11338) |
| `+0x24` | 0x80 | text field (empty here) | zeros |
| `+0xA4` | 0x40 | decoy executable name | `RuntimeBroker.exe` |
| `+0xE4` | | semaphore name | `Sem-1745` |
| `+0x104` | 4 | sleep-forwarding test length, ms | `0x3A98` (15000) |
| `+0x108` | 4 | minimum uptime, minutes | `7` |
| `+0x10C` | 4 | API-hammering interval, ms | `0xF9060` (1,020,000) |
| `+0x110` | 4 | evasion flags | `0x4012A` |
| `+0x114` | 4 | checksum: XOR of the four salt dwords | `0x9CE62915` |

### API hashes used in the answers (seed `0x79`, multiplier 33)

| Hash | API | Hash | API |
| --- | --- | --- | --- |
| `0x6374c90b` | VirtualAlloc | `0xb908b816` | EtwEventWrite |
| `0x9e2d2a22` | VirtualFree | `0x4a59b802` | AmsiScanBuffer |
| `0xef068e92` | ExitProcess | `0xb71dce69` | SetProcessMitigationPolicy |
| `0x422ecc3a` | RtlDecompressBuffer | `0x205b19f2` | Sleep |
| `0x81aa9697` | GetTickCount64 | `0x1768d7ea` | GetSystemInfo |
| `0x54b91515` | GetSystemMetrics | `0xa41f9c72` | CreateSemaphoreA |
| `0x4bcba457` | GetLastError | `0x700e24fb` | CloseHandle |
| `0x9baa7f50` | RegOpenKeyExA | `0xf1aa2a83` | RegQueryInfoKeyA |
| `0xab0891f6` | RegCloseKey | `0xd0d03639` | FindResourceW |
| `0x082712c1` | LoadResource | `0x3fa34c0a` | LockResource |
| `0x2c748ed1` | SizeofResource | `0xada9ec4b` | ZwProtectVirtualMemory |

Module hashes: `ntdll.dll` `0x15bcbee1`, `kernel32.dll` `0x99244ec9`, `kernelbase.dll` `0x244899ff`, `amsi.dll` `0xf9ac4a6d`.

### Evasion flag bits (`0x4012A` = bits 1, 3, 5, 8 and 18 set)

| Bit | Value | Where it is tested | Effect when **set** | In this sample |
| --- | --- | --- | --- | --- |
| 1 | `0x2` | `sub_1400028D8` | skip `sub_1400023A4` | skipped |
| 8 | `0x100` | `sub_140005724` | skip `sub_14000515C` | skipped |
| 18 | `0x40000` | `sub_1400028D8` | skip the AMSI patch (`sub_14000392C`) | skipped |
| 19 | `0x80000` | `start` | skip `SetProcessMitigationPolicy` | clear, so it runs |
| 16 | `0x10000` | `sub_140005724` | skip all environment checks | clear, so they run |
| 7, 9, 13 | `0x80`, `0x200`, `0x2000` | `sub_140005724` | skip a hard check | clear, so they run |
| 10, 11, 14, 15 | `0x400`, `0x800`, `0x4000`, `0x8000` | `sub_140005724` | skip a soft check | clear, so they run |
| 0, 2 | `0x1`, `0x4` | `sub_1400028D8` | skip the ETW patch / PEB spoof | clear, so both run |

---

# Part A: Triage and API hashing

## Q1 路 SHA256 of the sample

**Question:** What is the SHA256 value of the provided sample?

**Approach.** The lab zip (password `infected`) contains a single file, `sample.bin`. I hashed that file, not the zip.

```powershell
Get-FileHash .\sample.bin -Algorithm SHA256
```

![Get-FileHash output](screenshots/03-q1-sha256-get-filehash.png)

The same hash on VirusTotal shows a 49 KB 64-bit PE flagged by 41 of 66 vendors. Its automatic "code insights" summary already lists the techniques this writeup confirms below: custom API hashing, indirect syscalls, reflective PE loading, AMSI and ETW patching, PEB spoofing and anti-debugging checks.

![VirusTotal page for the same hash](screenshots/04-q1-virustotal-sample.png)

**Answer: `b1604ef4979214260c0036178da607f338b3cf46c18e935a3bd0c78d03de6605`**

---

## Q2 路 API-hashing seed

**Question:** Which seed is used during API-Hashing? (Hex)

**Approach.** Reading the answer off a function I had not yet found was the wrong order, so I worked from clues.

**1. Imports.** Only six `kernel32` functions are imported (`GetTickCount64`, `GetCurrentThreadId`, `SetLastError`, `GetSystemTimeAsFileTime`, `GetProcessHeap`, `GetCurrentProcessId`), which is compiler start-up noise. A sample that needs to allocate memory and talk to the network but imports none of those APIs resolves them itself.

![Imports window: kernel32 only](screenshots/05-q2-imports-kernel32-only.png)

**2. Strings.** The ASCII list is short (39 entries) and holds no API names. The module names are there as UTF-16 (Unicode strings must be enabled in the Strings window setup). DLL names without function names suggests the function names are hashed.

![Strings overview](screenshots/06-q2-strings-overview.png)

![UTF-16 module names](screenshots/07-q2-strings-utf16-dll-names.png)

**3. Follow a string to its user.** Code that hashes module names must read these strings. Cross-referencing `ntdll.dll` leads to exactly one place, `sub_140002F2C+5`.

![xref from the ntdll.dll string](screenshots/08-q2-ntdll-xref-sub_140002F2C.png)

**4. Read the hash loop.** The function begins with `mov edx, 79h` and a loop using `imul r8d, r8d, 21h`:

![Disassembly: mov edx, 79h](screenshots/09-q2-sub_140002F2C-disassembly-seed-79h.png)

The pseudocode makes the algorithm obvious. Every loop starts from `121`, and the step is `v2 = v4 + 33 * v2`:

![Pseudocode: v2 = 0x79 and 33 * v2](screenshots/10-q2-sub_140002F2C-pseudocode-seed-0x79.png)

```c
v2 = 0x79;                 // seed
do {
    v4 = v3 - 32;          // lower-case letters are folded to upper case
    ...
    v2 = v4 + 33 * v2;     // multiplier 33 (0x21)
} while ( *v1 != 0 );
dword_140007784 = v2;      // module hash for ntdll.dll
```

The seed is the value of the accumulator **before** the first character; `0x21` is the multiplier. Both appear in the assembly (`mov edx, 79h` and `imul ..., 21h`).

**Proof.** I computed the hash of a guessed name in Python and compared it with a constant in the table:

```python
def h(s):
    x = 0x79
    for c in s.encode(): x = (x * 33 + c) & 0xffffffff
    return x
print(hex(h("VirtualAlloc")))      # 0x6374c90b
```

`0x6374c90b` is `1668598027`, which is `dword_1400077D0` in the pseudocode. Several other names match as well (see the reference table), so the algorithm and seed are confirmed.

**Answer: `0x79`**

---

# Part B: The encoded payload container

## Q3 路 Size of the allocated buffer

**Question:** What is the size (in decimal) of the allocated memory for the encrypted payload?

**Approach.** The question mentions allocated memory, so I started from the hash of `VirtualAlloc`. After renaming `dword_1400077D0` to `h_VirtualAlloc`, `X` lists its users. One of them is `sub_1400034CC+93`, a large function that takes 15 parameters and handles a resource.

![Cross-references of h_VirtualAlloc](screenshots/11-q3-xrefs-h_VirtualAlloc.png)

**Reading `sub_1400034CC`.** It resolves four resource APIs by hash (`FindResourceW`, `LoadResource`, `LockResource`, `SizeofResource`), then:

```c
v22 = FindResourceW(0, word_140007008, 10);   // 10 = RT_RCDATA; id 0x65A2 = 26018
v24 = LoadResource(0, v22);
v25 = LockResource(v24);                      // pointer to the bytes
v26 = SizeofResource(0, v23);                 // 0x59AC
```

The `*a15 = 90 ... 106` error codes label the stages: 100 FindResource, 101 LoadResource, 102 Lock or size, 103 trailer not found, 104 size check, 105 stub-length check, 106 allocation failed. It then scans backwards for the trailer using a checksum (`*v28 == (*(v28-69) ^ *(v28-68) ^ *(v28-67) ^ *(v28-66))`) and sets `v29 = v28 - 69` dwords, the trailer start.

The allocation size is `v30`:

![v30 is read from the trailer](screenshots/12-q3-trailer-parse-v30-field.png)

![VirtualAlloc(0, v30, 12288, 4)](screenshots/13-q3-virtualalloc-size-v30.png)

```c
v30 = *(v28 - 62);                 // trailer + 0x114 - 62*4 = trailer + 0x1C
...
v38 = VirtualAlloc(0, v30, 12288, 4);   // MEM_COMMIT|MEM_RESERVE, PAGE_READWRITE
```

`(v28 - 62)` on a `_DWORD *` is `-62 * 4 = -0xF8` bytes from the checksum, which is trailer offset `0x1C`. In HxD at file offset `0xBD34 + 0x1C = 0xBD50` the bytes are `4A 2C 00 00`. Little-endian, that is `0x2C4A = 11338`. The pseudocode also shows `2 * v30` must fit inside the resource, because every payload byte is stored as two letters.

![HxD: trailer with salt and size](screenshots/14-q3-q4-hxd-trailer-salt-size.png)

**Answer: `11338`**

---

## Q4 路 Salt for the substitution alphabet

**Question:** What is the salt used to create the custom substitution alphabet?

**Approach.** In `sub_1400034CC`, just after the allocation:

```c
sub_140001098(a1: v29, a2: v45);                    // v29 = trailer start
sub_140001000(a1: v38, a2: v37, a3: v30, a4: v45);  // decode with v45
```

![Call sites](screenshots/15-q4-q5-call-sub_140001098-salt-pointer.png)

`sub_140001098` receives the trailer start and produces `v45`, which the decoder then uses. A function that takes only a pointer and consumes 16 bytes as two 64-bit values is reading a 128-bit salt, so the salt is the first 16 bytes of the trailer. In HxD these are the bytes from `0xBD34`:

```
D7 F2 E6 E6 07 8B 5F 75   54 BD 84 5B 91 ED DB 54
```

(The row boundary in HxD splits them across the `BD30` and `BD40` rows.) The following bytes `00 01 02 00` are the selector bytes, so the salt ends there.

![HxD: salt bytes](screenshots/14-q3-q4-hxd-trailer-salt-size.png)

The XOR of its four dwords, `0x9CE62915`, is the trailer checksum at `+0x114`, which confirms the byte range.

**Answer: `0xd7f2e6e6078b5f7554bd845b91eddb54`**

---

## Q5 路 The substitution alphabet

**Question:** What is the substitution alphabet, derived from the salt, used for decoding the payload? (ASCII)

**Approach.** `sub_140001098` copies `abcdefghijklmnopqrstuvwxyz` into a local array, builds two qwords from the salt, and shuffles.

![Pseudocode of sub_140001098](screenshots/16-q5-sub_140001098-pseudocode.png)

The pieces, in order:

1. `lo` and `hi` are the two little-endian qwords of the salt (two 8-iteration byte-shift loops).
2. Seed: `s = (hi * 0x9E3779B97F4A7C15) ^ lo`, replaced by the golden-ratio constant if it is zero.
3. 16 rounds of xorshift64 (`<<13`, `>>7`, `<<17`).
4. Each round picks `j = i + s % left` (with `left` going 26, 25, ...), swaps `a[i]` and `a[j]`, and outputs `a[i]`. That is a partial Fisher-Yates shuffle of 16 letters.

I re-implemented it:

```python
M = (1 << 64) - 1
def alphabet(salt):
    lo = int.from_bytes(salt[:8], 'little'); hi = int.from_bytes(salt[8:16], 'little')
    G = 0x9E3779B97F4A7C15
    s = ((hi * G) & M) ^ lo
    if s == 0: s = G
    a, out, left = bytearray(b'abcdefghijklmnopqrstuvwxyz'), bytearray(), 26
    for i in range(16):
        s ^= (s << 13) & M; s ^= s >> 7; s ^= (s << 17) & M
        j = i + s % left; left -= 1
        a[i], a[j] = a[j], a[i]; out.append(a[i])
    return out.decode()
print(alphabet(bytes.fromhex("d7f2e6e6078b5f7554bd845b91eddb54")))
```

![Python output](screenshots/17-q5-python-alphabet-dlmtrsunzwgcybfj.png)

**Check.** All 22,676 letters of the encoded stream fall inside this 16-letter set, and decoding them leads to valid code and then a PE (Q20 and Q25), so the order of the alphabet is right. The index of each letter is its nibble value (`d`=0, `l`=1, `m`=2, `t`=3, `r`=4, `s`=5, `u`=6, `n`=7, `z`=8, `w`=9, `g`=10, `c`=11, `y`=12, `b`=13, `f`=14, `j`=15). The first four letter pairs of the resource, `ln ct rz lc`, therefore decode to `17 B3 48 1B`.

**Answer: `dlmtrsunzwgcybfj`**

---

# Part C: Mitigation policy and evasion

The next calls in `start` (`0x140002B70`) are the ones the following questions are about. Here is the whole function after renaming:

![start: the call sequence](screenshots/21-q6-q10-start-pseudocode.png)

## Q6 路 Signature policy

**Question:** The packer prepares methods to evade detection. Which policy enforces only loading of specific signed DLLs?

**Approach.** The keyword is mitigation policy, so the API is `SetProcessMitigationPolicy` (hash `0xb71dce69`, visible as `0B71DCE69h` where the table is filled). Cross-referencing the renamed global gives one reader, `start+D1`.

![xrefs to h_SetProcessMitigationPolicy](screenshots/18-q6-xrefs-h_SetProcessMitigationPolicy.png)

The disassembly shows the call: `mov r8d, 4` (size), `mov [rbp+...], 1` (the structure), `lea ecx, [r8+4]` (policy = 8) and `call rax`.

![Disassembly of the call](screenshots/19-q6-q7-q8-policy-call-disassembly.png)

![Pseudocode of the call](screenshots/20-q6-q7-q8-policy-call-pseudocode.png)

The first argument is `8`. In the `PROCESS_MITIGATION_POLICY` enumeration, value 8 is `ProcessSignaturePolicy`, whose structure is `PROCESS_MITIGATION_BINARY_SIGNATURE_POLICY`. It makes the process refuse DLLs that are not signed as required.

The call is gated by `(flags & 0x80000) == 0`, and the flags are `0x4012A`, so it runs.

**Answer: `ProcessSignaturePolicy`**

---

## Q7 路 StoreSignedOnly

**Question:** A struct defines which DLLs are allowed to be loaded, based on the signature. Which value is assigned to the struct member `StoreSignedOnly`?

**Approach.** The structure is a single `DWORD Flags` with bitfields. Its first bits are `MicrosoftSignedOnly` (bit 0), `StoreSignedOnly` (bit 1) and `MitigationOptIn` (bit 2). The code stores `1` (`v16 = 1`) and passes its address with size 4. In binary that is `...001`: bit 0 set, bit 1 clear.

(Same screenshots as Q6.)

**Answer: `0`**

---

## Q8 路 MicrosoftSignedOnly

**Question:** Which value is assigned to the `MicrosoftSignedOnly` member?

**Approach.** Same structure and same instruction as Q7. Bit 0 of the stored `1` is `MicrosoftSignedOnly`. The effect is that only Microsoft-signed DLLs may load into the process, which blocks the injected DLLs that security products use for API hooking.

**Answer: `1`**

---

## Q9 路 Sandbox evasion technique

**Question:** Name the sandbox evasion technique this packer applies. (lowercase)

**Approach.** In `start`, the next call after the policy is `sub_140005658(v4, v14)`. Its body:

![sub_140005658](screenshots/22-q9-q11-q12-sub_140005658-api-hammering.png)

```c
if ( (a2 & 0x10040) == 0 )                  // 0x4012A & 0x10040 = 0, so it runs
{
    v2 = a1;                                // interval
    v5 = GetTickCount64;  v6 = VirtualAlloc;  v8 = VirtualFree;   // resolved by hash
    v9 = v5() + v2;                         // deadline
    while ( v5() < v9 )
    {
        v10 = v6(0, 4096, 12288, 4);        // VirtualAlloc(NULL, 0x1000, MEM_COMMIT|MEM_RESERVE, PAGE_READWRITE)
        if ( v10 != 0 )
            v8(v10, 0, 0x8000);             // VirtualFree(ptr, 0, MEM_RELEASE)
    }
}
```

The function spins until a deadline while repeatedly calling real APIs. A sandbox that fast-forwards `Sleep` calls gains nothing, because the clock only advances while work happens, and the API log fills with noise. That technique is **API hammering** (MITRE ATT&CK T1497.003, time-based evasion).

**Answer: `api-hammering`**

---

## Q10 路 Delay interval

**Question:** What time interval (in ms) is passed to the anti-sandbox delay function?

**Approach.** In `start`:

```c
v4 = 3000;
if ( v13 != 0 )
    v4 = v13;
sub_140005658(a1: v4, a2: v14);
```

`3000` is only a fallback. `v13` comes from the trailer: the parser's out-parameters `a11` to `a14` are the dwords at `+0x104`, `+0x108`, `+0x10C` and `+0x110` (`*((_DWORD *)v29 + 65)` ... `+ 68`), and `start` reads them as `v11` to `v14`. So `v13` is trailer `+0x10C`, at file offset `0xBD34 + 0x10C = 0xBE40`:

![HxD: 60 90 0F 00 at 0xBE40](screenshots/23-q10-hxd-hammer-interval.png)

`60 90 0F 00` is `0x000F9060` = `15 * 65536 + 0x9060` = **1,020,000** ms, about 17 minutes. (Same `start` screenshot as above.)

**Answer: `1020000`**

---

## Q11 路 Time-source API

**Question:** Which API is used to calculate the time elapsed?

**Approach.** In `sub_140005658`, `v5` is called once to set the deadline and again on every loop iteration. It takes no arguments, returns a number and is compared with a sum, so it is a clock. The hash global it is resolved from, `dword_1400077F8 = -2119526761`, is `0x81AA9697`, which equals `h("GetTickCount64")`. (`GetTickCount64` is also in the sample's imports.)

**Answer: `GetTickCount64`**

---

## Q12 路 APIs in the evasion loop

**Question:** Which two APIs are called sequentially within the evasion loop? (ascending; API1, API2)

**Approach.** The loop body in the pseudocode above calls `v6(0, 4096, 12288, 4)` then `v8(v10, 0, 0x8000)`. The arguments identify them: `0x1000`, `0x3000` and `4` are the size, allocation type and protection of `VirtualAlloc`; `0x8000` is `MEM_RELEASE`, which only `VirtualFree` takes. The hashes (`h_VirtualAlloc = 0x6374C90B`, `dword_1400077D4 = 0x9E2D2A22`) confirm it.

**Answer: `VirtualAlloc, VirtualFree`**

---

## Q13 路 Evasion flag value

**Question:** What is the value (in hex) of the flag used to determine which additional evasion techniques to apply?

**Approach.** The same variable, `v14`, is passed to every evasion function (`sub_140005658`, `sub_140005724`, `sub_1400028D8` through the structure), so it is the flags. It is the last trailer field, `+0x110`, at file offset `0xBE44`. HxD's data inspector shows the bytes `2A 01 04 00` as `262442`.

![HxD data inspector: 262442](screenshots/25-q13-hxd-flags-data-inspector.png)

`262442` is `0x4012A`, binary `0100 0000 0001 0010 1010` (bits 1, 3, 5, 8, 18).

The dispatcher `sub_140005724` shows how the bits are used:

![sub_140005724](screenshots/24-q13-sub_140005724-dispatcher.png)

```c
if ( (a1 & 0x10000) != 0 ) return 0;                  // master switch
if ( ((a1 & 0x80)   == 0 && sub_140005214() != 0)     // hard checks: any one trips it
  || ((a1 & 0x100)  == 0 && sub_14000515C() != 0)
  || ((a1 & 0x200)  == 0 && sub_1400052A4(a2) != 0)   // semaphore (Q14)
  || ((a1 & 0x2000) == 0 && sub_140005550(a3) != 0) ) // sleep forwarding (Q15)
    return 1;
v10 = 0;
if ( (a1 & 0x400)  == 0 ) v10  = sub_1400055FC(a4) != 0;   // uptime (Q16)
if ( (a1 & 0x800)  == 0 && sub_1400051B0() ) ++v10;        // CPU cores (Q17)
if ( (a1 & 0x4000) == 0 && sub_140005508() ) ++v10;        // screen width (Q18)
if ( (a1 & 0x8000) == 0 && sub_1400053A4() ) ++v10;        // recent files (Q19)
return v10 >= 2;
```

A set bit disables a check. Of the bits in `0x4012A`, only bit 8 is tested here, so only `sub_14000515C` is skipped. A non-zero return makes `start` call `ExitProcess`. The checks are two-tier: any one of the four hard checks quits, while the four soft checks (Q16 to Q19) must trip at least **two** at once.

**Answer: `0x4012a`**

---

## Q14 路 Semaphore name

**Question:** What is the name of the Semaphore being created?

**Approach.** The bit-9 test calls `sub_1400052A4(a2)`, where `a2` is the semaphore-name pointer. Reading that function:

```c
h = CreateSemaphoreA(NULL, 0, 1, name);      // maximum count 1
if ( GetLastError() == 0xB7 )                // ERROR_ALREADY_EXISTS
{
    CloseHandle(h);
    return 1;                                // another instance (or a replay) exists
}
return 0;
```

It is a single-instance marker: the first run creates the semaphore and keeps the handle, and a second run finds it already existing and quits. (If the name pointer is empty, the function falls back to a default name stored XOR `0x7A`, but here the trailer supplies one.) The name is at trailer `+0xE4`, file offset `0xBE18`:

![HxD: RuntimeBroker.exe and Sem-1745](screenshots/26-q14-q22-hxd-semaphore-and-decoy-name.png)

**Answer: `Sem-1745`**

---

## Q15 路 Sleep-forwarding threshold

**Question:** What is the minimum percentage of the requested sleep duration that must elapse to avoid detection of sleep-forwarding?

**Approach.** `sub_140005550(a3)`, where `a3` is `15000` from trailer `+0x104`:

![sub_140005550](screenshots/27-q15-sub_140005550-sleep-forwarding.png)

```c
v1 = 500; if ( a1 ) v1 = a1;            // 15000 ms
t0 = GetTickCount64();
Sleep(v1);
t1 = GetTickCount64();
return (t1 - t0) < v1 - v1 / 10;        // detected if less than 90% elapsed
```

`/ 10` is compiled as a multiply by `0xCCCCCCCD` and a shift, so the decompiler may print it either way. If a sandbox patches `Sleep` to return immediately or skips time, the real elapsed time is shorter than requested. The sample requires at least `v1 - 10%`, so 90%.

**Answer: `90`**

---

## Q16 路 Minimum uptime

**Question:** What is the minimum uptime (in minutes) of the infected machine required for the malware to continue the operation?

**Approach.** `sub_1400055FC(a4)`:

![sub_1400055FC](screenshots/28-q16-sub_1400055FC-uptime.png)

```c
v5 = GetTickCount64();                   // ms since boot
v6 = 2; if ( a1 != 0 ) v6 = a1;          // minutes, default 2
return v5 < 60000 * v6;                  // detected if the machine was booted too recently
```

A freshly started analysis VM has a low uptime. The argument `a4` is trailer `+0x108`, at `0xBE3C`:

![HxD: 7](screenshots/29-q16-hxd-min-uptime-7.png)

**Answer: `7`**

---

## Q17 路 Minimum CPU cores

**Question:** How many logic CPU core are required for the malware to continue the operation?

**Approach.** `sub_1400051B0`:

![sub_1400051B0](screenshots/30-q17-sub_1400051B0-cpu-cores.png)

It zeroes a `0x30`-byte buffer (the size of `SYSTEM_INFO` on x64), calls `GetSystemInfo` (hash `0x1768D7EA`) and returns `v5 < 2`, where `v5` is the field at offset `0x20`, `dwNumberOfProcessors`. Applying the `SYSTEM_INFO` type in IDA shows the name. A machine with fewer than two logical processors is flagged, so two are required.

**Answer: `2`**

---

## Q18 路 Screen-width threshold

**Question:** What is the maximum screen width, in pixels, that the malware flags as suspicious?

**Approach.** `sub_140005508` resolves `GetSystemMetrics` and calls it with `0`, which is `SM_CXSCREEN` (primary screen width):

![sub_140005508](screenshots/31-q18-sub_140005508-screen-width.png)

```c
v3 = GetSystemMetrics(0);
if ( v3 == 0 ) return 0;
return v3 <= 1024;
```

The comparison is `<=`, so a width of exactly 1024 is flagged (typical of default VM resolutions).

**Answer: `1024`**

---

## Q19 路 Registry key for recent files

**Question:** Which Registry key is checked to determine the amount of the files opened recently?

**Approach.** `sub_1400053A4` does not contain the path as text. It is decoded at runtime:

![sub_1400053A4 pseudocode](screenshots/32-q19-sub_1400053A4-pseudocode.png)

The disassembly shows the decoder (`lea rax, byte_140006270`, `xor al, 7Ah`, `cmp rcx, 3Eh`) and, just below, the hive constant `0FFFFFFFF80000001h` loaded into `rcx` for `RegOpenKeyExA`:

![XOR 7Ah loop and HKCU constant](screenshots/33-q19-xor-7a-and-hkcu-constant.png)

- The key byte is `0x7A`, the length is `0x3E` = 62 bytes, and the source is at `0x140006270` (file offset `0x5070`).
- `0x80000001` is the predefined key `HKEY_CURRENT_USER` (sign-extended to 64 bits).
- The next calls are `RegQueryInfoKeyA` (subkey count) and a compare against 5, flagging a profile with very few recent-document entries.

HxD, selecting the 62 bytes at `0x5070`:

![HxD: encoded bytes](screenshots/34-q19-hxd-encoded-registry-bytes.png)

CyberChef (`From Hex`, then `XOR` with key `7A` in hex) decodes them:

![CyberChef output](screenshots/35-q19-cyberchef-registry-path.png)

The output ends with an extra `z`. That is the unencoded `00` terminator XORed with `0x7A`, not part of the path. The subkey is therefore `Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs`, and with the hive from the code the full key is below.

**Answer: `HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs`**

---

# Part D: Unpacking

## Q20 路 Decryption key

**Question:** What is the key to perform the decryption of the embedded payload? (Hex)

**Approach.** Back in `start`, after the environment checks, comes `sub_1400028D8`. Its first real work is two calls:

![sub_1400028D8: key derivation and decrypt](screenshots/36-q20-sub_1400028D8-kdf-and-decrypt-calls.png)

```c
sub_140001E48(&ctx, a1 + 52);                  // derive the key; a1+52 = S+0x34 = trailer[0..16]
sub_140001D58(blob, size, &ctx);               // decrypt the whole 11338-byte blob in place
```

`S+0x34` holds the 16 trailer bytes copied there by the parser (`*v40 = *(v40 + v29 - a5)` four times). Reading the two functions:

- `sub_140001D58` is **XTEA in counter mode**: 32 rounds of `v0 += (((v1 << 4) ^ (v1 >> 5)) + v1) ^ (sum + key[sum & 3])` and the matching `v1` step with `key[(sum >> 11) & 3]`. The delta is built as `0x409AC756 ^ 0xDEADBEEF`, which is the usual `0x9E3779B9` hidden in two constants. The keystream block is `(counter_lo, counter_hi)` and is XORed into 8 data bytes at a time.
- `sub_140001E48` mixes the constants `0xDEADBEEF`, `0x409AC756`, `0x842FC776`, `0x51B60233`, `0xB074554E` and `0x14CF7F39` and XORs the result with the four dwords of the 16 input bytes, producing the four-dword XTEA key.
- Right after the call, the code saves the first dword (`result = *(_DWORD *)(a1 + 52)`) and **zeroes** the 16 input bytes (`*(_DWORD *)(a1 + 52) = 0`, then `+ 56` and `+ 60`), so a debugger has to stop before that. In the pseudocode `a1 + 32` and `a1 + 40` are the blob pointer and its size, and the key buffer is the third argument of the decrypt call.

The scenario text says RC4, but the code in this sample uses XTEA-CTR. I reproduced both functions in `polyengine_unpack.py`. Run on the sample, it prints the derived key and then decrypts, applies the stub (Q22 and Q25 below) and produces a valid PE, which confirms the key is right:

![Output of polyengine_unpack.py](screenshots/37-q20-unpack-script-output.png)

```
[Q20] derived key : 0x38ca61e5b89539c12cb63e422e48e783   (input key bytes = salt)
```

The 16 bytes fed into the derivation are the trailer salt `d7f2e6e6078b5f7554bd845b91eddb54` (Q4). The key actually used by the cipher is the derived value above.

**Answer: `0x38ca61e5b89539c12cb63e422e48e783`**

---

## Q21 路 Spoofed PEB members

**Question:** Which two members of the PEB are spoofed during unpacking? (ascending; MEMBER1, MEMBER2)

**Approach.** `sub_1400028D8` calls `sub_140003B54`, which begins with `gs:[60h]` (the PEB) and loads `PEB->ProcessParameters`. After applying `RTL_USER_PROCESS_PARAMETERS` to the pointer, the writes resolve to named members:

![sub_140003B54: ImagePathName and CommandLine](screenshots/38-q21-peb-members-spoofed.png)

```c
ProcessParameters->ImagePathName.Buffer   // copied over, Length updated
ProcessParameters->CommandLine.Buffer     // copied over, Length updated
v1->BeingDebugged = 0;
v1->NtGlobalFlag  = 0;
```

The same function also clears `BeingDebugged` and `NtGlobalFlag`, and touches a process-heap flag, which hides the debugger indicators. The two members that receive a new path are `CommandLine` and `ImagePathName`.

**Answer: `CommandLine, ImagePathName`**

---

## Q22 路 Spoofed path

**Question:** Name the full spoofed path of the executable being written into the PEB members.

**Approach.** The path is built in `sub_1400028D8` in two pieces before it is passed to `sub_140003B54`:

![sub_1400028D8: path builder](screenshots/39-q22-sub_1400028D8-path-builder.png)

1. A loop decodes **20 bytes** from `byte_140006040` with `^ 0x66` and widens them to UTF-16. In the file that is offset `0x4E40`.
2. A second loop appends the ASCII name stored in the trailer at `+0xA4` (up to `0x4F` characters).

Piece one in HxD and CyberChef:

![HxD: 20 bytes at 0x4E40](screenshots/40-q22-hxd-xor66-prefix.png)

![CyberChef: XOR 66 gives C:\Windows\System32\](screenshots/41-q22-cyberchef-prefix-system32.png)

Piece two is `RuntimeBroker.exe` at file offset `0xBDD8` (see the HxD screenshot under Q14). Joined together:

**Answer: `C:\Windows\System32\RuntimeBroker.exe`**

---

## Q23 路 Patched API

**Question:** Which API is patched to prevent broadcasting events to registered consumers?

**Approach.** Event consumers are fed through ETW, and the user-mode write function is `EtwEventWrite`. Its hash is `0xB908B816` (`dword_1400077E4 = -1190610922`). After renaming the global, `X` shows one writer (the table fill) and one reader, `sub_140003A2C`:

![xrefs to the EtwEventWrite hash](screenshots/42-q23-xrefs-etweventwrite-hash.png)

`sub_140003A2C` resolves the function in `ntdll`, then makes its page writable (new protection `4`) with an **indirect syscall** to `ZwProtectVirtualMemory` (hash `0xADA9EC4B`): the sample looks up the syscall number and a `syscall; ret` gadget inside `ntdll` and calls through its own stub, so no hooked API is touched. It then writes the patch and restores protection `0x20`.

**Answer: `EtwEventWrite`**

---

## Q24 路 Patch instructions

**Question:** After the malware retrieves the address of the targeted function, it patches it with specific bytes. What are the two mnemonics being inserted? (format: `*** ***, ***; ***`)

**Approach.** In `sub_140003A2C` the patch is two stores:

![Patch in sub_140003A2C](screenshots/43-q23-q24-sub_140003A2C-patch.png)

```c
*(_WORD *)v2 = -16333;        // 0xC033
*((_BYTE *)v2 + 2) = 0xC3;
```

`0xC033` is stored little-endian, so the bytes are `33 C0 C3`. Reading them by hand: `C3` is `ret`; `33 C0` is `xor` with ModRM `C0` (`11 000 000`: register to register, both `eax`), so `xor eax, eax`. Disassembling in CyberChef gives the same.

My first attempt put a `From Hex` step in front of `Disassemble x86` and returned nonsense (`ADD BYTE PTR [RAX],AL`). The disassembler appears to take the hex text itself:

![Wrong recipe: From Hex first](screenshots/44-q24-cyberchef-wrong-recipe.png)

With the `From Hex` step removed:

![Correct disassembly](screenshots/45-q24-cyberchef-xor-eax-eax-ret.png)

The function now returns 0 (success) immediately and never emits an event.

**Answer: `xor eax, eax; ret`**

---

## Q25 路 Compression format

**Question:** What compression format is used to decompress the decrypted payload?

**Approach.** After `sub_1400028D8` has decrypted the blob, `sub_1400025C4` copies the 69-byte stub into executable memory and runs it over the remaining `0x2C05` bytes. The stub is the polymorphic part. Decrypted, its core is a short per-byte loop:

```asm
loop:
  mov  al, [rcx+r9]
  xor  al, 99h
  neg  al
  add  al, 0A6h
  neg  al
  rol  al, 6
  not  al
  xor  al, 0B0h
  mov  [rcx+r9], al
  add  r9, 1
  cmp  rdx, r9          ; rdx = 0x2C05
  jne  loop
  ret
```

Around it sit junk instructions (`nop`, redundant `test r10, r10`, `xor r11d, r11d`), which change on every generation while the effect stays the same.

Then `sub_1400033B4` decompresses:

![sub_1400033B4](screenshots/46-q25-sub_1400033B4-rtldecompressbuffer.png)

It resolves `RtlDecompressBuffer` (hash `0x422ecc3a`), allocates the output with `VirtualAlloc(0, 0x5E00, 0x3000, 4)`, and sets `ecx` to `2` before `call rbp`. The first parameter of `RtlDecompressBuffer` is `CompressionFormat`, and format `2` is `COMPRESSION_FORMAT_LZNT1`:

![Format reference](screenshots/47-q25-lznt1-format-reference.png)

The output is checked against the expected size and starts with `MZ`: 24,064 bytes (`0x5E00`), as the script output under Q20 shows.

**Answer: `LZNT1`**

---

## Q26 路 Jump into the unpacked code

**Question:** At which address does the jump to the unpacked code happen?

**Approach.** The last call in `start` is `sub_1400029EC`. Flag bit `0x20000` selects between two ways of running the decompressed buffer: if it is set, the buffer is made executable (indirect syscall) and called directly as raw shellcode (`call [rdi+88h]`); if it is clear, the buffer is mapped as a PE by `sub_140001474`. The bit is clear here, so `sub_140001474` runs. It is a reflective PE loader (header walk, section copy, relocations, import fixing). The final step of any loader is a call to the new image's entry point, so I looked for the last `call rax`:

![End of the reflective loader](screenshots/48-q26-call-rax-entry-point.png)

```
14000183A  mov  eax, [rdi+28h]     ; AddressOfEntryPoint
14000183D  add  rax, rbx           ; + new image base
140001840  call rax                ; jump into the unpacked PE
```

`+0x28` from the NT headers is `AddressOfEntryPoint` (4-byte signature, 20-byte file header, then `0x10` into the optional header: `0x18 + 0x10 = 0x28`).

**Answer: `0x140001840`**

---

# Part E: Stage 2

Stage 2 is the 24,064-byte PE produced by the unpacker (SHA256 `4040bea4b89030f2a71de1e6a8b581e5732fecf4117a11c919c0c4f47788055d`). Unlike stage 1 it has ordinary imports (`KERNEL32`, the C runtime, `USER32` for `wsprintfW`, and `WINHTTP`), so the Imports window does most of the work. Everything below is in one function, `sub_1400016E0`.

## Q27 路 URL-splitting API

**Question:** Which imported API is responsible for splitting an URL into parts?

**Approach.** Searching the stage-2 Imports window for `Crack` finds a single function:

![Imports: WinHttpCrackUrl](screenshots/49-q27-imports-winhttpcrackurl.png)

Its call, with the URL length coming from `lstrlenW`, the URL, and the `URL_COMPONENTS` structure (whose first dword is its own size, `0x68`):

![Call to WinHttpCrackUrl](screenshots/50-q27-q32-q33-crackurl-and-winhttpopen.png)

The host, path, port and scheme it returns are then used for `WinHttpConnect` and `WinHttpOpenRequest`.

**Answer: `WinHttpCrackUrl`**

---

## Q28 路 Randomness API

**Question:** Which Windows API is used to include some randomness into the file being created?

**Approach.** I searched Strings for the file-name format. It is a UTF-16 string, `%s%s%08lx.exe` (length `0x1A`):

![Strings: the format string](screenshots/51-q28-strings-format-string.png)

Its single user is a `wsprintfW` call at `0x14000176A`. The format means: a path, a fixed prefix, and an 8-digit zero-padded hex number. Following the arguments back:

![GetTickCount, GetTempPathW and wsprintfW](screenshots/52-q28-q29-gettickcount-wsprintfw-gettemppath.png)

```
call rsi                      ; GetTickCount
...
mov  [rsp+...+dwFlags], eax   ; fifth argument, the %08lx value
lea  r9, a6b948e              ; L"b6948e"  (fixed prefix)
call cs:wsprintfW
```

The file name is therefore `<temp dir>b6948e<tick count, 8 hex digits>.exe`. There is no `rand` or crypto-random import in the file, so the tick count is the only source. (`GetTickCount` is called twice, but only the second call, at `0x140001740`, feeds the file name.)

**Answer: `GetTickCount`**

---

## Q29 路 Drop directory

**Question:** Into which directory will the next stage payload be written?

**Approach.** The first `%s` of the format is a buffer filled by `GetTempPathW(0x104, buf)`, which appears just before in the same function (`0x140001719`):

![Imports: GetTempPathW](screenshots/53-q29-imports-gettemppathw.png)

![xrefs to GetTempPathW](screenshots/54-q29-xrefs-gettemppathw.png)

`mov r8, rbx` in the previous screenshot passes that buffer as the third argument of `wsprintfW`, so the file lands in the temp directory (`TMP`, then `TEMP`, then the user profile, in that order).

**Answer: `%TEMP%`**

---

## Q30 路 URL decryption key

**Question:** What key is used to decrypt the URL? (Hex)

**Approach.** The loop right after the `wsprintfW` call decodes the URL:

![The XOR decoder](screenshots/55-q30-xor-0xf9-decoder.png)

```
140001780  movzx eax, byte ptr [rcx+rdx]
140001784  xor   eax, 0FFFFFFF9h        ; key
140001787  movzx eax, al
14000178A  mov   [rbx+rdx*2], ax        ; widen to UTF-16
140001792  cmp   rdx, 2Dh               ; 45 bytes
```

`0xFFFFFFF9` is `-7` sign-extended, and `movzx eax, al` keeps only the low byte, so the key is `0xF9`. The 45 encoded bytes start at `0x140005180` (file offset `0x3180` of `stage2.exe`), right after the wide user-agent string:

![.rdata: user agent and encoded bytes](screenshots/56-q30-q32-rdata-user-agent-and-encoded-url.png)

**Check by crib.** A URL passed to `WinHttpCrackUrl` should start with `https`. The first five encoded bytes are `91 8D 8D 89 8A`; `https` is `68 74 74 70 73`. `0x91 ^ 0x68`, `0x8D ^ 0x74`, `0x8D ^ 0x74`, `0x89 ^ 0x70` and `0x8A ^ 0x73` are all `0xF9`. A repeating result means a single-byte key.

**Answer: `0xf9`**

---

## Q31 路 Full URL

**Question:** What is the full URL being contacted by the payload?

**Approach.** CyberChef: `From Hex` on the 45 bytes, then `XOR` with key `F9` (hex):

![CyberChef: decoded URL](screenshots/57-q30-q31-cyberchef-url.png)

The URL is `https` (the scheme check in the code, `cmp ebx, 2` followed by `shl eax, 17h`, produces `WINHTTP_FLAG_SECURE`, `0x800000`). The host is a Netlify-hosted subdomain that mimics a CDN name, and the file is `agent.exe`.

**Answer: `https://cdn-edge-f3f85b.netlify.app/agent.exe`**

---

## Q32 路 User-Agent

**Question:** Which User Agent is used for the HTTP request?

**Approach.** The first argument of `WinHttpOpen` is the agent string. In the disassembly, `lea rcx, pszAgentW` sits just before the call:

![WinHttpOpen call with pszAgentW](screenshots/50-q27-q32-q33-crackurl-and-winhttpopen.png)

Double-clicking the label shows the UTF-16 string in `.rdata` (address `0x1400050A0`):

![.rdata: the user-agent string](screenshots/56-q30-q32-rdata-user-agent-and-encoded-url.png)

It impersonates Chrome 131 on Windows 10, so the traffic blends in with normal browsing.

**Answer: `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36`**

---

## Q33 路 WinHTTP access type

**Question:** Which access type is used for the HTTP request?

**Approach.** The second argument of `WinHttpOpen` is `dwAccessType`, and the disassembly annotates it:

![mov edx, 4 ; dwAccessType](screenshots/59-q33-mov-edx-4-dwaccesstype.png)

The documented values are `0` default proxy, `1` no proxy, `3` named proxy and `4` automatic proxy:

![WinHttpOpen dwAccessType table](screenshots/58-q33-winhttpopen-accesstype-reference.png)

Four is `WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY`, which uses the system and per-user proxy configuration. The name fits the mask (`7_6_4_9_5` letters).

**Answer: `WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY`**

---

## Q34 路 Accepted HTTP status codes

**Question:** Which two HTTP status codes does the malware check for? (Decimal)

**Approach.** After the request is sent and the response received, `WinHttpQueryHeaders` is called with `dwInfoLevel = 0x20000013`: the status-code query (`0x13`) combined with the "return as a number" flag (`0x20000000`):

![WinHttpQueryHeaders: dwInfoLevel 20000013h](screenshots/60-q34-winhttpqueryheaders-infolevel.png)

The result is then compared twice. IDA shows `0C8h` and `0CEh`; pressing `H` shows decimal:

![cmp eax, 200 and cmp eax, 206](screenshots/61-q34-status-codes-200-206.png)

`200` is OK and `206` is Partial Content. Any other status makes the function clean up and give up.

**Answer: `200, 206`**

---

## Q35 路 Process creation flag

**Question:** What creation flag is used to create a process for the dropped file? (Hex)

**Approach.** Cross-referencing `CreateProcessW` leads into `sub_1400016E0`, to the call that starts the dropped file:

![xrefs to CreateProcessW](screenshots/62-q35-xrefs-createprocessw.png)

The sixth argument is `dwCreationFlags`, passed on the stack (`[rsp+28h]`):

![CreateProcessW with 8000004h](screenshots/63-q35-createprocessw-flags-0x8000004.png)

The value `0x8000004` is two flags: `0x08000000` (`CREATE_NO_WINDOW`) and `0x00000004` (`CREATE_SUSPENDED`). The blocks around it in the same screenshot show `SetFileInformationByHandle`, `ResumeThread` and `CloseHandle`. In the disassembly just before the call, the file is reopened with `DELETE` access and `FILE_FLAG_DELETE_ON_CLOSE` (`0x4000000`), so once `SetFileInformationByHandle` marks it for deletion and `ResumeThread` lets the hidden process run, the dropped executable erases its own file when the handles close.

**Answer: `0x8000004`**

---

## Q36 路 Malware type

**Question:** What type of malware can the payload be defined?

**Approach.** I judged the payload by what it does and what it lacks. The imports are `KERNEL32`, the C runtime, one `USER32` function (`wsprintfW`) and a set of `WINHTTP` functions:

![WinHTTP functions in the import table](screenshots/64-q36-winhttp-api-set.png)

The behaviour, in order: build a name in `%TEMP%`, download `agent.exe` over HTTPS, write it to disk, start it hidden and suspended, resume it, delete the file. There are no credential, browser, clipboard, keyboard or registry APIs and no `advapi32` or `crypt32`, so this payload does not steal anything itself. Its only job is to fetch and run another program. That is a loader; the 7-letter answer the platform asks for is **Dropper** (it writes a file to disk and launches it, which the challenge's own wording, "dropped file", also uses). Strictly, one that fetches its next stage from the network is also called a downloader.

**Answer: `Dropper`**

---

## Putting it together: execution chain

```
sample.bin  (PE32+, six kernel32 imports, everything else resolved by hash)
   |
start 0x140002B70
   |- sub_140002F2C        build module/API hash table  (hash = hash*33 + c, seed 0x79)
   |- sub_140002820 -> sub_1400034CC
   |       RT_RCDATA 26018 -> scan back for trailer -> salt/sizes/names/flags
   |       alphabet from salt (dlmtrsunzwgcybfj) -> decode 11338 bytes into a VirtualAlloc buffer
   |- SetProcessMitigationPolicy(8 = ProcessSignaturePolicy, Flags = 1)      Q6-Q8
   |- sub_140005658        API hammering: VirtualAlloc/VirtualFree for 1,020,000 ms   Q9-Q12
   |- sub_140005724        hard checks: semaphore Sem-1745, 15 s sleep test (90%)
   |                       soft checks (need 2): uptime < 7 min, < 2 cores,
   |                                             width <= 1024, few RecentDocs      Q13-Q19
   |- sub_1400028D8        XTEA-CTR decrypt (derived key) -> PEB spoof
   |                       (RuntimeBroker.exe) -> EtwEventWrite = xor eax,eax; ret   Q20-Q24
   |- sub_1400025C4        69-byte stub transform -> LZNT1 -> 24,064-byte PE            Q25
   '- sub_1400029EC -> sub_140001474   reflective load -> call rax (0x140001840)       Q26

stage 2  (sub_1400016E0)
   decode URL (XOR 0xF9) -> WinHttpCrackUrl -> WinHttpOpen (Chrome 131 UA, automatic proxy)
   -> GET https://cdn-edge-f3f85b.netlify.app/agent.exe  (accepts 200 / 206)
   -> %TEMP%\b6948e<tick>.exe -> CreateProcessW(CREATE_NO_WINDOW|CREATE_SUSPENDED)
   -> delete-on-close -> ResumeThread                                                  Q27-Q36
```

## Answer summary

| # | Question | Answer |
| --- | --- | --- |
| 1 | SHA256 of the sample | `b1604ef4979214260c0036178da607f338b3cf46c18e935a3bd0c78d03de6605` |
| 2 | API-hashing seed | `0x79` |
| 3 | Allocated size for the encrypted payload | `11338` |
| 4 | Salt for the substitution alphabet | `0xd7f2e6e6078b5f7554bd845b91eddb54` |
| 5 | Substitution alphabet | `dlmtrsunzwgcybfj` |
| 6 | Signed-DLL policy | `ProcessSignaturePolicy` |
| 7 | `StoreSignedOnly` | `0` |
| 8 | `MicrosoftSignedOnly` | `1` |
| 9 | Sandbox evasion technique | `api-hammering` |
| 10 | Delay interval (ms) | `1020000` |
| 11 | Time-source API | `GetTickCount64` |
| 12 | APIs in the evasion loop | `VirtualAlloc, VirtualFree` |
| 13 | Evasion flag value | `0x4012a` |
| 14 | Semaphore name | `Sem-1745` |
| 15 | Sleep-forwarding threshold (%) | `90` |
| 16 | Minimum uptime (minutes) | `7` |
| 17 | Minimum logical CPU cores | `2` |
| 18 | Screen width flagged (px) | `1024` |
| 19 | Registry key for recent files | `HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs` |
| 20 | Payload decryption key | `0x38ca61e5b89539c12cb63e422e48e783` |
| 21 | Spoofed PEB members | `CommandLine, ImagePathName` |
| 22 | Spoofed executable path | `C:\Windows\System32\RuntimeBroker.exe` |
| 23 | Patched API | `EtwEventWrite` |
| 24 | Patch instructions | `xor eax, eax; ret` |
| 25 | Compression format | `LZNT1` |
| 26 | Jump into unpacked code | `0x140001840` |
| 27 | URL-splitting API | `WinHttpCrackUrl` |
| 28 | Randomness API | `GetTickCount` |
| 29 | Drop directory | `%TEMP%` |
| 30 | URL decryption key | `0xf9` |
| 31 | Full URL | `https://cdn-edge-f3f85b.netlify.app/agent.exe` |
| 32 | User-Agent | `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36` |
| 33 | WinHTTP access type | `WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY` |
| 34 | Accepted HTTP status codes | `200, 206` |
| 35 | Process creation flag | `0x8000004` |
| 36 | Malware type | `Dropper` |

## Indicators of compromise

Network and files are defanged.

| Type | Value |
| --- | --- |
| Sample SHA256 | `b1604ef4979214260c0036178da607f338b3cf46c18e935a3bd0c78d03de6605` |
| Stage-2 SHA256 | `4040bea4b89030f2a71de1e6a8b581e5732fecf4117a11c919c0c4f47788055d` (24,064 bytes) |
| Download URL | `hxxps://cdn-edge-f3f85b[.]netlify[.]app/agent[.]exe` |
| User-Agent | Chrome 131 on Windows 10 string above, sent over WinHTTP with automatic proxy |
| Dropped file | `%TEMP%\b6948e<8 hex digits>.exe` |
| Semaphore | `Sem-1745` |
| Spoofed identity | `C:\Windows\System32\RuntimeBroker.exe` in the PEB |
| Resource | `RT_RCDATA` id 26018 (`0x65A2`) |
| Salt / key input | `d7f2e6e6078b5f7554bd845b91eddb54` |
| ETW patch bytes | `33 C0 C3` at the start of `ntdll!EtwEventWrite` |
| Hash fingerprint | `hash = hash*33 + c`, seed `0x79` (module names upper-cased UTF-16) |

## Detection ideas

- **Static:** a 64-bit PE with only six `kernel32` imports and a large `RT_RCDATA` resource whose last `0x118` bytes end in a dword equal to the XOR of four earlier dwords. YARA on the hash constants (`0x6374c90b`, `0x9e2d2a22`, `0xb908b816`) and the XTEA delta built as `0x409AC756 ^ 0xDEADBEEF`.
- **Behaviour:** a process that spends many minutes in a tight `VirtualAlloc`/`VirtualFree` loop while polling `GetTickCount64`; a `CreateSemaphoreA` with `GetLastError() == 0xB7` check as a single-instance guard; reads of `HKCU\...\Explorer\RecentDocs` together with `GetSystemMetrics(0)` and `GetSystemInfo`.
- **Tampering:** `SetProcessMitigationPolicy` with `ProcessSignaturePolicy` on a process that then loads nothing unsigned; a write to the first bytes of `ntdll!EtwEventWrite`; a process whose PEB image path and command line say `RuntimeBroker.exe` but whose mapped image is not.
- **Network:** a WinHTTP request with a Chrome user-agent to a `*.netlify.app` host with a CDN-like name, fetching an `.exe`; accepted statuses 200 and 206.
- **Host:** an executable created in `%TEMP%` with a `b6948e` prefix, started with `CREATE_SUSPENDED | CREATE_NO_WINDOW`, and deleted while running (`FILE_FLAG_DELETE_ON_CLOSE`).

## Notes and limitations

- **Static only.** The sample was never executed. The unpacker (`polyengine_unpack.py`) reproduces the container layers; its output (SHA256 and `MZ` header) is the check that the key and alphabet are right.
- **Q20 wording.** The key bytes passed into the derivation are the trailer salt; the key the cipher actually uses is the derived one. I answered with the derived value. The input bytes are `0xd7f2e6e6078b5f7554bd845b91eddb54`.
- **Q36 wording.** The payload downloads and launches another program. It fits "dropper" in the seven-letter answer; "downloader" would be the other fair description.
- **Not covered by any question** and only partly read: `sub_140005214` and `sub_14000515C` (the other two hard checks), `sub_1400046E4` and `sub_14000433C` (they gate an exit in `start`), `sub_1400023A4` and `sub_1400049C8` (skipped or gated by flags), and the routines that prepare executable memory for the stub (`sub_140004B30`, `sub_140004F24`), which use a table of system DLL names stored XOR `0x5A`. The AMSI patch routine (`sub_14000392C`) exists but is skipped in this configuration.
- **Q14** is reconstructed from the dispatcher call, the decoded name and the function's logic; the function body itself was not captured in a screenshot.
- **Flag semantics.** "Set bit disables" holds for every bit I traced; the gate on `sub_1400049C8` is the opposite way round (it needs its bit set).

## Mistakes and gotchas

1. **Wide strings are hidden by default.** IDA's Strings window lists ASCII only. The module names (and the format string in stage 2) only appear after enabling Unicode strings.
2. **Hashes shown as negative decimals.** `dword_1400077E4 = -1190610922` looked unrelated to my computed `0xb908b816` until I converted it with `& 0xFFFFFFFF` (or `H`).
3. **Decompiler dropped an argument.** `SetProcessMitigationPolicy` shows as `v3(a1: 8, a2: &v16)` because IDA guessed a two-argument type. The disassembly has `mov r8d, 4` for the size, so the real call has three. Check the registers when a resolved call looks short.
4. **Pointer scaling.** `*(v28 - 62)` is `-62 * 4` bytes. Converting it to the trailer offset `0x1C` is what made the HxD read possible.
5. **CyberChef recipe order.** `Disassemble x86` with a `From Hex` step in front returned a single wrong instruction. Feeding it the hex text directly gave `xor eax, eax` and `ret`.
6. **The trailing `z` in the registry path** is the unencoded NUL byte XORed with the key, not part of the answer.
7. **Two `GetTickCount` calls.** Only the one whose result becomes the fifth `wsprintfW` argument matters for Q28.
8. **ASLR if you debug.** The file has `DYNAMIC_BASE`, so a debugger will not load it at `0x140000000`; add the RVA to the module base shown in the memory map.

---

*Writeup by the analyst. Screenshots are original IDA Pro, HxD, CyberChef and terminal captures from the analysis session; `polyengine_unpack.py` is the helper used to reproduce the unpacking.*
