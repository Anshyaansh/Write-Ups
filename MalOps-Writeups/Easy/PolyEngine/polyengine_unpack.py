#!/usr/bin/env python3
"""
PolyEngine (MalOps) - static unpacker.  Run on any OS:  python3 polyengine_unpack.py sample.bin
Re-implements, step by step, what the packer's own code does (each step = one question group).
Needs: pip install pefile
"""
import sys, struct, hashlib, pefile

M32, M64 = 0xFFFFFFFF, (1 << 64) - 1
ror = lambda v, n: ((v >> n) | (v << (32 - n))) & M32

# ---------- 1. pull the RT_RCDATA resource (id 26018 / 0x65A2) and its trailer header ----------
def get_resource(pe):
    for t in pe.DIRECTORY_ENTRY_RESOURCE.entries:
        if t.id == 10:                                   # RT_RCDATA
            for n in t.directory.entries:
                e = n.directory.entries[0]
                return n.id, pe.get_data(e.data.struct.OffsetToData, e.data.struct.Size)

def find_header(res):
    # loader scans backwards (<=0x80 tries) for: dword[p] == xor of the 4 dwords at p-0x108..p-0x114
    n = len(res)
    for k in range(0x80):
        p = n - 4 - k
        x = 0
        for off in (0x108, 0x10c, 0x110, 0x114):
            x ^= struct.unpack_from('<I', res, p - off)[0]
        if struct.unpack_from('<I', res, p)[0] == x:
            return p - 0x114
    raise SystemExit('header not found')

# ---------- 2. salt -> 16-char substitution alphabet (sub_140001098) ----------
def make_alphabet(salt):
    lo, hi = int.from_bytes(salt[:8], 'little'), int.from_bytes(salt[8:16], 'little')
    G = 0x9E3779B97F4A7C15
    s = ((hi * G) & M64) ^ lo
    if s == 0: s = G
    a, out, left = bytearray(b'abcdefghijklmnopqrstuvwxyz'), bytearray(), 26
    for i in range(16):                                  # xorshift64 (13,7,17) + partial Fisher-Yates
        s ^= (s << 13) & M64; s ^= s >> 7; s ^= (s << 17) & M64
        j = i + s % left; left -= 1
        a[i], a[j] = a[j], a[i]; out.append(a[i])
    return bytes(out)

def nibble_decode(enc, alpha, size):                     # sub_140001000: 2 letters -> 1 byte
    t = {c: i for i, c in enumerate(alpha)}
    return bytes((t[enc[2*i]] << 4) | t[enc[2*i+1]] for i in range(size))

# ---------- 3. KDF (sub_140001E48) + XTEA-CTR (sub_140001D58) ----------
def kdf(k):
    seed = 0xDEADBEEF
    r9 = seed ^ 0x409AC756; r9 ^= ror(r9, 11)
    r9 = (r9 + (seed ^ 0x842FC776)) & M32
    r8 = (seed ^ ror(r9, 7)) ^ 0xB074554E; r8 = (r8 + r9) & M32
    edx = (ror(r8, 15) ^ r8 ^ r9); edx = (edx + (seed ^ 0x51B60233)) & M32
    ecx = (ror(edx, 11) + (edx ^ r8 ^ r9)) & M32
    eax = (seed ^ ecx) & M32
    kk = struct.unpack('<4I', k)
    return [r9 ^ kk[0], r8 ^ kk[1], edx ^ kk[2], eax ^ kk[3] ^ 0x14CF7F39]

def xtea_ctr(data, key):
    delta = 0x409AC756 ^ 0xDEADBEEF                      # = 0x9E3779B9
    out, ctr = bytearray(data), 0
    for pos in range(0, len(data), 8):
        v0, v1, s = ctr & M32, ctr >> 32, 0
        for _ in range(32):
            v0 = (v0 + ((((v1 << 4) ^ (v1 >> 5)) + v1) ^ (s + key[s & 3]))) & M32
            s = (s + delta) & M32
            v1 = (v1 + ((((v0 << 4) ^ (v0 >> 5)) + v0) ^ (s + key[(s >> 11) & 3]))) & M32
        ks = struct.pack('<II', v0, v1)
        for i, b in enumerate(ks[:len(data) - pos]): out[pos + i] ^= b
        ctr += 1
    return bytes(out)

# ---------- 4. polymorphic stub = per-byte chain (this sample) ----------
def run_stub(buf):
    rol8 = lambda v, n: ((v << n) | (v >> (8 - n))) & 0xFF
    o = bytearray()
    for b in buf:
        a = b ^ 0x99; a = (-a) & 0xFF; a = (a + 0xA6) & 0xFF; a = (-a) & 0xFF
        a = rol8(a, 6); a = (~a) & 0xFF; a ^= 0xB0
        o.append(a)
    return bytes(o)

# ---------- 5. LZNT1 ----------
def lznt1(d):
    out, i = bytearray(), 0
    while i + 2 <= len(d):
        h = int.from_bytes(d[i:i+2], 'little')
        if h == 0: break
        sz, comp = (h & 0xFFF) + 1, h & 0x8000
        i += 2; ch = d[i:i+sz]; i += sz
        if not comp: out += ch; continue
        st, j = len(out), 0
        while j < len(ch):
            fl = ch[j]; j += 1
            for b in range(8):
                if j >= len(ch): break
                if not fl & (1 << b): out.append(ch[j]); j += 1
                else:
                    t = int.from_bytes(ch[j:j+2], 'little'); j += 2
                    l, lb = len(out) - st - 1, 0
                    while l >= 0x10: l >>= 1; lb += 1
                    bits = 12 - lb
                    off, ln = (t >> bits) + 1, (t & ((1 << bits) - 1)) + 3
                    for _ in range(ln): out.append(out[-off])
    return bytes(out)

if __name__ == '__main__':
    path = sys.argv[1]
    raw = open(path, 'rb').read()
    print('[Q1 ] sha256 sample      :', hashlib.sha256(raw).hexdigest())
    pe = pefile.PE(path)
    rid, res = get_resource(pe); h = find_header(res); H = res[h:h+0x118]
    salt = H[:16]
    flags3, dec_size, stub_len, enc_size = H[0x10:0x13], *struct.unpack_from('<III', H, 0x14)
    print(f'[res] RT_RCDATA id={rid} ({rid:#x}) size={len(res):#x} header@{h:#x}')
    print('[Q4 ] salt               : 0x' + salt.hex())
    alpha = make_alphabet(salt)
    print('[Q5 ] alphabet           :', alpha.decode())
    print('[Q3 ] alloc size (enc)   :', enc_size, f'(stub={stub_len:#x}, decompressed={dec_size:#x})')
    blob = nibble_decode(res[:2*enc_size], alpha, enc_size)
    key = kdf(salt)
    print('[Q20] derived key        : 0x' + struct.pack('<4I', *key).hex(), ' (input key bytes = salt)')
    blob = xtea_ctr(blob, key)
    stub, body = blob[:stub_len], blob[stub_len:]
    print('[stub] decryptor stub    :', stub.hex())
    body = run_stub(body)
    pe2 = lznt1(body)
    print('[Q25] LZNT1 ->', len(pe2), 'bytes, magic', pe2[:2], ' sha256', hashlib.sha256(pe2).hexdigest())
    open('stage2.exe', 'wb').write(pe2)
    for off, label in ((0xa4, 'spoofed exe name'), (0xe4, 'semaphore'), (0x104, 'sleep-fwd ms'),
                       (0x108, 'min uptime min'), (0x10c, 'hammer ms'), (0x110, 'flags')):
        v = H[off:off+0x40].split(b'\0')[0] if off in (0xa4, 0xe4) else struct.unpack_from('<I', H, off)[0]
        print(f'[cfg] +{off:#05x} {label:<17}:', v if isinstance(v, bytes) else hex(v) + f' ({v})')
