"""Reference implementation of Murimaru addresses (.muri32 / .maru32).
It must match the mr-addr crate (Rust) bit for bit. It generates the test vectors."""
import hashlib

ALPHABET = "abcdefghijklmnopqrstuvwxyz234567"
VERSION_LOW5 = 0b10011
PK_LEN = {0: 1312}                       # scheme 0 = ML-DSA-44

class AddrError(Exception):
    def __init__(self, kind, detail=None): super().__init__(kind); self.kind, self.detail = kind, detail

def sha3(*parts): return hashlib.sha3_256(b"".join(parts)).digest()

def checksum(h, version): return sha3(b"murimaru-checksum", h, bytes([version]))[:2]

def build(version, pk):
    h = sha3(b"murimaru-addr-v1", bytes([version]), pk)
    return h + checksum(h, version) + bytes([version])      # 35 bytes

def b32enc(data):
    acc = bits = 0; out = []
    for b in data:
        acc = (acc << 8) | b; bits += 8
        while bits >= 5:
            bits -= 5; out.append(ALPHABET[(acc >> bits) & 31])
        acc &= (1 << bits) - 1
    assert bits == 0
    return "".join(out)

def b32dec(s):
    acc = bits = 0; out = bytearray()
    for ch in s:
        if "a" <= ch <= "z": v = ord(ch) - 97
        elif "A" <= ch <= "Z": v = ord(ch) - 65
        elif "2" <= ch <= "7": v = ord(ch) - 50 + 26
        else: raise AddrError("InvalidChar")
        acc = (acc << 5) | v; bits += 5
        if bits >= 8:
            bits -= 8; out.append((acc >> bits) & 0xFF); acc &= (1 << bits) - 1
    return bytes(out)

def from_public_key(scheme, pk):
    if scheme not in PK_LEN: raise AddrError("UnknownScheme", scheme)
    if len(pk) != PK_LEN[scheme]: raise AddrError("BadKeyLength", (PK_LEN[scheme], len(pk)))
    return b32enc(build((scheme << 5) | VERSION_LOW5, pk))

def parse(s):
    body = s
    if "." in s:
        body, suf = s.split(".", 1)
        if suf.lower() not in ("muri32", "maru32"): raise AddrError("BadSuffix")
    if len(body.encode()) != 56: raise AddrError("InvalidLength", len(body.encode()))
    raw = b32dec(body)
    version = raw[34]
    if version & 0x1F != VERSION_LOW5: raise AddrError("BadVersion")
    if (version >> 5) not in PK_LEN: raise AddrError("UnknownScheme", version >> 5)
    if checksum(raw[:32], version) != raw[32:34]: raise AddrError("BadChecksum")
    return raw

def test_pk(seed): return bytes(((i * 7 + seed * 13 + 1) % 256) for i in range(1312))

def kind(fn, *a):
    try: fn(*a); return "OK"
    except AddrError as e: return e.kind

if __name__ == "__main__":
    vectors = [(s, from_public_key(0, test_pk(s))) for s in (0, 1, 2, 3, 255)]
    zero = from_public_key(0, bytes(1312))
    for s, a in vectors: print("VEC", s, a)
    print("ZERO", zero)

    # --- properties (mirror of the Rust tests) ---
    for _, a in vectors + [(None, zero)]:
        assert len(a) == 56 and a[-1] == "t" and parse(a) is not None
        assert parse(a.upper()) == parse(a) == parse(a + ".muri32") == parse(a + ".MARU32")
    # the 8 scheme variants end in 't'; Tor v3's (0x03) in 'd'
    for sid in range(8):
        assert b32enc(build((sid << 5) | VERSION_LOW5, test_pk(1)))[-1] == "t"
    assert b32enc(build(0x03, test_pk(1)))[-1] == "d"
    assert kind(parse, b32enc(build(0x03, test_pk(1)))) == "BadVersion"
    assert kind(parse, b32enc(build(0x33, test_pk(1)))) == "UnknownScheme"
    # exhaustive bit flipping: no 1-bit change may validate
    survivors = 0
    for _, a in vectors + [(None, zero)]:
        raw = parse(a)
        for i in range(280):
            f = bytearray(raw); f[i // 8] ^= 1 << (7 - i % 8)
            if kind(parse, b32enc(bytes(f))) == "OK": survivors += 1
    print("bit flips that validate (must be 0):", survivors)
    assert survivors == 0
    base = vectors[0][1]
    assert kind(parse, base[:-1]) == "InvalidLength" and kind(parse, base + "a") == "InvalidLength"
    assert kind(parse, "") == "InvalidLength" and kind(parse, ".muri32") == "InvalidLength"
    assert kind(parse, base + ".onion") == "BadSuffix" and kind(parse, "a.b.muri32") == "BadSuffix"
    assert kind(parse, base[:-1] + "1") == "InvalidChar" and kind(parse, base[:55] + "é") == "InvalidLength"
    assert kind(from_public_key, 0, bytes(10)) == "BadKeyLength"
    assert kind(from_public_key, 1, bytes(1312)) == "UnknownScheme"
    print("OK: every reference check passes")
