#!/usr/bin/env python3
"""Independent check of the suite 1 test vectors against docs/FORMAT.md.

Re-implements the format from the spec with Python's `cryptography` package
(OpenSSL underneath) and compares every value with
crates/kerosene-crypto/tests/vectors/suite1.json and, for the E2EE additions
of section 11, suite1-e2ee.json (and suite1-pq, -hw2fa and -drop for
sections 13, 14 and 16). Shares no code with the Rust crate:
HChaCha20, the CBOR subset and Padmé are written here from the spec.

    python3 -I tools/verify_vectors.py
"""

import base64
import hashlib
import hmac
import json
import pathlib
import struct
import sys
import unicodedata

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa, mlkem, x25519
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

ROOT = pathlib.Path(__file__).resolve().parent.parent
VECTORS = ROOT / "crates/kerosene-crypto/tests/vectors/suite1.json"
E2EE_VECTORS = ROOT / "crates/kerosene-crypto/tests/vectors/suite1-e2ee.json"
PQ_VECTORS = ROOT / "crates/kerosene-crypto/tests/vectors/suite1-pq.json"
DROP_VECTORS = ROOT / "crates/kerosene-crypto/tests/vectors/suite1-drop.json"
BACKUP_VECTORS = ROOT / "crates/kerosene-crypto/tests/vectors/suite1-backup.json"
CHECKSUMS_VECTORS = ROOT / "crates/kerosene-release/tests/vectors/release-checksums.json"
WORDLIST = ROOT / "crates/kerosene-crypto/src/wordlist/bip39-english.txt"

C = 65536
L = "kerosene/suite1/"


def hkdf(salt: bytes, ikm: bytes, info: str) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=info.encode()).derive(ikm)


def seal(key: bytes, nonce: bytes, aad: bytes, msg: bytes) -> bytes:
    return ChaCha20Poly1305(key).encrypt(nonce, msg, aad)


# --- FORMAT.md section 4 -------------------------------------------------

def vault_header(v: dict) -> bytes:
    vault_id = bytes.fromhex(v["vault_id"])
    master = bytes.fromhex(v["master_key"])
    prefix = b"KEROSENE" + struct.pack(">HH", 1, 1) + vault_id

    def slot(slot_type: int, params: bytes, kek: bytes, nonce: bytes) -> bytes:
        body_len = len(params) + 60
        head = struct.pack(">BHH", slot_type, 1, body_len)
        aad = prefix + head + params
        return head + params + nonce + seal(kek, nonce, aad, master)

    pwd = unicodedata.normalize("NFC", v["password"]).encode("utf-8")
    assert pwd.hex() == v["password_nfc_utf8"], "NFC normalization"
    salt = bytes.fromhex(v["salt"])
    m, t, p = v["m_cost_kib"], v["t_cost"], v["p_cost"]
    a = Argon2id(salt=salt, length=32, iterations=t, lanes=p, memory_cost=m).derive(pwd)
    pw_slot = slot(1, struct.pack(">III", m, t, p) + salt,
                   hkdf(vault_id, a, L + "slot/password"), bytes.fromhex(v["password_nonce"]))

    r = bytes.fromhex(v["recovery_key"])
    rc_slot = slot(2, b"", hkdf(vault_id, r, L + "slot/recovery"), bytes.fromhex(v["recovery_nonce"]))

    body = prefix + bytes([2]) + pw_slot + rc_slot
    k_mac = hkdf(vault_id, master, L + "header-mac")
    assert hkdf(vault_id, master, L + "index").hex() == v["index_key"], "K_index"
    return body + hmac.new(k_mac, body, hashlib.sha256).digest()


# --- FORMAT.md section 5.3 -----------------------------------------------

def recovery_words(r: bytes) -> str:
    words = WORDLIST.read_text().split("\n")[:2048]
    assert hashlib.sha256(WORDLIST.read_bytes()).hexdigest() == \
        "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda"
    n = int.from_bytes(r + hashlib.sha256(r).digest()[:1], "big")
    return " ".join(words[(n >> (11 * (23 - i))) & 0x7FF] for i in range(24))


# --- FORMAT.md sections 3.1 and 5.2 --------------------------------------

def wrapped_file_key(v: dict, w: dict) -> bytes:
    vault_id = bytes.fromhex(v["vault_id"])
    k_wrap = hkdf(vault_id, bytes.fromhex(v["master_key"]), L + "file-key-wrap")
    suite = struct.pack(">H", 1)
    nonce = bytes.fromhex(w["nonce"])
    aad = suite + bytes.fromhex(w["blob_id"])
    return suite + nonce + seal(k_wrap, nonce, aad, bytes.fromhex(w["file_key"]))


# --- FORMAT.md sections 6 and 7 ------------------------------------------

def blob(blob_id: bytes, file_key: bytes, plaintext: bytes, flags: int = 0) -> bytes:
    header = b"KRSB" + bytes([1, flags]) + struct.pack(">HI", 1, C) + blob_id
    k = hkdf(header, file_key, L + "payload")
    n = max(1, -(-len(plaintext) // C))
    out = [header]
    for i in range(n):
        last = i == n - 1
        nonce = i.to_bytes(11, "big") + bytes([1 if last else 0])
        out.append(seal(k, nonce, b"", plaintext[i * C:(i + 1) * C]))
    return b"".join(out)


def layout_valid(file_len: int) -> bool:
    b = file_len - 28
    if b < 16:
        return False
    n = -(-b // (C + 16))
    p = b - 16 * n
    last = p - C * (n - 1)
    return not (last < 0 or (last == 0 and n > 1))


# --- FORMAT.md section 11: E2EE ------------------------------------------

def hchacha20(key: bytes, nonce16: bytes) -> bytes:
    """draft-irtf-cfrg-xchacha-03, section 2.2."""
    def rotl(v, c):
        return ((v << c) & 0xFFFFFFFF) | (v >> (32 - c))

    def qr(x, a, b, c, d):
        x[a] = (x[a] + x[b]) & 0xFFFFFFFF; x[d] = rotl(x[d] ^ x[a], 16)
        x[c] = (x[c] + x[d]) & 0xFFFFFFFF; x[b] = rotl(x[b] ^ x[c], 12)
        x[a] = (x[a] + x[b]) & 0xFFFFFFFF; x[d] = rotl(x[d] ^ x[a], 8)
        x[c] = (x[c] + x[d]) & 0xFFFFFFFF; x[b] = rotl(x[b] ^ x[c], 7)

    x = [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574]
    x += list(struct.unpack("<8I", key)) + list(struct.unpack("<4I", nonce16))
    for _ in range(10):
        qr(x, 0, 4, 8, 12); qr(x, 1, 5, 9, 13); qr(x, 2, 6, 10, 14); qr(x, 3, 7, 11, 15)
        qr(x, 0, 5, 10, 15); qr(x, 1, 6, 11, 12); qr(x, 2, 7, 8, 13); qr(x, 3, 4, 9, 14)
    return struct.pack("<8I", *(x[0:4] + x[12:16]))


def xseal(key: bytes, nonce: bytes, aad: bytes, msg: bytes) -> bytes:
    """XAEAD of section 11.2."""
    assert len(nonce) == 24
    return seal(hchacha20(key, nonce[:16]), b"\0" * 4 + nonce[16:], aad, msg)


def self_test_xchacha() -> None:
    """The XChaCha20 draft's own vectors (draft-irtf-cfrg-xchacha), so a bug here cannot hide behind the Rust one."""
    out = hchacha20(bytes(range(32)), bytes.fromhex("000000090000004a0000000031415927"))
    assert out.hex() == "82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc", "HChaCha20"
    pt = (b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip "
          b"for the future, sunscreen would be it.")
    ct = xseal(bytes(range(0x80, 0xA0)), bytes(range(0x40, 0x58)),
               bytes.fromhex("50515253c0c1c2c3c4c5c6c7"), pt)
    assert ct[:16].hex() == "bd6d179d3e83d43b9576579493c0e939", "XChaCha20-Poly1305"
    assert ct[-16:].hex() == "c0875924c1c7987947deafd8780acf49", "XChaCha20-Poly1305 tag"


def padme(n: int) -> int:
    if n < 2:
        return n
    e = n.bit_length() - 1          # floor(log2 n)
    s = e.bit_length()              # floor(log2 e) + 1
    mask = (1 << (e - s)) - 1
    return (n + mask) & ~mask


def cbor_head(major: int, n: int) -> bytes:
    if n < 24:
        return bytes([major << 5 | n])
    for ai, size in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if n < 1 << (8 * size):
            return bytes([major << 5 | ai]) + n.to_bytes(size, "big")
    raise ValueError(n)


def encode_body(fields: list) -> bytes:
    """The map of section 11.5, padded with zeros to a multiple of 256."""
    out = cbor_head(5, len(fields))
    last = -1
    for key, kind, value in fields:
        assert key > last
        last = key
        out += cbor_head(0, key)
        if kind == "uint" or (kind == "int" and value >= 0):
            out += cbor_head(0, value)
        elif kind == "int":
            out += cbor_head(1, -1 - value)
        elif kind == "bytes":
            b = bytes.fromhex(value)
            out += cbor_head(2, len(b)) + b
        elif kind == "text":
            b = value.encode("utf-8")
            out += cbor_head(3, len(b)) + b
    return out + bytes(-len(out) % 256 or (256 if not out else 0))


UINT, INT, BYTES16, TEXT, BYTES = "uint", "int", "bytes16", "text", "bytes"
FIELD_TYPES = {0: UINT, 1: UINT, 2: BYTES16, 3: TEXT, 4: UINT, 5: INT, 6: INT, 7: INT, 8: BYTES16,
               9: BYTES16, 10: BYTES16, 11: UINT, 12: BYTES16, 13: UINT, 14: UINT, 15: INT,
               16: UINT, 17: UINT, 18: UINT, 19: TEXT, 20: INT, 21: INT, 22: BYTES, 23: TEXT,
               24: BYTES16, 25: BYTES16, 26: UINT, 27: BYTES, 28: BYTES16, 29: UINT, 30: UINT, 32: INT}
FILE_ONLY = {4, 32} | set(range(9, 24))
PAIRS = ((7, 8), (10, 11), (12, 13), (20, 21))


def decode_body(body: bytes) -> dict:
    """The strict decoder of section 11.5. Raises ValueError on any violation."""
    if not body or len(body) > 4096 or len(body) % 256:
        raise ValueError("body length")
    pos = 0

    def head():
        nonlocal pos
        if pos >= len(body):
            raise ValueError("truncated")
        first = body[pos]; pos += 1
        major, ai = first >> 5, first & 31
        if ai < 24:
            return major, ai
        if ai > 27:
            raise ValueError("reserved or indefinite")
        size = 1 << (ai - 24)
        if pos + size > len(body):
            raise ValueError("truncated")
        n = int.from_bytes(body[pos:pos + size], "big"); pos += size
        if n < (24 if size == 1 else 1 << (4 * size)):
            raise ValueError("not shortest form")
        return major, n

    major, count = head()
    if major != 5 or not 1 <= count <= 64:
        raise ValueError("not a map of 1 to 64 entries")
    fields, last = {}, -1
    for _ in range(count):
        major, key = head()
        if major != 0 or key <= last:
            raise ValueError("key type or order")
        last = key
        if key == 31:
            raise ValueError("reserved key")
        major, n = head()
        if major in (0, 1):
            if n > 2**63 - 1:
                raise ValueError("integer out of range")
            value = n if major == 0 else -1 - n
        elif major in (2, 3):
            if pos + n > len(body):
                raise ValueError("truncated")
            raw = body[pos:pos + n]; pos += n
            value = raw if major == 2 else raw.decode("utf-8")  # strict: raises on bad UTF-8
        else:
            raise ValueError("value type not allowed")
        want = FIELD_TYPES.get(key)
        if want is not None:
            ok = {UINT: major == 0, INT: major in (0, 1), TEXT: major == 3, BYTES: major == 2,
                  BYTES16: major == 2 and len(value) == 16}[want]
            if not ok:
                raise ValueError(f"key {key}: wrong type")
        fields[key] = (major, value)
    if any(body[pos:]) or -(-pos // 256) * 256 != len(body):
        raise ValueError("padding")
    v = {k: val for k, (_, val) in fields.items()}
    for req in (0, 5, 6):
        if req not in v:
            raise ValueError(f"key {req} missing")
    if v[0] not in (1, 2, 3, 4, 5, 6, 7):
        raise ValueError("kind")
    # Section 15.4: versions (5) name their file; settings (7) hold the limits.
    if (28 in v) != (v[0] == 5) or ((29 in v or 30 in v) and v[0] != 7):
        raise ValueError("version or settings fields on the wrong kind")
    if v[0] == 5:
        if set(v) - {0, 4, 5, 6, 9, 23, 28} or 4 not in v or 9 not in v:
            raise ValueError("version fields")
        return v
    if v[0] == 7:
        if set(v) - {0, 5, 6, 29, 30}:
            raise ValueError("settings fields")
        return v
    # Section 16.4: log pages carry only log_first and 1 to 100 33-byte entries.
    if (26 in v or 27 in v) != (v[0] == 6):
        raise ValueError("log fields on the wrong kind")
    if v[0] == 6:
        if set(v) - {0, 5, 6, 26, 27} or 26 not in v or 27 not in v:
            raise ValueError("log page fields")
        if not 33 <= len(v[27]) <= 3300 or len(v[27]) % 33:
            raise ValueError("log entries length")
        for i in range(0, len(v[27]), 33):
            if not 1 <= v[27][i + 8] <= 22:
                raise ValueError("log event")
        return v
    file = v[0] == 2
    for a, b in PAIRS:
        if (a in v) != (b in v):
            raise ValueError("pair")
    # Section 15: albums (3) and album items (4).
    if (24 in v) != (v[0] == 4) or (25 in v and v[0] != 3):
        raise ValueError("target or cover on the wrong kind")
    if v[0] in (3, 4):
        if any(k in v for k in (1, 7, 8)) or any(k in v for k in FILE_ONLY):
            raise ValueError("album with role, trash or file fields")
        if v[0] == 3 and (2 in v or 3 not in v):
            raise ValueError("album: no parent, a name")
        if v[0] == 4 and (2 not in v or 3 in v):
            raise ValueError("album item: a parent, no name")
        if 3 in v:
            name = v[3]
            if (not 1 <= len(name.encode()) <= 255 or "/" in name or "\0" in name or name in (".", "..")
                    or not unicodedata.is_normalized("NFC", name)):
                raise ValueError("name")
        return v
    if 1 in v:
        if file or v[1] not in (1, 2) or any(k in v for k in (2, 3, 7, 8)):
            raise ValueError("root")
    else:
        if 2 not in v or 3 not in v:
            raise ValueError("parent or name missing")
        name = v[3]
        if (not 1 <= len(name.encode()) <= 255 or "/" in name or "\0" in name or name in (".", "..")
                or not unicodedata.is_normalized("NFC", name)):
            raise ValueError("name")
    if file:
        if 4 not in v or 9 not in v:
            raise ValueError("file needs size and blob")
    elif any(k in v for k in FILE_ONLY):
        raise ValueError("file field on a folder")
    if 14 in v and v[14] not in (1, 2):
        raise ValueError("media")
    for k in (19, 23):
        if k in v and not 1 <= len(v[k].encode()) <= 255:
            raise ValueError("text length")
    if 22 in v and not 1 <= len(v[22]) <= 64:
        raise ValueError("thumbhash length")
    if 20 in v and not (-900000000 <= v[20] <= 900000000 and -1800000000 <= v[21] <= 1800000000):
        raise ValueError("position")
    return v


def check_e2ee() -> int:
    self_test_xchacha()
    vec = json.loads(E2EE_VECTORS.read_text())
    v = vec["vault"]
    vault_id, master = bytes.fromhex(v["vault_id"]), bytes.fromhex(v["master_key"])
    checks = 2

    k = {label: hkdf(vault_id, master, L + name) for label, name in
         (("meta", "meta"), ("name_mac", "name-mac"), ("state", "state"), ("server_index", "server-index"))}
    k["state_seal"] = hkdf(vault_id, k["state"], L + "state/seal")
    k["state_tag"] = hkdf(vault_id, k["state"], L + "state/tag")
    for label, key in k.items():
        assert key.hex() == vec["subkeys"][label], f"subkey {label}"
        checks += 1

    # 11.3: one Argon2id run gives the slot key and K_auth; verifier slots.
    a = vec["auth"]
    salt = bytes.fromhex(v["salt"])
    m, t, p = v["m_cost_kib"], v["t_cost"], v["p_cost"]
    assert a["public_params"] == (vault_id + struct.pack(">III", m, t, p) + salt).hex(), "public params"
    pwd = unicodedata.normalize("NFC", v["password"]).encode("utf-8")
    A = Argon2id(salt=salt, length=32, iterations=t, lanes=p, memory_cost=m).derive(pwd)
    assert hkdf(vault_id, A, L + "slot/password").hex() == a["password_slot_key"], "slot key"
    pw_auth = hkdf(vault_id, A, L + "slot/password-auth")
    rc_auth = hkdf(vault_id, bytes.fromhex(v["recovery_key"]), L + "slot/recovery-auth")
    assert pw_auth.hex() == a["password_auth"] and rc_auth.hex() == a["recovery_auth"], "K_auth"
    assert hashlib.sha256(pw_auth).hexdigest() == a["password_verifier"], "password verifier"
    assert hashlib.sha256(rc_auth).hexdigest() == a["recovery_verifier"], "recovery verifier"
    v1 = vault_header(v | {"index_key": hkdf(vault_id, master, L + "index").hex(),
                           "password_nfc_utf8": pwd.hex()})
    body = v1[:-32]
    body = body[:28] + bytes([4]) + body[29:]
    for target, auth in ((1, pw_auth), (2, rc_auth)):
        body += struct.pack(">BHH", 3, 1, 33) + bytes([target]) + hashlib.sha256(auth).digest()
    k_mac = hkdf(vault_id, master, L + "header-mac")
    assert (body + hmac.new(k_mac, body, hashlib.sha256).digest()).hex() == a["header"], "E2EE header"
    checks += 5

    # 11.5 to 11.7: records, name tags, state.
    digest, count = bytes(32), 0
    suite = struct.pack(">H", 1)
    for r in vec["records"]:
        node = bytes.fromhex(r["node_id"])
        body = encode_body(r["fields"])
        assert body.hex() == r["body"], f"record body: {r['what']}"
        fields = decode_body(body)
        assert len(fields) == len(r["fields"]), f"decode: {r['what']}"
        nonce = bytes.fromhex(r["nonce"])
        record = suite + nonce + xseal(k["meta"], nonce, suite + node, body)
        assert record.hex() == r["record"], f"record: {r['what']}"
        if 2 in fields and 3 in fields and 7 not in fields:
            tag = hmac.new(k["name_mac"], b"\x01" + fields[2] + fields[3].encode(), hashlib.sha256).digest()
        else:
            tag = hmac.new(k["name_mac"], b"\x02" + node, hashlib.sha256).digest()
        assert tag.hex() == r["name_tag"], f"name tag: {r['what']}"
        st = hmac.new(k["state_tag"], node + record, hashlib.sha256).digest()
        assert st.hex() == r["state_tag"], f"state tag: {r['what']}"
        digest = bytes(x ^ y for x, y in zip(digest, st))
        count += 1
        checks += 4
    s = vec["state"]
    assert s["count"] == count and s["digest"] == digest.hex(), "state digest"
    nonce = bytes.fromhex(s["nonce"])
    body = struct.pack(">QQ", s["counter"], count) + digest
    state = suite + nonce + xseal(k["state_seal"], nonce, suite + vault_id + b"state", body)
    assert state.hex() == s["state"], "sealed state"
    checks += 2

    # 15: albums, album items and favorites; 15.4: versions and settings
    # (not in the state vector).
    for r in vec["records_2_1"] + vec["records_2_3"]:
        node = bytes.fromhex(r["node_id"])
        body = encode_body(r["fields"])
        assert body.hex() == r["body"], f"record body: {r['what']}"
        fields = decode_body(body)
        assert len(fields) == len(r["fields"]), f"decode: {r['what']}"
        nonce = bytes.fromhex(r["nonce"])
        record = suite + nonce + xseal(k["meta"], nonce, suite + node, body)
        assert record.hex() == r["record"], f"record: {r['what']}"
        if fields[0] in (1, 2) and 2 in fields and 3 in fields and 7 not in fields:
            tag = hmac.new(k["name_mac"], b"\x01" + fields[2] + fields[3].encode(), hashlib.sha256).digest()
        else:
            tag = hmac.new(k["name_mac"], b"\x02" + node, hashlib.sha256).digest()
        assert tag.hex() == r["name_tag"], f"name tag: {r['what']}"
        checks += 3

    for bad in vec["invalid_bodies"]:
        try:
            decode_body(bytes.fromhex(bad["body"]))
        except (ValueError, UnicodeDecodeError):
            checks += 1
            continue
        raise AssertionError(f"invalid body accepted: {bad['what']}")

    # 11.10: the reload bundle.
    ss = vec["session"]
    secret, nonce = bytes.fromhex(ss["secret"]), bytes.fromhex(ss["nonce"])
    k_session = hkdf(vault_id, secret, L + "session")
    aad = suite + vault_id + b"session"
    bundle = suite + vault_id + nonce + xseal(k_session, nonce, aad, master)
    assert bundle.hex() == ss["bundle"] and len(bundle) == 90, "reload bundle"
    checks += 1

    # 11.8: Padmé and a padded blob.
    for n, padded in vec["padme"]:
        assert padme(n) == padded, f"padme({n})"
        checks += 1
    b = vec["padded_blob"]
    n = b["plaintext_len"]
    assert padme(n) == b["padded_len"]
    plain = bytes(i % 251 for i in range(n)) + bytes(padme(n) - n)
    ct = blob(bytes.fromhex(b["blob_id"]), bytes.fromhex(b["file_key"]), plain, flags=1)
    assert len(ct) == b["file_len"] and hashlib.sha256(ct).hexdigest() == b["sha256"], "padded blob"
    checks += 1
    return checks


# --- FORMAT.md section 13 (post-quantum device keys) ----------------------

def check_pq() -> int:
    vec = json.loads(PQ_VECTORS.read_text())
    checks = 0
    v = vec["vault"]
    vault_id = bytes.fromhex(v["vault_id"])
    master = bytes.fromhex(v["master_key"])
    suite = struct.pack(">H", 1)

    def derive_device(dev: dict):
        dev_id = bytes.fromhex(dev["device_id"])
        seeds = bytes.fromhex(dev["seeds"])
        assert len(seeds) == 160
        sk_x = x25519.X25519PrivateKey.from_private_bytes(seeds[0:32])
        sk_ml = mlkem.MLKEM768PrivateKey.from_seed_bytes(seeds[32:96])
        sk_ed = ed25519.Ed25519PrivateKey.from_private_bytes(seeds[96:128])
        sk_mldsa = mldsa.MLDSA65PrivateKey.from_seed_bytes(seeds[128:160])
        pk_x = sk_x.public_key().public_bytes_raw()
        pk_ml = sk_ml.public_key().public_bytes_raw()
        pk_ed = sk_ed.public_key().public_bytes_raw()
        pk_mldsa = sk_mldsa.public_key().public_bytes_raw()
        pub_bundle = suite + dev_id + pk_x + pk_ml + pk_ed + pk_mldsa
        fp = hashlib.sha256(b"kerosene/suite1/device-fp\0" + dev_id + pk_x + pk_ml + pk_ed + pk_mldsa).digest()
        return dev_id, seeds, sk_x, sk_ml, sk_ed, sk_mldsa, pk_x, pk_ml, pk_ed, pk_mldsa, pub_bundle, fp

    d1 = derive_device(vec["device1"])
    d2 = derive_device(vec["device2"])
    dev1_id, d1_seeds, d1_sk_x, d1_sk_ml, d1_sk_ed, d1_sk_mldsa, d1_pk_x, d1_pk_ml, d1_pk_ed, d1_pk_mldsa, d1_pub, d1_fp = d1
    dev2_id, _, _, _, d2_sk_ed, d2_sk_mldsa, d2_pk_x, d2_pk_ml, d2_pk_ed, d2_pk_mldsa, _, d2_fp = d2

    assert d1_pk_x.hex() == vec["device1"]["pk_x"], "device1 pk_x"
    assert hashlib.sha256(d1_pk_ml).hexdigest() == vec["device1"]["pk_ml_sha256"], "device1 pk_ml"
    assert d1_pk_ed.hex() == vec["device1"]["pk_ed"], "device1 pk_ed"
    assert hashlib.sha256(d1_pk_mldsa).hexdigest() == vec["device1"]["pk_mldsa_sha256"], "device1 pk_mldsa"
    assert hashlib.sha256(d1_pub).hexdigest() == vec["device1"]["public_bundle_sha256"], "device1 pub bundle"
    assert d1_fp.hex() == vec["device1"]["fingerprint"], "device1 fingerprint"
    assert d2_fp.hex() == vec["device2"]["fingerprint"], "device2 fingerprint"
    checks += 7

    # 13.3: encrypted device.key (KRSD).
    kf = vec["keyfile"]
    pwd = unicodedata.normalize("NFC", kf["passphrase"]).encode("utf-8")
    salt = bytes.fromhex(kf["salt"])
    nonce = bytes.fromhex(kf["nonce"])
    m, t, p = kf["m_cost_kib"], kf["t_cost"], kf["p_cost"]
    a = Argon2id(salt=salt, length=32, iterations=t, lanes=p, memory_cost=m).derive(pwd)
    k_devfile = hkdf(dev1_id, a, L + "device-keyfile")
    prefix = b"KRSD" + bytes([1]) + d1_pub + struct.pack(">III", m, t, p) + salt
    assert len(prefix) == 3251
    expected_kf = prefix + nonce + xseal(k_devfile, nonce, prefix, d1_seeds)
    assert len(expected_kf) == 3451 and expected_kf.hex() == kf["bytes"], "device.key"
    checks += 2

    # 13.5: sealed device roster.
    def roster_entry(dev_id, role, can_unlock, created, name, pk_x, pk_ml, pk_ed, pk_mldsa):
        nb = unicodedata.normalize("NFC", name).encode("utf-8")
        return (
            dev_id
            + bytes([role, 1 if can_unlock else 0])
            + struct.pack(">q", created)
            + bytes([len(nb)])
            + nb
            + pk_x + pk_ml + pk_ed + pk_mldsa
        )

    r_entries = sorted([
        (dev1_id, roster_entry(dev1_id, 1, True, 1_732_400_000_000, "ThinkPad", d1_pk_x, d1_pk_ml, d1_pk_ed, d1_pk_mldsa)),
        (dev2_id, roster_entry(dev2_id, 2, False, 1_732_400_005_000, "Backup Pi", d2_pk_x, d2_pk_ml, d2_pk_ed, d2_pk_mldsa)),
    ], key=lambda x: x[0])
    raw_roster = bytes([1]) + struct.pack(">Q", 1) + bytes([len(r_entries)]) + b"".join(x[1] for x in r_entries)
    pad_len = (-len(raw_roster)) % 256
    roster_body = raw_roster + bytes(pad_len)
    k_meta = hkdf(vault_id, master, L + "meta")
    r_nonce = bytes.fromhex(vec["roster"]["nonce"])
    sealed_roster = suite + r_nonce + xseal(k_meta, r_nonce, suite + vault_id + b"roster", roster_body)
    assert sealed_roster.hex() == vec["roster"]["sealed"], "sealed roster"
    roster_hash = hashlib.sha256(sealed_roster).digest()
    assert roster_hash.hex() == vec["roster"]["digest_hash"], "roster digest hash"
    checks += 2

    # 13.4 & 13.5: parse vault.header, decapsulate slot 4 with OpenSSL 4 ML-KEM-768 + X25519,
    # open wrapped master key, check slot 5 digest and header MAC.
    hdr = bytes.fromhex(vec["header"]["bytes"])
    assert hashlib.sha256(hdr).hexdigest() == vec["header"]["sha256"]
    hdr_prefix = hdr[:28]
    slot_count = hdr[28]
    assert slot_count == 6
    pos = 29
    slot4 = None
    slot5 = None
    for _ in range(slot_count):
        st = hdr[pos]
        ss = struct.unpack(">H", hdr[pos + 1:pos + 3])[0]
        bl = struct.unpack(">H", hdr[pos + 3:pos + 5])[0]
        body = hdr[pos + 5:pos + 5 + bl]
        pos += 5 + bl
        if st == 4 and ss == 1:
            slot4 = (bl, body)
        elif st == 5 and ss == 1:
            slot5 = (bl, body)
    assert pos == len(hdr) - 32
    k_mac = hkdf(vault_id, master, L + "header-mac")
    assert hmac.new(k_mac, hdr[:-32], hashlib.sha256).digest() == hdr[-32:], "header MAC"
    assert slot4 is not None and slot4[0] == 1196
    s4_body = slot4[1]
    assert s4_body[:16] == dev1_id
    eph_pk_x = s4_body[16:48]
    ct_ml = s4_body[48:1136]
    s4_nonce = s4_body[1136:1148]
    s4_wrapped = s4_body[1148:1196]

    # OpenSSL 4 decapsulation of AWS-LC ciphertext!
    ss_x = d1_sk_x.exchange(x25519.X25519PublicKey.from_public_bytes(eph_pk_x))
    ss_ml = d1_sk_ml.decapsulate(ct_ml)
    kem_hash = hashlib.sha256(
        b"kerosene/suite1/kem-x25519-mlkem768\0" + eph_pk_x + d1_pk_x + ct_ml + d1_pk_ml
    ).digest()
    info = b"kerosene/suite1/slot/device" + dev1_id + kem_hash
    k_slot_dev = HKDF(algorithm=hashes.SHA256(), length=32, salt=vault_id, info=info).derive(ss_ml + ss_x)
    aad = hdr_prefix + struct.pack(">BHH", 4, 1, 1196) + s4_body[:1136]
    unwrapped = ChaCha20Poly1305(k_slot_dev).decrypt(s4_nonce, s4_wrapped, aad)
    assert unwrapped == master, "device slot unwrap"

    assert slot5 is not None and slot5[0] == 40
    assert struct.unpack(">Q", slot5[1][:8])[0] == 1
    assert slot5[1][8:40] == roster_hash
    checks += 4

    # 13.6: hybrid signatures (Ed25519 + ML-DSA-65 verified by OpenSSL 4).
    sigs = vec["signatures"]
    challenge = bytes.fromhex(sigs["challenge"])
    auth_msg = b"kerosene/suite1/device-auth\0" + vault_id + dev1_id + challenge
    auth_ed = bytes.fromhex(sigs["auth_sig_ed25519"])
    auth_ml = bytes.fromhex(sigs["auth_sig_mldsa65"])
    assert d1_sk_ed.sign(auth_msg) == auth_ed, "auth Ed25519"
    d1_sk_ed.public_key().verify(auth_ed, auth_msg)
    d1_sk_mldsa.public_key().verify(auth_ml, auth_msg)

    sync_body = bytes.fromhex(sigs["sync_body"])
    sync_msg = b"kerosene/suite1/sync-manifest\0" + vault_id + dev2_id + sync_body
    sync_ed = bytes.fromhex(sigs["sync_sig_ed25519"])
    sync_ml = bytes.fromhex(sigs["sync_sig_mldsa65"])
    assert d2_sk_ed.sign(sync_msg) == sync_ed, "sync Ed25519"
    d2_sk_ed.public_key().verify(sync_ed, sync_msg)
    d2_sk_mldsa.public_key().verify(sync_ml, sync_msg)
    checks += 4

    # 13.6: panic signature, its own domain.
    panic_ch = bytes.fromhex(sigs["panic_challenge"])
    panic_target = bytes.fromhex(sigs["panic_target"])
    assert sigs["panic_action"] == 2 and panic_target == dev2_id
    panic_msg = (b"kerosene/suite1/panic\0" + vault_id + dev1_id + panic_ch
                 + bytes([sigs["panic_action"]]) + panic_target)
    assert panic_msg.hex() == sigs["panic_message"], "panic message"
    panic_ed = bytes.fromhex(sigs["panic_sig_ed25519"])
    panic_ml = bytes.fromhex(sigs["panic_sig_mldsa65"])
    assert d1_sk_ed.sign(panic_msg) == panic_ed, "panic Ed25519"
    d1_sk_ed.public_key().verify(panic_ed, panic_msg)
    d1_sk_mldsa.public_key().verify(panic_ml, panic_msg)
    auth_as_panic = b"kerosene/suite1/device-auth\0" + vault_id + dev1_id + panic_ch
    try:
        d1_sk_ed.public_key().verify(panic_ed, auth_as_panic)
        raise AssertionError("panic signature verified as device-auth")
    except InvalidSignature:
        pass
    checks += 4
    return checks


def main() -> int:
    vec = json.loads(VECTORS.read_text())
    v = vec["vault"]
    checks = 0

    assert vault_header(v).hex() == v["header"], "vault header"
    checks += 1
    assert recovery_words(bytes.fromhex(v["recovery_key"])) == v["recovery_words"], "recovery words"
    checks += 1
    assert wrapped_file_key(v, vec["file_key_wrap"]).hex() == vec["file_key_wrap"]["wrapped"], "wrapped key"
    checks += 1

    b = vec["blobs"]
    for case in b["cases"]:
        n = case["plaintext_len"]
        ct = blob(bytes.fromhex(b["blob_id"]), bytes.fromhex(b["file_key"]),
                  bytes(i % 251 for i in range(n)))
        assert len(ct) == case["file_len"], f"blob {n}: length"
        assert len(ct) == 28 + n + 16 * max(1, -(-n // C)), f"blob {n}: length formula"
        assert hashlib.sha256(ct).hexdigest() == case["sha256"], f"blob {n}: sha256"
        assert layout_valid(len(ct)), f"blob {n}: layout"
        checks += 1

    for bad in vec["invalid_file_lengths"]:
        assert not layout_valid(bad), f"length {bad} should be invalid"
        checks += 1

    print(f"ok: {checks} checks, suite 1 vectors match docs/FORMAT.md")
    e2ee = check_e2ee()
    print(f"ok: {e2ee} checks, E2EE vectors match docs/FORMAT.md section 11")
    pq = check_pq()
    print(f"ok: {pq} checks, PQ device key vectors match docs/FORMAT.md section 13")
    hw = check_hw2fa()
    print(f"ok: {hw} checks, hardware 2FA vectors match docs/FORMAT.md section 14")
    dr = check_drop()
    print(f"ok: {dr} checks, drop box and log vectors match docs/FORMAT.md section 16")
    bk = check_backup()
    print(f"ok: {bk} checks, signed backup vectors match docs/FORMAT.md section 17")
    cs = check_release_checksums()
    print(f"ok: {cs} checks, release checksums vectors match docs/FORMAT.md section 12.1")
    return 0


def check_hw2fa() -> int:
    vec = json.loads((VECTORS.parent / "suite1-hw2fa.json").read_text())
    checks = 0
    vault_id = bytes.fromhex(vec["vault_id"])
    master = bytes.fromhex(vec["master_key"])
    hw_secret = bytes.fromhex(vec["hw_secret"])
    pwd = unicodedata.normalize("NFC", vec["password"]).encode("utf-8")
    kdf = vec["kdf"]
    salt = bytes.fromhex(kdf["salt"])

    # 14.2: Argon2id + HKDF hw2fa-mix -> K_slot_pw, K_auth_pw
    a = Argon2id(
        salt=salt, length=32, iterations=kdf["t_cost"], lanes=kdf["p_cost"], memory_cost=kdf["m_cost_kib"]
    ).derive(pwd)
    k_mix = hkdf(vault_id, a + hw_secret, L + "hw2fa-mix")
    k_slot = hkdf(vault_id, k_mix, L + "slot/password")
    k_auth = hkdf(vault_id, k_mix, L + "slot/password-auth")
    assert k_slot.hex() == vec["derived"]["k_slot_pw"], "hw2fa k_slot_pw"
    assert k_auth.hex() == vec["derived"]["k_auth_pw"], "hw2fa k_auth_pw"
    assert hashlib.sha256(k_auth).hexdigest() == vec["derived"]["verifier_sha256"], "hw2fa verifier"
    checks += 3

    # 14.1: slot 6 encoding
    hp = vec["hw_params"]
    prf_salt = bytes.fromhex(hp["prf_salt"])
    cred_id = bytes.fromhex(hp["cred_id"])
    rp_bytes = (hp["rp_id"] or "").encode("utf-8")
    slot6_expected = bytes([1]) + prf_salt + struct.pack(">H", len(cred_id)) + cred_id + bytes([len(rp_bytes)]) + rp_bytes
    assert slot6_expected.hex() == hp["slot6_body"], "slot 6 wire encoding"
    checks += 1

    # Parse header, verify MAC, open slot 1 with k_slot, check slot 3 verifier and slot 6 body
    hdr = bytes.fromhex(vec["header"]["bytes"])
    assert hashlib.sha256(hdr).hexdigest() == vec["header"]["sha256"]
    hdr_prefix = hdr[:28]
    slot_count = hdr[28]
    pos = 29
    slot1 = slot3_pw = slot6 = None
    for _ in range(slot_count):
        st = hdr[pos]
        ss = struct.unpack(">H", hdr[pos + 1:pos + 3])[0]
        bl = struct.unpack(">H", hdr[pos + 3:pos + 5])[0]
        body = hdr[pos + 5:pos + 5 + bl]
        pos += 5 + bl
        if st == 1 and ss == 1:
            slot1 = (bl, body)
        elif st == 3 and ss == 1 and body[0] == 1:
            slot3_pw = body[1:]
        elif st == 6 and ss == 1:
            slot6 = body
    assert pos == len(hdr) - 32
    k_mac = hkdf(vault_id, master, L + "header-mac")
    assert hmac.new(k_mac, hdr[:-32], hashlib.sha256).digest() == hdr[-32:], "header MAC"
    assert slot6 == slot6_expected, "slot 6 in header"
    assert slot3_pw == hashlib.sha256(k_auth).digest(), "password verifier matches hw2fa K_auth"
    assert slot1 is not None
    aad = hdr_prefix + struct.pack(">BHH", 1, 1, slot1[0]) + slot1[1][:-60]
    nonce = slot1[1][-60:-48]
    wrapped = slot1[1][-48:]
    assert ChaCha20Poly1305(k_slot).decrypt(nonce, wrapped, aad) == master, "slot 1 unwrap with hw2fa"
    checks += 4
    return checks


# --- FORMAT.md section 16 (drop box and device log) -----------------------

def header_slots(hdr: bytes) -> list:
    """(type, suite, body) of each slot; checks the layout reaches the MAC."""
    assert hdr[:8] == b"KEROSENE"
    pos, out = 29, []
    for _ in range(hdr[28]):
        st, ss, bl = struct.unpack(">BHH", hdr[pos:pos + 5])
        out.append((st, ss, hdr[pos + 5:pos + 5 + bl]))
        pos += 5 + bl
    assert pos == len(hdr) - 32, "header layout"
    return out


def log_entry(e: dict) -> bytes:
    return struct.pack(">qB", e["time"], e["event"]) + bytes.fromhex(e["device_id"]) + struct.pack(">Q", e["detail"])


def check_drop() -> int:
    vec = json.loads(DROP_VECTORS.read_text())
    v = vec["vault"]
    vault_id, master = bytes.fromhex(v["vault_id"]), bytes.fromhex(v["master_key"])
    suite = struct.pack(">H", 1)
    checks = 0

    # 16.1: the drop keypair for each epoch.
    pairs = {}
    for dk in vec["drop_keys"]:
        epoch = dk["epoch"]
        seed = HKDF(algorithm=hashes.SHA256(), length=96, salt=vault_id,
                    info=(L + "drop").encode() + struct.pack(">I", epoch)).derive(master)
        sk_x = x25519.X25519PrivateKey.from_private_bytes(seed[:32])
        sk_ml = mlkem.MLKEM768PrivateKey.from_seed_bytes(seed[32:96])
        pk_x = sk_x.public_key().public_bytes_raw()
        pk_ml = sk_ml.public_key().public_bytes_raw()
        assert seed.hex() == dk["seed"], f"drop seed {epoch}"
        assert pk_x.hex() == dk["pk_x"] and pk_ml.hex() == dk["pk_ml"], f"drop public key {epoch}"
        body = struct.pack(">I", epoch) + pk_x + pk_ml
        assert len(body) == 1220 and body.hex() == dk["slot_body"], f"slot 7 body {epoch}"
        pairs[epoch] = (sk_x, sk_ml, pk_x, pk_ml, body)
        checks += 3

    # 16.2: the header carries one slot 7, the derived key at epoch 1, under a
    # valid MAC; a MAC-valid header whose slot 7 is not the derived key must
    # be refused.
    k_mac = hkdf(vault_id, master, L + "header-mac")
    header = bytes.fromhex(vec["header"]["bytes"])
    swapped = bytes.fromhex(vec["header"]["swapped_slot7"])
    for hdr in (header, swapped):
        assert hmac.new(k_mac, hdr[:-32], hashlib.sha256).digest() == hdr[-32:], "header MAC"
    assert [(st, ss, b) for st, ss, b in header_slots(header) if st == 7] == [(7, 1, pairs[1][4])], \
        "slot 7 is the derived key"
    sw7 = [b for st, _, b in header_slots(swapped) if st == 7]
    assert len(sw7) == 1 and sw7[0] != pairs[1][4] and struct.unpack(">I", sw7[0][:4])[0] == 1, \
        "swapped slot 7 must differ from the derived key"
    checks += 4

    # 16.3: the drop item, opened with OpenSSL's ML-KEM-768 + X25519 and resealed.
    it = vec["item"]
    item = bytes.fromhex(it["bytes"])
    sk_x, sk_ml, pk_x, pk_ml, _ = pairs[it["epoch"]]
    header6 = bytes([1, it["kind"]]) + struct.pack(">I", it["epoch"])
    assert item[:6] == header6, "item header"
    eph_pk_x, ct_ml, nonce = item[6:38], item[38:1126], item[1126:1150]
    eph_sk = x25519.X25519PrivateKey.from_private_bytes(bytes.fromhex(it["eph_sk_x"]))
    assert eph_sk.public_key().public_bytes_raw() == eph_pk_x, "ephemeral X25519 key"
    assert nonce.hex() == it["nonce"]
    ss_x = sk_x.exchange(x25519.X25519PublicKey.from_public_bytes(eph_pk_x))
    assert ss_x == eph_sk.exchange(x25519.X25519PublicKey.from_public_bytes(pk_x))
    ss_ml = sk_ml.decapsulate(ct_ml)
    kem_hash = hashlib.sha256(b"kerosene/suite1/kem-x25519-mlkem768\0" + eph_pk_x + pk_x + ct_ml + pk_ml).digest()
    k_item = HKDF(algorithm=hashes.SHA256(), length=32, salt=vault_id,
                  info=(L + "drop-item").encode() + kem_hash).derive(ss_ml + ss_x)
    payload = b"".join(log_entry(e) for e in it["entries"])
    assert payload.hex() == it["payload"], "log entries payload"
    raw = struct.pack(">I", len(payload)) + payload
    padded = raw + bytes(-len(raw) % 256)
    assert len(padded) == 256
    expect = header6 + eph_pk_x + ct_ml + nonce + xseal(k_item, nonce, vault_id + header6, padded)
    assert expect == item, "drop item reseal"
    checks += 5
    # Any other padding of the same payload is a different (refused) body.
    hc = hchacha20(k_item, nonce[:16])
    for bad in (padded + bytes(256), padded[:-1] + b"\x01"):
        ct = xseal(k_item, nonce, vault_id + header6, bad)
        plain = ChaCha20Poly1305(hc).decrypt(b"\0" * 4 + nonce[16:], ct, vault_id + header6)
        n = struct.unpack(">I", plain[:4])[0]
        assert -(-(4 + n) // 256) * 256 != len(plain) or any(plain[4 + n:]), "bad padding accepted"
        checks += 1

    # 16.4: the kind-6 log page with its two roots, state and feed.
    k_meta = hkdf(vault_id, master, L + "meta")
    k_name = hkdf(vault_id, master, L + "name-mac")
    k_state = hkdf(vault_id, master, L + "state")
    k_tag = hkdf(vault_id, k_state, L + "state/tag")
    k_seal = hkdf(vault_id, k_state, L + "state/seal")
    page_bytes = b"".join(log_entry(e) for e in vec["page_entries"])
    digest, feed_nodes = bytes(32), b""
    for i, r in enumerate(vec["records"]):
        node = bytes.fromhex(r["node_id"])
        body = encode_body(r["fields"])
        assert body.hex() == r["body"], f"record body: {r['what']}"
        fields = decode_body(body)
        if fields[0] == 6:
            assert fields[26] == 0 and fields[27] == page_bytes, "log page entries"
            for bad_fields in (
                [f for f in r["fields"] if f[0] != 26],
                r["fields"] + [[28, "uint", 1]],
                [f if f[0] != 27 else [27, "bytes", f[2][:-2]] for f in r["fields"]],
            ):
                try:
                    decode_body(encode_body(bad_fields))
                except ValueError:
                    checks += 1
                    continue
                raise AssertionError("bad log page accepted")
        nonce = bytes.fromhex(r["nonce"])
        record = suite + nonce + xseal(k_meta, nonce, suite + node, body)
        assert record.hex() == r["record"], f"record: {r['what']}"
        tag = hmac.new(k_name, b"\x02" + node, hashlib.sha256).digest()
        assert tag.hex() == r["name_tag"], f"name tag: {r['what']}"
        st = hmac.new(k_tag, node + record, hashlib.sha256).digest()
        assert st.hex() == r["state_tag"], f"state tag: {r['what']}"
        digest = bytes(x ^ y for x, y in zip(digest, st))
        feed_nodes += node + struct.pack(">Q", i + 1) + tag + struct.pack(">H", len(record)) + record + b"\0\0"
        checks += 4
    s = vec["state"]
    assert s["count"] == len(vec["records"]) and s["digest"] == digest.hex(), "state digest"
    nonce = bytes.fromhex(s["nonce"])
    body = struct.pack(">QQ", s["counter"], s["count"]) + digest
    state = suite + nonce + xseal(k_seal, nonce, suite + vault_id + b"state", body)
    assert state.hex() == s["state"], "sealed state"
    feed = (b"KRF1" + struct.pack(">QH", s["counter"], len(state)) + state
            + struct.pack(">II", len(vec["records"]), 0) + feed_nodes)
    assert feed.hex() == vec["feed"] and hashlib.sha256(feed).hexdigest() == vec["feed_sha256"], "feed"
    checks += 3

    # 16.5: role-3 uploader, drop-auth challenge, and signed kind-2 drop upload item.
    du = vec["drop_upload"]
    dev_id = bytes.fromhex(du["device_id"])
    seeds = bytes.fromhex(du["seeds"])
    assert len(seeds) == 160
    sk_ed = ed25519.Ed25519PrivateKey.from_private_bytes(seeds[96:128])
    sk_mldsa = mldsa.MLDSA65PrivateKey.from_seed_bytes(seeds[128:160])
    pk_ed = sk_ed.public_key().public_bytes_raw()
    pk_mldsa = sk_mldsa.public_key().public_bytes_raw()
    assert pk_ed.hex() == du["pk_ed"] and pk_mldsa.hex() == du["pk_mldsa"], "uploader keys"
    challenge = bytes.fromhex(du["challenge"])
    auth_msg = b"kerosene/suite1/drop-auth\0" + vault_id + dev_id + challenge
    auth_sig = bytes.fromhex(du["drop_auth_sig"])
    assert len(auth_sig) == 3373
    assert sk_ed.sign(auth_msg) == auth_sig[:64], "drop-auth Ed25519"
    sk_ed.public_key().verify(auth_sig[:64], auth_msg)
    sk_mldsa.public_key().verify(auth_sig[64:], auth_msg)
    up_body = bytes.fromhex(du["body"])
    up_body_hash = hashlib.sha256(up_body).digest()
    assert up_body_hash.hex() == du["body_sha256"], "drop-upload body hash"
    up_msg = b"kerosene/suite1/drop-upload\0" + vault_id + dev_id + up_body_hash
    assert up_msg.hex() == du["message"], "drop-upload message"
    up_sig = bytes.fromhex(du["signature"])
    assert len(up_sig) == 3373
    assert sk_ed.sign(up_msg) == up_sig[:64], "drop-upload Ed25519"
    sk_ed.public_key().verify(up_sig[:64], up_msg)
    sk_mldsa.public_key().verify(up_sig[64:], up_msg)
    # Cross-check sealed kind-2 drop item opens and reseals to the exact bytes.
    up_item = bytes.fromhex(du["item_bytes"])
    sk_x, sk_ml, pk_x, pk_ml, _ = pairs[du["epoch"]]
    up_h6 = bytes([1, 2]) + struct.pack(">I", du["epoch"])
    assert up_item[:6] == up_h6, "kind-2 item header"
    u_eph_pk_x, u_ct_ml, u_nonce = up_item[6:38], up_item[38:1126], up_item[1126:1150]
    u_eph_sk = x25519.X25519PrivateKey.from_private_bytes(bytes.fromhex(du["eph_sk_x"]))
    assert u_eph_sk.public_key().public_bytes_raw() == u_eph_pk_x
    assert u_nonce.hex() == du["nonce"]
    u_ss_x = sk_x.exchange(x25519.X25519PublicKey.from_public_bytes(u_eph_pk_x))
    u_ss_ml = sk_ml.decapsulate(u_ct_ml)
    u_kem_hash = hashlib.sha256(b"kerosene/suite1/kem-x25519-mlkem768\0" + u_eph_pk_x + pk_x + u_ct_ml + pk_ml).digest()
    u_k_item = HKDF(algorithm=hashes.SHA256(), length=32, salt=vault_id,
                    info=(L + "drop-item").encode() + u_kem_hash).derive(u_ss_ml + u_ss_x)
    up_payload = up_body + up_sig
    u_raw = struct.pack(">I", len(up_payload)) + up_payload
    u_padded = u_raw + bytes(-len(u_raw) % 256)
    u_expect = up_h6 + u_eph_pk_x + u_ct_ml + u_nonce + xseal(u_k_item, u_nonce, vault_id + up_h6, u_padded)
    assert u_expect == up_item, "kind-2 drop item reseal"
    checks += 8
    return checks


# --- FORMAT.md section 17 (signed online backups) -------------------------

def check_backup() -> int:
    vec = json.loads(BACKUP_VECTORS.read_text())
    v = vec["vault"]
    vault_id, master = bytes.fromhex(v["vault_id"]), bytes.fromhex(v["master_key"])
    checks = 0

    # 17.1: vault signing keypair for each epoch.
    pairs = {}
    for vk in vec["vault_sign_keys"]:
        epoch = vk["epoch"]
        seed = HKDF(algorithm=hashes.SHA256(), length=64, salt=vault_id,
                    info=(L + "vault-sign").encode() + struct.pack(">I", epoch)).derive(master)
        sk_ed = ed25519.Ed25519PrivateKey.from_private_bytes(seed[:32])
        sk_mldsa = mldsa.MLDSA65PrivateKey.from_seed_bytes(seed[32:64])
        pk_ed = sk_ed.public_key().public_bytes_raw()
        pk_mldsa = sk_mldsa.public_key().public_bytes_raw()
        assert seed.hex() == vk["seed"], f"vault sign seed {epoch}"
        assert pk_ed.hex() == vk["pk_ed"] and pk_mldsa.hex() == vk["pk_mldsa"], f"vault sign pk {epoch}"
        body = struct.pack(">I", epoch) + pk_ed + pk_mldsa
        assert len(body) == 1988 and body.hex() == vk["slot_body"], f"slot 8 body {epoch}"
        pairs[epoch] = (sk_ed, sk_mldsa, pk_ed, pk_mldsa, body)
        checks += 3

    # 17.2: the header carries one slot 8, the derived key at epoch 1, under a
    # valid MAC; a MAC-valid header whose slot 8 is not the derived key must
    # be refused.
    k_mac = hkdf(vault_id, master, L + "header-mac")
    header = bytes.fromhex(vec["header"]["bytes"])
    swapped = bytes.fromhex(vec["header"]["swapped_slot8"])
    for hdr in (header, swapped):
        assert hmac.new(k_mac, hdr[:-32], hashlib.sha256).digest() == hdr[-32:], "header MAC"
    assert [(st, ss, b) for st, ss, b in header_slots(header) if st == 8] == [(8, 1, pairs[1][4])], \
        "slot 8 is the derived key"
    sw8 = [b for st, _, b in header_slots(swapped) if st == 8]
    assert len(sw8) == 1 and sw8[0] != pairs[1][4] and struct.unpack(">I", sw8[0][:4])[0] == 1, \
        "swapped slot 8 must differ from the derived key"
    checks += 4

    # 17.3 & 17.4: manifest body, sorted blob list hash, and hybrid signature.
    m = vec["manifest"]
    blobs = sorted([(bytes.fromhex(b["id"]), b["len"]) for b in m["blobs"]], key=lambda x: x[0])
    bh = hashlib.sha256()
    for bid, blen in blobs:
        bh.update(bid + struct.pack(">Q", blen))
    blobs_sha = bh.digest()
    assert len(blobs) == m["blob_count"] and blobs_sha.hex() == m["blobs_sha256"], "blobs_sha256"
    body = (
        bytes([1])
        + vault_id
        + struct.pack(">qQ", m["created"], m["state_counter"])
        + bytes.fromhex(m["state_digest"])
        + struct.pack(">Q", m["roster_version"])
        + bytes.fromhex(m["header_sha256"])
        + bytes.fromhex(m["index_sha256"])
        + struct.pack(">Q", m["blob_count"])
        + blobs_sha
    )
    assert len(body) == 177 and body.hex() == m["body"], "manifest body"
    msg = b"kerosene/suite1/backup-manifest\0" + vault_id + body
    assert msg.hex() == m["message"], "manifest message"
    sig_ed = bytes.fromhex(m["sig_ed25519"])
    sig_ml = bytes.fromhex(m["sig_mldsa65"])
    sig = bytes.fromhex(m["signature"])
    assert len(sig) == 3373 and sig == sig_ed + sig_ml
    sk_ed, sk_mldsa, _, _, _ = pairs[1]
    assert sk_ed.sign(msg) == sig_ed, "backup manifest Ed25519"
    sk_ed.public_key().verify(sig_ed, msg)
    sk_mldsa.public_key().verify(sig_ml, msg)
    # Cross-domain check: sync-manifest message must fail under the same signature.
    wrong_domain = b"kerosene/suite1/sync-manifest\0" + vault_id + body
    try:
        sk_ed.public_key().verify(sig_ed, wrong_domain)
        raise AssertionError("backup-manifest signature verified as sync-manifest")
    except InvalidSignature:
        pass
    checks += 7
    return checks


# --- FORMAT.md section 12.1 (release checksums SHA256SUMS.sig) ------------

def check_release_checksums() -> int:
    vec = json.loads(CHECKSUMS_VECTORS.read_text())
    checks = 0
    seeds = vec["seeds"]
    seed_ed = bytes.fromhex(seeds["ed25519"])
    seed_65 = bytes.fromhex(seeds["ml_dsa_65"])
    seed_87 = bytes.fromhex(seeds["ml_dsa_87"])
    assert (seed_ed + seed_65 + seed_87).hex() == seeds["keyfile"], "keyfile seed layout"

    sk_ed = ed25519.Ed25519PrivateKey.from_private_bytes(seed_ed)
    sk_65 = mldsa.MLDSA65PrivateKey.from_seed_bytes(seed_65)
    sk_87 = mldsa.MLDSA87PrivateKey.from_seed_bytes(seed_87)
    pk_ed = sk_ed.public_key()
    pk_65 = sk_65.public_key()
    pk_87 = sk_87.public_key()

    pub = vec["public_keys"]
    assert base64.b64encode(pk_ed.public_bytes_raw()).decode() == pub["ed25519"], "release ed25519 pk"
    assert base64.b64encode(pk_65.public_bytes_raw()).decode() == pub["ml_dsa_65"], "release ml_dsa_65 pk"
    assert base64.b64encode(pk_87.public_bytes_raw()).decode() == pub["ml_dsa_87"], "release ml_dsa_87 pk"
    checks += 3

    for name, pk in (("ed25519", pk_ed), ("ml_dsa_65", pk_65), ("ml_dsa_87", pk_87)):
        pem = pk.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        assert hashlib.sha256(pem).hexdigest() == vec["spki_pem_sha256"][name], f"spki pem {name}"
        checks += 1

    sums = vec["sha256sums"].encode("utf-8")
    msg = b"kerosene release checksums v1\0" + sums
    assert msg.hex() == vec["message_hex"], "checksums message"
    env = vec["envelope"]
    assert env["kerosene_checksums"] == 1
    sig_ed = base64.b64decode(env["ed25519"])
    sig_65 = base64.b64decode(env["ml_dsa_65"])
    sig_87 = base64.b64decode(env["ml_dsa_87"])
    assert len(sig_ed) == 64 and len(sig_65) == 3309 and len(sig_87) == 4627
    assert sk_ed.sign(msg) == sig_ed, "checksums ed25519 deterministic"
    pk_ed.verify(sig_ed, msg)
    pk_65.verify(sig_65, msg)
    pk_87.verify(sig_87, msg)
    checks += 4

    # Cross-domain refusal against web app manifest v1 / v2.
    for other_ctx in (b"kerosene web app manifest v1\0", b"kerosene web app manifest v2\0"):
        other_msg = other_ctx + sums
        for pk, sig in ((pk_ed, sig_ed), (pk_65, sig_65), (pk_87, sig_87)):
            try:
                pk.verify(sig, other_msg)
                raise AssertionError("checksums signature verified under manifest domain")
            except InvalidSignature:
                pass
            checks += 1

    # Committed PEM keys under docs/release-keys/ match extension/release-public.json.
    shipped = json.loads((ROOT / "extension/release-public.json").read_text())
    for fname, field, cls in (
        ("ed25519.pem", "ed25519", ed25519.Ed25519PublicKey),
        ("ml-dsa-65.pem", "ml_dsa_65", mldsa.MLDSA65PublicKey),
        ("ml-dsa-87.pem", "ml_dsa_87", mldsa.MLDSA87PublicKey),
    ):
        want = cls.from_public_bytes(base64.b64decode(shipped[field])).public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        got = (ROOT / "docs/release-keys" / fname).read_bytes()
        assert got == want, f"docs/release-keys/{fname} differs from extension/release-public.json"
        checks += 1
    return checks


if __name__ == "__main__":
    sys.exit(main())
