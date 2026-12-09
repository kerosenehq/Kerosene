#!/usr/bin/env python3
"""A small E2EE client for the Kerosene server, written from
docs/FORMAT.md section 11 with Python's `cryptography` package. It shares
no code with the Rust client: it is a second implementation talking to the
real server, used by tools/canary.sh.

    e2ee_client.py --url https://localhost:18445 --ca CA.crt --state STATE.json CMD ...

Commands (the password comes from --password-fd):
    start SRC NAME    seal SRC as a padded blob, start its upload, send parts
    resume            continue the upload in STATE from the server's offset,
                      then add the file to the Files root
    get NAME OUT      download the file NAME from the Files root, decrypt it
    range NAME A B OUT  decrypt plaintext bytes A..B (inclusive) of NAME
    check             load every record and check them against the state

Only ciphertext, the wrapped file key and IDs are kept in STATE; every
command unlocks again from the password.
"""

import argparse
import hashlib
import hmac
import http.client
import json
import os
import pathlib
import ssl
import struct
import sys
import time
import unicodedata
import base64
import urllib.parse

sys.dont_write_bytecode = True  # no __pycache__ in tools/, root-owned under sudo
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from verify_vectors import C, L, decode_body, encode_body, hchacha20, hkdf, padme, seal, xseal  # noqa: E402

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305  # noqa: E402
from cryptography.hazmat.primitives import hashes  # noqa: E402
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id  # noqa: E402
from cryptography.hazmat.primitives.kdf.hkdf import HKDF  # noqa: E402

SUITE = struct.pack(">H", 1)
PART = 64 * 1024 * 1024


def b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def unb64(s: str) -> bytes:
    return base64.b64decode(s, validate=True)


def xopen(key: bytes, nonce: bytes, aad: bytes, ct: bytes) -> bytes:
    return ChaCha20Poly1305(hchacha20(key, nonce[:16])).decrypt(b"\0" * 4 + nonce[16:], ct, aad)


class Client:
    def __init__(self, url: str, ca: str):
        u = urllib.parse.urlsplit(url)
        self.host, self.port = u.hostname, u.port
        self.ctx = ssl.create_default_context(cafile=ca)
        self.cookie = None

    def request(self, method: str, path: str, body=None, headers=None, raw=False):
        conn = http.client.HTTPSConnection(self.host, self.port, context=self.ctx, timeout=600)
        h = {"Host": f"{self.host}:{self.port}", "X-Kerosene": "1"}
        if self.cookie:
            h["Cookie"] = self.cookie
        if isinstance(body, (dict, list)):
            body = json.dumps(body).encode()
            h["Content-Type"] = "application/json"
        h.update(headers or {})
        conn.request(method, path, body=body, headers=h)
        resp = conn.getresponse()
        data = resp.read()
        cookie = resp.getheader("Set-Cookie")
        if cookie:
            self.cookie = cookie.split(";")[0]
        conn.close()
        if raw:
            return resp.status, data
        return resp.status, (json.loads(data) if data else None)

    # --- unlock (FORMAT.md 11.3) ---------------------------------------

    def unlock(self, password: str):
        status, st = self.request("GET", "/api/status")
        p = unb64(st["params"])
        vault_id, (m, t, lanes), salt = p[:16], struct.unpack(">III", p[16:28]), p[28:44]
        if m < 262144 or lanes != 1:
            raise SystemExit("refusing weak public parameters (FORMAT.md 11.4)")
        pwd = unicodedata.normalize("NFC", password).encode()
        a = Argon2id(salt=salt, length=32, iterations=t, lanes=lanes, memory_cost=m).derive(pwd)
        k_slot = hkdf(vault_id, a, L + "slot/password")
        k_auth = hkdf(vault_id, a, L + "slot/password-auth")
        status, header = self.request("POST", "/api/unlock/proof?target=password", k_auth,
                                      {"Content-Type": "application/octet-stream"}, raw=True)
        if status != 200:
            raise SystemExit(f"proof refused: {status} {header!r}")
        prefix, count, pos, master = header[:28], header[28], 29, None
        assert prefix[12:28] == vault_id, "header of another vault"
        for _ in range(count):
            stype, ssuite, blen = struct.unpack(">BHH", header[pos:pos + 5])
            body = header[pos + 5:pos + 5 + blen]
            if stype == 1 and ssuite == 1 and master is None:
                params, nonce, wrapped = body[:28], body[28:40], body[40:]
                aad = prefix + header[pos:pos + 5] + params
                master = ChaCha20Poly1305(k_slot).decrypt(nonce, wrapped, aad)
            pos += 5 + blen
        k_mac = hkdf(vault_id, master, L + "header-mac")
        if not hmac.compare_digest(hmac.new(k_mac, header[:pos], hashlib.sha256).digest(), header[pos:]):
            raise SystemExit("header MAC does not verify")
        self.vault_id = vault_id
        self.master = master
        self.k_wrap = hkdf(vault_id, master, L + "file-key-wrap")
        self.k_meta = hkdf(vault_id, master, L + "meta")
        self.k_name = hkdf(vault_id, master, L + "name-mac")
        k_state = hkdf(vault_id, master, L + "state")
        self.k_seal = hkdf(vault_id, k_state, L + "state/seal")
        self.k_tag = hkdf(vault_id, k_state, L + "state/tag")
        k_server = hkdf(vault_id, master, L + "server-index")
        status, v = self.request("POST", "/api/unlock/key", k_server, {"Content-Type": "application/octet-stream"})
        if status != 200:
            raise SystemExit(f"key refused: {status} {v}")

    # --- records and state (11.5 to 11.7) --------------------------------

    def load(self):
        status, v = self.request("GET", "/api/records?since=0")
        assert status == 200, v
        self.seq = v["seq"]
        self.nodes, digest = {}, bytes(32)
        for n in v["nodes"]:
            node_id, record = bytes.fromhex(n["id"]), unb64(n["record"])
            fields = decode_body(xopen(self.k_meta, record[2:26], SUITE + node_id, record[26:]))
            self.nodes[node_id] = (fields, n)
            tag = hmac.new(self.k_tag, node_id + record, hashlib.sha256).digest()
            digest = bytes(x ^ y for x, y in zip(digest, tag))
        state = unb64(v["state"])
        body = xopen(self.k_seal, state[2:26], SUITE + self.vault_id + b"state", state[26:])
        counter, count = struct.unpack(">QQ", body[:16])
        if counter != self.seq or count != len(self.nodes) or body[16:] != digest:
            raise SystemExit("REFUSED: the records do not match the sealed state")
        self.digest = digest
        self.files_root = next(i for i, (f, _) in self.nodes.items() if f.get(1) == 1)

    def find(self, name: str):
        for node_id, (f, row) in self.nodes.items():
            if f.get(2) == self.files_root and f.get(3) == name and 7 not in f:
                return node_id, f, row
        raise SystemExit("no such file")

    def add_file(self, name: str, size: int, blob_id: bytes, wrapped: bytes):
        node_id = os.urandom(16)
        now = int(time.time() * 1000)
        fields = [[0, "uint", 2], [2, "bytes", self.files_root.hex()], [3, "text", name], [4, "uint", size],
                  [5, "int", now], [6, "int", now], [9, "bytes", blob_id.hex()]]
        body = encode_body(fields)
        nonce = os.urandom(24)
        record = SUITE + nonce + xseal(self.k_meta, nonce, SUITE + node_id, body)
        name_tag = hmac.new(self.k_name, b"\x01" + self.files_root + name.encode(), hashlib.sha256).digest()
        tag = hmac.new(self.k_tag, node_id + record, hashlib.sha256).digest()
        digest = bytes(x ^ y for x, y in zip(self.digest, tag))
        nonce = os.urandom(24)
        state_body = struct.pack(">QQ", self.seq + 1, len(self.nodes) + 1) + digest
        state = SUITE + nonce + xseal(self.k_seal, nonce, SUITE + self.vault_id + b"state", state_body)
        write = {"base_seq": self.seq, "state": b64(state), "upserts": [{
            "id": node_id.hex(), "tag": b64(name_tag), "record": b64(record),
            "blob": {"id": blob_id.hex(), "key": b64(wrapped)},
        }]}
        status, v = self.request("POST", "/api/write", write)
        if status != 200:
            raise SystemExit(f"write refused: {status} {v}")

    # --- blobs (sections 5.2, 6, 7, 11.8) --------------------------------

    def unwrap(self, blob_id: bytes, wrapped: bytes) -> bytes:
        return ChaCha20Poly1305(self.k_wrap).decrypt(wrapped[2:14], wrapped[14:], SUITE + blob_id)


def seal_file(src: pathlib.Path, out: pathlib.Path, blob_id: bytes, file_key: bytes) -> int:
    """Seals `src` as a padded blob into `out`, chunk by chunk."""
    size = src.stat().st_size
    padded = padme(size)
    header = b"KRSB" + bytes([1, 1]) + struct.pack(">HI", 1, C) + blob_id
    aead = ChaCha20Poly1305(hkdf(header, file_key, L + "payload"))
    n = max(1, -(-padded // C))
    with open(src, "rb") as f, open(out, "wb") as o:
        o.write(header)
        left = size
        for i in range(n):
            want = min(C, padded - i * C)
            chunk = f.read(min(want, left))
            left -= len(chunk)
            chunk += bytes(want - len(chunk))
            o.write(aead.encrypt(i.to_bytes(11, "big") + bytes([i == n - 1]), chunk, b""))
    return size


def send_parts(c: Client, upload_id: str, sealed: pathlib.Path, offset: int):
    length = sealed.stat().st_size
    with open(sealed, "rb") as f:
        f.seek(offset)
        while offset < length:
            part = f.read(PART)
            status, v = c.request("PATCH", f"/api/uploads/{upload_id}", part, {"Upload-Offset": str(offset)})
            if status != 200:
                raise SystemExit(f"part refused: {status} {v}")
            offset = v["offset"]


def decrypt_range(c: Client, f: dict, row: dict, a: int, b: int) -> bytes:
    blob_id, size = bytes.fromhex(row["blob"]["id"]), f[4]
    key = c.unwrap(blob_id, unb64(row["blob"]["key"]))
    status, header = c.request("GET", f"/api/blobs/{blob_id.hex()}", headers={"Range": "bytes=0-27"}, raw=True)
    assert status == 206 and header[12:28] == blob_id
    aead = ChaCha20Poly1305(hkdf(header, key, L + "payload"))
    padded = padme(size) if header[5] == 1 else size
    n = max(1, -(-padded // C))
    first, last = a // C, b // C
    start, end = 28 + first * (C + 16), 28 + last * (C + 16) + min(C, padded - last * C) + 15
    status, sealed = c.request("GET", f"/api/blobs/{blob_id.hex()}", headers={"Range": f"bytes={start}-{end}"}, raw=True)
    assert status == 206
    out, at = b"", 0
    for i in range(first, last + 1):
        ln = min(C, padded - i * C) + 16
        out += aead.decrypt(i.to_bytes(11, "big") + bytes([i == n - 1]), sealed[at:at + ln], b"")
        at += ln
    return out[a - first * C:b - first * C + 1]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", required=True)
    ap.add_argument("--ca", required=True)
    ap.add_argument("--state", required=True)
    ap.add_argument("--password-fd", type=int, required=True)
    ap.add_argument("cmd")
    ap.add_argument("args", nargs="*")
    a = ap.parse_args()
    with os.fdopen(a.password_fd) as f:
        password = f.readline().rstrip("\n")
    c = Client(a.url, a.ca)
    c.unlock(password)
    state = pathlib.Path(a.state)
    if a.cmd == "start":
        src, name = pathlib.Path(a.args[0]), a.args[1]
        blob_id, key = os.urandom(16), os.urandom(32)
        sealed = state.with_suffix(".sealed")
        size = seal_file(src, sealed, blob_id, key)
        nonce = os.urandom(12)
        wrapped = SUITE + nonce + seal(c.k_wrap, nonce, SUITE + blob_id, key)
        status, up = c.request("POST", "/api/uploads", {"blob": blob_id.hex(), "length": sealed.stat().st_size})
        assert status == 201, up
        state.write_text(json.dumps({"upload": up["id"], "blob": blob_id.hex(), "wrapped": wrapped.hex(),
                                     "name": name, "size": size}))
        send_parts(c, up["id"], sealed, 0)
    elif a.cmd == "resume":
        s = json.loads(state.read_text())
        status, v = c.request("GET", f"/api/uploads/{s['upload']}")
        assert status == 200, v
        print(f"resuming at {v['offset']} of {v['length']}", file=sys.stderr)
        send_parts(c, s["upload"], state.with_suffix(".sealed"), v["offset"])
        c.load()
        c.add_file(s["name"], s["size"], bytes.fromhex(s["blob"]), bytes.fromhex(s["wrapped"]))
        state.with_suffix(".sealed").unlink()
    elif a.cmd in ("get", "range"):
        c.load()
        _, f, row = c.find(a.args[0])
        if a.cmd == "get":
            lo, hi, out = 0, f[4] - 1, a.args[1]
        else:
            lo, hi, out = int(a.args[1]), int(a.args[2]), a.args[3]
        with open(out, "wb") as o:
            for start in range(lo, hi + 1, 16 * C):
                o.write(decrypt_range(c, f, row, start, min(hi, start + 16 * C - 1)))
    elif a.cmd == "drop-secret":
        # FORMAT.md 16.1: the epoch-1 drop seed (sk_x || ML-KEM d || z) and
        # the master key, as hex, for the canary's server memory scan: a
        # server that only ever gets K_server must hold neither.
        seed = HKDF(algorithm=hashes.SHA256(), length=96, salt=c.vault_id,
                    info=(L + "drop").encode() + struct.pack(">I", 1)).derive(c.master)
        print(seed[:32].hex(), seed[32:96].hex(), c.master.hex())
    elif a.cmd == "check":
        c.load()
        print(f"ok: {len(c.nodes)} records match the state (change {c.seq})")
    else:
        raise SystemExit(f"unknown command {a.cmd}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
