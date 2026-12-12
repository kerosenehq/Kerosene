# Kerosene on-disk format

This document specifies Kerosene's on-disk and wire cryptographic format
(format version 1, algorithm suite 1). Any breaking change to the bytes
described here requires a new format version or a new suite; the test vectors
in `crates/kerosene-crypto/tests/vectors/` guard against accidental changes.

This specification is normative. `kerosene-crypto` implements it, and
`tools/verify_vectors.py` independently re-implements it from this text using
Python's `cryptography` package. Both must agree on every test vector.

The key words MUST, MUST NOT and SHOULD are used as in RFC 2119.

## 1. Conventions

- All integers are unsigned and **big-endian**.
- `||` is concatenation. `[a..b)` is a half-open byte range.
- `HKDF(salt, ikm, info, L)` is HKDF-SHA-256 (RFC 5869), extract then expand.
- `AEAD(k, n, aad, m)` is ChaCha20-Poly1305 (RFC 8439): 256-bit key,
  96-bit nonce, 128-bit tag appended to the ciphertext.
- `HMAC(k, m)` is HMAC-SHA-256 (RFC 2104).
- `Argon2id(pwd, salt, m, t, p, L)` is Argon2id version 0x13 (RFC 9106),
  memory `m` in KiB, `t` passes, `p` lanes, no secret, no associated data.
- Info strings and other labels are ASCII, without a terminator.
- "Random" means drawn from the operating system CSPRNG (`getrandom(2)`
  natively, `crypto.getRandomValues` in a browser).

## 2. Algorithm suites

Every structure that holds or uses a key carries a 16-bit **suite ID**. A
suite fixes every algorithm and constant below. A reader MUST reject a suite
ID it does not implement. A new suite applies to new writes only; old data
stays readable under its own suite.

| Suite | Status |
|---|---|
| `0x0000` | Invalid. MUST be rejected. |
| `0x0001` | Suite 1, this document. |
| `0xFF00`–`0xFFFF` | Reserved for experiments. MUST NOT appear in a vault. |

### Suite 1

| Purpose | Algorithm |
|---|---|
| Password hashing | Argon2id v0x13 |
| Key derivation | HKDF-SHA-256 |
| Key wrapping, file contents | ChaCha20-Poly1305 (RFC 8439) |
| E2EE records and state (section 11) | XChaCha20-Poly1305 (11.2), HMAC-SHA-256 |
| Header authentication | HMAC-SHA-256 |
| Content construction | STREAM, 64 KiB chunks (section 7) |
| Index database | SQLCipher 4 defaults, raw 256-bit key (section 8) |
| Recovery key encoding | BIP-39 English word list, 24 words (section 5.3) |

Suite 1 labels all begin with `kerosene/suite1/`.

## 3. Key hierarchy

```
password ──NFC──Argon2id──HKDF──▶ K_slot_pw ─┐
recovery key (256 bit) ───HKDF──▶ K_slot_rc ─┤ each wraps
                                             ▼
                                   master key M (random 256 bit)
                                             │ HKDF(salt = vault_id)
               ┌─────────────────────────────┼───────────────────────┐
               ▼                             ▼                       ▼
         K_index (SQLCipher)          K_wrap (file keys)       K_mac (header)
                                             │ AEAD
                                             ▼
                                 file key F (random, one per blob)
                                             │ HKDF(salt = blob header)
                                             ▼
                                    K_payload (STREAM)
```

Every key is 32 bytes. The master key is never derived from the password,
so changing the password re-wraps one keyslot and changes nothing else.

### 3.1 Master subkeys

```
K_index = HKDF(vault_id, M, "kerosene/suite1/index",         32)
K_wrap  = HKDF(vault_id, M, "kerosene/suite1/file-key-wrap", 32)
K_mac   = HKDF(vault_id, M, "kerosene/suite1/header-mac",    32)
```

`vault_id` is the 16-byte value from the vault header (section 4).

## 4. Vault header (`vault.header`)

The vault header is a small file holding the vault ID, the keyslots and a
MAC. It is the only file a password touches.

| Offset | Size | Field | Value |
|---|---|---|---|
| 0 | 8 | magic | ASCII `KEROSENE` (`4B 45 52 4F 53 45 4E 45`) |
| 8 | 2 | format_version | `0x0001` |
| 10 | 2 | suite | `0x0001` |
| 12 | 16 | vault_id | random, fixed for the vault's lifetime |
| 28 | 1 | slot_count | 1 to 32 |
| 29 | var | slots | `slot_count` keyslots, back to back |
| end − 32 | 32 | header_mac | see 4.2 |

The 28 bytes `[0..28)` are called the **header prefix**.

A reader MUST reject the file if the magic differs, `format_version` is not
1, `suite` is unknown, `slot_count` is 0 or above 32, a slot runs past the
end, or bytes remain between the last slot and the MAC. The total size MUST
NOT exceed 64 KiB.

### 4.1 Keyslots

Each keyslot is:

| Size | Field |
|---|---|
| 1 | slot_type |
| 2 | slot_suite |
| 2 | body_len |
| body_len | body |

Slot types: `0x01` password, `0x02` recovery, `0x03` password verifier
(E2EE, section 11.3), `0x04` post-quantum device unlock (section 13.4),
`0x05` device roster digest (section 13.5), `0x06` optional hardware second
factor (section 14.1), `0x07` drop box public key (section 16.2), `0x08`
vault signing public key (section 17.2). All other values are reserved.
A reader MUST skip a slot whose type or suite it does not know, and MUST
preserve its bytes unchanged when rewriting the header. A vault has
exactly one password slot and exactly one recovery slot; `init` writes the
password slot first.

Every known slot body ends with `nonce (12) || wrapped (48)`, where
`wrapped = AEAD(K_slot, nonce, aad, M)` (32 bytes of key plus 16 of tag).
The bytes of the body before the nonce are the **slot parameters**.

```
aad = header_prefix || slot_type || slot_suite || body_len || slot_parameters
```

so a slot is bound to its vault, its type and its own parameters.

#### Password slot (type 1, suite 1), body_len = 88

| Size | Field |
|---|---|
| 4 | m_cost, KiB |
| 4 | t_cost |
| 4 | p_cost |
| 16 | salt, random, new on every password change |
| 12 | nonce, random |
| 48 | wrapped master key |

```
pwd       = UTF-8 bytes of the password after Unicode NFC normalization
A         = Argon2id(pwd, salt, m_cost, t_cost, p_cost, 32)
K_slot_pw = HKDF(vault_id, A, "kerosene/suite1/slot/password", 32)
```

NFC makes the same password typed on different keyboards (for example a
precomposed and a decomposed `ğ`) produce the same bytes. The normalized
password MUST be 1 to 1024 bytes.

Parameter rules:

- `init` and `change-password` calibrate `t_cost` so one derivation takes
  about one second on the server, with `m_cost ≥ 262144` (256 MiB) and
  `p_cost = 1`. Using a single lane keeps the cost consistent with
  single-threaded in-browser derivation.
- A reader MUST reject `m_cost > 4194304` (4 GiB), `t_cost > 64`,
  `t_cost = 0`, `p_cost = 0`, `p_cost > 16` or `m_cost < 8 × p_cost`, before
  running Argon2id. This bounds the work a crafted header can demand.

#### Recovery slot (type 2, suite 1), body_len = 60

| Size | Field |
|---|---|
| 12 | nonce, random |
| 48 | wrapped master key |

```
K_slot_rc = HKDF(vault_id, R, "kerosene/suite1/slot/recovery", 32)
```

`R` is the 256-bit recovery key (section 5.3).

### 4.2 Header MAC

```
header_mac = HMAC(K_mac, every byte from offset 0 to the end of the last slot)
```

Unlocking:

1. Parse and bounds-check the whole file.
2. For each known slot of the matching type, derive `K_slot` and open
   `wrapped`. Authentication failure moves on to the next slot.
3. If no slot opens, fail with "wrong password or recovery key". A reader
   MUST NOT reveal which step failed.
4. Derive `K_mac` from the recovered `M` and compare `header_mac` in
   constant time. On mismatch, fail with "header tampered" and discard `M`.

The MAC stops an attacker who holds only the disk from silently removing,
reordering or altering slots, for example deleting the recovery slot.

### 4.3 Rewriting the header

- **Change password**: replace the password slot with a new salt, new
  calibrated parameters, a new nonce and the same `M`. Recompute the MAC.
  Every other byte stays the same.
- **Rotate recovery key**: replace the recovery slot with a new `R` and a
  new nonce. Recompute the MAC.
- The new file is written to `vault.header.tmp`, fsynced, renamed over
  `vault.header`, and the directory is fsynced.

## 5. Keys and identifiers

### 5.1 Blob ID

A random 16-byte value. Its file is `blobs/<h[0..2]>/<h[2..4]>/<h>` where
`h` is the 32-character lowercase hex form. The ID reveals nothing about the
blob's contents, name or type.

### 5.2 File keys and wrapped file keys

Each blob (an original, a thumbnail or a preview) has its own random 32-byte
file key `F`. A blob is never re-encrypted with the same `F`: rewriting
content means a new blob with a new ID and a new key.

The index stores `F` wrapped, 62 bytes:

| Size | Field |
|---|---|
| 2 | suite (`0x0001`) |
| 12 | nonce, random |
| 48 | `AEAD(K_wrap, nonce, aad, F)` |

```
aad = suite || blob_id
```

Binding `blob_id` means a wrapped key copied onto another row fails to open.
Random 96-bit nonces under one `K_wrap` stay far below the collision bound
for any realistic number of blobs (2^32 wraps gives a collision probability
below 2^-32).

### 5.3 Recovery key

`R` is 32 random bytes, shown once at `init` as 24 words of the BIP-39
English word list (SHA-256 of the list:
`2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda`):

1. `checksum = first byte of SHA-256(R)`.
2. Split the 264 bits `R || checksum` into 24 groups of 11 bits, most
   significant first. Each group indexes the word list.

On input, words are split on whitespace and matched case-insensitively. Every
BIP-39 word is identified by its first four letters, so a reader SHOULD
accept a four-letter prefix. A wrong checksum is rejected before any slot is
tried. This is only an encoding of `R`; it does not use the BIP-39 seed
derivation.

## 6. Blob header

Every blob file starts with a 28-byte header:

| Offset | Size | Field | Value |
|---|---|---|---|
| 0 | 4 | magic | ASCII `KRSB` |
| 4 | 1 | version | `0x01` |
| 5 | 1 | flags | bit 0: padded (section 11.8); all other bits reserved (`0`) |
| 6 | 2 | suite | `0x0001` |
| 8 | 4 | chunk_size | `65536` for suite 1 |
| 12 | 16 | blob_id | the blob's own ID |

A reader MUST reject a header with another magic, version, an unknown flag bit,
an unknown suite, a chunk size other than the one its suite fixes, or a
`blob_id` other than the one it asked for.

## 7. Blob contents: STREAM

```
K_payload = HKDF(blob_header, F, "kerosene/suite1/payload", 32)
```

The salt is the full 28-byte blob header, so changing any header field
changes every chunk key and fails every chunk.

The plaintext is split into chunks of `C = chunk_size` bytes. Chunk `i`
(counting from 0) is sealed as:

```
nonce_i = i as 11 bytes || last_i      (last_i = 0x01 for the final chunk, else 0x00)
chunk_i = AEAD(K_payload, nonce_i, "", plaintext_i)       (plaintext_i length + 16)
```

The file is `blob_header || chunk_0 || chunk_1 || … || chunk_{n-1}`.

Chunking rules:

- Every chunk except the last holds exactly `C` plaintext bytes.
- The last chunk holds 1 to `C` bytes, or 0 bytes only when the whole
  plaintext is empty (then it is the only chunk). A writer MUST NOT emit an
  empty last chunk after a full one.
- `n = max(1, ceil(P / C))` for plaintext length `P`, and the file length is
  `28 + P + 16 × n`.

These rules make the mapping between plaintext length and file length a
bijection. A reader computes `n` and `P` from the file length alone and
MUST reject a length no plaintext produces:

```
B = file_length − 28                       (reject if B < 16)
n = ceil(B / (C + 16))
P = B − 16 × n
last_len = P − C × (n − 1)                 (reject if last_len < 0,
                                            or last_len = 0 and n > 1)
```

The index also stores `P`; a reader MUST check that it matches.

Properties:

- **Random access.** Chunk `i` starts at byte `28 + i × (C + 16)` and opens
  on its own, so a Range request decrypts only the chunks it covers.
- **Truncation.** Cutting the file at a chunk boundary makes a non-final
  chunk the apparent last one; it was sealed with `last = 0` and fails. Any
  other cut gives a length rule violation or a failed tag.
- **Reordering and duplication.** The counter is in the nonce, so a chunk
  moved to another position fails.
- **Cross-file swaps.** Each blob has its own `F` and header, so a chunk from
  another blob fails.
- **Extension.** Appending a chunk after the real last chunk turns that last
  chunk into a non-final one, which fails because it was sealed with
  `last = 1`.

Limits: chunk counters up to 2^64 − 1 (a 1 EiB file), far inside the 2^88
the nonce allows. Keys are unique per blob, so a (key, nonce) pair never
repeats.

This follows the age v1 payload format (STREAM, Hoang–Reyhanitabar–Rogaway–
Vizár 2015) with two differences: chunks are 64 KiB as in age, but the
payload key is salted with the authenticated blob header instead of a random
nonce, because `F` is already unique per blob.

## 8. Index database (`index.db`)

The index is a SQLCipher 4 database opened with the raw key `K_index`:

```
PRAGMA key = "x'<64 lowercase hex characters of K_index>'";
PRAGMA cipher_compatibility = 4;
PRAGMA temp_store = MEMORY;
PRAGMA secure_delete = ON;
PRAGMA journal_mode = WAL;
```

`cipher_memory_security` is a runtime setting, not part of the format, and
stays OFF: it mlocks each SQLite allocation separately, which exhausts
`RLIMIT_MEMLOCK` and unlocks shared pages on free. The process locks all of
its memory with `mlockall` instead.

SQLCipher 4 encrypts every page, the WAL and the journal with AES-256-CBC and
an HMAC-SHA-512 per page. A raw key skips SQLCipher's own PBKDF2, because
`K_index` already has full entropy. The schema is versioned with
`PRAGMA user_version` and described in `kerosene-vault`, not here.

## 9. What a disk holder learns

Someone holding the disk or a backup sees the number of blobs, each blob's
padded size (section 11.8), each file's write time, the size of the index, the
number of records (each padded in 256-byte steps), and the number of keyslots.
Nothing else: no names, types, exact sizes, folder structure, or contents.

Tampering with any blob, header, or index page is detected by authentication
tags. Rollback of the vault state or device roster is detected by clients using
the sealed state counter (section 11.7), roster version (section 13.5), and
first-contact anchors.

## 10. Forward compatibility

- A future algorithm suite gets a new suite ID and new labels (`kerosene/suite2/…`).
- Future keyslot types take new `slot_type` values; readers skip unknown slot
  types and preserve their bytes verbatim when rewriting the header.
- Unknown metadata record keys (`32` and above, except defined keys) are
  preserved verbatim when a client rewrites a record.

## 11. End-to-end encryption

The master key `M` never reaches the server. Clients (the browser through
WebAssembly, the Android app, and the CLI) derive every key from the password,
recovery phrase, or an enrolled device key; the server receives only `K_auth`
(11.3) to verify unlock proofs and `K_server` (11.1) to open its index. Test
vectors are in `crates/kerosene-crypto/tests/vectors/suite1-e2ee.json`.

### 11.1 Additional subkeys

From the master key, as in 3.1:

```
K_meta   = HKDF(vault_id, M, "kerosene/suite1/meta",         32)
K_name   = HKDF(vault_id, M, "kerosene/suite1/name-mac",     32)
K_state  = HKDF(vault_id, M, "kerosene/suite1/state",        32)
K_server = HKDF(vault_id, M, "kerosene/suite1/server-index", 32)
```

From `K_state`, two keys so that no key serves two algorithms:

```
K_state_seal = HKDF(vault_id, K_state, "kerosene/suite1/state/seal", 32)
K_state_tag  = HKDF(vault_id, K_state, "kerosene/suite1/state/tag",  32)
```

`K_server` is the SQLCipher key for the server's index database (section 8
otherwise unchanged). `K_index` is reserved and not used for the server index.

From the password and the recovery key, beside the slot keys of 4.1:

```
K_auth_pw = HKDF(vault_id, A, "kerosene/suite1/slot/password-auth", 32)
K_auth_rc = HKDF(vault_id, R, "kerosene/suite1/slot/recovery-auth", 32)
```

`A` is the Argon2id output of 4.1 (the same single run yields both
`K_slot_pw` and `K_auth_pw`), and `R` the recovery key.

### 11.2 XAEAD: ChaCha20-Poly1305 with a 192-bit nonce

Records (11.5) and the state record (11.7) are sealed under one long-lived
key each, with a fresh random nonce per write. A 96-bit random nonce would
cap the number of writes under one key (2^32 writes for a 2^-32 collision
chance); a 192-bit nonce removes that budget. Suite 1 therefore adds:

```
XAEAD(k, n, aad, m) = AEAD(HChaCha20(k, n[0..16)), 0x00000000 || n[16..24), aad, m)
```

with `n` 24 random bytes and HChaCha20 as in
draft-irtf-cfrg-xchacha-03, section 2.2 (the XChaCha20-Poly1305 of
libsodium and BoringSSL/AWS-LC). Blobs and wrapped file keys keep the
96-bit `AEAD` of section 1.

### 11.3 Password verifier slot (type 3) and the unlock proof

Slot type `0x03` (suite 1), `body_len` = 33:

| Size | Field |
|---|---|
| 1 | target: `0x01` (password slot) or `0x02` (recovery slot) |
| 32 | verifier = `SHA-256(K_auth)` for that slot's credential |

A type-3 slot wraps no key; the "nonce || wrapped" tail of 4.1 does not
apply to it. A vault header has exactly one type-3 slot per target. A
reader MUST reject a suite-1 type-3 slot whose `body_len` is not 33 or
whose target is not 1 or 2, and a header with two type-3 slots for the same
target. The header MAC (4.2) covers it like every other slot.

`K_auth_pw` depends on the salt, so a password change (4.3) MUST replace
the password slot and its verifier together, and a recovery-key rotation
MUST replace the recovery slot and its verifier together. Online header
replacements (`PUT /api/header`) carry `base = SHA-256` of the header the
client started from and are refused with `409` if the stored header changed
meanwhile, or if the new header lowers `roster_version` or drops a
type-4 device slot.

Unlocking:

1. The server hands out the **public parameters** without authentication:
   `vault_id` and the password slot's `m_cost`, `t_cost`, `p_cost` and
   `salt`. They are not enough to test a password guess.
2. The client runs Argon2id, derives `K_auth_pw` and sends it.
3. The server compares `SHA-256(K_auth_pw)` with the verifier in constant
   time, under the rate limit of an unlock attempt. On a match it returns
   the whole header; otherwise the same failure as a wrong password.
4. The client opens the password slot with `K_slot_pw`, checks the header
   MAC (4.2) and derives the keys of 3.1 and 11.1.
5. The client sends `K_server`.

Recovery works the same way with `K_auth_rc` and the recovery slot; the
public parameter is only `vault_id`.

`K_auth` gives no key: the slot keys come from separate HKDF labels. A
holder of the disk can test password guesses against the verifier at the
same Argon2id cost as against the password slot itself, so the verifier
adds no new exposure.

### 11.4 Client rules for public parameters

The public parameters arrive before the server has proved anything, and a
hostile server could lower them to collect a cheaply derived `K_auth`. A
client therefore MUST:

- apply the read bounds of 4.1, and refuse `m_cost < 262144` (256 MiB) or
  `p_cost ≠ 1`;
- remember, per `vault_id`, the highest `m_cost` and `t_cost` it has
  accepted, and refuse lower values later. Raising them is allowed.

What a client remembers here, and the rollback counter of 11.7, are public
values; they MAY be kept in browser `localStorage` or a CLI file. Keys and
plaintext MUST NOT.

### 11.5 Node IDs and metadata records

Every file and folder has a **node ID**: 16 random bytes chosen by the
client that creates it, fixed for its lifetime. Its **record** holds every
attribute a person could recognise, sealed under `K_meta`:

```
record = suite (2) || nonce (24) || XAEAD(K_meta, nonce, suite || node_id, body)
```

`suite` is `0x0001`; `nonce` is random for every write. Binding `node_id`
means a record copied onto another node fails to open.

The body is the encoded map followed by zero bytes up to the next multiple
of 256, at most 4096 bytes in all (so a record is at most 4138). Padding
keeps a photo's record, with its date, size, camera and position, the same
length as a plain file's: only an unusually long name moves a record to the
next size. A reader MUST reject a body whose length is not a multiple of
256 or whose bytes after the map are not all zero.

**Map encoding.** A CBOR map (RFC 8949) in a strict deterministic subset.
A reader MUST reject anything else:

- One map (major type 5) of 1 to 64 entries, definite length.
- Keys: unsigned integers (major type 0), strictly ascending.
- Values: unsigned integers (major 0), negative integers (major 1), byte
  strings (major 2) or text strings (major 3, valid UTF-8). No arrays,
  maps, tags, floats, simple values or indefinite lengths.
- Every integer, length and key in its shortest form (RFC 8949 4.2.1).
- Integer values fit in a signed 64-bit integer.

**Fields.** A field not listed for a node's kind MUST be absent. A reader
MUST reject a known key with the wrong type or an out-of-range value. It
MUST keep unknown keys (32 and up), with their values verbatim, when it
rewrites the record, as with unknown keyslots.

| Key | Field | Type | Rule |
|---|---|---|---|
| 0 | kind | uint | 1 folder, 2 file, 3 album, 4 album item (section 15). Required |
| 1 | role | uint | Roots only: 1 Files, 2 Photos |
| 2 | parent | bytes 16 | Node ID of the containing folder. Required except on roots |
| 3 | name | text | NFC, 1 to 255 bytes, no `/` or NUL, not `.` or `..`. Required except on roots |
| 4 | size | uint | Exact plaintext size in bytes. Files: required |
| 5 | created | int | Unix milliseconds. Required |
| 6 | modified | int | Unix milliseconds. Required |
| 7 | trashed | int | Unix milliseconds. Present only while in the trash |
| 8 | trash_group | bytes 16 | Node ID the user trashed (restore unit). With 7 only |
| 9 | blob | bytes 16 | The file's blob ID. Files: required |
| 10 | thumb | bytes 16 | Thumbnail blob ID |
| 11 | thumb_size | uint | Thumbnail plaintext size. With 10 only |
| 12 | preview | bytes 16 | Preview blob ID |
| 13 | preview_size | uint | Preview plaintext size. With 12 only |
| 14 | media | uint | 1 photo, 2 video |
| 15 | taken | int | Capture time, Unix milliseconds (local wall-clock time encoded as UTC) |
| 16 | width | uint | Pixels |
| 17 | height | uint | Pixels |
| 18 | duration | uint | Milliseconds |
| 19 | camera | text | 1 to 255 bytes |
| 20 | lat | int | Latitude in units of 10^-7 degree, −900000000 to 900000000. With 21 only |
| 21 | lon | int | Longitude in units of 10^-7 degree, −1800000000 to 1800000000. With 20 only |
| 22 | thumbhash | bytes | 1 to 64 bytes |
| 23 | mime | text | 1 to 255 bytes |
| 24 | target | bytes 16 | Album items only: node ID of the photo (section 15). Required on them |
| 25 | cover | bytes 16 | Albums only: node ID of the cover photo (section 15) |
| 32 | favorite | int | Files only: when it was marked a favorite, Unix milliseconds (section 15) |

Keys 4, 9 to 23 and 32 are for files only; 1 is for folders only. Roots
(field 1) have no parent, name, trashed or trash_group fields. Keys 26 and
27 belong to log pages (section 16.4), 28 to versions and 29 and 30 to the
settings record (section 15.4); key 31 is reserved and MUST be rejected.

The server keeps `blob_id`, the wrapped file key and the derivative blob IDs
in clear columns so it can serve them. Fields 9, 10 and 12 bind them: a
client MUST refuse a node whose served blob or derivative IDs differ from
its record, so a server cannot show one file's contents under another's
name.

Derivatives are made by clients from the plaintext: the thumbnail (field
10) has its short side at most 320 pixels and its long side at most 1280,
the preview (field 12) its long side at most 1920; neither is enlarged.
Both are WebP, or JPEG from a writer that cannot encode WebP (Safari's
canvas); readers tell them apart by their first bytes (`FF D8` is JPEG).
Both are padded blobs like any other. A file whose derivatives no client
has made yet carries the server-side `needs_media` flag; a client that
reads the metadata but cannot decode the pixels may set fields 14 to 22
and leave the flag set, for a client that can.

### 11.6 Name tags

Names are unique within a folder among items not in the trash. The server
enforces this with a unique index on a tag it cannot invert:

```
live:     name_tag = HMAC(K_name, 0x01 || parent || name)
unnamed:  name_tag = HMAC(K_name, 0x02 || node_id)
```

`parent` is the 16-byte parent ID and `name` the UTF-8 bytes of the NFC
name, exactly as in the record. Items in the trash and the roots use the
unnamed form, which is unique per node and looks like any other tag, so the
server learns neither the trash state nor which nodes share a folder. Names compare byte for byte after NFC; there is no case folding.

### 11.7 The state record and the rollback check

One sealed record covers the whole set of records:

```
tag_i  = HMAC(K_state_tag, node_id_i || record_i)          (record_i: the stored bytes)
digest = tag_1 XOR tag_2 XOR … XOR tag_n                    (32 zero bytes when n = 0)
body   = counter (8) || n (8) || digest (32)                (48 bytes)
state  = suite (2) || nonce (24) || XAEAD(K_state_seal, nonce, suite || vault_id || "state", body)
```

`counter` starts at 1 and every accepted write increases it by exactly 1.
A write that changes, adds or removes records updates the digest in
constant time: XOR out the old tags, XOR in the new ones.

A client MUST, after loading the records:

1. open the state record, recompute `n` and `digest` from the records it
   received, and refuse the vault on any mismatch;
2. refuse a `counter` lower than the highest it has seen for this
   `vault_id`, then remember the new one.

The server does not hold `K_state_tag`, so it cannot compute a tag. It
cannot replay an older record, drop one or add one without changing the
digest, and it cannot replay an older state record to a client that has
seen a newer one. Limits: a device that has never seen the vault has nothing
to compare against; and a server that shows two clients two different
histories (a fork) is caught only when one of them later sees the other's
counter.

### 11.8 Size padding

Blob header flag bit 0 (`0x01`, section 6) means **padded**: the sealed
plaintext is the file's bytes followed by zero bytes up to its Padmé length.
All other flag bits stay reserved and MUST be zero. The header is bound into
`K_payload` (section 7), so the flag cannot be changed without failing
every chunk.

```
padme(L) = L                               for L < 2
padme(L) = (L + mask) AND NOT mask         otherwise, where
           e = floor(log2 L), s = floor(log2 e) + 1, mask = 2^(e − s) − 1
```

Padmé (Nikitin et al., PETS 2019) adds at most 12% and leaks
O(log log L) bits of the length. The STREAM rules of section 7 apply to the
padded plaintext unchanged. The exact length `L` is held only in the
record (field 4, 11 or 13). A reader of a padded blob MUST check that
`padme(L)` equals the padded plaintext length, MUST return only the first
`L` bytes, and MUST reject the blob if a padding byte it decrypts is not
zero. Writers pad every new blob, including thumbnails and previews.

### 11.9 What each party learns

- **A disk holder** learns what section 9 lists, with padded sizes in place
  of exact ones, plus the number of records and the size of each (in steps
  of 256 bytes; almost every record is the smallest size).
- **The running server**, even with root, holds `K_server` and sees the
  index: node IDs, blob IDs, padded sizes, which nodes have blobs (files)
  and derivatives, name tags, record sizes in 256-byte steps, write times
  and which blobs are
  read when. It does not see names, types, exact sizes, times, the tree or
  contents, and cannot alter them without clients noticing (11.5 to 11.7).

### 11.10 The reload bundle

A browser tab keeps its master key across a reload without a second
Argon2id run, sealed under a random 32-byte secret `S` that the server
keeps for that session in memory only (FORMAT.md does not cover the
session itself). Locking wipes `S`, so no bundle opens again.

```
K_session = HKDF(vault_id, S, "kerosene/suite1/session", 32)
bundle    = suite (2) || vault_id (16) || nonce (24) || XAEAD(K_session, nonce, suite || vault_id || "session", M)
```

The bundle is 90 bytes. A tab keeps it in `sessionStorage`, which a
browser may write to disk to restore a session: it is ciphertext there,
and useless without `S`, which never leaves the server's memory except to
that session over TLS.

## 12. The web app's release manifest

A server that is attacked while running could change the JavaScript it
serves and catch the next password typed into it. Each release therefore
signs the SHA-256 of every file of the web app, and the Kerosene Verify
browser extension refuses an app that does not match (`extension/`,
`crates/kerosene-release`).

The server serves the manifest at `/kerosene-manifest.json`:

```
envelope = {"kerosene_manifest": 1, "body": base64(body),
            "ed25519": base64(sig_ed), "ml_dsa_65": base64(sig_ml)}
body     = {"version": "<release>", "files": {"/index.html": "<sha256 hex>", ...}}
message  = "kerosene web app manifest v1" || 0x00 || body
sig_ed   = Ed25519(release key, message)                  (RFC 8032)
sig_ml   = ML-DSA-65(release key, message, empty context) (FIPS 204, pure)
```

`files` lists every file of the app except the manifest, by the path it is
served at. A verifier MUST check both signatures against the release
public keys it was built with, and MUST refuse a manifest that lacks
either, or whose body does not parse. Forging a manifest then takes
breaking both Ed25519 and ML-DSA-65. A verifier SHOULD refuse a release
older (by version) than one it has already seen at the same origin.

With a verified manifest, a verifier refuses, before the browser uses it:

- a document whose bytes differ from `/index.html` (or from its own entry,
  if listed), unless it is a download (`Content-Disposition: attachment`);
- a script or stylesheet not listed, or whose bytes differ;
- any listed file whose bytes differ, whatever loads it.

Some fetches are out of a browser extension's sight: Chromium shows an
extension neither the requests a dedicated or shared worker makes itself
(beyond its main script) nor those a service worker makes. The app carries
the check on there: the scripts that load each WebAssembly module hold its
SHA-256 and refuse other bytes, and the service worker holds the SHA-256 of
every file pdf.js's worker loads (`/pdfjs/`). Those scripts are themselves
verified, so the chain starts at the manifest.

The release keys — Ed25519, ML-DSA-65, and ML-DSA-87 — come from 32-byte seeds
kept together in one keyfile (64 bytes for Ed25519 + ML-DSA-65, or 96 bytes
for `ed25519 || ml_dsa_65 || ml_dsa_87`) that never leaves the release machine. The public keys travel inside the extension as `keys.json`
(`{"ed25519": base64(32 bytes), "ml_dsa_65": base64(1952 bytes), "ml_dsa_87": base64(2592 bytes)}`,
where either `ml_dsa_65` or `ml_dsa_87` may be omitted once only the other
manifest version is accepted).

Manifest version 2 upgrades the post-quantum signature to ML-DSA-87 while
keeping the Ed25519 release key:

```
envelope = {"kerosene_manifest": 2, "body": base64(body),
            "ed25519": base64(sig_ed), "ml_dsa_87": base64(sig_ml87)}
message  = "kerosene web app manifest v2" || 0x00 || body
sig_ed   = Ed25519(release key, message)                  (RFC 8032)
sig_ml87 = ML-DSA-87(release key, message, empty context) (FIPS 204, pure)
```

A verifier MUST accept a version 1 manifest only if `ml_dsa_65` is configured
in `keys.json` and both Ed25519 and ML-DSA-65 verify, and MUST accept a version
2 manifest only if `ml_dsa_87` is configured in `keys.json` and both Ed25519
and ML-DSA-87 verify.

### 12.1 Release checksums (`SHA256SUMS.sig`)

Each release signs its `SHA256SUMS` file with all three release signing keys
(Ed25519, ML-DSA-65, and ML-DSA-87) in a detached JSON envelope shipped beside
it as `SHA256SUMS.sig`:

```
envelope = {"kerosene_checksums": 1,
            "ed25519": base64(sig_ed),
            "ml_dsa_65": base64(sig_ml65),
            "ml_dsa_87": base64(sig_ml87)}
message  = "kerosene release checksums v1" || 0x00 || sha256sums_bytes
sig_ed   = Ed25519(release key, message)                  (RFC 8032, 64 bytes)
sig_ml65 = ML-DSA-65(release key, message, empty context) (FIPS 204, pure, 3,309 bytes)
sig_ml87 = ML-DSA-87(release key, message, empty context) (FIPS 204, pure, 4,627 bytes)
```

`sha256sums_bytes` are the exact bytes of `SHA256SUMS`. A verifier MUST check
that `kerosene_checksums` is `1`, that all three signatures are present with
their expected byte lengths, and that all three verify over `message` against
the release public keys. Any missing field, unknown version, or failed
signature MUST be rejected.

The domain prefix `"kerosene release checksums v1\0"` separates release
checksum signatures from web app manifest v1 and v2 signatures. Test vectors
live in `crates/kerosene-release/tests/vectors/release-checksums.json`.

## 13. Post-quantum device keys

Enrolled devices use hybrid post-quantum identities, an encrypted device
keyfile, two vault header slot types (`0x04` and `0x05`), a sealed device
roster, and domain-separated hybrid signatures. Test vectors are in
`crates/kerosene-crypto/tests/vectors/suite1-pq.json`.

### 13.1 Algorithms and sizes

| Purpose | Algorithm | Public key | Seed | Output |
|---|---|---|---|---|
| Classical KEM | X25519 (RFC 7748) | 32 | 32 | 32 (ephemeral pk), 32 (shared secret) |
| Post-quantum KEM | ML-KEM-768 (FIPS 203) | 1184 | 64 (`d \|\| z`) | 1088 (ciphertext), 32 (shared secret) |
| Classical signature | Ed25519 (RFC 8032) | 32 | 32 | 64 |
| Post-quantum signature | ML-DSA-65 (FIPS 204, pure, empty context) | 1952 | 32 | 3309 |

### 13.2 Device identity and public key bundle

Each device has a random 16-byte `device_id` (not secret) and four keys:
`pk_x`, `pk_ml`, `pk_ed`, `pk_mldsa`. Its wire public bundle is **3,218
bytes**:

```
device_pub = suite (2, 0x0001) || device_id (16) || pk_x (32) || pk_ml (1184) || pk_ed (32) || pk_mldsa (1952)
```

Its human-verifiable fingerprint (32 bytes) is:

```
device_fp = SHA-256("kerosene/suite1/device-fp" || 0x00 || device_id || pk_x || pk_ml || pk_ed || pk_mldsa)
```

### 13.3 Encrypted device keyfile (`device.key`)

A device private key is never stored in clear on disk. Public keys sit in
the AAD-authenticated prefix so they can be shown without unlocking the
file; the 160-byte seed concatenation is sealed with XChaCha20-Poly1305.
Total length is **3,451 bytes**:

| Offset | Size | Field | Value |
|---|---|---|---|
| 0 | 4 | magic | ASCII `KRSD` (`4B 52 53 44`) |
| 4 | 1 | version | `0x01` |
| 5 | 2 | suite | `0x0001` |
| 7 | 16 | device_id | 16 bytes |
| 23 | 32 | pk_x | X25519 public key |
| 55 | 1184 | pk_ml | ML-KEM-768 encapsulation key |
| 1239 | 32 | pk_ed | Ed25519 public key |
| 1271 | 1952 | pk_mldsa | ML-DSA-65 public key |
| 3223 | 4 | m_cost | KiB (read bounds of 4.1; writers use ≥ 262144, `p_cost = 1`) |
| 3227 | 4 | t_cost | passes |
| 3231 | 4 | p_cost | lanes |
| 3235 | 16 | salt | random |
| 3251 | 24 | nonce | random |
| 3275 | 176 | sealed | `XAEAD(K_devfile, nonce, prefix[0..3251), seeds)` |

```
pwd       = UTF-8 bytes of the device passphrase after Unicode NFC (1 to 1024 bytes)
A         = Argon2id(pwd, salt, m_cost, t_cost, p_cost, 32)
K_devfile = HKDF(device_id, A, "kerosene/suite1/device-keyfile", 32)
seeds     = sk_x (32) || seed_ml (64) || seed_ed (32) || seed_mldsa (32)
```

On open, a reader MUST derive all four public keys from `seeds` and reject
the file if any derived public key differs from the prefix.

### 13.4 Device unlock keyslot (type 4)

Slot type `0x04` (suite 1), `body_len = 1196`:

| Offset | Size | Field |
|---|---|---|
| 0 | 16 | `device_id` |
| 16 | 32 | `eph_pk_x` (ephemeral X25519 public key) |
| 48 | 1088 | `ct_ml` (ML-KEM-768 ciphertext) |
| 1136 | 12 | `nonce` (random) |
| 1148 | 48 | `wrapped = AEAD(K_slot_dev, nonce, aad, M)` |

The slot follows section 4.1's `params || nonce || wrapped` layout:
`aad = header_prefix || 0x04 || 0x0001 || 1196 || device_id || eph_pk_x || ct_ml`.

Hybrid KEM key derivation:

```
ss_x       = X25519(sk_x, eph_pk_x)          (MUST reject all-zero output)
ss_ml      = ML-KEM-768.Decaps(sk_ml, ct_ml)
kem_hash   = SHA-256("kerosene/suite1/kem-x25519-mlkem768" || 0x00
                     || eph_pk_x || dev_pk_x || ct_ml || dev_pk_ml)
K_slot_dev = HKDF(vault_id, ss_ml || ss_x,
                  "kerosene/suite1/slot/device" || device_id || kem_hash, 32)
```

A reader MUST reject a suite-1 type-4 slot whose `body_len` is not 1196
and a header containing two type-4 slots with the same `device_id`.

### 13.5 Device roster digest slot (type 5) and sealed roster

Slot type `0x05` (suite 1), `body_len = 40`. Wraps no key (like type 3):

| Offset | Size | Field |
|---|---|---|
| 0 | 8 | `roster_version` (u64 big-endian, ≥ 1, strictly monotonic) |
| 8 | 32 | `roster_hash = SHA-256(sealed_roster)` |

A reader MUST reject a suite-1 type-5 slot whose `body_len` is not 40 or
whose `roster_version` is 0, and a header containing more than one type-5
slot.

The **sealed device roster** is stored beside the vault header and sealed
under `K_meta`:

```
sealed_roster = suite (2) || nonce (24) || XAEAD(K_meta, nonce, suite || vault_id || "roster", body)
```

`body` is padded with zero bytes to the next multiple of 256 bytes (at
most 65,536 bytes). A reader MUST reject a body whose length is not a
multiple of 256 or whose trailing bytes are not all zero.

Inside `body`:

- `version`: `0x01` (1 byte)
- `roster_version`: `u64` big-endian (8 bytes, ≥ 1, MUST equal slot 5's `roster_version`)
- `count`: `u8` (0 to 16 entries, sorted strictly ascending by `device_id`)
- For each entry:
  - `device_id` (16 bytes)
  - `role` (1 byte: `1` client, `2` sync, `3` uploader)
  - `flags` (1 byte: bit 0 = `can_unlock`; all other bits MUST be 0; for `role = 3` uploader, `can_unlock` MUST be 0 and the device MUST NOT have a type-4 unlock keyslot)
  - `created` (`i64` big-endian, Unix milliseconds)
  - `name_len` (1 byte, `1..=64`)
  - `name` (`name_len` bytes: valid UTF-8, NFC normalized, no NUL or ASCII control characters)
  - `pk_x` (32), `pk_ml` (1184), `pk_ed` (32), `pk_mldsa` (1952)

Clients remember the highest `roster_version` seen for each `vault_id`
and refuse any vault header carrying a lower `roster_version`, preventing
a server from rolling back a device revocation.

### 13.6 Hybrid signatures

A hybrid signature is **3,373 bytes**: `sig_ed (64) || sig_mldsa (3309)`.
Both algorithms sign the same domain-separated message:

- Device unlock challenge:
  `"kerosene/suite1/device-auth" || 0x00 || vault_id (16) || device_id (16) || challenge (32)`
- Sync manifest:
  `"kerosene/suite1/sync-manifest" || 0x00 || vault_id (16) || device_id (16) || body`
- Panic:
  `"kerosene/suite1/panic" || 0x00 || vault_id (16) || device_id (16) || challenge (32) || action (1) || target_device (16)`
- Drop upload session challenge:
  `"kerosene/suite1/drop-auth" || 0x00 || vault_id (16) || device_id (16) || challenge (32)`
- Drop upload item body:
  `"kerosene/suite1/drop-upload" || 0x00 || vault_id (16) || device_id (16) || SHA-256(body)`

A verifier MUST verify both signatures and reject if either fails.

**Panic.** Any enrolled unlock-capable device can lock a server, even a
locked one, with `POST /api/panic/challenge {device_id}` (a single-use
32-byte challenge, valid 60 seconds, kept apart from unlock challenges)
and then `POST /api/panic {device_id, challenge, action, target,
signature}`. `action = 1` locks; `target_device` MUST be all zeros.
`action = 2` locks and blocks `target_device`, which MUST be non-zero,
differ from `device_id`, and name a device with a type-4 slot. Any other
action, or a mismatched pairing, MUST be rejected before the signature is
checked. The server then ends every session, wipes `K_server` and writes a
kind-3 drop item (section 16.3). Refused attempts count as failed unlocks.

A locked server cannot change the roster, so a block is kept in
`devices.blocked` beside `vault.header` (outside the MAC; a server attacker
can delete it, but that attacker controls the server anyway):

```
"KRDB" || 0x01 || count (1, at most 32) || device_id (16) * count, sorted
```

A blocked device gets no unlock or panic challenge; the password, the
recovery phrase and other devices still unlock. A roster write that removes
the device's unlock slot clears its entry, and so does a key holder's
explicit keep (`POST /api/devices/unblock`). A reader MUST treat a damaged
file as an error, never as an empty list.

## 14. Optional hardware second factor (WebAuthn PRF / FIDO2 `hmac-secret`)

Kerosene supports mixing a 32-byte hardware-derived secret `H` (WebAuthn `prf`
extension in the browser, or FIDO2 `hmac-secret` on the CLI) into the password
keyslot so that both the vault password and the physical authenticator are
required for password unlock. The recovery slot (type `0x02`) and enrolled PQ
device slots (type `0x04`) remain completely independent so losing the hardware
authenticator never locks you out of the vault. Test vectors are in
`crates/kerosene-crypto/tests/vectors/suite1-hw2fa.json`.

### 14.1 Hardware second-factor slot (type 6)

Slot type `0x06` (suite 1), variable length (`37..=1313` bytes). Wraps no key
and carries only the public parameters needed before unlock so the client can
invoke WebAuthn PRF / FIDO2 `hmac-secret`:

| Offset | Size | Field | Value |
|---|---|---|---|
| 0 | 1 | `version` | `0x01` |
| 1 | 32 | `prf_salt` | random 32-byte evaluation salt |
| 33 | 2 | `cred_id_len` | `u16` big-endian (`1..=1024`) |
| 35 | `cred_id_len` | `cred_id` | WebAuthn / FIDO2 credential ID |
| `35 + cred_id_len` | 1 | `rp_id_len` | `u8` (`0..=253`; `0` means current origin hostname) |
| `36 + cred_id_len` | `rp_id_len` | `rp_id` | UTF-8 Relying Party ID |

A reader MUST reject a suite-1 type-6 slot with an unknown `version`,
`cred_id_len == 0` or `> 1024`, `rp_id_len > 253`, invalid UTF-8 in `rp_id`,
trailing bytes, or a header containing more than one type-6 slot. Because slot
type 6 sits inside `vault.header`, `header_mac` authenticates it.

### 14.2 Key mixing

When slot type 6 is present, the client evaluates the authenticator with
`(cred_id, prf_salt)` to obtain the 32-byte hardware secret `H`, runs Argon2id
over the password as in section 4.1, and mixes `A` and `H` before deriving the
password slot key and verifier key:

```
A         = Argon2id(password, salt, m_cost, t_cost, p_cost, 32)
K_mix     = HKDF(vault_id, A || H, "kerosene/suite1/hw2fa-mix", 32)
K_slot_pw = HKDF(vault_id, K_mix, "kerosene/suite1/slot/password", 32)
K_auth_pw = HKDF(vault_id, K_mix, "kerosene/suite1/slot/password-auth", 32)
```

Slot type 1 (`SLOT_PASSWORD`) wraps `M` under `K_slot_pw`, and slot type 3
(`SLOT_VERIFIER`, target `password`) holds `SHA-256(K_auth_pw)`, unchanged in
format. An online attacker with the password alone cannot produce `K_auth_pw`
to pass `POST /api/unlock/proof`, and an offline attacker with `vault.header`
faces both Argon2id and the 256-bit hardware secret `H`.

Replacing the password via `change_password` without a hardware factor (for
example after recovering with the 24-word recovery phrase) removes slot type 6
and restores password-only unlock.

## 15. Albums and favorites

Albums group photos and videos in the Photos root without copying them; a
favorite is a mark on a file. Both are sealed records under `K_meta` like every
other node (section 11.5), so the server learns neither album names nor which
photos are in which album: it sees only records of the usual padded size.

**Album** (kind 3): `name` (field 3, same rules as a file name), `created`,
`modified`, and optionally `cover` (field 25). It has no `parent`, no
`role`, no trash fields and no file fields. Album names are unique among
albums (byte for byte after NFC); clients enforce this, the server cannot.

**Album item** (kind 4): `parent` (field 2) is the album's node ID and
`target` (field 24) the node ID of one photo or video; `created`,
`modified`. It has no `name`, no `role`, no trash fields and no file
fields. One item per photo per album; a reader that finds two items with
the same album and target shows the photo once.

**Name tags.** Albums and album items always use the unnamed form of
section 11.6 (`HMAC(K_name, 0x02 || node_id)`), so they never collide with
a file's name and look like any trashed node to the server.

**Favorite** (field 32, files only): when the file was marked, Unix
milliseconds; absent when not a favorite.

**Rules a client keeps.**

- An album shows the items whose target is a live file directly in the
  Photos root. Items of a trashed photo stay, hidden, and show again when
  it is restored.
- Deleting a photo for good deletes its album items in the same write; so
  does moving it out of the Photos root.
- Deleting an album deletes the album and all its items in one write; the
  photos stay where they are. Albums are not trashed.
- A `cover` that is not (or no longer) a photo in the album is ignored;
  the album shows its newest photo instead.
- An item whose album does not exist, or whose target is not a file, is a
  rule problem (`kerosene verify`).

### 15.4 File versions and the settings record

When a file's content is replaced, the previous blob is kept as a **version**
instead of deleted. Blobs never change, so a version costs its ciphertext plus
one sealed record. Retention runs on clients, since only they can read the
dates.

**Version** (record kind 5): `created` (5) is when the content was replaced,
`modified` (6) the old content's modification time, and

| Key | Field | Type | Rule |
|---|---|---|---|
| 28 | `version_of` | bytes (16) | The file's node ID. Required |
| 4 | `size` | uint | Exact plaintext size. Required |
| 9 | `blob` | bytes (16) | The old blob. Required |
| 23 | `mime` | text | Optional |

No other field: no `role`, `parent`, `name`, `trashed`, thumbnails or media
fields (old thumbnails are deleted to save space). A version uses the
unnamed name tag. The server row carries the blob with its wrapped key, as
for a file.

**Settings** (record kind 7), a singleton: `created`, `modified`, and

| Key | Field | Type | Rule |
|---|---|---|---|
| 29 | `keep_versions` | uint | Default 10 when absent |
| 30 | `keep_days` | uint | Default 30 when absent |

Unnamed name tag, no other fields. Two settings records are a rule problem;
readers use the one with the lowest node ID. Key 31 stays reserved.

**Rules a client keeps.**

- Replacing a file's content creates the version in the same write: the
  file's record gets the new blob, size and `modified`; its thumbnails are
  cleared; a new kind-5 node takes the old blob.
- Restoring a version is one write: the current content becomes a new
  version, the file takes the version's blob, size, `modified` and `mime`,
  and the restored version node is deleted. A restore can therefore be
  undone.
- **Retention.** A version is kept while it is among the newest
  `keep_versions` of its file (by `created`) or younger than `keep_days`,
  whichever keeps more. Clients prune in the write that adds a version, when
  the settings change, and once a day after unlock.
- Versions follow their file: hidden while it is in the trash, shown again
  when it is restored, and deleted with it when it is purged.
- Listings, search, Photos, albums, ZIP downloads, `kerosene mount` and
  `kerosene export` never show a version (export writes them only with
  `--versions`, as `name (version YYYY-MM-DD HH.MM.SS).ext`, UTC).
- A version whose `version_of` is not a file is a rule problem.

**Server rule.** Within one write, a blob given up by a node (one deleted, or
one whose blob changes) may be taken by another node of the same write; a
node may otherwise take only a newly uploaded blob. Blobs given up and not
taken are deleted when the write commits. The server sees only blob IDs, so
it checks this without reading a record.

Test vectors are in `crates/kerosene-crypto/tests/vectors/suite1-e2ee.json`.

## 16. Drop box and device log

The drop box lets a party without the master key (the locked server or an
enrolled uploader device) leave hybrid post-quantum sealed items that only a
key holder can open. The device log is a sealed activity history stored as
records under `K_meta` and covered by the state digest (section 11.7).

### 16.1 Drop keypair

For a 32-bit big-endian `epoch` starting at 1 (`epoch = 0` MUST be rejected):

```
seed    = HKDF-SHA-256(salt = vault_id, ikm = M,
                       info = "kerosene/suite1/drop" || epoch_be4, L = 96)
sk_x    = seed[0..32]
seed_ml = seed[32..96]   (FIPS 203 d || z)
```

`pk_x` (32 bytes) is the RFC 7748 X25519 public key of `sk_x`; `pk_ml`
(1,184 bytes) is the FIPS 203 ML-KEM-768 encapsulation key from `seed_ml`.
Nothing secret is stored on disk or in the header: any key holder re-derives
the keypair from `M` and `epoch`.

### 16.2 Header slot type 7 (drop public key)

Slot type `0x07` (`suite = 0x0001`), `body_len = 1220`:

```
epoch (4, big-endian) || pk_x (32) || pk_ml (1184)
```

A header carries at most one type-7 slot, MAC-covered like every other slot.
A reader MUST reject `body_len != 1220`, `epoch == 0`, or duplicate type-7
slots. Every unlocking client MUST re-derive `(pk_x, pk_ml)` for `epoch` from
`M` and refuse the header (`HeaderTampered`) if either key differs.
A new vault's header carries slot 7 at `epoch = 1`.

### 16.3 Drop items

Each drop item is stored as a separate ciphertext file under `drop/<id>`
(16-byte random hex ID), written atomically:

```
header  = version (1, = 0x01) || kind (1) || epoch (4, big-endian)
item    = header || eph_pk_x (32) || ct_ml (1088) || nonce (24)
          || XChaCha20-Poly1305(K_item, nonce, aad, padded_body)
```

`K_item` reuses the hybrid IND-CCA2 combiner of section 13.4 with a new HKDF
label:

```
kem_hash = SHA-256("kerosene/suite1/kem-x25519-mlkem768\0"
                   || eph_pk_x || pk_x || ct_ml || pk_ml)
K_item   = HKDF-SHA-256(salt = vault_id, ikm = ss_ml || ss_x,
                        info = "kerosene/suite1/drop-item" || kem_hash, L = 32)
```

`aad = vault_id (16) || header (6)`. `padded_body` is `payload_len (4,
big-endian) || payload || 0x00*` padded to the smallest multiple of 256 bytes
(minimum 256, maximum 65,536). A reader MUST reject non-zero padding or excess
padding.

Item kinds:

- `1`: server activity event batch (1 to 100 concatenated 33-byte log entries).
- `2`: locked background file upload (section 16.5).
- `3`: panic event: 1 to 100 log entries in the kind-1 layout
  (event `15` with the signing device and the action, then event `16` with
  the blocked device for action 2). Clients ingest it like kind 1.

### 16.4 Device activity log pages (record kind 6)

Log pages are sealed records under `K_meta` (section 11.5) with `kind = 6`,
`created`, `modified`, and two fields:

| Key | Field | Type | Rule |
|---|---|---|---|
| 26 | `log_first` | uint | Sequence number of the first entry on this page (starts at 0). Required |
| 27 | `log_entries` | bytes | 1 to 100 concatenated 33-byte entries (33 to 3,300 bytes). Required |

Log pages have no `role`, `parent`, `name`, `trashed` or file/album fields,
and use the unnamed name tag (`HMAC(K_name, 0x02 || node_id)`). Keys 28 to 30
are versions and settings (section 15.4); key 31 stays reserved.

Each 33-byte entry is big-endian:

```
time (8, signed Unix ms) || event (1) || device_id (16, zeros if none) || detail (8, uint)
```

Event codes: `1` unlock by password, `2` unlock by recovery phrase, `3` unlock
by device, `4` unlock by password + hardware 2FA, `5` failed unlock attempts
(`detail = count`), `6` lock (`detail`: `1` manual, `2` auto, `3` sleep,
`4` panic), `7` password changed, `8` recovery phrase rotated, `9` device
enrolled, `10` device revoked, `11` hardware 2FA enabled, `12` hardware 2FA
disabled, `13` server started, `14` drop-box overflow (`detail = dropped`),
`15` panic (`device_id` = signing device, zeros for a live session or a
local `SIGUSR1`; `detail` = panic action, `0` for those), `16` device
blocked by a panic, `17` blocked device kept (block lifted without a
revoke), `18` backup snapshot taken (`detail = state_counter`), `19` backup
manifest signed (`detail = state_counter`), `20` scheduled backup failed
(`detail = 0`), `21` locked drop upload rejected (`device_id` = claimed uploader
or zeros; `detail`: `1` malformed/unauthenticated item, `2` unknown/revoked/non-uploader
device, `3` invalid signature, `4` missing or invalid drop blob/header/Padmé length),
`22` locked drop uploads ingested (`device_id` = uploader device ID; `detail` =
count of items ingested).

Clients keep at most the newest 50 log pages (~5,000 events) and prune older
pages in the same write that appends new entries.

### 16.5 Locked background file uploads (kind 2)

A device enrolled with `role = 3` (`uploader`, `can_unlock = 0`, section 13.5)
can upload new photos and videos while the vault is locked everywhere without
holding any key that reads, lists or deletes vault data.

**Locked drop session.** The uploader proves its hybrid signing key over a
fresh 32-byte server challenge (`POST /api/drop/challenge` → `POST /api/drop/session`)
under the `"kerosene/suite1/drop-auth"` domain (section 13.6). The server checks
that the device is an unblocked `role = 3` uploader in `devices.auth` (and that
drop uploads are not paused by a panic lock-all) and returns a one-hour drop
token accepted ONLY by `POST/GET/PATCH/DELETE /api/drop/uploads*` and
`POST /api/drop`.

The uploader encrypts each file (and optional WebP thumbnail) as an ordinary
padded STREAM blob (section 11.8) under a fresh random 32-byte file key, uploads
the ciphertext into `drop/blobs/` (subject to a server quota, default 10 GiB,
and a per-device rate limit), and then seals a kind-2 drop item under the
pinned slot-7 drop public key.

**Kind-2 payload.** Inside the drop item's unpadded payload (section 16.3):

```
payload = body (deterministic CBOR map) || sig_ed (64) || sig_mldsa (3309)
```

`body` uses the strict deterministic CBOR map rules of section 11.5 (definite
length, 1 to 64 entries, strictly ascending unsigned integer keys, shortest
integers, no trailing bytes before the 3,373-byte signature):

| Key | Field | Type | Rule |
|---|---|---|---|
| `0` | `version` | uint | `1` (reject any other value). Required |
| `1` | `device_id` | bytes 16 | Uploader device ID. Required |
| `2` | `blob` | bytes 16 | Main padded STREAM blob ID. Required |
| `3` | `name` | text | NFC, 1 to 255 bytes, no `/` or NUL, not `.` or `..`. Required |
| `4` | `size` | uint | Exact plaintext size in bytes. Required |
| `6` | `modified` | int | File modification time, Unix milliseconds. Required |
| `9` | `file_key` | bytes 32 | Random 32-byte file key of the main blob. Required |
| `10` | `thumb` | bytes 16 | Thumbnail blob ID. With `11` and `12` only |
| `11` | `thumb_size` | uint | Thumbnail exact plaintext size. With `10` and `12` only |
| `12` | `thumb_key` | bytes 32 | Thumbnail 32-byte file key. With `10` and `11` only |
| `14` | `media` | uint | `1` photo, `2` video. Required |
| `15` | `taken` | int | Capture time, Unix milliseconds. Optional |
| `16` | `width` | uint | Pixels. Optional |
| `17` | `height` | uint | Pixels. Optional |
| `18` | `duration` | uint | Milliseconds. Optional |
| `19` | `camera` | text | 1 to 255 bytes. Optional |
| `20` | `lat` | int | Latitude in `10^-7` deg (`-900000000..=900000000`). With `21` only |
| `21` | `lon` | int | Longitude in `10^-7` deg (`-1800000000..=1800000000`). With `20` only |
| `22` | `thumbhash` | bytes | 1 to 64 bytes. Optional |
| `23` | `mime` | text | 1 to 255 bytes. Optional |

The trailing 3,373-byte hybrid signature covers:

```
message = "kerosene/suite1/drop-upload" || 0x00 || vault_id (16) || device_id (16) || SHA-256(body)
```

**Ingest.** On the next unlock, any client opens each kind-2 item under `K_drop`,
verifies that `device_id` is a current, non-revoked `role = 3` uploader in the
verified device roster and that both signature halves pass, checks each blob's
28-byte STREAM header against its blob ID and exact Padmé length, wraps the
file key(s) under `K_wrap`, adds the file to the Photos root (renaming on a
name clash) while the server atomically moves each blob from `drop/blobs/` into
`blobs/`, and deletes the drop item. Any bad, forged or revoked item is logged
in Activity (event `21`) and deleted without being ingested.

Test vectors live in `crates/kerosene-crypto/tests/vectors/suite1-drop.json`.

## 17. Signed online backups

Backups are taken while the server runs, stored in incremental generations,
hybrid-signed by a key holder, and checked against rollback on verify and
restore. Each backup generation is a complete vault snapshot. Test vectors live
in `crates/kerosene-crypto/tests/vectors/suite1-backup.json`.

### 17.1 Vault signing keypair

For a 32-bit big-endian `epoch` starting at 1 (`epoch = 0` MUST be rejected):

```
seed       = HKDF-SHA-256(salt = vault_id, ikm = M,
                          info = "kerosene/suite1/vault-sign" || epoch_be4, L = 64)
seed_ed    = seed[0..32]    (RFC 8032 Ed25519 seed)
seed_mldsa = seed[32..64]   (FIPS 204 ML-DSA-65 seed)
```

`pk_ed` (32 bytes) is the Ed25519 public key of `seed_ed`; `pk_mldsa`
(1,952 bytes) is the FIPS 204 ML-DSA-65 public key of `seed_mldsa`. Nothing
secret is stored on disk or in the header: any key holder re-derives the
keypair from `M` and `epoch`.

### 17.2 Header slot type 8 (vault signing public key)

Slot type `0x08` (`suite = 0x0001`), `body_len = 1988`:

```
epoch (4, big-endian) || pk_ed (32) || pk_mldsa (1952)
```

A header carries at most one type-8 slot, MAC-covered like every other slot.
A reader MUST reject `body_len != 1988`, `epoch == 0`, or duplicate type-8
slots. Every unlocking client MUST re-derive `(pk_ed, pk_mldsa)` for `epoch`
from `M` and refuse the header (`HeaderTampered`) if either key differs.
A new vault's header carries slot 8 at `epoch = 1`.

With `slot_count` allowing up to 32 slots (section 4), a header can hold all 8
non-device slots (types 1, 2, 3×2, 5, 6, 7, 8) alongside all 16 device unlock
slots (type 4): 24 slots and at most 24,092 bytes, well within the 64 KiB
header size limit.

### 17.3 Backup manifest body (`manifest`)

Fixed **177 bytes**, big-endian:

| Offset | Size | Field | Value |
|---|---|---|---|
| 0 | 1 | `version` | `0x01` (reject any other value) |
| 1 | 16 | `vault_id` | 16-byte vault ID |
| 17 | 8 | `created` | Signed Unix milliseconds |
| 25 | 8 | `state_counter` | `u64`, `>= 1` |
| 33 | 32 | `state_digest` | 32-byte XOR state digest at `state_counter` (11.7) |
| 65 | 8 | `roster_version` | `u64` from slot 5 (`0` when no roster exists) |
| 73 | 32 | `header_sha256` | `SHA-256(vault.header)` of this generation |
| 105 | 32 | `index_sha256` | `SHA-256(index.db)` of this generation |
| 137 | 8 | `blob_count` | Number of unique blobs referenced by this generation |
| 145 | 32 | `blobs_sha256` | `SHA-256` over sorted `(blob_id (16) \|\| file_length (8, u64 be))` |

The blob list contains every blob referenced by any node or derivative in
the generation's index, sorted strictly ascending by `blob_id` (16 unsigned
bytes) with no duplicates. For an empty blob list (`blob_count = 0`),
`blobs_sha256` is `SHA-256("")`.

An unsigned (pending) snapshot written by the server holds all-zero bytes in
`state_digest` and has no `manifest.sig`. Before signing, a key holder checks
that `state_counter`, `state_digest`, `blob_count` and `blobs_sha256` match
records verified under `K_meta` and `K_state`, fills in `state_digest`, and
signs the finalized 177-byte body.

### 17.4 Backup manifest signature (`manifest.sig`)

A 3,373-byte hybrid signature (`sig_ed (64) || sig_mldsa (3309)`, section
13.6) under the vault signing key over the domain-separated message:

```
message = "kerosene/suite1/backup-manifest" || 0x00 || vault_id (16) || body (177)
```

A verifier MUST verify both Ed25519 and ML-DSA-65 (pure, empty context)
against the vault signing public key and MUST reject if either fails. The
domain `"kerosene/suite1/backup-manifest"` is distinct from
`"kerosene/suite1/sync-manifest"` (reserved for sync).

### 17.5 Backup directory layout

```
DEST/
  blobs/<h[0..2]>/<h[2..4]>/<h>
  snapshots/
    <counter>/
      vault.header
      index.db
      vault.roster          (when devices are enrolled)
      devices.auth          (when devices are enrolled)
      manifest              (177 bytes)
      manifest.sig          (3,373 bytes; present once signed)
```

Blobs are shared across all kept generations (default: 7). Pruning deletes
only generations beyond the keep limit and blobs no remaining generation
references. Each generation's `manifest` and `manifest.sig` are written
atomically. On restore (`snapshots/<counter>`), clients refuse a
`state_counter` lower than the highest seen for `vault_id` unless explicitly
overridden.



