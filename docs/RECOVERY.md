# Recovery phrase & rotation

When you create a vault (`kerosene init`), Kerosene generates a random 256-bit
recovery key and prints it once as a 24-word BIP-39 phrase. It opens the
recovery keyslot independently of your vault password and any hardware 2FA
security key (`docs/FORMAT.md` sections 5.3, 11.3 and 14).

## When to rotate your recovery phrase

Rotate the recovery phrase right away if:

- someone else may have seen the written card or screen;
- you accidentally saved a copy somewhere unsafe (a photo, cloud note, chat,
  clipboard manager, or unencrypted file);
- you typed it on a machine you no longer trust;
- you recovered access after losing a device or changing who has physical
  access to your home.

Rotating replaces only the recovery keyslot and its type-3 unlock verifier in
`vault.header` and recomputes the header MAC. No file is re-encrypted, and your
vault password, hardware 2FA key, and enrolled post-quantum devices keep
working.

**The old recovery phrase stops working immediately** as soon as the new header
is saved. Destroy the old written copy only after confirming the new 24 words.

## How to rotate

- **Web app**: open **Settings → New recovery phrase**, enter your current
  password (and touch your hardware security key if Hardware 2FA is active),
  write down all 24 words in order (there is intentionally no copy button), and
  confirm the three requested words.
- **Android app**: open **Settings → New recovery phrase**, enter your current
  password, write down all 24 words (the dialog enforces `FLAG_SECURE` to block
  screenshots and screen recording), and confirm three words.
- **CLI (running server)**:
  ```sh
  kerosene recovery rotate --url https://192.168.1.20:8443 --ca ~/kerosene-data/tls/ca.crt
  ```
- **CLI (offline, server stopped)**:
  ```sh
  kerosene --data ~/kerosene-data recovery rotate
  # or with an enrolled post-quantum device key:
  kerosene --data ~/kerosene-data --device ~/device.key recovery rotate
  ```
  For scripted tests, `--password-fd <FD>` skips the interactive 3-word check.

## Concurrency safety

Online header updates (`PUT /api/header`) include `base = SHA-256` of the
header the client started from (`docs/FORMAT.md` section 11.3). If another device is
enrolled or revoked while you are rotating the recovery phrase, the server
returns `409 Conflict` and the client automatically reloads the latest header,
re-applies the rotation, and retries once — preserving all enrolled devices.
