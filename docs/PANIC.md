# Panic lock

Any enrolled device can lock the server right away — even if the vault is
already locked — and optionally block a lost or stolen device until you get a
chance to revoke it. The signed message layout is in [FORMAT.md](FORMAT.md)
section 13.6.

## How to trigger a panic

| Where | How | What it needs |
|---|---|---|
| Web app | Settings → **Lock everything now** | An unlocked tab |
| Android | **Panic: lock the server** on the unlock screen, Settings → **Panic**, or the **Kerosene panic** Quick Settings tile | This phone enrolled as a device, plus your fingerprint |
| Another computer | `kerosene panic --url https://HOST:8443 --ca ca.crt --device-key device.key [--block DEVICE_ID]` | An enrolled device keyfile and its passphrase |
| The server itself | `sudo kerosene --data /var/lib/kerosene panic --local`, or `sudo systemctl kill -s SIGUSR1 kerosene` | Permission to signal the server process |

Every panic terminates all active sessions across every device, wipes the
server's index key (`K_server`) from memory, and closes the index. The next
visit asks for the vault password or an enrolled device again.

The Android app and CLI sign a fresh server challenge with the device's hybrid
Ed25519 + ML-DSA-65 key under its own domain (`kerosene/suite1/panic`), so a
panic signature can never be replayed as an unlock or vice versa. The web app's
button does not need a separate signature because an active session is already
authorized to lock the server.

## Blocking a lost device

Choose **Lock and block** on Android, or pass `--block DEVICE_ID` on the CLI
(you can list IDs with `kerosene device list --url ...`). The server records
that device ID in `devices.blocked` next to `vault.header` and refuses all
unlock and panic requests from it. Your password, recovery phrase, and other
enrolled devices keep working normally.

Because a locked server cannot touch the encrypted device roster, the block is
a temporary stopgap. The next time you unlock, you decide what to do:

- **Revoke** (web banner, Android banner, or `kerosene device revoke ID --url ...`):
  permanently removes the device's unlock slot (requires your vault password)
  and clears the block.
- **Keep** (banner, or `kerosene device keep ID --url ...`): lifts the block if
  you found the device again.

Someone with root access to the server could delete `devices.blocked`, though
anyone who controls the server already has bigger leverage; revoking the
device on your next unlock is the permanent fix.

## What shows up in the activity log

Each panic drops a sealed kind-3 item into the drop box, which the next unlock
reads into your activity log: *Panic lock from device (Phone)*, *Device blocked
by panic (Lost laptop)*, *Vault locked (panic)*, and later *Blocked device
kept* or *Device revoked*. Rejected panic attempts are logged as failed unlock
attempts.
