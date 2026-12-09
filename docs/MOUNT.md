# Local RAM-only FUSE Mount (`kerosene mount`)

`kerosene mount` exposes your encrypted Kerosene vault as a normal local Linux
directory (`Files/` and `Photos/`) so desktop applications — MPV, LibreOffice,
Evince, GIMP, VS Code, Nautilus — can browse, stream, and edit files directly
without ever downloading decrypted copies to your SSD.

## Usage

### Mount a running LAN server (daily use)

```sh
kerosene mount ~/Kerosene --url https://192.168.1.20:8443 --ca ca.crt
```

Or unlock with an enrolled post-quantum device key (`--device-key`):

```sh
kerosene --device-key ~/.config/kerosene/device.key \
  mount ~/Kerosene --url https://192.168.1.20:8443 --ca ca.crt
```

### Mount a local vault directly (server stopped)

```sh
kerosene --data ~/kerosene-data mount ~/Kerosene
```

### Options

| Flag | Default | Meaning |
| --- | --- | --- |
| `--read-only` | off | Mount strictly read-only (`EROFS` on writes, renames, or deletes) |
| `--idle-lock <MIN>` | `15` | Automatically unmount and wipe keys after `<MIN>` idle minutes (`0` disables) |
| `--allow-kernel-cache` | off | Allow Linux kernel page caching (disables `FOPEN_DIRECT_IO`) |

Press `Ctrl-C` (or send `SIGTERM`) to unmount cleanly and wipe all keys and
buffers from memory.

## Security model

- **No plaintext on disk**: STREAM chunks are decrypted on demand into locked,
  wipe-on-drop memory (`SecretBuf`). Open write buffers live strictly in RAM
  (capped at 256 MiB per file; use `kerosene import` for multi-GB bulk imports)
  and are zeroized immediately on close/drop.
- **No kernel page-cache retention by default**: `FOPEN_DIRECT_IO` prevents the
  Linux kernel from holding decrypted file pages in page cache after reads.
- **User-private mount**: mounted without `allow_other`, with `0700` directories,
  `0600` files, `nodev`, and `nosuid` (works out of the box with no
  `/etc/fuse.conf` edits).
- **Safe deletes**: `unlink` and `rmdir` move items to Kerosene Trash rather
  than permanently purging blobs.
- **Zero C FUSE library dependency**: uses Linux `/dev/fuse` and `fusermount3`
  directly via pure-Rust `fuser`.
