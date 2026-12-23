#!/usr/bin/env bash
# Runs dist/install.sh for real as a systemd service on a throwaway machine
# (CI runner or VM with systemd and passwordless sudo):
#   1. --browser-setup: server starts in setup mode, setup-code file is 0600,
#      /run/kerosene/listen.env populated, kerosene-listen-check.timer active
#   2. --uninstall --purge: wrong confirmation aborts, right one removes all
#      (service, timer, listen-check unit, binary, data, user)
#   3. --no-init, scripted `kerosene init`, then install starts the service
#      (with --configure-avahi if avahi-daemon is active, verifying backup)
#   4. /api/status, kerosene doctor, timer no-op check, --upgrade, survives restart
#   5. --uninstall keeps the vault and restores avahi-daemon.conf, --purge removes it
# CI runs it on real ARM64 hardware; it works on any architecture.
# It installs into /usr/local/bin and /var/lib/kerosene: never run it on a
# machine you care about.
#
# Usage: tools/install_systemd_test.sh BIN
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN="$(readlink -f "$1")"
INSTALL=("$ROOT/dist/install.sh" --binary "$BIN")
DATA=/var/lib/kerosene
OUT="$(mktemp -d)"
# sudo: the ownership steps leave root-only folders in here.
trap 'sudo rm -rf "$OUT"' EXIT

[[ -x "$BIN" ]] || { echo "error: not executable: $BIN" >&2; exit 1; }
if [[ -e "$DATA" || -e /usr/local/bin/kerosene ]]; then
  echo "error: Kerosene is already installed here; refusing to touch it" >&2
  exit 1
fi

listen_addr() {
  local addr
  addr="$(systemctl show -p ExecStart --value kerosene | grep -oE -- '--listen [^ ;]+' | head -1 | cut -d' ' -f2 || true)"
  if [[ -z "$addr" && -r /run/kerosene/listen.env ]]; then
    addr="$(sed -n 's/^KEROSENE_LISTEN=//p' /run/kerosene/listen.env | tr ',' '\n' | grep -v '^127\.0\.0\.1:' | head -1 || true)"
  fi
  if [[ -z "$addr" ]]; then
    addr="127.0.0.1:8443"
  fi
  printf '%s\n' "$addr"
}

status() {
  curl -sk --max-time 10 "https://$(listen_addr)/api/status"
}

purge() {
  echo "$DATA" | sudo "$ROOT/dist/install.sh" --uninstall --purge > "$OUT/purge.log"
  sudo test ! -e "$DATA"
  if id kerosene >/dev/null 2>&1; then echo "FAIL: kerosene user kept after --purge"; exit 1; fi
  test ! -e /usr/local/bin/kerosene
  test ! -e /etc/systemd/system/kerosene-listen-check.service
  test ! -e /etc/systemd/system/kerosene-listen-check.timer
  sudo test -f /etc/kerosene/tls/ca.crt
  # The kerosene group is gone, so no group may keep access to the kept key.
  [[ "$(sudo stat -c '%U:%G %a' /etc/kerosene/tls)" == "root:root 700" ]]
  [[ "$(sudo stat -c '%U:%G %a' /etc/kerosene/tls/server.key)" == "root:root 600" ]]
  grep -qF "sudo rm -rf /etc/kerosene/tls" "$OUT/purge.log"
}

AVAHI_FLAG=(--no-configure-avahi)
CHECK_AVAHI_RESTORE=0
AVAHI_ORIG_HASH=""
if systemctl is-active --quiet avahi-daemon.service 2>/dev/null && [[ -f /etc/avahi/avahi-daemon.conf ]]; then
  AVAHI_ORIG_HASH="$(sha256sum /etc/avahi/avahi-daemon.conf | awk '{print $1}')"
  AVAHI_FLAG=(--configure-avahi)
  CHECK_AVAHI_RESTORE=1
fi

echo "== install --browser-setup"
# The output holds the setup code: keep it out of the log.
sudo "${INSTALL[@]}" --browser-setup --no-configure-avahi > "$OUT/setup.log" 2>&1 || { grep -v 'code=' "$OUT/setup.log" | tail -30; exit 1; }
systemctl is-active kerosene
systemctl is-active kerosene-listen-check.timer
test -r /run/kerosene/listen.env
[[ "$(stat -c %a /run/kerosene/listen.env)" == 644 ]]
grep -q '^KEROSENE_LISTEN=127\.0\.0\.1:8443' /run/kerosene/listen.env
status | grep -q '"setup":true'
[[ "$(sudo stat -c %a "$DATA/setup-code")" == 600 ]]
code="$(grep -oE 'code=[A-Z2-7-]+' "$OUT/setup.log" | head -1 | cut -d= -f2)"
[[ -n "$code" ]]
if sudo journalctl -u kerosene --no-pager -o cat | grep -qF "$code"; then
  echo "FAIL: setup code in the journal"; exit 1
fi
echo "setup mode on, setup-code file 0600, listen.env 644, timer active, code not in the journal"
# setup creates the persistent TLS cert in /etc/kerosene/tls (0750 root:kerosene, key 0640).
[[ "$(sudo stat -c '%U:%G %a' /etc/kerosene/tls)" == "root:kerosene 750" ]]
[[ "$(sudo stat -c '%U:%G %a' /etc/kerosene/tls/server.key)" == "root:kerosene 640" ]]
CA_FP_BEFORE="$(sudo /usr/local/bin/kerosene tls show | sed -n 's/^fingerprint:[[:space:]]*//p')"
[[ -n "$CA_FP_BEFORE" ]]
host_local="$(uname -n)"; host_local="${host_local%.local}.local"
if [[ "$host_local" != localhost.local ]]; then
  sudo grep -qxiF "$host_local" /etc/kerosene/tls/names.txt || { echo "FAIL: certificate lacks $host_local"; exit 1; }
  echo "setup-mode certificate covers $host_local"
fi

echo "== --purge with a wrong confirmation aborts"
if echo nope | sudo "$ROOT/dist/install.sh" --uninstall --purge > /dev/null 2>&1; then
  echo "FAIL: --purge went ahead without confirmation"; exit 1
fi
sudo test -e "$DATA"
echo "== --uninstall --purge"
purge

echo "== install --no-init, init, install"
sudo "${INSTALL[@]}" --no-init "${AVAHI_FLAG[@]}" > "$OUT/noinit.log" 2>&1 || { tail -30 "$OUT/noinit.log"; exit 1; }
if [[ "$CHECK_AVAHI_RESTORE" -eq 1 ]]; then
  test -f /etc/avahi/avahi-daemon.conf.kerosene-bak
  grep -q '^allow-interfaces=' /etc/avahi/avahi-daemon.conf
fi
printf 'ci install password one two three\n' | sudo systemd-run --quiet --pipe --wait --uid=kerosene \
  --gid=kerosene -p LimitMEMLOCK=infinity /usr/local/bin/kerosene --data "$DATA" --password-fd 0 init > /dev/null
sudo "${INSTALL[@]}" "${AVAHI_FLAG[@]}" > "$OUT/install.log" 2>&1 || { tail -30 "$OUT/install.log"; exit 1; }
systemctl is-active kerosene
systemctl is-active kerosene-listen-check.timer
status | grep -oE '"version":"[^"]+"'
status | grep -q '"setup":false'
CA_FP_AFTER="$(sudo /usr/local/bin/kerosene tls show | sed -n 's/^fingerprint:[[:space:]]*//p')"
[[ "$CA_FP_AFTER" == "$CA_FP_BEFORE" ]] || { echo "FAIL: CA fingerprint changed after purge+reinstall ($CA_FP_BEFORE -> $CA_FP_AFTER)"; exit 1; }
[[ "$(sudo stat -c '%U:%G %a' /etc/kerosene/tls)" == "root:kerosene 750" ]]
[[ "$(sudo stat -c '%U:%G %a' /etc/kerosene/tls/server.key)" == "root:kerosene 640" ]]
echo "CA fingerprint preserved across purge and reinstall: $CA_FP_AFTER"
sudo journalctl -u kerosene --no-pager -o cat | grep -E '^sandbox:' | tail -1

echo "== listen-check oneshot does not restart when addresses are unchanged"
INV_BEFORE="$(systemctl show -p InvocationID --value kerosene)"
sudo systemctl start kerosene-listen-check.service
INV_AFTER="$(systemctl show -p InvocationID --value kerosene)"
[[ "$INV_BEFORE" == "$INV_AFTER" ]]

echo "== kerosene doctor"
sudo kerosene doctor || { echo "FAIL: doctor"; exit 1; }

echo "== offline sudo import and change-password preserve kerosene ownership"
mkdir -p "$OUT/root-import"
chmod 0700 "$OUT/root-import"
printf 'hello from root-only dir\n' > "$OUT/root-import/hello.txt"
sudo chown -R root:root "$OUT/root-import"

PASS1='ci install password one two three'
PASS2='ci install password four five six'

# While the service runs, root must refuse to open the vault, even locked:
# a process of the vault's owner could swap paths under root.
busy_err="$(printf '%s\n' "$PASS1" | sudo /usr/local/bin/kerosene --data "$DATA" --state-dir "$OUT/root-seen" \
  --allow-unlocked-memory --password-fd 0 import "$OUT/root-import" 2>&1 || true)"
grep -q 'has processes running' <<<"$busy_err" || { echo "FAIL: expected owner-busy refusal, got: $busy_err" >&2; exit 1; }

# Service stopped: offline import with sudo must succeed and keep kerosene:kerosene ownership.
sudo systemctl stop kerosene
printf '%s\n' "$PASS1" | sudo /usr/local/bin/kerosene --data "$DATA" --state-dir "$OUT/root-seen" \
  --allow-unlocked-memory --password-fd 0 import "$OUT/root-import" > /dev/null
bad="$(sudo find "$DATA" \( ! -user kerosene -o ! -group kerosene \))"
if [[ -n "$bad" ]]; then
  echo "FAIL: wrong ownership after sudo import: $bad" >&2
  exit 1
fi

# Rewriting vault.header with sudo change-password must also preserve ownership.
printf '%s\n' "$PASS2" > "$OUT/new-pw"
printf '%s\n' "$PASS1" | sudo bash -c 'exec 4<"$1"; /usr/local/bin/kerosene --data "$2" --state-dir "$3" --allow-unlocked-memory --password-fd 0 --new-password-fd 4 change-password' \
  _ "$OUT/new-pw" "$DATA" "$OUT/root-seen" > /dev/null
rm -f "$OUT/new-pw"
bad="$(sudo find "$DATA" \( ! -user kerosene -o ! -group kerosene \))"
if [[ -n "$bad" ]]; then
  echo "FAIL: wrong ownership after sudo change-password: $bad" >&2
  exit 1
fi

# A sudo backup into the service's backup folder must keep that folder's owner.
# The snapshot's blobs symlink is left out: nothing depends on its owner.
sudo install -d -o kerosene -g kerosene -m 0700 "$OUT/backup"
printf '%s\n' "$PASS2" | sudo /usr/local/bin/kerosene --data "$DATA" --state-dir "$OUT/root-seen" \
  --allow-unlocked-memory --password-fd 0 backup "$OUT/backup" > /dev/null
bad="$(sudo find "$OUT/backup" ! -type l \( ! -user kerosene -o ! -group kerosene \))"
if [[ -n "$bad" ]]; then
  echo "FAIL: wrong ownership after sudo backup: $bad" >&2
  exit 1
fi

sudo systemctl start kerosene
for _ in $(seq 1 30); do status > /dev/null 2>&1 && break; sleep 1; done
sudo kerosene doctor || { echo "FAIL: doctor after sudo offline commands"; exit 1; }

# Unlock through the running service (running as kerosene) with the new password.
# The client state stays in its default place: kerosene cannot enter $OUT (0700).
printf '%s\n' "$PASS2" | sudo systemd-run --quiet --pipe --wait --uid=kerosene --gid=kerosene \
  -p LimitMEMLOCK=infinity /usr/local/bin/kerosene --data "$DATA" \
  --password-fd 0 log --url "https://$(listen_addr)" > /dev/null


# Doctor must detect wrongly owned entries and print the exact chown repair command.
sudo touch "$DATA/blobs/root-owned-marker"
doc_bad="$(sudo kerosene doctor --json || true)"
grep -q '"id": "ownership"' <<<"$doc_bad" || { echo "FAIL: doctor missing ownership check" >&2; exit 1; }
grep -q "sudo chown -R kerosene:kerosene $DATA" <<<"$doc_bad" || { echo "FAIL: doctor missing chown fix: $doc_bad" >&2; exit 1; }
sudo rm -f "$DATA/blobs/root-owned-marker"
sudo kerosene doctor || { echo "FAIL: doctor after cleanup"; exit 1; }

echo "== install --upgrade, restart"
sudo "${INSTALL[@]}" --upgrade > "$OUT/upgrade.log" 2>&1 || { tail -30 "$OUT/upgrade.log"; exit 1; }
sudo systemctl restart kerosene
for _ in $(seq 1 30); do status > /dev/null 2>&1 && break; sleep 1; done
status | grep -q '"setup":false'
echo "NRestarts=$(systemctl show -p NRestarts --value kerosene)"

echo "== --uninstall keeps the vault and restores avahi-daemon.conf"
sudo "$ROOT/dist/install.sh" --uninstall > /dev/null
test ! -e /usr/local/bin/kerosene
test ! -e /etc/systemd/system/kerosene.service
test ! -e /etc/systemd/system/kerosene-listen-check.service
test ! -e /etc/systemd/system/kerosene-listen-check.timer
if [[ "$CHECK_AVAHI_RESTORE" -eq 1 ]]; then
  test ! -e /etc/avahi/avahi-daemon.conf.kerosene-bak
  [[ "$(sha256sum /etc/avahi/avahi-daemon.conf | awk '{print $1}')" == "$AVAHI_ORIG_HASH" ]]
fi
sudo test -f "$DATA/vault.header"
id kerosene > /dev/null
echo "== --uninstall --purge"
purge
sudo rm -rf /etc/kerosene/tls

echo "install_systemd_test: PASS"
