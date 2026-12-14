#!/usr/bin/env bash
# Runs dist/install.sh for real as a systemd service on a throwaway machine
# (CI runner or VM with systemd and passwordless sudo):
#   1. --browser-setup: server starts in setup mode, setup-code file is 0600
#   2. --uninstall --purge: wrong confirmation aborts, right one removes all
#   3. --no-init, scripted `kerosene init`, then install starts the service
#   4. /api/status, kerosene doctor, --upgrade, survives a restart
#   5. --uninstall keeps the vault, --purge removes it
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
trap 'rm -rf "$OUT"' EXIT

[[ -x "$BIN" ]] || { echo "error: not executable: $BIN" >&2; exit 1; }
if [[ -e "$DATA" || -e /usr/local/bin/kerosene ]]; then
  echo "error: Kerosene is already installed here; refusing to touch it" >&2
  exit 1
fi

status() {
  local addr
  addr="$(systemctl show -p ExecStart --value kerosene | grep -oE -- '--listen [^ ;]+' | head -1 | cut -d' ' -f2)"
  curl -sk --max-time 10 "https://$addr/api/status"
}

purge() {
  echo "$DATA" | sudo "$ROOT/dist/install.sh" --uninstall --purge > "$OUT/purge.log"
  sudo test ! -e "$DATA"
  if id kerosene >/dev/null 2>&1; then echo "FAIL: kerosene user kept after --purge"; exit 1; fi
  test ! -e /usr/local/bin/kerosene
}

echo "== install --browser-setup"
# The output holds the setup code: keep it out of the log.
sudo "${INSTALL[@]}" --browser-setup > "$OUT/setup.log" 2>&1 || { grep -v 'code=' "$OUT/setup.log" | tail -30; exit 1; }
systemctl is-active kerosene
status | grep -q '"setup":true'
[[ "$(sudo stat -c %a "$DATA/setup-code")" == 600 ]]
code="$(grep -oE 'code=[A-Z2-7-]+' "$OUT/setup.log" | head -1 | cut -d= -f2)"
[[ -n "$code" ]]
if sudo journalctl -u kerosene --no-pager -o cat | grep -qF "$code"; then
  echo "FAIL: setup code in the journal"; exit 1
fi
echo "setup mode on, setup-code file 0600, code not in the journal"

echo "== --purge with a wrong confirmation aborts"
if echo nope | sudo "$ROOT/dist/install.sh" --uninstall --purge > /dev/null 2>&1; then
  echo "FAIL: --purge went ahead without confirmation"; exit 1
fi
sudo test -e "$DATA"
echo "== --uninstall --purge"
purge

echo "== install --no-init, init, install"
sudo "${INSTALL[@]}" --no-init > "$OUT/noinit.log" 2>&1 || { tail -30 "$OUT/noinit.log"; exit 1; }
printf 'ci install password one two three\n' | sudo systemd-run --quiet --pipe --wait --uid=kerosene \
  --gid=kerosene -p LimitMEMLOCK=infinity /usr/local/bin/kerosene --data "$DATA" --password-fd 0 init > /dev/null
sudo "${INSTALL[@]}" > "$OUT/install.log" 2>&1 || { tail -30 "$OUT/install.log"; exit 1; }
systemctl is-active kerosene
status | grep -oE '"version":"[^"]+"'
status | grep -q '"setup":false'
sudo journalctl -u kerosene --no-pager -o cat | grep -E '^sandbox:' | tail -1

echo "== kerosene doctor"
sudo kerosene doctor || { echo "FAIL: doctor"; exit 1; }

echo "== install --upgrade, restart"
sudo "${INSTALL[@]}" --upgrade > "$OUT/upgrade.log" 2>&1 || { tail -30 "$OUT/upgrade.log"; exit 1; }
sudo systemctl restart kerosene
for _ in $(seq 1 30); do status > /dev/null 2>&1 && break; sleep 1; done
status | grep -q '"setup":false'
echo "NRestarts=$(systemctl show -p NRestarts --value kerosene)"

echo "== --uninstall keeps the vault"
sudo "$ROOT/dist/install.sh" --uninstall > /dev/null
test ! -e /usr/local/bin/kerosene
test ! -e /etc/systemd/system/kerosene.service
sudo test -f "$DATA/vault.header"
id kerosene > /dev/null
echo "== --uninstall --purge"
purge

echo "install_systemd_test: PASS"
