#!/usr/bin/env bash
# Offline unit tests for dist/install.sh and the systemd units: syntax, help,
# unit directives, detect-listen wrapper, expected_listen_count (ExecStart and
# listen.env), startup wait, mDNS responder detection, avahi allow-interfaces
# backup/update/restore, and uninstall/purge safety.
set -euo pipefail

# `set -e` ignores a failing `! command`; this fails the test.
refute() {
  if "$@"; then
    echo "FAIL: expected to fail: $*" >&2
    exit 1
  fi
}

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
INSTALL_SH="$ROOT/dist/install.sh"
SERVICE_UNIT="$ROOT/dist/kerosene.service"
CHECK_UNIT="$ROOT/dist/kerosene-listen-check.service"
CHECK_TIMER="$ROOT/dist/kerosene-listen-check.timer"

bash -n "$INSTALL_SH"
HELP="$("$INSTALL_SH" --help)"
grep -q 'https://<hostname>\.local:8443' <<< "$HELP"
grep -q 'kerosene-listen-check\.timer' <<< "$HELP"
grep -q -- '--configure-avahi' <<< "$HELP"
grep -q -- '--no-configure-avahi' <<< "$HELP"
grep -q -- '--auto-listen' <<< "$HELP"
grep -q -- '--keep-listen' <<< "$HELP"
grep -q -- '--uninstall' <<< "$HELP"
grep -q -- '--purge' <<< "$HELP"
grep -q -- '--browser-setup' <<< "$HELP"

# Verify shipped systemd unit and timer directives.
grep -q '^RuntimeDirectory=kerosene$' "$SERVICE_UNIT"
grep -q '^ExecStartPre=+/usr/local/bin/kerosene detect-listen --port 8443$' "$SERVICE_UNIT"
grep -q '^EnvironmentFile=-/run/kerosene/listen.env$' "$SERVICE_UNIT"
grep -q '^ExecStart=/usr/local/bin/kerosene --data /var/lib/kerosene serve$' "$SERVICE_UNIT"
grep -q '^Type=oneshot$' "$CHECK_UNIT"
grep -q '^ExecStart=/usr/local/bin/kerosene detect-listen --check --port 8443$' "$CHECK_UNIT"
grep -q '^ProtectSystem=strict$' "$CHECK_UNIT"
grep -q '^ReadWritePaths=/run/kerosene$' "$CHECK_UNIT"
grep -q '^ProtectHome=yes$' "$CHECK_UNIT"
grep -q '^PrivateTmp=yes$' "$CHECK_UNIT"
grep -q '^NoNewPrivileges=yes$' "$CHECK_UNIT"
grep -q '^CapabilityBoundingSet=$' "$CHECK_UNIT"
grep -q '^RestrictAddressFamilies=AF_UNIX AF_NETLINK$' "$CHECK_UNIT"
grep -q '^IPAddressDeny=any$' "$CHECK_UNIT"
grep -q '^SystemCallArchitectures=native$' "$CHECK_UNIT"
grep -q '^OnUnitActiveSec=60s$' "$CHECK_TIMER"
grep -q '^Unit=kerosene-listen-check.service$' "$CHECK_TIMER"

HELPER_FILE="$(mktemp)"
MOCK_BIN="$(mktemp -d)"
trap 'rm -rf "$HELPER_FILE" "$MOCK_BIN"' EXIT

# Source only the helper functions from dist/install.sh (up to DROPIN_DIR=).
awk '/^detect_lan_listen_addrs\(\)/{f=1} /^DROPIN_DIR=/{f=0} f' "$INSTALL_SH" > "$HELPER_FILE"
# shellcheck source=/dev/null
source "$HELPER_FILE"

# 1. detect_lan_listen_addrs parses `kerosene detect-listen --print` output.
cat > "$MOCK_BIN/kerosene" <<'EOF'
#!/usr/bin/env bash
case "${MOCK_SCENARIO}" in
  detected)
    echo "iface=eth0"
    echo "listen=192.168.1.20:8443"
    echo "listen=[fd00:1234::20]:8443"
    exit 0
    ;;
  ambiguous)
    echo "candidate=192.168.1.20:8443 (eth0)"
    echo "candidate=10.0.0.5:8443 (eth1)"
    exit 1
    ;;
  none)
    exit 1
    ;;
  no_ip)
    echo "error: ip not found" >&2
    exit 2
    ;;
esac
EOF
chmod +x "$MOCK_BIN/kerosene"

MOCK_SCENARIO=detected detect_lan_listen_addrs "" "$MOCK_BIN/kerosene"
[[ "$DETECTED_IFACE" == "eth0" ]]
[[ "${#DETECTED_LISTENS[@]}" -eq 2 ]]
[[ "${DETECTED_LISTENS[0]}" == "192.168.1.20:8443" ]]
[[ "${DETECTED_LISTENS[1]}" == "[fd00:1234::20]:8443" ]]

RC=0
MOCK_SCENARIO=ambiguous detect_lan_listen_addrs "" "$MOCK_BIN/kerosene" || RC=$?
[[ "$RC" -eq 1 ]]
[[ "${#AMBIGUOUS_CANDIDATES[@]}" -eq 2 ]]
[[ "${AMBIGUOUS_CANDIDATES[0]}" == "192.168.1.20:8443 (eth0)" ]]
[[ "${AMBIGUOUS_CANDIDATES[1]}" == "10.0.0.5:8443 (eth1)" ]]

RC=0
MOCK_SCENARIO=none detect_lan_listen_addrs "" "$MOCK_BIN/kerosene" || RC=$?
[[ "$RC" -eq 1 ]]
[[ "${#AMBIGUOUS_CANDIDATES[@]}" -eq 0 ]]

RC=0
MOCK_SCENARIO=no_ip detect_lan_listen_addrs "" "$MOCK_BIN/kerosene" 2>/dev/null || RC=$?
[[ "$RC" -eq 2 ]]

# 2. expected_listen_count under pipefail (ExecStart --listen flags and listen.env fallback).
cat > "$MOCK_BIN/systemctl" <<'EOF'
#!/usr/bin/env bash
case "${MOCK_CASE:-one}" in
  zero) echo "{ path=/usr/local/bin/kerosene ; argv[]=/usr/local/bin/kerosene serve ; }" ;;
  one)  echo "{ path=/usr/local/bin/kerosene ; argv[]=/usr/local/bin/kerosene serve --listen 192.168.1.20:8443 ; }" ;;
  two)  echo "{ path=/usr/local/bin/kerosene ; argv[]=/usr/local/bin/kerosene serve --listen 192.168.1.20:8443 --listen [fd00::1]:8443 ; }" ;;
esac
EOF
chmod +x "$MOCK_BIN/systemctl"

ENV_FILE="$MOCK_BIN/listen.env"
cat > "$ENV_FILE" <<'EOF'
# Generated
KEROSENE_LISTEN=127.0.0.1:8443,192.168.1.20:8443,[fd00::20]:8443
KEROSENE_LISTEN_PORT=8443
EOF
[[ "$(PATH="$MOCK_BIN:$PATH" MOCK_CASE=zero expected_listen_count "$MOCK_BIN/missing.env")" == "1" ]]
[[ "$(PATH="$MOCK_BIN:$PATH" MOCK_CASE=zero expected_listen_count "$ENV_FILE")" == "3" ]]
[[ "$(PATH="$MOCK_BIN:$PATH" MOCK_CASE=one expected_listen_count "$ENV_FILE")" == "1" ]]
[[ "$(PATH="$MOCK_BIN:$PATH" MOCK_CASE=two expected_listen_count "$ENV_FILE")" == "2" ]]

# 3. wait_for_startup: healthy dual-listen, early exit (auto-restart), and InvocationID rollover.
cat > "$MOCK_BIN/systemctl" <<'EOF'
#!/usr/bin/env bash
case "$*" in
  *"InvocationID"*) echo "${MOCK_INVOCATION:-inv1}" ;;
  *"ActiveState"*)  echo "${MOCK_ACTIVE:-active}" ;;
  *"SubState"*)     echo "${MOCK_SUB:-running}" ;;
esac
EOF
cat > "$MOCK_BIN/journalctl" <<'EOF'
#!/usr/bin/env bash
if [[ "$*" == *"inv1"* ]]; then
  cat <<'LOG'
CA certificate: /var/lib/kerosene/tls/ca.crt
CA fingerprint: AA:BB:CC:DD

Add a device: scan this code, or open https://nas.local:8443/setup#fp=aabbccdd&fb=192.168.1.20:8443
████████
█ ████ █
████████
  Fallback (IP): https://192.168.1.20:8443/setup#fp=aabbccdd
sandbox: landlock PartiallyEnforced, seccomp denies 58 system calls
listening on https://127.0.0.1:8443
listening on https://192.168.1.20:8443
LOG
fi
EOF
chmod +x "$MOCK_BIN/systemctl" "$MOCK_BIN/journalctl"

STARTUP_LOGS=""
PATH="$MOCK_BIN:$PATH" wait_for_startup "inv1" 2
grep -q '^listening on https://127.0.0.1:8443$' <<< "$STARTUP_LOGS"
grep -q '^listening on https://192.168.1.20:8443$' <<< "$STARTUP_LOGS"

if PATH="$MOCK_BIN:$PATH" MOCK_ACTIVE=activating MOCK_SUB=auto-restart wait_for_startup "inv1" 1 2>"$MOCK_BIN/err.txt"; then
  echo "FAIL: expected auto-restart to fail" >&2; exit 1
fi
grep -q "exited during startup" "$MOCK_BIN/err.txt"
grep -q "InvocationID inv1" "$MOCK_BIN/err.txt"

if PATH="$MOCK_BIN:$PATH" MOCK_INVOCATION=inv2 wait_for_startup "inv1" 1 2>"$MOCK_BIN/err2.txt"; then
  echo "FAIL: expected changed InvocationID to fail" >&2; exit 1
fi
grep -q "exited during startup" "$MOCK_BIN/err2.txt"

# 4. CA fingerprint parsing from `kerosene tls show` and QR + IP fallback extraction from journal.
TLS_SHOW_OUT=$'CA certificate: /var/lib/kerosene/tls/ca.crt\nfingerprint:    AA:BB:CC:DD\nnames:          localhost, nas.local, 192.168.1.20'
FP="$(printf '%s\n' "$TLS_SHOW_OUT" | awk '$1 == "fingerprint:" {print $2; exit}')"
[[ "$FP" == "AA:BB:CC:DD" ]]
QR="$(printf '%s\n' "$STARTUP_LOGS" | awk '
  /^Add a device:/ { show = 1 }
  /^sandbox:|^backups:|^listening on https:\/\// { show = 0 }
  show { print }
')"
grep -q '^Add a device: scan this code, or open https://nas.local:8443/setup#fp=aabbccdd&fb=192.168.1.20:8443$' <<< "$QR"
grep -q 'Fallback (IP): https://192.168.1.20:8443/setup#fp=aabbccdd' <<< "$QR"
grep -q '████████' <<< "$QR"
refute grep -q '^sandbox:' <<< "$QR"

# 5. local_mdns_hostname normalization.
printf 'nas\n' > "$MOCK_BIN/h1"
[[ "$(local_mdns_hostname "$MOCK_BIN/h1")" == "nas.local" ]]
printf 'nas.local\n' > "$MOCK_BIN/h2"
[[ "$(local_mdns_hostname "$MOCK_BIN/h2")" == "nas.local" ]]
printf 'localhost\n' > "$MOCK_BIN/h3"
refute local_mdns_hostname "$MOCK_BIN/h3" >/dev/null

# 6. mDNS responder detection and avahi allow-interfaces backup/update/restore.
MDNS_MOCK="$MOCK_BIN/mdns"
mkdir -p "$MDNS_MOCK/bin"
cat > "$MDNS_MOCK/bin/systemctl" <<EOF
#!/usr/bin/env bash
printf 'systemctl %s\n' "\$*" >> "$MDNS_MOCK/calls.log"
if [[ "\$1" == "is-active" ]]; then
  if [[ "\${MOCK_MDNS:-none}" == "avahi" && "\$*" == *"avahi-daemon.service"* ]]; then exit 0; fi
  if [[ "\${MOCK_MDNS:-none}" == "resolved" && "\$*" == *"systemd-resolved.service"* ]]; then exit 0; fi
  exit 3
fi
exit 0
EOF
cat > "$MDNS_MOCK/bin/resolvectl" <<'EOF'
#!/usr/bin/env bash
if [[ "${MOCK_RESOLVED_MDNS:-no}" == "yes" ]]; then
  echo "Global: yes"
else
  echo "Global: no"
fi
EOF
chmod +x "$MDNS_MOCK/bin/"*

[[ "$(PATH="$MDNS_MOCK/bin:$PATH" MOCK_MDNS=avahi detect_mdns_responder "$MDNS_MOCK/resolved.conf")" == "avahi" ]]
[[ "$(PATH="$MDNS_MOCK/bin:$PATH" MOCK_MDNS=resolved MOCK_RESOLVED_MDNS=yes detect_mdns_responder "$MDNS_MOCK/resolved.conf")" == "resolved" ]]
RC=0
OUT_NONE="$(PATH="$MDNS_MOCK/bin:$PATH" MOCK_MDNS=none detect_mdns_responder "$MDNS_MOCK/resolved.conf")" || RC=$?
[[ "$RC" -eq 1 && "$OUT_NONE" == "none" ]]

# Avahi config update, idempotent backup preservation, and targeted restore
# that preserves unrelated edits made to avahi-daemon.conf after install.
AVAHI_CONF="$MDNS_MOCK/avahi-daemon.conf"
AVAHI_BAK="$MDNS_MOCK/avahi-daemon.conf.kerosene-bak"
cat > "$AVAHI_CONF" <<'EOF'
[server]
use-ipv4=yes
#allow-interfaces=eth0
ratelimit-interval-usec=1000000

[wide-area]
enable-wide-area=yes
EOF
ORIG_HASH="$(sha256sum "$AVAHI_CONF" | awk '{print $1}')"

refute avahi_has_allow_interface "enp3s0" "$AVAHI_CONF"
: > "$MDNS_MOCK/calls.log"
PATH="$MDNS_MOCK/bin:$PATH" MOCK_MDNS=avahi configure_avahi_allow_interfaces "enp3s0" "$AVAHI_CONF" "$AVAHI_BAK"
[[ -f "$AVAHI_BAK" ]]
grep -q '^state=present$' "$AVAHI_BAK"
grep -q '^line=#allow-interfaces=eth0$' "$AVAHI_BAK"
avahi_has_allow_interface "enp3s0" "$AVAHI_CONF"
grep -q '^allow-interfaces=enp3s0$' "$AVAHI_CONF"
grep -q '^use-ipv4=yes$' "$AVAHI_CONF"
grep -q '^enable-wide-area=yes$' "$AVAHI_CONF"
grep -q '^systemctl restart avahi-daemon.service$' "$MDNS_MOCK/calls.log"

# Re-running with a different interface updates conf without clobbering the original backup record.
PATH="$MDNS_MOCK/bin:$PATH" MOCK_MDNS=avahi configure_avahi_allow_interfaces "wlan0" "$AVAHI_CONF" "$AVAHI_BAK"
grep -q '^line=#allow-interfaces=eth0$' "$AVAHI_BAK"
avahi_has_allow_interface "wlan0" "$AVAHI_CONF"
[[ "$(grep -c 'allow-interfaces=' "$AVAHI_CONF")" -eq 1 ]]

# Clean restore (no intervening edits) produces the exact original file.
: > "$MDNS_MOCK/calls.log"
PATH="$MDNS_MOCK/bin:$PATH" MOCK_MDNS=avahi restore_avahi_config "$AVAHI_CONF" "$AVAHI_BAK" >/dev/null
[[ ! -e "$AVAHI_BAK" ]]
[[ "$(sha256sum "$AVAHI_CONF" | awk '{print $1}')" == "$ORIG_HASH" ]]
grep -q '^systemctl restart avahi-daemon.service$' "$MDNS_MOCK/calls.log"

# Restore after unrelated edits preserves every admin edit made since install.
PATH="$MDNS_MOCK/bin:$PATH" MOCK_MDNS=avahi configure_avahi_allow_interfaces "enp3s0" "$AVAHI_CONF" "$AVAHI_BAK"
sed -i 's/^enable-wide-area=yes$/enable-wide-area=no/' "$AVAHI_CONF"
sed -i '/^use-ipv4=yes$/a use-ipv6=no' "$AVAHI_CONF"
PATH="$MDNS_MOCK/bin:$PATH" MOCK_MDNS=avahi restore_avahi_config "$AVAHI_CONF" "$AVAHI_BAK" >/dev/null
[[ ! -e "$AVAHI_BAK" ]]
grep -q '^#allow-interfaces=eth0$' "$AVAHI_CONF"
refute grep -q '^allow-interfaces=' "$AVAHI_CONF"
grep -q '^use-ipv6=no$' "$AVAHI_CONF"
grep -q '^enable-wide-area=no$' "$AVAHI_CONF"

# Original had an active allow-interfaces line: restore puts the exact original value back and keeps other edits.
AVAHI_ACTIVE="$MDNS_MOCK/avahi-active.conf"
AVAHI_ACTIVE_BAK="$MDNS_MOCK/avahi-active.conf.bak"
cat > "$AVAHI_ACTIVE" <<'EOF'
[server]
use-ipv4=yes
allow-interfaces=eth0,eth1
EOF
PATH="$MDNS_MOCK/bin:$PATH" MOCK_MDNS=none configure_avahi_allow_interfaces "enp3s0" "$AVAHI_ACTIVE" "$AVAHI_ACTIVE_BAK"
grep -q '^allow-interfaces=enp3s0$' "$AVAHI_ACTIVE"
printf 'ratelimit-burst=1000\n' >> "$AVAHI_ACTIVE"
PATH="$MDNS_MOCK/bin:$PATH" MOCK_MDNS=none restore_avahi_config "$AVAHI_ACTIVE" "$AVAHI_ACTIVE_BAK" >/dev/null
[[ ! -e "$AVAHI_ACTIVE_BAK" ]]
grep -q '^allow-interfaces=eth0,eth1$' "$AVAHI_ACTIVE"
grep -q '^ratelimit-burst=1000$' "$AVAHI_ACTIVE"

# Original had [server] with NO allow-interfaces line at all: backup records absence, restore deletes only allow-interfaces and keeps other edits.
AVAHI_MIN="$MDNS_MOCK/avahi-min.conf"
AVAHI_MIN_BAK="$MDNS_MOCK/avahi-min.conf.bak"
cat > "$AVAHI_MIN" <<'EOF'
[server]
use-ipv4=yes

[publish]
publish-addresses=yes
EOF
PATH="$MDNS_MOCK/bin:$PATH" MOCK_MDNS=none configure_avahi_allow_interfaces "eth0" "$AVAHI_MIN" "$AVAHI_MIN_BAK"
grep -q '^state=absent$' "$AVAHI_MIN_BAK"
avahi_has_allow_interface "eth0" "$AVAHI_MIN"
sed -i '/^use-ipv4=yes$/a use-ipv6=no' "$AVAHI_MIN"
PATH="$MDNS_MOCK/bin:$PATH" MOCK_MDNS=none restore_avahi_config "$AVAHI_MIN" "$AVAHI_MIN_BAK" >/dev/null
[[ ! -e "$AVAHI_MIN_BAK" ]]
refute grep -q 'allow-interfaces=' "$AVAHI_MIN"
grep -q '^use-ipv6=no$' "$AVAHI_MIN"
grep -q '^publish-addresses=yes$' "$AVAHI_MIN"

# 7. install.sh invokes `kerosene doctor` at the end of upgrade and delegates
#    fresh install (including doctor) to `kerosene setup`.
grep -q '^run_doctor()' "$INSTALL_SH"
[[ "$(grep -c '^[[:space:]]*run_doctor$' "$INSTALL_SH")" -ge 2 ]]
grep -q 'exec /usr/local/bin/kerosene "\${SETUP_ARGS\[@\]}"' "$INSTALL_SH"

# 8. Flag conflict checks and --uninstall / --purge safety + timer + avahi restore.
for bad in "--purge" "--uninstall --upgrade" "--browser-setup --upgrade" "--browser-setup --uninstall" "--browser-setup --no-init" "--configure-avahi --no-configure-avahi" "--auto-listen --keep-listen" "--auto-listen --listen 192.168.1.20:8443" "--auto-listen --uninstall"; do
  RC=0
  # shellcheck disable=SC2086
  "$INSTALL_SH" $bad 2>/dev/null || RC=$?
  [[ "$RC" -eq 2 ]]
done

for bad_dir in "" "/" "/var" "/var/lib" "/etc" "/home" "var/lib/kerosene" "/var/lib/kerosene/../other"; do
  refute is_safe_purge_dir "$bad_dir"
done
for good_dir in "/var/lib/kerosene" "/srv/kerosene-vault" "/tmp/kerosene-test-data"; do
  is_safe_purge_dir "$good_dir"
done

UNINSTALL_MOCK="$MOCK_BIN/uninstall"
mkdir -p "$UNINSTALL_MOCK/bin" "$UNINSTALL_MOCK/state"
cat > "$UNINSTALL_MOCK/bin/systemctl" <<EOF
#!/usr/bin/env bash
printf 'systemctl %s\n' "\$*" >> "$UNINSTALL_MOCK/state/calls.log"
if [[ "\$1" == "is-active" ]]; then exit 0; fi
EOF
cat > "$UNINSTALL_MOCK/bin/id" <<'EOF'
#!/usr/bin/env bash
if [[ "$*" == "-u kerosene" ]]; then exit 0; fi
exec /usr/bin/id "$@"
EOF
cat > "$UNINSTALL_MOCK/bin/getent" <<'EOF'
#!/usr/bin/env bash
if [[ "$*" == "group kerosene" ]]; then exit 0; fi
exec /usr/bin/getent "$@"
EOF
cat > "$UNINSTALL_MOCK/bin/userdel" <<EOF
#!/usr/bin/env bash
printf 'userdel %s\n' "\$*" >> "$UNINSTALL_MOCK/state/calls.log"
EOF
cat > "$UNINSTALL_MOCK/bin/groupdel" <<EOF
#!/usr/bin/env bash
printf 'groupdel %s\n' "\$*" >> "$UNINSTALL_MOCK/state/calls.log"
EOF
cat > "$UNINSTALL_MOCK/bin/chown" <<EOF
#!/usr/bin/env bash
printf 'chown %s\n' "\$*" >> "$UNINSTALL_MOCK/state/calls.log"
EOF
chmod +x "$UNINSTALL_MOCK/bin/"*

setup_fake_install() {
  local root="$1"
  rm -rf "$root"
  mkdir -p "$root/dropin" "$root/data"
  printf 'bin' > "$root/kerosene"
  printf '[Unit]\n' > "$root/kerosene.service"
  printf '[Unit]\n' > "$root/kerosene-listen-check.service"
  printf '[Timer]\n' > "$root/kerosene-listen-check.timer"
  printf '[Service]\n' > "$root/dropin/10-install.conf"
  printf '[Service]\nExecStart=/usr/local/bin/kerosene serve --listen 192.168.1.20:8443\n' > "$root/dropin/10-install.conf.kerosene-bak"
  printf 'hdr' > "$root/data/vault.header"
  printf '[server]\nuse-ipv6=no\nallow-interfaces=eth0\n' > "$root/avahi-daemon.conf"
  printf 'state=present\nline=#allow-interfaces=eth0\n' > "$root/avahi-daemon.conf.kerosene-bak"
  : > "$UNINSTALL_MOCK/state/calls.log"
}

# 8a. --uninstall without --purge: removes binary, service, timer, override; restores avahi; keeps data and user.
FAKE_A="$UNINSTALL_MOCK/case_a"
setup_fake_install "$FAKE_A"
PATH="$UNINSTALL_MOCK/bin:$PATH" perform_uninstall \
  "$FAKE_A/data" 0 "$FAKE_A/kerosene" "$FAKE_A/kerosene.service" "$FAKE_A/dropin" \
  "$FAKE_A/kerosene-listen-check.service" "$FAKE_A/kerosene-listen-check.timer" \
  "$FAKE_A/avahi-daemon.conf" "$FAKE_A/avahi-daemon.conf.kerosene-bak" >/dev/null
[[ ! -e "$FAKE_A/kerosene" ]]
[[ ! -e "$FAKE_A/kerosene.service" ]]
[[ ! -e "$FAKE_A/kerosene-listen-check.service" ]]
[[ ! -e "$FAKE_A/kerosene-listen-check.timer" ]]
[[ ! -e "$FAKE_A/dropin" ]]
[[ ! -e "$FAKE_A/avahi-daemon.conf.kerosene-bak" ]]
grep -q '^#allow-interfaces=eth0$' "$FAKE_A/avahi-daemon.conf"
grep -q '^use-ipv6=no$' "$FAKE_A/avahi-daemon.conf"
[[ -f "$FAKE_A/data/vault.header" ]]
grep -q '^systemctl stop kerosene-listen-check.timer$' "$UNINSTALL_MOCK/state/calls.log"
grep -q '^systemctl disable kerosene-listen-check.timer$' "$UNINSTALL_MOCK/state/calls.log"
grep -q '^systemctl stop kerosene.service$' "$UNINSTALL_MOCK/state/calls.log"
grep -q '^systemctl disable kerosene.service$' "$UNINSTALL_MOCK/state/calls.log"
grep -q '^systemctl restart avahi-daemon.service$' "$UNINSTALL_MOCK/state/calls.log"
grep -q '^systemctl daemon-reload$' "$UNINSTALL_MOCK/state/calls.log"
refute grep -q '^userdel ' "$UNINSTALL_MOCK/state/calls.log"
refute grep -q '^groupdel ' "$UNINSTALL_MOCK/state/calls.log"

# 8b. --uninstall --purge with wrong confirmation: aborts and removes nothing.
FAKE_B="$UNINSTALL_MOCK/case_b"
setup_fake_install "$FAKE_B"
if PATH="$UNINSTALL_MOCK/bin:$PATH" perform_uninstall \
  "$FAKE_B/data" 1 "$FAKE_B/kerosene" "$FAKE_B/kerosene.service" "$FAKE_B/dropin" \
  "$FAKE_B/kerosene-listen-check.service" "$FAKE_B/kerosene-listen-check.timer" \
  "$FAKE_B/avahi-daemon.conf" "$FAKE_B/avahi-daemon.conf.kerosene-bak" <<< "wrong-path" >/dev/null 2>&1; then
  echo "FAIL: expected wrong purge confirmation to abort" >&2; exit 1
fi
[[ -f "$FAKE_B/kerosene" ]]
[[ -f "$FAKE_B/kerosene.service" ]]
[[ -f "$FAKE_B/kerosene-listen-check.timer" ]]
[[ -f "$FAKE_B/avahi-daemon.conf.kerosene-bak" ]]
[[ -f "$FAKE_B/dropin/10-install.conf" ]]
[[ -f "$FAKE_B/data/vault.header" ]]
[[ ! -s "$UNINSTALL_MOCK/state/calls.log" ]]

# 8c. --uninstall --purge on a non-empty directory without vault.header: refused before prompt.
FAKE_NONVAULT="$UNINSTALL_MOCK/case_nonvault"
setup_fake_install "$FAKE_NONVAULT"
rm -f "$FAKE_NONVAULT/data/vault.header"
printf 'important' > "$FAKE_NONVAULT/data/other-file.txt"
if PATH="$UNINSTALL_MOCK/bin:$PATH" perform_uninstall \
  "$FAKE_NONVAULT/data" 1 "$FAKE_NONVAULT/kerosene" "$FAKE_NONVAULT/kerosene.service" "$FAKE_NONVAULT/dropin" \
  "$FAKE_NONVAULT/kerosene-listen-check.service" "$FAKE_NONVAULT/kerosene-listen-check.timer" \
  "$FAKE_NONVAULT/avahi-daemon.conf" "$FAKE_NONVAULT/avahi-daemon.conf.kerosene-bak" <<< "$FAKE_NONVAULT/data" >/dev/null 2>"$UNINSTALL_MOCK/nonvault.err"; then
  echo "FAIL: expected purge of non-empty dir without vault.header to be refused" >&2; exit 1
fi
grep -q "no vault.header" "$UNINSTALL_MOCK/nonvault.err"
[[ -f "$FAKE_NONVAULT/data/other-file.txt" ]]
[[ -f "$FAKE_NONVAULT/kerosene" ]]
[[ ! -s "$UNINSTALL_MOCK/state/calls.log" ]]

# 8c2. A browser-setup data dir (setup-code, tls/, no vault.header yet) is purgeable;
# the same dir with any other file in it is not.
SETUP_DIR="$UNINSTALL_MOCK/case_setup_data"
mkdir -p "$SETUP_DIR/tls" "$SETUP_DIR/blobs/ab"
printf 'x' > "$SETUP_DIR/setup-code"
printf 'x' > "$SETUP_DIR/tls/ca.crt"
is_kerosene_or_empty_dir "$SETUP_DIR"
printf 'x' > "$SETUP_DIR/blobs/ab/leftover"
if is_kerosene_or_empty_dir "$SETUP_DIR"; then echo "FAIL: setup-mode purge check accepted $SETUP_DIR" >&2; exit 1; fi
rm "$SETUP_DIR/blobs/ab/leftover"
printf 'important' > "$SETUP_DIR/notes.txt"
if is_kerosene_or_empty_dir "$SETUP_DIR"; then echo "FAIL: setup-mode purge check accepted $SETUP_DIR" >&2; exit 1; fi
rm "$SETUP_DIR/notes.txt"
rm "$SETUP_DIR/setup-code"
if is_kerosene_or_empty_dir "$SETUP_DIR"; then echo "FAIL: setup-mode purge check accepted $SETUP_DIR" >&2; exit 1; fi

# 8d. --uninstall --purge with vault.header and exact path confirmation: removes vault and user/group,
#     but keeps the persistent TLS directory, closes it to every group before the
#     kerosene group goes away, and prints the command to remove it.
FAKE_C="$UNINSTALL_MOCK/case_c"
setup_fake_install "$FAKE_C"
mkdir -p "$FAKE_C/etc-tls"
printf 'ca-pem\n' > "$FAKE_C/etc-tls/ca.crt"
printf 'key-pem\n' > "$FAKE_C/etc-tls/server.key"
chmod 0750 "$FAKE_C/etc-tls"
chmod 0640 "$FAKE_C/etc-tls/server.key"
PURGE_OUT="$(PATH="$UNINSTALL_MOCK/bin:$PATH" perform_uninstall \
  "$FAKE_C/data" 1 "$FAKE_C/kerosene" "$FAKE_C/kerosene.service" "$FAKE_C/dropin" \
  "$FAKE_C/kerosene-listen-check.service" "$FAKE_C/kerosene-listen-check.timer" \
  "$FAKE_C/avahi-daemon.conf" "$FAKE_C/avahi-daemon.conf.kerosene-bak" \
  "$FAKE_C/etc-tls" <<< "$FAKE_C/data")"
[[ ! -e "$FAKE_C/kerosene" ]]
[[ ! -e "$FAKE_C/kerosene.service" ]]
[[ ! -e "$FAKE_C/kerosene-listen-check.service" ]]
[[ ! -e "$FAKE_C/kerosene-listen-check.timer" ]]
[[ ! -e "$FAKE_C/dropin" ]]
[[ ! -e "$FAKE_C/data" ]]
[[ -f "$FAKE_C/etc-tls/ca.crt" ]]
grep -qF "sudo rm -rf $FAKE_C/etc-tls" <<< "$PURGE_OUT"
[[ "$(stat -c %a "$FAKE_C/etc-tls")" == 700 ]]
[[ "$(stat -c %a "$FAKE_C/etc-tls/server.key")" == 600 ]]
[[ "$(grep -E '^(chown|userdel|groupdel) ' "$UNINSTALL_MOCK/state/calls.log")" == \
  "chown -R root:root -- $FAKE_C/etc-tls"$'\n''userdel kerosene'$'\n''groupdel kerosene' ]]

# 8e. --uninstall --purge on an empty data directory with exact path confirmation: allowed.
FAKE_EMPTY="$UNINSTALL_MOCK/case_empty"
setup_fake_install "$FAKE_EMPTY"
rm -f "$FAKE_EMPTY/data/vault.header"
PATH="$UNINSTALL_MOCK/bin:$PATH" perform_uninstall \
  "$FAKE_EMPTY/data" 1 "$FAKE_EMPTY/kerosene" "$FAKE_EMPTY/kerosene.service" "$FAKE_EMPTY/dropin" \
  "$FAKE_EMPTY/kerosene-listen-check.service" "$FAKE_EMPTY/kerosene-listen-check.timer" \
  "$FAKE_EMPTY/avahi-daemon.conf" "$FAKE_EMPTY/avahi-daemon.conf.kerosene-bak" \
  "$FAKE_EMPTY/etc-tls" <<< "$FAKE_EMPTY/data" >/dev/null
[[ ! -e "$FAKE_EMPTY/data" ]]

# 9. --upgrade migration of 1.2.x 10-install.conf (--auto-listen, --keep-listen,
#    hand-written override.conf, stale IP, custom flags, and mDNS check).
UPG_MOCK="$MOCK_BIN/upgrade"
mkdir -p "$UPG_MOCK"
cat > "$UPG_MOCK/kerosene" <<'EOF'
#!/usr/bin/env bash
echo "iface=eth0"
echo "listen=192.168.1.20:8443"
exit 0
EOF
chmod +x "$UPG_MOCK/kerosene"

# 9a. 1.2.0-shaped 10-install.conf (with 127.0.0.1 + detected IP, custom --data, ReadWritePaths, tailscaled)
#     migrated with --auto-listen (auto_mode=yes): removes --listen, preserves --data/ReadWritePaths/tailscaled, creates backup.
D_MIG="$UPG_MOCK/case_mig"
mkdir -p "$D_MIG"
cat > "$D_MIG/10-install.conf" <<'EOF'
[Unit]
After=tailscaled.service
Wants=tailscaled.service

[Service]
ExecStart=
ExecStart=/usr/local/bin/kerosene --data /srv/vault serve --listen 127.0.0.1:8443 --listen 192.168.1.20:8443 --listen [fd7a:115c:a1e0::1]:8443
ReadWritePaths=/srv/vault
EOF
ORIG_MIG_HASH="$(sha256sum "$D_MIG/10-install.conf" | awk '{print $1}')"
OUT_MIG="$(maybe_migrate_install_dropin "$D_MIG" "yes" "$UPG_MOCK/kerosene")"
grep -q "Switched $D_MIG/10-install.conf to automatic address detection" <<< "$OUT_MIG"
[[ -f "$D_MIG/10-install.conf.kerosene-bak" ]]
[[ "$(sha256sum "$D_MIG/10-install.conf.kerosene-bak" | awk '{print $1}')" == "$ORIG_MIG_HASH" ]]
refute grep -q -- '--listen' "$D_MIG/10-install.conf"
grep -q '^After=tailscaled.service$' "$D_MIG/10-install.conf"
grep -q '^Wants=tailscaled.service$' "$D_MIG/10-install.conf"
grep -q '^ExecStartPre=+/usr/local/bin/kerosene detect-listen --port 8443 --extra \[fd7a:115c:a1e0::1\]:8443$' "$D_MIG/10-install.conf"
grep -q '^ExecStart=/usr/local/bin/kerosene --data /srv/vault serve$' "$D_MIG/10-install.conf"
grep -q '^ReadWritePaths=/srv/vault$' "$D_MIG/10-install.conf"

# 9b. 1.2.0-shaped 10-install.conf (detected LAN IP only, exact v1.2.0 install.sh output)
#     kept untouched with --keep-listen (auto_mode=no), then migrated with --auto-listen (auto_mode=yes).
D_V12="$UPG_MOCK/case_v12"
mkdir -p "$D_V12"
cat > "$D_V12/10-install.conf" <<'EOF'
[Service]
ExecStart=
ExecStart=/usr/local/bin/kerosene --data /var/lib/kerosene serve --listen 192.168.1.20:8443
EOF
ORIG_V12_HASH="$(sha256sum "$D_V12/10-install.conf" | awk '{print $1}')"
OUT_KEEP="$(maybe_migrate_install_dropin "$D_V12" "no" "$UPG_MOCK/kerosene")"
grep -q "Keeping explicit --listen" <<< "$OUT_KEEP"
[[ "$(sha256sum "$D_V12/10-install.conf" | awk '{print $1}')" == "$ORIG_V12_HASH" ]]
[[ ! -e "$D_V12/10-install.conf.kerosene-bak" ]]

OUT_AUTO="$(maybe_migrate_install_dropin "$D_V12" "yes" "$UPG_MOCK/kerosene")"
grep -q "Switched $D_V12/10-install.conf to automatic address detection" <<< "$OUT_AUTO"
[[ -f "$D_V12/10-install.conf.kerosene-bak" ]]
refute grep -q -- '--listen' "$D_V12/10-install.conf"
grep -q '^ExecStart=/usr/local/bin/kerosene --data /var/lib/kerosene serve$' "$D_V12/10-install.conf"

# 9c. Hand-written override.conf (from `systemctl edit`): untouched even with --auto-listen, prints hint.
D_OVR="$UPG_MOCK/case_override"
mkdir -p "$D_OVR"
cat > "$D_OVR/override.conf" <<'EOF'
[Service]
ExecStart=
ExecStart=/usr/local/bin/kerosene --data /var/lib/kerosene serve --listen 192.168.1.20:8443
EOF
ORIG_OVR_HASH="$(sha256sum "$D_OVR/override.conf" | awk '{print $1}')"
OUT_OVR="$(maybe_migrate_install_dropin "$D_OVR" "yes" "$UPG_MOCK/kerosene")"
[[ "$(sha256sum "$D_OVR/override.conf" | awk '{print $1}')" == "$ORIG_OVR_HASH" ]]
[[ ! -e "$D_OVR/override.conf.kerosene-bak" ]]
grep -q "leaving custom drop-in $D_OVR/override.conf untouched" <<< "$OUT_OVR"
grep -q "kerosene-listen-check.timer" <<< "$OUT_OVR"

# 9d. 10-install.conf with a stale IP (differs from detected): untouched even with --auto-listen, prints one-line hint.
D_STALE="$UPG_MOCK/case_stale"
mkdir -p "$D_STALE"
cat > "$D_STALE/10-install.conf" <<'EOF'
[Service]
ExecStart=
ExecStart=/usr/local/bin/kerosene --data /var/lib/kerosene serve --listen 192.168.1.99:8443
EOF
ORIG_STALE_HASH="$(sha256sum "$D_STALE/10-install.conf" | awk '{print $1}')"
OUT_STALE="$(maybe_migrate_install_dropin "$D_STALE" "yes" "$UPG_MOCK/kerosene")"
[[ "$(sha256sum "$D_STALE/10-install.conf" | awk '{print $1}')" == "$ORIG_STALE_HASH" ]]
[[ ! -e "$D_STALE/10-install.conf.kerosene-bak" ]]
grep -q "differs from detected" <<< "$OUT_STALE"
grep -q "kerosene-listen-check.timer" <<< "$OUT_STALE"

# 9e. 10-install.conf with extra custom serve flag (--backup-dir): untouched even with --auto-listen.
D_CUSTOM="$UPG_MOCK/case_custom"
mkdir -p "$D_CUSTOM"
cat > "$D_CUSTOM/10-install.conf" <<'EOF'
[Service]
ExecStart=
ExecStart=/usr/local/bin/kerosene --data /var/lib/kerosene serve --listen 192.168.1.20:8443 --backup-dir /mnt/bk
EOF
ORIG_CUSTOM_HASH="$(sha256sum "$D_CUSTOM/10-install.conf" | awk '{print $1}')"
OUT_CUSTOM="$(maybe_migrate_install_dropin "$D_CUSTOM" "yes" "$UPG_MOCK/kerosene")"
[[ "$(sha256sum "$D_CUSTOM/10-install.conf" | awk '{print $1}')" == "$ORIG_CUSTOM_HASH" ]]
[[ ! -e "$D_CUSTOM/10-install.conf.kerosene-bak" ]]
grep -q "extra serve flag" <<< "$OUT_CUSTOM"

# 9f. check_and_configure_mdns honors --configure-avahi (yes) and --no-configure-avahi (no).
UPG_AVAHI="$UPG_MOCK/avahi-daemon.conf"
UPG_AVAHI_BAK="$UPG_MOCK/avahi-daemon.conf.kerosene-bak"
cat > "$UPG_AVAHI" <<'EOF'
[server]
use-ipv4=yes
#allow-interfaces=eth0
EOF
printf 'mybox\n' > "$UPG_MOCK/hostname"
PATH="$MDNS_MOCK/bin:$PATH" MOCK_MDNS=avahi check_and_configure_mdns "eth0" "no" "$UPG_AVAHI" "$UPG_AVAHI_BAK" "$UPG_MOCK/hostname" >/dev/null
refute avahi_has_allow_interface "eth0" "$UPG_AVAHI"
[[ ! -e "$UPG_AVAHI_BAK" ]]
PATH="$MDNS_MOCK/bin:$PATH" MOCK_MDNS=avahi check_and_configure_mdns "eth0" "yes" "$UPG_AVAHI" "$UPG_AVAHI_BAK" "$UPG_MOCK/hostname" >/dev/null
avahi_has_allow_interface "eth0" "$UPG_AVAHI"
[[ -f "$UPG_AVAHI_BAK" ]]

echo "install_sh_test: all checks passed"
