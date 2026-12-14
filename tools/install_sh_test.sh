#!/usr/bin/env bash
# Offline unit tests for dist/install.sh: syntax, private LAN address
# classification, default-route & virtual-interface filtering, startup wait,
# and setup output extraction.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
INSTALL_SH="$ROOT/dist/install.sh"

bash -n "$INSTALL_SH"
"$INSTALL_SH" --help | grep -q "detected LAN IP on 8443"

HELPER_FILE="$(mktemp)"
MOCK_BIN="$(mktemp -d)"
trap 'rm -rf "$HELPER_FILE" "$MOCK_BIN"' EXIT

# Source only the helper functions from dist/install.sh (up to DROPIN_DIR=).
awk '/^is_private_lan_v4\(\)/{f=1} /^DROPIN_DIR=/{f=0} f' "$INSTALL_SH" > "$HELPER_FILE"
# shellcheck source=/dev/null
source "$HELPER_FILE"

# 1. RFC 1918 IPv4 and IPv6 ULA classification (matches crates/kerosene-server/src/net.rs).
for ok in 10.0.0.1 10.255.255.254 172.16.0.1 172.20.5.6 172.31.255.254 192.168.0.1 192.168.1.20; do
  is_private_lan_v4 "$ok"
done
for no in 127.0.0.1 169.254.1.1 100.64.0.1 100.100.100.100 100.127.255.254 172.15.255.255 172.32.0.1 8.8.8.8 1.1.1.1 0.0.0.0 192.169.0.1 10.0.0.1.2 10.0.0.256 ""; do
  ! is_private_lan_v4 "$no"
done

for ok in fc00::1 fc12::abcd fd00::1 fd7a:115c:a1e0::1 fdff:ffff::1 FD12:3456::1; do
  is_private_lan_v6 "$ok"
done
for no in ::1 :: fe80::1 2001:db8::1 fc::1 fd::1 fbff::1 ff02::1 ::ffff:192.168.1.2 ""; do
  ! is_private_lan_v6 "$no"
done

# 2. Virtual, bridge, container, and VPN interface filtering.
for skip in lo docker0 br-deadbeef1234 virbr0 veth9a8b7c podman0 cni-podman0 tailscale0 wg0 tun0 dummy0 lxdbr0 incusbr0 vboxnet0; do
  is_skipped_iface "$skip"
done
for keep in eth0 ens3 enp3s0 wlan0 wlp2s0 eno1; do
  ! is_skipped_iface "$keep"
done

# 3. LAN detection scenarios with mocked `ip`.
cat > "$MOCK_BIN/ip" <<'EOF'
#!/usr/bin/env bash
case "${MOCK_SCENARIO}" in
  homelab_docker_ula_wifi)
    if [[ "$*" == *"route get 1.1.1.1"* ]]; then
      echo "1.1.1.1 via 192.168.1.1 dev eth0 src 192.168.1.20 uid 0"
    elif [[ "$*" == *"dev eth0"* && "$*" == *"-4"* ]]; then
      echo "2: eth0    inet 192.168.1.20/24 brd 192.168.1.255 scope global dynamic eth0\\"
    elif [[ "$*" == *"dev eth0"* && "$*" == *"-6"* ]]; then
      echo "2: eth0    inet6 2001:db8::20/64 scope global dynamic \\"
      echo "2: eth0    inet6 fd00:1234::20/64 scope global dynamic mngtmpaddr noprefixroute \\"
      echo "2: eth0    inet6 fd00:1234::temp/64 scope global temporary dynamic \\"
    fi
    ;;
  vpn_default_route)
    if [[ "$*" == *"route get 1.1.1.1"* ]]; then
      echo "1.1.1.1 dev wg0 src 10.66.0.2 uid 0"
    elif [[ "$*" == *"route show default"* ]]; then
      echo "default dev wg0"
    elif [[ "$*" == *"-o addr show scope global up"* ]]; then
      echo "2: eth0    inet 192.168.1.20/24 scope global eth0\\"
      echo "3: docker0    inet 172.17.0.1/16 scope global docker0\\"
      echo "4: virbr0    inet 192.168.122.1/24 scope global virbr0\\"
      echo "5: wg0    inet 10.66.0.2/32 scope global wg0\\"
    elif [[ "$*" == *"dev eth0"* && "$*" == *"-4"* ]]; then
      echo "2: eth0    inet 192.168.1.20/24 scope global eth0\\"
    fi
    ;;
  airgapped_two_nics)
    if [[ "$*" == *"-o addr show scope global up"* ]]; then
      echo "2: eth0    inet 192.168.1.20/24 scope global eth0\\"
      echo "3: eth1    inet 10.0.0.5/24 scope global eth1\\"
      echo "4: docker0    inet 172.17.0.1/16 scope global docker0\\"
    elif [[ "$*" == *"dev eth0"* && "$*" == *"-4"* ]]; then
      echo "2: eth0    inet 192.168.1.20/24 scope global eth0\\"
    elif [[ "$*" == *"dev eth1"* && "$*" == *"-4"* ]]; then
      echo "3: eth1    inet 10.0.0.5/24 scope global eth1\\"
    fi
    ;;
  public_vps_only)
    if [[ "$*" == *"route get 1.1.1.1"* ]]; then
      echo "1.1.1.1 via 203.0.113.1 dev eth0 src 203.0.113.5 uid 0"
    elif [[ "$*" == *"-o addr show scope global up"* ]]; then
      echo "2: eth0    inet 203.0.113.5/24 scope global eth0\\"
      echo "3: tailscale0    inet 100.64.12.34/32 scope global tailscale0\\"
      echo "4: docker0    inet 172.17.0.1/16 scope global docker0\\"
    elif [[ "$*" == *"dev eth0"* && "$*" == *"-4"* ]]; then
      echo "2: eth0    inet 203.0.113.5/24 scope global eth0\\"
    fi
    ;;
esac
EOF
chmod +x "$MOCK_BIN/ip"

PATH="$MOCK_BIN:$PATH" MOCK_SCENARIO=homelab_docker_ula_wifi detect_lan_listen_addrs ""
[[ "$DETECTED_IFACE" == "eth0" ]]
[[ "${#DETECTED_LISTENS[@]}" -eq 2 ]]
[[ "${DETECTED_LISTENS[0]}" == "192.168.1.20:8443" ]]
[[ "${DETECTED_LISTENS[1]}" == "[fd00:1234::20]:8443" ]]

PATH="$MOCK_BIN:$PATH" MOCK_SCENARIO=vpn_default_route detect_lan_listen_addrs ""
[[ "$DETECTED_IFACE" == "eth0" ]]
[[ "${#DETECTED_LISTENS[@]}" -eq 1 ]]
[[ "${DETECTED_LISTENS[0]}" == "192.168.1.20:8443" ]]

RC=0
PATH="$MOCK_BIN:$PATH" MOCK_SCENARIO=airgapped_two_nics detect_lan_listen_addrs "" || RC=$?
[[ "$RC" -eq 1 ]]
[[ "${#AMBIGUOUS_CANDIDATES[@]}" -eq 2 ]]
[[ "${AMBIGUOUS_CANDIDATES[0]}" == "192.168.1.20:8443 (eth0)" ]]
[[ "${AMBIGUOUS_CANDIDATES[1]}" == "10.0.0.5:8443 (eth1)" ]]

RC=0
PATH="$MOCK_BIN:$PATH" MOCK_SCENARIO=public_vps_only detect_lan_listen_addrs "" || RC=$?
[[ "$RC" -eq 1 ]]
[[ "${#AMBIGUOUS_CANDIDATES[@]}" -eq 0 ]]

# 4. expected_listen_count under pipefail (0, 1, and 2 --listen flags).
cat > "$MOCK_BIN/systemctl" <<'EOF'
#!/usr/bin/env bash
case "${MOCK_CASE:-one}" in
  zero) echo "{ path=/usr/local/bin/kerosene ; argv[]=/usr/local/bin/kerosene serve ; }" ;;
  one)  echo "{ path=/usr/local/bin/kerosene ; argv[]=/usr/local/bin/kerosene serve --listen 192.168.1.20:8443 ; }" ;;
  two)  echo "{ path=/usr/local/bin/kerosene ; argv[]=/usr/local/bin/kerosene serve --listen 192.168.1.20:8443 --listen [fd00::1]:8443 ; }" ;;
esac
EOF
chmod +x "$MOCK_BIN/systemctl"
[[ "$(PATH="$MOCK_BIN:$PATH" MOCK_CASE=zero expected_listen_count)" == "1" ]]
[[ "$(PATH="$MOCK_BIN:$PATH" MOCK_CASE=one expected_listen_count)" == "1" ]]
[[ "$(PATH="$MOCK_BIN:$PATH" MOCK_CASE=two expected_listen_count)" == "2" ]]

# 5. wait_for_startup: healthy dual-listen, early exit (auto-restart), and InvocationID rollover.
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

Add a device: scan this code, or open https://192.168.1.20:8443/setup#fp=aabbccdd
████████
█ ████ █
████████
sandbox: landlock PartiallyEnforced, seccomp denies 58 system calls
listening on https://192.168.1.20:8443
listening on https://[fd00::1]:8443
LOG
fi
EOF
chmod +x "$MOCK_BIN/systemctl" "$MOCK_BIN/journalctl"

STARTUP_LOGS=""
PATH="$MOCK_BIN:$PATH" wait_for_startup "inv1" 2
grep -q '^listening on https://192.168.1.20:8443$' <<< "$STARTUP_LOGS"
grep -q '^listening on https://\[fd00::1\]:8443$' <<< "$STARTUP_LOGS"

if PATH="$MOCK_BIN:$PATH" MOCK_ACTIVE=activating MOCK_SUB=auto-restart wait_for_startup "inv1" 1 2>"$MOCK_BIN/err.txt"; then
  echo "FAIL: expected auto-restart to fail" >&2; exit 1
fi
grep -q "exited during startup" "$MOCK_BIN/err.txt"
grep -q "InvocationID inv1" "$MOCK_BIN/err.txt"

if PATH="$MOCK_BIN:$PATH" MOCK_INVOCATION=inv2 wait_for_startup "inv1" 1 2>"$MOCK_BIN/err2.txt"; then
  echo "FAIL: expected changed InvocationID to fail" >&2; exit 1
fi
grep -q "exited during startup" "$MOCK_BIN/err2.txt"

# 6. CA fingerprint parsing from `kerosene tls show` and QR extraction from journal.
TLS_SHOW_OUT=$'CA certificate: /var/lib/kerosene/tls/ca.crt\nfingerprint:    AA:BB:CC:DD\nnames:          localhost, 192.168.1.20'
FP="$(printf '%s\n' "$TLS_SHOW_OUT" | awk '$1 == "fingerprint:" {print $2; exit}')"
[[ "$FP" == "AA:BB:CC:DD" ]]
QR="$(printf '%s\n' "$STARTUP_LOGS" | awk '
  /^Add a device:/ { show = 1 }
  /^sandbox:|^backups:|^listening on https:\/\// { show = 0 }
  show { print }
')"
grep -q '^Add a device: scan this code' <<< "$QR"
grep -q '████████' <<< "$QR"
! grep -q '^sandbox:' <<< "$QR"

# 7. install.sh invokes `kerosene doctor` at the end of install and upgrade.
grep -q '^run_doctor()' "$INSTALL_SH"
[[ "$(grep -c '^[[:space:]]*run_doctor$' "$INSTALL_SH")" -ge 3 ]]

# 8. --uninstall and --purge argument validation, safety checks, and file/user actions.
"$INSTALL_SH" --help | grep -q -- '--uninstall'
"$INSTALL_SH" --help | grep -q -- '--purge'

RC=0
"$INSTALL_SH" --purge 2>/dev/null || RC=$?
[[ "$RC" -eq 2 ]]

RC=0
"$INSTALL_SH" --uninstall --upgrade 2>/dev/null || RC=$?
[[ "$RC" -eq 2 ]]

for bad_dir in "" "/" "/var" "/var/lib" "/etc" "/home" "var/lib/kerosene" "/var/lib/kerosene/../other"; do
  ! is_safe_purge_dir "$bad_dir"
done
for good_dir in "/var/lib/kerosene" "/srv/kerosene-vault" "/tmp/kerosene-test-data"; do
  is_safe_purge_dir "$good_dir"
done

UNINSTALL_MOCK="$MOCK_BIN/uninstall"
mkdir -p "$UNINSTALL_MOCK/bin" "$UNINSTALL_MOCK/state"
cat > "$UNINSTALL_MOCK/bin/systemctl" <<EOF
#!/usr/bin/env bash
printf 'systemctl %s\n' "\$*" >> "$UNINSTALL_MOCK/state/calls.log"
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
chmod +x "$UNINSTALL_MOCK/bin/"*

setup_fake_install() {
  local root="$1"
  rm -rf "$root"
  mkdir -p "$root/dropin" "$root/data"
  printf 'bin' > "$root/kerosene"
  printf '[Unit]\n' > "$root/kerosene.service"
  printf '[Service]\n' > "$root/dropin/10-install.conf"
  printf 'hdr' > "$root/data/vault.header"
  : > "$UNINSTALL_MOCK/state/calls.log"
}

# 8a. --uninstall without --purge: removes binary, unit, override; keeps data and user.
FAKE_A="$UNINSTALL_MOCK/case_a"
setup_fake_install "$FAKE_A"
PATH="$UNINSTALL_MOCK/bin:$PATH" perform_uninstall "$FAKE_A/data" 0 "$FAKE_A/kerosene" "$FAKE_A/kerosene.service" "$FAKE_A/dropin" >/dev/null
[[ ! -e "$FAKE_A/kerosene" ]]
[[ ! -e "$FAKE_A/kerosene.service" ]]
[[ ! -e "$FAKE_A/dropin" ]]
[[ -f "$FAKE_A/data/vault.header" ]]
grep -q '^systemctl stop kerosene.service$' "$UNINSTALL_MOCK/state/calls.log"
grep -q '^systemctl disable kerosene.service$' "$UNINSTALL_MOCK/state/calls.log"
grep -q '^systemctl daemon-reload$' "$UNINSTALL_MOCK/state/calls.log"
! grep -q '^userdel ' "$UNINSTALL_MOCK/state/calls.log"
! grep -q '^groupdel ' "$UNINSTALL_MOCK/state/calls.log"

# 8b. --uninstall --purge with wrong confirmation: aborts and removes nothing.
FAKE_B="$UNINSTALL_MOCK/case_b"
setup_fake_install "$FAKE_B"
if PATH="$UNINSTALL_MOCK/bin:$PATH" perform_uninstall "$FAKE_B/data" 1 "$FAKE_B/kerosene" "$FAKE_B/kerosene.service" "$FAKE_B/dropin" <<< "wrong-path" >/dev/null 2>&1; then
  echo "FAIL: expected wrong purge confirmation to abort" >&2; exit 1
fi
[[ -f "$FAKE_B/kerosene" ]]
[[ -f "$FAKE_B/kerosene.service" ]]
[[ -f "$FAKE_B/dropin/10-install.conf" ]]
[[ -f "$FAKE_B/data/vault.header" ]]
[[ ! -s "$UNINSTALL_MOCK/state/calls.log" ]]

# 8c. --uninstall --purge on a non-empty directory without vault.header: refused before prompt.
FAKE_NONVAULT="$UNINSTALL_MOCK/case_nonvault"
setup_fake_install "$FAKE_NONVAULT"
rm -f "$FAKE_NONVAULT/data/vault.header"
printf 'important' > "$FAKE_NONVAULT/data/other-file.txt"
if PATH="$UNINSTALL_MOCK/bin:$PATH" perform_uninstall "$FAKE_NONVAULT/data" 1 "$FAKE_NONVAULT/kerosene" "$FAKE_NONVAULT/kerosene.service" "$FAKE_NONVAULT/dropin" <<< "$FAKE_NONVAULT/data" >/dev/null 2>"$UNINSTALL_MOCK/nonvault.err"; then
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

# 8d. --uninstall --purge with vault.header and exact path confirmation: removes everything including data and user/group.
FAKE_C="$UNINSTALL_MOCK/case_c"
setup_fake_install "$FAKE_C"
PATH="$UNINSTALL_MOCK/bin:$PATH" perform_uninstall "$FAKE_C/data" 1 "$FAKE_C/kerosene" "$FAKE_C/kerosene.service" "$FAKE_C/dropin" <<< "$FAKE_C/data" >/dev/null
[[ ! -e "$FAKE_C/kerosene" ]]
[[ ! -e "$FAKE_C/kerosene.service" ]]
[[ ! -e "$FAKE_C/dropin" ]]
[[ ! -e "$FAKE_C/data" ]]
grep -q '^userdel kerosene$' "$UNINSTALL_MOCK/state/calls.log"
grep -q '^groupdel kerosene$' "$UNINSTALL_MOCK/state/calls.log"

# 8e. --uninstall --purge on an empty data directory with exact path confirmation: allowed.
FAKE_EMPTY="$UNINSTALL_MOCK/case_empty"
setup_fake_install "$FAKE_EMPTY"
rm -f "$FAKE_EMPTY/data/vault.header"
PATH="$UNINSTALL_MOCK/bin:$PATH" perform_uninstall "$FAKE_EMPTY/data" 1 "$FAKE_EMPTY/kerosene" "$FAKE_EMPTY/kerosene.service" "$FAKE_EMPTY/dropin" <<< "$FAKE_EMPTY/data" >/dev/null
[[ ! -e "$FAKE_EMPTY/data" ]]

# 9. --browser-setup help and flag conflict checks.
"$INSTALL_SH" --help | grep -q -- '--browser-setup'
for bad in "--browser-setup --upgrade" "--browser-setup --uninstall" "--browser-setup --no-init"; do
  RC=0
  # shellcheck disable=SC2086
  "$INSTALL_SH" $bad 2>/dev/null || RC=$?
  [[ "$RC" -eq 2 ]]
done

echo "install_sh_test: all checks passed"
