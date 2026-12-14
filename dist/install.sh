#!/usr/bin/env bash
# Installs or upgrades Kerosene as a hardened systemd service.
# Works from an extracted release tarball or from a built git checkout.
#
# Usage:
#   sudo ./install.sh [OPTIONS]
#
# Options:
#   --binary PATH      Path to kerosene binary (default: ./kerosene or target/release/kerosene)
#   --data DIR         Vault data directory (default: /var/lib/kerosene)
#   --listen ADDR      Listen address, e.g. 192.168.1.20:8443 (repeatable; default: detected LAN IP on 8443)
#   --tailscale        Also listen on this machine's Tailscale IPv6 address and order after tailscaled
#   --upgrade          Upgrade binary and unit only; keep existing config and vault untouched
#   --browser-setup    Start in setup mode and create the vault in the browser instead of `kerosene init`
#   --no-init          Skip interactive `kerosene init` (for scripted installs or restored vaults)
#   --uninstall        Stop/disable service and remove binary, unit and override (keeps data and user)
#   --purge            With --uninstall: also delete vault data directory and kerosene user (asks to confirm)
#   -h, --help         Show this help
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
BINARY=""
UNIT=""
DATA_DIR="/var/lib/kerosene"
DATA_DIR_EXPLICIT=0
LISTENS=()
USE_TAILSCALE=0
UPGRADE=0
BROWSER_SETUP=0
NO_INIT=0
UNINSTALL=0
PURGE=0

usage() {
  sed -n '2,18p' "$0" | sed 's/^# \{0,1\}//'
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --binary)
      [[ $# -ge 2 ]] || { echo "error: --binary requires a path" >&2; exit 2; }
      BINARY="$2"; shift 2 ;;
    --data)
      [[ $# -ge 2 ]] || { echo "error: --data requires a directory" >&2; exit 2; }
      DATA_DIR="$2"; DATA_DIR_EXPLICIT=1; shift 2 ;;
    --listen)
      [[ $# -ge 2 ]] || { echo "error: --listen requires HOST:PORT" >&2; exit 2; }
      LISTENS+=("$2"); shift 2 ;;
    --tailscale)
      USE_TAILSCALE=1; shift ;;
    --upgrade)
      UPGRADE=1; shift ;;
    --browser-setup)
      BROWSER_SETUP=1; shift ;;
    --no-init)
      NO_INIT=1; shift ;;
    --uninstall)
      UNINSTALL=1; shift ;;
    --purge)
      PURGE=1; shift ;;
    -h|--help)
      usage; exit 0 ;;
    *)
      echo "error: unknown option: $1" >&2
      usage >&2
      exit 2 ;;
  esac
done

if [[ "$PURGE" -eq 1 && "$UNINSTALL" -eq 0 ]]; then
  echo "error: --purge requires --uninstall" >&2
  usage >&2
  exit 2
fi
if [[ "$UNINSTALL" -eq 1 && "$UPGRADE" -eq 1 ]]; then
  echo "error: --uninstall cannot be combined with --upgrade" >&2
  usage >&2
  exit 2
fi
if [[ "$BROWSER_SETUP" -eq 1 && ( "$UPGRADE" -eq 1 || "$UNINSTALL" -eq 1 || "$NO_INIT" -eq 1 ) ]]; then
  echo "error: --browser-setup cannot be combined with --upgrade, --uninstall, or --no-init" >&2
  usage >&2
  exit 2
fi

if [[ "$(id -u)" -ne 0 ]]; then
  echo "error: run this installer with sudo or as root" >&2
  exit 1
fi

command -v systemctl >/dev/null 2>&1 || {
  echo "error: systemctl not found; this installer requires systemd" >&2
  exit 1
}

if [[ "$UNINSTALL" -eq 0 ]]; then
  # Locate binary: explicit flag -> next to script (tarball) -> repo build output.
  if [[ -z "$BINARY" ]]; then
    if [[ -x "$SCRIPT_DIR/kerosene" ]]; then
      BINARY="$SCRIPT_DIR/kerosene"
    elif [[ -x "$SCRIPT_DIR/../target/release/kerosene" ]]; then
      BINARY="$SCRIPT_DIR/../target/release/kerosene"
    else
      echo "error: kerosene binary not found. Pass --binary PATH or run \`cargo build --release -p kerosene\` first." >&2
      exit 1
    fi
  fi
  [[ -x "$BINARY" ]] || { echo "error: binary is not executable: $BINARY" >&2; exit 1; }

  # Locate unit file: next to script (both tarball and dist/kerosene.service).
  if [[ -f "$SCRIPT_DIR/kerosene.service" ]]; then
    UNIT="$SCRIPT_DIR/kerosene.service"
  else
    echo "error: kerosene.service not found next to $0" >&2
    exit 1
  fi
fi

# Match crates/kerosene-server/src/net.rs private ranges, excluding loopback and link-local:
# RFC 1918 IPv4 (10/8, 172.16/12, 192.168/16) and IPv6 ULA (fc00::/7).
is_private_lan_v4() {
  local ip="$1"
  local a b c d
  IFS=. read -r a b c d <<< "$ip"
  [[ "$a" =~ ^[0-9]+$ && "$b" =~ ^[0-9]+$ && "$c" =~ ^[0-9]+$ && "$d" =~ ^[0-9]+$ ]] || return 1
  (( 10#$a <= 255 && 10#$b <= 255 && 10#$c <= 255 && 10#$d <= 255 )) || return 1
  if (( 10#$a == 10 )); then
    return 0
  elif (( 10#$a == 172 && 10#$b >= 16 && 10#$b <= 31 )); then
    return 0
  elif (( 10#$a == 192 && 10#$b == 168 )); then
    return 0
  fi
  return 1
}

is_private_lan_v6() {
  local ip="${1,,}"
  [[ "$ip" =~ ^f[cd][0-9a-f]{2}: ]]
}

is_skipped_iface() {
  local dev="$1"
  case "$dev" in
    lo|docker*|br-*|virbr*|veth*|podman*|cni*|flannel*|cali*|kube*|lxcbr*|lxdbr*|incusbr*|mpqemubr*|vboxnet*|vmnet*|tailscale*|wg*|tun*|tap*|zt*|dummy*)
      return 0 ;;
  esac
  if [[ -e "/sys/class/net/$dev" ]]; then
    if [[ -d "/sys/class/net/$dev/bridge" ]]; then
      return 0
    fi
    local target
    target="$(readlink -f "/sys/class/net/$dev" 2>/dev/null || true)"
    if [[ "$target" == /sys/devices/virtual/* ]]; then
      return 0
    fi
  fi
  return 1
}

# Look up the interface carrying the default route via the kernel routing table
# (local lookup only; sends no packets).
default_route_info() {
  local line dev src
  line="$(ip -4 route get 1.1.1.1 2>/dev/null | head -n 1 || true)"
  dev="$(printf '%s\n' "$line" | awk '{for (i=1; i<=NF; i++) if ($i=="dev") {print $(i+1); exit}}')"
  src="$(printf '%s\n' "$line" | awk '{for (i=1; i<=NF; i++) if ($i=="src") {print $(i+1); exit}}')"
  if [[ -n "$dev" ]] && ! is_skipped_iface "$dev"; then
    printf '%s %s\n' "$dev" "$src"
    return 0
  fi

  line="$(ip -6 route get 2606:4700:4700::1111 2>/dev/null | head -n 1 || true)"
  dev="$(printf '%s\n' "$line" | awk '{for (i=1; i<=NF; i++) if ($i=="dev") {print $(i+1); exit}}')"
  if [[ -n "$dev" ]] && ! is_skipped_iface "$dev"; then
    printf '%s \n' "$dev"
    return 0
  fi

  while IFS= read -r dev; do
    if [[ -n "$dev" ]] && ! is_skipped_iface "$dev"; then
      printf '%s \n' "$dev"
      return 0
    fi
  done < <(ip -4 route show default 2>/dev/null | awk '{for (i=1; i<=NF; i++) if ($i=="dev") {print $(i+1); break}}')

  while IFS= read -r dev; do
    if [[ -n "$dev" ]] && ! is_skipped_iface "$dev"; then
      printf '%s \n' "$dev"
      return 0
    fi
  done < <(ip -6 route show default 2>/dev/null | awk '{for (i=1; i<=NF; i++) if ($i=="dev") {print $(i+1); break}}')

  return 1
}

# Collect private LAN addresses on one interface:
# sets IFACE_V4 (array of RFC 1918 IPv4s) and IFACE_V6 (array of non-temporary ULAs).
collect_iface_private_addrs() {
  local dev="$1"
  local exclude_ip="${2:-}"
  local addr ip key
  local -A seen=()
  IFACE_V4=()
  IFACE_V6=()

  while IFS= read -r addr; do
    ip="${addr%%/*}"
    [[ -n "$ip" && "$ip" != "$exclude_ip" ]] || continue
    if is_private_lan_v4 "$ip" && [[ -z "${seen[$ip]+x}" ]]; then
      seen["$ip"]=1
      IFACE_V4+=("$ip")
    fi
  done < <(ip -o -4 addr show dev "$dev" scope global up 2>/dev/null | awk '{print $4}')

  while IFS= read -r addr; do
    ip="${addr%%/*}"
    key="${ip,,}"
    [[ -n "$ip" && "$key" != "${exclude_ip,,}" ]] || continue
    if is_private_lan_v6 "$ip" && [[ -z "${seen[$key]+x}" ]]; then
      seen["$key"]=1
      IFACE_V6+=("$ip")
    fi
  done < <(ip -o -6 addr show dev "$dev" scope global up -tentative -deprecated -dadfailed 2>/dev/null \
    | awk '{for (i=5; i<=NF; i++) if ($i=="temporary") next; print $4}')
}

# Choose private LAN listen address(es) on port 8443.
# Sets DETECTED_IFACE, DETECTED_LISTENS (on unambiguous match), and
# AMBIGUOUS_CANDIDATES (non-empty when multiple choices remain unclear).
# Returns 0 when unambiguous, 1 when none or ambiguous.
detect_lan_listen_addrs() {
  local exclude_ip="${1:-}"
  local def_line def_dev def_src ip dev
  local -A seen_dev=()
  local non_virt_devs=()
  local candidate_devs=()
  local all_candidates=()

  DETECTED_IFACE=""
  DETECTED_LISTENS=()
  AMBIGUOUS_CANDIDATES=()

  command -v ip >/dev/null 2>&1 || {
    echo "error: \`ip\` (iproute2) not found; rerun with --listen ADDR:8443" >&2
    return 2
  }

  # 1. Prefer the interface carrying the default route.
  def_line="$(default_route_info || true)"
  if [[ -n "$def_line" ]]; then
    read -r def_dev def_src <<< "$def_line"
    collect_iface_private_addrs "$def_dev" "$exclude_ip"
    # If the default-route interface has multiple private IPv4s, prefer its route src.
    if [[ "${#IFACE_V4[@]}" -gt 1 && -n "$def_src" ]]; then
      for ip in "${IFACE_V4[@]}"; do
        if [[ "$ip" == "$def_src" ]]; then
          IFACE_V4=("$def_src")
          break
        fi
      done
    fi
    if [[ "${#IFACE_V4[@]}" -le 1 && "${#IFACE_V6[@]}" -le 1 && $(( ${#IFACE_V4[@]} + ${#IFACE_V6[@]} )) -ge 1 ]]; then
      DETECTED_IFACE="$def_dev"
      for ip in "${IFACE_V4[@]}"; do
        DETECTED_LISTENS+=("${ip}:8443")
      done
      for ip in "${IFACE_V6[@]}"; do
        DETECTED_LISTENS+=("[${ip}]:8443")
      done
      return 0
    elif [[ $(( ${#IFACE_V4[@]} + ${#IFACE_V6[@]} )) -gt 1 ]]; then
      for ip in "${IFACE_V4[@]}"; do
        AMBIGUOUS_CANDIDATES+=("${ip}:8443 ($def_dev)")
      done
      for ip in "${IFACE_V6[@]}"; do
        AMBIGUOUS_CANDIDATES+=("[${ip}]:8443 ($def_dev)")
      done
      return 1
    fi
  fi

  # 2. Fallback (e.g. no default route, or default route is on a VPN/public NIC):
  # inspect UP non-virtual interfaces and succeed only if exactly one has private addresses.
  while IFS= read -r dev; do
    dev="${dev%%@*}"
    [[ -n "$dev" ]] || continue
    if ! is_skipped_iface "$dev" && [[ -z "${seen_dev[$dev]+x}" ]]; then
      seen_dev["$dev"]=1
      non_virt_devs+=("$dev")
    fi
  done < <(ip -o addr show scope global up 2>/dev/null | awk '{print $2}')

  for dev in "${non_virt_devs[@]}"; do
    collect_iface_private_addrs "$dev" "$exclude_ip"
    if [[ $(( ${#IFACE_V4[@]} + ${#IFACE_V6[@]} )) -ge 1 ]]; then
      candidate_devs+=("$dev")
      for ip in "${IFACE_V4[@]}"; do
        all_candidates+=("${ip}:8443 ($dev)")
      done
      for ip in "${IFACE_V6[@]}"; do
        all_candidates+=("[${ip}]:8443 ($dev)")
      done
    fi
  done

  if [[ "${#candidate_devs[@]}" -eq 1 ]]; then
    dev="${candidate_devs[0]}"
    collect_iface_private_addrs "$dev" "$exclude_ip"
    if [[ "${#IFACE_V4[@]}" -le 1 && "${#IFACE_V6[@]}" -le 1 ]]; then
      DETECTED_IFACE="$dev"
      for ip in "${IFACE_V4[@]}"; do
        DETECTED_LISTENS+=("${ip}:8443")
      done
      for ip in "${IFACE_V6[@]}"; do
        DETECTED_LISTENS+=("[${ip}]:8443")
      done
      return 0
    fi
  fi

  AMBIGUOUS_CANDIDATES=("${all_candidates[@]}")
  return 1
}

expected_listen_count() {
  local exec_line count
  exec_line="$(systemctl show -p ExecStart --value kerosene.service 2>/dev/null || true)"
  count="$(printf '%s\n' "$exec_line" | { grep -o -- '--listen' || true; } | wc -l | tr -d '[:space:]')"
  if [[ -z "$count" || "$count" -lt 1 ]]; then
    count=1
  fi
  printf '%s\n' "$count"
}

STARTUP_LOGS=""
wait_for_startup() {
  local invocation_id="$1"
  local expected_listens="$2"
  local deadline=$((SECONDS + 30))
  local cur_invocation active_state sub_state logs listening_count

  if [[ -z "$invocation_id" ]]; then
    echo "error: could not determine InvocationID for kerosene.service" >&2
    return 1
  fi

  while (( SECONDS < deadline )); do
    cur_invocation="$(systemctl show -p InvocationID --value kerosene.service 2>/dev/null || true)"
    active_state="$(systemctl show -p ActiveState --value kerosene.service 2>/dev/null || true)"
    sub_state="$(systemctl show -p SubState --value kerosene.service 2>/dev/null || true)"

    if [[ "$cur_invocation" != "$invocation_id" \
          || "$active_state" == "failed" \
          || "$active_state" == "inactive" \
          || "$active_state" == "deactivating" \
          || "$sub_state" == "auto-restart" \
          || "$sub_state" == "dead" \
          || "$sub_state" == "failed" \
          || "$sub_state" == "exited" ]]; then
      sleep 0.2
      echo "error: kerosene.service exited during startup (state: ${active_state}/${sub_state})" >&2
      echo "Journal output for this start (InvocationID $invocation_id):" >&2
      journalctl --no-pager \
        _SYSTEMD_INVOCATION_ID="$invocation_id" + INVOCATION_ID="$invocation_id" >&2 || true
      return 1
    fi

    if [[ "$active_state" == "active" && "$sub_state" == "running" ]]; then
      logs="$(journalctl --no-pager -o cat _SYSTEMD_INVOCATION_ID="$invocation_id" 2>/dev/null || true)"
      listening_count="$(printf '%s\n' "$logs" | grep -c '^listening on https://' || true)"
      if (( listening_count >= expected_listens )); then
        cur_invocation="$(systemctl show -p InvocationID --value kerosene.service 2>/dev/null || true)"
        active_state="$(systemctl show -p ActiveState --value kerosene.service 2>/dev/null || true)"
        sub_state="$(systemctl show -p SubState --value kerosene.service 2>/dev/null || true)"
        if [[ "$cur_invocation" == "$invocation_id" && "$active_state" == "active" && "$sub_state" == "running" ]]; then
          STARTUP_LOGS="$logs"
          return 0
        fi
      fi
    fi

    sleep 0.25
  done

  echo "error: timed out after 30s waiting for kerosene.service to start listening" >&2
  echo "Journal output for this start (InvocationID $invocation_id):" >&2
  journalctl --no-pager \
    _SYSTEMD_INVOCATION_ID="$invocation_id" + INVOCATION_ID="$invocation_id" >&2 || true
  return 1
}

run_doctor() {
  local args=()
  if [[ "$DATA_DIR_EXPLICIT" -eq 1 || "$UPGRADE" -eq 0 ]]; then
    args+=(--data "$DATA_DIR")
  fi
  echo
  echo "== Running kerosene doctor"
  if ! /usr/local/bin/kerosene "${args[@]}" doctor; then
    echo "warning: kerosene doctor reported issues above" >&2
  fi
}

is_safe_purge_dir() {
  local dir="$1"
  [[ -n "$dir" && "$dir" == /* ]] || return 1
  # Reject relative traversal segments.
  case "$dir" in
    *"/.."*|*"/./"*|*"/.") return 1 ;;
  esac
  # Strip trailing slashes (keeping root as /).
  local clean="${dir%/}"
  [[ -n "$clean" ]] || return 1
  case "$clean" in
    /|/bin|/boot|/dev|/etc|/home|/lib|/lib64|/mnt|/opt|/proc|/root|/run|/sbin|/srv|/sys|/tmp|/usr|/var|/var/lib)
      return 1 ;;
  esac
  return 0
}

is_kerosene_or_empty_dir() {
  local dir="$1"
  if [[ ! -e "$dir" ]]; then
    return 0
  fi
  if [[ ! -d "$dir" ]]; then
    return 1
  fi
  if [[ -f "$dir/vault.header" ]]; then
    return 0
  fi
  if [[ -z "$(ls -A -- "$dir" 2>/dev/null)" ]]; then
    return 0
  fi
  is_setup_mode_dir "$dir"
}

# A browser-setup install whose vault was never created has no vault.header
# yet. Accept it only if it holds nothing but what setup mode writes, the
# same set Store::has_only_interrupted_setup_artifacts accepts.
is_setup_mode_dir() {
  local dir="$1" entry name
  [[ -f "$dir/setup-code" && ! -e "$dir/vault.header" ]] || return 1
  for entry in "$dir"/* "$dir"/.[!.]* "$dir"/..?*; do
    [[ -e "$entry" || -L "$entry" ]] || continue
    name="${entry##*/}"
    if [[ -L "$entry" ]]; then
      return 1
    fi
    case "$name" in
      tls)
        [[ -d "$entry" ]] || return 1 ;;
      blobs|staging)
        [[ -d "$entry" ]] || return 1
        [[ -z "$(find "$entry" ! -type d -print -quit 2>/dev/null)" ]] || return 1 ;;
      setup-code|kerosene.pid|index.db|index.db-wal|index.db-shm|vault.lock|vault.header.tmp)
        [[ -f "$entry" ]] || return 1 ;;
      *)
        return 1 ;;
    esac
  done
  return 0
}

detect_installed_data_dir() {
  local dropin_dir="$1"
  local exec_line=""
  if command -v systemctl >/dev/null 2>&1; then
    exec_line="$(systemctl show -p ExecStart --value kerosene.service 2>/dev/null || true)"
  fi
  if [[ -z "$exec_line" && -d "$dropin_dir" ]]; then
    exec_line="$(grep -h '^ExecStart=' "$dropin_dir"/*.conf 2>/dev/null | tail -n 1 || true)"
  fi
  printf '%s\n' "$exec_line" | awk '{
    for (i = 1; i <= NF; i++) {
      if ($i == "--data" && i + 1 <= NF) { print $(i + 1); exit }
      if (index($i, "--data=") == 1) { print substr($i, 8); exit }
    }
  }'
}

perform_uninstall() {
  local data_dir="$1"
  local purge="$2"
  local bin_dest="${3:-/usr/local/bin/kerosene}"
  local unit_dest="${4:-/etc/systemd/system/kerosene.service}"
  local dropin_dir="${5:-/etc/systemd/system/kerosene.service.d}"

  if [[ "$purge" -eq 1 ]]; then
    if ! is_safe_purge_dir "$data_dir"; then
      echo "error: refusing to purge unsafe data directory path: '$data_dir'" >&2
      return 1
    fi
    if ! is_kerosene_or_empty_dir "$data_dir"; then
      echo "error: refusing to purge '$data_dir': directory is not empty and has no vault.header" >&2
      return 1
    fi
    echo "WARNING: --purge will permanently delete all vault data in:"
    echo "  $data_dir"
    echo "and remove the 'kerosene' system user and group."
    echo "A purged vault can only be brought back from a backup; run \`kerosene backup DIR\` first if you want to keep your files."
    printf "Type '%s' to confirm permanent deletion: " "$data_dir"
    local confirm=""
    IFS= read -r confirm || confirm=""
    if [[ "$confirm" != "$data_dir" ]]; then
      echo "aborted: confirmation did not match '$data_dir'; nothing was removed." >&2
      return 1
    fi
  fi

  echo "== Stopping and disabling kerosene.service"
  systemctl stop kerosene.service 2>/dev/null || true
  systemctl disable kerosene.service 2>/dev/null || true

  echo "== Removing binary, unit, and systemd override"
  rm -f -- "$bin_dest" "$unit_dest"
  rm -rf -- "$dropin_dir"
  systemctl daemon-reload 2>/dev/null || true
  systemctl reset-failed kerosene.service 2>/dev/null || true

  if [[ "$purge" -eq 1 ]]; then
    echo "== Purging vault data directory and kerosene user/group"
    rm -rf -- "$data_dir"
    if id -u kerosene >/dev/null 2>&1; then
      userdel kerosene
    fi
    if getent group kerosene >/dev/null 2>&1; then
      groupdel kerosene
    fi
    echo "Kerosene uninstalled and purged (removed $data_dir and user/group 'kerosene')."
  else
    echo "Kerosene uninstalled."
    echo "  Kept vault data in: $data_dir"
    echo "  Kept system user/group: kerosene"
    echo "  To remove them as well, re-run with: sudo $0 --uninstall --purge --data $data_dir"
  fi
}

DROPIN_DIR="/etc/systemd/system/kerosene.service.d"
DROPIN="$DROPIN_DIR/10-install.conf"
HAS_DROPIN=0
if compgen -G "$DROPIN_DIR/*.conf" >/dev/null 2>&1; then
  HAS_DROPIN=1
fi

if [[ "$UNINSTALL" -eq 1 ]]; then
  if [[ "$DATA_DIR_EXPLICIT" -eq 0 ]]; then
    DETECTED_DATA="$(detect_installed_data_dir "$DROPIN_DIR" || true)"
    if [[ -n "$DETECTED_DATA" ]]; then
      DATA_DIR="$DETECTED_DATA"
    fi
  fi
  perform_uninstall "$DATA_DIR" "$PURGE" "/usr/local/bin/kerosene" "/etc/systemd/system/kerosene.service" "$DROPIN_DIR"
  exit 0
fi

# Resolve listen addresses before modifying the system on a fresh install.
TS6=""
if [[ "$UPGRADE" -eq 0 ]]; then
  if [[ "$USE_TAILSCALE" -eq 1 ]]; then
    command -v tailscale >/dev/null 2>&1 || {
      echo "error: --tailscale requested but \`tailscale\` is not installed" >&2
      exit 1
    }
    TS6="$(tailscale ip -6 2>/dev/null | head -n 1 || true)"
    [[ -n "$TS6" ]] || {
      echo "error: could not get a Tailscale IPv6 address (\`tailscale ip -6\`); is tailscaled up?" >&2
      exit 1
    }
  fi

  if [[ "${#LISTENS[@]}" -eq 0 && "$HAS_DROPIN" -eq 0 ]]; then
    DETECT_RC=0
    detect_lan_listen_addrs "$TS6" || DETECT_RC=$?
    if [[ "$DETECT_RC" -eq 2 ]]; then
      exit 1
    elif [[ "$DETECT_RC" -ne 0 ]]; then
      if [[ "${#AMBIGUOUS_CANDIDATES[@]}" -eq 0 ]]; then
        echo "error: no private LAN address found (RFC 1918 IPv4 or IPv6 ULA)." >&2
        echo "Rerun with --listen ADDR:8443, for example:" >&2
        echo "  sudo $0 --listen 192.168.1.20:8443" >&2
        exit 1
      else
        echo "error: multiple private LAN addresses found; refusing to guess:" >&2
        for c in "${AMBIGUOUS_CANDIDATES[@]}"; do
          echo "  $c" >&2
        done
        FIRST_EXAMPLE="${AMBIGUOUS_CANDIDATES[0]%% *}"
        echo "Rerun with --listen ADDR:8443 (repeatable), for example:" >&2
        echo "  sudo $0 --listen $FIRST_EXAMPLE" >&2
        exit 1
      fi
    else
      echo "== Using detected LAN address(es) on $DETECTED_IFACE: ${DETECTED_LISTENS[*]}"
      LISTENS+=("${DETECTED_LISTENS[@]}")
    fi
  fi

  if [[ "$USE_TAILSCALE" -eq 1 ]]; then
    TS_LISTEN="[$TS6]:8443"
    ALREADY_LISTED=0
    for addr in "${LISTENS[@]}"; do
      if [[ "${addr,,}" == "${TS_LISTEN,,}" ]]; then
        ALREADY_LISTED=1
        break
      fi
    done
    if [[ "$ALREADY_LISTED" -eq 0 ]]; then
      LISTENS+=("$TS_LISTEN")
    fi
  fi
fi

echo "== Installing kerosene binary and systemd unit"
WAS_ACTIVE=0
if systemctl is-active --quiet kerosene.service 2>/dev/null; then
  WAS_ACTIVE=1
fi

install -m 0755 "$BINARY" /usr/local/bin/kerosene
install -m 0644 "$UNIT" /etc/systemd/system/kerosene.service

if ! getent group kerosene >/dev/null 2>&1; then
  echo "== Creating system group 'kerosene'"
  groupadd --system kerosene
fi

if ! id -u kerosene >/dev/null 2>&1; then
  echo "== Creating system user 'kerosene'"
  useradd --system -g kerosene --home-dir "$DATA_DIR" --shell /usr/sbin/nologin kerosene
fi

install -d -o kerosene -g kerosene -m 0700 "$DATA_DIR"

if [[ "$UPGRADE" -eq 1 ]]; then
  systemctl daemon-reload
  if [[ "$WAS_ACTIVE" -eq 1 ]]; then
    echo "== Restarting kerosene.service"
    systemctl restart kerosene.service
    INVOCATION_ID="$(systemctl show -p InvocationID --value kerosene.service)"
    wait_for_startup "$INVOCATION_ID" "$(expected_listen_count)"
    echo "== Upgrade complete; kerosene.service is running."
    run_doctor
  else
    echo "== Upgrade complete (kerosene.service was stopped; start it with: sudo systemctl start kerosene)"
    run_doctor
  fi
  exit 0
fi

# Check whether any listen address is a Tailscale IPv6 address (fd7a:...).
NEEDS_TAILSCALED="$USE_TAILSCALE"
for addr in "${LISTENS[@]}"; do
  if [[ "${addr,,}" == \[fd7a:* ]]; then
    NEEDS_TAILSCALED=1
  fi
done

if [[ "${#LISTENS[@]}" -gt 0 || "$NEEDS_TAILSCALED" -eq 1 || ( "$HAS_DROPIN" -eq 0 && "$DATA_DIR" != "/var/lib/kerosene" ) ]]; then
  mkdir -p "$DROPIN_DIR"
  EXEC_ARGS="/usr/local/bin/kerosene --data $DATA_DIR serve"
  if [[ "${#LISTENS[@]}" -eq 0 ]]; then
    EXEC_ARGS="$EXEC_ARGS --listen 127.0.0.1:8443"
  else
    for addr in "${LISTENS[@]}"; do
      EXEC_ARGS="$EXEC_ARGS --listen $addr"
    done
  fi
  {
    if [[ "$NEEDS_TAILSCALED" -eq 1 ]]; then
      echo "[Unit]"
      echo "After=tailscaled.service"
      echo "Wants=tailscaled.service"
      echo
    fi
    echo "[Service]"
    echo "ExecStart="
    echo "ExecStart=$EXEC_ARGS"
    if [[ "$DATA_DIR" != "/var/lib/kerosene" ]]; then
      echo "ReadWritePaths=$DATA_DIR"
    fi
  } > "$DROPIN"
  chmod 0644 "$DROPIN"
  echo "== Wrote systemd override: $DROPIN"
fi

systemctl daemon-reload

if [[ ! -f "$DATA_DIR/vault.header" && "$NO_INIT" -eq 0 && "$BROWSER_SETUP" -eq 0 ]]; then
  echo
  echo "== Initializing a new vault in $DATA_DIR"
  echo "   Write down the 24-word recovery phrase printed below."
  echo
  systemd-run --pty --wait --uid=kerosene --gid=kerosene -p LimitMEMLOCK=infinity \
    /usr/local/bin/kerosene --data "$DATA_DIR" init
elif [[ -f "$DATA_DIR/vault.header" ]]; then
  echo "== Existing vault found in $DATA_DIR; skipping init"
fi

systemctl enable kerosene.service

if [[ ! -f "$DATA_DIR/vault.header" && "$BROWSER_SETUP" -eq 0 ]]; then
  echo
  echo "Kerosene is installed, but no vault exists in $DATA_DIR yet (--no-init)."
  echo "Initialize or restore a vault, then start the service with:"
  echo "  sudo systemctl start kerosene"
  exit 0
fi

if [[ "$WAS_ACTIVE" -eq 1 ]]; then
  echo "== Restarting kerosene.service"
  systemctl restart kerosene.service
else
  echo "== Starting kerosene.service"
  systemctl start kerosene.service
fi

INVOCATION_ID="$(systemctl show -p InvocationID --value kerosene.service)"
wait_for_startup "$INVOCATION_ID" "$(expected_listen_count)"

if [[ ! -f "$DATA_DIR/vault.header" && "$BROWSER_SETUP" -eq 1 ]]; then
  echo
  echo "Kerosene is running in setup mode."
  echo "Open the link below (or scan the QR code) to create your vault in the browser:"
  echo
  /usr/local/bin/kerosene --data "$DATA_DIR" setup-code
  echo "  Reminder: open your listening port (default 8443/tcp) on your LAN firewall"
  echo "  if enabled, and set a DHCP reservation on your router so this machine's LAN"
  echo "  IP stays fixed."
  run_doctor
  exit 0
fi

TLS_INFO="$(/usr/local/bin/kerosene --data "$DATA_DIR" tls show 2>/dev/null || true)"
CA_FINGERPRINT="$(printf '%s\n' "$TLS_INFO" | awk '$1 == "fingerprint:" {print $2; exit}')"

URLS=()
while IFS= read -r url; do
  if [[ -n "$url" ]]; then
    URLS+=("$url")
  fi
done < <(printf '%s\n' "$STARTUP_LOGS" | sed -n 's/^listening on \(https:\/\/.*\)$/\1/p')
if [[ "${#URLS[@]}" -eq 0 && "${#LISTENS[@]}" -gt 0 ]]; then
  for addr in "${LISTENS[@]}"; do
    URLS+=("https://$addr")
  done
fi

QR_BLOCK="$(printf '%s\n' "$STARTUP_LOGS" | awk '
  /^Add a device:/ { show = 1 }
  /^sandbox:|^backups:|^listening on https:\/\// { show = 0 }
  show { print }
')"

echo
echo "Kerosene is running."
for url in "${URLS[@]}"; do
  echo "  URL: $url"
done
if [[ -n "$CA_FINGERPRINT" ]]; then
  echo "  CA fingerprint: $CA_FINGERPRINT"
  echo "  Compare this fingerprint when your browser or phone asks to trust the certificate."
fi
echo "  CA certificate: $DATA_DIR/tls/ca.crt"
if [[ -n "$QR_BLOCK" ]]; then
  echo
  printf '%s\n' "$QR_BLOCK"
fi
echo
echo "  Reminder: open your listening port (default 8443/tcp) on your LAN firewall"
echo "  if enabled, and set a DHCP reservation on your router so this machine's LAN"
echo "  IP stays fixed."
run_doctor
