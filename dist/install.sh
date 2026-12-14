#!/usr/bin/env bash
# Installs or upgrades Kerosene as a hardened systemd service.
# Works from an extracted release tarball or from a built git checkout.
#
# Devices reach Kerosene at https://<hostname>.local:8443 (with the current LAN
# IP shown as a fallback). On each start, kerosene.service runs
# `kerosene detect-listen --port 8443` outside its sandbox to bind 127.0.0.1
# plus the host's private LAN address(es). `kerosene-listen-check.timer` checks
# every 60 s and restarts kerosene.service if the host's private IP changes, so
# devices on https://<hostname>.local:8443 stay connected without re-trusting
# the CA. An mDNS responder (avahi-daemon, or systemd-resolved with
# MulticastDNS enabled) is needed on the host for .local resolution.
#
# Usage:
#   sudo ./install.sh [OPTIONS]
#
# Options:
#   --binary PATH          Path to kerosene binary (default: ./kerosene or target/release/kerosene)
#   --data DIR             Vault data directory (default: /var/lib/kerosene)
#   --listen ADDR          Pin explicit listen address(es), e.g. 192.168.1.20:8443 (repeatable;
#                          disables automatic detect-listen and the 60 s address-change timer)
#   --tailscale            Also listen on this machine's Tailscale IPv6 address and order after tailscaled
#   --configure-avahi      Restrict avahi-daemon allow-interfaces to the listen interface without prompting
#                          (backs up /etc/avahi/avahi-daemon.conf; --uninstall restores it)
#   --no-configure-avahi   Do not modify /etc/avahi/avahi-daemon.conf and do not prompt
#   --upgrade              Upgrade binary and units (keeps vault; offers to switch a matching
#                          10-install.conf to automatic addresses and checks mDNS)
#   --auto-listen          With --upgrade: switch a matching 10-install.conf to automatic detect-listen
#                          and enable kerosene-listen-check.timer without prompting
#   --keep-listen          With --upgrade: keep existing --listen lines in 10-install.conf without prompting
#   --browser-setup        Start in setup mode and create the vault in the browser instead of `kerosene init`
#   --no-init              Skip interactive `kerosene init` (for scripted installs or restored vaults)
#   --uninstall            Stop/disable service and timer, remove binary/units/override, and restore any
#                          backed-up avahi-daemon.conf (keeps vault data and kerosene user)
#   --purge                With --uninstall: also delete vault data directory and kerosene user (asks to confirm)
#   -h, --help             Show this help
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
BINARY=""
UNIT=""
CHECK_UNIT=""
CHECK_TIMER=""
DATA_DIR="/var/lib/kerosene"
DATA_DIR_EXPLICIT=0
LISTENS=()
EXPLICIT_LISTENS=0
USE_TAILSCALE=0
AVAHI_CONFIGURE="ask"
AUTO_LISTEN="ask"
UPGRADE=0
BROWSER_SETUP=0
NO_INIT=0
UNINSTALL=0
PURGE=0

usage() {
  sed -n '2,37p' "$0" | sed 's/^# \{0,1\}//'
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
      LISTENS+=("$2"); EXPLICIT_LISTENS=1; shift 2 ;;
    --tailscale)
      USE_TAILSCALE=1; shift ;;
    --configure-avahi)
      if [[ "$AVAHI_CONFIGURE" == "no" ]]; then
        echo "error: --configure-avahi cannot be combined with --no-configure-avahi" >&2
        usage >&2
        exit 2
      fi
      AVAHI_CONFIGURE="yes"; shift ;;
    --no-configure-avahi)
      if [[ "$AVAHI_CONFIGURE" == "yes" ]]; then
        echo "error: --no-configure-avahi cannot be combined with --configure-avahi" >&2
        usage >&2
        exit 2
      fi
      AVAHI_CONFIGURE="no"; shift ;;
    --upgrade)
      UPGRADE=1; shift ;;
    --auto-listen)
      if [[ "$AUTO_LISTEN" == "no" ]]; then
        echo "error: --auto-listen cannot be combined with --keep-listen" >&2
        usage >&2
        exit 2
      fi
      AUTO_LISTEN="yes"; shift ;;
    --keep-listen)
      if [[ "$AUTO_LISTEN" == "yes" ]]; then
        echo "error: --keep-listen cannot be combined with --auto-listen" >&2
        usage >&2
        exit 2
      fi
      AUTO_LISTEN="no"; shift ;;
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
if [[ "$AUTO_LISTEN" != "ask" && ( "$EXPLICIT_LISTENS" -eq 1 || "$UNINSTALL" -eq 1 ) ]]; then
  echo "error: --auto-listen / --keep-listen cannot be combined with --listen or --uninstall" >&2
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

  # Locate unit files: next to script (both tarball and dist/).
  if [[ -f "$SCRIPT_DIR/kerosene.service" ]]; then
    UNIT="$SCRIPT_DIR/kerosene.service"
  else
    echo "error: kerosene.service not found next to $0" >&2
    exit 1
  fi
  if [[ -f "$SCRIPT_DIR/kerosene-listen-check.service" ]]; then
    CHECK_UNIT="$SCRIPT_DIR/kerosene-listen-check.service"
  else
    echo "error: kerosene-listen-check.service not found next to $0" >&2
    exit 1
  fi
  if [[ -f "$SCRIPT_DIR/kerosene-listen-check.timer" ]]; then
    CHECK_TIMER="$SCRIPT_DIR/kerosene-listen-check.timer"
  else
    echo "error: kerosene-listen-check.timer not found next to $0" >&2
    exit 1
  fi
fi

# --- Helper functions (sourced directly by tools/install_sh_test.sh) ---

# Detect private LAN address(es) via `kerosene detect-listen --print` so the
# installer and the systemd service share one implementation.
# Sets DETECTED_IFACE, DETECTED_LISTENS, and AMBIGUOUS_CANDIDATES.
# Returns 0 when unambiguous, 1 when none or ambiguous, 2 when `ip` is missing.
detect_lan_listen_addrs() {
  local extra_addr="${1:-}"
  local bin="${2:-$BINARY}"
  local args=(detect-listen --print --port 8443)
  if [[ -n "$extra_addr" ]]; then
    args+=(--extra "$extra_addr")
  fi

  DETECTED_IFACE=""
  DETECTED_LISTENS=()
  AMBIGUOUS_CANDIDATES=()

  local out="" rc=0
  out="$("$bin" "${args[@]}")" || rc=$?

  local line
  while IFS= read -r line; do
    case "$line" in
      iface=*)     DETECTED_IFACE="${line#iface=}" ;;
      listen=*)    DETECTED_LISTENS+=("${line#listen=}") ;;
      candidate=*) AMBIGUOUS_CANDIDATES+=("${line#candidate=}") ;;
    esac
  done <<< "$out"

  return "$rc"
}

expected_listen_count() {
  local listen_env="${1:-/run/kerosene/listen.env}"
  local exec_line count env_val
  exec_line="$(systemctl show -p ExecStart --value kerosene.service 2>/dev/null || true)"
  count="$(printf '%s\n' "$exec_line" | { grep -o -- '--listen' || true; } | wc -l | tr -d '[:space:]')"
  if [[ -n "$count" && "$count" -ge 1 ]]; then
    printf '%s\n' "$count"
    return 0
  fi
  if [[ -r "$listen_env" ]]; then
    env_val="$(sed -n 's/^KEROSENE_LISTEN=//p' "$listen_env" | tail -n 1 | tr -d "\"'[:space:]")"
    if [[ -n "$env_val" ]]; then
      count="$(printf '%s\n' "$env_val" | tr ',' '\n' | grep -c . || true)"
      if [[ -n "$count" && "$count" -ge 1 ]]; then
        printf '%s\n' "$count"
        return 0
      fi
    fi
  fi
  printf '1\n'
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

local_mdns_hostname() {
  local host_file="${1:-/proc/sys/kernel/hostname}"
  local host=""
  if [[ -r "$host_file" ]]; then
    host="$(tr -d '[:space:]' < "$host_file")"
  fi
  host="${host%.}"
  if [[ -z "$host" || "${host,,}" == "localhost" ]]; then
    return 1
  fi
  if [[ "${host,,}" == *.local ]]; then
    local base="${host%.*}"
    [[ -n "$base" && "${base,,}" != "localhost" ]] || return 1
    printf '%s\n' "$host"
  else
    printf '%s.local\n' "$host"
  fi
}

# Detect an active mDNS responder on the host (never installs packages).
# Prints `avahi`, `resolved`, or `none`. Returns 0 when one is active, 1 otherwise.
detect_mdns_responder() {
  local resolved_conf="${1:-/etc/systemd/resolved.conf}"
  if systemctl is-active --quiet avahi-daemon.service 2>/dev/null; then
    printf 'avahi\n'
    return 0
  fi
  if systemctl is-active --quiet systemd-resolved.service 2>/dev/null; then
    if command -v resolvectl >/dev/null 2>&1; then
      if resolvectl mdns 2>/dev/null | grep -qiE ':[[:space:]]*yes\b'; then
        printf 'resolved\n'
        return 0
      fi
    fi
    if [[ -r "$resolved_conf" ]] && grep -qiE '^[[:space:]]*MulticastDNS[[:space:]]*=[[:space:]]*yes\b' "$resolved_conf"; then
      printf 'resolved\n'
      return 0
    fi
    if compgen -G "${resolved_conf}.d/*.conf" >/dev/null 2>&1; then
      if grep -hqiE '^[[:space:]]*MulticastDNS[[:space:]]*=[[:space:]]*yes\b' "${resolved_conf}.d/"*.conf 2>/dev/null; then
        printf 'resolved\n'
        return 0
      fi
    fi
  fi
  printf 'none\n'
  return 1
}

# Print the single command to install or enable an mDNS responder (never runs it).
print_mdns_hint() {
  if systemctl list-unit-files avahi-daemon.service 2>/dev/null | grep -q '^avahi-daemon\.service'; then
    echo "  sudo systemctl enable --now avahi-daemon"
  elif command -v apt-get >/dev/null 2>&1; then
    echo "  sudo apt install avahi-daemon libnss-mdns"
  elif command -v dnf >/dev/null 2>&1; then
    echo "  sudo dnf install avahi nss-mdns && sudo systemctl enable --now avahi-daemon"
  elif command -v pacman >/dev/null 2>&1; then
    echo "  sudo pacman -S avahi nss-mdns && sudo systemctl enable --now avahi-daemon"
  elif command -v zypper >/dev/null 2>&1; then
    echo "  sudo zypper install avahi nss-mdns && sudo systemctl enable --now avahi-daemon"
  else
    echo "  Install and enable avahi-daemon (or enable MulticastDNS=yes in systemd-resolved)."
  fi
}

avahi_has_allow_interface() {
  local iface="$1"
  local conf="${2:-/etc/avahi/avahi-daemon.conf}"
  [[ -r "$conf" ]] || return 1
  awk -v want="$iface" '
    /^\[/ { in_server = ($0 ~ /^\[server\][[:space:]]*$/) }
    in_server && /^[[:space:]]*allow-interfaces[[:space:]]*=/ {
      sub(/^[[:space:]]*allow-interfaces[[:space:]]*=[[:space:]]*/, "")
      sub(/[[:space:]]*$/, "")
      if ($0 == want) found = 1
    }
    END { exit(found ? 0 : 1) }
  ' "$conf"
}

# Record the original allow-interfaces line (or its absence) under [server]
# once, then set allow-interfaces=<iface> so Docker/VPN addresses are not
# advertised for <hostname>.local. On --uninstall, restore_avahi_config restores
# only that line without overwriting unrelated edits made since install.
configure_avahi_allow_interfaces() {
  local iface="$1"
  local conf="${2:-/etc/avahi/avahi-daemon.conf}"
  local backup="${3:-${conf}.kerosene-bak}"

  if [[ -z "$iface" || ! -f "$conf" ]]; then
    return 1
  fi
  if [[ ! -f "$backup" ]]; then
    local orig_line=""
    orig_line="$(awk '
      /^\[/ { in_server = ($0 ~ /^\[server\][[:space:]]*$/) }
      in_server && /^[[:space:]]*allow-interfaces[[:space:]]*=/ && active == "" {
        active = $0
      }
      in_server && /^[[:space:]]*#[[:space:]]*allow-interfaces[[:space:]]*=/ && commented == "" {
        commented = $0
      }
      END {
        if (active != "") print active
        else if (commented != "") print commented
      }
    ' "$conf")"
    if [[ -n "$orig_line" ]]; then
      printf 'state=present\nline=%s\n' "$orig_line" > "$backup"
    else
      printf 'state=absent\n' > "$backup"
    fi
    chmod 0644 "$backup"
  fi

  local tmp="${conf}.kerosene-tmp.$$"
  awk -v iface="$iface" '
    BEGIN { in_server = 0; saw_server = 0; written = 0 }
    /^\[/ {
      if (in_server && !written) {
        print "allow-interfaces=" iface
        written = 1
      }
      if ($0 ~ /^\[server\][[:space:]]*$/) {
        in_server = 1
        saw_server = 1
      } else {
        in_server = 0
      }
      print
      next
    }
    in_server && /^[[:space:]]*#?[[:space:]]*allow-interfaces[[:space:]]*=/ {
      if (!written) {
        print "allow-interfaces=" iface
        written = 1
      }
      next
    }
    { print }
    END {
      if (!saw_server) {
        print ""
        print "[server]"
        print "allow-interfaces=" iface
      } else if (in_server && !written) {
        print "allow-interfaces=" iface
      }
    }
  ' "$conf" > "$tmp"
  chmod 0644 "$tmp"
  mv -f -- "$tmp" "$conf"

  if systemctl is-active --quiet avahi-daemon.service 2>/dev/null; then
    systemctl restart avahi-daemon.service
  fi
}

# Restore only the allow-interfaces line in [server] recorded by
# configure_avahi_allow_interfaces, preserving any other edits made since.
restore_avahi_config() {
  local conf="${1:-/etc/avahi/avahi-daemon.conf}"
  local backup="${2:-${conf}.kerosene-bak}"
  if [[ ! -f "$backup" ]]; then
    return 0
  fi
  if [[ ! -f "$conf" ]]; then
    rm -f -- "$backup"
    return 0
  fi

  local state="" orig_line="" line
  while IFS= read -r line; do
    case "$line" in
      state=*) state="${line#state=}" ;;
      line=*)  orig_line="${line#line=}" ;;
    esac
  done < "$backup"

  echo "== Restoring allow-interfaces in $conf from $backup"
  local tmp="${conf}.kerosene-tmp.$$"
  if [[ "$state" == "present" ]]; then
    awk -v orig="$orig_line" '
      BEGIN { in_server = 0; restored = 0 }
      /^\[/ {
        if (in_server && !restored) {
          print orig
          restored = 1
        }
        in_server = ($0 ~ /^\[server\][[:space:]]*$/)
        print
        next
      }
      in_server && /^[[:space:]]*allow-interfaces[[:space:]]*=/ {
        if (!restored) {
          print orig
          restored = 1
        }
        next
      }
      { print }
      END {
        if (in_server && !restored) {
          print orig
        }
      }
    ' "$conf" > "$tmp"
  else
    awk '
      /^\[/ { in_server = ($0 ~ /^\[server\][[:space:]]*$/) }
      in_server && /^[[:space:]]*allow-interfaces[[:space:]]*=/ { next }
      { print }
    ' "$conf" > "$tmp"
  fi
  chmod 0644 "$tmp"
  mv -f -- "$tmp" "$conf"
  rm -f -- "$backup"

  if systemctl is-active --quiet avahi-daemon.service 2>/dev/null; then
    systemctl restart avahi-daemon.service 2>/dev/null || true
  fi
}

# Check for a host mDNS responder and optionally restrict avahi-daemon's
# allow-interfaces. Used by both fresh installs and --upgrade.
check_and_configure_mdns() {
  local iface="${1:-}"
  local avahi_mode="${2:-ask}"
  local avahi_conf="${3:-/etc/avahi/avahi-daemon.conf}"
  local avahi_backup="${4:-${avahi_conf}.kerosene-bak}"
  local host_file="${5:-/proc/sys/kernel/hostname}"

  local responder local_host
  responder="$(detect_mdns_responder || true)"
  local_host="$(local_mdns_hostname "$host_file" || true)"
  LOCAL_HOST="$local_host"

  if [[ "$responder" == "avahi" ]]; then
    echo "== mDNS responder: avahi-daemon is active"
    if [[ -n "$iface" && -f "$avahi_conf" ]] && ! avahi_has_allow_interface "$iface" "$avahi_conf"; then
      local do_avahi=0
      case "$avahi_mode" in
        yes) do_avahi=1 ;;
        no)  do_avahi=0 ;;
        ask)
          if [[ -t 0 ]]; then
            printf "Restrict avahi-daemon to interface '%s' so Docker/VPN addresses are not advertised for %s? (backs up %s) [y/N]: " \
              "$iface" "${local_host:-<hostname>.local}" "$avahi_conf"
            local avahi_ans=""
            IFS= read -r avahi_ans || avahi_ans=""
            if [[ "${avahi_ans,,}" == "y" || "${avahi_ans,,}" == "yes" ]]; then
              do_avahi=1
            fi
          else
            echo "  Note: pass --configure-avahi to restrict avahi-daemon to $iface (or set allow-interfaces=$iface in $avahi_conf)."
          fi
          ;;
      esac
      if [[ "$do_avahi" -eq 1 ]]; then
        configure_avahi_allow_interfaces "$iface" "$avahi_conf" "$avahi_backup"
        echo "== Configured avahi-daemon allow-interfaces=$iface (backup: $avahi_backup)"
      fi
    fi
  elif [[ "$responder" == "resolved" ]]; then
    echo "== mDNS responder: systemd-resolved (MulticastDNS enabled)"
  else
    echo "== Note: no active mDNS responder found (needed for https://${local_host:-<hostname>.local}:8443)"
    echo "   To enable .local names on your LAN, run:"
    print_mdns_hint
  fi
}

# On --upgrade, inspect 10-install.conf (and never touch any other drop-in).
# If 10-install.conf has the exact shape written by install.sh and its
# non-loopback listen set matches what `detect-listen --print` detects now
# (with or without 127.0.0.1:8443, and optional Tailscale IPv6 when tailscaled
# ordering is present), offer to switch it to automatic address detection.
maybe_migrate_install_dropin() {
  local dropin_dir="$1"
  local auto_mode="${2:-ask}"
  local bin="${3:-/usr/local/bin/kerosene}"
  local dropin="$dropin_dir/10-install.conf"
  local backup="${dropin}.kerosene-bak"
  local switch_cmd="sudo systemctl daemon-reload && sudo systemctl enable --now kerosene-listen-check.timer && sudo systemctl restart kerosene"

  # Never touch any drop-in other than 10-install.conf (e.g. override.conf from systemctl edit).
  local f
  if [[ -d "$dropin_dir" ]]; then
    for f in "$dropin_dir"/*.conf; do
      [[ -e "$f" ]] || continue
      if [[ "$(basename "$f")" != "10-install.conf" ]]; then
        if grep -q -- '--listen' "$f" 2>/dev/null; then
          echo "== Note: leaving custom drop-in $f untouched (not written by install.sh); to switch to automatic addresses, remove --listen from $f and run: $switch_cmd"
        fi
      fi
    done
  fi

  [[ -f "$dropin" ]] || return 0

  # Validate that 10-install.conf only contains directives written by install.sh.
  local section="" line trimmed
  local has_tailscaled=0
  local exec_cmd=""
  local exec_count=0
  local rw_paths=()
  while IFS= read -r line; do
    trimmed="${line#"${line%%[![:space:]]*}"}"
    trimmed="${trimmed%"${trimmed##*[![:space:]]}"}"
    [[ -z "$trimmed" || "$trimmed" == \#* || "$trimmed" == \;* ]] && continue
    if [[ "$trimmed" =~ ^\[.*\]$ ]]; then
      case "$trimmed" in
        "[Unit]"|"[Service]") section="$trimmed" ;;
        *)
          echo "== Note: leaving $dropin untouched (contains custom section $trimmed not written by install.sh); to switch to automatic addresses, edit $dropin and run: $switch_cmd"
          return 0 ;;
      esac
      continue
    fi
    case "$section:$trimmed" in
      "[Unit]:After=tailscaled.service"|"[Unit]:Wants=tailscaled.service")
        has_tailscaled=1 ;;
      "[Service]:ExecStart="|"[Service]:ExecStartPre=")
        ;;
      "[Service]:ExecStart="*)
        exec_cmd="${trimmed#ExecStart=}"
        exec_count=$((exec_count + 1)) ;;
      "[Service]:ReadWritePaths="*)
        rw_paths+=("${trimmed#ReadWritePaths=}") ;;
      *)
        echo "== Note: leaving $dropin untouched (contains custom directive not written by install.sh); to switch to automatic addresses, edit $dropin and run: $switch_cmd"
        return 0 ;;
    esac
  done < "$dropin"

  if [[ "$exec_count" -ne 1 || -z "$exec_cmd" ]]; then
    return 0
  fi

  # Parse ExecStart tokens; accept only install.sh's exact `kerosene [--data DIR] serve --listen ...` shape.
  local tokens=()
  read -r -a tokens <<< "$exec_cmd"
  local conf_data="/var/lib/kerosene"
  local saw_serve=0
  local conf_listens=()
  local i=1
  if [[ "${tokens[0]}" != "/usr/local/bin/kerosene" && "${tokens[0]}" != "kerosene" ]]; then
    echo "== Note: leaving $dropin untouched (custom ExecStart binary); to switch to automatic addresses, edit $dropin and run: $switch_cmd"
    return 0
  fi
  while (( i < ${#tokens[@]} )); do
    case "${tokens[$i]}" in
      --data)
        if (( i + 1 >= ${#tokens[@]} )); then
          echo "== Note: leaving $dropin untouched (malformed --data in ExecStart); to switch to automatic addresses, edit $dropin and run: $switch_cmd"
          return 0
        fi
        conf_data="${tokens[$((i + 1))]}"
        i=$((i + 2)) ;;
      --data=*)
        conf_data="${tokens[$i]#--data=}"
        i=$((i + 1)) ;;
      serve)
        saw_serve=1
        i=$((i + 1)) ;;
      --listen)
        if (( i + 1 >= ${#tokens[@]} )); then
          echo "== Note: leaving $dropin untouched (malformed --listen in ExecStart); to switch to automatic addresses, edit $dropin and run: $switch_cmd"
          return 0
        fi
        conf_listens+=("${tokens[$((i + 1))]}")
        i=$((i + 2)) ;;
      --listen=*)
        conf_listens+=("${tokens[$i]#--listen=}")
        i=$((i + 1)) ;;
      *)
        echo "== Note: leaving $dropin untouched (contains extra serve flag '${tokens[$i]}'); to switch to automatic addresses, remove --listen from $dropin and run: $switch_cmd"
        return 0 ;;
    esac
  done

  # Already automatic (no --listen flags in 10-install.conf).
  if [[ "$saw_serve" -ne 1 || "${#conf_listens[@]}" -eq 0 ]]; then
    return 0
  fi

  # Separate loopback, Tailscale IPv6 (if tailscaled ordering is present), and LAN addresses.
  local conf_lan=()
  local conf_ts=()
  local addr low
  for addr in "${conf_listens[@]}"; do
    low="${addr,,}"
    if [[ "$low" == "127.0.0.1:8443" ]]; then
      continue
    elif [[ "$has_tailscaled" -eq 1 && "$low" == \[fd7a:*\]:8443 ]]; then
      conf_ts+=("$addr")
    else
      conf_lan+=("$addr")
    fi
  done

  if [[ "${#conf_lan[@]}" -eq 0 ]]; then
    echo "== Note: leaving $dropin untouched (pins loopback/Tailscale only, no detected LAN address); to switch to automatic addresses, remove --listen from $dropin and run: $switch_cmd"
    return 0
  fi

  local detect_rc=0
  detect_lan_listen_addrs "${conf_ts[0]:-}" "$bin" || detect_rc=$?
  if [[ "$detect_rc" -ne 0 || "${#DETECTED_LISTENS[@]}" -eq 0 ]]; then
    echo "== Note: leaving $dropin untouched (could not unambiguously detect a current LAN address); to switch to automatic addresses, remove --listen from $dropin and run: $switch_cmd"
    return 0
  fi

  local conf_sorted det_sorted
  conf_sorted="$(printf '%s\n' "${conf_lan[@]}" | tr '[:upper:]' '[:lower:]' | sort -u)"
  det_sorted="$(printf '%s\n' "${DETECTED_LISTENS[@]}" | tr '[:upper:]' '[:lower:]' | sort -u)"

  if [[ "$conf_sorted" != "$det_sorted" ]]; then
    echo "== Note: leaving $dropin untouched (configured --listen [${conf_lan[*]}] differs from detected [${DETECTED_LISTENS[*]}]); to switch to automatic addresses, remove --listen from $dropin and run: $switch_cmd"
    return 0
  fi

  local do_migrate=0
  case "$auto_mode" in
    yes)
      do_migrate=1 ;;
    no)
      echo "== Keeping explicit --listen in $dropin (--keep-listen)"
      return 0 ;;
    ask)
      if [[ -t 0 ]]; then
        printf "Switch %s from pinned --listen (%s) to automatic address detection (detect-listen + kerosene-listen-check.timer)? (backs up %s) [y/N]: " \
          "$dropin" "${conf_lan[*]}" "$dropin"
        local ans=""
        IFS= read -r ans || ans=""
        if [[ "${ans,,}" == "y" || "${ans,,}" == "yes" ]]; then
          do_migrate=1
        else
          echo "== Keeping explicit --listen in $dropin"
          return 0
        fi
      else
        echo "== Note: $dropin pins --listen (${conf_lan[*]}); re-run with \`sudo $0 --upgrade --auto-listen\` to switch to automatic address detection and kerosene-listen-check.timer."
        return 0
      fi
      ;;
  esac

  if [[ "$do_migrate" -eq 1 ]]; then
    if [[ ! -f "$backup" ]]; then
      cp -p -- "$dropin" "$backup"
    fi
    local tmp="${dropin}.kerosene-tmp.$$"
    {
      if [[ "$has_tailscaled" -eq 1 ]]; then
        echo "[Unit]"
        echo "After=tailscaled.service"
        echo "Wants=tailscaled.service"
        echo
      fi
      echo "[Service]"
      if [[ "${#conf_ts[@]}" -gt 0 ]]; then
        local pre_cmd="/usr/local/bin/kerosene detect-listen --port 8443"
        local ts
        for ts in "${conf_ts[@]}"; do
          pre_cmd="$pre_cmd --extra $ts"
        done
        echo "ExecStartPre="
        echo "ExecStartPre=+$pre_cmd"
      fi
      echo "ExecStart="
      echo "ExecStart=/usr/local/bin/kerosene --data $conf_data serve"
      local rw
      for rw in "${rw_paths[@]}"; do
        echo "ReadWritePaths=$rw"
      done
    } > "$tmp"
    chmod 0644 "$tmp"
    mv -f -- "$tmp" "$dropin"
    echo "== Switched $dropin to automatic address detection (backup: $backup)"
  fi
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
  local check_unit_dest="${6:-/etc/systemd/system/kerosene-listen-check.service}"
  local check_timer_dest="${7:-/etc/systemd/system/kerosene-listen-check.timer}"
  local avahi_conf="${8:-/etc/avahi/avahi-daemon.conf}"
  local avahi_backup="${9:-${avahi_conf}.kerosene-bak}"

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

  echo "== Stopping and disabling kerosene services and timer"
  systemctl stop kerosene-listen-check.timer 2>/dev/null || true
  systemctl disable kerosene-listen-check.timer 2>/dev/null || true
  systemctl stop kerosene-listen-check.service 2>/dev/null || true
  systemctl stop kerosene.service 2>/dev/null || true
  systemctl disable kerosene.service 2>/dev/null || true

  echo "== Removing binary, units, and systemd override"
  rm -f -- "$bin_dest" "$unit_dest" "$check_unit_dest" "$check_timer_dest"
  rm -rf -- "$dropin_dir"
  restore_avahi_config "$avahi_conf" "$avahi_backup"
  systemctl daemon-reload 2>/dev/null || true
  systemctl reset-failed kerosene.service kerosene-listen-check.service kerosene-listen-check.timer 2>/dev/null || true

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
  perform_uninstall \
    "$DATA_DIR" "$PURGE" \
    "/usr/local/bin/kerosene" \
    "/etc/systemd/system/kerosene.service" \
    "$DROPIN_DIR" \
    "/etc/systemd/system/kerosene-listen-check.service" \
    "/etc/systemd/system/kerosene-listen-check.timer" \
    "/etc/avahi/avahi-daemon.conf" \
    "/etc/avahi/avahi-daemon.conf.kerosene-bak"
  exit 0
fi

# Resolve listen addresses before modifying the system on a fresh install.
TS6=""
TS_LISTEN=""
DETECTED_IFACE=""
DETECTED_LISTENS=()
AMBIGUOUS_CANDIDATES=()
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
    TS_LISTEN="[$TS6]:8443"
  fi

  if [[ "$EXPLICIT_LISTENS" -eq 0 && "$HAS_DROPIN" -eq 0 ]]; then
    DETECT_RC=0
    detect_lan_listen_addrs "$TS_LISTEN" "$BINARY" || DETECT_RC=$?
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
      echo "== Detected LAN address(es) on $DETECTED_IFACE: ${DETECTED_LISTENS[*]} (bound dynamically at start)"
    fi
  elif [[ "$EXPLICIT_LISTENS" -eq 1 && "$USE_TAILSCALE" -eq 1 ]]; then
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

echo "== Installing kerosene binary and systemd units"
WAS_ACTIVE=0
if systemctl is-active --quiet kerosene.service 2>/dev/null; then
  WAS_ACTIVE=1
fi

install -m 0755 "$BINARY" /usr/local/bin/kerosene
install -m 0644 "$UNIT" /etc/systemd/system/kerosene.service
install -m 0644 "$CHECK_UNIT" /etc/systemd/system/kerosene-listen-check.service
install -m 0644 "$CHECK_TIMER" /etc/systemd/system/kerosene-listen-check.timer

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
  detect_lan_listen_addrs "" /usr/local/bin/kerosene >/dev/null 2>&1 || true
  maybe_migrate_install_dropin "$DROPIN_DIR" "$AUTO_LISTEN" /usr/local/bin/kerosene
  systemctl daemon-reload
  EXEC_CUR="$(systemctl show -p ExecStart --value kerosene.service 2>/dev/null || true)"
  if [[ "$EXEC_CUR" != *"--listen"* ]]; then
    systemctl enable --now kerosene-listen-check.timer
  fi
  check_and_configure_mdns "$DETECTED_IFACE" "$AVAHI_CONFIGURE"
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

if [[ "$EXPLICIT_LISTENS" -eq 1 ]]; then
  mkdir -p "$DROPIN_DIR"
  EXEC_ARGS="/usr/local/bin/kerosene --data $DATA_DIR serve"
  for addr in "${LISTENS[@]}"; do
    EXEC_ARGS="$EXEC_ARGS --listen $addr"
  done
  {
    if [[ "$NEEDS_TAILSCALED" -eq 1 ]]; then
      echo "[Unit]"
      echo "After=tailscaled.service"
      echo "Wants=tailscaled.service"
      echo
    fi
    echo "[Service]"
    echo "ExecStartPre="
    echo "ExecStart="
    echo "ExecStart=$EXEC_ARGS"
    if [[ "$DATA_DIR" != "/var/lib/kerosene" ]]; then
      echo "ReadWritePaths=$DATA_DIR"
    fi
  } > "$DROPIN"
  chmod 0644 "$DROPIN"
  echo "== Wrote systemd override: $DROPIN"
elif [[ "$NEEDS_TAILSCALED" -eq 1 || ( "$HAS_DROPIN" -eq 0 && "$DATA_DIR" != "/var/lib/kerosene" ) ]]; then
  mkdir -p "$DROPIN_DIR"
  {
    if [[ "$NEEDS_TAILSCALED" -eq 1 ]]; then
      echo "[Unit]"
      echo "After=tailscaled.service"
      echo "Wants=tailscaled.service"
      echo
    fi
    echo "[Service]"
    if [[ -n "$TS_LISTEN" ]]; then
      echo "ExecStartPre="
      echo "ExecStartPre=+/usr/local/bin/kerosene detect-listen --port 8443 --extra $TS_LISTEN"
    fi
    if [[ "$DATA_DIR" != "/var/lib/kerosene" ]]; then
      echo "ExecStart="
      echo "ExecStart=/usr/local/bin/kerosene --data $DATA_DIR serve"
      echo "ReadWritePaths=$DATA_DIR"
    fi
  } > "$DROPIN"
  chmod 0644 "$DROPIN"
  echo "== Wrote systemd override: $DROPIN"
fi

systemctl daemon-reload

# Check for a host mDNS responder and optionally restrict avahi-daemon's allow-interfaces.
LOCAL_HOST=""
check_and_configure_mdns "$DETECTED_IFACE" "$AVAHI_CONFIGURE"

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
EXEC_FINAL="$(systemctl show -p ExecStart --value kerosene.service 2>/dev/null || true)"
if [[ "$EXEC_FINAL" != *"--listen"* ]]; then
  systemctl enable --now kerosene-listen-check.timer
fi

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
  echo "  if enabled. kerosene-listen-check.timer checks every 60 s and restarts"
  echo "  Kerosene if this host's LAN IP changes."
  run_doctor
  exit 0
fi

TLS_INFO="$(/usr/local/bin/kerosene --data "$DATA_DIR" tls show 2>/dev/null || true)"
CA_FINGERPRINT="$(printf '%s\n' "$TLS_INFO" | awk '$1 == "fingerprint:" {print $2; exit}')"

URLS=()
LAN_URLS=()
while IFS= read -r url; do
  if [[ -n "$url" ]]; then
    URLS+=("$url")
    if [[ "$url" != https://127.0.0.1:* && "$url" != https://\[::1\]:* ]]; then
      LAN_URLS+=("$url")
    fi
  fi
done < <(printf '%s\n' "$STARTUP_LOGS" | sed -n 's/^listening on \(https:\/\/.*\)$/\1/p')
if [[ "${#URLS[@]}" -eq 0 && "${#LISTENS[@]}" -gt 0 ]]; then
  for addr in "${LISTENS[@]}"; do
    URLS+=("https://$addr")
    if [[ "$addr" != 127.0.0.1:* && "$addr" != \[::1\]:* ]]; then
      LAN_URLS+=("https://$addr")
    fi
  done
fi

PRIMARY_PORT="8443"
if [[ "${#LAN_URLS[@]}" -gt 0 ]]; then
  PRIMARY_PORT="${LAN_URLS[0]##*:}"
elif [[ "${#URLS[@]}" -gt 0 ]]; then
  PRIMARY_PORT="${URLS[0]##*:}"
fi

QR_BLOCK="$(printf '%s\n' "$STARTUP_LOGS" | awk '
  /^Add a device:/ { show = 1 }
  /^sandbox:|^backups:|^listening on https:\/\// { show = 0 }
  show { print }
')"

echo
echo "Kerosene is running."
if [[ -n "$LOCAL_HOST" && "${#LAN_URLS[@]}" -gt 0 ]]; then
  echo "  URL: https://${LOCAL_HOST}:${PRIMARY_PORT}"
  for url in "${LAN_URLS[@]}"; do
    echo "  Fallback (IP): $url"
  done
else
  for url in "${URLS[@]}"; do
    echo "  URL: $url"
  done
fi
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
echo "  if enabled. kerosene-listen-check.timer checks every 60 s and restarts"
echo "  Kerosene if this host's LAN IP changes."
run_doctor
