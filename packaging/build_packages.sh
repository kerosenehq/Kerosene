#!/usr/bin/env bash
# Builds unsigned .deb (amd64 / arm64) and .rpm (x86_64 / aarch64) packages
# using only system tools (dpkg-deb and rpmbuild).
#
# Packaged systemd units are generated directly from dist/*.service and
# dist/*.timer with /usr/local/bin/kerosene replaced by /usr/bin/kerosene.
# Maintainer removal/purge scripts embed is_setup_mode_dir and
# restore_avahi_config directly from dist/install.sh so there is never a
# second hand-edited copy.
#
# Usage:
#   packaging/build_packages.sh --version VER --arch amd64|arm64 --binary PATH --out-dir DIR
#                               [--deb-only | --rpm-only]
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# Single place to update the package maintainer / Packager identity.
MAINTAINER="kerosenehq <kerosenehq@users.noreply.github.com>"
VERSION=""
ARCH=""
BINARY=""
OUT_DIR=""
BUILD_DEB=1
BUILD_RPM=1

while [[ $# -gt 0 ]]; do
  case "$1" in
    --version)
      [[ $# -ge 2 ]] || { echo "error: --version requires a value" >&2; exit 2; }
      VERSION="$2"; shift 2 ;;
    --arch)
      [[ $# -ge 2 ]] || { echo "error: --arch requires amd64 or arm64" >&2; exit 2; }
      ARCH="$2"; shift 2 ;;
    --binary)
      [[ $# -ge 2 ]] || { echo "error: --binary requires a file path" >&2; exit 2; }
      BINARY="$2"; shift 2 ;;
    --out-dir)
      [[ $# -ge 2 ]] || { echo "error: --out-dir requires a directory" >&2; exit 2; }
      OUT_DIR="$2"; shift 2 ;;
    --deb-only)
      BUILD_RPM=0; shift ;;
    --rpm-only)
      BUILD_DEB=0; shift ;;
    -h|--help)
      sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//'
      exit 0 ;;
    *)
      echo "error: unknown option: $1" >&2
      exit 2 ;;
  esac
done

[[ -n "$VERSION" ]] || { echo "error: --version is required" >&2; exit 2; }
[[ -n "$ARCH" ]] || { echo "error: --arch is required" >&2; exit 2; }
[[ -x "$BINARY" ]] || { echo "error: --binary is not executable: $BINARY" >&2; exit 2; }
[[ -n "$OUT_DIR" ]] || { echo "error: --out-dir is required" >&2; exit 2; }

case "$ARCH" in
  amd64|x86_64)
    DEB_ARCH="amd64"
    RPM_ARCH="x86_64"
    ;;
  arm64|aarch64)
    DEB_ARCH="arm64"
    RPM_ARCH="aarch64"
    ;;
  *)
    echo "error: unsupported --arch '$ARCH' (expected amd64 or arm64)" >&2
    exit 2 ;;
esac

# Pre-release versions use '~' so 1.3.0~rc.1 sorts before 1.3.0 in both dpkg and rpm.
PKG_VER="${VERSION//-/\~}"
DEB_VER="${PKG_VER}-1"
RPM_VER="${PKG_VER}"

mkdir -p "$OUT_DIR"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# Extract single-source-of-truth POSIX sh helpers from dist/install.sh.
IS_SETUP_MODE_FN="$(awk '/^is_setup_mode_dir\(\)/{f=1} f{print} f && /^\}/{exit}' "$ROOT/dist/install.sh")"
RESTORE_AVAHI_FN="$(awk '/^restore_avahi_config\(\)/{f=1} f{print} f && /^\}/{exit}' "$ROOT/dist/install.sh")"
[[ -n "$IS_SETUP_MODE_FN" ]] || { echo "error: failed to extract is_setup_mode_dir from dist/install.sh" >&2; exit 1; }
[[ -n "$RESTORE_AVAHI_FN" ]] || { echo "error: failed to extract restore_avahi_config from dist/install.sh" >&2; exit 1; }

# Prepare a stripped copy of the binary without modifying the caller's file.
BIN_STAGED="$WORK/kerosene"
install -m 0755 "$BINARY" "$BIN_STAGED"
HOST_ARCH="$(uname -m)"
if [[ "$RPM_ARCH" == "$HOST_ARCH" ]] && command -v strip >/dev/null 2>&1; then
  strip --strip-unneeded --remove-section=.comment --remove-section=.note "$BIN_STAGED"
elif [[ "$RPM_ARCH" == "aarch64" ]] && command -v aarch64-linux-gnu-strip >/dev/null 2>&1; then
  aarch64-linux-gnu-strip --strip-unneeded --remove-section=.comment --remove-section=.note "$BIN_STAGED"
fi

# Generate packaged systemd units directly from dist/ (never hand-edit a second copy).
mkdir -p "$WORK/units"
sed 's|/usr/local/bin/kerosene|/usr/bin/kerosene|g' "$ROOT/dist/kerosene.service" > "$WORK/units/kerosene.service"
sed 's|/usr/local/bin/kerosene|/usr/bin/kerosene|g' "$ROOT/dist/kerosene-listen-check.service" > "$WORK/units/kerosene-listen-check.service"
cp "$ROOT/dist/kerosene-listen-check.timer" "$WORK/units/kerosene-listen-check.timer"

gzip -9nc "$ROOT/dist/kerosene.1" > "$WORK/kerosene.1.gz"

DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(date -u +%s)}"
DEB_DATE="$(LC_ALL=C date -u -d "@$DATE_EPOCH" '+%a, %d %b %Y %H:%M:%S +0000')"
RPM_DATE="$(LC_ALL=C date -u -d "@$DATE_EPOCH" '+%a %b %d %Y')"

if [[ "$BUILD_DEB" -eq 1 ]]; then
  command -v dpkg-deb >/dev/null 2>&1 || { echo "error: dpkg-deb not found" >&2; exit 1; }
  DEB_ROOT="$WORK/deb"
  mkdir -p \
    "$DEB_ROOT/DEBIAN" \
    "$DEB_ROOT/usr/bin" \
    "$DEB_ROOT/usr/lib/systemd/system" \
    "$DEB_ROOT/usr/lib/sysusers.d" \
    "$DEB_ROOT/usr/share/doc/kerosene" \
    "$DEB_ROOT/usr/share/lintian/overrides" \
    "$DEB_ROOT/usr/share/man/man1"

  install -m 0755 "$BIN_STAGED" "$DEB_ROOT/usr/bin/kerosene"
  install -m 0644 "$WORK/units/kerosene.service" "$DEB_ROOT/usr/lib/systemd/system/kerosene.service"
  install -m 0644 "$WORK/units/kerosene-listen-check.service" "$DEB_ROOT/usr/lib/systemd/system/kerosene-listen-check.service"
  install -m 0644 "$WORK/units/kerosene-listen-check.timer" "$DEB_ROOT/usr/lib/systemd/system/kerosene-listen-check.timer"
  install -m 0644 "$ROOT/dist/kerosene.sysusers" "$DEB_ROOT/usr/lib/sysusers.d/kerosene.conf"
  install -m 0644 "$WORK/kerosene.1.gz" "$DEB_ROOT/usr/share/man/man1/kerosene.1.gz"

  # DEP-5 copyright file with full AGPL-3.0-or-later text (not in Debian's common-licenses).
  {
    cat <<'EOF'
Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/
Upstream-Name: Kerosene
Source: https://github.com/kerosenehq/kerosene

Files: *
Copyright: Kerosene contributors
License: AGPL-3.0+
EOF
    sed 's/^$/./; s/^/ /' "$ROOT/LICENSE"
  } > "$DEB_ROOT/usr/share/doc/kerosene/copyright"
  chmod 0644 "$DEB_ROOT/usr/share/doc/kerosene/copyright"

  {
    cat <<EOF
kerosene (${DEB_VER}) stable; urgency=medium

  * Release ${VERSION}.

 -- ${MAINTAINER}  ${DEB_DATE}
EOF
  } | gzip -9n > "$DEB_ROOT/usr/share/doc/kerosene/changelog.Debian.gz"
  chmod 0644 "$DEB_ROOT/usr/share/doc/kerosene/changelog.Debian.gz"

  cat > "$DEB_ROOT/usr/share/lintian/overrides/kerosene" <<'EOF'
# Upstream third-party repository package, not uploaded to Debian (no ITP bug).
kerosene: initial-upload-closes-no-bugs
# Kerosene requires systemd and packages are built directly with dpkg-deb
# without debhelper; every systemctl call is guarded by /run/systemd/system.
kerosene: maintainer-script-calls-systemctl
EOF
  chmod 0644 "$DEB_ROOT/usr/share/lintian/overrides/kerosene"

  INSTALLED_KB="$(du -sk "$DEB_ROOT/usr" | awk '{print $1}')"
  cat > "$DEB_ROOT/DEBIAN/control" <<EOF
Package: kerosene
Version: ${DEB_VER}
Section: utils
Priority: optional
Architecture: ${DEB_ARCH}
Maintainer: ${MAINTAINER}
Homepage: https://github.com/kerosenehq/kerosene
Depends: libc6 (>= 2.34), libssl3t64 | libssl3, iproute2
Recommends: avahi-daemon
Installed-Size: ${INSTALLED_KB}
Description: Self-hosted end-to-end encrypted drive for files and photos
 Kerosene stores only ciphertext and an encrypted index on your Linux
 server while your browser, mobile app, or CLI holds the keys.
 .
 After installing, run \`sudo kerosene setup\` to configure and start the
 hardened systemd service.
EOF
  chmod 0644 "$DEB_ROOT/DEBIAN/control"

  cat > "$DEB_ROOT/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e

case "$1" in
  configure)
    if command -v systemd-sysusers >/dev/null 2>&1; then
      systemd-sysusers /usr/lib/sysusers.d/kerosene.conf || true
    fi
    if ! getent group kerosene >/dev/null 2>&1; then
      groupadd --system kerosene
    fi
    if ! id -u kerosene >/dev/null 2>&1; then
      useradd --system -g kerosene --home-dir /var/lib/kerosene --shell /usr/sbin/nologin kerosene
    fi
    if [ ! -d /var/lib/kerosene ]; then
      install -d -o kerosene -g kerosene -m 0700 /var/lib/kerosene
    fi

    if [ -e /etc/systemd/system/kerosene.service ] || [ -e /usr/local/bin/kerosene ]; then
      echo "Kerosene: an install.sh installation exists and overrides the packaged service."
      echo "To switch over without touching your vault, run:"
      echo "  sudo ./install.sh --uninstall   # keeps /var/lib/kerosene"
      echo "  sudo kerosene setup"
    elif [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
      systemctl daemon-reload || true
      if [ -n "$2" ]; then
        if systemctl is-active --quiet kerosene.service 2>/dev/null; then
          systemctl restart kerosene.service || true
          _port=""
          if [ -r /run/kerosene/listen.env ]; then
            _port="$(sed -n 's/^KEROSENE_LISTEN_PORT=\([0-9][0-9]*\)$/\1/p' /run/kerosene/listen.env | tail -n 1)"
          fi
          [ -n "$_port" ] || _port=8443
          _i=0
          while [ "$_i" -lt 20 ]; do
            if ss -Htl "sport = :$_port" 2>/dev/null | grep -q .; then
              break
            fi
            sleep 0.25 2>/dev/null || sleep 1
            _i=$((_i + 1))
          done
        fi
        kerosene doctor || true
      else
        echo "Run 'sudo kerosene setup' to configure and start Kerosene."
      fi
    elif [ -z "$2" ]; then
      echo "Run 'sudo kerosene setup' to configure and start Kerosene."
    fi
    ;;
  abort-upgrade|abort-remove|abort-deconfigure)
    ;;
  *)
    echo "postinst called with unknown argument '$1'" >&2
    exit 1
    ;;
esac
exit 0
EOF

  cat > "$DEB_ROOT/DEBIAN/prerm" <<'EOF'
#!/bin/sh
set -e

case "$1" in
  remove|deconfigure)
    if [ ! -e /etc/systemd/system/kerosene.service ] && [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
      systemctl stop kerosene-listen-check.timer 2>/dev/null || true
      systemctl disable kerosene-listen-check.timer 2>/dev/null || true
      systemctl stop kerosene-listen-check.service 2>/dev/null || true
      systemctl stop kerosene.service 2>/dev/null || true
      systemctl disable kerosene.service 2>/dev/null || true
    fi
    ;;
  upgrade|failed-upgrade)
    ;;
  *)
    echo "prerm called with unknown argument '$1'" >&2
    exit 1
    ;;
esac
exit 0
EOF

  {
    cat <<'EOF'
#!/bin/sh
set -e

EOF
    printf '%s\n\n%s\n\n' "$IS_SETUP_MODE_FN" "$RESTORE_AVAHI_FN"
    cat <<'EOF'
case "$1" in
  remove)
    if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
      systemctl daemon-reload 2>/dev/null || true
      systemctl reset-failed kerosene.service kerosene-listen-check.service kerosene-listen-check.timer 2>/dev/null || true
    fi
    ;;
  purge)
    if [ ! -e /etc/systemd/system/kerosene.service ] && [ ! -e /usr/local/bin/kerosene ]; then
      rm -f /etc/systemd/system/kerosene.service.d/10-install.conf \
            /etc/systemd/system/kerosene.service.d/10-install.conf.kerosene-bak
      rmdir /etc/systemd/system/kerosene.service.d 2>/dev/null || true
      restore_avahi_config /etc/avahi/avahi-daemon.conf /etc/avahi/avahi-daemon.conf.kerosene-bak || true
    fi
    if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
      systemctl daemon-reload 2>/dev/null || true
      systemctl reset-failed kerosene.service kerosene-listen-check.service kerosene-listen-check.timer 2>/dev/null || true
    fi
    if [ -d /var/lib/kerosene ]; then
      if [ -z "$(ls -A -- /var/lib/kerosene 2>/dev/null)" ] || is_setup_mode_dir /var/lib/kerosene; then
        rm -rf -- /var/lib/kerosene
      else
        echo "Kerosene: kept vault data in /var/lib/kerosene."
        echo "To permanently delete the vault, run:"
        echo "  sudo rm -rf /var/lib/kerosene"
      fi
    fi
    if [ -d /etc/kerosene/tls ]; then
      echo "Kerosene: kept TLS certificate in /etc/kerosene/tls so devices stay trusted across reinstalls."
      echo "To permanently remove it, run:"
      echo "  sudo rm -rf /etc/kerosene/tls"
    fi
    ;;
  upgrade|failed-upgrade|abort-install|abort-upgrade|disappear)
    ;;
  *)
    echo "postrm called with unknown argument '$1'" >&2
    exit 1
    ;;
esac
exit 0
EOF
  } > "$DEB_ROOT/DEBIAN/postrm"

  chmod 0755 "$DEB_ROOT/DEBIAN/postinst" "$DEB_ROOT/DEBIAN/prerm" "$DEB_ROOT/DEBIAN/postrm"
  sh -n "$DEB_ROOT/DEBIAN/postinst"
  sh -n "$DEB_ROOT/DEBIAN/prerm"
  sh -n "$DEB_ROOT/DEBIAN/postrm"

  (
    cd "$DEB_ROOT"
    find usr -type f | LC_ALL=C sort | xargs md5sum > DEBIAN/md5sums
  )
  chmod 0644 "$DEB_ROOT/DEBIAN/md5sums"

  # Normalize directory permissions.
  find "$DEB_ROOT/usr" -type d -exec chmod 0755 {} +

  DEB_OUT="$OUT_DIR/kerosene_${DEB_VER}_${DEB_ARCH}.deb"
  # Use xz compression (not Ubuntu 22.04's default zstd) so Debian 12+ and
  # Ubuntu 22.04+ both unpack the archive cleanly.
  dpkg-deb -Z xz --root-owner-group --build "$DEB_ROOT" "$DEB_OUT" >/dev/null
  echo "Built $DEB_OUT"
fi

if [[ "$BUILD_RPM" -eq 1 ]]; then
  command -v rpmbuild >/dev/null 2>&1 || { echo "error: rpmbuild not found" >&2; exit 1; }
  RPM_TOP="$WORK/rpmbuild"
  mkdir -p "$RPM_TOP"/{BUILD,RPMS,SOURCES,SPECS,SRPMS}

  RPM_SPEC="$RPM_TOP/SPECS/kerosene.spec"
  {
    cat <<EOF
%define _build_id_links none
%define debug_package %{nil}
%global __os_install_post %{nil}
%global _binary_payload w2.xzdio
%global _source_payload w2.xzdio

Name:           kerosene
Version:        ${RPM_VER}
Release:        1
Summary:        Self-hosted end-to-end encrypted drive for files and photos
License:        AGPL-3.0-or-later
Group:          Applications/System
URL:            https://github.com/kerosenehq/kerosene
Packager:       ${MAINTAINER}
AutoReqProv:    no
Requires:       libc.so.6(GLIBC_2.34)(64bit)
Requires:       libcrypto.so.3()(64bit)
Requires:       iproute
Requires:       systemd
Recommends:     avahi

%description
Kerosene is a self-hosted end-to-end encrypted drive for files and photos.
The server stores only encrypted data and an encrypted index while your
browser, mobile app, or CLI holds the keys.

After installing, run 'kerosene setup' as root to configure and start the
hardened systemd service.

%install
install -d -m 0755 %{buildroot}/usr/bin
install -d -m 0755 %{buildroot}/usr/lib/systemd/system
install -d -m 0755 %{buildroot}/usr/lib/sysusers.d
install -d -m 0755 %{buildroot}/usr/share/man/man1
install -d -m 0755 %{buildroot}/usr/share/licenses/kerosene

install -m 0755 "${BIN_STAGED}" %{buildroot}/usr/bin/kerosene
install -m 0644 "${WORK}/units/kerosene.service" %{buildroot}/usr/lib/systemd/system/kerosene.service
install -m 0644 "${WORK}/units/kerosene-listen-check.service" %{buildroot}/usr/lib/systemd/system/kerosene-listen-check.service
install -m 0644 "${WORK}/units/kerosene-listen-check.timer" %{buildroot}/usr/lib/systemd/system/kerosene-listen-check.timer
install -m 0644 "${ROOT}/dist/kerosene.sysusers" %{buildroot}/usr/lib/sysusers.d/kerosene.conf
install -m 0644 "${WORK}/kerosene.1.gz" %{buildroot}/usr/share/man/man1/kerosene.1.gz
install -m 0644 "${ROOT}/LICENSE" %{buildroot}/usr/share/licenses/kerosene/LICENSE

%files
%attr(0755,root,root) /usr/bin/kerosene
%attr(0644,root,root) /usr/lib/systemd/system/kerosene.service
%attr(0644,root,root) /usr/lib/systemd/system/kerosene-listen-check.service
%attr(0644,root,root) /usr/lib/systemd/system/kerosene-listen-check.timer
%attr(0644,root,root) /usr/lib/sysusers.d/kerosene.conf
%attr(0644,root,root) /usr/share/man/man1/kerosene.1.gz
%license /usr/share/licenses/kerosene/LICENSE

%post
set -e
if command -v systemd-sysusers >/dev/null 2>&1; then
  systemd-sysusers /usr/lib/sysusers.d/kerosene.conf || true
fi
if ! getent group kerosene >/dev/null 2>&1; then
  groupadd --system kerosene
fi
if ! id -u kerosene >/dev/null 2>&1; then
  useradd --system -g kerosene --home-dir /var/lib/kerosene --shell /usr/sbin/nologin kerosene
fi
if [ ! -d /var/lib/kerosene ]; then
  install -d -o kerosene -g kerosene -m 0700 /var/lib/kerosene
fi

if [ -e /etc/systemd/system/kerosene.service ] || [ -e /usr/local/bin/kerosene ]; then
  echo "Kerosene: an install.sh installation exists and overrides the packaged service."
  echo "To switch over without touching your vault, run:"
  echo "  sudo ./install.sh --uninstall   # keeps /var/lib/kerosene"
  echo "  sudo kerosene setup"
elif [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
  systemctl daemon-reload || true
  if [ "\$1" -ge 2 ]; then
    if systemctl is-active --quiet kerosene.service 2>/dev/null; then
      systemctl restart kerosene.service || true
      _port=""
      if [ -r /run/kerosene/listen.env ]; then
        _port="\$(sed -n 's/^KEROSENE_LISTEN_PORT=\\([0-9][0-9]*\\)\$/\\1/p' /run/kerosene/listen.env | tail -n 1)"
      fi
      [ -n "\$_port" ] || _port=8443
      _i=0
      while [ "\$_i" -lt 20 ]; do
        if ss -Htl "sport = :\$_port" 2>/dev/null | grep -q .; then
          break
        fi
        sleep 0.25 2>/dev/null || sleep 1
        _i=\$((_i + 1))
      done
    fi
    /usr/bin/kerosene doctor || true
  else
    echo "Run 'sudo kerosene setup' to configure and start Kerosene."
  fi
elif [ "\$1" -eq 1 ]; then
  echo "Run 'sudo kerosene setup' to configure and start Kerosene."
fi

%preun
set -e
if [ "\$1" -eq 0 ]; then
  if [ ! -e /etc/systemd/system/kerosene.service ] && [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
    systemctl stop kerosene-listen-check.timer 2>/dev/null || true
    systemctl disable kerosene-listen-check.timer 2>/dev/null || true
    systemctl stop kerosene-listen-check.service 2>/dev/null || true
    systemctl stop kerosene.service 2>/dev/null || true
    systemctl disable kerosene.service 2>/dev/null || true
  fi
fi

%postun
set -e
EOF
    # Escape any '%' inside embedded helpers (none expected, safe guard).
    printf '%s\n\n%s\n\n' "$IS_SETUP_MODE_FN" "$RESTORE_AVAHI_FN"
    cat <<EOF
if [ "\$1" -eq 0 ]; then
  if [ ! -e /etc/systemd/system/kerosene.service ] && [ ! -e /usr/local/bin/kerosene ]; then
    rm -f /etc/systemd/system/kerosene.service.d/10-install.conf \\
          /etc/systemd/system/kerosene.service.d/10-install.conf.kerosene-bak
    rmdir /etc/systemd/system/kerosene.service.d 2>/dev/null || true
    restore_avahi_config /etc/avahi/avahi-daemon.conf /etc/avahi/avahi-daemon.conf.kerosene-bak || true
  fi
  if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload 2>/dev/null || true
    systemctl reset-failed kerosene.service kerosene-listen-check.service kerosene-listen-check.timer 2>/dev/null || true
  fi
  if [ -d /var/lib/kerosene ]; then
    if [ -z "\$(ls -A -- /var/lib/kerosene 2>/dev/null)" ] || is_setup_mode_dir /var/lib/kerosene; then
      rm -rf -- /var/lib/kerosene
    else
      echo "Kerosene: kept vault data in /var/lib/kerosene."
      echo "To permanently delete the vault, run:"
      echo "  sudo rm -rf /var/lib/kerosene"
    fi
  fi
  if [ -d /etc/kerosene/tls ]; then
    echo "Kerosene: kept TLS certificate in /etc/kerosene/tls so devices stay trusted across reinstalls."
    echo "To permanently remove it, run:"
    echo "  sudo rm -rf /etc/kerosene/tls"
  fi
fi

%changelog
* ${RPM_DATE} ${MAINTAINER} - ${RPM_VER}-1
- Release ${VERSION}
EOF
  } > "$RPM_SPEC"

  rpmbuild \
    --define "_topdir ${RPM_TOP}" \
    --define "_tmppath ${WORK}/rpm-tmp" \
    --target "${RPM_ARCH}-linux" \
    -bb "$RPM_SPEC" >/dev/null

  RPM_BUILT="$RPM_TOP/RPMS/${RPM_ARCH}/kerosene-${RPM_VER}-1.${RPM_ARCH}.rpm"
  [[ -f "$RPM_BUILT" ]] || { echo "error: expected RPM not found at $RPM_BUILT" >&2; exit 1; }
  RPM_OUT="$OUT_DIR/kerosene-${RPM_VER}-1.${RPM_ARCH}.rpm"
  install -m 0644 "$RPM_BUILT" "$RPM_OUT"
  echo "Built $RPM_OUT"
fi
