#!/bin/sh
# Installs the CISOTK Atlas agent on a Linux server with systemd.
#
#   sudo ./packaging/install.sh --api https://... --key atl_...
#   sudo ./packaging/install.sh --remove
#
# --program-names   also show which program holds each port (see README)
#
# To read Active Directory too, for Olympus:
#   --directory dc1.corp.example.com --directory-user cisotk@corp.example.com
#   --directory-ca FILE   the company's certificate authority, if needed
# The password is asked, or read from the standard input.
#
# It puts one program in /usr/local/bin, one file in /etc/cisotk-atlas and one
# systemd service. It creates the user "cisotk-atlas", which can't log in.
set -eu

REPO=https://github.com/cisotk/Atlas-Agent
BIN=/usr/local/bin/atlas-agent
CONF=/etc/cisotk-atlas/agent.conf
UNIT=/etc/systemd/system/cisotk-atlas.service
API='' KEY='' REMOVE='' NAMES='' DIR='' DIRUSER='' DIRCA=''

die() { echo "atlas: $*" >&2; exit 1; }

while [ $# -gt 0 ]; do
  case $1 in
    --api) API=${2:?--api needs an address}; shift 2 ;;
    --key) KEY=${2:?--key needs a key}; shift 2 ;;
    --program-names) NAMES=yes; shift ;;
    --directory) DIR=${2:?--directory needs a server}; shift 2 ;;
    --directory-user) DIRUSER=${2:?--directory-user needs a name}; shift 2 ;;
    --directory-ca) DIRCA=${2:?--directory-ca needs a file}; shift 2 ;;
    --remove) REMOVE=yes; shift ;;
    *) die "unknown option $1" ;;
  esac
done
[ "$(id -u)" = 0 ] || die "run it with sudo"
command -v systemctl >/dev/null || die "systemd is needed (see README, \"Without systemd\")"
[ -z "$DIRCA" ] || DIRCA=$(realpath "$DIRCA")
cd "$(dirname "$0")/.."

if [ -n "$REMOVE" ]; then
  systemctl disable --now cisotk-atlas 2>/dev/null || true
  rm -rf "$BIN" "$UNIT" "$UNIT.d" /etc/cisotk-atlas /var/lib/cisotk-atlas
  systemctl daemon-reload
  if id cisotk-atlas >/dev/null 2>&1; then userdel cisotk-atlas; fi
  echo "The agent is gone. Remove the machine in CISOTK too if you don't want to see it any more."
  exit 0
fi

if [ ! -f "$CONF" ]; then
  if [ -z "$API" ] || [ -z "$KEY" ]; then die "--api and --key are needed: copy the command from the Atlas page in CISOTK"; fi
fi

if [ -n "$DIR" ]; then
  [ -n "$DIRUSER" ] || die "--directory needs --directory-user"
  if [ -t 0 ]; then
    printf 'Password of %s: ' "$DIRUSER" >&2
    stty -echo; IFS= read -r PASS; stty echo; echo >&2
  else
    IFS= read -r PASS || true
  fi
  [ -n "$PASS" ] || die "no password"
fi

# 1. The program: the one next to this script, or built here, or the release.
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
if [ -x ./atlas-agent ]; then
  cp ./atlas-agent "$TMP/atlas-agent"
elif command -v go >/dev/null && CGO_ENABLED=0 go build -trimpath -o "$TMP/atlas-agent" . 2>/dev/null; then
  echo "Built from the source in this folder."
else
  case $(uname -m) in
    x86_64) ARCH=amd64 ;;
    aarch64 | arm64) ARCH=arm64 ;;
    *) die "no release for $(uname -m): install Go and run this again" ;;
  esac
  FILE=atlas-agent-linux-$ARCH.tar.gz
  for f in "$FILE" SHA256SUMS; do
    curl -fsSL --proto '=https' -o "$TMP/$f" "$REPO/releases/latest/download/$f" || die "couldn't download $f"
  done
  (cd "$TMP" && grep " $FILE\$" SHA256SUMS | sha256sum -c -) || die "the download doesn't match its checksum"
  tar -xzf "$TMP/$FILE" -C "$TMP" atlas-agent
fi

# 2. The user, the configuration, the service.
id cisotk-atlas >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin cisotk-atlas
install -m 0755 "$TMP/atlas-agent" "$BIN"
if [ -n "$API" ]; then
  install -d -m 0750 -g cisotk-atlas /etc/cisotk-atlas
  OFF=$(sed -n 's/^ *off *=/off =/p' "$CONF" 2>/dev/null || true)
  AD=$(sed -n '/^ *directory/p' "$CONF" 2>/dev/null || true)
  umask 027
  { echo "api = $API"; echo "key = $KEY"; echo "${OFF:-# off = software, links}"; [ -z "$AD" ] || echo "$AD"; } >"$CONF"
  chgrp cisotk-atlas "$CONF"
  chmod 0640 "$CONF"
  rm -f /var/lib/cisotk-atlas/token # join again, with the new key
fi
if [ -n "$DIR" ]; then
  umask 027
  printf '%s\n' "$PASS" >/etc/cisotk-atlas/directory.password
  sed -i '/^ *directory/d' "$CONF"
  { echo "directory = $DIR"; echo "directory_user = $DIRUSER"; echo "directory_password_file = /etc/cisotk-atlas/directory.password"; } >>"$CONF"
  if [ -n "$DIRCA" ]; then
    install -m 0640 "$DIRCA" /etc/cisotk-atlas/directory-ca.pem
    echo "directory_ca = /etc/cisotk-atlas/directory-ca.pem" >>"$CONF"
  fi
  chgrp cisotk-atlas /etc/cisotk-atlas/*
fi
install -m 0644 packaging/cisotk-atlas.service "$UNIT"
rm -rf "$UNIT.d"
if grep -q '^ *directory *=' "$CONF"; then # a large directory needs more room
  install -d "$UNIT.d"
  install -m 0644 packaging/directory.conf "$UNIT.d/directory.conf"
fi
if [ -n "$NAMES" ]; then
  install -d "$UNIT.d"
  install -m 0644 packaging/program-names.conf "$UNIT.d/program-names.conf"
fi
systemctl daemon-reload
systemctl enable cisotk-atlas >/dev/null 2>&1
systemctl restart cisotk-atlas

if [ -n "$DIR" ]; then
  "$BIN" --check || echo "atlas: the agent runs, but look at the line above" >&2
fi
echo "Installed. The machine appears on the Atlas page within a minute."
echo "What it sends:  atlas-agent --show"
echo "What it says:   journalctl -u cisotk-atlas"
