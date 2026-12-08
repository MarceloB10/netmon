#!/bin/bash
# Installs netmon on the Raspberry Pi. Copy the repo to the Pi and run: sudo bash <repo>/deploy/install.sh
set -euo pipefail
SRC="${SRC:-$(cd "$(dirname "$0")/.." && pwd)}"
apt-get update -qq
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends ieee-data unattended-upgrades curl
install -d /opt/netmon/static/logos
install -m 644 "$SRC/netmon.py" /opt/netmon/netmon.py
find "$SRC/static" -maxdepth 1 -type f ! -name '.*' -exec install -m 644 {} /opt/netmon/static/ \;
[ ! -d "$SRC/static/logos" ] || find "$SRC/static/logos" -maxdepth 1 -type f -name '*.png' -exec install -m 644 {} /opt/netmon/static/logos/ \;  # optional site logos
# Optional extra MAC vendor prefixes: Nmap's nmap-mac-prefixes file, distributed under the Nmap Public
# Source License (not this project's license), so it is downloaded here instead of bundled.
[ -s /opt/netmon/oui-extra.txt ] || curl -fsSL https://raw.githubusercontent.com/nmap/nmap/master/nmap-mac-prefixes -o /opt/netmon/oui-extra.txt || true
[ -f /etc/netmon.json ] || install -m 644 "$SRC/deploy/netmon.json" /etc/netmon.json
install -m 644 "$SRC/deploy/netmon.service" /etc/systemd/system/netmon.service

# Fewer writes to the microSD card: keep the journal in RAM.
install -d /etc/systemd/journald.conf.d
printf '[Journal]\nStorage=volatile\nRuntimeMaxUse=30M\n' > /etc/systemd/journald.conf.d/netmon.conf
# Hardware watchdog: if the system hangs, the Pi reboots itself.
install -d /etc/systemd/system.conf.d
printf '[Manager]\nRuntimeWatchdogSec=14s\nRebootWatchdogSec=2min\n' > /etc/systemd/system.conf.d/watchdog.conf
# Optional: turn off Wi-Fi and Bluetooth on a wired Pi (DISABLE_WIRELESS=1). Takes effect after a reboot.
CFG=/boot/firmware/config.txt
if [ "${DISABLE_WIRELESS:-0}" = 1 ] && [ -f "$CFG" ]; then
  grep -q '^dtoverlay=disable-wifi' "$CFG" || printf '\n[all]\ndtoverlay=disable-wifi\ndtoverlay=disable-bt\n' >> "$CFG"
  systemctl disable --now hciuart.service 2>/dev/null || true
fi

systemctl daemon-reload
systemctl restart systemd-journald
systemctl enable --now netmon.service
sleep 3
systemctl --no-pager --lines=5 status netmon.service
