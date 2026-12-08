#!/bin/bash
# Builds "Home Network" (menu bar app for netmon).
#   ./build.sh          build, install to ~/Applications and start at login (LaunchAgent)
#   ./build.sh <dir>    build only, into <dir>/Home Network.app
# Settings (optional): defaults write local.netmon.homenetwork server http://netmon.local
#                      defaults write local.netmon.homenetwork observerToken <observer_token from /etc/netmon.json>
set -euo pipefail
LABEL=local.netmon.homenetwork
if [ -n "${1:-}" ]; then
  mkdir -p "$1"
  OUT="$(cd "$1" && pwd)"
else
  OUT="$(mktemp -d)"
  trap 'rm -rf "$OUT"' EXIT
fi
cd "$(dirname "$0")"
APP="$OUT/Home Network.app"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS"
swiftc -O -target "$(uname -m)-apple-macos14.0" -o "$APP/Contents/MacOS/HomeNetwork" \
  main.swift Model.swift Charts.swift Views.swift Observer.swift \
  -framework AppKit -framework SwiftUI -framework CoreWLAN -framework SystemConfiguration
cat > "$APP/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleName</key><string>Home Network</string>
  <key>CFBundleIdentifier</key><string>$LABEL</string>
  <key>CFBundleExecutable</key><string>HomeNetwork</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>1.0</string>
  <key>LSMinimumSystemVersion</key><string>14.0</string>
  <key>LSUIElement</key><true/>
  <key>NSLocalNetworkUsageDescription</key><string>Reads the Raspberry Pi metrics (netmon.local) on your network.</string>
  <key>NSAppTransportSecurity</key><dict><key>NSAllowsLocalNetworking</key><true/></dict>
</dict></plist>
PLIST
codesign --force --sign - "$APP" >/dev/null

if [ -n "${1:-}" ]; then
  echo "Built: $APP"
  exit 0
fi

# Install: stop the running copy, replace it and register it as a login item.
L="gui/$(id -u)/$LABEL"
DEST="$HOME/Applications/Home Network.app"
AGENT="$HOME/Library/LaunchAgents/$LABEL.plist"
launchctl bootout "$L" 2>/dev/null || true
for _ in 1 2 3 4 5 6 7 8 9 10; do  # bootout is asynchronous
  launchctl print "$L" >/dev/null 2>&1 || break
  sleep 0.5
done
mkdir -p "$HOME/Applications" "$HOME/Library/LaunchAgents"
rm -rf "$DEST"
mv "$APP" "$DEST"
cat > "$AGENT" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>$LABEL</string>
  <key>ProgramArguments</key><array><string>$DEST/Contents/MacOS/HomeNetwork</string></array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>
  <key>ProcessType</key><string>Interactive</string>
</dict></plist>
PLIST
launchctl bootstrap "gui/$(id -u)" "$AGENT"
echo "Installed: $DEST"
