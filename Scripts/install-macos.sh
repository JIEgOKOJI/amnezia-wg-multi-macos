#!/bin/bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SCRIPT="$ROOT/Scripts/install-macos.sh"
WORK_DIR="$ROOT/.build/macos-installer"
STAGED_APP="$WORK_DIR/AmneziaWG.app"
DESTINATION="/Applications/AmneziaWG.app"
APP_ID="${APP_ID:-org.amnezia.awg.multi}"
APP_GROUP="${APP_GROUP:-group.org.amnezia.awg.multi}"

usage() {
    cat <<'EOF'
Usage: ./Scripts/install-macos.sh [--build-only] [--yes]

Builds and installs AmneziaWG Multi for macOS. Run it as a regular user;
the installation phase asks for administrator privileges through sudo.

Options:
  --build-only  Build and sign the app without installing it.
  --yes         Do not ask for confirmation before replacing the installed app.
  -h, --help    Show this help.

Optional environment variables:
  APP_ID        Application bundle ID (default: org.amnezia.awg.multi).
  APP_GROUP     App Group ID (default: group.org.amnezia.awg.multi).
EOF
}

stop_daemon_profile() {
    python3 - <<'PY'
import json
import socket

try:
    client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    client.settimeout(15)
    client.connect('/var/run/amneziawg-multi.sock')
    client.sendall(json.dumps({'command': 'stop', 'profile': None}).encode())
    print(client.recv(65536).decode().strip())
    client.close()
except OSError as error:
    print(f'Daemon stop skipped: {error}')
PY
}

install_staged() {
    if [ "$(id -u)" -ne 0 ]; then
        echo 'The installation phase must run as root.' >&2
        exit 1
    fi
    if [ ! -d "$STAGED_APP" ]; then
        echo "Staged app is missing: $STAGED_APP" >&2
        exit 1
    fi

    codesign --verify --deep --strict "$STAGED_APP"
    stop_daemon_profile
    pkill -TERM -f '^/Applications/AmneziaWG.app/Contents/MacOS/AmneziaWG$' 2>/dev/null || true
    sleep 2

    BACKUP=''
    if [ -d "$DESTINATION" ]; then
        BACKUP="/Applications/AmneziaWG.backup-$(date +%Y%m%d%H%M%S).app"
        mv "$DESTINATION" "$BACKUP"
    fi

    restore_backup() {
        echo 'Installation failed; restoring the previous app.' >&2
        rm -rf "$DESTINATION"
        if [ -n "$BACKUP" ] && [ -d "$BACKUP" ]; then
            mv "$BACKUP" "$DESTINATION"
            "$DESTINATION/Contents/PlugIns/AmneziaWGDaemon" --install || true
        fi
    }
    trap restore_backup ERR

    ditto "$STAGED_APP" "$DESTINATION"
    chown -R root:wheel "$DESTINATION"
    codesign --verify --deep --strict "$DESTINATION"
    "$DESTINATION/Contents/PlugIns/AmneziaWGDaemon" --install

    CONSOLE_UID="$(stat -f '%u' /dev/console 2>/dev/null || true)"
    if [ -n "$CONSOLE_UID" ] && [ "$CONSOLE_UID" != '0' ]; then
        launchctl asuser "$CONSOLE_UID" /usr/bin/open "$DESTINATION"
    fi

    trap - ERR
    echo "Installed: $DESTINATION"
    if [ -n "$BACKUP" ]; then
        echo "Backup: $BACKUP"
    fi
    echo 'Open AmneziaWG, select a profile and click Connect.'
}

build() {
    if [ "$(id -u)" -eq 0 ]; then
        echo 'Run the build as a regular user, not root. The script will use sudo only for installation.' >&2
        exit 1
    fi

    for command in xcodebuild xcrun swift go make codesign ditto python3; do
        if ! command -v "$command" >/dev/null 2>&1; then
            echo "Required command is missing: $command" >&2
            exit 1
        fi
    done
    if ! xcodebuild -version >/dev/null 2>&1; then
        cat >&2 <<'EOF'
Full Xcode is required. Select it and accept the license:
  sudo xcode-select -s /Applications/Xcode.app/Contents/Developer
  sudo xcodebuild -license accept
EOF
        exit 1
    fi
    xcrun --sdk macosx --show-sdk-path >/dev/null

    echo 'Building the WireGuard Go backend…'
    make -C "$ROOT/Sources/WireGuardKitGo" build

    echo 'Building the macOS application…'
    xcodebuild \
        -project "$ROOT/WireGuard.xcodeproj" \
        -target WireGuardmacOS \
        -configuration Release \
        -sdk macosx \
        APP_ID_MACOS="$APP_ID" \
        CODE_SIGNING_ALLOWED=NO \
        build

    echo 'Building the privileged daemon…'
    swift build --package-path "$ROOT" -c release --product AmneziaWGDaemon
    DAEMON_DIR="$(swift build --package-path "$ROOT" -c release --show-bin-path)"

    rm -rf "$WORK_DIR"
    mkdir -p "$WORK_DIR/entitlements"
    ditto "$ROOT/build/Release/AmneziaWG.app" "$STAGED_APP"
    ditto "$DAEMON_DIR/AmneziaWGDaemon" "$STAGED_APP/Contents/PlugIns/AmneziaWGDaemon"

    HELPER="$STAGED_APP/Contents/Library/LoginItems/WireGuardLoginItemHelper.app"
    EXTENSION="$STAGED_APP/Contents/PlugIns/WireGuardNetworkExtension.appex"
    /usr/libexec/PlistBuddy -c "Set :com.wireguard.macos.app_group_id $APP_GROUP" "$STAGED_APP/Contents/Info.plist"
    /usr/libexec/PlistBuddy -c "Set :com.wireguard.macos.app_group_id $APP_GROUP" "$HELPER/Contents/Info.plist"
    /usr/libexec/PlistBuddy -c "Set :com.wireguard.macos.app_group_id $APP_GROUP" "$EXTENSION/Contents/Info.plist"

    cp "$ROOT/Sources/WireGuardApp/UI/macOS/WireGuard.entitlements" "$WORK_DIR/entitlements/app.entitlements"
    cp "$ROOT/Sources/WireGuardApp/UI/macOS/LoginItemHelper/LoginItemHelper.entitlements" "$WORK_DIR/entitlements/helper.entitlements"
    cp "$ROOT/Sources/WireGuardNetworkExtension/WireGuardNetworkExtension_macOS.entitlements" "$WORK_DIR/entitlements/extension.entitlements"
    for entitlement in "$WORK_DIR"/entitlements/*.entitlements; do
        /usr/libexec/PlistBuddy -c "Set :com.apple.security.application-groups:0 $APP_GROUP" "$entitlement"
    done

    codesign --force --sign - --timestamp=none "$STAGED_APP/Contents/PlugIns/AmneziaWGDaemon"
    codesign --force --sign - --timestamp=none --entitlements "$WORK_DIR/entitlements/helper.entitlements" "$HELPER"
    codesign --force --sign - --timestamp=none --entitlements "$WORK_DIR/entitlements/extension.entitlements" "$EXTENSION"
    codesign --force --sign - --timestamp=none --entitlements "$WORK_DIR/entitlements/app.entitlements" "$STAGED_APP"
    codesign --verify --deep --strict "$STAGED_APP"

    echo "Build ready: $STAGED_APP"
}

MODE='install'
ASSUME_YES=0
case "${1:-}" in
    --build-only) MODE='build-only' ;;
    --yes) ASSUME_YES=1 ;;
    --install-only)
        install_staged
        exit 0
        ;;
    -h|--help)
        usage
        exit 0
        ;;
    '') ;;
    *)
        usage >&2
        exit 2
        ;;
esac

build
if [ "$MODE" = 'build-only' ]; then
    exit 0
fi

if [ "$ASSUME_YES" -ne 1 ]; then
    printf 'This replaces /Applications/AmneziaWG.app and disconnects the active profile. Continue? [y/N] '
    read -r answer
    case "$answer" in
        y|Y|yes|YES) ;;
        *) echo 'Installation cancelled.'; exit 0 ;;
    esac
fi

sudo bash "$SCRIPT" --install-only
