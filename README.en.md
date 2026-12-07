# AmneziaWG Multi for macOS

[Русская версия](README.md)

A modified [AmneziaWG Apple](https://github.com/amnezia-vpn/amneziawg-apple) client with multiple simultaneous tunnels, per-network and per-domain routing, DNS rules, and a kill switch.

The primary target is **macOS 12 or later**. On macOS, a local root daemon manages the tunnels: it creates a virtual `utun`, routes, DNS rules, and `pf` rules. This build therefore requires **neither a paid Apple Developer Program membership nor the Network Extensions capability**.

> This is an unofficial modification. The installer changes system networking and installs a LaunchDaemon. Review the source and back up important configurations before installing it.

## Features

- Multiple AmneziaWG/WireGuard tunnels in one composite profile.
- Default route through a selected tunnel or directly (`direct`).
- IPv4/IPv6 network and subnet rules.
- Exact-domain and domain-with-subdomains rules.
- Dedicated DNS servers and DNS transport routes for selected domains.
- Shared default DNS servers and a selectable route for all other queries.
- Per-backend status based on fresh handshakes and a `Connected: X/Y` counter.
- Settings for every tunnel in the composite profile, not just the primary one.
- A `pf` kill switch covering IPv4 and IPv6 without editing `/etc/pf.conf`.
- Restoration of an active profile after a daemon restart or reboot.
- Emergency network recovery from the application menu.
- Per-application restrictions: selected apps can use the network only through their assigned tunnel.

## Quick installation

Requirements:

- macOS 12+;
- full Xcode, not only Command Line Tools;
- Go and the standard macOS developer tools;
- GitHub SSH access only if you clone over SSH.

If Xcode is installed but not selected:

```bash
sudo xcode-select -s /Applications/Xcode.app/Contents/Developer
sudo xcodebuild -license accept
```

Install Go with Homebrew:

```bash
brew install go
```

Clone and install:

```bash
git clone git@github.com:JIEgOKOJI/amnezia-wg-multi-macos.git
cd amnezia-wg-multi-macos
./Scripts/install-macos.sh
```

The script:

1. Checks Xcode, Go, and the required utilities.
2. Builds the Go backend, application, and `AmneziaWGDaemon`.
3. Signs the components ad-hoc.
4. Asks for confirmation and administrator privileges through `sudo`.
5. Stops the active profile in the previous version.
6. Saves the previous app as `/Applications/AmneziaWG.backup-<timestamp>.app`.
7. Installs the app and the `org.amnezia.awg.multi-daemon` LaunchDaemon.
8. Opens the app. Select a profile and click **Connect** after installation.

Useful options:

```bash
# Build and sign only; do not install or change networking
./Scripts/install-macos.sh --build-only

# Skip the replacement prompt; sudo may still ask for a password
./Scripts/install-macos.sh --yes
```

The default bundle ID is `org.amnezia.awg.multi`, and the default App Group is `group.org.amnezia.awg.multi`. Both can be overridden for a local build:

```bash
APP_ID=org.example.multivpn APP_GROUP=group.org.example.multivpn ./Scripts/install-macos.sh
```

## Usage

### 1. Import source tunnels

1. Open **Manage tunnels** from the menu-bar icon.
2. Click **+ → Import tunnels** and select `.conf` files.
3. Confirm that each source tunnel connects successfully on its own.

Configuration files, private keys, endpoints, and user-specific routes are not included in this repository.

### 2. Create a composite profile

1. Open the gear menu in the tunnel management window.
2. Select the composite-profile item.
3. Select two or more source tunnels.
4. Choose the default route:
   - a tunnel name sends everything through it except `direct` rules;
   - `direct` keeps everything direct except rules explicitly assigned to tunnels.
5. Configure the default DNS servers and their route.
6. Add network, domain, and DNS rules.
7. Click **Save and connect**.

The composite profile appears in the regular tunnel list as `Multi: …`. Its detail view shows every tunnel's settings and all routing rules. The app sends the current profile to the daemon again before every connection.

### 3. Network rules

Format: `network -> destination`.

```text
10.0.0.0/8 -> office
2001:db8::/32 -> home
192.168.50.0/24 -> direct
```

`office` and `home` are placeholder tunnel names. The longest prefix wins. Networks from `AllowedIPs` also create implicit routes through their respective tunnels.

### 4. Domain rules

Format: `domain -> tunnel` or `domain -> direct`.

```text
service.example.com -> office
*.example.com -> home
external.example.net -> direct
```

- `service.example.com` matches only that exact name.
- `*.example.com` matches both `example.com` and its subdomains.
- Routes are created from addresses in DNS responses received by the built-in proxy.
- If tunnel and `direct` rules share an IP address, the tunnel wins.

### 5. DNS rules

Format: `domain -> DNS servers @ route`.

```text
*.example.com -> 1.1.1.1 @ office
service.example.net -> 1.1.1.1, 8.8.8.8 @ direct
```

The **Default DNS** field accepts a comma-separated server list. The adjacent selector chooses a tunnel or `direct` for all remaining queries.

### 6. Application restrictions

1. Choose **App restrictions** in the gear menu.
2. Add an `.app`, select its required tunnel, and save.
3. Start it with **Launch** or its shortcut in `~/Applications/AmneziaWG`.

The daemon assigns a separate group to the process, inherited by its children. `pf` allows the group to reach only addresses routed through its assigned tunnel, and only while that tunnel has a fresh handshake. If the global default route uses another tunnel, that default is blocked for the restricted app: it cannot use another backend through the shared `utun`. Dynamic domain routes are enforced in the same way as static routes.

Limitations: the app must be started through AmneziaWG; system-launched XPC services, the system resolver, and ICMP may not be covered. In particular, a browser's networking processes may be started separately by the system. For Telegram, select **Settings → Advanced → Connection type → No proxy**: its Web Proxy uses the system WebKit Networking process with a different group and can bypass the restriction.

## Kill switch and network recovery

While a profile is active, `pf` permits only required link-setup traffic, tunnel interfaces, endpoints, and explicit `direct` rules. The system default route is preserved; full-tunnel mode uses more-specific `/1` routes for IPv4 and IPv6.

When the default route points to a tunnel, local-network access is blocked too. Add the relevant subnet with the `direct` destination to allow it.

If networking stops working:

1. Choose **Restore Internet…** in the menu-bar menu or the gear menu.
2. If the app or daemon is unavailable, run:

```bash
sudo /Applications/AmneziaWG.app/Contents/PlugIns/AmneziaWGDaemon --recover
```

This removes the kill switch, routes, and DNS overrides, then restarts the daemon without an active tunnel.

Daemon log:

```bash
tail -f /var/log/amneziawg-multi.log
```

## Manual build and tests

Usually `./Scripts/install-macos.sh --build-only` is sufficient. The individual steps are:

```bash
make -C Sources/WireGuardKitGo build

xcodebuild \
  -project WireGuard.xcodeproj \
  -target WireGuardmacOS \
  -configuration Release \
  -sdk macosx \
  APP_ID_MACOS=org.amnezia.awg.multi \
  CODE_SIGNING_ALLOWED=NO \
  build

swift build -c release --product AmneziaWGDaemon
swift test --filter MultiTunnel
swift test --filter LeakProtectionTests
```

To work in Xcode, open `WireGuard.xcodeproj` and select `WireGuardmacOS`. The daemon-based macOS workflow does not require a paid developer profile.

## Uninstall

Disable the app's launch-at-login option first if you enabled it. Then run:

```bash
sudo /Applications/AmneziaWG.app/Contents/PlugIns/AmneziaWGDaemon --recover
sudo launchctl bootout system/org.amnezia.awg.multi-daemon
sudo rm /Library/LaunchDaemons/org.amnezia.awg.multi-daemon.plist
sudo rm -rf /Applications/AmneziaWG.app
```

These commands keep user configurations in `/Library/Application Support/AmneziaWG`. Remove them separately only if they are no longer needed; they may contain private keys.

## License

MIT. See [COPYING](COPYING). Based on AmneziaWG and WireGuard for Apple.
