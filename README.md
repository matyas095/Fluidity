# Fluidity

A desktop OpenVPN **and WireGuard** client modelled on SparkLabs' Viscosity: a connection list with a lock icon and
status per row, a right-click menu, a tab strip (Connections, General, Appearance, Advanced, About) and a
dark-blue theme. It runs on Linux, Windows and macOS.

> Unofficial, for personal use. It is a front-end for the VPN software already on your computer, not a copy of
> SparkLabs' code.

Built with [Tauri 2](https://tauri.app/): a Rust backend and a small web UI (`ui/`, no bundler).

## What it does

- **Imports** `.ovpn` and WireGuard `.conf` files from a file, a link, or pasted text (the type is detected). Each
  import is copied into the app's own folder together with the files it references, so it keeps working if you
  move the original. **New WireGuard connection…** is a form (it can generate the key pair); **New OpenVPN
  connection…** starts from a template.
- **Connect / disconnect** with a double-click, Enter, the context menu or the **tray icon**; asks for a username and
  password when the OpenVPN config has a bare `auth-user-pass`.
- **Live status, log and details:** state per connection, connected time, tunnel IP, server and traffic (OpenVPN),
  log with a *Copy log* button.
- **Auto-reconnect:** if an established OpenVPN connection drops, it tries again (up to 5 times, 3 s apart).
- **Scripts per connection** (*Options…*): before/after connecting and disconnecting, run as you with
  `FLUIDITY_NAME`, `FLUIDITY_EVENT`, `FLUIDITY_TUNNEL_IP` and `FLUIDITY_SERVER_IP` set (60 s limit; a failing
  before-connect script stops the connection).
- **Kill switch** (*Options…*, OpenVPN only, off by default; nftables on Linux, see below for Windows and macOS): once the tunnel is up, an nftables table
  blocks everything that does not go through it, so nothing leaks if the VPN drops. It is removed when you
  disconnect or quit; if Fluidity ever stops without doing so, *Advanced → Remove kill-switch rules* (or the red
  banner) restores the connection. It asks for your administrator password again, and reconnecting after a drop only
  works if the server address in your config is an IP address (the rules do not allow DNS lookups).
- **DNS (Linux):** uses `openvpn-systemd-resolved` when installed, so the VPN's DNS servers apply.
- **Saved logins in the system keychain** (Secret Service / Keychain / Credential Manager): tick *Remember* in the
  sign-in dialog. A login the server rejects is forgotten; *Forget saved login* is in the menu. Without a keychain
  service the login is simply not saved.
- **Plain-language errors:** known OpenVPN / wg-quick failures (wrong password, TLS timeout, unknown host, missing
  modules…) get a one-line suggestion in the log, a toast and a notification. **Copy diagnostics** (Advanced →
  Support) copies versions, system check and the redacted log (no keys, host names or full addresses).
- **Desktop notifications** for connected, dropped and problems (switch off in General).
- **Search and folders** for long lists (*Options… → Folder*; the search box appears from 6 connections), and a
  **traffic graph** per connection (Details…, plus a sparkline in the list; OpenVPN).
- **Wi-Fi rules** (General): connect a chosen VPN on any Wi-Fi not in your trusted list, disconnect it when you
  return to a trusted one (only if the rules started it). Needs `nmcli` on Linux; a connection that asks for a login
  needs a saved one.
- **Only some networks through the VPN** (*Options… → Only these networks*, e.g. `10.0.0.0/8, 192.168.5.0/24`):
  OpenVPN ignores the server's redirect-gateway and adds just those routes; WireGuard's `AllowedIPs` is replaced.
  The kill switch is not applied to such a connection.
- **Backup / restore** of all connections, files and options in one AES-256-GCM encrypted file (Advanced → Backup).
- **Kill switch on Windows (Windows Firewall) and macOS (pf)** as well as Linux (nftables), OpenVPN only.
- **Tray icon** with every connection, and an option to keep running there when the window is closed (GNOME needs
  the AppIndicator extension to show tray icons).
- **Settings:** auto-connect on launch, disconnect on quit, confirm before disconnecting, theme (Dark Blue / Light),
  language (English / Čeština, automatic by default), OpenVPN executable and extra arguments.
- **Keyboard:** ↑/↓ select, Enter connect/disconnect, Delete remove, F2 or Ctrl+E edit, Ctrl+I import, Ctrl+D
  duplicate, Ctrl+L log, Ctrl+1…5 tabs. The window remembers its size and position.

How it works per system:

| | Linux | macOS | Windows |
|---|---|---|---|
| Administrator rights | `pkexec` (polkit), asked **once per session**: one root helper serves every connect, disconnect and kill-switch change until the app closes | `osascript` password prompt (each time) | UAC through PowerShell (each time) |
| OpenVPN | `openvpn` | `openvpn` (Homebrew) | OpenVPN installer (`C:\Program Files\OpenVPN`) |
| WireGuard | `wg-quick up/down` | `wg-quick` (Homebrew) | `wireguard.exe` tunnel service |

OpenVPN runs with `--management` on a local port: the app reads the state from it and disconnects with
`signal SIGTERM`, so the same code works everywhere. Passwords go into a temporary file that is deleted as soon as
the connection is up.

## Requirements

Fluidity drives OpenVPN and WireGuard. The **System check** (Advanced tab) and a banner on the Connections page
show what is missing, with the install command for your system.

- **Windows:** the setup bundles the official OpenVPN and WireGuard installers and asks at the end whether to install
  them automatically (answer *No* to install them yourself; ones already installed are skipped). Uninstalling
  Fluidity leaves them installed.
- **Linux:** the `.deb` and `.rpm` depend on them, so the package manager installs them with Fluidity. Otherwise:
  `sudo apt install openvpn wireguard-tools policykit-1`.
- **macOS:** `brew install openvpn wireguard-tools`.

## Updates

Fluidity checks the latest published GitHub release at launch (switch off in General) and from *About → Check for
updates*. When a newer version exists you can **Install** it (the right file for your system is downloaded,
checked against `SHA256SUMS` when the release has one — and, if you put your public signing key in
`src-tauri/update-signing-key.asc` before building, only if that file was signed by it (`SHA256SUMS.asc`, made by
`scripts/release.sh --sign`; the key to use is the `fluidity-signing-key.asc` it writes). A release without a valid
signature is then refused, and replaces the current version; active VPN connections are
closed first) or **Stay on the current version**, which shows a warning and stops asking about that version.

Released builds know their repository from CI (`FLUIDITY_REPO`); for a local build set it in *Advanced → Update
repository* (`owner/repo`).

## Develop

Needs Node 22+, Rust (stable) and, on Linux, the Tauri system packages
(`libwebkit2gtk-4.1-dev libappindicator3-dev librsvg2-dev patchelf libssl-dev libxdo-dev`).

```bash
npm install
npm run dev        # run the app
npm run build      # bundles in src-tauri/target/release/bundle/
npm run vpn:fetch  # Windows only, before building: downloads the OpenVPN/WireGuard installers the setup bundles
npm run icons      # regenerate src-tauri/icons from packaging/fluidity.svg
```

Settings and connection list live in the app config folder (Linux: `~/.config/dev.local.fluidity/`).

## Release

Releases are built by GitHub Actions for Windows, Linux (`.AppImage`, `.deb`, `.rpm`) and macOS (Apple Silicon and
Intel `.dmg`) when a version tag is pushed. Create and push the tag with the script:

```bash
scripts/release.sh 0.2.0 --dry-run         # rehearsal: checks, commits, push check, files that would be built
scripts/release.sh 0.2.0 --bump            # write the version into package.json/tauri.conf.json/Cargo.toml, commit, tag, push
scripts/release.sh 0.2.0 --sign            # also sign SHA256SUMS with your GPG key once the build is done
```

```powershell
.\scripts\release.ps1 0.2.0 --dry-run      # native PowerShell version, same options (or scripts\release.cmd)
```

The release is created as a **draft**; check the files and publish it on GitHub. Windows builds are unsigned
(SmartScreen: *More info → Run anyway*) and macOS builds are ad-hoc signed, not notarized (right-click → Open).

## Tests

```bash
npm run test:ui      # the real ui/app.js in a headless DOM with a stubbed backend (jsdom)
npm run test         # that plus cargo test
cargo test -- --ignored   # in src-tauri: also talks to the real GitHub API
```

`cargo test` covers config import, script running, the update flow against a local fake GitHub (download, checksum
refusal, signature checks with a real GPG-made key, AppImage swap), backup encryption, route parsing, Wi-Fi name parsing, redaction, error hints, tool detection and the kill-switch ruleset. CI (`.github/workflows/ci.yml`) runs the tests on
Linux, Windows and macOS and builds the Windows installer. Not covered by automated tests: anything that needs
administrator rights or a real VPN (connecting, the kill switch on a real firewall, installing an update package).

## Code signing

Windows builds are unsigned (SmartScreen: *More info → Run anyway*) and macOS builds are ad-hoc signed, not
notarized (right-click → Open). Real signing needs paid certificates (Windows Authenticode, Apple Developer ID);
Tauri reads them from CI secrets: see <https://v2.tauri.app/distribute/sign/windows/> and
<https://v2.tauri.app/distribute/sign/macos/>.

## Layout

```
src-tauri/src/main.rs   Tauri commands (profiles, settings, connect/disconnect)
src-tauri/src/vpn.rs    OpenVPN/WireGuard process control, per-OS elevation, stats, reconnect
src-tauri/src/opts.rs   per-connection scripts and options
src-tauri/src/killswitch.rs  kill switch (nftables / Windows Firewall / pf)
src-tauri/src/{secrets,hints,diagnostics,backup,routes,network}.rs  keychain, error hints, diagnostics, backup, split routes, Wi-Fi rules
packaging/              winget, Homebrew, Flatpak, AUR templates (unbuilt)
src-tauri/src/tray.rs   tray icon and menu
src-tauri/src/update.rs update check and install from GitHub releases
src-tauri/src/store.rs  settings, profiles, config sniffing
ui/                     index.html, style.css, app.js, i18n.js (Czech)
scripts/                release.sh, release.ps1, release.cmd, make-icons.mjs, fetch-vpn-installers.mjs, ui-test.mjs
.github/workflows/      ci.yml (tests on 3 systems), release.yml (tag → build → draft release)
```
