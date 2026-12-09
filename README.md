# Fluidity

A desktop OpenVPN **and WireGuard** client modelled on SparkLabs' Viscosity: a connection list with a lock icon and
status per row, a right-click menu, a tab strip (Connections, General, Appearance, Advanced, About) and a
dark-blue theme. It runs on Linux, Windows and macOS.

> Unofficial, for personal use. It is a front-end for the VPN software already on your computer, not a copy of
> SparkLabs' code.

Built with [Tauri 2](https://tauri.app/): a Rust backend and a small web UI (`ui/`, no bundler).

## What it does

- **Imports** `.ovpn` and WireGuard `.conf` files (the type is detected from the file).
- **Connect / disconnect** with a double-click or the context menu; asks for a username and password when the
  OpenVPN config has a bare `auth-user-pass`.
- **Live status and log** per connection (`Connecting`, `Connected`, `Reconnecting`, …), edit/duplicate/delete.
- **Settings:** auto-connect on launch, disconnect everything on quit, confirm before disconnecting, Dark Blue /
  Light theme, OpenVPN executable and extra arguments.

How it works per system:

| | Linux | macOS | Windows |
|---|---|---|---|
| Administrator rights | `pkexec` (polkit) | `osascript` password prompt | UAC through PowerShell |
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
checked against `SHA256SUMS` when the release has one, and replaces the current version; active VPN connections are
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

## Layout

```
src-tauri/src/main.rs   Tauri commands (profiles, settings, connect/disconnect)
src-tauri/src/vpn.rs    OpenVPN/WireGuard process control, per-OS elevation
src-tauri/src/store.rs  settings, profiles, config sniffing
ui/                     index.html, style.css, app.js
scripts/                release.sh, release.ps1, release.cmd, make-icons.mjs
.github/workflows/      release.yml (tag → build → draft release)
```
