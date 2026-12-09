# Packaging templates

Templates for easier installs. **None of them has been built or submitted yet**: they need a published release
(replace `OWNER`, `VERSION` and the checksums), and each store has its own review process.

| File | For | How |
|---|---|---|
| `winget/*.yaml` | Windows Package Manager | fill in, `winget validate`, then PR to microsoft/winget-pkgs (or `wingetcreate update`) |
| `homebrew/fluidity.rb` | macOS | put in a tap repo `homebrew-fluidity/Casks/`, then `brew install --cask OWNER/fluidity/fluidity` |
| `flatpak/dev.local.fluidity.yml` | Linux Flatpak | `flatpak-builder`; VPN control needs host access, see the note in the file |
| `aur/PKGBUILD` | Arch Linux | `makepkg -si`, or push to the AUR |

Checksums: `sha256sum` of each release file, or take them from the release's `SHA256SUMS`.
