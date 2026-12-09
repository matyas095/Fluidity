cask "fluidity" do
  arch arm: "Apple-Silicon", intel: "Intel"
  version "VERSION"
  sha256 arm:   "0000000000000000000000000000000000000000000000000000000000000000",
         intel: "0000000000000000000000000000000000000000000000000000000000000000"

  url "https://github.com/OWNER/Fluidity/releases/download/v#{version}/Fluidity_#{version}_#{arch == "Intel" ? "4" : "3"}-macOS-#{arch}.dmg"
  name "Fluidity"
  desc "OpenVPN and WireGuard client"
  homepage "https://github.com/OWNER/Fluidity"

  depends_on formula: "openvpn"
  depends_on formula: "wireguard-tools"
  app "Fluidity.app"
  zap trash: "~/Library/Application Support/dev.local.fluidity"
end
