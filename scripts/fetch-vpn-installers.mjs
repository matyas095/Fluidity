// Downloads the official OpenVPN and WireGuard Windows installers that the Windows setup bundles
// (src-tauri/vpn-installers/), and checks their SHA-256 before anything uses them.
//   node scripts/fetch-vpn-installers.mjs
// To update a version: change the url, download it once, put its `sha256sum` below
// (compare with the hash the vendor publishes where there is one).
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const OUT = join(dirname(fileURLToPath(import.meta.url)), "..", "src-tauri", "vpn-installers");

const FILES = [
  {
    name: "openvpn.msi",
    url: "https://swupdate.openvpn.org/community/releases/OpenVPN-2.7.10-I001-amd64.msi",
    sha256: "77b20c83628280422ca04d8979ff61e5871592283231b258eec63afd1e8f3bc3",
  },
  {
    name: "wireguard.msi",
    url: "https://download.wireguard.com/windows-client/wireguard-amd64-1.1.1.msi",
    sha256: "7bfed60ad61b785c914b38b61555a975488e1d3ec472dbfb2fcdf498fca75242",
  },
];

const sha256 = (buf) => createHash("sha256").update(buf).digest("hex");
mkdirSync(OUT, { recursive: true });

let failed = false;
for (const f of FILES) {
  const dest = join(OUT, f.name);
  if (existsSync(dest) && sha256(readFileSync(dest)) === f.sha256) {
    console.log(`ok       ${f.name} (already downloaded, hash matches)`);
    continue;
  }
  process.stdout.write(`download ${f.name} ... `);
  const res = await fetch(f.url, { redirect: "follow" });
  if (!res.ok) {
    console.log(`FAILED (HTTP ${res.status})`);
    failed = true;
    continue;
  }
  const buf = Buffer.from(await res.arrayBuffer());
  const got = sha256(buf);
  if (got !== f.sha256) {
    console.log(`REJECTED: sha256 ${got} does not match the pinned ${f.sha256}`);
    failed = true;
    continue;
  }
  writeFileSync(dest + ".part", buf);
  renameSync(dest + ".part", dest);
  console.log(`ok (${(buf.length / 1048576).toFixed(1)} MB, hash matches)`);
}
process.exit(failed ? 1 : 0);
