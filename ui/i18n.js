"use strict";
// Translations. The English text in the page is the key: any text that has an entry here is
// replaced when the language is Czech. Anything without an entry stays English.
const CS = {
  Connections: "Připojení", General: "Obecné", Appearance: "Vzhled", Advanced: "Pokročilé", About: "O aplikaci",
  Connected: "Připojeno", Connecting: "Připojování", Reconnecting: "Obnovování spojení", Disconnecting: "Odpojování",
  Disconnected: "Odpojeno", "Authentication failed": "Přihlášení selhalo",
  Connect: "Připojit", Disconnect: "Odpojit", Edit: "Upravit", Duplicate: "Duplikovat", Delete: "Smazat",
  "Details…": "Podrobnosti…", "Connection Log…": "Protokol připojení…", "Options…": "Možnosti…",
  "Import from file…": "Importovat ze souboru…", "Import from link…": "Importovat z odkazu…",
  "Paste configuration…": "Vložit konfiguraci…", "New WireGuard connection…": "Nové připojení WireGuard…",
  "New OpenVPN connection…": "Nové připojení OpenVPN…",
  Startup: "Spuštění", Behaviour: "Chování", Updates: "Aktualizace", Theme: "Motiv", Language: "Jazyk",
  "Auto-connect on launch": "Automaticky se připojit po spuštění",
  "Disconnect all when closing the window": "Odpojit vše při zavření okna",
  "Confirm before disconnecting": "Potvrdit před odpojením",
  "Keep running in the tray when the window is closed": "Po zavření okna běžet dál v oznamovací oblasti",
  "Start Fluidity when I log in (in the tray)": "Spustit Fluidity po přihlášení (v oznamovací oblasti)",
  "Reconnect automatically if the connection drops": "Automaticky se znovu připojit při výpadku",
  "Check for updates on launch": "Při spuštění zkontrolovat aktualizace",
  "Colour scheme": "Barevné schéma", "Dark Blue": "Tmavě modrá", Light: "Světlé", None: "Žádné",
  Executable: "Spustitelný soubor", "Extra arguments": "Další argumenty", "Installed version": "Nainstalovaná verze",
  "Use the DNS servers pushed by the VPN (Linux)": "Použít DNS servery od VPN (Linux)",
  "Update repository (owner/repo)": "Repozitář aktualizací (vlastník/repozitář)",
  "Settings folder": "Složka s nastavením", Files: "Soubory", "System check": "Kontrola systému",
  "Check again": "Zkontrolovat znovu", "Remove kill-switch rules": "Odstranit pravidla kill switche",
  "Kill switch": "Kill switch", "Check for updates": "Zkontrolovat aktualizace",
  Cancel: "Zrušit", Save: "Uložit", Close: "Zavřít", OK: "OK", "Go back": "Zpět", Install: "Instalovat",
  "Copy log": "Kopírovat protokol", "Open release page": "Otevřít stránku vydání",
  "Desktop notifications (connected, dropped, problems)": "Oznámení na ploše (připojeno, výpadek, problémy)",
  "Connect automatically on untrusted Wi-Fi": "Automaticky se připojit v nedůvěryhodné Wi-Fi",
  "Connection to use": "Použité připojení", "Trusted networks (comma separated)": "Důvěryhodné sítě (oddělené čárkou)",
  Backup: "Záloha", Support: "Podpora", "Back up…": "Zálohovat…", "Restore…": "Obnovit…",
  "Copy diagnostics": "Kopírovat diagnostiku", "Forget saved login": "Zapomenout uložené přihlášení",
  "Remember in the system keychain": "Zapamatovat v systémové klíčence",
  "Private key passphrase": "Heslo k soukromému klíči", "Wrong private key passphrase.": "Špatné heslo k soukromému klíči.",
  "This connection needs a username and password: sign in.": "Toto připojení vyžaduje uživatelské jméno a heslo: přihlaste se.",
  "This connection's private key is password-protected: enter its passphrase.": "Soukromý klíč tohoto připojení je chráněn heslem: zadejte ho.",
  Folder: "Složka", "Only these networks": "Pouze tyto sítě", "Search connections…": "Hledat připojení…",
  Download: "Stahování", Upload: "Odesílání",
  Username: "Uživatelské jméno", Password: "Heslo", Name: "Název",
  "Before connecting": "Před připojením", "After connecting": "Po připojení",
  "Before disconnecting": "Před odpojením", "After disconnecting": "Po odpojení",
  "Update available": "Je dostupná aktualizace", "Update failed": "Aktualizace selhala",
  "OpenVPN and WireGuard client": "Klient pro OpenVPN a WireGuard",
  "Unofficial, personal-use clone.": "Neoficiální klon pro osobní použití.",
  "Not implemented yet.": "Zatím neimplementováno.",
  "Private key": "Soukromý klíč", "Public key": "Veřejný klíč", Generate: "Vygenerovat", Address: "Adresa",
  Endpoint: "Koncový bod", "Allowed IPs": "Povolené IP", "Preshared key (optional)": "Sdílený klíč (volitelný)",
  Create: "Vytvořit", Import: "Importovat", "Link to a configuration (https)": "Odkaz na konfiguraci (https)",
  "not available on this system (needs the Linux admin helper)": "na tomto systému není k dispozici (vyžaduje správcovského pomocníka na Linuxu)",
  "none seen yet": "zatím žádný", "none yet (no traffic has gone through the tunnel?)": "zatím žádný (netekl tunelem žádný provoz?)",
  ago: "zpět", "no handshake": "bez handshake", "no handshake for": "bez handshake už", "old: the tunnel may not be working": "starý: tunel možná nefunguje",
  "Kill switch is ON: traffic outside the VPN is blocked. Click to remove the rules.":
    "Kill switch je ZAPNUTÝ: provoz mimo VPN je blokován. Kliknutím pravidla odstraníte.",
  "Click for how to install.": "Klikněte pro návod k instalaci.",
};

let lang = "en";
function setLang(setting) {
  const auto = (navigator.language || "en").toLowerCase().startsWith("cs") ? "cs" : "en";
  lang = setting === "cs" || setting === "en" ? setting : auto;
}
function t(s) {
  return lang === "cs" && CS[s] ? CS[s] : s;
}
function translateTree(root) {
  if (lang !== "cs" || !root) return;
  const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
  for (let n = walker.nextNode(); n; n = walker.nextNode()) {
    const key = n.nodeValue.trim();
    if (key && CS[key]) n.nodeValue = n.nodeValue.replace(key, CS[key]);
  }
  root.querySelectorAll?.("[placeholder],[title]").forEach((el) => {
    for (const a of ["placeholder", "title"]) {
      const v = el.getAttribute(a);
      if (v && CS[v]) el.setAttribute(a, CS[v]);
    }
  });
}
