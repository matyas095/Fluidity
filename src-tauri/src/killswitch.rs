#![allow(dead_code)] // the Windows/macOS parts are only called on those systems; their tests run everywhere
//! Kill switch: while a VPN is up, block all traffic that does not go through the tunnel, so
//! nothing leaks if the VPN drops. Linux only (nftables); other systems say so.
//!
//! The rules live in their own table, `inet fluidity_ks`, so removing them never touches your
//! other firewall rules. They are removed when you disconnect or quit, and by
//! Advanced → "Remove kill-switch rules" if Fluidity ever stops without doing so.
use std::net::IpAddr;

pub const TABLE: &str = "fluidity_ks";

/// The nftables ruleset for a tunnel to `server` (the VPN server's address).
pub fn ruleset(server: &str) -> Result<String, String> {
    let ip: IpAddr = server.parse().map_err(|_| format!("not an IP address: {server}"))?;
    let to_server = match ip {
        IpAddr::V4(_) => format!("ip daddr {ip} accept"),
        IpAddr::V6(_) => format!("ip6 daddr {ip} accept"),
    };
    Ok(format!(
        "table inet {TABLE}\n\
         delete table inet {TABLE}\n\
         table inet {TABLE} {{\n\
         \x20 chain output {{\n\
         \x20   type filter hook output priority 0; policy accept;\n\
         \x20   oifname \"lo\" accept\n\
         \x20   oifname \"tun*\" accept\n\
         \x20   oifname \"tap*\" accept\n\
         \x20   oifname \"ovpn*\" accept\n\
         \x20   {to_server}\n\
         \x20   udp dport {{ 67, 68 }} accept\n\
         \x20   icmpv6 type {{ nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit, nd-router-advert }} accept\n\
         \x20   drop\n\
         \x20 }}\n\
         }}\n"
    ))
}

/// PowerShell that blocks outbound traffic except the VPN server, the tunnel address and DHCP.
pub fn windows_apply_script(server: &str, tunnel_ip: &str) -> Result<String, String> {
    let server: IpAddr = server.parse().map_err(|_| format!("not an IP address: {server}"))?;
    let tunnel: IpAddr = tunnel_ip.parse().map_err(|_| format!("not an IP address: {tunnel_ip}"))?;
    Ok(format!(
        "$ErrorActionPreference='Stop'\n\
         Get-NetFirewallRule -Group 'FluidityKS' -ErrorAction SilentlyContinue | Remove-NetFirewallRule\n\
         New-NetFirewallRule -DisplayName 'Fluidity KS server' -Group 'FluidityKS' -Direction Outbound -Action Allow -RemoteAddress {server} | Out-Null\n\
         New-NetFirewallRule -DisplayName 'Fluidity KS tunnel' -Group 'FluidityKS' -Direction Outbound -Action Allow -LocalAddress {tunnel} | Out-Null\n\
         New-NetFirewallRule -DisplayName 'Fluidity KS dhcp' -Group 'FluidityKS' -Direction Outbound -Action Allow -Protocol UDP -LocalPort 68 -RemotePort 67 | Out-Null\n\
         Set-NetFirewallProfile -Profile Domain,Public,Private -DefaultOutboundAction Block\n"
    ))
}

/// Puts the default outbound action back to Allow first (so the internet works again), then deletes our rules.
pub fn windows_remove_script() -> String {
    "$ErrorActionPreference='Continue'\n\
     Set-NetFirewallProfile -Profile Domain,Public,Private -DefaultOutboundAction Allow\n\
     Get-NetFirewallRule -Group 'FluidityKS' -ErrorAction SilentlyContinue | Remove-NetFirewallRule\n"
        .into()
}

/// pf rules for macOS: only loopback, the tunnel (utun), the VPN server and DHCP may send.
pub fn pf_rules(server: &str) -> Result<String, String> {
    let ip: IpAddr = server.parse().map_err(|_| format!("not an IP address: {server}"))?;
    Ok(format!(
        "pass out quick on lo0 all\n\
         pass out quick on utun all\n\
         pass out quick to {ip}\n\
         pass out quick proto udp from any port 68 to any port 67\n\
         pass out quick inet6 proto icmp6 all\n\
         block drop out quick all\n"
    ))
}

pub fn mac_apply_script(server: &str) -> Result<String, String> {
    let rules = pf_rules(server)?;
    Ok(format!(
        "TOKEN=$(/sbin/pfctl -E 2>&1 | /usr/bin/awk '/Token/ {{print $NF}}')\n\
         [ -n \"$TOKEN\" ] && echo \"$TOKEN\" > /var/run/fluidity_ks.token\n\
         /sbin/pfctl -a com.apple/fluidity_ks -f - <<'RULES'\n{rules}RULES\n"
    ))
}

pub fn mac_remove_script() -> String {
    "/sbin/pfctl -a com.apple/fluidity_ks -F all 2>/dev/null\n\
     if [ -f /var/run/fluidity_ks.token ]; then /sbin/pfctl -X \"$(cat /var/run/fluidity_ks.token)\" 2>/dev/null; rm -f /var/run/fluidity_ks.token; fi\n"
        .into()
}

#[cfg(any(target_os = "macos", windows))]
fn run_elevated(bin: &str, args: &[String]) -> Result<(), String> {
    let out = crate::vpn::elevated(bin, args, true).output().map_err(|e| format!("could not start: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!("failed ({}): {}", out.status, String::from_utf8_lossy(&out.stderr).trim()))
    }
}

#[cfg(windows)]
fn ps_encoded(script: &str) -> Vec<String> {
    use base64::{engine::general_purpose::STANDARD, Engine};
    let utf16: Vec<u8> = script.encode_utf16().flat_map(|c| c.to_le_bytes()).collect();
    vec!["-NoProfile".into(), "-NonInteractive".into(), "-EncodedCommand".into(), STANDARD.encode(utf16)]
}

/// Turns the kill switch on. `server` is the VPN server's address, `tunnel_ip` the address inside the tunnel.
pub fn apply(server: &str, tunnel_ip: &str) -> Result<(), String> {
    let _ = tunnel_ip;
    #[cfg(target_os = "linux")]
    {
        use std::{io::Write, process::{Command, Stdio}};
        let rules = ruleset(server)?;
        let mut child = Command::new("pkexec")
            .args(["nft", "-f", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("could not start nft: {e}"))?;
        child.stdin.take().ok_or("no stdin")?.write_all(rules.as_bytes()).map_err(|e| e.to_string())?;
        let out = child.wait_with_output().map_err(|e| e.to_string())?;
        return if out.status.success() {
            Ok(())
        } else {
            Err(format!("nft failed: {}", String::from_utf8_lossy(&out.stderr).trim()))
        };
    }
    #[cfg(target_os = "macos")]
    {
        return run_elevated("/bin/sh", &["-c".into(), mac_apply_script(server)?]);
    }
    #[cfg(windows)]
    {
        return run_elevated("powershell", &ps_encoded(&windows_apply_script(server, tunnel_ip)?));
    }
    #[allow(unreachable_code)]
    Err("The kill switch is not available on this system.".into())
}

pub fn remove() -> Result<(), String> {
    #[cfg(target_os = "linux")]
    {
        let out = std::process::Command::new("pkexec")
            .args(["nft", "delete", "table", "inet", TABLE])
            .output()
            .map_err(|e| format!("could not start nft: {e}"))?;
        let err = String::from_utf8_lossy(&out.stderr);
        // "No such file or directory": the table is already gone, which is what we want
        return if out.status.success() || err.contains("No such file") {
            Ok(())
        } else {
            Err(format!("nft failed: {}", err.trim()))
        };
    }
    #[cfg(target_os = "macos")]
    {
        return run_elevated("/bin/sh", &["-c".into(), mac_remove_script()]);
    }
    #[cfg(windows)]
    {
        return run_elevated("powershell", &ps_encoded(&windows_remove_script()));
    }
    #[allow(unreachable_code)]
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_a_ruleset_for_v4_and_v6_servers() {
        let r = ruleset("203.0.113.7").unwrap();
        assert!(r.contains("ip daddr 203.0.113.7 accept"));
        assert!(r.contains("oifname \"tun*\" accept"));
        assert!(r.trim_end().ends_with('}'));
        assert!(r.contains("\n    drop\n"));
        assert!(ruleset("2001:db8::1").unwrap().contains("ip6 daddr 2001:db8::1 accept"));
    }

    #[test]
    fn rejects_anything_that_is_not_an_ip() {
        assert!(ruleset("1.2.3.4; flush ruleset").is_err());
        assert!(ruleset("example.com").is_err());
    }

    #[test]
    fn windows_scripts_allow_only_what_is_needed_and_validate_addresses() {
        let s = windows_apply_script("203.0.113.7", "10.8.0.6").unwrap();
        assert!(s.contains("-RemoteAddress 203.0.113.7") && s.contains("-LocalAddress 10.8.0.6"));
        assert!(s.contains("-DefaultOutboundAction Block"));
        // the allow rules exist before the default flips to Block
        assert!(s.find("New-NetFirewallRule").unwrap() < s.find("DefaultOutboundAction Block").unwrap());
        assert!(windows_apply_script("1.2.3.4; calc", "10.8.0.6").is_err());
        assert!(windows_apply_script("203.0.113.7", "$(evil)").is_err());
        // removing restores Allow before deleting the rules
        let r = windows_remove_script();
        assert!(r.find("DefaultOutboundAction Allow").unwrap() < r.find("Remove-NetFirewallRule").unwrap());
    }

    #[test]
    fn mac_scripts_load_pf_rules_into_their_own_anchor() {
        let s = mac_apply_script("203.0.113.7").unwrap();
        assert!(s.contains("pfctl -a com.apple/fluidity_ks -f -") && s.contains("pass out quick to 203.0.113.7"));
        assert!(s.contains("block drop out quick all") && s.contains("on utun"));
        assert!(mac_apply_script("1.2.3.4 ; rm -rf /").is_err());
        assert!(mac_remove_script().contains("pfctl -X"));
    }

    /// If nft is installed, let it check the syntax of our ruleset (no changes are made).
    /// Without root nft cannot even check, so this only does something when run as root
    /// (e.g. `sudo cargo test`).
    #[test]
    fn nft_accepts_the_syntax_when_available() {
        use std::{io::Write, process::{Command, Stdio}};
        // CI: write the ruleset out so a separate `sudo nft -c -f` step can check it for real
        if let Ok(path) = std::env::var("FLUIDITY_NFT_DUMP") {
            std::fs::write(path, ruleset("203.0.113.7").unwrap()).unwrap();
        }
        let root = Command::new("id").arg("-u").output().is_ok_and(|o| String::from_utf8_lossy(&o.stdout).trim() == "0");
        if !root {
            return; // nft cannot check anything without root
        }
        let Ok(mut child) = Command::new("nft")
            .args(["-c", "-f", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
        else {
            return;
        };
        child.stdin.take().unwrap().write_all(ruleset("203.0.113.7").unwrap().as_bytes()).unwrap();
        let out = child.wait_with_output().unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        if err.contains("Operation not permitted") || err.contains("Permission denied") {
            return; // cannot even check without privileges
        }
        assert!(out.status.success(), "nft rejected the ruleset: {err}");
    }
}
