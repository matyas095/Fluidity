//! Turns cryptic OpenVPN / wg-quick log lines into a sentence a person can act on.

const HINTS: &[(&str, &str)] = &[
    ("AUTH_FAILED", "The server rejected your username or password. Check them (a saved login has been forgotten)."),
    ("TLS key negotiation failed to occur within", "The secure handshake with the server timed out. The server may be down, the address or port may be wrong, or your network blocks the VPN."),
    ("TLS handshake failed", "The secure handshake with the server failed. The server may be down, or the address/port may be wrong."),
    ("Cannot resolve host address", "The server's name could not be looked up. Check your internet connection and the server address."),
    ("Connection refused", "The server refused the connection. Check the port and the protocol (UDP or TCP) in the configuration."),
    ("Network is unreachable", "There is no route to the server. Check that you are online."),
    ("No route to host", "There is no route to the server. Check that you are online."),
    ("bad decrypt", "The private key's passphrase was wrong. Connect again and re-enter it."),
    ("Cannot load private key", "The private key could not be read: its passphrase is probably wrong."),
    ("Options error", "There is a mistake in the configuration file (see the line above this one)."),
    ("Cannot open TUN/TAP dev", "OpenVPN could not create the network device. Is another VPN using it, or is the tun module missing?"),
    ("Cannot ioctl TUNSETIFF", "OpenVPN could not create the network device. Is another VPN using it, or is the tun module missing?"),
    ("certificate verify failed", "The server's certificate was not accepted. The CA in your configuration may be wrong, or the certificate has expired."),
    ("VERIFY ERROR", "The server's certificate was not accepted. The CA in your configuration may be wrong, or the certificate has expired."),
    ("no common cipher", "The server and your configuration share no cipher. Try adding: data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305"),
    ("Inactivity timeout", "The server stopped responding."),
    ("Error opening configuration file", "The configuration file was not found."),
    ("resolvconf: command not found", "wg-quick needs a DNS tool: install it (Debian/Ubuntu: sudo apt install resolvconf) or remove the DNS line from the configuration."),
    ("Protocol not supported", "The WireGuard kernel module is missing. Install wireguard (or a newer kernel)."),
    ("Unknown device type", "The WireGuard kernel module is missing. Install wireguard (or a newer kernel)."),
];

/// A plain-language explanation for a log line, if we know one.
pub fn explain(line: &str) -> Option<&'static str> {
    // Options the SERVER pushes that this client does not know (e.g. the Windows-only block-outside-dns) are
    // logged as errors but ignored by OpenVPN; the connection carries on.
    if line.contains("[PUSH-OPTIONS]") || line.contains("PUSH_REPLY") {
        return None;
    }
    HINTS.iter().find(|(pat, _)| line.contains(pat)).map(|(_, hint)| *hint)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explains_the_common_failures() {
        let cases = [
            ("AUTH: Received control message: AUTH_FAILED", "username or password"),
            ("TLS Error: TLS key negotiation failed to occur within 60 seconds", "handshake"),
            ("RESOLVE: Cannot resolve host address: vpn.example.com:1194", "looked up"),
            ("Options error: In [CMD-LINE]:1: Error opening configuration file: x.ovpn", "mistake in the configuration"),
            ("/usr/bin/wg-quick: line 32: resolvconf: command not found", "resolvconf"),
            ("VERIFY ERROR: depth=0, error=certificate has expired", "certificate"),
        ];
        for (line, expect) in cases {
            let hint = explain(line).unwrap_or_else(|| panic!("no hint for {line}"));
            assert!(hint.contains(expect), "{line} -> {hint}");
        }
    }

    #[test]
    fn stays_quiet_about_ordinary_lines() {
        assert_eq!(explain("Initialization Sequence Completed"), None);
        assert_eq!(explain("TCP/UDP: Preserving recently used remote address"), None);
        // seen in a real, successful connection:
        assert_eq!(explain("PUSH: Received control message: 'PUSH_REPLY,dhcp-option DNS 1.1.1.1,ping 15,ping-restart 120,peer-id 0'"), None);
        assert_eq!(explain("Options error: Unrecognized option or missing or extra parameter(s) in [PUSH-OPTIONS]:3: block-outside-dns (2.6.19)"), None);
        assert_eq!(explain("Timers: ping 15, ping-restart 120"), None);
        assert!(explain("[openvpn] Inactivity timeout (--ping-restart), restarting").is_some());
    }
}
