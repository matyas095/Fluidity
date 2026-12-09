//! "Copy diagnostics": a text a person can paste into a bug report, with secrets and most addresses removed.

/// Removes what should not leave the computer: keys, passwords, key blocks, host names and the last two
/// octets of IPv4 addresses.
pub fn redact(text: &str) -> String {
    let mut out = Vec::new();
    let mut in_block = false;
    for line in text.lines() {
        let t = line.trim();
        if t.starts_with("-----BEGIN") {
            in_block = true;
            out.push("[key/certificate block removed]".to_string());
            continue;
        }
        if t.starts_with("-----END") {
            in_block = false;
            continue;
        }
        if in_block {
            continue;
        }
        let low = t.to_ascii_lowercase().replace(' ', "");
        if low.starts_with("privatekey=") || low.starts_with("presharedkey=") || low.starts_with("auth-user-pass") && t.contains(' ') {
            out.push(format!("{} [redacted]", t.split([' ', '=']).next().unwrap_or("")));
            continue;
        }
        let words: Vec<&str> = line.split(' ').collect();
        if words.first() == Some(&"remote") && words.len() >= 2 {
            let rest = words[2..].join(" ");
            out.push(format!("remote [host removed] {rest}").trim_end().to_string());
            continue;
        }
        out.push(mask_ipv4(line));
    }
    out.join("\n")
}

fn mask_ipv4(line: &str) -> String {
    let b = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut i = 0;
    while i < b.len() {
        if !line.is_char_boundary(i) {
            i += 1;
            continue;
        }
        if b[i].is_ascii_digit() && (i == 0 || !(b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'.')) {
            let mut j = i;
            while j < b.len() && (b[j].is_ascii_digit() || b[j] == b'.') {
                j += 1;
            }
            let cand = &line[i..j];
            let parts: Vec<&str> = cand.split('.').collect();
            if parts.len() == 4 && parts.iter().all(|p| !p.is_empty() && p.len() <= 3 && p.parse::<u16>().is_ok_and(|n| n <= 255)) {
                out.push_str(&format!("{}.{}.x.x", parts[0], parts[1]));
                i = j;
                continue;
            }
        }
        let ch = line[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn removes_secrets_hosts_and_address_detail() {
        let text = "PrivateKey = SECRETKEY\nremote vpn.example.com 1194 udp\nTunnel IP 10.8.0.6 via 203.0.113.77:1194\n\
                    -----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\nauth-user-pass creds.txt\nversion 1.2.3\nInitialization Sequence Completed";
        let r = redact(text);
        for secret in ["SECRETKEY", "vpn.example.com", "MIIB", "creds.txt", "8.0.6", "113.77"] {
            assert!(!r.contains(secret), "{secret} leaked:\n{r}");
        }
        assert!(r.contains("10.8.x.x") && r.contains("203.0.x.x:1194"));
        assert!(r.contains("remote [host removed] 1194 udp"));
        assert!(r.contains("version 1.2.3"), "version numbers are not addresses");
        assert!(r.contains("Initialization Sequence Completed"));
        // non-ASCII text (e.g. a Czech system) must come through unharmed
        assert_eq!(redact("Připojeno přes 192.168.1.20 – žluťoučký kůň"), "Připojeno přes 192.168.x.x – žluťoučký kůň");
    }
}
