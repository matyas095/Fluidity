//! "Only send these networks through the VPN" (split tunnelling).
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone, PartialEq)]
pub enum Cidr {
    V4(Ipv4Addr, u8),
    V6(Ipv6Addr, u8),
}

fn mask_v4(len: u8) -> Ipv4Addr {
    Ipv4Addr::from(if len == 0 { 0 } else { u32::MAX << (32 - len as u32) })
}

impl Cidr {
    /// The network address (host bits cleared) in CIDR form.
    pub fn to_cidr(&self) -> String {
        match self {
            Cidr::V4(ip, len) => format!("{}/{len}", Ipv4Addr::from(u32::from(*ip) & u32::from(mask_v4(*len)))),
            Cidr::V6(ip, len) => {
                let mask = if *len == 0 { 0 } else { u128::MAX << (128 - *len as u32) };
                format!("{}/{len}", Ipv6Addr::from(u128::from(*ip) & mask))
            }
        }
    }

    /// OpenVPN arguments that add this route.
    pub fn ovpn_args(&self) -> Vec<String> {
        match self {
            Cidr::V4(ip, len) => vec![
                "--route".into(),
                Ipv4Addr::from(u32::from(*ip) & u32::from(mask_v4(*len))).to_string(),
                mask_v4(*len).to_string(),
            ],
            Cidr::V6(..) => vec!["--route-ipv6".into(), self.to_cidr()],
        }
    }
}

/// Parses "10.0.0.0/8, 192.168.1.5, fd00::/8" (commas, spaces or new lines). A bare address is a single host.
pub fn parse_routes(text: &str) -> Result<Vec<Cidr>, String> {
    let mut out = Vec::new();
    for item in text.split(|c: char| c == ',' || c.is_whitespace()).filter(|s| !s.is_empty()) {
        let (addr, len) = match item.split_once('/') {
            Some((a, l)) => (a, Some(l.parse::<u8>().map_err(|_| format!("bad prefix length in {item}"))?)),
            None => (item, None),
        };
        let ip: IpAddr = addr.parse().map_err(|_| format!("not an IP network: {item}"))?;
        out.push(match ip {
            IpAddr::V4(v4) => {
                let l = len.unwrap_or(32);
                if l > 32 {
                    return Err(format!("prefix length must be 0-32 in {item}"));
                }
                Cidr::V4(v4, l)
            }
            IpAddr::V6(v6) => {
                let l = len.unwrap_or(128);
                if l > 128 {
                    return Err(format!("prefix length must be 0-128 in {item}"));
                }
                Cidr::V6(v6, l)
            }
        });
    }
    Ok(out)
}

/// Rewrites every `AllowedIPs` line of a WireGuard config to the given networks.
pub fn apply_allowed_ips(wg_config: &str, routes: &[Cidr]) -> String {
    let list = routes.iter().map(Cidr::to_cidr).collect::<Vec<_>>().join(", ");
    let mut out = String::new();
    for line in wg_config.lines() {
        let key = line.split('=').next().unwrap_or("").trim().to_ascii_lowercase();
        if key == "allowedips" && line.contains('=') {
            out.push_str(&format!("AllowedIPs = {list}\n"));
        } else {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_networks_and_hosts() {
        let r = parse_routes("10.0.0.0/8, 192.168.1.5\nfd00::/8").unwrap();
        assert_eq!(r.len(), 3);
        assert_eq!(r[1].to_cidr(), "192.168.1.5/32");
        assert_eq!(r[0].ovpn_args(), ["--route", "10.0.0.0", "255.0.0.0"]);
        assert_eq!(r[2].ovpn_args(), ["--route-ipv6", "fd00::/8"]);
        // host bits are cleared
        assert_eq!(parse_routes("10.1.2.3/8").unwrap()[0].to_cidr(), "10.0.0.0/8");
        assert_eq!(parse_routes("172.16.5.0/12").unwrap()[0].ovpn_args()[2], "255.240.0.0");
        assert!(parse_routes("").unwrap().is_empty());
    }

    #[test]
    fn rejects_anything_else() {
        for bad in ["10.0.0.0/33", "example.com", "10.0.0.0/8; rm -rf /", "1.2.3.4/x", "::1/129"] {
            assert!(parse_routes(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn rewrites_wireguard_allowed_ips() {
        let cfg = "[Interface]\nPrivateKey = x\n\n[Peer]\nPublicKey = y\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = h:1\n";
        let out = apply_allowed_ips(cfg, &parse_routes("10.0.0.0/8,192.168.0.0/16").unwrap());
        assert!(out.contains("AllowedIPs = 10.0.0.0/8, 192.168.0.0/16\n"));
        assert!(!out.contains("0.0.0.0/0"));
        assert!(out.contains("Endpoint = h:1") && out.contains("PrivateKey = x"));
    }
}
