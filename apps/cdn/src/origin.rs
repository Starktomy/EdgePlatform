//! Origin sockets are pinned, independent of both Host and SNI. A local
//! allowlist can narrow the public address policy but cannot override it.
use anyhow::Result;
use ipnet::IpNet;
use nix::ifaddrs::getifaddrs;
use std::{
    collections::HashSet,
    net::{IpAddr, SocketAddr},
    sync::LazyLock,
};

static EXCLUDED: LazyLock<Vec<IpNet>> = LazyLock::new(|| {
    include_str!("../../../contracts/netpolicy/excluded.cidr")
        .split_whitespace()
        .map(|cidr| cidr.parse().expect("invalid embedded egress policy"))
        .collect()
});

// Refresh on startup and every snapshot load, including cold recovery.
// Never perform interface enumeration in the request hot path.
pub fn local_addresses() -> Result<HashSet<IpAddr>> {
    let mut local = HashSet::new();
    for interface in getifaddrs()? {
        if let Some(addr) = interface.address {
            if let Some(v4) = addr.as_sockaddr_in() {
                local.insert(IpAddr::V4(v4.ip()));
            } else if let Some(v6) = addr.as_sockaddr_in6() {
                local.insert(IpAddr::V6(v6.ip()).to_canonical());
            }
        }
    }
    Ok(local)
}

pub fn allowed(address: SocketAddr, listen: SocketAddr, local: &HashSet<IpAddr>) -> bool {
    let ip = address.ip();
    address.port() != 0
        && ip != listen.ip().to_canonical()
        && !local.contains(&ip)
        && !matches!(address, SocketAddr::V6(v6) if v6.scope_id() != 0 || v6.ip().octets()[0] & 0xe0 != 0x20)
        && !EXCLUDED.iter().any(|prefix| prefix.contains(&ip))
}

pub fn valid_name(name: &str) -> bool {
    crate::snapshot::dns_name(name)
        && name
            .rsplit_once('.')
            .is_some_and(|(_, last)| !last.bytes().all(|b| b.is_ascii_digit()))
        && ![
            ".localhost",
            ".local",
            ".internal",
            ".home.arpa",
            ".onion",
            ".invalid",
        ]
        .iter()
        .any(|suffix| name.ends_with(suffix))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_nonlocal_public_sockets_can_be_allowlisted() {
        let listen = "93.184.216.1:443".parse().unwrap();
        let local = HashSet::from(["93.184.216.3".parse().unwrap()]);
        for addr in [
            "0.0.0.0:80",
            "127.1.2.3:80",
            "[::1]:80",
            "10.0.0.1:80",
            "172.31.255.255:80",
            "192.168.1.1:80",
            "100.100.100.200:80",
            "169.254.169.254:80",
            "168.63.129.16:80",
            "224.0.0.1:80",
            "255.255.255.255:80",
            "198.18.1.2:80",
            "192.0.2.1:80",
            "[::ffff:127.0.0.1]:80",
            "[::ffff:93.184.216.2]:80",
            "[64:ff9b::1]:80",
            "[2002::1]:80",
            "[2001:db8::1]:80",
            "[3fff::1]:80",
            "[fd00::1]:80",
            "[fe80::1]:80",
            "[2606:2800::1%1]:80",
            "93.184.216.1:8080",
            "93.184.216.3:443",
            "93.184.216.2:0",
        ] {
            assert!(!allowed(addr.parse().unwrap(), listen, &local), "{addr}");
        }
        for addr in ["93.184.216.2:80", "[2606:2800:220:1::2]:443"] {
            assert!(allowed(addr.parse().unwrap(), listen, &local));
        }
        for name in ["localhost", "a.local", "a.internal", "127.1", "127.0.0.1"] {
            assert!(!valid_name(name));
        }
        assert!(valid_name("origin.test"));
    }
}
