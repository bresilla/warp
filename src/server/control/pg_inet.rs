use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

pub type PgIp = String;

pub fn pg_host(addr: Ipv4Addr) -> PgIp {
    addr.to_string()
}

pub fn pg_ipv6_host(addr: Ipv6Addr) -> PgIp {
    addr.to_string()
}

pub fn parse_ipnet(raw: &str) -> anyhow::Result<ipnet::IpNet> {
    let trimmed = raw.trim();
    if let Ok(net) = ipnet::IpNet::from_str(trimmed) {
        return Ok(net);
    }
    match IpAddr::from_str(trimmed)? {
        IpAddr::V4(v4) => Ok(ipnet::IpNet::V4(ipnet::Ipv4Net::new(v4, 32)?)),
        IpAddr::V6(v6) => Ok(ipnet::IpNet::V6(ipnet::Ipv6Net::new(v6, 128)?)),
    }
}

pub fn parse_ipv4_addr(raw: &str) -> anyhow::Result<Ipv4Addr> {
    match parse_ipnet(raw)? {
        ipnet::IpNet::V4(v) => Ok(v.addr()),
        _ => anyhow::bail!("expected IPv4 address"),
    }
}
