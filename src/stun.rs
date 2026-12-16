//! Minimal RFC 5389 STUN Binding client used to discover our UDP mapped address.

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    time::Duration,
};

use anyhow::{anyhow, bail, Context, Result};
use rand::{rngs::OsRng, RngCore};
use tokio::net::UdpSocket;

pub async fn resolve_hostport(hostport: &str) -> Result<SocketAddr> {
    let hostport = hostport
        .strip_prefix("udp://")
        .or_else(|| hostport.strip_prefix("tcp://"))
        .unwrap_or(hostport);
    let mut it = tokio::net::lookup_host(hostport)
        .await
        .with_context(|| format!("cannot resolve {hostport}"))?;
    let mut fallback = None;
    for addr in &mut it {
        if addr.is_ipv4() {
            return Ok(addr);
        }
        fallback.get_or_insert(addr);
    }
    fallback.ok_or_else(|| anyhow!("no address for {hostport}"))
}

pub async fn query_mapped(
    sock: &UdpSocket,
    server: SocketAddr,
    timeout: Duration,
) -> Result<SocketAddr> {
    let mut txid = [0u8; 12];
    OsRng.fill_bytes(&mut txid);
    let mut req = Vec::with_capacity(20);
    req.extend_from_slice(&0x0001u16.to_be_bytes()); // Binding Request
    req.extend_from_slice(&0x0000u16.to_be_bytes());
    req.extend_from_slice(&0x2112A442u32.to_be_bytes());
    req.extend_from_slice(&txid);

    sock.send_to(&req, server).await?;
    let deadline = tokio::time::Instant::now() + timeout;
    let mut buf = vec![0u8; 1500];
    loop {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        if left.is_zero() {
            bail!("stun query to {server} timed out");
        }
        let (n, from) = match tokio::time::timeout(left, sock.recv_from(&mut buf)).await {
            Ok(Ok(v)) => v,
            Ok(Err(e)) => return Err(e.into()),
            Err(_) => bail!("stun query to {server} timed out"),
        };
        if n < 20 {
            continue;
        }
        let msg_type = u16::from_be_bytes([buf[0], buf[1]]);
        if msg_type != 0x0101 || &buf[4..8] != &0x2112A442u32.to_be_bytes() || buf[8..20] != txid
        {
            continue; // not our response
        }
        let body_len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
        let end = (20 + body_len).min(n);
        let mut i = 20;
        while i + 4 <= end {
            let attr = u16::from_be_bytes([buf[i], buf[i + 1]]);
            let len = u16::from_be_bytes([buf[i + 2], buf[i + 3]]) as usize;
            let vstart = i + 4;
            let vend = vstart + len;
            if vend > end {
                break;
            }
            let val = &buf[vstart..vend];
            if attr == 0x0020 && len >= 8 {
                let fam = u16::from_be_bytes([val[0], val[1]]);
                if fam == 0x01 {
                    let port = u16::from_be_bytes([val[2], val[3]]) ^ 0x2112;
                    let ip = u32::from_be_bytes([val[4], val[5], val[6], val[7]]) ^ 0x2112A442;
                    return Ok(SocketAddr::new(
                        IpAddr::V4(Ipv4Addr::from(ip.to_be_bytes())),
                        port,
                    ));
                }
            } else if attr == 0x0001 && len >= 8 {
                let fam = u16::from_be_bytes([val[0], val[1]]);
                if fam == 0x01 {
                    let port = u16::from_be_bytes([val[2], val[3]]);
                    let ip = Ipv4Addr::new(val[4], val[5], val[6], val[7]);
                    return Ok(SocketAddr::new(IpAddr::V4(ip), port));
                }
            }
            i = vend + ((4 - (len % 4)) % 4);
        }
        let _ = from;
    }
}

/// Best-effort local IPv4 used to reach `remote` (for LAN candidates).
pub fn local_ipv4_towards(remote: IpAddr) -> Option<Ipv4Addr> {
    let sock = std::net::UdpSocket::bind(("0.0.0.0", 0)).ok()?;
    sock.connect((remote, 9)).ok()?;
    match sock.local_addr().ok()?.ip() {
        IpAddr::V4(v4) => Some(v4),
        _ => None,
    }
}

pub struct StunOutcome {
    pub candidates: Vec<SocketAddr>,
    pub public: Option<SocketAddr>,
    pub local: Option<SocketAddr>,
    pub symmetric_hint: bool,
}

/// Query STUN servers from `sock` and build our candidate list:
/// STUN-mapped address first, then local interface address (if different).
pub async fn discover_candidates(sock: &UdpSocket, servers: &[String]) -> StunOutcome {
    let local_port = sock.local_addr().map(|a| a.port()).unwrap_or(0);
    let mut mapped: Vec<SocketAddr> = Vec::new();
    for raw in servers {
        let Ok(server) = resolve_hostport(raw).await else {
            continue;
        };
        match query_mapped(sock, server, Duration::from_millis(1500)).await {
            Ok(addr) => {
                if !mapped.iter().any(|a| a.port() == addr.port() && a.ip() == addr.ip()) {
                    mapped.push(addr);
                }
            }
            Err(_) => continue,
        }
        if mapped.len() >= 2 {
            break;
        }
    }
    let public = mapped.first().copied();
    let symmetric_hint = mapped.len() >= 2
        && mapped
            .iter()
            .any(|a| a.port() != mapped[0].port() || a.ip() != mapped[0].ip());

    let local = public.and_then(|p| {
        local_ipv4_towards(p.ip()).map(|ip| SocketAddr::new(IpAddr::V4(ip), local_port))
    });

    let mut candidates = Vec::new();
    if let Some(p) = public {
        candidates.push(p);
    }
    if let Some(l) = local {
        if !candidates.contains(&l) {
            candidates.push(l);
        }
    }
    StunOutcome {
        candidates,
        public,
        local,
        symmetric_hint,
    }
}
