//! Reusable client for `resonant-server`.
//!
//! This is the production client-side counterpart to `resonant-server`'s
//! `probe-client` diagnostic binary, factored into the library so `lekis-vfs`'s
//! `EtVfs` (and any other consumer) can rendezvous with a server over the
//! public EasyTier-compatible node, hole-punch to a direct UDP path, and issue
//! `list_dir` / `read_range` requests.
//!
//! Hole punching is mandatory, matching the server's policy: if we cannot reach
//! the server over direct UDP, we report an error rather than fall back to the
//! relay.

use std::{
    net::SocketAddr,
    sync::{
        atomic::{AtomicU32, Ordering},
        Arc,
    },
    time::Duration,
};

use anyhow::{bail, Context, Result};
use tokio::{
    net::UdpSocket,
    sync::Mutex,
    time::{MissedTickBehavior, Instant},
};

use crate::{
    crypto::{derive_key, random_bytes},
    easy::{self, Relay},
    proto::{
        self, decode_punch, decode_reply, encode_frame, encode_list_req, encode_punch,
        encode_read_req, encode_signal, DirEntry as ProtoDirEntry, Signal, SvcReply,
        PUNCH_MAGIC,
    },
    stun,
};

/// A directory entry as returned by `list_dir`.
#[derive(Debug, Clone)]
pub struct Entry {
    pub is_dir: bool,
    pub name: String,
    pub size: u64,
    pub mtime_ms: i64,
}

impl From<ProtoDirEntry> for Entry {
    fn from(e: ProtoDirEntry) -> Self {
        Entry {
            is_dir: e.is_dir,
            name: e.name,
            size: e.size,
            mtime_ms: e.mtime_ms,
        }
    }
}

/// An established client connection to a `resonant-server`.
///
/// Requests are serialized internally so `list_dir` / `read_range` can be
/// called from multiple async tasks (e.g. the scanner) without corrupting the
/// single UDP reply channel.
pub struct EtClient {
    inner: Arc<Inner>,
    /// Serializes request/response round-trips (one at a time).
    req_lock: Mutex<()>,
}

struct Inner {
    key: [u8; 32],
    session: [u8; 16],
    /// Direct UDP address of the server (established during hole punching,
    /// or supplied directly in direct-connect mode).
    server_udp: SocketAddr,
    udp: UdpSocket,
    /// Kept alive so the relay connection is not dropped. `None` in
    /// direct-connect mode, where no relay is used at all.
    _relay: Option<Relay>,
    next_req_id: AtomicU32,
}

/// Connect to a server. Two modes:
///
/// * **Direct** (`direct_addr: Some(addr)`): skip the public node, STUN and
///   hole punching entirely, and talk straight to the server over UDP. Use this
///   when the server has a reachable address (public IPv4, or public IPv6 such
///   as `[2409:...]:port`), which is the only sane path through CGNAT /
///   cross-carrier NAT where UDP hole punching cannot work.
/// * **Rendezvous** (`direct_addr: None`): connect through the public node and
///   hole-punch to a direct UDP path, as before.
///
/// * `peer` — public EasyTier node (`tcp://host:port` or `host:port`); only used
///   in rendezvous mode.
/// * `stuns` — STUN servers used to discover our UDP candidates; only used in
///   rendezvous mode.
/// * `punch_timeout` — how long to keep trying to punch before giving up.
pub async fn connect(
    network: &str,
    secret: &str,
    peer: &str,
    stuns: &[String],
    punch_timeout: Duration,
    direct_addr: Option<SocketAddr>,
) -> Result<EtClient> {
    let key = derive_key(network, secret, b"master");
    let server_id = easy::derive_peer_id("recv", network, secret);
    let client_id = {
        let mut id = easy::random_nonzero_u32();
        if id == server_id {
            id = id.wrapping_add(1).max(1);
        }
        id
    };

    let mut session = [0u8; 16];
    session.copy_from_slice(&random_bytes(16));

    // Bind a dual-stack UDP socket so we can reach both IPv4 and IPv6 servers.
    // (Use an explicit SocketAddr, not the "[::]" string, which ToSocketAddrs
    // would treat as a DNS hostname.)
    let udp = UdpSocket::bind(std::net::SocketAddr::new(
        std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
        0,
    ))
    .await
    .context("cannot bind UDP socket")?;

    // ---------------------------------------------------------------
    // Direct mode: no relay, no STUN, no rendezvous. We already know the
    // server's address, so just punch it; the server registers our source
    // address as the direct path and acks back.
    // ---------------------------------------------------------------
    if let Some(addr) = direct_addr {
        let punch = encode_punch(&key, false, &session, client_id);
        let deadline = Instant::now() + punch_timeout;
        let mut tick = tokio::time::interval(Duration::from_millis(100));
        tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let mut ubuf = vec![0u8; 65535];

        loop {
            if Instant::now() >= deadline {
                bail!("server at {addr} did not acknowledge direct punch within {punch_timeout:?}");
            }
            let _ = udp.send_to(&punch, addr).await;
            let ev = tokio::select! {
                r = udp.recv_from(&mut ubuf) => r.ok().map(|(n, s)| (ubuf[..n].to_vec(), s)),
                _ = tick.tick() => None,
            };
            if let Some((wire, src)) = ev {
                if wire.len() >= 4 && &wire[..4] == PUNCH_MAGIC {
                    if let Some(p) = decode_punch(&key, &wire) {
                        if p.session == session && p.ack {
                            let server_udp = src;
                            return Ok(EtClient {
                                inner: Arc::new(Inner {
                                    key,
                                    session,
                                    server_udp,
                                    udp,
                                    _relay: None,
                                    next_req_id: AtomicU32::new(1),
                                }),
                                req_lock: Mutex::new(()),
                            });
                        }
                    }
                }
            }
        }
    }

    // ---------------------------------------------------------------
    // Rendezvous mode: join the public node, exchange candidates, punch.
    // ---------------------------------------------------------------
    let digest = easy::network_digest(network, secret);
    let mut relay = easy::connect(peer, client_id, network, &digest, Duration::from_secs(10))
        .await
        .context("failed to join public node relay")?;

    let outcome = stun::discover_candidates(&udp, stuns).await;
    let candidates = outcome.candidates.clone();

    // Rendezvous: send an answer-style signal (kind 2) carrying our candidates.
    let ans = Signal {
        kind: 2,
        session,
        candidates,
        file: None,
    };
    let ans_wire = encode_signal(&key, &ans);

    let mut tick = tokio::time::interval(Duration::from_millis(20));
    tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut ubuf = vec![0u8; 65535];
    let mut last_ans = Instant::now() - Duration::from_secs(1);
    let deadline = Instant::now() + punch_timeout;
    let mut server_udp: Option<SocketAddr> = None;

    enum Ev {
        Relay(Option<(u32, Vec<u8>)>),
        Udp(Option<(Vec<u8>, SocketAddr)>),
        Tick,
    }

    while server_udp.is_none() {
        let now = Instant::now();
        if now >= deadline {
            bail!("server did not punch through within {punch_timeout:?} (hole punching is mandatory)");
        }
        if now.duration_since(last_ans) >= Duration::from_millis(500) {
            relay.send_app(server_id, &ans_wire).await?;
            last_ans = now;
        }

        let ev = tokio::select! {
            m = relay.recv() => Ev::Relay(m),
            r = udp.recv_from(&mut ubuf) => Ev::Udp(r.ok().map(|(n, s)| (ubuf[..n].to_vec(), s))),
            _ = tick.tick() => Ev::Tick,
        };
        match ev {
            Ev::Tick => {}
            Ev::Relay(None) => bail!("public node relay connection closed during hole punching"),
            Ev::Relay(Some((_from, _payload))) => {}
            Ev::Udp(None) => {}
            Ev::Udp(Some((wire, src))) => {
                if wire.len() >= 4 && &wire[..4] == PUNCH_MAGIC {
                    if let Some(p) = decode_punch(&key, &wire) {
                        if p.session == session {
                            if !p.ack {
                                let ack = encode_punch(&key, true, &session, client_id);
                                let _ = udp.send_to(&ack, src).await;
                            }
                            server_udp = Some(src);
                            break;
                        }
                    }
                }
            }
        }
    }

    let server_udp = server_udp.unwrap();

    Ok(EtClient {
        inner: Arc::new(Inner {
            key,
            session,
            server_udp,
            udp,
            _relay: Some(relay),
            next_req_id: AtomicU32::new(1),
        }),
        req_lock: Mutex::new(()),
    })
}

impl EtClient {
    /// List a directory relative to the server's served root ("" = root).
    pub async fn list_dir(&self, path: &str) -> Result<Vec<Entry>> {
        let _guard = self.req_lock.lock().await;
        let req_id = self.inner.next_req_id.fetch_add(1, Ordering::Relaxed);
        let wire = encode_list_req(&self.inner.key, &self.inner.session, req_id, path);
        self.inner.udp.send_to(&wire, self.inner.server_udp).await?;
        match self.wait_reply(req_id).await? {
            SvcReply::List { entries } => Ok(entries.into_iter().map(Into::into).collect()),
            SvcReply::Error { status, msg } => Err(crate::client::svc_error(status, &msg)),
            other => bail!("unexpected reply to list_dir: {other:?}"),
        }
    }

    /// Read a byte range from a file relative to the served root.
    pub async fn read_range(&self, path: &str, offset: u64, len: u32) -> Result<Vec<u8>> {
        let _guard = self.req_lock.lock().await;
        let req_id = self.inner.next_req_id.fetch_add(1, Ordering::Relaxed);
        let wire = encode_read_req(&self.inner.key, &self.inner.session, req_id, path, offset, len);
        self.inner.udp.send_to(&wire, self.inner.server_udp).await?;
        match self.wait_reply(req_id).await? {
            SvcReply::Read { bytes } => Ok(bytes),
            SvcReply::Error { status, msg } => Err(crate::client::svc_error(status, &msg)),
            other => bail!("unexpected reply to read_range: {other:?}"),
        }
    }

    /// Reliable receive of a single reply: reassemble the length-prefixed ETFD
    /// chunk stream, acking as we go, then decode the ETFC reply body.
    async fn wait_reply(&self, req_id: u32) -> Result<SvcReply> {
        let Inner {
            key,
            session,
            server_udp,
            udp,
            ..
        } = &*self.inner;

        let deadline = Instant::now() + Duration::from_secs(30);
        let mut chunks: std::collections::BTreeMap<u64, Vec<u8>> = Default::default();
        let mut buf = vec![0u8; 65535];
        let mut last_ack = Instant::now();
        let mut total_len: Option<usize> = None;

        loop {
            if Instant::now() >= deadline {
                bail!("timed out waiting for reply to req {req_id}");
            }
            let got = match tokio::time::timeout(Duration::from_millis(200), udp.recv_from(&mut buf))
                .await
            {
                Err(_) => false,
                Ok(Err(_)) => false,
                Ok(Ok((n, _src))) => {
                    let w = &buf[..n];
                    if w.len() >= 20 && &w[..4] == proto::FRAME_MAGIC {
                        if let Some((sess, frame)) = proto::decode_frame(key, w) {
                            if sess == *session {
                                if let proto::RFrame::Data { seq, data } = frame {
                                    chunks.entry(seq).or_insert(data);
                                    true
                                } else {
                                    false
                                }
                            } else {
                                false
                            }
                        } else {
                            false
                        }
                    } else {
                        false
                    }
                }
            };

            let mut contiguous = 0u64;
            for (&seq, _) in chunks.iter() {
                if seq == contiguous {
                    contiguous += 1;
                } else {
                    break;
                }
            }
            let mut bitmap = [0u8; proto::SACK_BYTES];
            for i in 0..proto::SACK_BITS {
                if chunks.contains_key(&(contiguous + i as u64)) {
                    bitmap[i / 8] |= 1 << (i % 8);
                }
            }
            let now = Instant::now();
            if got || now.duration_since(last_ack) >= Duration::from_millis(50) {
                let ack = encode_frame(key, session, &proto::RFrame::Ack { ack: contiguous, bitmap });
                let _ = udp.send_to(&ack, *server_udp).await;
                last_ack = now;
            }

            let assembled: Vec<u8> = (0..contiguous)
                .filter_map(|s| chunks.get(&s).cloned())
                .flatten()
                .collect();
            if total_len.is_none() && assembled.len() >= 8 {
                total_len = Some(u64::from_be_bytes(assembled[..8].try_into().unwrap()) as usize);
            }
            if let Some(tl) = total_len {
                if assembled.len() >= 8 + tl {
                    let reply_bytes = &assembled[8..8 + tl];
                    if reply_bytes.len() >= 4 && &reply_bytes[..4] == proto::SVC_MAGIC {
                        if let Some((sess, rid, _op, reply)) = decode_reply(key, reply_bytes) {
                            if sess == *session && rid == req_id {
                                return Ok(reply);
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Map a server-reported error status to an `anyhow` error with a clear message.
fn svc_error(status: u8, msg: &str) -> anyhow::Error {
    match status {
        proto::ST_NOT_FOUND => anyhow::anyhow!("not found: {msg}"),
        proto::ST_BAD_REQUEST => anyhow::anyhow!("bad request: {msg}"),
        other => anyhow::anyhow!("server error ({other}): {msg}"),
    }
}
