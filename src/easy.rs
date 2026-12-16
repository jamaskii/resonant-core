//! Minimal EasyTier-compatible peer wire client for a public EasyTier node.
//!
//! It only implements the legacy plaintext `HandShake` request plus opaque
//! application packets, which the public node's "foreign network" relay
//! forwards to another peer by peer id. No OSPF/Noise/TUN machinery needed.

use std::{
    sync::Arc,
    time::Duration,
};

use anyhow::{anyhow, bail, Context, Result};
use rand::{rngs::OsRng, RngCore};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::tcp::{OwnedReadHalf, OwnedWriteHalf},
    net::TcpStream,
    sync::{mpsc, Mutex},
};

pub const APP_PACKET_TYPE: u8 = 6; // PacketType::TaRpc, relayed opaquely by the public node
const PING_TYPE: u8 = 4;
const PONG_TYPE: u8 = 5;
const HANDSHAKE_TYPE: u8 = 2;
const MAGIC: u32 = 0xd1e1a5e1;
const VERSION: u32 = 1;

fn varint(mut v: u64, out: &mut Vec<u8>) {
    loop {
        let b = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            out.push(b);
            return;
        }
        out.push(b | 0x80);
    }
}

fn field_varint(field: u32, v: u64, out: &mut Vec<u8>) {
    varint(((field << 3) | 0) as u64, out);
    varint(v, out);
}

fn field_bytes(field: u32, data: &[u8], out: &mut Vec<u8>) {
    varint(((field << 3) | 2) as u64, out);
    varint(data.len() as u64, out);
    out.extend_from_slice(data);
}

fn encode_handshake(my_peer_id: u32, network: &str, digest: &[u8; 32]) -> Vec<u8> {
    let mut p = Vec::new();
    field_varint(1, MAGIC as u64, &mut p);
    field_varint(2, my_peer_id as u64, &mut p);
    field_varint(3, VERSION as u64, &mut p);
    field_bytes(5, network.as_bytes(), &mut p);
    field_bytes(6, digest, &mut p);
    p
}

fn read_varint(buf: &[u8], i: &mut usize) -> Option<u64> {
    let mut v = 0u64;
    let mut shift = 0u32;
    loop {
        let b = *buf.get(*i)?;
        *i += 1;
        v |= ((b & 0x7f) as u64) << shift;
        if b & 0x80 == 0 {
            return Some(v);
        }
        shift += 7;
        if shift >= 64 {
            return None;
        }
    }
}

/// Return (field_number, wire_type, varint_value or bytes)
fn parse_proto(buf: &[u8]) -> Vec<(u32, u8, u64, Vec<u8>)> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < buf.len() {
        let Some(key) = read_varint(buf, &mut i) else {
            break;
        };
        let field = (key >> 3) as u32;
        let wt = (key & 7) as u8;
        match wt {
            0 => {
                let Some(v) = read_varint(buf, &mut i) else {
                    break;
                };
                out.push((field, wt, v, Vec::new()));
            }
            2 => {
                let Some(len) = read_varint(buf, &mut i) else {
                    break;
                };
                let len = len as usize;
                if i + len > buf.len() {
                    break;
                }
                out.push((field, wt, 0, buf[i..i + len].to_vec()));
                i += len;
            }
            1 => {
                if i + 8 > buf.len() {
                    break;
                }
                out.push((field, wt, 0, buf[i..i + 8].to_vec()));
                i += 8;
            }
            5 => {
                if i + 4 > buf.len() {
                    break;
                }
                out.push((field, wt, 0, buf[i..i + 4].to_vec()));
                i += 4;
            }
            _ => break,
        }
    }
    out
}

fn encode_packet(from: u32, to: u32, packet_type: u8, payload: &[u8]) -> Vec<u8> {
    let body_len = 16 + payload.len();
    let mut out = Vec::with_capacity(4 + body_len);
    out.extend_from_slice(&(body_len as u32).to_le_bytes());
    out.extend_from_slice(&from.to_le_bytes());
    out.extend_from_slice(&to.to_le_bytes());
    out.push(packet_type);
    out.push(0); // flags
    out.push(1); // forward_counter
    out.push(0); // reserved
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(payload);
    out
}

async fn read_frame<R: AsyncReadExt + Unpin>(reader: &mut R) -> std::io::Result<Vec<u8>> {
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf).await?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if len < 16 || len > 8 * 1024 * 1024 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("bad frame length {len}"),
        ));
    }
    let mut body = vec![0u8; len];
    reader.read_exact(&mut body).await?;
    Ok(body)
}

pub struct Relay {
    pub my_peer_id: u32,
    pub server_peer_id: u32,
    writer: Arc<Mutex<OwnedWriteHalf>>,
    rx: mpsc::UnboundedReceiver<(u32, Vec<u8>)>,
}

pub async fn connect(
    peer_hostport: &str,
    my_peer_id: u32,
    network: &str,
    digest: &[u8; 32],
    timeout: Duration,
) -> Result<Relay> {
    let hostport = peer_hostport
        .strip_prefix("tcp://")
        .unwrap_or(peer_hostport);
    let addrs: Vec<_> = tokio::net::lookup_host(hostport)
        .await
        .with_context(|| format!("cannot resolve public node {hostport}"))?
        .collect();
    let addr = addrs
        .iter()
        .find(|a| a.is_ipv4())
        .or_else(|| addrs.first())
        .copied()
        .ok_or_else(|| anyhow!("public node {hostport} has no address"))?;

    let mut stream = tokio::time::timeout(timeout, TcpStream::connect(addr))
        .await
        .map_err(|_| anyhow!("timed out connecting to public node {addr}"))?
        .with_context(|| format!("cannot connect to public node {addr}"))?;
    let _ = stream.set_nodelay(true);

    let hs = encode_handshake(my_peer_id, network, digest);
    let pkt = encode_packet(my_peer_id, 0, HANDSHAKE_TYPE, &hs);
    stream
        .write_all(&pkt)
        .await
        .context("failed to send handshake to public node")?;

    let server_peer_id = loop {
        let body = tokio::time::timeout(timeout, read_frame(&mut stream))
            .await
            .map_err(|_| anyhow!("timed out waiting for handshake response"))?
            .context("public node closed connection during handshake")?;
        let ptype = body[8];
        if ptype != HANDSHAKE_TYPE {
            continue;
        }
        let payload = &body[16..];
        let fields = parse_proto(payload);
        let get_var = |field: u32| {
            fields
                .iter()
                .find(|f| f.0 == field && f.1 == 0)
                .map(|f| f.2)
        };
        let get_bytes = |field: u32| {
            fields
                .iter()
                .find(|f| f.0 == field && f.1 == 2)
                .map(|f| f.3.clone())
        };
        let magic = get_var(1).unwrap_or(0);
        if magic as u32 != MAGIC {
            bail!("public node replied with unexpected handshake magic {magic:#x}");
        }
        let server_id = get_var(2).ok_or_else(|| anyhow!("handshake response missing peer id"))?;
        if server_id == 0 || server_id as u32 == my_peer_id {
            bail!("public node assigned conflicting peer id {server_id}");
        }
        let _ = get_bytes(5);
        break server_id as u32;
    };

    let (read_half, write_half) = stream.into_split();
    let writer = Arc::new(Mutex::new(write_half));
    let (tx, rx) = mpsc::unbounded_channel();
    let reader_writer = writer.clone();
    tokio::spawn(reader_loop(read_half, reader_writer, my_peer_id, tx));

    Ok(Relay {
        my_peer_id,
        server_peer_id,
        writer,
        rx,
    })
}

async fn reader_loop(
    mut read_half: OwnedReadHalf,
    writer: Arc<Mutex<OwnedWriteHalf>>,
    my_peer_id: u32,
    tx: mpsc::UnboundedSender<(u32, Vec<u8>)>,
) {
    loop {
        let body = match read_frame(&mut read_half).await {
            Ok(b) => b,
            Err(_) => break,
        };
        let from = u32::from_le_bytes([body[0], body[1], body[2], body[3]]);
        let _to = u32::from_le_bytes([body[4], body[5], body[6], body[7]]);
        let ptype = body[8];
        let payload = &body[16..];
        if ptype == PING_TYPE {
            // Keep the EasyTier TCP tunnel alive: echo Ping -> Pong.
            let pong = encode_packet(my_peer_id, from, PONG_TYPE, payload);
            let mut w = writer.lock().await;
            if w.write_all(&pong).await.is_err() {
                break;
            }
        } else if ptype == APP_PACKET_TYPE {
            if tx.send((from, payload.to_vec())).is_err() {
                break;
            }
        }
        // Other packet types (RPC/route sync etc.) come from the public node's
        // own EasyTier control plane; this client ignores them on purpose.
    }
}

impl Relay {
    pub async fn send_app(&self, dst_peer_id: u32, payload: &[u8]) -> Result<()> {
        let pkt = encode_packet(self.my_peer_id, dst_peer_id, APP_PACKET_TYPE, payload);
        let mut w = self.writer.lock().await;
        w.write_all(&pkt)
            .await
            .context("failed to write to public node")?;
        Ok(())
    }

    pub async fn recv(&mut self) -> Option<(u32, Vec<u8>)> {
        self.rx.recv().await
    }
}

/// Nonzero network digest the public node uses to group peers of one network.
pub fn network_digest(network: &str, secret: &str) -> [u8; 32] {
    let mut h = sha2::Sha256::new();
    use sha2::Digest;
    h.update(b"etfile-net-digest-v1\0");
    h.update(network.as_bytes());
    h.update(b"\0");
    h.update(secret.as_bytes());
    let mut out: [u8; 32] = h.finalize().into();
    if out.iter().all(|b| *b == 0) {
        out[0] = 1;
    }
    out
}

pub fn derive_peer_id(role: &str, network: &str, secret: &str) -> u32 {
    let mut h = sha2::Sha256::new();
    use sha2::Digest;
    h.update(b"etfile-peer-id-v1\0");
    h.update(role.as_bytes());
    h.update(b"\0");
    h.update(network.as_bytes());
    h.update(b"\0");
    h.update(secret.as_bytes());
    let d: [u8; 32] = h.finalize().into();
    let id = u32::from_be_bytes([d[0], d[1], d[2], d[3]]);
    if id == 0 { 1 } else { id }
}

pub fn random_nonzero_u32() -> u32 {
    let mut b = [0u8; 4];
    loop {
        OsRng.fill_bytes(&mut b);
        let v = u32::from_be_bytes(b);
        if v != 0 {
            return v;
        }
    }
}
