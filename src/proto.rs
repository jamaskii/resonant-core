//! End-to-end protocol for `resonant-server`: rendezvous, hole punching, and
//! a tiny request/response file service (list directory + read byte ranges).
//!
//! Everything after the 4-byte magic is ChaCha20-Poly1305 sealed (nonce(12) ||
//! ciphertext || tag(16)) with a domain-separated AAD. The message type is the
//! first plaintext byte.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use crate::crypto::{open, seal, AAD_FRAME, AAD_SIGNAL, AAD_SERVICE, AAD_PUNCH};

pub const SIG_MAGIC: &[u8; 4] = b"ETFS";
pub const PUNCH_MAGIC: &[u8; 4] = b"ETFP";
pub const SVC_MAGIC: &[u8; 4] = b"ETFC"; // service request/reply
pub const FRAME_MAGIC: &[u8; 4] = b"ETFD"; // reliable chunked delivery

// Directory listing / range read is our own request type. We carry it as an
// extension of the signal channel (kind 3 = service), keeping a single wire
// namespace. A service request/reply is itself a framed sub-protocol below.

pub const CHUNK: usize = 1040;
pub const SACK_BITS: usize = 128;
pub const SACK_BYTES: usize = SACK_BITS / 8;

// ---------------------------------------------------------------------------
// Rendezvous signals (offer / answer), as in etfile-lite.
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct FileMeta {
    pub name: String,
    pub size: u64,
    pub sha256: [u8; 32],
}

#[derive(Clone, Debug)]
pub struct Signal {
    /// 1 = offer (server -> client), 2 = answer (client -> server)
    pub kind: u8,
    pub session: [u8; 16],
    pub candidates: Vec<SocketAddr>,
    pub file: Option<FileMeta>,
}

fn put_candidates(out: &mut Vec<u8>, cands: &[SocketAddr]) {
    out.push(cands.len().min(255) as u8);
    for c in cands.iter().take(255) {
        match c.ip() {
            IpAddr::V4(v4) => out.extend_from_slice(&v4.octets()),
            IpAddr::V6(_) => out.extend_from_slice(&[0, 0, 0, 0]),
        }
        out.extend_from_slice(&c.port().to_be_bytes());
    }
}

fn get_candidates(buf: &[u8], i: &mut usize) -> Option<Vec<SocketAddr>> {
    let n = *buf.get(*i)? as usize;
    *i += 1;
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        if *i + 6 > buf.len() {
            return None;
        }
        let ip = Ipv4Addr::new(buf[*i], buf[*i + 1], buf[*i + 2], buf[*i + 3]);
        let port = u16::from_be_bytes([buf[*i + 4], buf[*i + 5]]);
        *i += 6;
        let addr = SocketAddr::new(IpAddr::V4(ip), port);
        if port != 0 && !ip.is_unspecified() {
            out.push(addr);
        }
    }
    Some(out)
}

pub fn encode_signal(key: &[u8; 32], sig: &Signal) -> Vec<u8> {
    let mut pt = Vec::new();
    pt.push(sig.kind);
    pt.extend_from_slice(&sig.session);
    put_candidates(&mut pt, &sig.candidates);
    if let Some(meta) = &sig.file {
        let name = meta.name.as_bytes();
        pt.extend_from_slice(&(name.len().min(65535) as u16).to_be_bytes());
        pt.extend_from_slice(name);
        pt.extend_from_slice(&meta.size.to_be_bytes());
        pt.extend_from_slice(&meta.sha256);
    }
    let mut out = Vec::new();
    out.extend_from_slice(SIG_MAGIC);
    out.extend_from_slice(&seal(key, AAD_SIGNAL, &pt));
    out
}

pub fn decode_signal(key: &[u8; 32], wire: &[u8]) -> Option<Signal> {
    if wire.len() < 4 || &wire[..4] != SIG_MAGIC {
        return None;
    }
    let pt = open(key, AAD_SIGNAL, &wire[4..])?;
    let mut i = 0;
    let kind = *pt.get(i)?;
    i += 1;
    if pt.len() < i + 16 {
        return None;
    }
    let mut session = [0u8; 16];
    session.copy_from_slice(&pt[i..i + 16]);
    i += 16;
    let candidates = get_candidates(&pt, &mut i)?;
    let file = if kind == 1 {
        if i + 2 > pt.len() {
            return None;
        }
        let n = u16::from_be_bytes([pt[i], pt[i + 1]]) as usize;
        i += 2;
        if i + n + 8 + 32 > pt.len() {
            return None;
        }
        let name = String::from_utf8(pt[i..i + n].to_vec()).ok()?;
        i += n;
        let size = u64::from_be_bytes(pt[i..i + 8].try_into().ok()?);
        i += 8;
        let mut sha = [0u8; 32];
        sha.copy_from_slice(&pt[i..i + 32]);
        Some(FileMeta { name, size, sha256: sha })
    } else {
        None
    };
    Some(Signal { kind, session, candidates, file })
}

// ---------------------------------------------------------------------------
// Hole punching.
// ---------------------------------------------------------------------------

pub fn encode_punch(key: &[u8; 32], ack: bool, session: &[u8; 16], from: u32) -> Vec<u8> {
    let mut pt = Vec::with_capacity(21);
    pt.push(if ack { 2 } else { 1 });
    pt.extend_from_slice(session);
    pt.extend_from_slice(&from.to_be_bytes());
    let mut out = Vec::new();
    out.extend_from_slice(PUNCH_MAGIC);
    out.extend_from_slice(&seal(key, AAD_PUNCH, &pt));
    out
}

pub struct Punch {
    pub ack: bool,
    pub session: [u8; 16],
    pub from: u32,
}

pub fn decode_punch(key: &[u8; 32], wire: &[u8]) -> Option<Punch> {
    if wire.len() < 4 || &wire[..4] != PUNCH_MAGIC {
        return None;
    }
    let pt = open(key, AAD_PUNCH, &wire[4..])?;
    if pt.len() < 21 {
        return None;
    }
    let mut session = [0u8; 16];
    session.copy_from_slice(&pt[1..17]);
    let from = u32::from_be_bytes([pt[17], pt[18], pt[19], pt[20]]);
    Some(Punch { ack: pt[0] == 2, session, from })
}

// ---------------------------------------------------------------------------
// Service request/response (list_dir / read_range).
// ---------------------------------------------------------------------------
//
// Wire: SVC_MAGIC || session(16) || seal(AAD_SERVICE, body)
//
// body layout (big-endian):
//   req_id (u32)      — echo'd in the reply, for multiplexing
//   op    (u8)        — 1 = list_dir, 2 = read_range
//   list_dir body:    path_len(u16) || path(utf8)
//   read_range body:  path_len(u16) || path(utf8) || offset(u64) || len(u32)
//
// reply body:
//   req_id (u32) || op (u8) || status (u8: 0 ok, 1 not_found, 2 bad_request)
//   list_dir ok:      n(u32) entries, each: is_dir(u8) || name_len(u16) || name || size(u64) || mtime_ms(i64)
//   read_range ok:    n(u32) bytes || bytes
//   error:            msg_len(u16) || msg(utf8)

pub const OP_LIST_DIR: u8 = 1;
pub const OP_READ_RANGE: u8 = 2;

pub const ST_OK: u8 = 0;
pub const ST_NOT_FOUND: u8 = 1;
pub const ST_BAD_REQUEST: u8 = 2;

#[derive(Clone, Debug)]
pub struct DirEntry {
    pub is_dir: bool,
    pub name: String,
    pub size: u64,
    pub mtime_ms: i64,
}

#[derive(Clone, Debug)]
pub enum SvcReply {
    List { entries: Vec<DirEntry> },
    Read { bytes: Vec<u8> },
    Error { status: u8, msg: String },
}

pub fn encode_list_req(
    key: &[u8; 32],
    session: &[u8; 16],
    req_id: u32,
    path: &str,
) -> Vec<u8> {
    let mut pt = Vec::new();
    pt.extend_from_slice(&req_id.to_be_bytes());
    pt.push(OP_LIST_DIR);
    let p = path.as_bytes();
    pt.extend_from_slice(&(p.len().min(65535) as u16).to_be_bytes());
    pt.extend_from_slice(&p[..p.len().min(65535)]);
    wrap_svc(key, session, &pt)
}

pub fn encode_read_req(
    key: &[u8; 32],
    session: &[u8; 16],
    req_id: u32,
    path: &str,
    offset: u64,
    len: u32,
) -> Vec<u8> {
    let mut pt = Vec::new();
    pt.extend_from_slice(&req_id.to_be_bytes());
    pt.push(OP_READ_RANGE);
    let p = path.as_bytes();
    pt.extend_from_slice(&(p.len().min(65535) as u16).to_be_bytes());
    pt.extend_from_slice(&p[..p.len().min(65535)]);
    pt.extend_from_slice(&offset.to_be_bytes());
    pt.extend_from_slice(&len.to_be_bytes());
    wrap_svc(key, session, &pt)
}

fn wrap_svc(key: &[u8; 32], session: &[u8; 16], body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + 16 + 12 + body.len() + 16);
    out.extend_from_slice(SVC_MAGIC);
    out.extend_from_slice(session);
    out.extend_from_slice(&seal(key, AAD_SERVICE, body));
    out
}

pub fn encode_reply(
    key: &[u8; 32],
    session: &[u8; 16],
    req_id: u32,
    op: u8,
    reply: &SvcReply,
) -> Vec<u8> {
    let mut pt = Vec::new();
    pt.extend_from_slice(&req_id.to_be_bytes());
    pt.push(op);
    match reply {
        SvcReply::List { entries } => {
            pt.push(ST_OK);
            pt.extend_from_slice(&(entries.len().min(u32::MAX as usize) as u32).to_be_bytes());
            for e in entries {
                pt.push(if e.is_dir { 1 } else { 0 });
                let name = e.name.as_bytes();
                pt.extend_from_slice(&(name.len().min(65535) as u16).to_be_bytes());
                pt.extend_from_slice(&name[..name.len().min(65535)]);
                pt.extend_from_slice(&e.size.to_be_bytes());
                pt.extend_from_slice(&e.mtime_ms.to_be_bytes());
            }
        }
        SvcReply::Read { bytes } => {
            pt.push(ST_OK);
            pt.extend_from_slice(&(bytes.len().min(u32::MAX as usize) as u32).to_be_bytes());
            pt.extend_from_slice(&bytes[..bytes.len().min(u32::MAX as usize)]);
        }
        SvcReply::Error { status, msg } => {
            pt.push(*status);
            let m = msg.as_bytes();
            pt.extend_from_slice(&(m.len().min(65535) as u16).to_be_bytes());
            pt.extend_from_slice(&m[..m.len().min(65535)]);
        }
    }
    wrap_svc(key, session, &pt)
}

/// A decoded service request.
#[derive(Clone, Debug)]
pub enum SvcReq {
    ListDir { req_id: u32, path: String },
    ReadRange { req_id: u32, path: String, offset: u64, len: u32 },
}

/// Decode a service *request* body (already authenticated).
pub fn decode_request(key: &[u8; 32], wire: &[u8]) -> Option<([u8; 16], SvcReq)> {
    if wire.len() < 4 + 16 || &wire[..4] != SVC_MAGIC {
        return None;
    }
    let mut session = [0u8; 16];
    session.copy_from_slice(&wire[4..20]);
    let pt = open(key, AAD_SERVICE, &wire[20..])?;
    if pt.len() < 5 {
        return None;
    }
    let req_id = u32::from_be_bytes(pt[0..4].try_into().ok()?);
    let op = pt[4];
    let mut i = 5;
    match op {
        OP_LIST_DIR => {
            if i + 2 > pt.len() {
                return None;
            }
            let n = u16::from_be_bytes([pt[i], pt[i + 1]]) as usize;
            i += 2;
            if i + n > pt.len() {
                return None;
            }
            let path = String::from_utf8_lossy(&pt[i..i + n]).into_owned();
            Some((session, SvcReq::ListDir { req_id, path }))
        }
        OP_READ_RANGE => {
            if i + 2 + 8 + 4 > pt.len() {
                return None;
            }
            let n = u16::from_be_bytes([pt[i], pt[i + 1]]) as usize;
            i += 2;
            if i + n + 12 > pt.len() {
                return None;
            }
            let path = String::from_utf8_lossy(&pt[i..i + n]).into_owned();
            i += n;
            let offset = u64::from_be_bytes(pt[i..i + 8].try_into().ok()?);
            i += 8;
            let len = u32::from_be_bytes(pt[i..i + 4].try_into().ok()?);
            Some((session, SvcReq::ReadRange { req_id, path, offset, len }))
        }
        _ => None,
    }
}

/// Decode a service *reply* body.
pub fn decode_reply(key: &[u8; 32], wire: &[u8]) -> Option<([u8; 16], u32, u8, SvcReply)> {
    if wire.len() < 4 + 16 || &wire[..4] != SVC_MAGIC {
        return None;
    }
    let mut session = [0u8; 16];
    session.copy_from_slice(&wire[4..20]);
    let pt = open(key, AAD_SERVICE, &wire[20..])?;
    if pt.len() < 6 {
        return None;
    }
    let req_id = u32::from_be_bytes(pt[0..4].try_into().ok()?);
    let op = pt[4];
    let status = pt[5];
    let mut i = 6;
    let reply = match status {
        ST_OK => match op {
            OP_LIST_DIR => {
                if i + 4 > pt.len() {
                    return None;
                }
                let n = u32::from_be_bytes(pt[i..i + 4].try_into().ok()?) as usize;
                i += 4;
                let mut entries = Vec::with_capacity(n.min(65536));
                for _ in 0..n {
                    if i + 1 + 2 > pt.len() {
                        return None;
                    }
                    let is_dir = pt[i] == 1;
                    i += 1;
                    let name_len = u16::from_be_bytes([pt[i], pt[i + 1]]) as usize;
                    i += 2;
                    if i + name_len + 8 + 8 > pt.len() {
                        return None;
                    }
                    let name = String::from_utf8_lossy(&pt[i..i + name_len]).into_owned();
                    i += name_len;
                    let size = u64::from_be_bytes(pt[i..i + 8].try_into().ok()?);
                    i += 8;
                    let mtime_ms = i64::from_be_bytes(pt[i..i + 8].try_into().ok()?);
                    i += 8;
                    entries.push(DirEntry { is_dir, name, size, mtime_ms });
                }
                SvcReply::List { entries }
            }
            OP_READ_RANGE => {
                if i + 4 > pt.len() {
                    return None;
                }
                let n = u32::from_be_bytes(pt[i..i + 4].try_into().ok()?) as usize;
                i += 4;
                if i + n > pt.len() {
                    return None;
                }
                SvcReply::Read { bytes: pt[i..i + n].to_vec() }
            }
            _ => return None,
        },
        _ => {
            if i + 2 > pt.len() {
                return None;
            }
            let m = u16::from_be_bytes([pt[i], pt[i + 1]]) as usize;
            i += 2;
            let msg = if i + m <= pt.len() {
                String::from_utf8_lossy(&pt[i..i + m]).into_owned()
            } else {
                String::new()
            };
            SvcReply::Error { status, msg }
        }
    };
    Some((session, req_id, op, reply))
}

// ---------------------------------------------------------------------------
// Reliable ordered delivery for service replies (list_dir can be tens of KB).
// A reply body is cut into CHUNK-sized pieces, sent as ETFD Data frames with
// sequence numbers, and the peer acks with a cumulative ack + SACK bitmap.
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub enum RFrame {
    Data { seq: u64, data: Vec<u8> },
    Ack { ack: u64, bitmap: [u8; SACK_BYTES] },
    Status { ok: bool, msg: String },
    StatusAck,
}

pub fn encode_frame(key: &[u8; 32], session: &[u8; 16], frame: &RFrame) -> Vec<u8> {
    let mut pt = Vec::new();
    match frame {
        RFrame::Data { seq, data } => {
            pt.push(1);
            pt.extend_from_slice(&seq.to_be_bytes());
            pt.extend_from_slice(data);
        }
        RFrame::Ack { ack, bitmap } => {
            pt.push(2);
            pt.extend_from_slice(&ack.to_be_bytes());
            pt.extend_from_slice(bitmap);
        }
        RFrame::Status { ok, msg } => {
            pt.push(3);
            pt.push(if *ok { 1 } else { 0 });
            let b = msg.as_bytes();
            let n = b.len().min(u16::MAX as usize);
            pt.extend_from_slice(&(n as u16).to_be_bytes());
            pt.extend_from_slice(&b[..n]);
        }
        RFrame::StatusAck => pt.push(4),
    }
    let mut out = Vec::with_capacity(4 + 16 + 12 + pt.len() + 16);
    out.extend_from_slice(FRAME_MAGIC);
    out.extend_from_slice(session);
    out.extend_from_slice(&seal(key, AAD_FRAME, &pt));
    out
}

pub fn decode_frame(key: &[u8; 32], wire: &[u8]) -> Option<([u8; 16], RFrame)> {
    if wire.len() < 4 + 16 || &wire[..4] != FRAME_MAGIC {
        return None;
    }
    let mut session = [0u8; 16];
    session.copy_from_slice(&wire[4..20]);
    let pt = open(key, AAD_FRAME, &wire[20..])?;
    let kind = *pt.first()?;
    match kind {
        1 => {
            if pt.len() < 9 {
                return None;
            }
            let seq = u64::from_be_bytes(pt[1..9].try_into().ok()?);
            Some((session, RFrame::Data { seq, data: pt[9..].to_vec() }))
        }
        2 => {
            if pt.len() < 1 + 8 + SACK_BYTES {
                return None;
            }
            let ack = u64::from_be_bytes(pt[1..9].try_into().ok()?);
            let mut bitmap = [0u8; SACK_BYTES];
            bitmap.copy_from_slice(&pt[9..9 + SACK_BYTES]);
            Some((session, RFrame::Ack { ack, bitmap }))
        }
        3 => {
            if pt.len() < 4 {
                return None;
            }
            let ok = pt[1] == 1;
            let n = u16::from_be_bytes([pt[2], pt[3]]) as usize;
            if pt.len() < 4 + n {
                return None;
            }
            let msg = String::from_utf8_lossy(&pt[4..4 + n]).into_owned();
            Some((session, RFrame::Status { ok, msg }))
        }
        4 => Some((session, RFrame::StatusAck)),
        _ => None,
    }
}
