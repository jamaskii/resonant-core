use std::{
    io::IsTerminal as _,
    path::Path,
    time::{Duration, Instant},
};

use anyhow::{bail, Context, Result};
use sha2::{Digest, Sha256};
use tokio::io::AsyncReadExt;

pub fn human(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

pub fn sanitize_name(raw: &str) -> Result<String> {
    if raw.is_empty() {
        bail!("sender supplied an empty file name");
    }
    if raw.contains('/') || raw.contains('\\') || raw.contains('\0') || raw == "." || raw == ".." {
        bail!("sender supplied an unsafe file name {raw:?}");
    }
    Ok(raw.to_owned())
}

pub async fn sha256_file(path: &Path) -> Result<[u8; 32]> {
    let mut file = tokio::fs::File::open(path)
        .await
        .with_context(|| format!("cannot open {}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().into())
}

pub fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

pub struct Progress {
    label: &'static str,
    total: u64,
    done: u64,
    last_draw: Instant,
    tty: bool,
}

impl Progress {
    pub fn new(label: &'static str, total: u64) -> Self {
        Self {
            label,
            total,
            done: 0,
            last_draw: Instant::now(),
            tty: std::io::stderr().is_terminal(),
        }
    }

    pub fn set(&mut self, done: u64) {
        self.done = done.min(self.total);
        if self.tty {
            if self.last_draw.elapsed() >= Duration::from_millis(200) {
                self.draw();
                self.last_draw = Instant::now();
            }
        } else if self.last_draw.elapsed() >= Duration::from_secs(5) {
            let pct = if self.total == 0 {
                100.0
            } else {
                self.done as f64 * 100.0 / self.total as f64
            };
            eprintln!(
                "etfile: {} {} / {} ({pct:.0}%)",
                self.label,
                human(self.done),
                human(self.total)
            );
            self.last_draw = Instant::now();
        }
    }

    fn draw(&self) {
        let pct = if self.total == 0 {
            100.0
        } else {
            self.done as f64 * 100.0 / self.total as f64
        };
        eprint!(
            "\r  {} {:>10} / {:<10} ({pct:>3.0}%)",
            self.label,
            human(self.done),
            human(self.total)
        );
        use std::io::Write as _;
        let _ = std::io::stderr().flush();
    }

    pub fn finish(&mut self) {
        if self.tty {
            self.draw();
            eprintln!();
        }
    }
}
