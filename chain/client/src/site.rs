//! Pages over a circuit: messages between visitor and service, and reading of the published folder.
//!
//! ```text
//! visitor → service:  GET ‖ path              ACK ‖ body messages received (u32)
//!                     PIPE ‖ bytes            PIPE_ACK ‖ pipe messages received (u32)
//! service → visitor:  HEAD ‖ status (u16) ‖ length (u64) ‖ type      BODY ‖ bytes
//!                     PIPE ‖ bytes (empty: the other side closed)
//! ```
//!
//! Each message takes one cell and they arrive in order. The service never has more than [`WINDOW`]
//! unconfirmed cells on the way: so no relay carries more than the visitor managed to pay for.
//!
//! The **pipe** carries bytes both ways between the visitor and a service on the site's machine: that is
//! how a node publishes its access to the chain (`murimaru service --node-rpc`).

use std::path::{Component, Path, PathBuf};

use mr_cell::MAX_RELAY_PAYLOAD;

/// Unconfirmed body cells allowed on the way.
pub const WINDOW: u32 = 256;
/// The visitor confirms every this many cells.
pub const ACK_EVERY: u32 = 64;
/// Largest size of a page or file.
pub const MAX_BODY: u64 = 32 << 20;
/// Longest path.
pub const MAX_PATH: usize = 1024;
const CHUNK: usize = MAX_RELAY_PAYLOAD - 1;
/// Bytes of a pipe message.
pub const PIPE_CHUNK: usize = MAX_RELAY_PAYLOAD - 1;

/// Message from the visitor.
#[derive(Debug, PartialEq, Eq)]
pub enum Ask {
    /// Asks for a path.
    Get(String),
    /// Body cells received of the current answer.
    Ack(u32),
    /// Bytes through the pipe.
    Pipe(Vec<u8>),
    /// Pipe messages received so far.
    PipeAck(u32),
}

/// Message from the service.
#[derive(Debug, PartialEq, Eq)]
pub enum Tell {
    /// Starts an answer.
    Head {
        /// HTTP status.
        status: u16,
        /// Body length.
        length: u64,
        /// Content type.
        mime: String,
    },
    /// Part of the body.
    Body(Vec<u8>),
    /// Bytes through the pipe; empty if the other side closed.
    Pipe(Vec<u8>),
}

impl Tell {
    /// Encodes a pipe message.
    pub fn pipe(bytes: &[u8]) -> Vec<u8> {
        [&[3], bytes].concat()
    }
}

impl Ask {
    /// Encodes.
    pub fn to_bytes(&self) -> Vec<u8> {
        match self {
            Ask::Get(path) => [&[1], path.as_bytes()].concat(),
            Ask::Ack(n) => [&[2][..], &n.to_be_bytes()].concat(),
            Ask::Pipe(b) => [&[3], &b[..]].concat(),
            Ask::PipeAck(n) => [&[4][..], &n.to_be_bytes()].concat(),
        }
    }

    /// Strict parsing.
    pub fn from_bytes(b: &[u8]) -> Option<Ask> {
        match b.split_first()? {
            (1, path) if path.len() <= MAX_PATH => Some(Ask::Get(String::from_utf8(path.to_vec()).ok()?)),
            (2, n) => Some(Ask::Ack(u32::from_be_bytes(n.try_into().ok()?))),
            (3, b) if !b.is_empty() => Some(Ask::Pipe(b.to_vec())),
            (4, n) => Some(Ask::PipeAck(u32::from_be_bytes(n.try_into().ok()?))),
            _ => None,
        }
    }
}

impl Tell {
    /// Strict parsing. The content type ends up in an HTTP header: printable ASCII only.
    pub fn from_bytes(b: &[u8]) -> Option<Tell> {
        match b.split_first()? {
            (1, rest) => {
                let (status, rest) = rest.split_first_chunk()?;
                let (length, mime) = rest.split_first_chunk()?;
                let mime = String::from_utf8(mime.to_vec()).ok()?;
                let status = u16::from_be_bytes(*status);
                let ok = (200..600).contains(&status) && mime.bytes().all(|c| (0x20..0x7f).contains(&c));
                ok.then_some(Tell::Head { status, length: u64::from_be_bytes(*length), mime })
            }
            (2, body) => Some(Tell::Body(body.to_vec())),
            (3, bytes) => Some(Tell::Pipe(bytes.to_vec())),
            _ => None,
        }
    }
}

/// A page ready to send.
#[derive(Debug, PartialEq, Eq)]
pub struct Page {
    /// HTTP status.
    pub status: u16,
    /// Content type.
    pub mime: String,
    /// Content.
    pub body: Vec<u8>,
}

/// Sending of a page in progress, as it gets confirmed.
pub struct Sending {
    head: Option<Vec<u8>>,
    body: Vec<u8>,
    offset: usize,
    sent: u32,
    acked: u32,
}

impl Sending {
    /// Starts sending `page`.
    pub fn new(page: Page) -> Sending {
        let length = (page.body.len() as u64).to_be_bytes();
        let head = [&[1][..], &page.status.to_be_bytes(), &length, page.mime.as_bytes()].concat();
        Sending { head: Some(head), body: page.body, offset: 0, sent: 0, acked: 0 }
    }

    /// Notes what the visitor confirmed. An impossible number is ignored.
    pub fn ack(&mut self, received: u32) {
        if received <= self.sent {
            self.acked = self.acked.max(received);
        }
    }

    /// Next message that can be sent now, if any.
    pub fn next(&mut self) -> Option<Vec<u8>> {
        if let Some(h) = self.head.take() {
            return Some(h);
        }
        if self.offset == self.body.len() || self.sent - self.acked >= WINDOW {
            return None;
        }
        let end = (self.offset + CHUNK).min(self.body.len());
        let message = [&[2], &self.body[self.offset..end]].concat();
        (self.offset, self.sent) = (end, self.sent + 1);
        Some(message)
    }
}

fn decode_percent(s: &str) -> Option<String> {
    let mut out = Vec::new();
    let mut b = s.bytes();
    while let Some(c) = b.next() {
        if c == b'%' {
            let hex = [b.next()?, b.next()?];
            out.push(u8::from_str_radix(std::str::from_utf8(&hex).ok()?, 16).ok()?);
        } else {
            out.push(c);
        }
    }
    String::from_utf8(out).ok()
}

/// File of `root` that matches a path. Nothing outside the folder (not through a symbolic link either)
/// and nothing hidden.
fn locate(root: &Path, path: &str) -> Option<PathBuf> {
    let path = decode_percent(path.split(['?', '#']).next()?)?;
    let relative = Path::new(path.trim_start_matches('/'));
    let plain = |c: Component| matches!(c, Component::Normal(n) if !n.to_string_lossy().starts_with('.'));
    if !relative.components().all(plain) {
        return None;
    }
    let root = root.canonicalize().ok()?;
    let mut file = root.join(relative).canonicalize().ok()?;
    if file.is_dir() {
        file = file.join("index.html").canonicalize().ok()?;
    }
    (file.starts_with(&root) && file.is_file()).then_some(file)
}

fn mime(file: &Path) -> &'static str {
    match file.extension().and_then(|e| e.to_str()).unwrap_or("").to_ascii_lowercase().as_str() {
        "html" | "htm" => "text/html; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "txt" | "md" => "text/plain; charset=utf-8",
        "json" => "application/json",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "ico" => "image/x-icon",
        "woff2" => "font/woff2",
        "pdf" => "application/pdf",
        _ => "application/octet-stream",
    }
}

/// Reads a page of the published folder.
pub fn read(root: &Path, path: &str) -> Page {
    let plain = |status, text: &str| Page {
        status,
        mime: "text/plain; charset=utf-8".to_string(),
        body: text.as_bytes().to_vec(),
    };
    let Some(file) = locate(root, path) else { return plain(404, "There is no such page.\n") };
    match std::fs::metadata(&file) {
        Ok(m) if m.len() > MAX_BODY => return plain(500, "The file is too large.\n"),
        _ => {}
    }
    match std::fs::read(&file) {
        Ok(body) => Page { status: 200, mime: mime(&file).to_string(), body },
        Err(_) => plain(500, "Could not read the page.\n"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_visible_files_inside_the_folder_are_served() {
        let base = std::env::temp_dir().join(format!("mr-site-{}", std::process::id()));
        let root = base.join("site");
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::write(base.join("secret.txt"), "no").unwrap();
        std::fs::write(root.join(".hidden"), "no").unwrap();
        std::fs::write(root.join("index.html"), "hello").unwrap();
        std::fs::write(root.join("sub/ñ a.txt"), "eñe").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(base.join("secret.txt"), root.join("link.txt")).unwrap();

        assert_eq!(read(&root, "/").body, b"hello");
        assert_eq!(read(&root, "/index.html?x=1").mime, "text/html; charset=utf-8");
        assert_eq!(read(&root, "/sub/%C3%B1%20a.txt").body, "eñe".as_bytes());
        for bad in ["/../secret.txt", "/%2e%2e/secret.txt", "/sub/../../secret.txt", "/.hidden",
            "/link.txt", "/nothing", "/sub", "/%zz", "//etc/passwd"] {
            assert_eq!(read(&root, bad).status, 404, "{bad}");
        }
        std::fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn a_page_is_sent_within_the_window_and_arrives_whole() {
        let body: Vec<u8> = (0..CHUNK * 600 + 7).map(|i| i as u8).collect();
        let mut s = Sending::new(Page { status: 200, mime: "x/y".into(), body: body.clone() });
        let head = Tell::from_bytes(&s.next().unwrap()).unwrap();
        assert_eq!(head, Tell::Head { status: 200, length: body.len() as u64, mime: "x/y".into() });
        s.ack(9999); // impossible: ignored
        let (mut got, mut cells) = (Vec::new(), 0);
        while got.len() < body.len() {
            let mut burst = 0;
            while let Some(m) = s.next() {
                assert!(m.len() <= MAX_RELAY_PAYLOAD);
                let Some(Tell::Body(b)) = Tell::from_bytes(&m) else { panic!() };
                got.extend(b);
                burst += 1;
            }
            assert!(burst > 0 && burst <= WINDOW);
            cells += burst;
            s.ack(cells);
        }
        assert!(got == body && s.next().is_none());
    }

    #[test]
    fn messages_are_parsed_strictly() {
        for ask in [Ask::Get("/a".into()), Ask::Ack(7)] {
            assert_eq!(Ask::from_bytes(&ask.to_bytes()), Some(ask));
        }
        assert_eq!(Ask::from_bytes(&[2, 0]), None);
        assert_eq!(Ask::from_bytes(&[]), None);
        assert_eq!(Ask::from_bytes(&[&[1][..], &[b'a'; MAX_PATH + 1]].concat()), None);
        // a content type cannot sneak in another header
        let evil = [&[1][..], &200u16.to_be_bytes(), &0u64.to_be_bytes(), b"a\r\nSet-Cookie: x"].concat();
        assert_eq!(Tell::from_bytes(&evil), None);
    }
}
