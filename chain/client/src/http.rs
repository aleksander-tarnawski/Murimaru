//! Minimal HTTP for the two local ports: the proxy and the panel.
//!
//! Only whoever typed the local address in their browser is served. An internet page must not be able to
//! read through these ports which sites are visited or the account's balance, so the `Host` is checked
//! and every request that comes from another page is refused.

use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// Largest size of a request head.
const MAX_HEAD: usize = 16_384;
/// Longest time to read it.
const READ_HEAD: Duration = Duration::from_secs(30);

/// Head of a request.
#[derive(Debug, PartialEq, Eq)]
pub struct Head {
    /// GET, HEAD, CONNECT…
    pub method: String,
    /// What comes after the method: `/path` or `http://site.muri/path`.
    pub target: String,
    /// Fields, with the name in lower case.
    pub fields: Vec<(String, String)>,
}

impl Head {
    /// Parses the head. Returns `None` if it is not an HTTP request.
    pub fn parse(raw: &str) -> Option<Head> {
        let mut lines = raw.split("\r\n");
        let mut first = lines.next()?.split(' ');
        let method = first.next()?.to_string();
        let target = first.next()?.to_string();
        if method.is_empty() || target.is_empty() || !first.next()?.starts_with("HTTP/") {
            return None;
        }
        let fields = lines
            .filter_map(|l| l.split_once(':'))
            .map(|(name, value)| (name.trim().to_ascii_lowercase(), value.trim().to_string()))
            .collect();
        Some(Head { method, target, fields })
    }

    /// Value of a field, with the name in lower case.
    pub fn field(&self, name: &str) -> Option<&str> {
        self.fields.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_str())
    }

    /// The request's `Host`, in lower case.
    pub fn host(&self) -> Option<String> {
        self.field("host").map(|h| h.trim().to_ascii_lowercase())
    }

    /// Whether the request was made by another page, and not by whoever typed the address. An up-to-date
    /// browser says so in `Sec-Fetch-Site`; the rest, in `Origin` and `Referer` when they send them.
    pub fn from_another_page(&self, own: &[String]) -> bool {
        let ours = |url: &str| {
            let rest = url.strip_prefix("http://").unwrap_or(url);
            let host = rest.split('/').next().unwrap_or("").to_ascii_lowercase();
            own.contains(&host)
        };
        if self.field("sec-fetch-site").is_some_and(|v| v != "same-origin" && v != "none") {
            return true;
        }
        if self.field("origin").is_some_and(|v| v != "null" && !ours(v)) {
            return true;
        }
        self.field("referer").is_some_and(|v| !ours(v))
    }
}

/// Next connection. A failed `accept` (for example, out of file descriptors) is waited out instead of
/// ending the server or spinning on it.
pub async fn accept(listener: &TcpListener) -> (TcpStream, std::net::SocketAddr) {
    loop {
        match listener.accept().await {
            Ok(c) => return c,
            Err(_) => tokio::time::sleep(Duration::from_millis(200)).await,
        }
    }
}

/// Reads the head of a request. `None` if the connection dropped, the head is invalid or it did not
/// arrive whole within `READ_HEAD` (a client sending one byte at a time cannot hold the connection).
pub async fn read_head(stream: &mut TcpStream) -> Option<Head> {
    let read = async {
        let mut raw = Vec::new();
        let mut chunk = [0u8; 2048];
        loop {
            let n = stream.read(&mut chunk).await.ok()?;
            if n == 0 {
                return None;
            }
            // Only the new bytes (and the three before them) can complete the end of the head.
            let from = raw.len().saturating_sub(3);
            raw.extend(&chunk[..n]);
            if raw[from..].windows(4).any(|w| w == b"\r\n\r\n") {
                return Some(raw);
            }
            if raw.len() > MAX_HEAD {
                return None;
            }
        }
    };
    let raw = tokio::time::timeout(READ_HEAD, read).await.ok()??;
    Head::parse(&String::from_utf8_lossy(&raw))
}

/// An answer with no body of its own: status, type and bytes.
pub struct Answer {
    /// HTTP status.
    pub status: u16,
    /// Content type.
    pub mime: String,
    /// Body.
    pub body: Vec<u8>,
    /// What the page may load, if anything.
    pub policy: Policy,
}

/// Where a page may load what it shows from.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Policy {
    /// Nothing from outside: a site's page cannot give away whoever visits it by asking the internet
    /// for something, nor look at another site of the network.
    Site,
    /// A page of ours: it does not even load files, it only carries its own style written inside.
    Own,
    /// Like `Own`, but its forms may send to the same page (the faucet).
    Form,
}

impl Answer {
    /// A text page of ours.
    pub fn page(status: u16, html: String) -> Answer {
        Answer { status, mime: "text/html; charset=utf-8".into(), body: html.into_bytes(), policy: Policy::Own }
    }
}

/// Writes the answer and closes. `head_only` leaves the body out.
pub async fn write_answer(stream: &mut TcpStream, answer: &Answer, head_only: bool) -> std::io::Result<()> {
    let policy = match answer.policy {
        Policy::Site => {
            "Content-Security-Policy: default-src 'self' 'unsafe-inline' data: blob:; form-action 'self'; \
             frame-ancestors 'none'\r\n"
        }
        Policy::Own => {
            "Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; form-action 'none'; \
             frame-ancestors 'none'\r\n"
        }
        Policy::Form => {
            "Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; \
             frame-ancestors 'none'\r\n"
        }
    };
    let headers = format!(
        "HTTP/1.1 {} Murimaru\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\
         Cache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nX-Content-Type-Options: nosniff\r\n\
         X-Frame-Options: DENY\r\nX-DNS-Prefetch-Control: off\r\n{policy}\r\n",
        answer.status,
        answer.mime,
        answer.body.len()
    );
    stream.write_all(headers.as_bytes()).await?;
    if !head_only {
        stream.write_all(&answer.body).await?;
    }
    stream.shutdown().await
}

/// Escapes what goes inside a page: nothing that is shown comes from us.
pub fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn head(raw: &str) -> Head {
        Head::parse(raw).expect("head")
    }

    #[test]
    fn reads_the_first_line_and_the_fields() {
        let h = head("GET http://example.muri/a HTTP/1.1\r\nHost: example.muri\r\nX-Empty:\r\n\r\n");
        assert_eq!(h.method, "GET");
        assert_eq!(h.target, "http://example.muri/a");
        assert_eq!(h.host().as_deref(), Some("example.muri"));
        assert_eq!(h.field("x-empty"), Some(""));
        assert_eq!(h.field("not-there"), None);
        for bad in ["", "GET\r\n\r\n", "GET /a\r\n\r\n", "GET /a HTCPCP/1.1\r\n\r\n"] {
            assert!(Head::parse(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn requests_from_another_page_are_told_apart() {
        let own = vec!["127.0.0.1:3210".to_string(), "localhost:3210".to_string()];
        let mine = |fields: &str| head(&format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:3210\r\n{fields}\r\n"));
        assert!(!mine("").from_another_page(&own));
        assert!(!mine("Sec-Fetch-Site: none\r\n").from_another_page(&own));
        assert!(!mine("Referer: http://localhost:3210/relevos\r\n").from_another_page(&own));
        assert!(mine("Sec-Fetch-Site: cross-site\r\n").from_another_page(&own));
        assert!(mine("Origin: http://example.muri\r\n").from_another_page(&own));
        assert!(mine("Referer: http://example.muri/page\r\n").from_another_page(&own));
    }

    #[test]
    fn what_is_shown_is_escaped() {
        assert_eq!(escape("<a href=\"x\">&'"), "&lt;a href=&quot;x&quot;&gt;&amp;&#39;");
    }
}
