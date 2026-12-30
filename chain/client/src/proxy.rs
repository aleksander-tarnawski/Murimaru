//! `murimaru proxy`: the browser reaches the network's sites through this port.
//!
//! There is no way out to the internet. The network has no exit nodes, so this is not a way to the
//! internet that happens to be off: it does not exist. Any address that is not `.muri`, `.maru` or a
//! `.muri32` address is refused right here, before it leaves the machine. So a site's page cannot give
//! away whoever looks at it by asking an internet server for an image.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use mr_addr::Address;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};

use crate::chain::Chain;
use crate::http::{self, escape, Answer, Policy};
use crate::panel::{self, Lang};
use crate::site::{Page, MAX_PATH};
use crate::visit::{Shared, Visitor};

/// A site with no requests closes its circuit: there is no point holding six relays without using them.
const IDLE: Duration = Duration::from_secs(600);
/// Requests queued per site.
const QUEUE: usize = 32;
/// Longest time for a request, opening the path included.
const DEADLINE: Duration = Duration::from_secs(300);

/// Proxy options.
pub struct Options {
    /// Port of the proxy.
    pub port: u16,
    /// Port of the panel.
    pub panel_port: u16,
    /// Blockchain node, to show it in the panel.
    pub node: String,
    /// Language of the pages.
    pub lang: Lang,
}

/// A visited site, as the panel shows it.
pub struct Site {
    /// Name typed in the browser.
    pub name: String,
    /// Address it points to.
    pub address: String,
    pages: AtomicU64,
    bytes: AtomicU64,
    open: AtomicBool,
}

impl Site {
    /// Pages fetched.
    pub fn pages(&self) -> u64 {
        self.pages.load(Ordering::Relaxed)
    }

    /// Bytes fetched.
    pub fn bytes(&self) -> u64 {
        self.bytes.load(Ordering::Relaxed)
    }

    /// Whether a circuit is open.
    pub fn connected(&self) -> bool {
        self.open.load(Ordering::Relaxed)
    }
}

type Request = (String, oneshot::Sender<Result<Page, String>>);

struct Open {
    tx: mpsc::Sender<Request>,
    site: Arc<Site>,
}

/// The running proxy.
pub struct Proxy {
    /// The network and the account that pays.
    pub shared: Shared,
    /// Since when it is running.
    pub started: Instant,
    /// Port of the proxy.
    pub port: u16,
    /// Port of the panel.
    pub panel_port: u16,
    /// Blockchain node.
    pub node: String,
    /// Account that pays.
    pub account: String,
    /// Language of the pages, unless the address asks for another.
    pub lang: Lang,
    chain: Arc<Chain>,
    sites: Mutex<BTreeMap<String, Open>>,
    refused: AtomicU64,
}

impl Proxy {
    /// Visited sites.
    pub fn sites(&self) -> Vec<Arc<Site>> {
        self.sites.lock().expect("sites").values().map(|o| o.site.clone()).collect()
    }

    /// Requests to addresses outside the network.
    pub fn refused(&self) -> u64 {
        self.refused.load(Ordering::Relaxed)
    }

    /// Asks a site for a page, opening it if it is the first time.
    async fn ask(&self, name: &str, path: &str) -> Result<Page, String> {
        let tx = self.open(name).await?;
        let (reply, answer) = oneshot::channel();
        tx.send((path.to_string(), reply)).await.map_err(|_| crate::lang::ts("the site closed", "el sitio se cerró").to_string())?;
        match tokio::time::timeout(DEADLINE, answer).await {
            Ok(Ok(page)) => page,
            Ok(Err(_)) => Err(crate::lang::ts("the site closed", "el sitio se cerró").to_string()),
            Err(_) => Err(crate::lang::ts("the site took too long", "el sitio tardó demasiado").to_string()),
        }
    }

    /// The site, already open or just opened.
    async fn open(&self, name: &str) -> Result<mpsc::Sender<Request>, String> {
        if let Some(open) = self.sites.lock().expect("sites").get(name) {
            return Ok(open.tx.clone());
        }
        let visitor = Visitor::open(&self.chain, &self.shared, name).await?;
        let site = Arc::new(Site {
            name: name.to_string(),
            address: format!("{}.muri32", visitor.address()),
            pages: AtomicU64::new(0),
            bytes: AtomicU64::new(0),
            open: AtomicBool::new(false),
        });
        let (tx, rx) = mpsc::channel(QUEUE);
        {
            // Another request may have opened it meanwhile: the first one wins and this one is dropped.
            let mut sites = self.sites.lock().expect("sites");
            if let Some(open) = sites.get(name) {
                return Ok(open.tx.clone());
            }
            sites.insert(name.to_string(), Open { tx: tx.clone(), site: site.clone() });
        }
        println!("{}", t!("{name} points to {}", "{name} apunta a {}", site.address));
        tokio::spawn(attend(visitor, rx, site));
        Ok(tx)
    }

    /// What to answer the browser.
    async fn answer(&self, head: &http::Head) -> Answer {
        let l = self.lang;
        match wanted(head, self.port) {
            Wanted::Site(name, path) => match self.ask(&name, &path).await {
                Ok(page) => Answer { status: page.status, mime: page.mime, body: page.body, policy: Policy::Site },
                Err(e) => {
                    eprintln!("{name}: {e}");
                    let title = l.of("Could not get there", "No se pudo llegar");
                    Answer::page(502, told(l, title, &format!("{name}: {e}."), search(l), self.panel_port))
                }
            },
            Wanted::Help => Answer::page(200, help(l, self.port, self.panel_port)),
            Wanted::Outside(host) => {
                self.refused.fetch_add(1, Ordering::Relaxed);
                let title = l.of("No way out", "Sin salida");
                let what = format!("{host} {}", l.of("is outside the network.", "está fuera de la red."));
                Answer::page(403, told(l, title, &what, no_exit(l), self.panel_port))
            }
            Wanted::Secure(host) => {
                let title = l.of("No https", "Sin https");
                let what = format!("{host} {}", l.of("is not asked for over https.", "no se pide con https."));
                Answer::page(501, told(l, title, &what, no_tls(l), self.panel_port))
            }
            Wanted::Bad(status, problem) => {
                let title = l.of("Request not allowed", "Pedido no admitido");
                Answer::page(status, told(l, title, problem.say(l), "", self.panel_port))
            }
        }
    }
}

/// Serves a site's requests one at a time, and closes the circuit when they stop.
async fn attend(mut visitor: Visitor, mut rx: mpsc::Receiver<Request>, site: Arc<Site>) {
    loop {
        match tokio::time::timeout(IDLE, rx.recv()).await {
            Ok(None) => break,
            Err(_) => {
                visitor.leave().await;
                site.open.store(false, Ordering::Relaxed);
            }
            Ok(Some((path, reply))) => {
                let page = visitor.get(&path).await;
                if let Ok(page) = &page {
                    site.pages.fetch_add(1, Ordering::Relaxed);
                    site.bytes.fetch_add(page.body.len() as u64, Ordering::Relaxed);
                }
                site.open.store(visitor.connected(), Ordering::Relaxed);
                let _ = reply.send(page);
            }
        }
    }
    visitor.leave().await;
}

/// What the browser asks for.
#[derive(Debug, PartialEq, Eq)]
enum Wanted {
    /// A site of the network: name or address, and path.
    Site(String, String),
    /// Someone opened the proxy port as if it were a page.
    Help,
    /// An address that is not on the network.
    Outside(String),
    /// https, which the network does not use.
    Secure(String),
    /// A request that cannot be served.
    Bad(u16, Problem),
}

/// Why a request cannot be served.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Problem {
    /// Neither GET nor HEAD.
    OnlyPages,
    /// Not an http address.
    NotHttp,
    /// The path does not fit.
    TooLong,
    /// The site name did not come.
    NoName,
}

impl Problem {
    fn say(self, lang: Lang) -> &'static str {
        match self {
            Problem::OnlyPages => lang.of("Only pages are asked for here.", "Por acá solo se piden páginas."),
            Problem::NotHttp => lang.of("That is not an http address.", "Eso no es una dirección http."),
            Problem::TooLong => lang.of("The address is too long.", "La dirección es demasiado larga."),
            Problem::NoName => lang.of("The site name is missing.", "Falta el nombre del sitio."),
        }
    }
}

/// Removes the port from `site.muri:80`, leaving alone a `[::1]` or an address without a port.
fn without_port(host: &str) -> &str {
    match host.rsplit_once(':') {
        Some((name, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => name,
        _ => host,
    }
}

/// Whether the name is on the network: `something.muri`, `something.maru` or a `.muri32` address.
fn ours(host: &str) -> bool {
    matches!(host.rsplit_once('.'), Some((_, ext)) if ext == "muri" || ext == "maru")
        || host.parse::<Address>().is_ok()
}

fn wanted(head: &http::Head, port: u16) -> Wanted {
    let own = [format!("127.0.0.1:{port}"), format!("localhost:{port}")];
    // For https the browser asks for a tunnel, and TLS would go inside. Sites do not use it: the path
    // is already encrypted end to end.
    if head.method == "CONNECT" {
        return Wanted::Secure(without_port(&head.target).to_ascii_lowercase());
    }
    if head.method != "GET" && head.method != "HEAD" {
        return Wanted::Bad(405, Problem::OnlyPages);
    }
    let (host, path) = match head.target.split_once("://") {
        Some((scheme, rest)) if scheme.eq_ignore_ascii_case("http") => match rest.split_once('/') {
            Some((host, path)) => (host.to_ascii_lowercase(), format!("/{path}")),
            None => (rest.to_ascii_lowercase(), "/".to_string()),
        },
        Some((scheme, rest)) if scheme.eq_ignore_ascii_case("https") => {
            let host = rest.split('/').next().unwrap_or(rest);
            return Wanted::Secure(without_port(host).to_ascii_lowercase());
        }
        Some(_) => return Wanted::Bad(400, Problem::NotHttp),
        // No full address: the browser is not set to use the proxy, but the name may come in the
        // Host field.
        None if head.target.starts_with('/') => match head.host() {
            Some(host) => (host, head.target.clone()),
            None => return Wanted::Help,
        },
        None => return Wanted::Bad(400, Problem::NotHttp),
    };
    if own.contains(&host) {
        return Wanted::Help;
    }
    if path.len() > MAX_PATH {
        return Wanted::Bad(414, Problem::TooLong);
    }
    let name = without_port(&host);
    if name.is_empty() {
        return Wanted::Bad(400, Problem::NoName);
    }
    if ours(name) {
        Wanted::Site(name.to_string(), path)
    } else {
        Wanted::Outside(name.to_string())
    }
}

/// Why there is no way out to the internet.
fn no_exit(lang: Lang) -> &'static str {
    lang.of(
        "Murimaru has no exit nodes: this port only reaches <code>.muri</code> and <code>.maru</code> \
         sites. The way out is not switched off; there is none. To reach the internet, take the proxy \
         out of the browser.",
        "Murimaru no tiene nodos de salida: por este puerto solo se llega a sitios <code>.muri</code> y \
         <code>.maru</code>. No es que la salida esté apagada; no existe. Para ir a internet, sacá el \
         proxy del navegador.",
    )
}

/// Why there is no https.
fn no_tls(lang: Lang) -> &'static str {
    lang.of(
        "Sites on the network do not use https: the path is already encrypted end to end over six hops, \
         and nobody would sign a certificate for a site with no way out. Ask for it with \
         <code>http://</code>.",
        "Los sitios de la red no usan https: el camino ya va cifrado de punta a punta por seis saltos, y \
         el certificado de un sitio sin salida no lo firmaría nadie. Pedilo con <code>http://</code>.",
    )
}

/// What may have happened if it could not get there.
fn search(lang: Lang) -> &'static str {
    lang.of(
        "The name may not be registered, the site may be off, or relays may be missing.",
        "Puede que el nombre no esté registrado, que el sitio esté apagado o que falten relevos.",
    )
}

/// A short page: what happened, what to do and where to look.
fn told(lang: Lang, title: &str, what: &str, more: &str, panel_port: u16) -> String {
    let body = format!(
        "<h2>{}</h2><p class=\"lead\">{}</p><p>{more}</p><footer>{} 127.0.0.1:{panel_port}.</footer>",
        escape(title),
        escape(what),
        lang.of("How the network is doing shows in the panel,", "Cómo está la red se ve en el panel,")
    );
    panel::page(lang, "", title, &body)
}

/// The page someone sees when opening the proxy port as if it were a site.
fn help(lang: Lang, port: u16, panel_port: u16) -> String {
    let chrome = format!(
        "{} <code>--proxy-server=\"http://127.0.0.1:{port}\"</code>.",
        lang.of("Chrome starts with", "Chrome se arranca con")
    );
    let body = format!(
        "<h2>{}</h2><p class=\"lead\">{}</p>\
         <dl><dt>{}</dt><dd>127.0.0.1:{port}</dd><dt>{}</dt>\
         <dd><a href=\"http://127.0.0.1:{panel_port}\" style=\"color:var(--link)\">\
         http://127.0.0.1:{panel_port}</a></dd></dl><p>{} {}</p><p>{}</p>",
        lang.of("Murimaru proxy", "Proxy de Murimaru"),
        lang.of(
            "This is the Murimaru proxy. It reaches the sites on the network; it does not go to the \
             internet, because the network has no exit nodes.",
            "Este es el proxy de Murimaru. Lleva a los sitios de la red; a internet no va, porque la red \
             no tiene nodos de salida."
        ),
        lang.of("HTTP proxy", "Proxy HTTP"),
        lang.of("Panel", "Panel"),
        lang.of(
            "Set it as the HTTP proxy in the browser and type a site's whole address, for example \
             <code>http://example.muri/</code>. In Firefox it is under Settings, Network settings, \
             Manual proxy configuration.",
            "Ponelo como proxy HTTP en el navegador y escribí la dirección entera de un sitio, por \
             ejemplo <code>http://ejemplo.muri/</code>. En Firefox está en Ajustes, Red, Configuración, \
             Configuración manual del proxy."
        ),
        chrome,
        lang.of(
            "A browser of its own is a good idea, or an add-on that sends only <code>*.muri</code> and \
             <code>*.maru</code> this way: the rest of the internet does not go through this port.",
            "Conviene un navegador aparte, o una extensión que mande por acá solo <code>*.muri</code> y \
             <code>*.maru</code>: el resto de internet no pasa por este puerto."
        )
    );
    panel::page(lang, "", lang.of("proxy", "proxy"), &body)
}

/// Runs the proxy and the panel until they are stopped.
pub async fn run(chain: Arc<Chain>, data: &Path, options: Options) -> Result<(), String> {
    let bind = |port| async move {
        TcpListener::bind(("127.0.0.1", port)).await.map_err(|e| t!("port {port}: {e}", "puerto {port}: {e}"))
    };
    let listener = bind(options.port).await?;
    let panel_listener = bind(options.panel_port).await?;
    let port = |l: &TcpListener| l.local_addr().map_or(0, |a| a.port());
    let shared = Shared::start(chain.clone(), data).await?;
    let proxy = Arc::new(Proxy {
        shared,
        started: Instant::now(),
        port: port(&listener),
        panel_port: port(&panel_listener),
        node: options.node,
        account: chain.address(),
        lang: options.lang,
        chain: chain.clone(),
        sites: Mutex::new(BTreeMap::new()),
        refused: AtomicU64::new(0),
    });
    println!(
        "{}",
        t!(
            "HTTP proxy on 127.0.0.1:{}. Set it in the browser and go to a site, for example \
             http://example.muri/\nPanel at http://127.0.0.1:{} (Ctrl+C to stop).",
            "Proxy HTTP en 127.0.0.1:{}. Ponelo en el navegador y entrá a un sitio, por ejemplo \
             http://ejemplo.muri/\nPanel en http://127.0.0.1:{} (Ctrl+C para terminar).",
            proxy.port,
            proxy.panel_port
        )
    );
    tokio::spawn(panel::serve(proxy.clone(), chain, panel_listener));
    let serving = async {
        loop {
            let (stream, _) = http::accept(&listener).await;
            let proxy = proxy.clone();
            tokio::spawn(async move {
                let _ = tokio::time::timeout(DEADLINE + Duration::from_secs(30), one(stream, proxy)).await;
            });
        }
    };
    tokio::select! {
        _ = serving => Ok(()),
        _ = tokio::signal::ctrl_c() => Ok(()),
    }
}

async fn one(mut stream: TcpStream, proxy: Arc<Proxy>) {
    let Some(head) = http::read_head(&mut stream).await else { return };
    let answer = proxy.answer(&head).await;
    let _ = http::write_answer(&mut stream, &answer, head.method == "HEAD").await;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ask(first: &str, fields: &str) -> Wanted {
        let raw = format!("{first} HTTP/1.1\r\n{fields}\r\n");
        wanted(&http::Head::parse(&raw).expect("head"), 4321)
    }
    fn site(name: &str, path: &str) -> Wanted {
        Wanted::Site(name.into(), path.into())
    }

    #[test]
    fn names_of_the_network_go_through() {
        assert_eq!(ask("GET http://example.muri/a?b=c", ""), site("example.muri", "/a?b=c"));
        assert_eq!(ask("GET http://Example.MARU", ""), site("example.maru", "/"));
        assert_eq!(ask("GET http://example.muri:80/", ""), site("example.muri", "/"));
        // No proxy set, with the name in the Host field.
        assert_eq!(ask("GET /a", "Host: example.muri\r\n"), site("example.muri", "/a"));
        let addr = mr_addr::Address::from_public_key(mr_addr::Scheme::MlDsa44, &[0u8; 1312]).expect("address");
        let host = format!("{addr}.maru32");
        assert_eq!(ask(&format!("GET http://{host}/"), ""), site(&host, "/"));
    }

    #[test]
    fn nothing_else_does() {
        assert_eq!(ask("GET http://example.com/", ""), Wanted::Outside("example.com".into()));
        assert_eq!(ask("GET http://192.0.2.1/", ""), Wanted::Outside("192.0.2.1".into()));
        assert_eq!(ask("GET http://localhost:8080/", ""), Wanted::Outside("localhost".into()));
        assert_eq!(ask("GET http://example.muri.com/", ""), Wanted::Outside("example.muri.com".into()));
        assert_eq!(ask("GET /a", "Host: example.com\r\n"), Wanted::Outside("example.com".into()));
    }

    #[test]
    fn https_is_explained_instead_of_tunnelled() {
        assert_eq!(ask("CONNECT example.muri:443", ""), Wanted::Secure("example.muri".into()));
        assert_eq!(ask("CONNECT example.com:443", ""), Wanted::Secure("example.com".into()));
        assert_eq!(ask("GET https://example.muri/a", ""), Wanted::Secure("example.muri".into()));
    }

    #[test]
    fn the_port_itself_explains_how_to_use_it() {
        assert_eq!(ask("GET /", "Host: 127.0.0.1:4321\r\n"), Wanted::Help);
        assert_eq!(ask("GET /", "Host: localhost:4321\r\n"), Wanted::Help);
        assert_eq!(ask("GET http://127.0.0.1:4321/", ""), Wanted::Help);
        assert_eq!(ask("GET /", ""), Wanted::Help);
        assert!(help(Lang::En, 4321, 3210).contains("127.0.0.1:3210"));
    }

    #[test]
    fn the_rest_is_refused() {
        assert!(matches!(ask("POST http://example.muri/", ""), Wanted::Bad(405, _)));
        assert!(matches!(ask("GET ftp://example.muri/", ""), Wanted::Bad(400, _)));
        assert!(matches!(ask("GET pepe", ""), Wanted::Bad(400, _)));
        let long = format!("GET http://example.muri/{}", "a".repeat(MAX_PATH));
        assert!(matches!(ask(&long, ""), Wanted::Bad(414, _)));
    }

    #[test]
    fn the_refusal_says_there_is_no_way_out() {
        let en = told(Lang::En, "No way out", "example.com is outside the network.", no_exit(Lang::En), 3210);
        assert!(en.contains("has no exit nodes") && en.contains("example.com"));
        let es = told(Lang::Es, "Sin salida", "ejemplo.com está fuera de la red.", no_exit(Lang::Es), 3210);
        assert!(es.contains("no tiene nodos de salida") && es.contains("<html lang=\"es\">"));
        assert!(help(Lang::En, 4321, 3210).contains("Murimaru proxy"));
    }
}
