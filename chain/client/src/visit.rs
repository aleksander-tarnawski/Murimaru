//! `murimaru visit`: reaches a site of the private network and shows it.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use mr_addr::Address;
use mr_cell::{ClientEvent, RelayCmd};
use mr_chain::{Extension, Label};
use mr_crypto::random_bytes;
use mr_hs::{fetch_plan, pick_descriptor, prepare_introduction};
use mr_node::{ClientError, Directory, NetClient, SharedDirectory, VoucherRequest};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot, watch};

use crate::chain::{follow, Chain, Tide};
use crate::http::{self, Answer, Policy};
use crate::service::{open_to, path_to, refresh, MIN_RELAYS, REPLICAS};
use crate::site::{Ask, Page, Tell, ACK_EVERY, MAX_BODY, MAX_PATH};
use crate::wallet;

/// Connection attempts, each over another path: some relays may be off.
const ATTEMPTS: u32 = 5;
/// The service may have to open channels, and that waits for a block.
const MEETING: Duration = Duration::from_secs(90);
/// Wait between parts of a page.
const PART: Duration = Duration::from_secs(60);

/// Splits `example.muri` into label and extension.
pub fn parse_name(s: &str) -> Result<(Label, Extension), String> {
    let (label, ext) = s.rsplit_once('.').ok_or(t!("{s}: the extension is missing, .muri or .maru", "{s}: falta la extensión, .muri o .maru"))?;
    let ext = match ext {
        "muri" => Extension::Muri,
        "maru" => Extension::Maru,
        _ => return Err(t!("{s}: the extension must be .muri or .maru", "{s}: la extensión debe ser .muri o .maru")),
    };
    Ok((Label::parse(label).map_err(|e| format!("{s}: {e}"))?, ext))
}

/// Address of a site: direct (`.muri32`, `.maru32`) or by its name on the chain.
async fn locate(chain: &Chain, site: &str) -> Result<Address, String> {
    if let Ok(address) = site.parse() {
        return Ok(address);
    }
    let (label, ext) = parse_name(&site.to_ascii_lowercase())?;
    let address = chain.resolve(&label, ext).await?;
    address.ok_or(t!("{site} is not registered or does not point to any site", "{site} no está registrado o no apunta a ningún sitio"))
}

/// What all the visits of one program share: the relay directory, the news from the chain and the
/// account that pays. Each site, on the other hand, has its own link identity, so no relay sees that two
/// visits come from the same person.
#[derive(Clone)]
pub struct Shared {
    /// Known relays.
    pub dir: SharedDirectory,
    /// Epoch, and relays coming and going.
    pub tide: watch::Receiver<Tide>,
    /// Who signs the vouchers.
    pub payer: mpsc::UnboundedSender<VoucherRequest>,
}

impl Shared {
    /// Follows the chain and starts the payments.
    pub async fn start(chain: Arc<Chain>, data: &Path) -> Result<Shared, String> {
        let dir = Directory::shared(chain.genesis());
        let tide = follow(chain.clone(), dir.clone()).await?;
        let payer = wallet::start(chain, data).await?;
        Ok(Shared { dir, tide, payer })
    }

    /// Relays in the directory.
    pub fn relays(&self) -> usize {
        self.dir.read().expect("directory").len()
    }

    /// Relays that did not answer last time.
    pub fn down(&self) -> usize {
        let d = self.dir.read().expect("directory");
        d.ids().iter().filter(|id| d.is_down(id)).count()
    }
}

/// A visitor of a site.
pub struct Visitor {
    net: NetClient,
    dir: SharedDirectory,
    tide: watch::Receiver<Tide>,
    address: Address,
    circuit: Option<u32>,
}

impl Visitor {
    /// Prepares the visit to `site`: looks it up on the chain and starts the payments.
    pub async fn new(chain: Arc<Chain>, dir: &Path, site: &str) -> Result<Visitor, String> {
        let shared = Shared::start(chain.clone(), dir).await?;
        let visitor = Visitor::open(&chain, &shared, site).await?;
        println!("{}", t!("{site} points to {}.muri32", "{site} apunta a {}.muri32", visitor.address));
        Ok(visitor)
    }

    /// Prepares the visit to `site` over a network and an account that are already running.
    pub async fn open(chain: &Chain, shared: &Shared, site: &str) -> Result<Visitor, String> {
        let address = locate(chain, site).await?;
        let relays = shared.relays();
        if relays < MIN_RELAYS {
            return Err(t!("there are {relays} relays and {MIN_RELAYS} are needed", "hay {relays} relevos y hacen falta {MIN_RELAYS}"));
        }
        let mut net =
            NetClient::start(random_bytes::<32>(), shared.dir.clone()).await.map_err(|e| e.to_string())?;
        net.set_payer(shared.payer.clone());
        Ok(Visitor { net, dir: shared.dir.clone(), tide: shared.tide.clone(), address, circuit: None })
    }

    /// Address of the site.
    pub fn address(&self) -> &Address {
        &self.address
    }

    /// Whether a circuit with the site is open.
    pub fn connected(&self) -> bool {
        self.circuit.is_some_and(|c| self.net.is_open(c))
    }

    /// Visit to `address` with a network, a directory and epochs that are already running. To reach a
    /// node's access without going through the chain (see [`crate::tunnel`]).
    pub fn bare(net: NetClient, dir: SharedDirectory, tide: watch::Receiver<Tide>, address: Address) -> Visitor {
        Visitor { net, dir, tide, address, circuit: None }
    }

    /// The network of the visit.
    pub fn net(&mut self) -> &mut NetClient {
        &mut self.net
    }

    /// Connects to the service and returns the circuit.
    pub async fn connect(&mut self) -> Result<u32, String> {
        let text = |e: ClientError| e.to_string();
        let epoch = self.tide.borrow().epoch;
        let (plan, rp) = {
            let d = self.dir.read().expect("directory");
            let mut plan = fetch_plan(&self.address, epoch, &d.ids(), &d.epoch_seed(epoch), REPLICAS);
            plan.relays.sort_by_key(|r| d.is_down(r)); // those that answer first
            (plan, d.random_relay().ok_or("there are no relays")?)
        };
        // The paths are chosen first, to open all the payment channels in one block.
        let mut lookups = Vec::new();
        for relay in &plan.relays {
            lookups.push(path_to(&self.dir, relay)?);
        }
        let mut rp_path = path_to(&self.dir, &rp)?;
        let first: Vec<_> = lookups.iter().take(1).flatten().chain(&rp_path).copied().collect();
        self.net.prepare_payments(&first).await.map_err(text)?;

        let mut found = None;
        for path in lookups {
            let path = refresh(&self.dir, path)?;
            match self.net.dir_get_all(&path, &plan.position).await {
                Ok(blobs) => found = pick_descriptor(&blobs, &self.address, epoch),
                Err(e) => eprintln!("{}", t!("a relay did not answer: {e}", "un relevo no respondió: {e}")),
            }
            if found.is_some() {
                break;
            }
        }
        let desc = found.ok_or(crate::lang::ts("the site is not published right now", "el sitio no está publicado en este momento"))?;

        let mut last = crate::lang::ts("the site has no introduction points", "el sitio no tiene puntos de introducción").to_string();
        for index in 0..desc.body.intro_points.len() {
            rp_path = refresh(&self.dir, rp_path)?;
            match self.meet(&desc, index, &rp, &rp_path).await {
                Ok(cid) => return Ok(cid),
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    async fn meet(
        &mut self,
        desc: &mr_desc::SignedDescriptor,
        index: usize,
        rp: &[u8; 32],
        rp_path: &[[u8; 32]],
    ) -> Result<u32, String> {
        let text = |e: ClientError| e.to_string();
        let is = |c: RelayCmd| move |e: &ClientEvent| matches!(e, ClientEvent::Command { cmd, .. } if *cmd == c);
        let intro = prepare_introduction(desc, index, rp).map_err(|e| e.to_string())?;
        let meeting = self.net.open_circuit(rp_path).await.map_err(text)?;
        self.net.send_cmd(meeting, 2, RelayCmd::EstablishRendezvous, 0, &intro.cookie).await.map_err(text)?;
        self.net.wait_event(meeting, is(RelayCmd::RendezvousEstablished)).await.map_err(text)?;

        let knock = open_to(&mut self.net, &self.dir, &intro.intro_relay).await?;
        self.net.send_cmd(knock, 2, RelayCmd::Introduce1, 0, &intro.payload).await.map_err(text)?;
        let ack = self.net.wait_event(knock, is(RelayCmd::IntroduceAck)).await.map_err(text)?;
        let _ = self.net.close_circuit(knock).await;
        if !matches!(&ack, ClientEvent::Command { payload, .. } if payload == &[0]) {
            let _ = self.net.close_circuit(meeting).await;
            return Err(crate::lang::ts("the introduction point no longer knows the site", "el punto de introducción ya no conoce el sitio").to_string());
        }
        let answer = self.net.wait_for(meeting, is(RelayCmd::Rendezvous2), MEETING).await.map_err(text)?;
        let ClientEvent::Command { payload, .. } = answer else { return Err("unexpected answer".to_string()) };
        let keys = intro.finish(&payload).map_err(|e| e.to_string())?;
        self.net.add_hop(meeting, keys.fwd, keys.bwd).map_err(text)?;
        Ok(meeting)
    }

    async fn ask(&mut self, cid: u32, path: &str) -> Result<Page, String> {
        let text = |e: ClientError| e.to_string();
        let is_data = |e: &ClientEvent| matches!(e, ClientEvent::Data { .. });
        self.net.send_data(cid, &Ask::Get(path.to_string()).to_bytes()).await.map_err(text)?;
        let mut head = None;
        let mut page = Page { status: 0, mime: String::new(), body: Vec::new() };
        let mut cells = 0u32;
        loop {
            let ClientEvent::Data { data, .. } = self.net.wait_for(cid, is_data, PART).await.map_err(text)? else {
                continue;
            };
            match (Tell::from_bytes(&data), head) {
                (Some(Tell::Head { status, length, mime }), None) if length <= MAX_BODY => {
                    (page.status, page.mime) = (status, mime);
                    head = Some(length);
                }
                (Some(Tell::Body(b)), Some(length)) if page.body.len() + b.len() <= length as usize => {
                    page.body.extend(b);
                    cells += 1;
                    if cells.is_multiple_of(ACK_EVERY) {
                        self.net.send_data(cid, &Ask::Ack(cells).to_bytes()).await.map_err(text)?;
                    }
                }
                _ => return Err(crate::lang::ts("the site sent an invalid answer", "el sitio envió una respuesta inválida").to_string()),
            }
            if head == Some(page.body.len() as u64) {
                return Ok(page);
            }
        }
    }

    /// Asks for a page; if the connection was lost, connects again.
    pub async fn get(&mut self, path: &str) -> Result<Page, String> {
        let mut last = String::new();
        for _ in 0..ATTEMPTS {
            let cid = match self.circuit.filter(|c| self.net.is_open(*c)) {
                Some(cid) => cid,
                None => match self.connect().await {
                    Ok(cid) => {
                        println!("{}", crate::lang::ts("Connected, encrypted end to end (6 hops).", "Conectado, cifrado de punta a punta (6 saltos)."));
                        cid
                    }
                    Err(e) => {
                        eprintln!("{}", t!("could not connect: {e}", "no se pudo conectar: {e}"));
                        last = e;
                        continue;
                    }
                },
            };
            self.circuit = Some(cid);
            match self.ask(cid, path).await {
                Ok(page) => return Ok(page),
                Err(e) => last = e,
            }
            // A circuit that failed in the middle of an answer is no good for another.
            self.circuit = None;
            let _ = self.net.close_circuit(cid).await;
        }
        Err(last)
    }

    /// Closes the connection.
    pub async fn leave(&mut self) {
        if let Some(cid) = self.circuit.take() {
            let _ = self.net.close_circuit(cid).await;
            tokio::time::sleep(Duration::from_millis(300)).await; // let the closing cell go out
        }
    }
}

type Request = (String, oneshot::Sender<Result<Page, String>>);

/// Shows the site at `http://127.0.0.1:port` until it is stopped.
pub async fn serve(mut visitor: Visitor, port: u16) -> Result<(), String> {
    let listener = TcpListener::bind(("127.0.0.1", port)).await.map_err(|e| t!("port {port}: {e}", "puerto {port}: {e}"))?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    let (tx, mut rx) = mpsc::channel::<Request>(32);
    tokio::spawn(async move {
        loop {
            let (stream, _) = crate::http::accept(&listener).await;
            let tx = tx.clone();
            tokio::spawn(async move {
                let _ = tokio::time::timeout(Duration::from_secs(600), browser(stream, port, tx)).await;
            });
        }
    });
    println!("{}", t!("Open http://127.0.0.1:{port} in the browser (Ctrl+C to stop).", "Abrí http://127.0.0.1:{port} en el navegador (Ctrl+C para terminar)."));
    let stop = tokio::signal::ctrl_c();
    tokio::pin!(stop);
    loop {
        tokio::select! {
            _ = &mut stop => break,
            request = rx.recv() => {
                let Some((path, reply)) = request else { break };
                let page = visitor.get(&path).await;
                let _ = reply.send(page);
            }
        }
    }
    visitor.leave().await;
    Ok(())
}

/// Requested path, or the error status. Only whoever typed the local address is served: an internet page
/// must not be able to read the site through this port.
fn parse_request(head: &http::Head, port: u16) -> Result<(String, bool), u16> {
    let host = head.host();
    if host != Some(format!("127.0.0.1:{port}")) && host != Some(format!("localhost:{port}")) {
        return Err(403);
    }
    if head.method != "GET" && head.method != "HEAD" {
        return Err(405);
    }
    if !head.target.starts_with('/') || head.target.len() > MAX_PATH {
        return Err(400);
    }
    Ok((head.target.clone(), head.method == "HEAD"))
}

async fn browser(mut stream: TcpStream, port: u16, tx: mpsc::Sender<Request>) -> std::io::Result<()> {
    let Some(head) = http::read_head(&mut stream).await else { return Ok(()) };
    let error = |status, text: String| Page { status, mime: "text/plain; charset=utf-8".into(), body: text.into() };
    let (page, head_only) = match parse_request(&head, port) {
        Err(status) => (error(status, crate::lang::ts("Request not allowed.\n", "Pedido no admitido.\n").into()), false),
        Ok((path, head_only)) => {
            let (reply, answer) = oneshot::channel();
            let _ = tx.send((path, reply)).await;
            let page = match answer.await {
                Ok(Ok(page)) => page,
                Ok(Err(e)) => error(502, t!("Could not reach the site: {e}\n", "No se pudo llegar al sitio: {e}\n")),
                Err(_) => return Ok(()),
            };
            (page, head_only)
        }
    };
    // The page cannot load anything from outside the private network: that would give away whoever visits it.
    let answer = Answer { status: page.status, mime: page.mime, body: page.body, policy: Policy::Site };
    http::write_answer(&mut stream, &answer, head_only).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_need_a_known_extension() {
        let (label, ext) = parse_name("example.maru").unwrap();
        assert!(label.as_str() == "example" && ext == Extension::Maru);
        for bad in ["example", "example.com", ".muri", "a b.muri"] {
            assert!(parse_name(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn only_the_local_address_is_served() {
        let head = |raw: &str| http::Head::parse(raw).expect("head");
        let get = |first: &str, host: &str| parse_request(&head(&format!("{first}\r\nHost: {host}\r\n\r\n")), 80);
        assert_eq!(get("GET /a HTTP/1.1", "127.0.0.1:80"), Ok(("/a".into(), false)));
        assert_eq!(get("HEAD / HTTP/1.1", "localhost:80"), Ok(("/".into(), true)));
        assert_eq!(get("GET / HTTP/1.1", "bad.example:80"), Err(403));
        assert_eq!(parse_request(&head("GET / HTTP/1.1\r\n\r\n"), 80), Err(403));
        assert_eq!(get("POST / HTTP/1.1", "127.0.0.1:80"), Err(405));
        assert_eq!(get("GET http://x/ HTTP/1.1", "127.0.0.1:80"), Err(400));
    }
}
