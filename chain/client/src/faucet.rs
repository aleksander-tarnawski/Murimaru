//! `murimaru faucet`: hands out test coins on a public test network (DECISIONS B83, B102).
//!
//! A small web page with one field: whoever types a `tT…` address receives a fixed amount from the account
//! this program runs with (the administrator, who holds the launch allocation of the test network). Limits:
//! an address gets coins once per day, and one IP address at most `per_ip` times per day. The limits live in
//! memory; restarting the faucet forgets them, which on a test network is acceptable.
//!
//! It also serves `/relays.txt`: the directory lines of the registered relays, read from the chain, so that
//! `murimaru` can reach the network's bootstrap gates without being given a file (DECISIONS B106). And with
//! `--fund`, it tops up a few accounts at the start of each round (the server's own relay, whose bond would
//! otherwise run out when balances start from zero).
//!
//! And `/gates.txt` (B108): every few minutes it tries the gate of each registered relay, as a client would,
//! and lists those that open onto a node of this chain, signed with its account. `murimaru` pins that account
//! and uses any gate on the list.
//!
//! It refuses to run on the main network.

use crate::chain::{bytes, Call, Chain};
use crate::http::{self, Answer, Policy};
use mr_chain::Amount;
use mr_account::Network;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use subxt::dynamic::Value;
use tokio::net::TcpListener;
use tokio::sync::Mutex;

const DAY: Duration = Duration::from_secs(86_400);

pub struct Options {
    pub listen: SocketAddr,
    pub amount: Amount,
    pub per_ip: u32,
    /// Shown name of the coin, e.g. "tMRMR1".
    pub ticker: String,
    /// Trust the last address of `X-Forwarded-For` (only behind your own reverse proxy).
    pub behind_proxy: bool,
    /// Accounts kept at least at this balance, checked when the faucet starts (each round).
    pub fund: Vec<([u8; 32], Amount)>,
}

#[derive(Default)]
struct Limits {
    by_address: HashMap<[u8; 32], Instant>,
    by_ip: HashMap<IpAddr, Vec<Instant>>,
    /// Last time entries older than a day were dropped, so the faucet does not keep every address it
    /// ever served.
    pruned: Option<Instant>,
}

impl Limits {
    /// Whether `address` from `ip` may receive coins now; if so, it is counted.
    fn take(&mut self, address: [u8; 32], ip: IpAddr, per_ip: u32, now: Instant) -> Result<(), &'static str> {
        if self.pruned.map_or(true, |t| now.duration_since(t) >= Duration::from_secs(600)) {
            self.by_address.retain(|_, t| now.duration_since(*t) < DAY);
            self.by_ip.retain(|_, times| {
                times.retain(|t| now.duration_since(*t) < DAY);
                !times.is_empty()
            });
            self.pruned = Some(now);
        }
        if let Some(last) = self.by_address.get(&address) {
            if now.duration_since(*last) < DAY {
                return Err("This address already received coins today. Try again tomorrow.");
            }
        }
        let times = self.by_ip.entry(ip).or_default();
        times.retain(|t| now.duration_since(*t) < DAY);
        if times.len() >= per_ip as usize {
            return Err("Too many requests from your connection today. Try again tomorrow.");
        }
        times.push(now);
        self.by_address.insert(address, now);
        Ok(())
    }

    /// Undo a `take` whose transfer failed.
    fn give_back(&mut self, address: &[u8; 32], ip: IpAddr) {
        self.by_address.remove(address);
        if let Some(times) = self.by_ip.get_mut(&ip) {
            times.pop();
        }
    }
}

/// The unit the per-IP limit counts: the address itself for IPv4, and its /64 for IPv6, since one
/// connection usually has a whole /64 to pick addresses from.
fn per_connection(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => {
                let s = v6.segments();
                IpAddr::V6(std::net::Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
            }
        },
        v4 => v4,
    }
}

fn page(o: &Options, message: Option<(&str, bool)>) -> String {
    let note = match message {
        Some((text, ok)) => {
            format!("<p class=\"{}\">{}</p>", if ok { "ok" } else { "bad" }, http::escape(text))
        }
        None => String::new(),
    };
    format!(
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><title>{t} faucet</title><style>\
body{{background:#0d1014;color:#d8dde3;font:16px/1.5 system-ui,sans-serif;margin:0;display:grid;place-items:center;min-height:100vh}}\
main{{max-width:34rem;padding:2rem}}h1{{font-weight:600;font-size:1.6rem;margin:0 0 .5rem}}\
input{{width:100%;box-sizing:border-box;padding:.7rem;background:#161b21;color:inherit;border:1px solid #2c3540;border-radius:4px;font:inherit}}\
button{{margin-top:.8rem;padding:.6rem 1.2rem;background:#d8dde3;color:#0d1014;border:0;border-radius:4px;font:inherit;cursor:pointer}}\
button:focus-visible,input:focus-visible{{outline:2px solid #8fb8de;outline-offset:2px}}\
.ok{{color:#9bd3a4}}.bad{{color:#e9a19a}}small{{color:#8a95a1}}\
</style></head><body><main><h1>{t} faucet</h1>\
<p>Test coins for TesutonettoWAN. They are worth nothing, and the test network starts over every 8 days.</p>\
<form method=\"get\" action=\"/claim\"><label for=\"a\">Your test address (starts with tT)</label>\
<input id=\"a\" name=\"address\" autocomplete=\"off\" spellcheck=\"false\" required>\
<button type=\"submit\">Send me {amount}</button></form>{note}\
<p><small>One request per address per day.</small></p></main></body></html>",
        t = http::escape(&o.ticker),
        amount = http::escape(&show(o.amount, &o.ticker)),
    )
}

/// "20 tMRMR1" rather than "20 MRMR".
fn show(amount: Amount, ticker: &str) -> String {
    amount.to_string().replace("MRMR", ticker)
}

pub(crate) fn query_value<'a>(target: &'a str, name: &str) -> Option<String> {
    let query = target.split_once('?')?.1;
    query.split('&').find_map(|pair| {
        let (k, v) = pair.split_once('=')?;
        (k == name).then(|| v.replace('+', " ").replace("%20", " ").trim().to_string())
    })
}

pub async fn run(chain: Arc<Chain>, o: Options) -> Result<(), String> {
    if chain.network() != Network::Test {
        return Err("the faucet only runs on a test network".into());
    }
    let listener = TcpListener::bind(o.listen).await.map_err(|e| format!("cannot listen on {}: {e}", o.listen))?;
    println!("{}", t!("Faucet at http://{} ({} per request).", "Grifo en http://{} ({} por pedido).", o.listen, show(o.amount, &o.ticker)));
    top_up(&chain, &o).await;
    let open_gates: OpenGates = Arc::new(Mutex::new(HashMap::new()));
    tokio::spawn(probe_gates(chain.clone(), open_gates.clone()));
    let o = Arc::new(o);
    let limits = Arc::new(Mutex::new(Limits::default()));
    loop {
        let (mut stream, peer) = http::accept(&listener).await;
        let (chain, o, limits, open_gates) = (chain.clone(), o.clone(), limits.clone(), open_gates.clone());
        tokio::spawn(async move {
            let Some(head) = http::read_head(&mut stream).await else { return };
            // Behind a reverse proxy, the last address is the one the proxy added; the ones before it come
            // from the client and can be anything.
            let ip = match (o.behind_proxy, head.field("x-forwarded-for")) {
                (true, Some(f)) => f.rsplit(',').next().and_then(|s| s.trim().parse().ok()).unwrap_or(peer.ip()),
                _ => peer.ip(),
            };
            let ip = per_connection(ip);
            let path = head.target.split('?').next().unwrap_or("");
            let answer = match (head.method.as_str(), path) {
                ("GET" | "HEAD", "/") => Answer::page(200, page(&o, None)),
                ("GET", "/claim") => claim(&chain, &o, &limits, &head.target, ip).await,
                ("GET" | "HEAD", "/relays.txt") => relays(&chain).await,
                ("GET" | "HEAD", "/gates.txt") => gates(&chain, &open_gates).await,
                _ => Answer::page(404, page(&o, Some(("There is nothing here.", false)))),
            };
            let answer = Answer { policy: Policy::Form, ..answer };
            let _ = http::write_answer(&mut stream, &answer, head.method == "HEAD").await;
        });
    }
}

/// Tops up the accounts of `--fund` to their amount.
async fn top_up(chain: &Chain, o: &Options) {
    for (account, want) in &o.fund {
        let shown = crate::account::show(*account, Network::Test);
        let have = match chain.balance_of(*account).await {
            Ok(b) => b,
            Err(e) => {
                eprintln!("{}", t!("Faucet: cannot read the balance of {shown}: {e}", "Grifo: no se puede leer el saldo de {shown}: {e}"));
                continue;
            }
        };
        if have >= want.0 {
            continue;
        }
        let to = Value::unnamed_variant("Id", [bytes(*account)]);
        match chain.call(Call("Balances", "transfer_keep_alive", vec![to, Value::u128(want.0 - have)])).await {
            Ok(_) => println!("{}", t!("Faucet: topped up {shown} to {}", "Grifo: recargada {shown} hasta {}", show(*want, &o.ticker))),
            Err(e) => eprintln!("{}", t!("Faucet: could not top up {shown}: {e}", "Grifo: no se pudo recargar {shown}: {e}")),
        }
    }
}

/// When each relay's gate was last seen open.
type OpenGates = Arc<Mutex<HashMap<mr_cell::NodeId, Instant>>>;
/// How often the gates are tried.
const PROBE_EVERY: Duration = Duration::from_secs(10 * 60);
/// How soon to try again while no gate is open.
const RETRY_EMPTY: Duration = Duration::from_secs(60);
/// A gate not seen open for this long leaves the list.
const GATE_FRESH: Duration = Duration::from_secs(35 * 60);
/// Gates tried at once.
const PROBES_AT_ONCE: usize = 4;

/// Tries the gate of every registered relay, over and over.
async fn probe_gates(chain: Arc<Chain>, open: OpenGates) {
    loop {
        if let Ok(relays) = chain.relays().await {
            let genesis = chain.genesis();
            let mut tries = tokio::task::JoinSet::new();
            let mut pending = relays.iter().map(|r| r.relay_id).collect::<Vec<_>>().into_iter();
            loop {
                while tries.len() < PROBES_AT_ONCE {
                    let Some(id) = pending.next() else { break };
                    let relays = relays.clone();
                    tries.spawn(async move { (id, crate::access::gate_opens(relays, id, genesis).await) });
                }
                let Some(done) = tries.join_next().await else { break };
                if let Ok((id, true)) = done {
                    open.lock().await.insert(id, Instant::now());
                }
            }
            let mut open = open.lock().await;
            open.retain(|_, seen| seen.elapsed() < GATE_FRESH);
            println!("{}", t!("Faucet: {} of {} relays have their gate open.", "Grifo: {} de {} relevos tienen la puerta abierta.", open.len(), relays.len()));
        }
        // With no gate open yet (a relay restarting with the faucet, a new round), try again soon.
        let wait = if open.lock().await.is_empty() { RETRY_EMPTY } else { PROBE_EVERY };
        tokio::time::sleep(wait).await;
    }
}

/// The signed list of open gates (B108).
async fn gates(chain: &Chain, open: &OpenGates) -> Answer {
    let text = |status, body: String| Answer { status, mime: "text/plain; charset=utf-8".into(), body: body.into_bytes(), policy: Policy::Own };
    let relays = match chain.relays().await {
        Ok(list) => list,
        Err(e) => return text(503, e),
    };
    let open = open.lock().await;
    let list: Vec<_> = relays.into_iter().filter(|r| open.get(&r.relay_id).is_some_and(|seen| seen.elapsed() < GATE_FRESH)).collect();
    drop(open);
    if list.is_empty() {
        return text(503, "no gate has been seen open yet; try again in a few minutes\n".into());
    }
    text(200, crate::gates::write(chain.genesis(), crate::gates::now(), &list, chain.signer()))
}

/// The directory lines of the registered relays, as `murimaru` reads them (`relay ...`, one per line).
async fn relays(chain: &Chain) -> Answer {
    match chain.relays().await {
        Ok(list) => {
            let mut body = String::new();
            for r in list {
                body.push_str(&r.to_line());
                body.push('\n');
            }
            Answer { status: 200, mime: "text/plain; charset=utf-8".into(), body: body.into_bytes(), policy: Policy::Own }
        }
        Err(e) => Answer { status: 503, mime: "text/plain; charset=utf-8".into(), body: e.into_bytes(), policy: Policy::Own },
    }
}

async fn claim(chain: &Chain, o: &Options, limits: &Mutex<Limits>, target: &str, ip: IpAddr) -> Answer {
    let bad = |status, text: &str| Answer::page(status, page(o, Some((text, false))));
    let Some(text) = query_value(target, "address") else { return bad(400, "Type an address.") };
    let address = match crate::account::parse(&text, Network::Test) {
        Ok(a) => a,
        Err(_) => return bad(400, "That is not a test address (tT…)."),
    };
    if let Err(why) = limits.lock().await.take(address, ip, o.per_ip, Instant::now()) {
        return bad(429, why);
    }
    let to = Value::unnamed_variant("Id", [bytes(address)]);
    match chain.call(Call("Balances", "transfer_keep_alive", vec![to, Value::u128(o.amount.0)])).await {
        Ok(_) => {
            println!("{}", t!("Faucet: {} to {}", "Grifo: {} a {}", show(o.amount, &o.ticker), crate::account::show(address, Network::Test)));
            let done = format!("Sent {}. It will show up in a few seconds.", show(o.amount, &o.ticker));
            Answer::page(200, page(o, Some((&done, true))))
        }
        Err(e) => {
            limits.lock().await.give_back(&address, ip);
            eprintln!("{}", t!("Faucet: transfer failed: {e}", "Grifo: falló la transferencia: {e}"));
            bad(503, "The faucet could not send right now. Try again in a minute.")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv6_counts_by_its_64() {
        let a: IpAddr = "2001:db8:1:2:aaaa::1".parse().unwrap();
        let b: IpAddr = "2001:db8:1:2:bbbb::9".parse().unwrap();
        let c: IpAddr = "2001:db8:1:3::1".parse().unwrap();
        assert_eq!(per_connection(a), per_connection(b));
        assert_ne!(per_connection(a), per_connection(c));
        let mapped: IpAddr = "::ffff:203.0.113.7".parse().unwrap();
        assert_eq!(per_connection(mapped), "203.0.113.7".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn old_entries_are_dropped() {
        let mut l = Limits::default();
        let start = Instant::now();
        let ip: IpAddr = "203.0.113.7".parse().unwrap();
        l.take([1; 32], ip, 3, start).unwrap();
        l.take([2; 32], ip, 3, start + DAY + Duration::from_secs(1)).unwrap();
        assert_eq!(l.by_address.len(), 1);
        assert_eq!(l.by_ip[&ip].len(), 1);
    }

    #[test]
    fn an_address_once_a_day_and_an_ip_a_few_times() {
        let mut l = Limits::default();
        let t0 = Instant::now();
        let ip: IpAddr = "10.0.0.1".parse().unwrap();
        assert!(l.take([1; 32], ip, 2, t0).is_ok());
        assert!(l.take([1; 32], ip, 2, t0).is_err(), "same address the same day");
        assert!(l.take([2; 32], ip, 2, t0).is_ok());
        assert!(l.take([3; 32], ip, 2, t0).is_err(), "third address from the same IP");
        assert!(l.take([3; 32], "10.0.0.2".parse().unwrap(), 2, t0).is_ok());
        let later = t0 + DAY + Duration::from_secs(1);
        assert!(l.take([1; 32], ip, 2, later).is_ok(), "a day later");
    }

    #[test]
    fn a_failed_transfer_does_not_count() {
        let mut l = Limits::default();
        let t0 = Instant::now();
        let ip: IpAddr = "10.0.0.1".parse().unwrap();
        l.take([1; 32], ip, 1, t0).unwrap();
        l.give_back(&[1; 32], ip);
        assert!(l.take([1; 32], ip, 1, t0).is_ok());
    }

    #[test]
    fn the_address_comes_from_the_query_and_the_page_escapes_it() {
        assert_eq!(query_value("/claim?address=tTabc&x=1", "address").as_deref(), Some("tTabc"));
        assert_eq!(query_value("/claim", "address"), None);
        let o = Options {
            listen: "127.0.0.1:0".parse().unwrap(),
            amount: Amount(20 * mr_chain::params::UNIT),
            per_ip: 3,
            ticker: "tMRMR1".into(),
            behind_proxy: false,
            fund: Vec::new(),
        };
        let html = page(&o, Some(("<script>", false)));
        assert!(html.contains("&lt;script&gt;") && !html.contains("<script>"));
        assert!(html.contains("Send me 20 tMRMR1"));
    }
}
