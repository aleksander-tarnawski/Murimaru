//! Block explorer: `murimaru explorer` serves pages with what a node knows, for anyone to read. Blocks and
//! their transactions, accounts in Murimaru's own address format, relays with what the committee measured,
//! names and the state of the network. It only reads: nothing is signed or sent from here.
//!
//! Everything it shows is public chain data, so it can be published behind an ordinary HTTPS proxy (DECISIONS
//! B107). English by default, Spanish with `?lang=es`.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use mr_account::Network;
use mr_node::to_hex;
use scale_decode::DecodeAsType;
use subxt::dynamic::Value;
use subxt::ext::scale_value::{Composite, Primitive, ValueDef};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;

use crate::chain::{At, Chain};
use crate::http::{self, escape, Answer, Policy};
use crate::money::Money;
use crate::panel::Lang;

/// Blocks on the first page.
const LATEST: u64 = 20;
/// Block summaries kept in memory.
const CACHE: usize = 2_000;
/// Most entries read from a storage map for one page.
const MAP_LIMIT: usize = 5_000;

/// What `murimaru explorer` needs.
pub struct Options {
    /// Where it listens.
    pub listen: SocketAddr,
    /// Language when the address does not ask for one.
    pub lang: Lang,
}

/// What the list of blocks shows of each one.
#[derive(Clone)]
struct Summary {
    hash: [u8; 32],
    time: Option<u64>,
    signed: usize,
}

struct Explorer {
    chain: Arc<Chain>,
    lang: Lang,
    name: String,
    round_ends: Option<u64>,
    cache: Mutex<HashMap<[u8; 32], Summary>>,
}

#[derive(DecodeAsType)]
pub(crate) struct AccountInfo {
    pub(crate) nonce: u32,
    pub(crate) data: AccountData,
}

#[derive(DecodeAsType)]
pub(crate) struct AccountData {
    pub(crate) free: u128,
    pub(crate) reserved: u128,
}

#[derive(DecodeAsType)]
struct StoredRelay {
    owner: [u8; 32],
    bond: u128,
    jailed_until: u64,
}

#[derive(DecodeAsType)]
pub(crate) struct StoredName {
    pub(crate) owner: [u8; 32],
    pub(crate) primary: Ext,
    pub(crate) twin_claimed: bool,
    pub(crate) muri: Option<Vec<u8>>,
    pub(crate) maru: Option<Vec<u8>>,
    pub(crate) expires: u64,
}

#[derive(DecodeAsType, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Ext {
    Muri,
    Maru,
}

/// Starts the explorer and serves until the program is stopped.
pub async fn run(chain: Arc<Chain>, o: Options) -> Result<(), String> {
    let listener = TcpListener::bind(o.listen)
        .await
        .map_err(|e| t!("cannot listen on {}: {e}", "no se puede escuchar en {}: {e}", o.listen))?;
    let name = chain.methods().system_chain().await.unwrap_or_default();
    let round_ends = chain
        .methods()
        .system_properties()
        .await
        .ok()
        .and_then(|p| p.get("roundEndsMs").and_then(|v| v.as_u64()));
    println!("{}", t!("Explorer at http://{}", "Explorador en http://{}", o.listen));
    let ex = Arc::new(Explorer { chain, lang: o.lang, name, round_ends, cache: Mutex::new(HashMap::new()) });
    loop {
        let (stream, _) = http::accept(&listener).await;
        let ex = ex.clone();
        tokio::spawn(async move {
            let _ = tokio::time::timeout(Duration::from_secs(60), ex.one(stream)).await;
        });
    }
}

impl Explorer {
    async fn one(&self, mut stream: TcpStream) {
        let Some(head) = http::read_head(&mut stream).await else { return };
        let (path, query) = head.target.split_once('?').unwrap_or((head.target.as_str(), ""));
        let lang = query
            .split('&')
            .filter_map(|p| p.strip_prefix("lang="))
            .find_map(Lang::parse)
            .unwrap_or(self.lang);
        let (status, body) = if head.method != "GET" && head.method != "HEAD" {
            (405, self.short(lang, lang.of("Here you only look.", "Acá solo se mira.")))
        } else {
            let done = match path.trim_end_matches('/') {
                "" => self.home(lang).await,
                "/relays" => self.relays(lang).await,
                "/names" => self.names(lang, None).await,
                "/search" => {
                    let q = crate::faucet::query_value(&head.target, "q").unwrap_or_default();
                    self.search(lang, q.trim()).await
                }
                p if p.starts_with("/block/") => self.block(lang, &p["/block/".len()..]).await,
                p if p.starts_with("/account/") => self.account(lang, &p["/account/".len()..]).await,
                _ => Ok((404, self.short(lang, lang.of("There is nothing at that address.", "No hay nada en esa dirección.")))),
            };
            match done {
                Ok(page) => page,
                Err(e) => (
                    503,
                    self.page(
                        lang,
                        lang.of("Error", "Error"),
                        &format!(
                            "<p class=\"lead\">{}</p><p>{}</p>",
                            lang.of("The node could not answer that.", "El nodo no pudo contestar eso."),
                            escape(&e)
                        ),
                    ),
                ),
            }
        };
        let answer = Answer { status, mime: "text/html; charset=utf-8".into(), body: body.into_bytes(), policy: Policy::Form };
        let _ = http::write_answer(&mut stream, &answer, head.method == "HEAD").await;
    }

    fn network(&self) -> Network {
        self.chain.network()
    }

    /// Whole page, with the menu and the search box.
    fn page(&self, lang: Lang, title: &str, body: &str) -> String {
        let q = lang_query(lang);
        let other = match lang {
            Lang::En => "<a class=\"say\" href=\"?lang=es\">Español</a>",
            Lang::Es => "<a class=\"say\" href=\"?lang=en\">English</a>",
        };
        format!(
            "<!doctype html><html lang=\"{}\"><head><meta charset=\"utf-8\"><title>{} · {}</title>\
             <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
             <style>{}{EXTRA}</style></head><body><h1><b>murimaru</b> {}</h1>\
             <div class=\"wrap\"><nav><a href=\"/{q}\">{}</a><a href=\"/relays{q}\">{}</a>\
             <a href=\"/names{q}\">{}</a>\
             <form action=\"/search\" method=\"get\"><input name=\"q\" placeholder=\"{}\" aria-label=\"{}\">\
             {}</form>{other}</nav><main>{body}</main></div></body></html>",
            lang.of("en", "es"),
            escape(title),
            escape(&self.name),
            crate::panel::STYLE,
            lang.of("explorer", "explorador"),
            lang.of("Blocks", "Bloques"),
            lang.of("Relays", "Relevos"),
            lang.of("Names", "Nombres"),
            lang.of("block, account, name", "bloque, cuenta, nombre"),
            lang.of("Search", "Buscar"),
            if lang == Lang::Es { "<input type=\"hidden\" name=\"lang\" value=\"es\">" } else { "" },
        )
    }

    fn short(&self, lang: Lang, what: &str) -> String {
        self.page(lang, what, &format!("<p class=\"lead\">{}</p>", escape(what)))
    }

    /// A block's summary, from memory if it was read before.
    async fn summary(&self, at: &At) -> Result<Summary, String> {
        let hash = at.block_hash().0;
        if let Some(s) = self.cache.lock().await.get(&hash) {
            return Ok(s.clone());
        }
        let extrinsics = at.extrinsics().fetch().await.map_err(|e| e.to_string())?;
        let mut s = Summary { hash, time: None, signed: 0 };
        for ext in extrinsics.iter() {
            let Ok(ext) = ext else { continue };
            if ext.is_signed() {
                s.signed += 1;
            }
            if (ext.pallet_name(), ext.call_name()) == ("Timestamp", "set") {
                s.time = compact_u64(ext.call_data_field_bytes());
            }
        }
        let mut cache = self.cache.lock().await;
        if cache.len() >= CACHE {
            cache.clear();
        }
        cache.insert(hash, s.clone());
        Ok(s)
    }

    async fn home(&self, lang: Lang) -> Result<(u16, String), String> {
        let chain = &self.chain;
        let best = chain.block().await?;
        let finalized = chain.finalized().await?;
        let epoch = chain.epoch().await?;
        let (session, producing, _) = chain.producers().await?;
        let relays = chain.relays().await?.len();
        let supply: Option<u128> = chain.read("Balances", "TotalIssuance", vec![]).await?;
        let hidden = chain.hidden().await?;
        let q = lang_query(lang);

        let mut body = String::new();
        body.push_str(&format!("<h2>{}</h2><dl>", escape(&self.name)));
        body.push_str(&row(lang.of("Latest block", "Último bloque"), &format!("<a href=\"/block/{best}{q}\">{best}</a>")));
        body.push_str(&row(lang.of("Final up to", "Firme hasta"), &format!("<a href=\"/block/{finalized}{q}\">{finalized}</a>")));
        body.push_str(&row(lang.of("Epoch", "Época"), &format!("{epoch} · {} {session}", lang.of("session", "sesión"))));
        if let Some(end) = self.round_ends {
            body.push_str(&row(lang.of("This round ends", "Esta ronda termina"), &format!("{} UTC", utc(end))));
        }
        let bootstrap = producing.iter().filter(|(relay, _)| relay.is_none()).count();
        let committee = if bootstrap == producing.len() {
            lang.of("the bootstrap authority, until there are enough relays", "la autoridad de arranque, hasta que haya relevos suficientes").to_string()
        } else {
            format!("{} {}", producing.len() - bootstrap, lang.of("relays", "relevos"))
        };
        body.push_str(&row(lang.of("Producing blocks", "Producen bloques"), &escape(&committee)));
        body.push_str(&row(lang.of("Registered relays", "Relevos registrados"), &format!("<a href=\"/relays{q}\">{relays}</a>")));
        if let Some(s) = supply {
            body.push_str(&row(lang.of("Coins in existence", "Monedas existentes"), &Money(s).to_string()));
        }
        body.push_str(&row(lang.of("In Himemaru (private)", "En Himemaru (privado)"), &Money(hidden).to_string()));
        body.push_str("</dl>");

        body.push_str(&format!(
            "<h2>{}</h2><table><tr><th class=\"num\">{}</th><th>{}</th><th class=\"num\">{}</th><th>{}</th></tr>",
            lang.of("Latest blocks", "Últimos bloques"),
            lang.of("Block", "Bloque"),
            lang.of("Time (UTC)", "Hora (UTC)"),
            lang.of("Transactions", "Transacciones"),
            lang.of("Hash", "Hash"),
        ));
        for n in (best.saturating_sub(LATEST - 1)..=best).rev() {
            let Some(at) = chain.at_number(n).await? else { continue };
            let s = self.summary(&at).await?;
            let mark = if n <= finalized { "" } else { " class=\"wait\"" };
            body.push_str(&format!(
                "<tr{mark}><td class=\"num\"><a href=\"/block/{n}{q}\">{n}</a></td><td>{}</td><td class=\"num\">{}</td><td><code>{}</code></td></tr>",
                s.time.map(|t| utc(t)).unwrap_or_default(),
                s.signed,
                short_hex(&s.hash),
            ));
        }
        body.push_str(&format!(
            "</table><footer>{}</footer>",
            lang.of(
                "Blocks in grey are not final yet. Transactions counts those signed by an account; every block also carries the time and, sometimes, votes and proofs of the committee.",
                "Los bloques en gris todavía no son firmes. Transacciones cuenta las firmadas por una cuenta; cada bloque lleva además la hora y, a veces, votos y pruebas del comité."
            )
        ));
        Ok((200, self.page(lang, lang.of("Blocks", "Bloques"), &body)))
    }

    async fn block(&self, lang: Lang, which: &str) -> Result<(u16, String), String> {
        let chain = &self.chain;
        let at = if let Some(hex) = which.strip_prefix("0x") {
            match unhex32(hex) {
                Some(h) => chain.at_hash(h).await.ok(),
                None => None,
            }
        } else {
            match which.parse::<u64>() {
                Ok(n) => chain.at_number(n).await?,
                Err(_) => None,
            }
        };
        let Some(at) = at else {
            return Ok((404, self.short(lang, lang.of("There is no such block.", "No existe ese bloque."))));
        };
        let q = lang_query(lang);
        let number = at.block_number();
        let finalized = chain.finalized().await?;
        let header = at.block_header().await.map_err(|e| e.to_string())?;
        let extrinsics = at.extrinsics().fetch().await.map_err(|e| e.to_string())?;
        let events = at.events().fetch().await.map_err(|e| e.to_string())?;

        // Events by transaction, and those of the block itself.
        let mut by_ext: HashMap<u32, Vec<String>> = HashMap::new();
        let mut own = Vec::new();
        let mut failed = HashMap::new();
        for ev in events.iter() {
            let ev = ev.map_err(|e| e.to_string())?;
            let (pallet, name) = (ev.pallet_name().to_string(), ev.event_name().to_string());
            let fields = ev
                .decode_fields_unchecked_as::<Composite<()>>()
                .map(|c| show_composite(&c, self.network(), lang))
                .unwrap_or_default();
            let line = format!("<li><b>{}.{}</b> {fields}</li>", escape(&pallet), escape(&name));
            match ev.phase() {
                subxt::events::Phase::ApplyExtrinsic(i) => {
                    if (pallet.as_str(), name.as_str()) == ("System", "ExtrinsicFailed") {
                        failed.insert(i, true);
                    }
                    if pallet != "System" || name != "ExtrinsicSuccess" {
                        by_ext.entry(i).or_default().push(line);
                    }
                }
                _ => own.push(line),
            }
        }

        let mut time = None;
        for ext in extrinsics.iter() {
            let Ok(ext) = ext else { continue };
            if (ext.pallet_name(), ext.call_name()) == ("Timestamp", "set") {
                time = compact_u64(ext.call_data_field_bytes());
            }
        }
        let mut body = format!("<h2>{} {number}</h2><dl>", lang.of("Block", "Bloque"));
        body.push_str(&row(lang.of("Hash", "Hash"), &format!("<code>0x{}</code>", to_hex(&at.block_hash().0))));
        if number > 0 {
            body.push_str(&row(
                lang.of("Previous", "Anterior"),
                &format!("<a href=\"/block/{}{q}\">{}</a>", number - 1, number - 1),
            ));
        }
        body.push_str(&row(
            lang.of("Next", "Siguiente"),
            &format!("<a href=\"/block/{}{q}\">{}</a>", number + 1, number + 1),
        ));
        if let Some(t) = time {
            body.push_str(&row(lang.of("Time", "Hora"), &format!("{} UTC", utc(t))));
        }
        body.push_str(&row(
            lang.of("Final", "Firme"),
            if number <= finalized { lang.of("yes", "sí") } else { lang.of("not yet", "todavía no") },
        ));
        body.push_str(&row(lang.of("State root", "Raíz del estado"), &format!("<code>0x{}</code>", to_hex(&header.state_root.0))));
        body.push_str(&row(lang.of("Transactions", "Transacciones"), &extrinsics.len().to_string()));
        body.push_str("</dl>");

        for ext in extrinsics.iter() {
            let ext = ext.map_err(|e| e.to_string())?;
            let i = ext.index() as u32;
            body.push_str(&format!(
                "<h2>#{i} {}.{}</h2><dl>",
                escape(ext.pallet_name()),
                escape(ext.call_name())
            ));
            let signer = ext
                .address_bytes()
                .and_then(|a| if a.len() == 33 && a[0] == 0 { a[1..].try_into().ok() } else { None });
            let who = match signer {
                Some(account) => account_link(account, self.network(), lang),
                None => lang.of("no account (inherent, vote, proof or purse)", "ninguna cuenta (inherente, voto, prueba o bolsa)").to_string(),
            };
            body.push_str(&row(lang.of("Signed by", "Firmada por"), &who));
            body.push_str(&row(
                lang.of("Result", "Resultado"),
                if failed.contains_key(&i) {
                    "<span class=\"off\">failed</span>"
                } else {
                    "<span class=\"on\">ok</span>"
                },
            ));
            body.push_str(&row(lang.of("Size", "Tamaño"), &format!("{} B", ext.bytes().len())));
            if let Ok(fields) = ext.decode_call_data_fields_unchecked_as::<Composite<()>>() {
                if !composite_is_empty(&fields) {
                    body.push_str(&row(lang.of("Fields", "Campos"), &show_composite(&fields, self.network(), lang)));
                }
            }
            if let Some(lines) = by_ext.get(&i) {
                body.push_str(&row(lang.of("Events", "Eventos"), &format!("<ul class=\"ev\">{}</ul>", lines.join(""))));
            }
            body.push_str("</dl>");
        }
        if !own.is_empty() {
            body.push_str(&format!(
                "<h2>{}</h2><ul class=\"ev\">{}</ul>",
                lang.of("Events of the block", "Eventos del bloque"),
                own.join("")
            ));
        }
        Ok((200, self.page(lang, &format!("{} {number}", lang.of("Block", "Bloque")), &body)))
    }

    async fn account(&self, lang: Lang, text: &str) -> Result<(u16, String), String> {
        let Ok(account) = crate::account::parse(text.trim(), self.network()) else {
            return Ok((404, self.short(lang, lang.of("That is not an account address.", "Esa no es una dirección de cuenta."))));
        };
        let chain = &self.chain;
        let q = lang_query(lang);
        let info: Option<AccountInfo> = chain.read("System", "Account", vec![crate::chain::bytes(account)]).await?;
        let mut body = format!("<h2>{}</h2><dl>", lang.of("Account", "Cuenta"));
        body.push_str(&row(lang.of("Address", "Dirección"), &format!("<code>{}</code>", crate::account::show(account, self.network()))));
        match &info {
            Some(i) => {
                body.push_str(&row(lang.of("Balance", "Saldo"), &Money(i.data.free).to_string()));
                if i.data.reserved > 0 {
                    body.push_str(&row(lang.of("Held (deposits)", "Retenido (depósitos)"), &Money(i.data.reserved).to_string()));
                }
                body.push_str(&row(lang.of("Transactions sent", "Transacciones enviadas"), &i.nonce.to_string()));
            }
            None => body.push_str(&row(lang.of("Balance", "Saldo"), &Money(0).to_string())),
        }
        body.push_str("</dl>");

        let relays: Vec<([u8; 32], StoredRelay)> = chain.read_map("Relays", "Relays", MAP_LIMIT).await?;
        let mine: Vec<_> = relays.iter().filter(|(_, r)| r.owner == account).collect();
        if !mine.is_empty() {
            body.push_str(&format!(
                "<h2>{}</h2><table><tr><th>{}</th><th class=\"num\">{}</th></tr>",
                lang.of("Relays", "Relevos"),
                lang.of("Relay", "Relevo"),
                lang.of("Bond", "Fianza")
            ));
            for (id, r) in mine {
                body.push_str(&format!(
                    "<tr><td><code>{}</code></td><td class=\"num\">{}</td></tr>",
                    short_hex(id),
                    Money(r.bond)
                ));
            }
            body.push_str("</table>");
        }
        let names: Vec<(Vec<u8>, StoredName)> = chain.read_map("Names", "Names", MAP_LIMIT).await?;
        let owned: Vec<_> = names.iter().filter(|(_, n)| n.owner == account).collect();
        if !owned.is_empty() {
            body.push_str(&format!("<h2>{}</h2><ul>", lang.of("Names", "Nombres")));
            for (label, n) in owned {
                let label = String::from_utf8_lossy(label);
                body.push_str(&format!(
                    "<li><a href=\"/search?q={}{}\">{}</a></li>",
                    escape(&label),
                    if lang == Lang::Es { "&amp;lang=es" } else { "" },
                    escape(&full_name(&label, n))
                ));
            }
            body.push_str("</ul>");
        }
        body.push_str(&format!(
            "<footer>{} <a href=\"/{q}\">{}</a></footer>",
            lang.of(
                "Payments made from Himemaru do not show here: they say neither who pays nor how much.",
                "Los pagos hechos desde Himemaru no aparecen acá: no dicen quién paga ni cuánto."
            ),
            lang.of("Back to the blocks", "Volver a los bloques")
        ));
        Ok((200, self.page(lang, lang.of("Account", "Cuenta"), &body)))
    }

    async fn relays(&self, lang: Lang) -> Result<(u16, String), String> {
        let chain = &self.chain;
        let epoch = chain.epoch().await?;
        let contacts: HashMap<[u8; 32], String> =
            chain.relays().await?.into_iter().map(|r| (r.relay_id, r.addr.to_string())).collect();
        let measures: HashMap<[u8; 32], crate::chain::Measure> = chain.measures().await?.into_iter().collect();
        let (_, producing, _) = chain.producers().await?;
        let producers: Vec<[u8; 32]> = producing.iter().filter_map(|(r, _)| *r).collect();
        let mut records: Vec<([u8; 32], StoredRelay)> = chain.read_map("Relays", "Relays", MAP_LIMIT).await?;
        records.sort_by(|a, b| b.1.bond.cmp(&a.1.bond).then(a.0.cmp(&b.0)));

        let mut body = format!(
            "<h2>{} ({})</h2><table><tr><th>{}</th><th>{}</th><th class=\"num\">{}</th><th class=\"num\">KiB/s</th>\
             <th class=\"num\">{}</th><th>{}</th></tr>",
            lang.of("Relays", "Relevos"),
            records.len(),
            lang.of("Relay", "Relevo"),
            lang.of("Holder", "Titular"),
            lang.of("Bond", "Fianza"),
            lang.of("Available", "Disponible"),
            lang.of("State", "Estado"),
        );
        for (id, r) in &records {
            let m = measures.get(id);
            let state = if r.jailed_until > epoch {
                format!("<span class=\"off\">{}</span>", lang.of("suspended", "suspendido"))
            } else if producers.contains(id) {
                format!("<span class=\"on\">{}</span>", lang.of("committee", "comité"))
            } else if contacts.contains_key(id) {
                lang.of("active", "activo").to_string()
            } else {
                format!("<span class=\"wait\">{}</span>", lang.of("no contact", "sin contacto"))
            };
            body.push_str(&format!(
                "<tr><td><code title=\"{}\">{}</code></td><td>{}</td><td class=\"num\">{}</td><td class=\"num\">{}</td>\
                 <td class=\"num\">{}</td><td>{state}</td></tr>",
                escape(contacts.get(id).map(String::as_str).unwrap_or("")),
                short_hex(id),
                account_link(r.owner, self.network(), lang),
                Money(r.bond),
                m.map(|m| m.kib_per_sec.to_string()).unwrap_or_else(|| "–".into()),
                m.map(|m| format!("{:.1} %", f64::from(m.uptime) / 10_000.0)).unwrap_or_else(|| "–".into()),
            ));
        }
        body.push_str(&format!(
            "</table><footer>{}</footer>",
            lang.of(
                "Speed and availability are what the committee measured in the latest epoch. The committee produces the blocks and votes on finality.",
                "La velocidad y la disponibilidad son lo que midió el comité en la última época. El comité produce los bloques y vota la finalidad."
            )
        ));
        Ok((200, self.page(lang, lang.of("Relays", "Relevos"), &body)))
    }

    async fn names(&self, lang: Lang, only: Option<&str>) -> Result<(u16, String), String> {
        let chain = &self.chain;
        let best = chain.block().await?;
        let mut names: Vec<(Vec<u8>, StoredName)> = chain.read_map("Names", "Names", MAP_LIMIT).await?;
        if let Some(label) = only {
            names.retain(|(l, _)| l.as_slice() == label.as_bytes());
            if names.is_empty() {
                return Ok((404, self.short(lang, lang.of("Nobody has registered that name.", "Nadie registró ese nombre."))));
            }
        }
        names.sort_by(|a, b| a.0.cmp(&b.0));
        let mut body = format!(
            "<h2>{} ({})</h2><table><tr><th>{}</th><th>{}</th><th>{}</th><th class=\"num\">{}</th></tr>",
            lang.of("Names", "Nombres"),
            names.len(),
            lang.of("Name", "Nombre"),
            lang.of("Points to", "Apunta a"),
            lang.of("Holder", "Titular"),
            lang.of("Valid until block", "Vale hasta el bloque"),
        );
        for (label, n) in &names {
            let label = String::from_utf8_lossy(label);
            let target = match n.primary {
                Ext::Muri => n.muri.as_ref(),
                Ext::Maru => n.maru.as_ref(),
            }
            .and_then(|b| <[u8; 35]>::try_from(b.as_slice()).ok())
            .and_then(|b| mr_addr::Address::from_bytes(b).ok())
            .map(|a| format!("<code class=\"wide\">{a}.{}32</code>", ext_name(n.primary)))
            .unwrap_or_else(|| lang.of("nothing yet", "nada todavía").to_string());
            let expired = if n.expires <= best { " class=\"wait\"" } else { "" };
            body.push_str(&format!(
                "<tr{expired}><td>{}</td><td class=\"wide\">{target}</td><td>{}</td><td class=\"num\">{}</td></tr>",
                escape(&full_name(&label, n)),
                account_link(n.owner, self.network(), lang),
                n.expires
            ));
        }
        body.push_str(&format!(
            "</table><footer>{}</footer>",
            lang.of(
                "A .muri name reserves the same .maru for its holder, and the other way round. Expired names are in grey.",
                "Un nombre .muri reserva el mismo .maru para su titular, y al revés. Los vencidos están en gris."
            )
        ));
        Ok((200, self.page(lang, lang.of("Names", "Nombres"), &body)))
    }

    async fn search(&self, lang: Lang, q: &str) -> Result<(u16, String), String> {
        if q.is_empty() {
            return self.home(lang).await;
        }
        if q.chars().all(|c| c.is_ascii_digit()) || (q.starts_with("0x") && q.len() == 66) {
            return self.block(lang, q).await;
        }
        if crate::account::parse(q, self.network()).is_ok() {
            return self.account(lang, q).await;
        }
        let label = q.trim_end_matches(".muri").trim_end_matches(".maru").to_ascii_lowercase();
        self.names(lang, Some(&label)).await
    }
}

/// Extra styles of the explorer, on top of the panel's.
const EXTRA: &str = "\
nav form{margin-top:8px}\
nav input{width:100%;background:#151b20;border:1px solid var(--line);color:var(--fg);padding:5px 7px;font:inherit}\
ul.ev{margin:0;padding-left:18px}\
code.wide{white-space:normal;overflow-wrap:anywhere}\
.wrap{max-width:1100px}";

fn lang_query(lang: Lang) -> &'static str {
    lang.of("", "?lang=es")
}

fn row(name: &str, value: &str) -> String {
    format!("<dt>{}</dt><dd>{}</dd>", escape(name), value)
}

fn ext_name(e: Ext) -> &'static str {
    match e {
        Ext::Muri => "muri",
        Ext::Maru => "maru",
    }
}

/// "name.muri", and "+ .maru" when the holder also claimed the twin.
pub(crate) fn full_name(label: &str, n: &StoredName) -> String {
    let main = ext_name(n.primary);
    if n.twin_claimed {
        let twin = ext_name(if n.primary == Ext::Muri { Ext::Maru } else { Ext::Muri });
        format!("{label}.{main} + .{twin}")
    } else {
        format!("{label}.{main}")
    }
}

fn account_link(account: [u8; 32], network: Network, lang: Lang) -> String {
    let shown = crate::account::show(account, network);
    format!(
        "<a href=\"/account/{shown}{}\"><code>{}…{}</code></a>",
        lang_query(lang),
        &shown[..8.min(shown.len())],
        &shown[shown.len().saturating_sub(6)..]
    )
}

fn short_hex(b: &[u8]) -> String {
    let h = to_hex(b);
    if h.len() <= 16 {
        h
    } else {
        format!("{}…{}", &h[..10], &h[h.len() - 6..])
    }
}

fn unhex32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 || !s.is_ascii() {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

/// A SCALE compact integer at the start of `b` (the timestamp of a block).
fn compact_u64(b: &[u8]) -> Option<u64> {
    let first = *b.first()?;
    match first & 3 {
        0 => Some(u64::from(first >> 2)),
        1 => Some(u64::from(u16::from_le_bytes(b.get(..2)?.try_into().ok()?) >> 2)),
        2 => Some(u64::from(u32::from_le_bytes(b.get(..4)?.try_into().ok()?) >> 2)),
        _ => {
            let n = usize::from(first >> 2) + 4;
            if n > 8 {
                return None;
            }
            let mut v = [0u8; 8];
            v[..n].copy_from_slice(b.get(1..1 + n)?);
            Some(u64::from_le_bytes(v))
        }
    }
}

/// Milliseconds since 1970 as "2027-01-01 00:00:00", in UTC.
fn utc(ms: u64) -> String {
    let secs = ms / 1000;
    let (days, rest) = (secs / 86_400, secs % 86_400);
    // Days to a date, in the proleptic Gregorian calendar (Howard Hinnant's algorithm).
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02}", rest / 3600, rest % 3600 / 60, rest % 60)
}

fn composite_is_empty(c: &Composite<()>) -> bool {
    match c {
        Composite::Named(v) => v.is_empty(),
        Composite::Unnamed(v) => v.is_empty(),
    }
}

/// Fields of a call or an event, compact and readable.
fn show_composite(c: &Composite<()>, net: Network, lang: Lang) -> String {
    match c {
        Composite::Named(fields) => fields
            .iter()
            .map(|(name, v)| format!("<span class=\"wait\">{}</span> {}", escape(name), show_field(name, v, net, lang, 0)))
            .collect::<Vec<_>>()
            .join(", "),
        Composite::Unnamed(values) => {
            values.iter().map(|v| show_value(v, net, lang, 0)).collect::<Vec<_>>().join(", ")
        }
    }
}

fn as_bytes(values: &[Value]) -> Option<Vec<u8>> {
    values
        .iter()
        .map(|v| match &v.value {
            ValueDef::Primitive(Primitive::U128(n)) if *n <= 255 => Some(*n as u8),
            _ => None,
        })
        .collect()
}

fn show_value(v: &Value, net: Network, lang: Lang, depth: usize) -> String {
    if depth > 6 {
        return "…".into();
    }
    match &v.value {
        ValueDef::Primitive(p) => match p {
            Primitive::Bool(b) => b.to_string(),
            Primitive::Char(c) => escape(&c.to_string()),
            Primitive::String(s) => escape(&s.chars().take(80).collect::<String>()),
            Primitive::U128(n) => n.to_string(),
            Primitive::I128(n) => n.to_string(),
            other => escape(&format!("{other:?}")),
        },
        ValueDef::Composite(c) => {
            let values: Vec<&Value> = match c {
                Composite::Named(f) => f.iter().map(|(_, v)| v).collect(),
                Composite::Unnamed(v) => v.iter().collect(),
            };
            if let Composite::Unnamed(raw) = c {
                // A newtype such as AccountId32 or H256: show what it wraps.
                if raw.len() == 1 && matches!(raw[0].value, ValueDef::Composite(_)) {
                    return show_value(&raw[0], net, lang, depth + 1);
                }
                if !raw.is_empty() {
                    if let Some(b) = as_bytes(raw) {
                        return show_bytes(&b);
                    }
                }
            }
            if values.len() > 12 {
                return format!("[{} {}]", values.len(), lang.of("items", "elementos"));
            }
            match c {
                Composite::Named(f) => format!(
                    "{{{}}}",
                    f.iter()
                        .map(|(n, v)| format!("{}: {}", escape(n), show_field(n, v, net, lang, depth + 1)))
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
                Composite::Unnamed(v) => {
                    format!("[{}]", v.iter().map(|v| show_value(v, net, lang, depth + 1)).collect::<Vec<_>>().join(", "))
                }
            }
        }
        ValueDef::Variant(var) => {
            // An account given as MultiAddress::Id: link to it.
            if var.name == "Id" {
                if let Composite::Unnamed(inner) = &var.values {
                    if let Some(ValueDef::Composite(Composite::Unnamed(raw))) = inner.first().map(|v| &v.value) {
                        if let Some(b) = as_bytes(raw) {
                            if let Ok(account) = <[u8; 32]>::try_from(b.as_slice()) {
                                return account_link(account, net, lang);
                            }
                        }
                    }
                }
            }
            if composite_is_empty(&var.values) {
                escape(&var.name)
            } else {
                let inner = match &var.values {
                    Composite::Named(f) => f
                        .iter()
                        .map(|(n, v)| format!("{}: {}", escape(n), show_field(n, v, net, lang, depth + 1)))
                        .collect::<Vec<_>>()
                        .join(", "),
                    Composite::Unnamed(v) => v.iter().map(|v| show_value(v, net, lang, depth + 1)).collect::<Vec<_>>().join(", "),
                };
                format!("{}({inner})", escape(&var.name))
            }
        }
        ValueDef::BitSequence(_) => "bits".into(),
    }
}

/// Fields whose name says what they hold.
const ACCOUNT_FIELDS: &[&str] = &["who", "account", "from", "to", "owner", "dest", "signer", "payee", "sender"];
const MONEY_FIELDS: &[&str] =
    &["amount", "value", "free_balance", "actual_fee", "tip", "bond", "fee", "price", "reward", "deposit"];

/// A named field: an account as its address, money with its ticker, a block hash as a link.
fn show_field(name: &str, v: &Value, net: Network, lang: Lang, depth: usize) -> String {
    if MONEY_FIELDS.contains(&name) {
        if let ValueDef::Primitive(Primitive::U128(n)) = &v.value {
            return Money(*n).to_string();
        }
    }
    if let Some(b) = bytes32(v) {
        if ACCOUNT_FIELDS.contains(&name) {
            return account_link(b, net, lang);
        }
        if name == "hash" {
            return format!("<a href=\"/block/0x{}{}\"><code>{}</code></a>", to_hex(&b), lang_query(lang), short_hex(&b));
        }
    }
    show_value(v, net, lang, depth)
}

/// 32 bytes, bare or inside a newtype or MultiAddress::Id.
fn bytes32(v: &Value) -> Option<[u8; 32]> {
    match &v.value {
        ValueDef::Composite(Composite::Unnamed(raw)) => {
            if raw.len() == 1 {
                return bytes32(&raw[0]);
            }
            as_bytes(raw).and_then(|b| b.try_into().ok())
        }
        ValueDef::Variant(var) if var.name == "Id" => match &var.values {
            Composite::Unnamed(inner) if inner.len() == 1 => bytes32(&inner[0]),
            _ => None,
        },
        _ => None,
    }
}

/// Bytes: as text if they read as text, otherwise hex (shortened when long).
fn show_bytes(b: &[u8]) -> String {
    if b.len() <= 64 && b.iter().all(|c| c.is_ascii_graphic() || *c == b' ') && b.len() > 1 {
        return format!("\"{}\"", escape(&String::from_utf8_lossy(b)));
    }
    let h = to_hex(b);
    if b.len() <= 32 {
        format!("<code>0x{h}</code>")
    } else {
        format!("<code>0x{}…{}</code> <span class=\"wait\">({} B)</span>", &h[..16], &h[h.len() - 8..], b.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_and_compact_numbers() {
        assert_eq!(utc(0), "1970-01-01 00:00:00");
        assert_eq!(utc(1_798_761_600_000), "2027-01-01 00:00:00");
        assert_eq!(utc(1_798_761_600_000 + 86_400_000 * 59 + 3_723_000), "2027-03-01 01:02:03");
        // 1798761600000 as SCALE compact (big integer mode: 6 bytes).
        let mut b = vec![((6 - 4) << 2) | 3];
        b.extend_from_slice(&1_798_761_600_000u64.to_le_bytes()[..6]);
        assert_eq!(compact_u64(&b), Some(1_798_761_600_000));
        assert_eq!(compact_u64(&[4 << 2]), Some(4));
        assert_eq!(compact_u64(&[0x15, 0x01]), Some(69));
    }

    #[test]
    fn bytes_read_as_text_or_hex() {
        assert_eq!(show_bytes(b"example"), "\"example\"");
        assert!(show_bytes(&[0u8; 100]).contains("(100 B)"));
    }
}
