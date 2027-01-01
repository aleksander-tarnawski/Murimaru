//! The panel: what happens on the network, at `http://127.0.0.1:3210`. It only shows; there is nothing to touch.
//!
//! The pages are in English, like the project's website, and in Spanish with `?lang=es` or when started
//! with `--lang es`. The proxy's pages are drawn here too, so that everything looks the same.

use std::sync::Arc;
use std::time::Duration;

use mr_chain::params::CREDIT_BYTES;

use mr_node::to_hex;
use tokio::net::{TcpListener, TcpStream};

use crate::chain::Chain;
use crate::http::{self, escape, Answer};
use crate::proxy::Proxy;

/// How often the page redraws itself.
const REFRESH: u32 = 10;

/// Language of the pages.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lang {
    /// English, the default.
    En,
    /// Spanish.
    Es,
}

impl Lang {
    /// `en` or `es`; anything else is not a language there is.
    pub fn parse(s: &str) -> Option<Lang> {
        match s.trim().to_ascii_lowercase().as_str() {
            "en" | "english" | "ingles" | "inglés" => Some(Lang::En),
            "es" | "spanish" | "espanol" | "español" | "castellano" => Some(Lang::Es),
            _ => None,
        }
    }

    /// The text for this language.
    pub fn of(self, en: &'static str, es: &'static str) -> &'static str {
        match self {
            Lang::En => en,
            Lang::Es => es,
        }
    }

    /// What is added to an address so the language is not lost.
    fn query(self) -> &'static str {
        self.of("", "?lang=es")
    }
}

pub(crate) const STYLE: &str = "\
:root{--bg:#0f1317;--fg:#e4e2dd;--dim:#7f8a96;--key:#79c0b4;--link:#8ea9cc;--no:#cf7b6d;--line:#222a31}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);
 font:14px/1.75 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
h1{margin:30px 0 26px;font:400 27px/1 inherit;text-align:center;letter-spacing:.06em}
h1 b{color:var(--key);font-weight:600}
h2{margin:0 0 12px;font:400 16px/1.4 inherit;color:var(--key)}
h2+table,h2+dl{margin-top:0}
dl+h2,table+h2,p+h2{margin-top:32px}
.wrap{display:flex;gap:44px;max-width:900px;margin:0 auto;padding:0 22px 70px}
nav{width:140px;flex:none;display:flex;flex-direction:column;gap:11px}
nav a{color:var(--link);text-decoration:none}
nav a:hover{text-decoration:underline}
nav a[aria-current]{color:var(--key)}
nav .say{margin-top:18px;color:var(--dim)}
main{flex:1;min-width:0}
dl{display:grid;grid-template-columns:auto 1fr;gap:3px 22px;margin:0}
dt{color:var(--dim)}
dd{margin:0;overflow-wrap:anywhere}
table{border-collapse:collapse;width:100%}
th{text-align:left;font-weight:400;color:var(--dim)}
th,td{padding:5px 18px 5px 0;border-bottom:1px solid var(--line);white-space:nowrap}
td.wide{white-space:normal;overflow-wrap:anywhere}
.num{text-align:right}
.on{color:var(--key)}
.off{color:var(--no)}
.wait{color:var(--dim)}
p{max-width:62ch;color:var(--dim)}
p.lead{color:var(--fg)}
footer{margin-top:34px;color:var(--dim)}
code{color:var(--fg);white-space:nowrap}
@media (max-width:620px){.wrap{flex-direction:column;gap:20px}nav{flex-flow:row wrap;width:auto}
 nav .say{margin-top:0}}";

/// Whole page, with the menu and the current section marked.
pub fn page(lang: Lang, here: &str, title: &str, body: &str) -> String {
    let (refresh, nav) = if here.is_empty() {
        (String::new(), String::new())
    } else {
        (format!("<meta http-equiv=\"refresh\" content=\"{REFRESH}\">"), menu(lang, here))
    };
    format!(
        "<!doctype html><html lang=\"{}\"><head><meta charset=\"utf-8\"><title>{}</title>\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">{refresh}\
         <style>{STYLE}</style></head><body><h1><b>murimaru</b> {}</h1>\
         <div class=\"wrap\">{nav}<main>{body}</main></div></body></html>",
        lang.of("en", "es"),
        escape(title),
        if here.is_empty() { "" } else { lang.of("panel", "panel") }
    )
}

/// The menu, and below it the other language.
fn menu(lang: Lang, here: &str) -> String {
    let pages = [
        ("/", lang.of("Main", "Principal")),
        ("/relays", lang.of("Relays", "Relevos")),
        ("/sites", lang.of("Sites", "Sitios")),
        ("/channels", lang.of("Channels", "Canales")),
    ];
    let links: String = pages
        .iter()
        .map(|(href, name)| {
            let mark = if *href == here { " aria-current=\"page\"" } else { "" };
            format!("<a href=\"{href}{}\"{mark}>{name}</a>", lang.query())
        })
        .collect();
    let other = match lang {
        Lang::En => format!("<a class=\"say\" href=\"{here}?lang=es\">Español</a>"),
        Lang::Es => format!("<a class=\"say\" href=\"{here}?lang=en\">English</a>"),
    };
    format!("<nav>{links}{other}</nav>")
}

/// A row of name and value.
fn row(name: &str, value: &str) -> String {
    format!("<dt>{}</dt><dd>{}</dd>", escape(name), value)
}

/// "1 site", "2 sites".
pub fn many(n: u64, one: &str, rest: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { rest })
}

/// Time running, as a person would say it.
fn how_long(lang: Lang, d: Duration) -> String {
    let s = d.as_secs();
    let day = |n| many(n, lang.of("day", "día"), lang.of("days", "días"));
    let hour = |n| many(n, lang.of("hour", "hora"), lang.of("hours", "horas"));
    let minute = |n| many(n, lang.of("minute", "minuto"), lang.of("minutes", "minutos"));
    let second = |n| many(n, lang.of("second", "segundo"), lang.of("seconds", "segundos"));
    match s {
        s if s >= 86_400 => format!("{}, {}", day(s / 86_400), hour(s / 3_600 % 24)),
        s if s >= 3_600 => format!("{}, {}", hour(s / 3_600), minute(s / 60 % 60)),
        s => format!("{}, {}", minute(s / 60), second(s % 60)),
    }
}

/// Amount of bytes, as a person would say it.
fn size(bytes: u64) -> String {
    let (n, unit) = match bytes {
        0..=9_999 => return format!("{bytes} B"),
        10_000..=1_048_575 => (bytes as f64 / 1024.0, "KiB"),
        _ => (bytes as f64 / (1024.0 * 1024.0), "MiB"),
    };
    format!("{n:.2} {unit}")
}

/// What the chain says right now. If it does not answer, whatever there is gets shown.
struct FromChain {
    block: String,
    epoch: String,
    balance: String,
    channels: String,
    up: bool,
}

async fn from_chain(lang: Lang, chain: &Chain) -> FromChain {
    let block = match (chain.block().await, chain.finalized().await) {
        (Ok(b), Ok(f)) => format!("{b}, {} {f}", lang.of("finalized", "finalizado")),
        _ => lang.of("no answer", "sin respuesta").to_string(),
    };
    let up = !block.starts_with(lang.of("no answer", "sin respuesta"));
    let nothing = || "—".to_string();
    let epoch = chain.epoch().await.map_or_else(|_| nothing(), |e| e.to_string());
    let balance = chain.balance().await.map_or_else(|_| nothing(), |b| crate::money::Money(b).to_string());
    let channels = match chain.my_channels().await {
        Ok(mine) => format!(
            "{}, {}",
            many(mine.len() as u64, lang.of("open", "abierto"), lang.of("open", "abiertos")),
            many(
                mine.iter().map(|(_, c)| c.spent).sum(),
                lang.of("credit charged", "crédito cobrado"),
                lang.of("credits charged", "créditos cobrados")
            )
        ),
        Err(_) => nothing(),
    };
    FromChain { block, epoch, balance, channels, up }
}

/// A service in the list: where it listens and whether it is running.
fn service(name: &str, where_: &str, state: &str, on: bool) -> String {
    format!(
        "<tr><td>{}</td><td class=\"wide\">{}</td><td class=\"{}\">{}</td></tr>",
        escape(name),
        escape(where_),
        if on { "on" } else { "off" },
        escape(state)
    )
}

async fn main_page(lang: Lang, proxy: &Proxy, chain: &Chain) -> String {
    let now = from_chain(lang, chain).await;
    let (relays, down) = (proxy.shared.relays(), proxy.shared.down());
    let state = if !now.up {
        format!("<span class=\"off\">{}</span>", lang.of("no chain", "sin cadena"))
    } else if relays >= crate::service::MIN_RELAYS {
        format!("<span class=\"on\">{}</span>", lang.of("ready", "lista"))
    } else {
        format!("<span class=\"off\">{}</span>", lang.of("not enough relays", "faltan relevos"))
    };
    let sites = proxy.sites();
    let (pages, bytes) = sites.iter().fold((0, 0), |(p, b), s| (p + s.pages(), b + s.bytes()));
    let running = lang.of("running", "en marcha");
    let body = format!(
        "<h2>{}</h2><dl>{}{}{}{}{}{}{}{}{}{}</dl><h2>{}</h2><table>{}{}{}</table><p>{}</p>\
         <footer>{}</footer>",
        lang.of("Status", "Estado"),
        row(lang.of("Uptime", "En marcha"), &escape(&how_long(lang, proxy.started.elapsed()))),
        row(lang.of("Network", "La red"), &state),
        row(
            lang.of("Relays", "Relevos"),
            &format!("{relays}, {down} {}", lang.of("not answering", "sin responder"))
        ),
        row(lang.of("Epoch", "Época"), &escape(&now.epoch)),
        row(lang.of("Block", "Bloque"), &escape(&now.block)),
        row(lang.of("Node", "Nodo"), &escape(&proxy.node)),
        row(lang.of("Account", "Cuenta"), &escape(&proxy.account)),
        row(lang.of("Balance", "Saldo"), &escape(&now.balance)),
        row(lang.of("Channels", "Canales"), &escape(&now.channels)),
        row(
            lang.of("Visited", "Visitado"),
            &format!(
                "{}, {}, {}",
                many(sites.len() as u64, lang.of("site", "sitio"), lang.of("sites", "sitios")),
                many(pages, lang.of("page", "página"), lang.of("pages", "páginas")),
                size(bytes)
            )
        ),
        lang.of("Services", "Servicios"),
        service(lang.of("Proxy", "Proxy"), &format!("127.0.0.1:{}", proxy.port), running, true),
        service(lang.of("Panel", "Panel"), &format!("127.0.0.1:{}", proxy.panel_port), running, true),
        service(
            lang.of("Internet exit", "Salida a internet"),
            &many(
                proxy.refused(),
                lang.of("request refused", "pedido rechazado"),
                lang.of("requests refused", "pedidos rechazados")
            ),
            lang.of("none", "no hay"),
            false,
        ),
        lang.of(
            "The network has no exit nodes: this port only reaches <code>.muri</code> and \
             <code>.maru</code> sites, never the internet.",
            "La red no tiene nodos de salida: por acá solo se llega a sitios <code>.muri</code> y \
             <code>.maru</code>, nunca a internet."
        ),
        lang.of("Redraws itself every 10 seconds.", "Se vuelve a dibujar sola cada 10 segundos.")
    );
    page(lang, "/", lang.of("panel", "panel"), &body)
}

async fn relays_page(lang: Lang, proxy: &Proxy, chain: &Chain) -> String {
    let measures = chain.measures().await.unwrap_or_default();
    let entries = {
        let d = proxy.shared.dir.read().expect("directory");
        d.ids().iter().filter_map(|id| d.get(id).map(|e| (*id, e.addr.to_string(), d.is_down(id)))).collect::<Vec<_>>()
    };
    let mut rows = String::new();
    for (id, addr, down) in &entries {
        let seen = measures.iter().find(|(m, _)| m == id).map(|(_, m)| *m);
        let speed = seen.map_or("—".to_string(), |m| format!("{} KiB/s", m.kib_per_sec));
        let uptime = seen.map_or("—".to_string(), |m| format!("{:.0} %", f64::from(m.uptime) / 10_000.0));
        rows += &format!(
            "<tr><td>{}</td><td class=\"wide\">{}</td><td class=\"num\">{}</td><td class=\"num\">{}</td>\
             <td class=\"{}\">{}</td></tr>",
            &to_hex(id)[..12],
            escape(addr),
            escape(&speed),
            escape(&uptime),
            if *down { "off" } else { "on" },
            if *down { lang.of("no answer", "sin respuesta") } else { lang.of("answers", "responde") }
        );
    }
    if entries.is_empty() {
        rows = format!("<tr><td colspan=\"5\">{}</td></tr>", lang.of("No relays yet.", "Ningún relevo todavía."));
    }
    let body = format!(
        "<h2>{}</h2><table><tr><th>{}</th><th>{}</th><th class=\"num\">{}</th><th class=\"num\">{}</th>\
         <th>{}</th></tr>{rows}</table><p>{}</p>",
        lang.of("Relays", "Relevos"),
        lang.of("Relay", "Relevo"),
        lang.of("Listening on", "Dónde escucha"),
        lang.of("Measured", "Medido"),
        lang.of("Available", "Disponible"),
        lang.of("State", "Estado"),
        lang.of(
            "Speed and availability are measured by the committee, not by this program. «No answer» is \
             what this visit saw when it tried to go through.",
            "La velocidad y la disponibilidad las mide el comité, no este programa. «Sin respuesta» es lo \
             que vio esta visita al intentar pasar por ahí."
        )
    );
    page(lang, "/relays", lang.of("relays", "relevos"), &body)
}

fn sites_page(lang: Lang, proxy: &Proxy) -> String {
    let sites = proxy.sites();
    let mut rows = String::new();
    for site in &sites {
        rows += &format!(
            "<tr><td>{}</td><td class=\"wide\">{}</td><td class=\"num\">{}</td><td class=\"num\">{}</td>\
             <td class=\"{}\">{}</td></tr>",
            escape(&site.name),
            escape(&site.address),
            site.pages(),
            escape(&size(site.bytes())),
            if site.connected() { "on" } else { "wait" },
            if site.connected() { lang.of("connected", "conectado") } else { lang.of("idle", "en espera") }
        );
    }
    if sites.is_empty() {
        rows = format!(
            "<tr><td colspan=\"5\">{}</td></tr>",
            lang.of("No site visited yet.", "Todavía no se visitó ningún sitio.")
        );
    }
    let body = format!(
        "<h2>{}</h2><table><tr><th>{}</th><th>{}</th><th class=\"num\">{}</th><th class=\"num\">{}</th>\
         <th>{}</th></tr>{rows}</table><p>{}</p>",
        lang.of("Sites", "Sitios"),
        lang.of("Name", "Nombre"),
        lang.of("Address", "Dirección"),
        lang.of("Pages", "Páginas"),
        lang.of("Downloaded", "Bajado"),
        lang.of("State", "Estado"),
        lang.of(
            "Each site goes by its own six-hop path and with another link identity, so no relay knows \
             that two visits are from the same person.",
            "Cada sitio va por su propio camino de seis saltos y con otra identidad de enlace, así que \
             ningún relevo sabe que dos visitas son de la misma persona."
        )
    );
    page(lang, "/sites", lang.of("sites", "sitios"), &body)
}

async fn channels_page(lang: Lang, chain: &Chain) -> String {
    let epoch = chain.epoch().await.unwrap_or_default();
    let mine = chain.my_channels().await.unwrap_or_default();
    let mut rows = String::new();
    for (id, c) in &mine {
        let state = match c.closing {
            None => lang.of("open", "abierto").to_string(),
            Some(due) if epoch >= due => lang.of("can be closed", "se puede cerrar").to_string(),
            Some(due) => format!("{} {due}", lang.of("closes in epoch", "cierra en la época")),
        };
        rows += &format!(
            "<tr><td class=\"num\">{id}</td><td>{}</td><td class=\"num\">{}</td><td class=\"num\">{}</td>\
             <td class=\"{}\">{}</td></tr>",
            &to_hex(&c.relay)[..12],
            c.spent,
            c.funded,
            if c.closing.is_some() { "wait" } else { "on" },
            escape(&state)
        );
    }
    if mine.is_empty() {
        rows = format!(
            "<tr><td colspan=\"5\">{}</td></tr>",
            lang.of("This account has no open channels.", "Esta cuenta no tiene canales abiertos.")
        );
    }
    let body = format!(
        "<h2>{}</h2><table><tr><th class=\"num\">{}</th><th>{}</th><th class=\"num\">{}</th>\
         <th class=\"num\">{}</th><th>{}</th></tr>{rows}</table><p>{}</p>",
        lang.of("Payment channels", "Canales de pago"),
        lang.of("Channel", "Canal"),
        lang.of("Relay", "Relevo"),
        lang.of("Charged", "Cobrado"),
        lang.of("Deposited", "Depositado"),
        lang.of("State", "Estado"),
        format!(
            "{} {} MiB {} {}",
            lang.of("One credit pays for", "Un crédito paga"),
            CREDIT_BYTES >> 20,
            lang.of("over one hop.", "por un salto."),
            lang.of(
                "Whatever is left unspent goes back to the account when the channel is closed, with \
                 <code>murimaru channels --close yes</code>.",
                "Lo que quede sin gastar vuelve a la cuenta al cerrar el canal, con \
                 <code>murimaru channels --close yes</code>."
            )
        )
    );
    page(lang, "/channels", lang.of("channels", "canales"), &body)
}

/// Serves the panel until it is stopped.
pub async fn serve(proxy: Arc<Proxy>, chain: Arc<Chain>, listener: TcpListener) {
    let port = proxy.panel_port;
    loop {
        let (stream, _) = crate::http::accept(&listener).await;
        let (proxy, chain) = (proxy.clone(), chain.clone());
        tokio::spawn(async move {
            let _ = tokio::time::timeout(Duration::from_secs(60), one(stream, port, proxy, chain)).await;
        });
    }
}

/// The language the address asks for, if any.
fn asked_lang(query: &str) -> Option<Lang> {
    query.split('&').filter_map(|p| p.strip_prefix("lang=")).find_map(Lang::parse)
}

async fn one(mut stream: TcpStream, port: u16, proxy: Arc<Proxy>, chain: Arc<Chain>) {
    let Some(head) = http::read_head(&mut stream).await else { return };
    let own = [format!("127.0.0.1:{port}"), format!("localhost:{port}")];
    let (path, query) = head.target.split_once('?').unwrap_or((head.target.as_str(), ""));
    let lang = asked_lang(query).unwrap_or(proxy.lang);
    let answer = if !head.host().is_some_and(|h| own.contains(&h)) || head.from_another_page(&own) {
        // A site's page has no business asking for this: here you can see what is visited.
        Answer::page(
            403,
            short(
                lang,
                lang.of(
                    "This panel is only opened by whoever types its address in the browser.",
                    "Este panel solo lo abre quien escribe su dirección en el navegador.",
                ),
            ),
        )
    } else if head.method != "GET" && head.method != "HEAD" {
        Answer::page(405, short(lang, lang.of("Here you only look.", "Acá solo se mira.")))
    } else {
        match path {
            "/" => Answer::page(200, main_page(lang, &proxy, &chain).await),
            "/relays" | "/relevos" => Answer::page(200, relays_page(lang, &proxy, &chain).await),
            "/sites" | "/sitios" => Answer::page(200, sites_page(lang, &proxy)),
            "/channels" | "/canales" => Answer::page(200, channels_page(lang, &chain).await),
            _ => Answer::page(
                404,
                short(lang, lang.of("There is nothing at that address.", "No hay nada en esa dirección.")),
            ),
        }
    };
    let _ = http::write_answer(&mut stream, &answer, head.method == "HEAD").await;
}

/// A page of a single line, without a menu.
fn short(lang: Lang, what: &str) -> String {
    page(lang, "", lang.of("panel", "panel"), &format!("<p class=\"lead\">{}</p>", escape(what)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn time_and_size_read_like_a_person_would_say_them() {
        let (en, es) = (Lang::En, Lang::Es);
        assert_eq!(how_long(es, Duration::from_secs(0)), "0 minutos, 0 segundos");
        assert_eq!(how_long(es, Duration::from_secs(61)), "1 minuto, 1 segundo");
        assert_eq!(how_long(en, Duration::from_secs(629)), "10 minutes, 29 seconds");
        assert_eq!(how_long(en, Duration::from_secs(7_300)), "2 hours, 1 minute");
        assert_eq!(how_long(en, Duration::from_secs(90_000)), "1 day, 1 hour");
        assert_eq!(size(512), "512 B");
        assert_eq!(size(20_000), "19.53 KiB");
        assert_eq!(size(2_810_183), "2.68 MiB");
        assert_eq!(many(1, "site", "sites"), "1 site");
        assert_eq!(many(0, "site", "sites"), "0 sites");
    }

    #[test]
    fn the_page_marks_where_we_are_and_escapes_what_it_shows() {
        let html = page(Lang::En, "/relays", "relays", &row("Site", &escape("<script>")));
        assert!(html.contains("<a href=\"/relays\" aria-current=\"page\">Relays</a>"));
        assert!(html.contains("&lt;script&gt;") && !html.contains("<script>"));
        assert!(html.contains("http-equiv=\"refresh\"") && html.contains("<html lang=\"en\">"));
    }

    #[test]
    fn spanish_is_asked_for_in_the_address_and_does_not_get_lost() {
        assert_eq!(asked_lang("lang=es"), Some(Lang::Es));
        assert_eq!(asked_lang("x=1&lang=EN"), Some(Lang::En));
        assert_eq!(asked_lang("lang=klingon"), None);
        assert_eq!(asked_lang(""), None);
        let html = page(Lang::Es, "/sites", "sitios", "");
        assert!(html.contains("<html lang=\"es\">"));
        assert!(html.contains("<a href=\"/relays?lang=es\">Relevos</a>"));
        assert!(html.contains("<a class=\"say\" href=\"/sites?lang=en\">English</a>"));
        assert!(page(Lang::En, "/sites", "sites", "").contains("<a class=\"say\" href=\"/sites?lang=es\">Español</a>"));
    }
}
