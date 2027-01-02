//! `murimaru`: the private network and the blockchain in one program.

#[macro_use]
mod lang;
mod money;
mod networks;
mod access;
mod explorer;
mod faucet;
mod gates;
#[cfg(feature = "gtk")]
mod gui;
mod account;
mod audit;
mod chain;
mod himemaru;
mod http;
mod panel;
mod proxy;
mod relay;
mod service;
mod site;
mod store;
mod till;
mod tunnel;
mod visit;
mod voucher;
mod wallet;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use mr_chain::names::commitment;
use mr_chain::Amount;
use money::Money;
use mr_crypto::random_bytes;
use mr_node::cli::Args;
use mr_node::to_hex;
use subxt::dynamic::Value;

use chain::{bytes, extension, Call, Chain};

const HELP: &str = "\
murimaru: the private network of Murimaru, paid with $MRMR

  murimaru account                         Shows the account and its balance (creates it if missing)
  murimaru address                         Shows the account's address, without a node
  murimaru send <account> --amount \"10 MRMR\" Sends MRMR to another account

Himemaru, the private layer (test networks only until an independent review):
  murimaru private                         Shows the private balance and the notes
  murimaru shield --amount \"10 MRMR\"       Moves balance from the account into private notes
      --split 2                              into how many notes (2 to 16)
  murimaru invoice                         Gives an invoice (tH…) to receive a private payment
  murimaru pay <invoice> --amount \"5 MRMR\"   Pays an invoice (or a file that holds one)
  murimaru unshield --amount \"5 MRMR\"      Moves private balance to the account
      --to <account>                         or to another account

Relays and sites:
  murimaru relay                           Runs a relay and gets paid for its traffic
      --listen /ip4/127.0.0.1/tcp/9101       where it listens
      --advertise /ip4/<ip>/tcp/<port>       public address, if different
      --bond \"150 MRMR\"                      bond when registering (15 on a public test network)
      --rotate-secs 86400                    how often it changes its keys
      --redeem-credits 256 --redeem-secs 60   how much it collects and how often it cashes in
      --blocks yes                           also produces blocks if the committee picks it. --node must
                                             be a node of yours, started with --validator
      --max-speed 0                          speed cap in KiB/s, both directions together (0: no cap)
      --gateway yes                          opens the bootstrap gate: lets through to the node (--node,
                                             on this machine) whoever has nothing to pay with yet
  murimaru producers                       Shows who produces the blocks
  murimaru measures                        Shows the measured speed and availability of each relay
  murimaru service --folder ./site         Publishes a folder as a site
      --node-rpc yes                         also publishes access to the node (--node, on this machine):
                                             others then reach the chain through the network
  murimaru proxy                           Opens the whole network to the browser, and the panel
      --port 4321                            HTTP proxy: set it in the browser
      --panel-port 3210                      panel: opens at http://127.0.0.1:3210
  murimaru visit example.muri              Opens a single site, without touching the browser
      --port 8080                            local port
      --get /page.html                       or shows a single page in the terminal
  murimaru name example.muri               Registers the name, if needed, and points it at your site
      --years 1                              years paid for
      --address <address>.muri32             or at another address
  murimaru channels                        Lists the payment channels, of the account and of the purse
      --close yes                            closes them and recovers what was not spent: to the
                                             account, or to the purse and from there to Himemaru (stop
                                             the programs that use them first)

Test networks:
  murimaru faucet                          Hands out test coins from this account
      --listen 127.0.0.1:8080                where the page listens
      --amount \"20 MRMR\" --per-ip 3          per request, and requests per IP per day
      --behind-proxy yes                     take the IP from X-Forwarded-For (your own reverse proxy)
      --fund tT…=\"100 MRMR\",tT…              keep these accounts at least at that balance (each round)
                                             It also serves /relays.txt, the relays for --network
  murimaru wallet                            The wallet in a window (murimaru-wallet): balance, sending,
                                             Himemaru and names
  murimaru explorer                          Block explorer: blocks, accounts, relays and names
      --listen 127.0.0.1:8788                where it listens (to publish it, behind a reverse proxy)

To start a network, with an auditor account from the genesis (in development, //Alice):
  murimaru audit                           Measures the relays until there is a committee. Then they do

Common options:
  --node <address>             blockchain node. Without it: the node on this machine if there is one;
                               if not, the network (--network) through the Murimaru network, by the
                               gate of one of its bootstrap relays, which sees the IP. With a
                               ws://... address, that node. With a <...>.muri32 address, the site that
                               node publishes (murimaru service --node-rpc): nobody on the way sees what
                               is sent; the first time it goes through a bootstrap gate, which sees the
                               IP and a small access purse
  --network tesutonetto-wan    which network to reach when there is no node (default TesutonettoWAN)
  --bootstrap <file>           \"relay ...\" lines of the bootstrap relays (default <data>/bootstrap)
  --data ~/.murimaru           data folder: account, keys and channels (or MURIMARU_DATA). One per
                               running program
  --account-file <file>        account that pays (default <data>/account)
  --pay-from himemaru          where relays are paid from. By default from Himemaru, without showing
                               who pays (needs a private balance: murimaru shield). With terumaru, from
                               the account, in the open
  --lang es                    messages in Spanish (also MURIMARU_LANG=es); pages of the panel too
";

const HELP_ES: &str = "\
murimaru: la red privada de Murimaru, pagada con $MRMR

  murimaru account                         Muestra la cuenta y su saldo (la crea si no existe)
  murimaru address                         Muestra la dirección de la cuenta, sin nodo
  murimaru send <cuenta> --amount \"10 MRMR\"  Envía MRMR a otra cuenta

Himemaru, la capa privada (solo redes de prueba hasta una revisión independiente):
  murimaru private                         Muestra el saldo privado y las notas
  murimaru shield --amount \"10 MRMR\"       Pasa saldo de la cuenta a notas privadas
      --split 2                              en cuántas notas (2 a 16)
  murimaru invoice                         Da una factura (tH…) para cobrar un pago privado
  murimaru pay <factura> --amount \"5 MRMR\"   Paga una factura (o un archivo que la tenga)
  murimaru unshield --amount \"5 MRMR\"      Pasa saldo privado a la cuenta
      --to <cuenta>                          o a otra cuenta

Relevos y sitios:
  murimaru relay                           Pone en marcha un relevo y cobra por su tráfico
      --listen /ip4/127.0.0.1/tcp/9101       dónde escucha
      --advertise /ip4/<ip>/tcp/<puerto>     dirección pública, si es otra
      --bond \"150 MRMR\"                      fianza al registrarse (15 en una red de prueba pública)
      --rotate-secs 86400                    cada cuánto cambia sus claves
      --redeem-credits 256 --redeem-secs 60   cuánto junta y cada cuánto cobra
      --blocks yes                           además produce bloques si el comité lo elige. --node debe
                                             ser un nodo tuyo, arrancado con --validator
      --max-speed 0                          tope de velocidad en KiB/s, ida y vuelta juntas (0: sin tope)
      --gateway yes                          abre la puerta de arranque: deja pasar hacia el nodo (--node,
                                             en esta máquina) a quien todavía no tiene con qué pagar
  murimaru producers                       Muestra quiénes producen los bloques
  murimaru measures                        Muestra la velocidad y disponibilidad medidas de cada relevo
  murimaru service --folder ./sitio        Publica una carpeta como sitio
      --node-rpc yes                         publica también el acceso al nodo (--node, en esta máquina):
                                             así otros llegan a la cadena por la red
  murimaru proxy                           Abre la red entera al navegador, y el panel
      --port 4321                            proxy HTTP: ponelo en el navegador
      --panel-port 3210                      panel: se abre en http://127.0.0.1:3210
  murimaru visit ejemplo.muri              Abre un solo sitio, sin tocar el navegador
      --port 8080                            puerto local
      --get /pagina.html                     o muestra una sola página en la terminal
  murimaru name ejemplo.muri               Registra el nombre, si hace falta, y lo apunta a tu sitio
      --years 1                              años que se pagan
      --address <dirección>.muri32           o a otra dirección
  murimaru channels                        Lista los canales de pago, de la cuenta y de la bolsa
      --close yes                            los cierra y recupera lo no gastado: a la cuenta, o a la
                                             bolsa y de ahí a Himemaru (primero, detené los programas
                                             que los usan)

Redes de prueba:
  murimaru faucet                          Reparte monedas de prueba desde esta cuenta
      --listen 127.0.0.1:8080                dónde escucha la página
      --amount \"20 MRMR\" --per-ip 3          por pedido, y pedidos por IP por día
      --behind-proxy yes                     toma la IP de X-Forwarded-For (tu propio proxy web)
      --fund tT…=\"100 MRMR\",tT…              mantiene esas cuentas con al menos ese saldo (cada ronda)
                                             También sirve /relays.txt, los relevos para --network
  murimaru wallet                            La billetera en una ventana (murimaru-wallet): saldo, envíos,
                                             Himemaru y nombres
  murimaru explorer                          Explorador de bloques: bloques, cuentas, relevos y nombres
      --listen 127.0.0.1:8788                dónde escucha (para publicarlo, detrás de un proxy web)

Para arrancar una red, con una cuenta auditora del génesis (en desarrollo, //Alice):
  murimaru audit                           Mide a los relevos hasta que haya comité. Después miden ellos

Opciones comunes:
  --node <dirección>           nodo de la cadena. Sin esto: el nodo de esta máquina si hay uno; si no,
                               la red (--network) por la red de Murimaru, por la puerta de uno de sus
                               relevos de arranque, que ve la IP. Con una dirección ws://..., ese nodo.
                               Con una dirección <...>.muri32, el sitio que publica ese nodo (murimaru
                               service --node-rpc): nadie en el camino ve qué se manda; la primera vez
                               se pasa por una puerta de arranque, que ve la IP y una bolsa chica de
                               acceso
  --network tesutonetto-wan    a qué red ir cuando no hay nodo (por defecto TesutonettoWAN)
  --bootstrap <archivo>        líneas «relay ...» de los relevos de arranque (por defecto <datos>/bootstrap)
  --data ~/.murimaru           carpeta de datos: cuenta, claves y canales (o MURIMARU_DATA). Una por
                               programa en marcha
  --account-file <archivo>     cuenta con la que se paga (por defecto, <datos>/account)
  --pay-from himemaru          de dónde se les paga a los relevos. Por defecto de Himemaru, sin que se
                               vea quién paga (hace falta saldo privado: murimaru shield). Con
                               terumaru, desde la cuenta, a la vista
  --lang es                    mensajes en español (también MURIMARU_LANG=es); y las páginas del panel
";

#[tokio::main]
async fn main() {
    let all: Vec<String> = std::env::args().skip(1).collect();
    lang::choose(&all);
    let mut words = all.into_iter().peekable();
    // Started as murimaru-wallet (a copy or link of the same program): the window.
    let wallet = std::env::args().next().is_some_and(|p| p.ends_with("murimaru-wallet"));
    let command = if wallet && words.peek().is_none_or(|w| w.starts_with("--")) { "wallet".to_string() } else { words.next().unwrap_or_default() };
    let subject = words.next_if(|w| !w.starts_with("--"));
    if matches!(command.as_str(), "" | "help" | "--help" | "-h") {
        print!("{}", lang::ts(HELP, HELP_ES));
        return;
    }
    let result = match Args::from_args(words) {
        Ok(args) => run(&command, subject.as_deref(), &args).await,
        Err(e) => Err(e),
    };
    if let Err(e) = result {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

/// The node `murimaru` looks for on this machine when no `--node` is given.
const LOCAL_NODE: &str = "ws://127.0.0.1:9944";

/// Whether a node answers on this machine (its port is open).
async fn local_node_answers() -> bool {
    let probe = tokio::net::TcpStream::connect("127.0.0.1:9944");
    matches!(tokio::time::timeout(Duration::from_millis(500), probe).await, Ok(Ok(_)))
}

/// The data folder: `--data`, or `MURIMARU_DATA`, or `~/.murimaru` (B106).
fn data_dir(given: Option<&str>) -> PathBuf {
    if let Some(d) = given {
        return PathBuf::from(d);
    }
    if let Some(d) = std::env::var_os("MURIMARU_DATA") {
        return PathBuf::from(d);
    }
    match std::env::var_os("HOME") {
        Some(home) => PathBuf::from(home).join(".murimaru"),
        None => PathBuf::from("murimaru-data"),
    }
}

/// A data folder belongs to one program: two would overwrite each other's vouchers.
fn lock(dir: &Path, name: &str) -> Result<std::fs::File, String> {
    store::lock(dir, name)
}

async fn run(command: &str, subject: Option<&str>, args: &Args) -> Result<(), String> {
    let known = [
        "account", "send", "relay", "service", "proxy", "visit", "name", "channels", "producers", "measures",
        "audit", "private", "shield", "invoice", "pay", "unshield", "faucet", "address", "explorer", "wallet",
    ];
    if !known.contains(&command) {
        return Err(t!("there is no command \"{command}\"; see murimaru help", "no existe la orden «{command}»; mirá murimaru help"));
    }
    wallet::set_funding(wallet::Funding::parse(args.get("pay-from"))?);
    let dir = data_dir(args.get("data"));
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    // Looking at the account or registering a name does not touch the channels.
    let _lock = match command {
        "account" | "send" | "name" | "producers" | "measures" | "faucet" | "address" | "explorer" => None,
        // The window uses the private wallet: it keeps it while open.
        "wallet" => Some(lock(&dir, "himemaru-in-use")?),
        // Closing the purse returns a note to the private wallet.
        "channels" => Some(lock(&dir, "himemaru-in-use")?),
        // The private wallet has its own lock: it can be used while a relay uses the folder.
        "private" | "shield" | "invoice" | "pay" | "unshield" => Some(lock(&dir, "himemaru-in-use")?),
        _ => Some(lock(&dir, "in-use")?),
    };
    let given = args.get("account-file").map(PathBuf::from);
    let account_file = given.clone().unwrap_or(dir.join("account"));
    if command == "wallet" {
        #[cfg(feature = "gtk")]
        return gui::run(args, &dir, &account_file, given.is_none());
        #[cfg(not(feature = "gtk"))]
        return Err(lang::ts(
            "this murimaru was built without the window; use murimaru-wallet (or build with --features gtk)",
            "este murimaru se compiló sin la ventana; usá murimaru-wallet (o compilá con --features gtk)",
        )
        .into());
    }
    if command == "address" {
        // No node needed: the account file alone (it is created if missing).
        let id = account::load(&account_file, given.is_none())?.account();
        println!("{}", t!("Test networks: {}", "Redes de prueba: {}", account::show(id, mr_account::Network::Test)));
        println!("{}", t!("Main network:  {}", "Red principal:   {}", account::show(id, mr_account::Network::Main)));
        return Ok(());
    }
    let node = args.get("node").unwrap_or(LOCAL_NODE);
    let chain = open_chain(args, &dir, &account_file, given.is_none()).await?;
    let need = |what: &str| subject.ok_or(t!("{what} is missing; see murimaru help", "falta {what}; mirá murimaru help"));
    // Long-running commands follow the rounds of a test network: when the node moves to a new round
    // (a new genesis), they start again on it (DECISIONS B102).
    if matches!(command, "relay" | "service" | "proxy" | "faucet" | "explorer") {
        follow_rounds(chain.clone());
    }

    match command {
        "account" => {
            println!("{}", t!("Account: {}\nBalance: {}", "Cuenta: {}\nSaldo: {}", chain.address(), Money(chain.balance().await?)));
            Ok(())
        }
        "send" => {
            let to = need(lang::ts("the destination account", "la cuenta de destino"))?;
            let account = account::parse(to, chain.network())?;
            let amount = money::parse(args.require("amount")?).map_err(|e| format!("--amount: {e}"))?;
            let to = Value::unnamed_variant("Id", [bytes(account)]);
            chain.call(Call("Balances", "transfer_keep_alive", vec![to, Value::u128(amount.0)])).await?;
            println!("{}", t!("Sent {amount} to {}", "Enviados {amount} a {}", account::show(account, chain.network())));
            Ok(())
        }
        "relay" => {
            let addr = |s: &str| s.parse().map_err(|e| t!("invalid address {s}: {e}", "dirección inválida {s}: {e}"));
            let options = relay::Options {
                listen: addr(args.get("listen").unwrap_or("/ip4/127.0.0.1/tcp/9101"))?,
                advertise: args.get("advertise").map(addr).transpose()?,
                // The minimum bond: 15 on a public test network, 150 elsewhere (DECISIONS B102).
                bond: money::parse(args.get("bond").unwrap_or(if chain.public_test() { "15 MRMR" } else { "150 MRMR" }))
                    .map_err(|e| format!("--bond: {e}"))?
                    .0,
                rotate: args.get_u64("rotate-secs", 86_400)?,
                redeem_credits: args.get_u64("redeem-credits", 256)?.max(1),
                redeem_secs: args.get_u64("redeem-secs", 60)?,
                max_speed: u32::try_from(args.get_u64("max-speed", 0)?).map_err(|_| lang::ts("--max-speed: out of range", "--max-speed: fuera de rango"))?,
                blocks: args.get("blocks").is_some_and(|v| v == "yes"),
                gateway: match args.get("gateway") {
                    Some("yes") => Some(tunnel::rpc_address(node)?),
                    _ => None,
                },
            };
            relay::run(chain, &dir, options).await
        }
        "service" => {
            let node_rpc = match args.get("node-rpc") {
                Some("yes") => Some(tunnel::rpc_address(args.get("node").unwrap_or("ws://127.0.0.1:9944"))?),
                Some(other) => Some(other.to_string()),
                None => None,
            };
            service::run(chain, &dir, args.get("folder").map(PathBuf::from), node_rpc).await
        }
        "proxy" => {
            let port = |name, fallback| {
                u16::try_from(args.get_u64(name, fallback)?).map_err(|_| t!("--{name}: out of range", "--{name}: fuera de rango"))
            };
            let lang = args.get("lang").unwrap_or("en");
            let options = proxy::Options {
                port: port("port", 4321)?,
                panel_port: port("panel-port", 3210)?,
                node: args.get("node").unwrap_or("ws://127.0.0.1:9944").to_string(),
                lang: panel::Lang::parse(lang).ok_or(lang::ts("--lang: en or es", "--lang: en o es"))?,
            };
            proxy::run(chain, &dir, options).await
        }
        "visit" => {
            let mut visitor = visit::Visitor::new(chain, &dir, need(lang::ts("the site", "el sitio"))?).await?;
            match args.get("get") {
                Some(path) => {
                    let page = visitor.get(path).await?;
                    visitor.leave().await;
                    println!("{}", t!("Status {}, {}, {} bytes", "Estado {}, {}, {} bytes", page.status, page.mime, page.body.len()));
                    use std::io::Write;
                    std::io::stdout().write_all(&page.body).map_err(|e| e.to_string())
                }
                None => {
                    let port = u16::try_from(args.get_u64("port", 8080)?).map_err(|_| lang::ts("--port: out of range", "--port: fuera de rango"))?;
                    visit::serve(visitor, port).await
                }
            }
        }
        "producers" => producers(&chain).await,
        "explorer" => {
            let options = explorer::Options {
                listen: args
                    .get("listen")
                    .unwrap_or("127.0.0.1:8788")
                    .parse()
                    .map_err(|_| lang::ts("--listen: an address like 127.0.0.1:8788", "--listen: una dirección como 127.0.0.1:8788"))?,
                lang: match args.get("lang") {
                    Some(l) => panel::Lang::parse(l).ok_or(lang::ts("--lang: en or es", "--lang: en o es"))?,
                    None => panel::Lang::En,
                },
            };
            explorer::run(chain, options).await
        }
        "faucet" => {
            let amount = args.get("amount").unwrap_or("20 MRMR");
            let options = faucet::Options {
                listen: args
                    .get("listen")
                    .unwrap_or("127.0.0.1:8080")
                    .parse()
                    .map_err(|e| format!("--listen: {e}"))?,
                amount: Amount(money::parse(amount).map_err(|e| format!("--amount: {e}"))?.0),
                per_ip: args.get("per-ip").unwrap_or("3").parse().map_err(|e| format!("--per-ip: {e}"))?,
                ticker: args.get("ticker").map_or_else(|| money::ticker().to_string(), str::to_string),
                behind_proxy: args.get("behind-proxy") == Some("yes"),
                fund: args
                    .get("fund")
                    .map(|list| {
                        list.split(',')
                            .filter(|s| !s.trim().is_empty())
                            .map(|item| {
                                let (who, much) = item.split_once('=').unwrap_or((item, "100 MRMR"));
                                let account = account::parse(who.trim(), mr_account::Network::Test)?;
                                Ok((account, Amount(money::parse(much).map_err(|e| format!("--fund: {e}"))?.0)))
                            })
                            .collect::<Result<Vec<_>, String>>()
                    })
                    .transpose()?
                    .unwrap_or_default(),
            };
            faucet::run(chain.clone(), options).await
        }
        "measures" => measures(&chain).await,
        "private" => {
            let mut purse = himemaru::PrivateWallet::load(&chain, &dir)?;
            purse.refresh(&chain).await?;
            let n = purse.coins().len();
            println!("{}", t!("Private balance: {} in {n} note{}", "Saldo privado: {} en {n} nota{}", Money(purse.balance()), if n == 1 { "" } else { "s" }));
            if n == 1 {
                println!("{}", lang::ts("A payment spends two notes: to spend, receive another payment or deposit (murimaru shield).", "Un pago gasta dos notas: para gastar, recibí otro pago o depositá (murimaru shield)."));
            }
            println!("{}", t!("Reserve: {} notes, {} in total", "Reserva: {} notas, {} en total", chain.note_count().await?, Money(chain.hidden().await?)));
            Ok(())
        }
        "shield" => {
            let amount = money::parse(args.require("amount")?).map_err(|e| format!("--amount: {e}"))?;
            let split = args.get("split").map_or(Ok(2), |s| s.parse().map_err(|_| lang::ts("--split: a number", "--split: un número").to_string()))?;
            let mut purse = himemaru::PrivateWallet::load(&chain, &dir)?;
            purse.shield(&chain, himemaru::val(Amount(amount.0))?, split).await?;
            println!("{}", t!("Deposited {amount} into Himemaru. Private balance: {}", "Depositados {amount} en Himemaru. Saldo privado: {}", Money(purse.balance())));
            Ok(())
        }
        "invoice" => {
            let mut purse = himemaru::PrivateWallet::load(&chain, &dir)?;
            let (slot, invoice) = purse.invoice(&chain)?;
            let file = dir.join(format!("invoice-{slot}.txt"));
            store::write_private(&file, &format!("{invoice}\n"))?;
            // Only the invoice on standard output, so `murimaru invoice > file.txt` holds just that.
            println!("{invoice}");
            eprintln!(
                "{}",
                t!(
                    "\nInvoice {slot} saved in {}. It is good for one payment only.",
                    "\nFactura {slot} guardada en {}. Sirve para un solo pago.",
                    file.display()
                )
            );
            Ok(())
        }
        "pay" => {
            let invoice = himemaru::read_invoice(need(lang::ts("the invoice", "la factura"))?, &chain)?;
            let amount = money::parse(args.require("amount")?).map_err(|e| format!("--amount: {e}"))?;
            let mut purse = himemaru::PrivateWallet::load(&chain, &dir)?;
            println!("{}", lang::ts("Building the proof (it may take a few seconds)...", "Armando la prueba (puede tardar unos segundos)..."));
            let rest = purse.spend(&chain, mr_himemaru::wallet::Target::Invoice(&invoice), himemaru::val(Amount(amount.0))?).await?;
            println!("{}", t!("Paid {amount} privately. Change: {}. Private balance: {}", "Pagados {amount} en privado. Vuelto: {}. Saldo privado: {}", Money(rest.into()), Money(purse.balance())));
            Ok(())
        }
        "unshield" => {
            let amount = money::parse(args.require("amount")?).map_err(|e| format!("--amount: {e}"))?;
            let to = match args.get("to") {
                Some(t) => account::parse(t, chain.network())?,
                None => chain.account(),
            };
            let mut purse = himemaru::PrivateWallet::load(&chain, &dir)?;
            println!("{}", lang::ts("Building the proof (it may take a few seconds)...", "Armando la prueba (puede tardar unos segundos)..."));
            let rest = purse.spend(&chain, mr_himemaru::wallet::Target::Account(to), himemaru::val(Amount(amount.0))?).await?;
            println!(
                "{}",
                t!(
                    "Withdrew {amount} to {}. Private change: {}. Private balance: {}",
                    "Retirados {amount} a {}. Vuelto privado: {}. Saldo privado: {}",
                    account::show(to, chain.network()),
                    Money(rest.into()),
                    Money(purse.balance())
                )
            );
            Ok(())
        }
        "audit" => {
            let directory = mr_node::Directory::shared(chain.genesis());
            let _tide = chain::follow(chain.clone(), directory.clone()).await?;
            let payer = wallet::start(chain.clone(), &dir).await?;
            println!("{}", lang::ts("Ready. I measure when it is this account's turn (Ctrl+C to stop).", "Listo. Mido cuando le toca a esta cuenta (Ctrl+C para detener)."));
            audit::run(chain, directory, payer, &dir, None).await;
            Ok(())
        }
        "name" => name(&chain, &dir, need(lang::ts("the name", "el nombre"))?, args).await,
        _ => wallet::channels(&chain, &dir, args.get("close").is_some_and(|v| v == "yes")).await,
    }
}

/// Connects to the chain as the options say: `--node`, or the node on this machine, or the network's gates.
pub(crate) async fn open_chain(args: &Args, dir: &Path, account_file: &Path, create: bool) -> Result<Arc<Chain>, String> {
    let chain = match args.get("node") {
        // Through the Murimaru network: first the gate of a bootstrap relay, then the node's site.
        Some(site) if access::is_site(site) => {
            let boot = args.get("bootstrap").map(PathBuf::from).unwrap_or(dir.join("bootstrap"));
            access::connect(dir, site, &boot, account_file, create).await?
        }
        Some(url) => Arc::new(Chain::connect(url, account::load(account_file, create)?).await?),
        // No node given: the one on this machine if it answers; if not, the network's bootstrap gate (B106).
        None if local_node_answers().await => Arc::new(Chain::connect(LOCAL_NODE, account::load(account_file, create)?).await?),
        None => {
            let known = networks::chosen(args.get("network"))?;
            eprintln!("{}", t!("No node on this machine: going to {} through the Murimaru network.", "No hay un nodo en esta máquina: voy a {} por la red de Murimaru.", known.name));
            {
                let found = networks::gates(known).await?;
                access::connect_gate(found.relays, found.genesis, account_file, create).await?
            }
        }
    };
    Ok(chain)
}

async fn name(chain: &Chain, dir: &Path, name: &str, args: &Args) -> Result<(), String> {
    let years = args.get_u64("years", 1)?;
    let address = match args.get("address") {
        Some(a) => Some(a.parse().map_err(|e| format!("--address: {e}"))?),
        None => None,
    };
    register_name(chain, dir, name, years, address, &|line| println!("{line}")).await?;
    Ok(())
}

/// Registers `name` (if this account does not hold it yet) and points it at `address`, or at the site of this
/// data folder. `say` receives the progress. Returns the address it points to.
pub(crate) async fn register_name(
    chain: &Chain,
    dir: &Path,
    name: &str,
    years: u64,
    address: Option<mr_addr::Address>,
    say: &(dyn Fn(String) + Send + Sync),
) -> Result<mr_addr::Address, String> {
    let (label, ext) = visit::parse_name(name)?;
    let address = match address {
        Some(a) => a,
        None => *mr_hs::Service::new(service::identity(dir)?).address(),
    };
    let raw = || bytes(label.as_str());
    let target = || {
        let some = Value::unnamed_variant("Some", [bytes(address.as_bytes())]);
        chain.call(Call("Names", "set_target", vec![raw(), extension(ext), some]))
    };
    if !chain.has_name(&label).await? {
        // First a commitment that does not say which name it is: nobody can get ahead by seeing it.
        let salt = random_bytes::<32>();
        let hash = commitment(&chain.account(), &label, ext, false, &salt);
        chain.call(Call("Names", "commit", vec![bytes(hash)])).await?;
        // Ten blocks of waiting, and a few more in case the commitment ends up in a later block.
        let ready = chain.block().await? + 13;
        say(lang::ts("Commitment published. Registration follows in a minute; do not close the program.", "Compromiso publicado. El registro sigue en un minuto, no cierres el programa.").into());
        while chain.block().await? < ready {
            tokio::time::sleep(Duration::from_secs(3)).await;
        }
        let args = vec![raw(), extension(ext), Value::bool(false), Value::u128(years.into()), bytes(salt)];
        chain.call(Call("Names", "register", args)).await?;
        say(t!("Registered {name} for {years} year(s).", "Registrado {name} por {years} año(s)."));
    }
    target().await?;
    say(t!("{name} points to {address}.muri32", "{name} apunta a {address}.muri32"));
    Ok(address)
}

async fn producers(chain: &Chain) -> Result<(), String> {
    let (session, now, next) = chain.producers().await?;
    let show = |list: &chain::Producers| {
        let total = list.iter().map(|p| p.1).sum::<u64>().max(1);
        for (relay, weight) in list {
            let who = relay.map_or(lang::ts("bootstrap authority", "autoridad de arranque").to_string(), |r| t!("relay {}", "relevo {}", &to_hex(&r)[..12]));
            println!("{}", t!("  {who}, weight {:.1} %", "  {who}, peso {:.1} %", *weight as f64 * 100.0 / total as f64));
        }
    };
    println!("{}", t!("Block {}, finalized {}", "Bloque {}, finalizado {}", chain.block().await?, chain.finalized().await?));
    println!("{}", t!("Session {session}. Producing:", "Sesión {session}. Producen:"));
    show(&now);
    if now != next {
        println!("{}", lang::ts("In the next session:", "En la próxima sesión:"));
        show(&next);
    }
    Ok(())
}

async fn measures(chain: &Chain) -> Result<(), String> {
    let mut all = chain.measures().await?;
    if all.is_empty() {
        println!("{}", lang::ts("No relay has been measured yet.", "Todavía no se midió a ningún relevo."));
    }
    all.sort_by_key(|(_, m)| std::cmp::Reverse(m.kib_per_sec));
    let percent = |x: u32| f64::from(x) / 10_000.0;
    for (id, m) in all {
        println!(
            "{}",
            t!(
                "relay {}: {} KiB/s, available {:.1} %, diversity {:.1} %, epoch {}",
                "relevo {}: {} KiB/s, disponible {:.1} %, diversidad {:.1} %, época {}",
                &to_hex(&id)[..12],
                m.kib_per_sec,
                percent(m.uptime),
                percent(m.diversity),
                m.epoch
            )
        );
    }
    Ok(())
}

/// Every half minute, compare the node's genesis with the one this process started on. If it changed, the
/// test network moved to a new round: start this same command again (on Unix the process replaces itself;
/// elsewhere it exits and has to be started again).
fn follow_rounds(chain: Arc<Chain>) {
    let started = chain.genesis();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(30)).await;
            match chain.current_genesis().await {
                Ok(now) if now != started => {
                    println!("{}", lang::ts("The network moved to a new round (new genesis). Starting again.", "La red pasó a una ronda nueva (génesis nueva). Arranco de nuevo."));
                    restart();
                }
                _ => {}
            }
        }
    });
}

fn restart() -> ! {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        if let Ok(program) = std::env::current_exe() {
            let err = std::process::Command::new(program).args(std::env::args_os().skip(1)).exec();
            eprintln!("{}", t!("Could not start again: {err}", "No se pudo arrancar de nuevo: {err}"));
        }
    }
    std::process::exit(0)
}

