//! The wallet in a window: `murimaru wallet`, or the same program started as `murimaru-wallet` (DECISIONS
//! B109). GTK 4, Linux first. It does what the commands do, with the same code: the open account (balance,
//! sending), Himemaru (private balance, deposits, invoices, private payments, withdrawals) and names.
//!
//! It reaches the chain like the commands: the node on this machine if there is one, if not the network's
//! gates (B106, B108). The data folder is the usual one (`~/.murimaru`, `--data`, `MURIMARU_DATA`), so the
//! window and the commands share the account and the private wallet. While the window is open it keeps the
//! private wallet's lock: `murimaru private` and the like wait until it closes.
//!
//! GTK runs on this thread; the chain work runs on the tokio runtime, and its results come back here.

use std::cell::{Cell, RefCell};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;

use gtk::glib;
use gtk::prelude::*;
use gtk4 as gtk;
use mr_chain::Amount;
use mr_node::cli::Args;
use subxt::dynamic::Value;
use tokio::runtime::Handle;
use tokio::sync::Mutex;

use crate::chain::{bytes, Call, Chain};
use crate::explorer::{full_name, AccountInfo, Ext, StoredName};
use crate::himemaru::{self, PrivateWallet};
use crate::lang::ts;
use crate::money::{self, Money};

/// Notes the reserve needs before a private payment can hide among them.
const RESERVE_NEEDED: u32 = 100;
/// Seconds between refreshes of balances and names.
const REFRESH_SECS: u32 = 8;

const CSS: &str = "
window, .view { background-color: #0f1317; color: #e4e2dd; }
/* No contextual letter changes: an address must read exactly as it is (some fonts turn 6x6 into 6×6). */
label, entry, textview { font-feature-settings: \"calt\" 0, \"liga\" 0; }
headerbar { background-color: #151b20; }
.big { font-size: 24pt; font-weight: 600; }
.dim { color: #7f8a96; }
.mono { font-family: monospace; }
.error { color: #cf7b6d; }
.ok { color: #79c0b4; }
.heading { font-weight: 700; font-size: 12pt; }
.card { background-color: #151b20; border: 1px solid #222a31; border-radius: 6px; padding: 14px; }
textview text { background-color: #0b0f12; color: #e4e2dd; }
";

/// What the window knows once it reached the chain.
struct Live {
    chain: Arc<Chain>,
    purse: Arc<Mutex<PrivateWallet>>,
}

struct Ctx {
    rt: Handle,
    dir: PathBuf,
    account_file: PathBuf,
    create: bool,
    options: Vec<String>,
    live: RefCell<Option<Rc<Live>>>,
    window: RefCell<Option<gtk::ApplicationWindow>>,
}

impl Ctx {
    /// Runs `work` on the runtime and `then` here, with its result.
    fn work<T: Send + 'static>(
        &self,
        work: impl Future<Output = Result<T, String>> + Send + 'static,
        then: impl FnOnce(Result<T, String>) + 'static,
    ) {
        let job = self.rt.spawn(work);
        glib::spawn_future_local(async move {
            then(job.await.map_err(|e| e.to_string()).and_then(|r| r));
        });
    }

    fn live(&self) -> Option<Rc<Live>> {
        self.live.borrow().clone()
    }
}

/// Opens the window and returns when it is closed.
pub fn run(args: &Args, dir: &Path, account_file: &Path, create: bool) -> Result<(), String> {
    // With no language chosen, the desktop's.
    if args.get("lang").is_none() && std::env::var_os("MURIMARU_LANG").is_none() {
        let desktop = std::env::var("LC_ALL").or_else(|_| std::env::var("LC_MESSAGES")).or_else(|_| std::env::var("LANG")).unwrap_or_default();
        crate::lang::set_spanish(desktop.starts_with("es"));
    }
    let mut options = Vec::new();
    for key in ["node", "network", "bootstrap"] {
        if let Some(v) = args.get(key) {
            options.push(format!("--{key}"));
            options.push(v.to_string());
        }
    }
    let ctx = Rc::new(Ctx {
        rt: Handle::current(),
        dir: dir.to_path_buf(),
        account_file: account_file.to_path_buf(),
        create,
        options,
        live: RefCell::new(None),
        window: RefCell::new(None),
    });
    gtk::init().map_err(|e| t!("cannot open a window: {e}", "no se puede abrir una ventana: {e}"))?;
    let app = gtk::Application::builder()
        .application_id("xyz.murimaru.Wallet")
        .flags(gtk::gio::ApplicationFlags::NON_UNIQUE)
        .build();
    app.connect_activate(move |app| build(app, ctx.clone()));
    app.run_with_args::<&str>(&[]);
    Ok(())
}

// ----- small builders -----

fn label(text: &str, classes: &[&str]) -> gtk::Label {
    let l = gtk::Label::new(Some(text));
    l.set_xalign(0.0);
    l.set_wrap(true);
    for c in classes {
        l.add_css_class(c);
    }
    l
}

/// The line under an action where its result appears; hidden until there is one.
fn status_line() -> gtk::Label {
    let l = label("", &[]);
    l.set_visible(false);
    l
}

/// A short label beside a control: on one line.
fn inline(text: &str) -> gtk::Label {
    let l = gtk::Label::new(Some(text));
    l.set_xalign(0.0);
    l
}

fn vbox(spacing: i32) -> gtk::Box {
    gtk::Box::new(gtk::Orientation::Vertical, spacing)
}

fn hbox(spacing: i32) -> gtk::Box {
    gtk::Box::new(gtk::Orientation::Horizontal, spacing)
}

fn card(title: &str) -> gtk::Box {
    let b = vbox(8);
    b.add_css_class("card");
    b.append(&label(title, &["heading"]));
    b
}

fn entry(placeholder: &str) -> gtk::Entry {
    let e = gtk::Entry::new();
    e.set_placeholder_text(Some(placeholder));
    e.set_hexpand(true);
    e
}

fn button(text: &str) -> gtk::Button {
    gtk::Button::with_label(text)
}

fn text_area(editable: bool, height: i32) -> (gtk::ScrolledWindow, gtk::TextView) {
    let view = gtk::TextView::new();
    view.set_wrap_mode(gtk::WrapMode::Char);
    view.set_monospace(true);
    view.set_editable(editable);
    view.set_cursor_visible(editable);
    no_hyphens(&view);
    let scroll = gtk::ScrolledWindow::new();
    scroll.set_min_content_height(height);
    scroll.set_child(Some(&view));
    (scroll, view)
}

/// No hyphens at line breaks: an invoice must read exactly as it is.
fn no_hyphens(view: &gtk::TextView) {
    let buffer = view.buffer();
    let tag = gtk::TextTag::builder().name("exact").insert_hyphens(false).build();
    buffer.tag_table().add(&tag);
    buffer.connect_changed(move |b| b.apply_tag(&tag, &b.start_iter(), &b.end_iter()));
}

fn text_of(view: &gtk::TextView) -> String {
    let b = view.buffer();
    b.text(&b.start_iter(), &b.end_iter(), false).to_string()
}

/// Shows a result under an action: green when it went well, red when not.
fn say(status: &gtk::Label, result: &Result<String, String>) {
    status.set_visible(true);
    status.remove_css_class("ok");
    status.remove_css_class("error");
    match result {
        Ok(text) => {
            status.set_text(text);
            status.add_css_class("ok");
        }
        Err(e) => {
            status.set_text(&format!("{}: {e}", ts("Error", "Error")));
            status.add_css_class("error");
        }
    }
}

fn busy(status: &gtk::Label, text: &str) {
    status.set_visible(true);
    status.remove_css_class("ok");
    status.remove_css_class("error");
    status.set_text(text);
}

/// An amount as typed: a plain number is in the chain's coin.
fn amount(text: &str) -> Result<Money, String> {
    let t = text.trim().replace(',', ".");
    if t.is_empty() {
        return Err(ts("the amount is missing", "falta el monto").into());
    }
    if t.chars().any(|c| c.is_alphabetic()) {
        money::parse(&t)
    } else {
        money::parse(&format!("{t} MRMR"))
    }
}

/// Asks before something that moves money; `then` runs only on yes.
fn confirm(ctx: &Rc<Ctx>, question: String, detail: String, yes: &str, then: impl FnOnce() + 'static) {
    let dialog = gtk::AlertDialog::builder()
        .message(question)
        .detail(detail)
        .buttons([ts("Cancel", "Cancelar"), yes])
        .cancel_button(0)
        .default_button(1)
        .modal(true)
        .build();
    let window = ctx.window.borrow().clone();
    glib::spawn_future_local(async move {
        if let Ok(1) = dialog.choose_future(window.as_ref()).await {
            then();
        }
    });
}

// ----- the window -----

struct View {
    status: gtk::Label,
    network: RefCell<String>,
    stack: gtk::Stack,
    // Account
    balance: gtk::Label,
    held: gtk::Label,
    address: gtk::Label,
    // Himemaru
    private: gtk::Label,
    notes: gtk::Label,
    reserve: gtk::Label,
    // Names
    names: gtk::Box,
}

fn build(app: &gtk::Application, ctx: Rc<Ctx>) {
    if let Some(display) = gtk::gdk::Display::default() {
        let css = gtk::CssProvider::new();
        #[allow(deprecated)]
        css.load_from_data(CSS);
        gtk::style_context_add_provider_for_display(&display, &css, gtk::STYLE_PROVIDER_PRIORITY_APPLICATION);
        gtk::Settings::for_display(&display).set_gtk_application_prefer_dark_theme(true);
    }
    let window = gtk::ApplicationWindow::builder().application(app).title("Murimaru").default_width(760).default_height(640).build();
    *ctx.window.borrow_mut() = Some(window.clone());

    let stack = gtk::Stack::new();
    stack.set_transition_type(gtk::StackTransitionType::Crossfade);
    let switcher = gtk::StackSwitcher::builder().stack(&stack).build();
    let header = gtk::HeaderBar::new();
    header.set_title_widget(Some(&switcher));
    window.set_titlebar(Some(&header));

    let status = label(ts("Reaching the chain...", "Llegando a la cadena..."), &["dim"]);
    status.set_margin_start(16);
    status.set_margin_end(16);
    status.set_margin_top(6);
    status.set_margin_bottom(8);

    let view = Rc::new(View {
        status: status.clone(),
        network: RefCell::new(String::new()),
        stack: stack.clone(),
        balance: label("–", &["big"]),
        held: label("", &["dim"]),
        address: label("", &["mono"]),
        private: label("–", &["big"]),
        notes: label("", &["dim"]),
        reserve: label("", &["dim"]),
        names: vbox(6),
    });

    stack.add_titled(&scrolled(account_page(&ctx, &view)), Some("account"), ts("Account", "Cuenta"));
    stack.add_titled(&scrolled(himemaru_page(&ctx, &view)), Some("himemaru"), "Himemaru");
    stack.add_titled(&scrolled(names_page(&ctx, &view)), Some("names"), ts("Names", "Nombres"));
    stack.set_sensitive(false);

    let root = vbox(0);
    stack.set_vexpand(true);
    root.append(&stack);
    root.append(&gtk::Separator::new(gtk::Orientation::Horizontal));
    root.append(&status);
    window.set_child(Some(&root));
    window.present();

    connect(&ctx, &view);
}

fn scrolled(child: gtk::Box) -> gtk::ScrolledWindow {
    child.set_margin_start(18);
    child.set_margin_end(18);
    child.set_margin_top(16);
    child.set_margin_bottom(16);
    let s = gtk::ScrolledWindow::new();
    s.set_hscrollbar_policy(gtk::PolicyType::Never);
    s.set_child(Some(&child));
    s
}

/// Reaches the chain, then fills the window and keeps it up to date.
fn connect(ctx: &Rc<Ctx>, view: &Rc<View>) {
    let (dir, file, create, options) = (ctx.dir.clone(), ctx.account_file.clone(), ctx.create, ctx.options.clone());
    let (ctx2, view2) = (ctx.clone(), view.clone());
    ctx.work(
        async move {
            let args = Args::from_args(options)?;
            let chain = crate::open_chain(&args, &dir, &file, create).await?;
            let purse = PrivateWallet::load(&chain, &dir)?;
            let name = chain.methods().system_chain().await.unwrap_or_default();
            Ok((chain, purse, name))
        },
        move |result| match result {
            Ok((chain, purse, name)) => {
                view2.address.set_text(&chain.address());
                *ctx2.live.borrow_mut() = Some(Rc::new(Live { chain, purse: Arc::new(Mutex::new(purse)) }));
                view2.stack.set_sensitive(true);
                view2.status.set_text(&name);
                *view2.network.borrow_mut() = name;
                refresh(&ctx2, &view2);
                let (ctx3, view3) = (ctx2.clone(), view2.clone());
                glib::timeout_add_seconds_local(REFRESH_SECS, move || {
                    refresh(&ctx3, &view3);
                    glib::ControlFlow::Continue
                });
            }
            Err(e) => {
                view2.status.add_css_class("error");
                view2.status.set_text(&t!(
                    "Could not reach the chain: {e}. Close the window and try again in a while.",
                    "No se pudo llegar a la cadena: {e}. Cerrá la ventana y probá de nuevo en un rato."
                ));
            }
        },
    );
}

/// What a refresh brings.
struct Snapshot {
    block: u64,
    finalized: u64,
    free: u128,
    reserved: u128,
    private: u128,
    notes: usize,
    reserve_notes: u32,
    reserve_total: u128,
    names: Vec<(String, String, u64)>,
}

fn refresh(ctx: &Rc<Ctx>, view: &Rc<View>) {
    let Some(live) = ctx.live() else { return };
    let (chain, purse) = (live.chain.clone(), live.purse.clone());
    let view = view.clone();
    ctx.work(
        async move {
            let account = chain.account();
            let info: Option<AccountInfo> = chain.read("System", "Account", vec![bytes(account)]).await?;
            let (free, reserved) = info.map(|i| (i.data.free, i.data.reserved)).unwrap_or((0, 0));
            // The private wallet may be busy with a payment: then its numbers wait for the next refresh.
            let (private, notes) = match purse.try_lock() {
                Ok(mut p) => {
                    p.refresh(&chain).await?;
                    (p.balance(), p.coins().len())
                }
                Err(_) => (u128::MAX, 0),
            };
            let all: Vec<(Vec<u8>, StoredName)> = chain.read_map("Names", "Names", 5_000).await?;
            let mut names: Vec<(String, String, u64)> = all
                .into_iter()
                .filter(|(_, n)| n.owner == account)
                .map(|(label, n)| {
                    let label = String::from_utf8_lossy(&label).to_string();
                    let (target, ext) = match n.primary {
                        Ext::Muri => (n.muri.as_ref(), "muri"),
                        Ext::Maru => (n.maru.as_ref(), "maru"),
                    };
                    let target = target
                        .and_then(|b| <[u8; 35]>::try_from(b.as_slice()).ok())
                        .and_then(|b| mr_addr::Address::from_bytes(b).ok())
                        .map(|a| format!("{a}.{ext}32"))
                        .unwrap_or_default();
                    (full_name(&label, &n), target, n.expires)
                })
                .collect();
            names.sort();
            Ok(Snapshot {
                block: chain.block().await?,
                finalized: chain.finalized().await?,
                free,
                reserved,
                private,
                notes,
                reserve_notes: chain.note_count().await?,
                reserve_total: chain.hidden().await?,
                names,
            })
        },
        move |result| match result {
            Ok(s) => show(&view, &s),
            Err(e) => {
                view.status.add_css_class("error");
                view.status.set_text(&t!("Lost the chain for a moment: {e}", "Se perdió la cadena un momento: {e}"));
            }
        },
    );
}

fn show(view: &View, s: &Snapshot) {
    view.status.remove_css_class("error");
    let network = view.network.borrow().clone();
    view.status.set_text(&t!(
        "{network} · block {} · final up to {}",
        "{network} · bloque {} · firme hasta {}",
        s.block,
        s.finalized
    ));
    view.balance.set_text(&Money(s.free).to_string());
    view.held.set_visible(s.reserved > 0);
    view.held.set_text(&if s.reserved > 0 {
        t!("Held in deposits: {}", "Retenido en depósitos: {}", Money(s.reserved))
    } else {
        String::new()
    });
    if s.private != u128::MAX {
        view.private.set_text(&Money(s.private).to_string());
        view.notes.set_text(&match s.notes {
            1 => ts(
                "In 1 note. A payment spends two notes: receive another payment or deposit before paying.",
                "En 1 nota. Un pago gasta dos notas: recibí otro pago o depositá antes de pagar.",
            )
            .to_string(),
            n => t!("In {n} notes.", "En {n} notas."),
        });
    }
    view.reserve.remove_css_class("error");
    if s.reserve_notes < RESERVE_NEEDED {
        view.reserve.add_css_class("error");
        view.reserve.set_text(&t!(
            "The reserve has {} notes ({} in total). A private payment needs {RESERVE_NEEDED} to hide among: until then, paying and withdrawing fail. Deposits split into many notes fill it.",
            "La reserva tiene {} notas ({} en total). Un pago privado necesita {RESERVE_NEEDED} entre las que esconderse: hasta entonces, pagar y retirar fallan. Los depósitos partidos en muchas notas la llenan.",
            s.reserve_notes,
            Money(s.reserve_total)
        ));
    } else {
        view.reserve.set_text(&t!(
            "The reserve has {} notes ({} in total).",
            "La reserva tiene {} notas ({} en total).",
            s.reserve_notes,
            Money(s.reserve_total)
        ));
    }
    while let Some(child) = view.names.first_child() {
        view.names.remove(&child);
    }
    if s.names.is_empty() {
        view.names.append(&label(ts("This account holds no name yet.", "Esta cuenta todavía no tiene nombres."), &["dim"]));
    }
    for (name, target, expires) in &s.names {
        let row = vbox(2);
        row.append(&label(name, &["heading"]));
        if !target.is_empty() {
            let t = label(target, &["mono", "dim"]);
            t.set_selectable(true);
            row.append(&t);
        }
        let left = expires.saturating_sub(s.block);
        row.append(&label(
            &t!(
                "Valid until block {expires} (about {} days).",
                "Vale hasta el bloque {expires} (unos {} días).",
                left * 6 / 86_400
            ),
            &["dim"],
        ));
        view.names.append(&row);
    }
}

// ----- Account -----

fn account_page(ctx: &Rc<Ctx>, view: &Rc<View>) -> gtk::Box {
    let page = vbox(14);
    let top = card(ts("Balance", "Saldo"));
    top.append(&view.balance);
    top.append(&view.held);
    view.address.set_selectable(true);
    view.address.set_wrap_mode(gtk::pango::WrapMode::Char);
    let copy = button(ts("Copy address", "Copiar dirección"));
    copy.set_halign(gtk::Align::Start);
    let address = view.address.clone();
    copy.connect_clicked(move |b| b.clipboard().set_text(&address.text()));
    top.append(&label(ts("Your address, to receive in the open:", "Tu dirección, para recibir a la vista:"), &["dim"]));
    top.append(&view.address);
    top.append(&copy);
    page.append(&top);

    let send = card(ts("Send", "Enviar"));
    let to = entry(ts("Destination account (tT…)", "Cuenta de destino (tT…)"));
    let how_much = entry(ts("Amount, e.g. 5", "Monto, por ejemplo 5"));
    let go = button(ts("Send", "Enviar"));
    go.add_css_class("suggested-action");
    go.set_halign(gtk::Align::Start);
    let status = status_line();
    send.append(&to);
    send.append(&how_much);
    send.append(&go);
    send.append(&status);
    send.append(&label(
        ts(
            "A payment from the account is public: the explorer shows who sent how much to whom. To pay without that, use Himemaru.",
            "Un pago desde la cuenta es público: el explorador muestra quién mandó cuánto a quién. Para pagar sin eso, usá Himemaru.",
        ),
        &["dim"],
    ));
    page.append(&send);

    let (ctx2, view2) = (ctx.clone(), view.clone());
    go.connect_clicked(move |go| {
        let Some(live) = ctx2.live() else { return };
        let target = match crate::account::parse(to.text().trim(), live.chain.network()) {
            Ok(a) => a,
            Err(e) => return say(&status, &Err(e)),
        };
        let m = match amount(&how_much.text()) {
            Ok(m) => m,
            Err(e) => return say(&status, &Err(e)),
        };
        let shown = crate::account::show(target, live.chain.network());
        let (ctx3, view3, status, go, to, how_much) = (ctx2.clone(), view2.clone(), status.clone(), go.clone(), to.clone(), how_much.clone());
        confirm(&ctx2, t!("Send {m}?", "¿Enviar {m}?"), t!("To {shown}. It cannot be undone.", "A {shown}. No se puede deshacer."), ts("Send", "Enviar"), move || {
            go.set_sensitive(false);
            busy(&status, ts("Sending...", "Enviando..."));
            let chain = live.chain.clone();
            let shown2 = shown.clone();
            ctx3.clone().work(
                async move {
                    let to = Value::unnamed_variant("Id", [bytes(target)]);
                    chain.call(Call("Balances", "transfer_keep_alive", vec![to, Value::u128(m.0)])).await?;
                    Ok(t!("Sent {m} to {shown2}.", "Enviados {m} a {shown2}."))
                },
                move |r| {
                    go.set_sensitive(true);
                    if r.is_ok() {
                        to.set_text("");
                        how_much.set_text("");
                    }
                    say(&status, &r);
                    refresh(&ctx3, &view3);
                },
            );
        });
    });
    page
}

// ----- Himemaru -----

fn himemaru_page(ctx: &Rc<Ctx>, view: &Rc<View>) -> gtk::Box {
    let page = vbox(14);
    let top = card(ts("Private balance", "Saldo privado"));
    top.append(&view.private);
    top.append(&view.notes);
    top.append(&view.reserve);
    page.append(&top);

    // Deposit
    let deposit = card(ts("Deposit into Himemaru", "Depositar en Himemaru"));
    let how_much = entry(ts("Amount, e.g. 10", "Monto, por ejemplo 10"));
    let split_row = hbox(8);
    let split = gtk::SpinButton::with_range(1.0, 16.0, 1.0);
    split.set_value(2.0);
    split_row.append(&inline(ts("Split into notes:", "Partir en notas:")));
    split_row.append(&split);
    let go = button(ts("Deposit", "Depositar"));
    go.set_halign(gtk::Align::Start);
    let status = status_line();
    deposit.append(&how_much);
    deposit.append(&split_row);
    deposit.append(&go);
    deposit.append(&status);
    deposit.append(&label(
        ts(
            "The deposit is seen (who, how much); what you do with it afterwards is not. A payment spends two notes, so keep at least two.",
            "El depósito se ve (quién, cuánto); lo que hagas después con él, no. Un pago gasta dos notas, así que conservá al menos dos.",
        ),
        &["dim"],
    ));
    page.append(&deposit);
    {
        let (ctx, view) = (ctx.clone(), view.clone());
        go.connect_clicked(move |go| {
            let Some(live) = ctx.live() else { return };
            let m = match amount(&how_much.text()) {
                Ok(m) => m,
                Err(e) => return say(&status, &Err(e)),
            };
            let parts = split.value_as_int().max(1) as usize;
            go.set_sensitive(false);
            busy(&status, ts("Depositing...", "Depositando..."));
            let (chain, purse) = (live.chain.clone(), live.purse.clone());
            let (go, status, view, ctx2, how_much) = (go.clone(), status.clone(), view.clone(), ctx.clone(), how_much.clone());
            ctx.work(
                async move {
                    let mut p = purse.lock().await;
                    p.shield(&chain, himemaru::val(Amount(m.0))?, parts).await?;
                    Ok(t!("Deposited {m} in {parts} notes.", "Depositados {m} en {parts} notas."))
                },
                move |r| {
                    go.set_sensitive(true);
                    if r.is_ok() {
                        how_much.set_text("");
                    }
                    say(&status, &r);
                    refresh(&ctx2, &view);
                },
            );
        });
    }

    // Receive
    let receive = card(ts("Receive privately", "Cobrar en privado"));
    receive.append(&label(
        ts(
            "Each payment uses a new invoice: give one to whoever pays you. It is long because it carries post-quantum keys; save it as a file to send it.",
            "Cada pago usa una factura nueva: dale una a quien te paga. Es larga porque lleva claves poscuánticas; guardala como archivo para mandarla.",
        ),
        &["dim"],
    ));
    let (inv_scroll, inv_view) = text_area(false, 90);
    let new = button(ts("New invoice", "Nueva factura"));
    let copy = button(ts("Copy", "Copiar"));
    let save = button(ts("Save as file...", "Guardar como archivo..."));
    copy.set_sensitive(false);
    save.set_sensitive(false);
    let row = hbox(8);
    row.append(&new);
    row.append(&copy);
    row.append(&save);
    let inv_status = status_line();
    receive.append(&row);
    receive.append(&inv_scroll);
    receive.append(&inv_status);
    page.append(&receive);
    {
        let ctx2 = ctx.clone();
        let (inv_view, copy, save, inv_status) = (inv_view.clone(), copy.clone(), save.clone(), inv_status.clone());
        new.connect_clicked(move |new| {
            let Some(live) = ctx2.live() else { return };
            new.set_sensitive(false);
            let (chain, purse, dir) = (live.chain.clone(), live.purse.clone(), ctx2.dir.clone());
            let (new, inv_view, copy, save, inv_status) = (new.clone(), inv_view.clone(), copy.clone(), save.clone(), inv_status.clone());
            ctx2.work(
                async move {
                    let mut p = purse.lock().await;
                    let (slot, invoice) = p.invoice(&chain)?;
                    let text = invoice.to_string();
                    crate::store::write_private(&dir.join(format!("invoice-{slot}.txt")), &format!("{text}\n"))?;
                    Ok((slot, text))
                },
                move |r| {
                    new.set_sensitive(true);
                    match r {
                        Ok((slot, text)) => {
                            inv_view.buffer().set_text(&text);
                            copy.set_sensitive(true);
                            save.set_sensitive(true);
                            say(&inv_status, &Ok(t!("Invoice {slot}: good for one payment.", "Factura {slot}: sirve para un solo pago.")));
                        }
                        Err(e) => say(&inv_status, &Err(e)),
                    }
                },
            );
        });
    }
    {
        let inv_view = inv_view.clone();
        copy.connect_clicked(move |b| b.clipboard().set_text(&text_of(&inv_view)));
    }
    {
        let (ctx2, inv_view, inv_status) = (ctx.clone(), inv_view.clone(), inv_status.clone());
        save.connect_clicked(move |_| {
            let dialog = gtk::FileDialog::builder().title(ts("Save the invoice", "Guardar la factura")).initial_name("invoice.txt").modal(true).build();
            let (window, text, inv_status) = (ctx2.window.borrow().clone(), text_of(&inv_view), inv_status.clone());
            glib::spawn_future_local(async move {
                if let Ok(file) = dialog.save_future(window.as_ref()).await {
                    if let Some(path) = file.path() {
                        let r = std::fs::write(&path, format!("{text}\n"))
                            .map(|_| t!("Saved in {}.", "Guardada en {}.", path.display()))
                            .map_err(|e| e.to_string());
                        say(&inv_status, &r);
                    }
                }
            });
        });
    }

    // Pay
    let pay = card(ts("Pay privately", "Pagar en privado"));
    pay.append(&label(ts("Paste the invoice (tH…) or open the file that holds it.", "Pegá la factura (tH…) o abrí el archivo que la tiene."), &["dim"]));
    let (pay_scroll, pay_view) = text_area(true, 80);
    let open = button(ts("Open file...", "Abrir archivo..."));
    open.set_halign(gtk::Align::Start);
    let pay_amount = entry(ts("Amount, e.g. 2", "Monto, por ejemplo 2"));
    let pay_go = button(ts("Pay", "Pagar"));
    pay_go.add_css_class("suggested-action");
    pay_go.set_halign(gtk::Align::Start);
    let pay_status = status_line();
    pay.append(&pay_scroll);
    pay.append(&open);
    pay.append(&pay_amount);
    pay.append(&pay_go);
    pay.append(&pay_status);
    page.append(&pay);
    {
        let (ctx2, pay_view, pay_status) = (ctx.clone(), pay_view.clone(), pay_status.clone());
        open.connect_clicked(move |_| {
            let dialog = gtk::FileDialog::builder().title(ts("Open an invoice", "Abrir una factura")).modal(true).build();
            let (window, pay_view, pay_status) = (ctx2.window.borrow().clone(), pay_view.clone(), pay_status.clone());
            glib::spawn_future_local(async move {
                if let Ok(file) = dialog.open_future(window.as_ref()).await {
                    if let Some(path) = file.path() {
                        // An invoice is about 8 KB: a big file is not one.
                        match std::fs::metadata(&path).map(|m| m.len()) {
                            Ok(n) if n <= 64 * 1024 => match std::fs::read_to_string(&path) {
                                Ok(text) => pay_view.buffer().set_text(text.trim()),
                                Err(e) => say(&pay_status, &Err(e.to_string())),
                            },
                            Ok(_) => say(&pay_status, &Err(ts("that file is too big to be an invoice", "ese archivo es demasiado grande para ser una factura").into())),
                            Err(e) => say(&pay_status, &Err(e.to_string())),
                        }
                    }
                }
            });
        });
    }
    {
        let (ctx2, view2) = (ctx.clone(), view.clone());
        pay_go.connect_clicked(move |go| {
            let Some(live) = ctx2.live() else { return };
            let text = text_of(&pay_view);
            if let Err(e) = himemaru::read_invoice(&text, &live.chain) {
                return say(&pay_status, &Err(e));
            }
            let m = match amount(&pay_amount.text()) {
                Ok(m) => m,
                Err(e) => return say(&pay_status, &Err(e)),
            };
            let (ctx3, view3, status, go, pay_view, pay_amount) = (ctx2.clone(), view2.clone(), pay_status.clone(), go.clone(), pay_view.clone(), pay_amount.clone());
            confirm(
                &ctx2,
                t!("Pay {m} privately?", "¿Pagar {m} en privado?"),
                ts("To the invoice you gave. It cannot be undone.", "A la factura que diste. No se puede deshacer.").into(),
                ts("Pay", "Pagar"),
                move || {
                    go.set_sensitive(false);
                    busy(&status, ts("Building the proof (it may take a few seconds)...", "Armando la prueba (puede tardar unos segundos)..."));
                    let (chain, purse) = (live.chain.clone(), live.purse.clone());
                    ctx3.clone().work(
                        async move {
                            let invoice = himemaru::read_invoice(&text, &chain)?;
                            let mut p = purse.lock().await;
                            let rest = p.spend(&chain, mr_himemaru::wallet::Target::Invoice(&invoice), himemaru::val(Amount(m.0))?).await?;
                            Ok(t!("Paid {m} privately. Change: {}.", "Pagados {m} en privado. Vuelto: {}.", Money(rest.into())))
                        },
                        move |r| {
                            go.set_sensitive(true);
                            if r.is_ok() {
                                pay_view.buffer().set_text("");
                                pay_amount.set_text("");
                            }
                            say(&status, &r);
                            refresh(&ctx3, &view3);
                        },
                    );
                },
            );
        });
    }

    // Withdraw
    let withdraw = card(ts("Withdraw to an account", "Retirar a una cuenta"));
    let w_amount = entry(ts("Amount, e.g. 3", "Monto, por ejemplo 3"));
    let w_to = entry(ts("Account (tT…); empty: your own", "Cuenta (tT…); vacío: la tuya"));
    let w_go = button(ts("Withdraw", "Retirar"));
    w_go.set_halign(gtk::Align::Start);
    let w_status = status_line();
    withdraw.append(&w_amount);
    withdraw.append(&w_to);
    withdraw.append(&w_go);
    withdraw.append(&w_status);
    page.append(&withdraw);
    {
        let (ctx2, view2) = (ctx.clone(), view.clone());
        w_go.connect_clicked(move |go| {
            let Some(live) = ctx2.live() else { return };
            let m = match amount(&w_amount.text()) {
                Ok(m) => m,
                Err(e) => return say(&w_status, &Err(e)),
            };
            let to = match w_to.text().trim() {
                "" => live.chain.account(),
                t => match crate::account::parse(t, live.chain.network()) {
                    Ok(a) => a,
                    Err(e) => return say(&w_status, &Err(e)),
                },
            };
            let shown = crate::account::show(to, live.chain.network());
            let (ctx3, view3, status, go, w_amount, w_to) = (ctx2.clone(), view2.clone(), w_status.clone(), go.clone(), w_amount.clone(), w_to.clone());
            confirm(&ctx2, t!("Withdraw {m}?", "¿Retirar {m}?"), t!("To {shown}. The account receiving it is seen.", "A {shown}. La cuenta que lo recibe se ve."), ts("Withdraw", "Retirar"), move || {
                go.set_sensitive(false);
                busy(&status, ts("Building the proof (it may take a few seconds)...", "Armando la prueba (puede tardar unos segundos)..."));
                let (chain, purse) = (live.chain.clone(), live.purse.clone());
                ctx3.clone().work(
                    async move {
                        let mut p = purse.lock().await;
                        let rest = p.spend(&chain, mr_himemaru::wallet::Target::Account(to), himemaru::val(Amount(m.0))?).await?;
                        Ok(t!("Withdrew {m} to {shown}. Private change: {}.", "Retirados {m} a {shown}. Vuelto privado: {}.", Money(rest.into())))
                    },
                    move |r| {
                        go.set_sensitive(true);
                        if r.is_ok() {
                            w_amount.set_text("");
                            w_to.set_text("");
                        }
                        say(&status, &r);
                        refresh(&ctx3, &view3);
                    },
                );
            });
        });
    }
    page
}

// ----- Names -----

/// Yearly price of a label, with the network's rules.
fn price(name: &str) -> Option<(u128, bool)> {
    let (label, _) = crate::visit::parse_name(name).ok()?;
    let params = mr_chain::params::Params::mainnet([0; 32], [0; 32]);
    // Three letters or fewer go by auction.
    let auction = label.as_str().chars().count() <= 3;
    Some((mr_chain::names::yearly_price(&params.names, &label, false), auction))
}

fn names_page(ctx: &Rc<Ctx>, view: &Rc<View>) -> gtk::Box {
    let page = vbox(14);
    let mine = card(ts("Your names", "Tus nombres"));
    mine.append(&view.names);
    page.append(&mine);

    let reg = card(ts("Register a name", "Registrar un nombre"));
    let row = hbox(8);
    let name = entry(ts("name", "nombre"));
    let ext = gtk::DropDown::from_strings(&[".muri", ".maru"]);
    row.append(&name);
    row.append(&ext);
    let years_row = hbox(8);
    let years = gtk::SpinButton::with_range(1.0, 10.0, 1.0);
    years.set_value(1.0);
    years_row.append(&inline(ts("Years:", "Años:")));
    years_row.append(&years);
    let cost = label("", &["dim"]);
    cost.set_visible(false);
    let go = button(ts("Register", "Registrar"));
    go.set_halign(gtk::Align::Start);
    let status = status_line();
    reg.append(&row);
    reg.append(&years_row);
    reg.append(&cost);
    reg.append(&go);
    reg.append(&status);
    reg.append(&label(
        ts(
            "It points to the site of this wallet's folder (murimaru service publishes it). Registering takes about a minute and a half: first a commitment that does not reveal the name, then the registration.",
            "Apunta al sitio de la carpeta de esta billetera (murimaru service lo publica). Registrar tarda un minuto y medio: primero un compromiso que no revela el nombre, después el registro.",
        ),
        &["dim"],
    ));
    page.append(&reg);

    let full = {
        let (name, ext) = (name.clone(), ext.clone());
        Rc::new(move || {
            let e = if ext.selected() == 1 { "maru" } else { "muri" };
            format!("{}.{e}", name.text().trim().to_lowercase())
        })
    };
    let update_cost = {
        let (full, years, cost) = (full.clone(), years.clone(), cost.clone());
        Rc::new(move || {
            let n = full();
            cost.set_visible(!n.starts_with('.'));
            cost.set_text(&match price(&n) {
                _ if n.starts_with('.') => String::new(),
                Some((_, true)) => ts("Names of three letters or fewer go by auction.", "Los nombres de tres letras o menos van por subasta.").into(),
                Some((yearly, false)) => {
                    let y = years.value_as_int().max(1) as u128;
                    t!("{n}: {} a year, {} in total.", "{n}: {} por año, {} en total.", Money(yearly), Money(yearly * y))
                }
                None => ts("Letters, digits and hyphens only.", "Solo letras, números y guiones.").into(),
            });
        })
    };
    {
        let u = update_cost.clone();
        name.connect_changed(move |_| u());
        let u = update_cost.clone();
        ext.connect_selected_notify(move |_| u());
        let u = update_cost.clone();
        years.connect_value_changed(move |_| u());
    }

    let running = Rc::new(Cell::new(false));
    let (ctx2, view2) = (ctx.clone(), view.clone());
    go.connect_clicked(move |go| {
        let Some(live) = ctx2.live() else { return };
        let n = full();
        let y = years.value_as_int().max(1) as u64;
        match price(&n) {
            Some((_, false)) => {}
            Some((_, true)) => return say(&status, &Err(ts("names of three letters or fewer go by auction", "los nombres de tres letras o menos van por subasta").into())),
            None => return say(&status, &Err(ts("that is not a valid name", "ese no es un nombre válido").into())),
        }
        if running.get() {
            return;
        }
        let (ctx3, view3, status, go, running) = (ctx2.clone(), view2.clone(), status.clone(), go.clone(), running.clone());
        let total = price(&n).map(|(p, _)| Money(p * u128::from(y))).unwrap_or(Money(0));
        confirm(&ctx2, t!("Register {n}?", "¿Registrar {n}?"), t!("For {y} year(s), {total}.", "Por {y} año(s), {total}."), ts("Register", "Registrar"), move || {
            running.set(true);
            go.set_sensitive(false);
            busy(&status, ts("Publishing the commitment...", "Publicando el compromiso..."));
            let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<String>();
            {
                let status = status.clone();
                glib::spawn_future_local(async move {
                    while let Some(line) = rx.recv().await {
                        busy(&status, &line);
                    }
                });
            }
            let (chain, dir) = (live.chain.clone(), ctx3.dir.clone());
            ctx3.clone().work(
                async move {
                    let say = move |line: String| {
                        let _ = tx.send(line);
                    };
                    let address = crate::register_name(&chain, &dir, &n, y, None, &say).await?;
                    Ok(t!("{n} is yours and points to {address}.muri32", "{n} es tuyo y apunta a {address}.muri32"))
                },
                move |r| {
                    running.set(false);
                    go.set_sensitive(true);
                    say(&status, &r);
                    refresh(&ctx3, &view3);
                },
            );
        });
    });
    page
}
