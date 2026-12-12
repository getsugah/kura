//! Interface GTK4 / libadwaita de Kura.

use crate::importer;
use crate::session::{self, Agent, Askpass, Status};
use crate::vault::{self, Key, Machine, Vault};
use adw::prelude::*;
use gtk::{gdk, gio, glib, pango};
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::rc::Rc;
use std::time::{Duration, Instant};
use vte::prelude::*;
use zeroize::Zeroize;

#[path = "files.rs"]
mod files;
#[path = "agentui.rs"]
mod agentui;

/// Signal d'arrêt reçu (voir build()).
static STOP: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// `kura --background` : démarrer sans afficher la fenêtre.
pub static BACKGROUND: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

thread_local! {
    static CURRENT: RefCell<Option<Rc<App>>> = const { RefCell::new(None) };
}

/// `kura --revoke` (relayé à l'instance principale par GApplication / D-Bus).
pub fn cli_revoke() {
    CURRENT.with(|c| {
        if let Some(a) = c.borrow().as_ref() {
            a.revoke_all(true);
        }
    });
}

pub struct App {
    /// mode démonstration (KURA_DEMO=1) : coffre en mémoire, jamais enregistré
    demo: bool,
    app: adw::Application,
    // agent SSH central
    prefs: RefCell<crate::prefs::Prefs>,
    central: RefCell<Option<crate::central::Central>>,
    confirm_tx: std::sync::mpsc::Sender<crate::central::ConfirmReq>,
    confirm_rx: std::sync::mpsc::Receiver<crate::central::ConfirmReq>,
    tray: RefCell<Option<ksni::blocking::Handle<crate::tray::Tray>>>,
    tray_tx: std::sync::mpsc::Sender<crate::tray::TrayEvent>,
    tray_rx: std::sync::mpsc::Receiver<crate::tray::TrayEvent>,
    logind: RefCell<Option<crate::logind::Watch>>,
    hold: RefCell<Option<gio::ApplicationHoldGuard>>,
    quitting: Cell<bool>,
    copied_secret: Cell<bool>,
    agent_btn: gtk::MenuButton,
    agent_pop: gtk::Box,
    lock_agent: gtk::Box,
    lock_agent_lbl: gtk::Label,
    lock_agent_btn: gtk::Button,
    win: adw::ApplicationWindow,
    toasts: adw::ToastOverlay,
    stack: gtk::Stack,
    // verrouillage
    lock_title: gtk::Label,
    lock_sub: gtk::Label,
    lock_pw: gtk::PasswordEntry,
    lock_pw2: gtk::PasswordEntry,
    lock_err: gtk::Label,
    lock_btn: gtk::Button,
    // état
    vault: RefCell<Option<Vault>>,
    password: RefCell<String>,
    agent: RefCell<Option<Agent>>,
    askpass: RefCell<Option<Askpass>>,
    status: RefCell<HashMap<String, Status>>,
    selected: RefCell<Option<String>>,
    idle: Cell<Instant>,
    lock_label: gtk::Label,
    // colonne machines
    list: gtk::ListBox,
    search: gtk::SearchEntry,
    n_key: gtk::Label,
    n_pw: gtk::Label,
    n_off: gtk::Label,
    // centre / fiche
    tabs: adw::TabView,
    center: gtk::Stack,
    detail: gtk::Box,
    // explorateur SFTP
    files: files::Panel,
}

fn lbl(text: &str, css: &[&str]) -> gtk::Label {
    let l = gtk::Label::new(Some(text));
    l.set_xalign(0.0);
    for c in css {
        l.add_css_class(c);
    }
    l
}

fn btn(text: &str, css: &[&str]) -> gtk::Button {
    let b = gtk::Button::with_label(text);
    b.add_css_class("kbtn");
    for c in css {
        b.add_css_class(c);
    }
    b
}

pub fn build(app: &adw::Application) {
    let provider = gtk::CssProvider::new();
    provider.load_from_string(include_str!("style.css"));
    gtk::style_context_add_provider_for_display(
        &gdk::Display::default().expect("écran"),
        &provider,
        gtk::STYLE_PROVIDER_PRIORITY_APPLICATION,
    );
    adw::StyleManager::default().set_color_scheme(adw::ColorScheme::ForceDark);

    let win = adw::ApplicationWindow::builder()
        .application(app)
        .title("Kura")
        .default_width(1480)
        .default_height(900)
        .build();
    win.add_css_class("kura");

    // ---------------------------------------------------------------- écran de verrouillage
    let lock_title = lbl("", &["big"]);
    lock_title.set_xalign(0.5);
    let lock_sub = lbl("", &["sub"]);
    lock_sub.set_xalign(0.5);
    lock_sub.set_wrap(true);
    lock_sub.set_justify(gtk::Justification::Center);
    lock_sub.set_max_width_chars(46);
    let lock_pw = gtk::PasswordEntry::builder().show_peek_icon(true).placeholder_text("Mot de passe maître").build();
    let lock_pw2 = gtk::PasswordEntry::builder().show_peek_icon(true).placeholder_text("Confirme le mot de passe").build();
    let lock_err = lbl("", &["err"]);
    lock_err.set_xalign(0.5);
    let lock_btn = btn("Ouvrir le coffre", &["pri"]);
    let logo = lbl("蔵", &["logo-k"]);
    logo.set_xalign(0.5);
    logo.set_halign(gtk::Align::Center);
    logo.set_size_request(64, 64);
    logo.set_markup("<span size='xx-large'>蔵</span>");
    let card = gtk::Box::new(gtk::Orientation::Vertical, 12);
    card.add_css_class("lockcard");
    card.set_size_request(420, -1);
    for w in [logo.upcast_ref::<gtk::Widget>(), lock_title.upcast_ref(), lock_sub.upcast_ref(),
              lock_pw.upcast_ref(), lock_pw2.upcast_ref(), lock_err.upcast_ref(), lock_btn.upcast_ref()] {
        card.append(w);
    }
    let hint = lbl("Le coffre est chiffré (age + scrypt). Sans ce mot de passe, personne — même pas Kura — ne peut le lire.", &["hint"]);
    hint.set_wrap(true);
    hint.set_justify(gtk::Justification::Center);
    hint.set_max_width_chars(52);
    hint.set_xalign(0.5);
    card.append(&hint);
    let lock_page = gtk::Box::new(gtk::Orientation::Vertical, 0);
    lock_page.add_css_class("lock");
    card.set_valign(gtk::Align::Center);
    card.set_halign(gtk::Align::Center);
    card.set_vexpand(true);
    lock_page.append(&card);
    let lock_agent = gtk::Box::new(gtk::Orientation::Horizontal, 10);
    lock_agent.add_css_class("lock-agent");
    lock_agent.set_halign(gtk::Align::Center);
    lock_agent.set_margin_bottom(24);
    let lock_agent_lbl = lbl("", &["hint"]);
    let lock_agent_btn = btn("⛔ Révoquer toutes les clés", &["danger"]);
    lock_agent.append(&lock_agent_lbl);
    lock_agent.append(&lock_agent_btn);
    lock_agent.set_visible(false);
    lock_page.append(&lock_agent);

    // ---------------------------------------------------------------- en-tête
    let header = adw::HeaderBar::new();
    let tbox = gtk::Box::new(gtk::Orientation::Horizontal, 10);
    let k = lbl("蔵", &["logo-k"]);
    k.set_xalign(0.5);
    tbox.append(&k);
    tbox.append(&lbl("Kura", &["logo-name"]));
    tbox.append(&lbl("· tes connexions SSH", &["logo-sub"]));
    let lock_label = lbl("🔓 Coffre ouvert", &["vault-pill"]);
    lock_label.set_margin_start(14);
    tbox.append(&lock_label);
    let agent_pop = gtk::Box::new(gtk::Orientation::Vertical, 8);
    agent_pop.set_margin_top(10);
    agent_pop.set_margin_bottom(10);
    agent_pop.set_margin_start(10);
    agent_pop.set_margin_end(10);
    agent_pop.set_size_request(320, -1);
    let pop = gtk::Popover::new();
    pop.set_child(Some(&agent_pop));
    let agent_btn = gtk::MenuButton::builder().label("🔑 Agent").popover(&pop).build();
    agent_btn.add_css_class("agent-pill");
    agent_btn.set_margin_start(6);
    tbox.append(&agent_btn);
    header.pack_start(&tbox);
    header.set_title_widget(Some(&gtk::Label::new(None)));
    let b_lock = btn("🔒 Verrouiller", &[]);
    let b_export = btn("⤒ Exporter .kura", &[]);
    let b_keys = btn("🔑 Clés", &[]);
    let import_menu = gio::Menu::new();
    import_menu.append(Some("Depuis ce PC (~/.ssh, historique)…"), Some("win.import-pc"));
    import_menu.append(Some("Depuis un fichier .kura…"), Some("win.import-file"));
    let b_import = gtk::MenuButton::builder().label("⤓ Importer").menu_model(&import_menu).build();
    b_import.add_css_class("kbtn");
    header.pack_end(&b_lock);
    header.pack_end(&b_export);
    header.pack_end(&b_import);
    header.pack_end(&b_keys);

    // ---------------------------------------------------------------- colonne machines
    let side = gtk::Box::new(gtk::Orientation::Vertical, 0);
    side.add_css_class("side");
    side.set_size_request(330, -1);
    let search = gtk::SearchEntry::builder().placeholder_text("Rechercher une machine…").margin_start(14).margin_end(14).margin_top(14).margin_bottom(10).build();
    side.append(&search);
    let stats = gtk::Box::new(gtk::Orientation::Horizontal, 8);
    stats.set_homogeneous(true);
    stats.set_margin_start(14);
    stats.set_margin_end(14);
    stats.set_margin_bottom(6);
    let stat = |cls: &str, cap: &str| {
        let b = gtk::Box::new(gtk::Orientation::Vertical, 0);
        b.add_css_class("stat");
        b.add_css_class(cls);
        let n = lbl("0", &["num"]);
        b.append(&n);
        b.append(&lbl(cap, &["cap"]));
        stats.append(&b);
        n
    };
    let n_key = stat("g", "par clé");
    let n_pw = stat("y", "mot de passe");
    let n_off = stat("o", "hors ligne");
    side.append(&stats);
    let list = gtk::ListBox::new();
    list.add_css_class("machines");
    list.set_margin_start(10);
    list.set_margin_end(10);
    let sc = gtk::ScrolledWindow::builder().child(&list).vexpand(true).hscrollbar_policy(gtk::PolicyType::Never).build();
    side.append(&sc);
    let refresh = btn("↻ Vérifier toutes les machines", &[]);
    refresh.set_margin_start(14);
    refresh.set_margin_end(14);
    side.append(&refresh);
    let add = gtk::Button::with_label("＋ Ajouter une machine");
    add.add_css_class("add");
    side.append(&add);

    // ---------------------------------------------------------------- centre
    let tabs = adw::TabView::new();
    let tabbar = adw::TabBar::builder().view(&tabs).autohide(false).build();
    let term_area = gtk::Box::new(gtk::Orientation::Vertical, 0);
    term_area.append(&tabbar);
    tabs.set_vexpand(true);
    term_area.append(&tabs);
    let empty = gtk::Box::new(gtk::Orientation::Vertical, 10);
    empty.add_css_class("empty");
    empty.set_valign(gtk::Align::Fill);
    let ek = lbl("🖥️", &["k"]);
    ek.set_xalign(0.5);
    ek.set_vexpand(true);
    ek.set_valign(gtk::Align::End);
    let et = lbl("Aucun terminal ouvert", &["title"]);
    et.set_xalign(0.5);
    let es = lbl("Double-clique une machine, ou choisis-la puis « Ouvrir un terminal ».", &["hint"]);
    es.set_xalign(0.5);
    es.set_vexpand(true);
    es.set_valign(gtk::Align::Start);
    empty.append(&ek);
    empty.append(&et);
    empty.append(&es);
    let center = gtk::Stack::new();
    center.add_css_class("center");
    center.set_hexpand(true);
    center.add_named(&empty, Some("vide"));
    center.add_named(&term_area, Some("onglets"));

    // ---------------------------------------------------------------- fiche
    let detail = gtk::Box::new(gtk::Orientation::Vertical, 12);
    detail.set_margin_top(16);
    detail.set_margin_bottom(16);
    detail.set_margin_start(16);
    detail.set_margin_end(16);
    let det_sc = gtk::ScrolledWindow::builder().child(&detail).hscrollbar_policy(gtk::PolicyType::Never).build();
    det_sc.add_css_class("det");
    det_sc.set_size_request(350, -1);

    let files_panel = files::Panel::new();
    let vpaned = gtk::Paned::new(gtk::Orientation::Vertical);
    vpaned.set_start_child(Some(&center));
    vpaned.set_end_child(Some(&files_panel.root));
    vpaned.set_resize_end_child(false);
    vpaned.set_shrink_end_child(false);
    vpaned.set_position(470);
    vpaned.set_hexpand(true);
    let body = gtk::Box::new(gtk::Orientation::Horizontal, 0);
    body.append(&side);
    body.append(&vpaned);
    body.append(&det_sc);
    let main = gtk::Box::new(gtk::Orientation::Vertical, 0);
    main.append(&header);
    main.append(&body);
    body.set_vexpand(true);

    let lock_header = adw::HeaderBar::new();
    let lock_wrap = gtk::Box::new(gtk::Orientation::Vertical, 0);
    lock_wrap.append(&lock_header);
    lock_page.set_vexpand(true);
    lock_wrap.append(&lock_page);

    let stack = gtk::Stack::new();
    stack.set_transition_type(gtk::StackTransitionType::Crossfade);
    stack.add_named(&lock_wrap, Some("verrou"));
    stack.add_named(&main, Some("main"));
    let toasts = adw::ToastOverlay::new();
    toasts.set_child(Some(&stack));
    win.set_content(Some(&toasts));

    let (confirm_tx, confirm_rx) = std::sync::mpsc::channel();
    let (tray_tx, tray_rx) = std::sync::mpsc::channel();
    let a = Rc::new(App {
        demo: std::env::var_os("KURA_DEMO").is_some(),
        app: app.clone(),
        prefs: RefCell::new(crate::prefs::load()),
        central: RefCell::new(None),
        confirm_tx,
        confirm_rx,
        tray: RefCell::new(None),
        tray_tx,
        tray_rx,
        logind: RefCell::new(None),
        hold: RefCell::new(None),
        quitting: Cell::new(false),
        copied_secret: Cell::new(false),
        agent_btn: agent_btn.clone(),
        agent_pop,
        lock_agent,
        lock_agent_lbl,
        lock_agent_btn: lock_agent_btn.clone(),
        win: win.clone(),
        toasts,
        stack,
        lock_title,
        lock_sub,
        lock_pw,
        lock_pw2,
        lock_err,
        lock_btn: lock_btn.clone(),
        vault: RefCell::new(None),
        password: RefCell::new(String::new()),
        agent: RefCell::new(None),
        askpass: RefCell::new(None),
        status: RefCell::new(HashMap::new()),
        selected: RefCell::new(None),
        idle: Cell::new(Instant::now()),
        lock_label,
        list,
        search,
        n_key,
        n_pw,
        n_off,
        tabs,
        center,
        detail,
        files: files_panel,
    });
    a.connect_files();
    {
        let a2 = a.clone();
        pop.connect_show(move |_| a2.fill_agent_popover());
        let a2 = a.clone();
        lock_agent_btn.connect_clicked(move |_| a2.revoke_all(true));
    }

    // ---------------------------------------------------------------- signaux
    {
        let a2 = a.clone();
        lock_btn.connect_clicked(move |_| a2.try_unlock());
        let a2 = a.clone();
        a.lock_pw.connect_activate(move |_| a2.try_unlock());
        let a2 = a.clone();
        a.lock_pw2.connect_activate(move |_| a2.try_unlock());
    }
    {
        let a2 = a.clone();
        b_lock.connect_clicked(move |_| a2.lock());
        let a2 = a.clone();
        b_export.connect_clicked(move |_| a2.export_dialog());
        let a2 = a.clone();
        b_keys.connect_clicked(move |_| a2.keys_dialog());
        let a2 = a.clone();
        add.connect_clicked(move |_| a2.edit_dialog(None));
        let a2 = a.clone();
        refresh.connect_clicked(move |_| a2.probe_all());
    }
    {
        let act = gio::SimpleAction::new("import-pc", None);
        let a2 = a.clone();
        act.connect_activate(move |_, _| a2.import_pc_dialog());
        win.add_action(&act);
        let act = gio::SimpleAction::new("import-file", None);
        let a2 = a.clone();
        act.connect_activate(move |_, _| a2.import_file_dialog());
        win.add_action(&act);
    }
    {
        let a2 = a.clone();
        a.list.connect_row_selected(move |_, row| {
            *a2.selected.borrow_mut() = row.map(|r| r.widget_name().to_string());
            a2.render_detail();
        });
        let a2 = a.clone();
        a.list.connect_row_activated(move |_, row| {
            let id = row.widget_name().to_string();
            a2.open_terminal(&id);
        });
        let a2 = a.clone();
        a.search.connect_search_changed(move |_| a2.list.invalidate_filter());
        let a2 = a.clone();
        a.list.set_filter_func(move |row| {
            let q = a2.search.text().to_lowercase();
            if q.is_empty() { return true }
            let id = row.widget_name().to_string();
            let v = a2.vault.borrow();
            v.as_ref()
                .and_then(|v| v.machines.iter().find(|m| m.id == id))
                .map(|m| format!("{} {} {} {}", m.name, m.host, m.user, m.group).to_lowercase().contains(&q))
                .unwrap_or(true)
        });
        let a2 = a.clone();
        a.list.set_header_func(move |row, before| {
            let g = |r: &gtk::ListBoxRow| -> String {
                let id = r.widget_name().to_string();
                a2.vault.borrow().as_ref()
                    .and_then(|v| v.machines.iter().find(|m| m.id == id).map(|m| m.group.clone()))
                    .unwrap_or_default()
            };
            let mine = g(row);
            if before.map(|b| g(b)) != Some(mine.clone()) {
                let n = a2.vault.borrow().as_ref().map(|v| v.machines.iter().filter(|m| m.group == mine).count()).unwrap_or(0);
                let h = gtk::Box::new(gtk::Orientation::Horizontal, 0);
                let t = lbl(&(if mine.is_empty() { "SANS GROUPE".into() } else { mine.to_uppercase() }), &["grp"]);
                t.set_hexpand(true);
                h.append(&t);
                h.append(&lbl(&n.to_string(), &["grp"]));
                row.set_header(Some(&h));
            } else {
                row.set_header(None::<&gtk::Widget>);
            }
        });
    }
    {
        let a2 = a.clone();
        a.tabs.connect_n_pages_notify(move |t| {
            a2.center.set_visible_child_name(if t.n_pages() > 0 { "onglets" } else { "vide" });
        });
    }
    // inactivité → verrouillage auto
    {
        let keyc = gtk::EventControllerKey::new();
        keyc.set_propagation_phase(gtk::PropagationPhase::Capture);
        let a2 = a.clone();
        keyc.connect_key_pressed(move |_, _, _, _| {
            a2.idle.set(Instant::now());
            glib::Propagation::Proceed
        });
        win.add_controller(keyc);
        let mot = gtk::EventControllerMotion::new();
        let a2 = a.clone();
        mot.connect_motion(move |_, _, _| a2.idle.set(Instant::now()));
        win.add_controller(mot);
        let a2 = a.clone();
        glib::timeout_add_seconds_local(20, move || {
            a2.tick_autolock();
            glib::ControlFlow::Continue
        });
    }
    {
        let a2 = a.clone();
        win.connect_close_request(move |_| a2.on_close_request());
    }

    a.show_lock();
    CURRENT.with(|c| *c.borrow_mut() = Some(a.clone()));
    a.init_agent();
    // SIGTERM / SIGINT / SIGHUP (fin de session…) : arrêt propre, agents compris
    extern "C" fn on_signal(_: libc::c_int) {
        STOP.store(true, std::sync::atomic::Ordering::Relaxed);
    }
    for sig in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP] {
        unsafe { libc::signal(sig, on_signal as *const () as libc::sighandler_t) };
    }
    {
        let a2 = a.clone();
        glib::timeout_add_local(Duration::from_millis(200), move || {
            if STOP.load(std::sync::atomic::Ordering::Relaxed) {
                a2.quit_all();
                return glib::ControlFlow::Break;
            }
            glib::ControlFlow::Continue
        });
    }
    if a.demo {
        a.start_demo();
    }
    // NB : les gestionnaires de signaux tiennent des Rc<App> forts, donc l'App vit
    // aussi longtemps que la fenêtre (cf. leçon Musubi : jamais de Weak seul).
    let background = BACKGROUND.load(std::sync::atomic::Ordering::Relaxed) && a.central.borrow().is_some();
    if !background {
        win.present();
    }
}

impl App {
    fn toast(&self, msg: &str) {
        let t = adw::Toast::new(msg);
        t.set_timeout(4);
        self.toasts.add_toast(t);
    }

    // ================================================================ verrouillage
    fn show_lock(&self) {
        let exists = vault::vault_path().exists();
        if exists {
            self.lock_title.set_text("Kura est verrouillé");
            self.lock_sub.set_text("Entre ton mot de passe maître pour ouvrir le coffre.");
            self.lock_pw2.set_visible(false);
            self.lock_btn.set_label("Ouvrir le coffre");
        } else {
            self.lock_title.set_text("Bienvenue dans Kura");
            self.lock_sub.set_text("Choisis un mot de passe maître. Il chiffre tes machines, tes clés et tes mots de passe. Il ne peut pas être récupéré s'il est oublié.");
            self.lock_pw2.set_visible(true);
            self.lock_btn.set_label("Créer le coffre");
        }
        self.lock_pw.set_text("");
        self.lock_pw2.set_text("");
        self.lock_err.set_text("");
        self.stack.set_visible_child_name("verrou");
        self.lock_pw.grab_focus();
    }

    fn try_unlock(self: &Rc<Self>) {
        let pw = self.lock_pw.text().to_string();
        let creating = !vault::vault_path().exists();
        if creating {
            if pw.chars().count() < 8 {
                self.lock_err.set_text("Au moins 8 caractères, s'il te plaît.");
                return;
            }
            if pw != self.lock_pw2.text().as_str() {
                self.lock_err.set_text("Les deux mots de passe ne sont pas identiques.");
                return;
            }
        }
        self.lock_err.set_text("Déchiffrement…");
        self.lock_btn.set_sensitive(false);
        let a = self.clone();
        glib::spawn_future_local(async move {
            let pw2 = pw.clone();
            let res = gio::spawn_blocking(move || {
                let mut pw2 = pw2;
                let r = if creating {
                    let v = Vault::default();
                    vault::save(&v, &pw2).map(|_| v)
                } else {
                    vault::load(&pw2)
                };
                pw2.zeroize();
                r
            })
            .await
            .unwrap_or_else(|_| Err(vault::VaultError::Other("erreur interne".into())));
            a.lock_btn.set_sensitive(true);
            match res {
                Ok(v) => {
                    *a.password.borrow_mut() = pw;
                    a.opened(v, creating);
                }
                Err(e) => {
                    let mut pw = pw;
                    pw.zeroize();
                    a.lock_err.set_text(&e.to_string());
                    a.lock_pw.grab_focus();
                }
            }
        });
    }

    fn opened(self: &Rc<Self>, v: Vault, fresh: bool) {
        let mut agent = Agent::start();
        agent.load_keys(&v.keys);
        let askpass = Askpass::start(&agent.dir);
        if !agent.failed.is_empty() {
            self.toast(&format!("Clés non chargées (phrase de passe ?) : {}", agent.failed.join(", ")));
        }
        *self.agent.borrow_mut() = Some(agent);
        *self.askpass.borrow_mut() = Some(askpass);
        let empty = v.machines.is_empty();
        *self.vault.borrow_mut() = Some(v);
        self.idle.set(Instant::now());
        // le mot de passe maître ne reste pas dans les champs de saisie
        self.lock_pw.set_text("");
        self.lock_pw2.set_text("");
        self.stack.set_visible_child_name("main");
        self.rebuild_list();
        self.probe_all();
        self.agent_after_unlock();
        if (fresh || empty) && !self.demo {
            self.import_pc_dialog();
        }
    }

    fn lock(self: &Rc<Self>) {
        self.password.borrow_mut().zeroize();
        self.password.borrow_mut().clear();
        self.close_files();
        if let Some(mut ag) = self.agent.borrow_mut().take() { ag.stop() }
        if let Some(ap) = self.askpass.borrow_mut().take() { ap.clear() }
        *self.vault.borrow_mut() = None;
        *self.selected.borrow_mut() = None;
        // un mot de passe copié ne reste pas dans le presse-papiers
        if self.copied_secret.replace(false) {
            self.win.clipboard().set_text("");
        }
        self.rebuild_list();
        self.render_detail();
        self.show_lock();
        self.agent_after_vault_lock();
    }

    fn tick_autolock(self: &Rc<Self>) {
        let mins = match self.vault.borrow().as_ref() {
            Some(v) => v.settings.lock_minutes,
            None => return,
        };
        if mins == 0 {
            self.lock_label.set_text("🔓 Coffre ouvert");
            return;
        }
        let left = Duration::from_secs(mins as u64 * 60).saturating_sub(self.idle.get().elapsed());
        if left.is_zero() {
            self.lock();
            return;
        }
        self.lock_label.set_markup(&format!(
            "🔓 Coffre ouvert <span weight='500' foreground='#8aa6a3'>· se verrouille dans {} min</span>",
            left.as_secs().div_ceil(60)
        ));
    }

    /// Mode démo : inventaire réel de ce PC, coffre en mémoire seulement.
    fn start_demo(self: &Rc<Self>) {
        let found = importer::discover_machines();
        let keys = importer::discover_keys(&found);
        let mut v = Vault::default();
        let mut by_path = HashMap::new();
        let demo_agent = std::env::var("KURA_DEMO_AGENT").ok();
        for k in keys.into_iter().filter(|k| !k.protected) {
            by_path.insert(k.path.clone(), k.key.id.clone());
            let mut key = k.key;
            key.agent = demo_agent.is_some();
            key.confirm = demo_agent.as_deref() == Some("confirm");
            v.keys.push(key);
        }
        for f in found {
            let mut m = f.machine;
            m.key_id = f.key_path.as_ref().and_then(|p| by_path.get(p).cloned());
            v.machines.push(m);
        }
        let sel = std::env::var("KURA_DEMO_SELECT").ok().and_then(|q| {
            v.machines.iter().find(|m| m.name.to_lowercase().contains(&q.to_lowercase())).map(|m| m.id.clone())
        });
        *self.selected.borrow_mut() = sel.clone();
        self.opened(v, false);
        if let (Some(id), Some(_)) = (sel.clone(), std::env::var_os("KURA_DEMO_TERM")) {
            self.open_terminal(&id);
        }
        if let (Some(id), Some(_)) = (sel, std::env::var_os("KURA_DEMO_FILES")) {
            self.open_files(&id);
        }
        if std::env::var("KURA_DEMO_DIALOG").as_deref() == Ok("agent") {
            self.agent_settings_dialog();
        }
        // verrouillage du coffre programmé (tests de la politique de l'agent)
        if let Some(secs) = std::env::var("KURA_DEMO_LOCK").ok().and_then(|s| s.parse::<u32>().ok()) {
            let a = self.clone();
            glib::timeout_add_seconds_local_once(secs, move || a.lock());
        }
    }

    /// Enregistre le coffre (chiffrement en arrière-plan).
    fn save(self: &Rc<Self>) {
        if self.demo {
            return;
        }
        let Some(v) = self.vault.borrow().clone() else { return };
        let pw = self.password.borrow().clone();
        let a = self.clone();
        glib::spawn_future_local(async move {
            let r = gio::spawn_blocking(move || {
                let mut pw = pw;
                let r = vault::save(&v, &pw);
                pw.zeroize();
                r
            })
            .await;
            if let Ok(Err(e)) = r {
                a.toast(&format!("Impossible d'enregistrer le coffre : {e}"));
            }
        });
    }

    fn reload_agent(&self) {
        let keys = self.vault.borrow().as_ref().map(|v| v.keys.clone()).unwrap_or_default();
        if let Some(ag) = self.agent.borrow_mut().as_mut() {
            ag.load_keys(&keys);
        }
    }

    // ================================================================ liste
    fn machine(&self, id: &str) -> Option<Machine> {
        self.vault.borrow().as_ref()?.machines.iter().find(|m| m.id == id).cloned()
    }

    fn rebuild_list(self: &Rc<Self>) {
        let sel = self.selected.borrow().clone();
        while let Some(c) = self.list.first_child() {
            self.list.remove(&c);
        }
        let Some(v) = self.vault.borrow().clone() else {
            self.update_stats();
            return;
        };
        let mut ms = v.machines.clone();
        ms.sort_by(|a, b| a.group.cmp(&b.group).then(a.name.to_lowercase().cmp(&b.name.to_lowercase())));
        let st = self.status.borrow();
        let mut to_select = None;
        for m in &ms {
            let s = st.get(&m.id).cloned().unwrap_or(Status::Unknown);
            let row = gtk::ListBoxRow::new();
            row.set_widget_name(&m.id);
            if s == Status::Offline { row.add_css_class("offline") }
            let h = gtk::Box::new(gtk::Orientation::Horizontal, 11);
            let ic = lbl(if m.icon.is_empty() { "🖥️" } else { &m.icon }, &["ic"]);
            ic.set_xalign(0.5);
            h.append(&ic);
            let t = gtk::Box::new(gtk::Orientation::Vertical, 1);
            t.set_hexpand(true);
            let n = lbl(&m.name, &["mname"]);
            n.set_ellipsize(pango::EllipsizeMode::End);
            t.append(&n);
            let tg = lbl(&m.target(), &["mono"]);
            tg.set_ellipsize(pango::EllipsizeMode::End);
            t.append(&tg);
            h.append(&t);
            let p = lbl(s.label(), &["pill", s.css()]);
            p.set_valign(gtk::Align::Center);
            h.append(&p);
            row.set_child(Some(&h));
            self.list.append(&row);
            if sel.as_deref() == Some(m.id.as_str()) { to_select = Some(row) }
        }
        drop(st);
        if let Some(r) = to_select {
            self.list.select_row(Some(&r));
        }
        self.update_stats();
    }

    fn update_stats(&self) {
        let st = self.status.borrow();
        let ids: Vec<String> = self.vault.borrow().as_ref().map(|v| v.machines.iter().map(|m| m.id.clone()).collect()).unwrap_or_default();
        let count = |f: &dyn Fn(&Status) -> bool| ids.iter().filter(|i| st.get(*i).is_some_and(f)).count().to_string();
        self.n_key.set_text(&count(&|s| matches!(s, Status::Key(_))));
        self.n_pw.set_text(&count(&|s| *s == Status::Password));
        self.n_off.set_text(&count(&|s| *s == Status::Offline));
    }

    // ================================================================ vérification d'état
    fn probe_all(self: &Rc<Self>) {
        let ids: Vec<String> = self.vault.borrow().as_ref().map(|v| v.machines.iter().map(|m| m.id.clone()).collect()).unwrap_or_default();
        self.probe(ids);
    }

    fn probe(self: &Rc<Self>, ids: Vec<String>) {
        let Some(v) = self.vault.borrow().clone() else { return };
        // démo (captures) : états imposés « Nom=key:nom_de_clé;Nom=pw;Nom=off »
        if let (true, Ok(spec)) = (self.demo, std::env::var("KURA_DEMO_STATUS")) {
            for part in spec.split(';') {
                let Some((name, st)) = part.split_once('=') else { continue };
                let Some(m) = v.machines.iter().find(|m| m.name == name) else { continue };
                let s = match st.split_once(':') {
                    Some(("key", k)) => Status::Key(v.keys.iter().find(|x| x.name == k).map(|x| x.id.clone()).unwrap_or_default()),
                    _ if st == "pw" => Status::Password,
                    _ => Status::Offline,
                };
                self.apply_status(&m.id.clone(), s);
            }
            self.rebuild_list();
            self.render_detail();
            return;
        }
        let (sock, dir) = match self.agent.borrow().as_ref() {
            Some(ag) => (ag.sock.clone(), ag.dir.join("cles")),
            None => return,
        };
        for id in &ids {
            self.status.borrow_mut().insert(id.clone(), Status::Checking);
        }
        self.rebuild_list();
        // une file par machine (host:port), en parallèle entre machines
        let mut groups: HashMap<(String, u16), Vec<Machine>> = HashMap::new();
        for m in v.machines.iter().filter(|m| ids.contains(&m.id)) {
            groups.entry((m.host.clone(), m.port)).or_default().push(m.clone());
        }
        let (tx, rx) = std::sync::mpsc::channel::<(String, Status)>();
        let total = ids.len();
        for (_, ms) in groups {
            let tx = tx.clone();
            let keys = v.keys.clone();
            let sock = sock.clone();
            let dir = dir.clone();
            std::thread::spawn(move || {
                for m in ms {
                    let s = session::probe(&m, &keys, &sock, &dir);
                    let _ = tx.send((m.id.clone(), s));
                }
            });
        }
        drop(tx);
        let a = self.clone();
        let mut got = 0;
        glib::timeout_add_local(Duration::from_millis(150), move || {
            let mut changed = false;
            while let Ok((id, s)) = rx.try_recv() {
                got += 1;
                changed = true;
                a.apply_status(&id, s);
            }
            if changed {
                a.rebuild_list();
                a.render_detail();
            }
            if got >= total { glib::ControlFlow::Break } else { glib::ControlFlow::Continue }
        });
    }

    fn apply_status(self: &Rc<Self>, id: &str, s: Status) {
        // une clé du coffre fonctionne : on l'associe automatiquement
        if let Status::Key(kid) = &s {
            let mut save = false;
            if let Some(v) = self.vault.borrow_mut().as_mut() {
                if v.keys.iter().any(|k| &k.id == kid) {
                    if let Some(m) = v.machines.iter_mut().find(|m| m.id == id) {
                        if m.key_id.as_deref() != Some(kid) {
                            m.key_id = Some(kid.clone());
                            save = true;
                        }
                    }
                }
            }
            if save { self.save() }
        }
        self.status.borrow_mut().insert(id.to_string(), s);
    }

    // ================================================================ fiche
    fn render_detail(self: &Rc<Self>) {
        while let Some(c) = self.detail.first_child() {
            self.detail.remove(&c);
        }
        let id = self.selected.borrow().clone();
        let Some(m) = id.and_then(|i| self.machine(&i)) else {
            let t = lbl("Choisis une machine dans la liste pour voir sa fiche.", &["hint"]);
            t.set_wrap(true);
            self.detail.append(&t);
            return;
        };
        let v = self.vault.borrow().clone().unwrap_or_default();
        let key = m.key_id.as_ref().and_then(|k| v.keys.iter().find(|x| &x.id == k)).cloned();
        let s = self.status.borrow().get(&m.id).cloned().unwrap_or(Status::Unknown);

        // carte titre
        let hero = gtk::Box::new(gtk::Orientation::Vertical, 4);
        hero.add_css_class("hero");
        hero.append(&lbl(&format!("{}  {}", if m.icon.is_empty() { "🖥️" } else { &m.icon }, m.name), &["hname"]));
        hero.append(&lbl(&format!("{} · port {}", m.host, m.port), &["mono"]));
        let chips = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        chips.set_margin_top(8);
        chips.append(&lbl(s.label(), &["pill", s.css()]));
        if !m.group.is_empty() { chips.append(&lbl(&m.group, &["pill", "tag"])) }
        hero.append(&chips);
        self.detail.append(&hero);

        // connexion
        let c = gtk::Box::new(gtk::Orientation::Vertical, 0);
        c.add_css_class("kcard");
        c.append(&lbl("CONNEXION", &["h"]));
        let row = |k: &str, val: &gtk::Widget| {
            let r = gtk::Box::new(gtk::Orientation::Horizontal, 8);
            r.add_css_class("row");
            let l = lbl(k, &["lbl"]);
            l.set_hexpand(true);
            r.append(&l);
            r.append(val);
            r
        };
        c.append(&row("Identifiant", lbl(&m.user, &["val"]).upcast_ref()));
        let pwbox = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        match m.password.clone().filter(|p| !p.is_empty()) {
            Some(pw) => {
                let pl = lbl("●●●●●●●●", &["val"]);
                let eye = gtk::ToggleButton::with_label("👁");
                eye.add_css_class("flat");
                eye.set_tooltip_text(Some("Afficher"));
                let pl2 = pl.clone();
                let pw2 = pw.clone();
                eye.connect_toggled(move |b| pl2.set_text(if b.is_active() { &pw2 } else { "●●●●●●●●" }));
                let cp = gtk::Button::with_label("⧉");
                cp.add_css_class("flat");
                cp.set_tooltip_text(Some("Copier"));
                let a = self.clone();
                cp.connect_clicked(move |b| {
                    b.clipboard().set_text(&pw);
                    a.copied_secret.set(true);
                    a.toast("Mot de passe copié.");
                });
                pwbox.append(&pl);
                pwbox.append(&eye);
                pwbox.append(&cp);
            }
            None => pwbox.append(&lbl("aucun", &["lbl"])),
        }
        c.append(&row("Mot de passe", pwbox.upcast_ref()));
        c.append(&row("Adresse", lbl(&m.host, &["val"]).upcast_ref()));
        c.append(&row("Port", lbl(&m.port.to_string(), &["val"]).upcast_ref()));
        self.detail.append(&c);

        // clé
        let kc = gtk::Box::new(gtk::Orientation::Vertical, 4);
        kc.add_css_class("kcard");
        kc.append(&lbl("CLÉ SSH ASSOCIÉE", &["h"]));
        let kr = gtk::Box::new(gtk::Orientation::Horizontal, 10);
        let kb = lbl("🔑", &["kb"]);
        kb.set_xalign(0.5);
        kr.append(&kb);
        let kt = gtk::Box::new(gtk::Orientation::Vertical, 2);
        match &key {
            Some(k) => {
                kt.append(&lbl(&k.name, &["mname"]));
                let fp = lbl(&format!("{} · {}", k.kind(), k.fingerprint), &["mono"]);
                fp.set_ellipsize(pango::EllipsizeMode::Middle);
                fp.set_max_width_chars(34);
                kt.append(&fp);
            }
            None => {
                kt.append(&lbl("Aucune clé", &["mname"]));
                kt.append(&lbl("Kura essaiera toutes tes clés.", &["hint"]));
            }
        }
        kr.append(&kt);
        kc.append(&kr);
        self.detail.append(&kc);

        // conseil
        let has_pw = m.password.as_ref().is_some_and(|p| !p.is_empty());
        match (&s, has_pw) {
            (Status::Password, _) => {
                let w = gtk::Box::new(gtk::Orientation::Vertical, 6);
                w.add_css_class("warn");
                w.append(&lbl("⚠ Cette machine demande un mot de passe", &["wt"]));
                let p = lbl(if has_pw {
                    "Kura peut installer une de tes clés dessus (avec le mot de passe enregistré). Ensuite, plus besoin de mot de passe."
                } else {
                    "Enregistre d'abord le mot de passe (Modifier), puis Kura pourra installer une clé dessus."
                }, &["wp"]);
                p.set_wrap(true);
                w.append(&p);
                let b = btn("🔑 Passer à la clé", &["org"]);
                b.set_sensitive(has_pw);
                let a = self.clone();
                let id = m.id.clone();
                b.connect_clicked(move |_| a.switch_to_key(&id));
                w.append(&b);
                self.detail.append(&w);
            }
            (Status::Key(_), true) => {
                let w = gtk::Box::new(gtk::Orientation::Vertical, 6);
                w.add_css_class("warn");
                w.append(&lbl("⚠ Un mot de passe est encore enregistré", &["wt"]));
                let p = lbl("La clé fonctionne déjà sur cette machine. Tu peux retirer le mot de passe du coffre.", &["wp"]);
                p.set_wrap(true);
                w.append(&p);
                let b = btn("Retirer le mot de passe du coffre", &["org"]);
                let a = self.clone();
                let id = m.id.clone();
                b.connect_clicked(move |_| a.forget_password(&id));
                w.append(&b);
                self.detail.append(&w);
            }
            (Status::Key(_), false) => {
                let w = gtk::Box::new(gtk::Orientation::Vertical, 4);
                w.add_css_class("good");
                w.append(&lbl("✓ Connexion par clé, sans mot de passe", &["wt"]));
                self.detail.append(&w);
            }
            (Status::HostKeyChanged, _) => {
                let w = gtk::Box::new(gtk::Orientation::Vertical, 6);
                w.add_css_class("warn");
                w.append(&lbl("⚠ L'identité de la machine a changé", &["wt"]));
                let p = lbl(&format!("Réinstallation ? Si oui, retire l'ancienne empreinte avec :\nssh-keygen -R {}", if m.port == 22 { m.host.clone() } else { format!("[{}]:{}", m.host, m.port) }), &["wp"]);
                p.set_wrap(true);
                p.set_selectable(true);
                w.append(&p);
                self.detail.append(&w);
            }
            (Status::Blocked, _) => {
                let w = gtk::Box::new(gtk::Orientation::Vertical, 6);
                w.add_css_class("warn");
                w.append(&lbl("⚠ Connexion coupée par la machine", &["wt"]));
                let p = lbl("Elle te bloque sans doute un moment après des essais ratés. Réessaie « Vérifier » dans quelques minutes.", &["wp"]);
                p.set_wrap(true);
                w.append(&p);
                self.detail.append(&w);
            }
            _ => {}
        }

        if !m.notes.is_empty() {
            let n = gtk::Box::new(gtk::Orientation::Vertical, 4);
            n.add_css_class("kcard");
            n.append(&lbl("NOTES", &["h"]));
            let t = lbl(&m.notes, &[]);
            t.set_wrap(true);
            t.set_selectable(true);
            n.append(&t);
            self.detail.append(&n);
        }

        // actions
        let sp = gtk::Box::new(gtk::Orientation::Vertical, 0);
        sp.set_vexpand(true);
        self.detail.append(&sp);
        let g = gtk::Grid::new();
        g.set_row_spacing(8);
        g.set_column_spacing(8);
        g.set_column_homogeneous(true);
        let open = btn("▶ Ouvrir un terminal", &["pri"]);
        let fbtn = btn("📁 Fichiers", &[]);
        let edit = btn("✎ Modifier", &[]);
        let check = btn("↻ Vérifier", &[]);
        let del = btn("🗑 Supprimer", &["danger"]);
        g.attach(&open, 0, 0, 1, 1);
        g.attach(&fbtn, 1, 0, 1, 1);
        g.attach(&edit, 0, 1, 1, 1);
        g.attach(&check, 1, 1, 1, 1);
        g.attach(&del, 0, 2, 2, 1);
        self.detail.append(&g);
        let a = self.clone();
        let id = m.id.clone();
        open.connect_clicked(move |_| a.open_terminal(&id));
        let a = self.clone();
        let id = m.id.clone();
        fbtn.connect_clicked(move |_| a.open_files(&id));
        let a = self.clone();
        let id = m.id.clone();
        edit.connect_clicked(move |_| a.edit_dialog(Some(&id)));
        let a = self.clone();
        let id = m.id.clone();
        check.connect_clicked(move |_| a.probe(vec![id.clone()]));
        let a = self.clone();
        let id = m.id.clone();
        del.connect_clicked(move |_| a.delete_machine(&id));
    }

    // ================================================================ terminal
    fn open_terminal(self: &Rc<Self>, id: &str) {
        let Some(m) = self.machine(id) else { return };
        let term = vte::Terminal::new();
        term.set_font(Some(&pango::FontDescription::from_string("Monospace 11")));
        term.set_scrollback_lines(10000);
        let rgba = |s: &str| gdk::RGBA::parse(s).unwrap();
        let pal: Vec<gdk::RGBA> = [
            "#0b1416", "#ef5b5b", "#2ec4b6", "#f2c14e", "#7fb7ff", "#c792ea", "#5fd7d7", "#cfe3df",
            "#5d7775", "#ff7b7b", "#5ee0d3", "#ffd57a", "#a5cdff", "#ddb2ff", "#8ff0f0", "#ffffff",
        ].iter().map(|c| rgba(c)).collect();
        let palr: Vec<&gdk::RGBA> = pal.iter().collect();
        term.set_colors(Some(&rgba("#cfe3df")), Some(&rgba("#070d0e")), &palr);
        term.set_color_cursor(Some(&rgba("#ff8a3d")));
        term.set_vexpand(true);
        term.set_hexpand(true);
        let boxw = gtk::Box::new(gtk::Orientation::Vertical, 0);
        boxw.add_css_class("termbox");
        term.set_margin_start(10);
        term.set_margin_top(6);
        boxw.append(&term);
        let page = self.tabs.append(&boxw);
        page.set_title(&m.name);
        page.set_tooltip(&m.target());
        self.tabs.set_selected_page(&page);
        let ended = Rc::new(Cell::new(false));
        self.spawn_in(&term, id, ended.clone());
        // Entrée après la fin de session → reconnexion
        let a = self.clone();
        let id2 = id.to_string();
        let ended2 = ended.clone();
        term.connect_commit(move |t, text, _| {
            if ended2.get() && text.contains('\r') {
                ended2.set(false);
                a.spawn_in(t, &id2, ended2.clone());
            }
        });
        let ended3 = ended.clone();
        term.connect_child_exited(move |t, code| {
            ended3.set(true);
            let code = if code > 255 { code >> 8 } else { code };
            let msg = if code == 255 { "Connexion impossible ou interrompue." } else { "Session terminée." };
            t.feed(format!("\r\n\x1b[33m— {msg} Appuie sur Entrée pour te reconnecter, ou ferme l'onglet. —\x1b[0m\r\n").as_bytes());
        });
        term.grab_focus();
    }

    fn spawn_in(self: &Rc<Self>, term: &vte::Terminal, id: &str, _ended: Rc<Cell<bool>>) {
        let Some(m) = self.machine(id) else {
            term.feed(b"\r\n\x1b[31mCoffre verrouill\xc3\xa9 : d\xc3\xa9verrouille Kura pour te reconnecter.\x1b[0m\r\n");
            return;
        };
        let v = self.vault.borrow().clone().unwrap_or_default();
        let key = m.key_id.as_ref().and_then(|k| v.keys.iter().find(|x| &x.id == k)).cloned();
        let agent = self.agent.borrow();
        let askpass = self.askpass.borrow();
        let (Some(agent), Some(askpass)) = (agent.as_ref(), askpass.as_ref()) else { return };
        let mut l = session::ssh_command(&m, key.as_ref(), &agent.r(), askpass, &[], None);
        // démo (captures) : session de démonstration locale à la place de ssh
        if let (true, Ok(cmd)) = (self.demo, std::env::var("KURA_DEMO_TERM_CMD")) {
            l.argv = vec!["sh".into(), cmd];
        }
        let how = match (&key, m.password.as_ref().is_some_and(|p| !p.is_empty())) {
            (Some(k), _) => format!("avec la clé {}", k.name),
            (None, true) => "avec le mot de passe du coffre".into(),
            (None, false) => "avec tes clés Kura".into(),
        };
        term.feed(format!("\x1b[2mConnexion à {} {how} (coffre Kura)…\x1b[0m\r\n", m.target()).as_bytes());
        let argv: Vec<&str> = l.argv.iter().map(|s| s.as_str()).collect();
        let env: Vec<&str> = l.env.iter().map(|s| s.as_str()).collect();
        let t2 = term.clone();
        term.spawn_async(
            vte::PtyFlags::DEFAULT,
            None,
            &argv,
            &env,
            glib::SpawnFlags::SEARCH_PATH,
            || {},
            -1,
            None::<&gio::Cancellable>,
            move |res| {
                if let Err(e) = res {
                    t2.feed(format!("\r\n\x1b[31mImpossible de lancer ssh : {e}\x1b[0m\r\n").as_bytes());
                }
            },
        );
    }

    // ================================================================ actions machine
    fn forget_password(self: &Rc<Self>, id: &str) {
        if let Some(v) = self.vault.borrow_mut().as_mut() {
            if let Some(m) = v.machines.iter_mut().find(|m| m.id == id) {
                if let Some(p) = m.password.as_mut() { p.zeroize() }
                m.password = None;
            }
        }
        self.save();
        self.render_detail();
        self.toast("Mot de passe retiré du coffre.");
    }

    fn delete_machine(self: &Rc<Self>, id: &str) {
        let Some(m) = self.machine(id) else { return };
        let d = adw::AlertDialog::new(Some(&format!("Supprimer « {} » ?", m.name)),
            Some("La fiche et son mot de passe seront retirés du coffre. Rien n'est modifié sur la machine elle-même."));
        d.add_response("non", "Annuler");
        d.add_response("oui", "Supprimer");
        d.set_response_appearance("oui", adw::ResponseAppearance::Destructive);
        let a = self.clone();
        let id = id.to_string();
        d.connect_response(None, move |_, r| {
            if r != "oui" { return }
            if let Some(v) = a.vault.borrow_mut().as_mut() {
                v.machines.retain(|m| m.id != id);
            }
            *a.selected.borrow_mut() = None;
            a.save();
            a.rebuild_list();
            a.render_detail();
        });
        d.present(Some(&self.win));
    }

    /// Installe une clé (existante ou nouvelle) sur la machine, puis vérifie.
    fn switch_to_key(self: &Rc<Self>, id: &str) {
        let Some(m) = self.machine(id) else { return };
        let v = self.vault.borrow().clone().unwrap_or_default();
        let key = m.key_id.as_ref().and_then(|k| v.keys.iter().find(|x| &x.id == k)).cloned()
            .or_else(|| v.keys.iter().find(|k| k.kind() == "ED25519").cloned())
            .or_else(|| v.keys.first().cloned());
        let key = match key {
            Some(k) => k,
            None => match generate_key("kura") {
                Ok(k) => {
                    if let Some(v) = self.vault.borrow_mut().as_mut() { v.keys.push(k.clone()) }
                    self.reload_agent();
                    self.save();
                    self.toast(&format!("Nouvelle clé créée : {}", k.name));
                    k
                }
                Err(e) => { self.toast(&e); return }
            },
        };
        self.toast(&format!("Installation de la clé {} sur {}…", key.name, m.name));
        let Some(agref) = self.agent.borrow().as_ref().map(|a| a.r()) else { return };
        let askpass = self.askpass.borrow().clone();
        let Some(askpass) = askpass else { return };
        let a = self.clone();
        let id = id.to_string();
        glib::spawn_future_local(async move {
            let m2 = m.clone();
            let k2 = key.clone();
            let res = gio::spawn_blocking(move || {
                session::deploy_key(&m2, &k2, &agref, &askpass)
            }).await.unwrap_or_else(|_| Err("erreur interne".into()));
            match res {
                Ok(()) => {
                    if let Some(v) = a.vault.borrow_mut().as_mut() {
                        if let Some(mm) = v.machines.iter_mut().find(|x| x.id == id) { mm.key_id = Some(key.id.clone()) }
                    }
                    a.save();
                    a.toast("Clé installée. Vérification…");
                    a.probe(vec![id.clone()]);
                }
                Err(e) => a.toast(&format!("Échec : {}", e.lines().last().unwrap_or("connexion refusée"))),
            }
        });
    }

    // ================================================================ dialogue machine
    fn edit_dialog(self: &Rc<Self>, id: Option<&str>) {
        let m = id.and_then(|i| self.machine(i)).unwrap_or(Machine { port: 22, group: "Maison".into(), ..Default::default() });
        let is_new = m.id.is_empty();
        let v = self.vault.borrow().clone().unwrap_or_default();
        let page = adw::PreferencesPage::new();
        let g1 = adw::PreferencesGroup::builder().title("Machine").build();
        let e_name = adw::EntryRow::builder().title("Nom personnalisé").text(&m.name).build();
        let e_icon = adw::EntryRow::builder().title("Icône (emoji)").text(&m.icon).build();
        let e_group = adw::EntryRow::builder().title("Groupe").text(&m.group).build();
        g1.add(&e_name);
        g1.add(&e_icon);
        g1.add(&e_group);
        let g2 = adw::PreferencesGroup::builder().title("Connexion").build();
        let e_host = adw::EntryRow::builder().title("Adresse IP ou nom").text(&m.host).build();
        let e_port = adw::SpinRow::with_range(1.0, 65535.0, 1.0);
        e_port.set_title("Port");
        e_port.set_value(m.port as f64);
        let e_user = adw::EntryRow::builder().title("Identifiant").text(&m.user).build();
        let e_pw = adw::PasswordEntryRow::builder().title("Mot de passe (facultatif)").text(m.password.as_deref().unwrap_or("")).build();
        let mut names: Vec<String> = vec!["Aucune (essayer toutes mes clés)".into()];
        names.extend(v.keys.iter().map(|k| format!("{} · {}", k.name, k.kind())));
        let names_ref: Vec<&str> = names.iter().map(|s| s.as_str()).collect();
        let e_key = adw::ComboRow::builder().title("Clé SSH").model(&gtk::StringList::new(&names_ref)).build();
        let sel = m.key_id.as_ref().and_then(|k| v.keys.iter().position(|x| &x.id == k)).map(|p| p as u32 + 1).unwrap_or(0);
        e_key.set_selected(sel);
        for w in [e_host.upcast_ref::<gtk::Widget>(), e_port.upcast_ref(), e_user.upcast_ref(), e_pw.upcast_ref(), e_key.upcast_ref()] {
            g2.add(w);
        }
        let g3 = adw::PreferencesGroup::builder().title("Notes").build();
        let e_notes = adw::EntryRow::builder().title("Notes").text(&m.notes).build();
        g3.add(&e_notes);
        page.add(&g1);
        page.add(&g2);
        page.add(&g3);

        let tv = adw::ToolbarView::new();
        let hb = adw::HeaderBar::new();
        hb.set_show_end_title_buttons(false);
        hb.set_show_start_title_buttons(false);
        let cancel = gtk::Button::with_label("Annuler");
        let ok = gtk::Button::with_label(if is_new { "Ajouter" } else { "Enregistrer" });
        ok.add_css_class("suggested-action");
        hb.pack_start(&cancel);
        hb.pack_end(&ok);
        tv.add_top_bar(&hb);
        tv.set_content(Some(&page));
        let d = adw::Dialog::builder()
            .title(if is_new { "Ajouter une machine" } else { "Modifier la machine" })
            .content_width(520)
            .content_height(720)
            .child(&tv)
            .build();
        let d2 = d.clone();
        cancel.connect_clicked(move |_| { d2.close(); });
        let a = self.clone();
        let d2 = d.clone();
        ok.connect_clicked(move |_| {
            let host = e_host.text().trim().to_string();
            let user = e_user.text().trim().to_string();
            if host.is_empty() || user.is_empty() {
                a.toast("L'adresse et l'identifiant sont obligatoires.");
                return;
            }
            let mut nm = m.clone();
            if nm.id.is_empty() { nm.id = vault::new_id() }
            nm.name = { let n = e_name.text().trim().to_string(); if n.is_empty() { host.clone() } else { n } };
            nm.group = e_group.text().trim().to_string();
            nm.host = host;
            nm.port = e_port.value() as u16;
            nm.user = user;
            let pw = e_pw.text().to_string();
            nm.password = if pw.is_empty() { None } else { Some(pw.into()) };
            nm.notes = e_notes.text().to_string();
            let ks = e_key.selected();
            let keys = a.vault.borrow().as_ref().map(|v| v.keys.clone()).unwrap_or_default();
            nm.key_id = if ks == 0 { None } else { keys.get(ks as usize - 1).map(|k| k.id.clone()) };
            nm.icon = { let i = e_icon.text().trim().to_string(); if i.is_empty() { importer::guess_icon(&nm) } else { i } };
            let id = nm.id.clone();
            if let Some(v) = a.vault.borrow_mut().as_mut() {
                match v.machines.iter_mut().find(|x| x.id == id) {
                    Some(x) => *x = nm,
                    None => v.machines.push(nm),
                }
            }
            *a.selected.borrow_mut() = Some(id.clone());
            a.save();
            a.rebuild_list();
            a.render_detail();
            a.probe(vec![id]);
            d2.close();
        });
        d.present(Some(&self.win));
    }

    // ================================================================ clés
    fn keys_dialog(self: &Rc<Self>) {
        let v = self.vault.borrow().clone().unwrap_or_default();
        let page = adw::PreferencesPage::new();
        let g = adw::PreferencesGroup::builder()
            .title("Clés dans le coffre")
            .description("Les clés privées ne quittent jamais le coffre chiffré : Kura les charge en mémoire dans son propre agent SSH.")
            .build();
        let failed = self.agent.borrow().as_ref().map(|a| a.failed.clone()).unwrap_or_default();
        for k in &v.keys {
            let used = v.machines.iter().filter(|m| m.key_id.as_deref() == Some(k.id.as_str())).count();
            let sub = format!("{} · {}{}{} · utilisée par {} machine(s)", k.kind(), k.fingerprint,
                if k.agent { if k.confirm { " · agent central (avec confirmation)" } else { " · agent central" } } else { "" },
                if failed.contains(&k.name) { " · ⚠ protégée par phrase de passe, non chargée" } else { "" }, used);
            let row = adw::ActionRow::builder().title(&k.name).subtitle(&sub).build();
            let cp = gtk::Button::with_label("Copier la clé publique");
            cp.add_css_class("flat");
            cp.set_valign(gtk::Align::Center);
            let pubk = k.public.clone();
            let a = self.clone();
            cp.connect_clicked(move |b| { b.clipboard().set_text(&pubk); a.toast("Clé publique copiée."); });
            row.add_suffix(&cp);
            let del = gtk::Button::with_label("🗑");
            del.add_css_class("flat");
            del.set_valign(gtk::Align::Center);
            del.set_sensitive(used == 0);
            del.set_tooltip_text(Some(if used == 0 { "Retirer du coffre" } else { "Utilisée par une machine" }));
            let a = self.clone();
            let kid = k.id.clone();
            let rw = row.clone();
            let gg = g.clone();
            del.connect_clicked(move |_| {
                if let Some(v) = a.vault.borrow_mut().as_mut() { v.keys.retain(|x| x.id != kid) }
                a.reload_agent();
                a.save();
                gg.remove(&rw);
            });
            row.add_suffix(&del);
            g.add(&row);
        }
        if v.keys.is_empty() {
            g.add(&adw::ActionRow::builder().title("Aucune clé pour l'instant").subtitle("Importe celles de ce PC, ou crée-en une.").build());
        }
        page.add(&g);
        let g2 = adw::PreferencesGroup::new();
        let agent_row = adw::ButtonRow::builder().title("Agent SSH central : choisir les clés autorisées…").build();
        let a = self.clone();
        agent_row.connect_activated(move |_| a.agent_settings_dialog());
        g2.add(&agent_row);
        let gen = adw::ButtonRow::builder().title("Créer une nouvelle clé ED25519").build();
        let a = self.clone();
        let tv = adw::ToolbarView::new();
        let d = adw::Dialog::builder().title("Clés SSH").content_width(640).content_height(560).child(&tv).build();
        let d2 = d.clone();
        gen.connect_activated(move |_| {
            let host = glib::host_name().to_string();
            match generate_key(&format!("kura@{host}")) {
                Ok(k) => {
                    let name = k.name.clone();
                    if let Some(v) = a.vault.borrow_mut().as_mut() { v.keys.push(k) }
                    a.reload_agent();
                    a.save();
                    a.toast(&format!("Clé {name} créée."));
                    d2.close();
                    a.keys_dialog();
                }
                Err(e) => a.toast(&e),
            }
        });
        g2.add(&gen);
        page.add(&g2);
        tv.add_top_bar(&adw::HeaderBar::new());
        tv.set_content(Some(&page));
        d.present(Some(&self.win));
    }

    // ================================================================ import depuis ce PC
    fn import_pc_dialog(self: &Rc<Self>) {
        let a = self.clone();
        glib::spawn_future_local(async move {
            let res = gio::spawn_blocking(|| {
                let found = importer::discover_machines();
                let keys = importer::discover_keys(&found);
                (found, keys)
            }).await;
            let Ok((found, keys)) = res else { return };
            a.show_import(found, keys);
        });
    }

    fn show_import(self: &Rc<Self>, found: Vec<importer::Found>, keys: Vec<importer::FoundKey>) {
        let v = self.vault.borrow().clone().unwrap_or_default();
        let page = adw::PreferencesPage::new();
        let gm = adw::PreferencesGroup::builder()
            .title(format!("Machines trouvées sur ce PC ({})", found.len()))
            .description("Dans ~/.ssh/config, known_hosts et l'historique du terminal. Les mots de passe ne sont jamais stockés sur le disque : ajoute-les ensuite avec « Modifier ».")
            .build();
        let mut mchecks = vec![];
        for f in &found {
            let already = v.machines.iter().any(|m| m.same_endpoint(&f.machine));
            let sub = format!("{} · {}{}", f.machine.target(), f.sources.join(", "),
                if already { " · déjà dans Kura" } else { "" });
            let row = adw::ActionRow::builder().title(format!("{}  {}", f.machine.icon, f.machine.name)).subtitle(&sub).build();
            let cb = gtk::CheckButton::new();
            cb.set_active(!already);
            cb.set_sensitive(!already);
            row.add_prefix(&cb);
            row.set_activatable_widget(Some(&cb));
            gm.add(&row);
            mchecks.push(cb);
        }
        let gk = adw::PreferencesGroup::builder()
            .title(format!("Clés trouvées ({})", keys.len()))
            .description("Copiées dans le coffre chiffré. Les fichiers de ~/.ssh ne sont ni modifiés ni supprimés.")
            .build();
        let mut kchecks = vec![];
        for k in &keys {
            let already = v.keys.iter().any(|e| vault::pub_core(&e.public) == vault::pub_core(&k.key.public));
            let sub = format!("{} · {}{}{}", k.key.kind(), k.path.display(),
                if k.protected { " · protégée par phrase de passe (chargée seulement si tu la retires)" } else { "" },
                if already { " · déjà dans Kura" } else { "" });
            let row = adw::ActionRow::builder().title(&k.key.name).subtitle(&sub).build();
            let cb = gtk::CheckButton::new();
            cb.set_active(!already);
            cb.set_sensitive(!already);
            row.add_prefix(&cb);
            row.set_activatable_widget(Some(&cb));
            gk.add(&row);
            kchecks.push(cb);
        }
        page.add(&gk);
        page.add(&gm);
        let tv = adw::ToolbarView::new();
        let hb = adw::HeaderBar::new();
        hb.set_show_end_title_buttons(false);
        hb.set_show_start_title_buttons(false);
        let cancel = gtk::Button::with_label("Plus tard");
        let ok = gtk::Button::with_label("Importer la sélection");
        ok.add_css_class("suggested-action");
        hb.pack_start(&cancel);
        hb.pack_end(&ok);
        tv.add_top_bar(&hb);
        tv.set_content(Some(&page));
        let d = adw::Dialog::builder().title("Importer depuis ce PC").content_width(700).content_height(760).child(&tv).build();
        let d2 = d.clone();
        cancel.connect_clicked(move |_| { d2.close(); });
        let a = self.clone();
        let d2 = d.clone();
        ok.connect_clicked(move |_| {
            let mut nm = 0;
            let mut nk = 0;
            if let Some(v) = a.vault.borrow_mut().as_mut() {
                // clés d'abord, pour relier les machines
                let mut by_path: HashMap<std::path::PathBuf, String> = HashMap::new();
                for (k, cb) in keys.iter().zip(&kchecks) {
                    let existing = v.keys.iter().find(|e| vault::pub_core(&e.public) == vault::pub_core(&k.key.public)).map(|e| e.id.clone());
                    match existing {
                        Some(id) => { by_path.insert(k.path.clone(), id); }
                        None if cb.is_active() => {
                            by_path.insert(k.path.clone(), k.key.id.clone());
                            v.keys.push(k.key.clone());
                            nk += 1;
                        }
                        None => {}
                    }
                }
                for (f, cb) in found.iter().zip(&mchecks) {
                    if !cb.is_active() || v.machines.iter().any(|m| m.same_endpoint(&f.machine)) { continue }
                    let mut m = f.machine.clone();
                    m.key_id = f.key_path.as_ref().and_then(|p| by_path.get(p).cloned());
                    v.machines.push(m);
                    nm += 1;
                }
            }
            a.reload_agent();
            a.save();
            a.rebuild_list();
            a.probe_all();
            a.toast(&format!("{nm} machine(s) et {nk} clé(s) importées."));
            d2.close();
        });
        d.present(Some(&self.win));
    }

    // ================================================================ export / import .kura
    fn ask_passphrase(self: &Rc<Self>, title: &str, body: &str, confirm: bool, then: impl Fn(String) + 'static) {
        let d = adw::AlertDialog::new(Some(title), Some(body));
        let bx = gtk::Box::new(gtk::Orientation::Vertical, 8);
        let p1 = gtk::PasswordEntry::builder().show_peek_icon(true).placeholder_text("Mot de passe du fichier").build();
        let p2 = gtk::PasswordEntry::builder().show_peek_icon(true).placeholder_text("Confirme le mot de passe").build();
        bx.append(&p1);
        if confirm { bx.append(&p2) }
        d.set_extra_child(Some(&bx));
        d.add_response("non", "Annuler");
        d.add_response("ok", "Continuer");
        d.set_response_appearance("ok", adw::ResponseAppearance::Suggested);
        d.set_default_response(Some("ok"));
        let a = self.clone();
        d.connect_response(None, move |_, r| {
            if r != "ok" { return }
            let pw = p1.text().to_string();
            if confirm && (pw.chars().count() < 8 || pw != p2.text().as_str()) {
                a.toast("Mot de passe trop court (8 caractères) ou différent de la confirmation.");
                return;
            }
            then(pw);
        });
        d.present(Some(&self.win));
    }

    fn export_dialog(self: &Rc<Self>) {
        let a = self.clone();
        self.ask_passphrase(
            "Exporter tout Kura",
            "Machines, clés et mots de passe dans un seul fichier .kura, chiffré avec le mot de passe que tu choisis ici. Il s'ouvre aussi sans Kura : age -d fichier.kura",
            true,
            move |pw| {
                let date = glib::DateTime::now_local().ok().and_then(|d| d.format("%Y-%m-%d").ok()).map(|s| s.to_string()).unwrap_or_default();
                let fd = gtk::FileDialog::builder().title("Enregistrer l'export").initial_name(format!("kura-{date}.kura")).build();
                let a2 = a.clone();
                fd.save(Some(&a.win), None::<&gio::Cancellable>, move |res| {
                    let Ok(file) = res else { return };
                    let Some(path) = file.path() else { return };
                    let Some(v) = a2.vault.borrow().clone() else { return };
                    let a3 = a2.clone();
                    glib::spawn_future_local(async move {
                        let r = gio::spawn_blocking(move || {
                            let data = vault::encrypt(&v, &pw)?;
                            vault::write_file(&path, &data)
                        }).await;
                        match r {
                            Ok(Ok(())) => a3.toast("Export chiffré enregistré."),
                            Ok(Err(e)) => a3.toast(&format!("Export impossible : {e}")),
                            Err(_) => a3.toast("Export impossible."),
                        }
                    });
                });
            },
        );
    }

    fn import_file_dialog(self: &Rc<Self>) {
        let filter = gtk::FileFilter::new();
        filter.set_name(Some("Export Kura (*.kura)"));
        filter.add_pattern("*.kura");
        let filters = gio::ListStore::new::<gtk::FileFilter>();
        filters.append(&filter);
        let fd = gtk::FileDialog::builder().title("Importer un fichier .kura").filters(&filters).build();
        let a = self.clone();
        fd.open(Some(&self.win), None::<&gio::Cancellable>, move |res| {
            let Ok(file) = res else { return };
            let Some(path) = file.path() else { return };
            let a2 = a.clone();
            a.ask_passphrase("Importer un fichier .kura", "Mot de passe utilisé lors de l'export.", false, move |pw| {
                let a3 = a2.clone();
                let path = path.clone();
                glib::spawn_future_local(async move {
                    let r = gio::spawn_blocking(move || {
                        let data = std::fs::read(&path)?;
                        vault::decrypt(&data, &pw)
                    }).await;
                    match r {
                        Ok(Ok(other)) => {
                            let rep = match a3.vault.borrow_mut().as_mut() {
                                Some(v) => vault::merge(v, other),
                                None => return,
                            };
                            a3.reload_agent();
                            a3.save();
                            a3.rebuild_list();
                            a3.probe_all();
                            a3.toast(&format!("{} machine(s) et {} clé(s) ajoutées ({} déjà présentes).",
                                rep.machines_added, rep.keys_added, rep.machines_skipped));
                        }
                        Ok(Err(e)) => a3.toast(&e.to_string()),
                        Err(_) => a3.toast("Import impossible."),
                    }
                });
            });
        });
    }
}

/// Crée une clé ED25519 sans phrase de passe (elle est protégée par le coffre).
fn generate_key(comment: &str) -> Result<Key, String> {
    let base = session::runtime_dir();
    let dir = base.join("gen");
    let _ = std::fs::create_dir_all(&dir);
    let name = format!("kura_ed25519_{}", &vault::new_id()[..6]);
    let path = dir.join(&name);
    let st = std::process::Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-C", comment, "-f"])
        .arg(&path)
        .stdin(std::process::Stdio::null())
        .status()
        .map_err(|e| e.to_string())?;
    if !st.success() {
        return Err("ssh-keygen a échoué.".into());
    }
    let k = importer::read_key(&path).ok_or("Clé créée illisible.")?;
    let _ = std::fs::remove_dir_all(&base);
    let mut key = k.key;
    key.name = name;
    Ok(key)
}
