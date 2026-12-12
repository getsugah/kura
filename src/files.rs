//! Explorateur de fichiers SFTP (deux volets : ce PC / la machine), sous les terminaux.
//! Sous-module de `ui` : accès direct aux champs de `App`.

use super::{btn, lbl, App};
use crate::session;
use crate::sftp::{self, Cmd, Entry, Ev};
use adw::prelude::*;
use gtk::{gio, glib, pango};
use std::cell::{Cell, RefCell};
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::mpsc::Sender;
use std::time::Duration;

#[derive(Clone, Copy, PartialEq)]
pub enum Side {
    Local,
    Remote,
}

pub struct Panel {
    pub root: gtk::Box,
    title: gtk::Label,
    local_path: gtk::Label,
    remote_path: gtk::Label,
    local_list: gtk::ListBox,
    remote_list: gtk::ListBox,
    b_up: gtk::Button,
    b_down: gtk::Button,
    b_mkdir: gtk::Button,
    b_rename: gtk::Button,
    b_delete: gtk::Button,
    b_refresh: gtk::Button,
    b_close: gtk::Button,
    hidden: gtk::ToggleButton,
    progress: gtk::ProgressBar,
    status: gtk::Label,
    local_dir: RefCell<PathBuf>,
    remote_dir: RefCell<String>,
    local_entries: RefCell<Vec<Entry>>,
    remote_entries: RefCell<Vec<Entry>>,
    tx: RefCell<Option<Sender<Cmd>>>,
    machine: RefCell<Option<String>>,
    gen: Cell<u32>,
    busy: Cell<bool>,
    side: Cell<Side>,
}

fn pane(title: &str) -> (gtk::Box, gtk::Label, gtk::ListBox) {
    let b = gtk::Box::new(gtk::Orientation::Vertical, 0);
    b.add_css_class("fpane");
    b.set_hexpand(true);
    let h = lbl(title, &["fh"]);
    b.append(&h);
    let path = lbl("", &["fpath"]);
    path.set_ellipsize(pango::EllipsizeMode::Start);
    b.append(&path);
    let list = gtk::ListBox::new();
    list.add_css_class("files");
    list.set_selection_mode(gtk::SelectionMode::Multiple);
    list.set_activate_on_single_click(false);
    let sc = gtk::ScrolledWindow::builder().child(&list).vexpand(true).hscrollbar_policy(gtk::PolicyType::Never).build();
    b.append(&sc);
    (b, path, list)
}

impl Panel {
    pub fn new() -> Panel {
        let root = gtk::Box::new(gtk::Orientation::Vertical, 0);
        root.add_css_class("files-panel");
        root.set_visible(false);
        let bar = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        bar.add_css_class("fbar");
        bar.append(&lbl("📁 Fichiers", &["mname"]));
        let title = lbl("", &["mono"]);
        title.set_hexpand(true);
        title.set_ellipsize(pango::EllipsizeMode::End);
        title.set_width_chars(4);
        bar.append(&title);
        let b_up = btn("⬆ Envoyer", &[]);
        b_up.set_tooltip_text(Some("Envoyer la sélection de « Ce PC » vers la machine"));
        let b_down = btn("⬇ Télécharger", &[]);
        b_down.set_tooltip_text(Some("Télécharger la sélection de la machine vers « Ce PC »"));
        let b_mkdir = btn("＋ Dossier", &[]);
        b_mkdir.set_tooltip_text(Some("Nouveau dossier (dans le volet sélectionné)"));
        let b_rename = btn("✎", &[]);
        b_rename.set_tooltip_text(Some("Renommer"));
        let b_delete = btn("🗑", &["danger"]);
        b_delete.set_tooltip_text(Some("Supprimer"));
        let hidden = gtk::ToggleButton::with_label("👁");
        hidden.add_css_class("kbtn");
        hidden.set_tooltip_text(Some("Afficher les fichiers cachés"));
        let b_refresh = btn("↻", &[]);
        b_refresh.set_tooltip_text(Some("Actualiser"));
        let b_close = btn("✕", &[]);
        b_close.set_tooltip_text(Some("Fermer l'explorateur"));
        for b in [&b_up, &b_down, &b_mkdir, &b_rename, &b_delete] {
            bar.append(b);
        }
        bar.append(&hidden);
        bar.append(&b_refresh);
        bar.append(&b_close);
        root.append(&bar);
        let prow = gtk::Box::new(gtk::Orientation::Horizontal, 10);
        prow.add_css_class("fprog");
        let progress = gtk::ProgressBar::new();
        progress.set_hexpand(true);
        progress.set_valign(gtk::Align::Center);
        let status = lbl("", &["hint"]);
        status.set_ellipsize(pango::EllipsizeMode::Middle);
        status.set_max_width_chars(60);
        prow.append(&progress);
        prow.append(&status);
        root.append(&prow);
        let cols = gtk::Box::new(gtk::Orientation::Horizontal, 0);
        cols.set_homogeneous(true);
        cols.set_vexpand(true);
        let (lp, local_path, local_list) = pane("CE PC");
        let (rp, remote_path, remote_list) = pane("LA MACHINE");
        cols.append(&lp);
        cols.append(&rp);
        root.append(&cols);
        let home = crate::vault::home();
        Panel {
            root,
            title,
            local_path,
            remote_path,
            local_list,
            remote_list,
            b_up,
            b_down,
            b_mkdir,
            b_rename,
            b_delete,
            b_refresh,
            b_close,
            hidden,
            progress,
            status,
            local_dir: RefCell::new(home),
            remote_dir: RefCell::new(String::new()),
            local_entries: RefCell::new(vec![]),
            remote_entries: RefCell::new(vec![]),
            tx: RefCell::new(None),
            machine: RefCell::new(None),
            gen: Cell::new(0),
            busy: Cell::new(false),
            side: Cell::new(Side::Local),
        }
    }
}

fn icon(e: &Entry) -> &'static str {
    if e.is_dir {
        return "📁";
    }
    let ext = e.name.rsplit('.').next().unwrap_or("").to_lowercase();
    match ext.as_str() {
        "jpg" | "jpeg" | "png" | "gif" | "webp" | "heic" | "svg" | "bmp" | "tif" | "tiff" => "🖼️",
        "mp4" | "mkv" | "avi" | "mov" | "webm" => "🎞️",
        "mp3" | "flac" | "ogg" | "wav" | "m4a" | "opus" => "🎵",
        "zip" | "tar" | "gz" | "xz" | "zst" | "7z" | "rar" | "bz2" | "deb" | "rpm" | "iso" => "🗜️",
        "pdf" => "📕",
        "sh" | "py" | "rs" | "js" | "ts" | "c" | "h" | "toml" | "json" | "yml" | "yaml" | "conf" | "cfg" | "ini" => "🧾",
        _ => "📄",
    }
}

impl App {
    fn fx(&self) -> &Panel {
        &self.files
    }

    pub(super) fn connect_files(self: &Rc<Self>) {
        let p = self.fx();
        let a = self.clone();
        p.b_close.connect_clicked(move |_| a.close_files());
        let a = self.clone();
        p.b_refresh.connect_clicked(move |_| {
            a.refresh_local();
            a.list_remote();
        });
        let a = self.clone();
        p.hidden.connect_toggled(move |_| {
            a.render(Side::Local);
            a.render(Side::Remote);
        });
        let a = self.clone();
        p.b_up.connect_clicked(move |_| a.upload_selection());
        let a = self.clone();
        p.b_down.connect_clicked(move |_| a.download_selection());
        let a = self.clone();
        p.b_mkdir.connect_clicked(move |_| a.mkdir_dialog());
        let a = self.clone();
        p.b_rename.connect_clicked(move |_| a.rename_dialog());
        let a = self.clone();
        p.b_delete.connect_clicked(move |_| a.delete_selection());
        for side in [Side::Local, Side::Remote] {
            let list = if side == Side::Local { &p.local_list } else { &p.remote_list };
            let a = self.clone();
            list.connect_selected_rows_changed(move |l| {
                if !l.selected_rows().is_empty() {
                    a.fx().side.set(side);
                    let other = if side == Side::Local { &a.fx().remote_list } else { &a.fx().local_list };
                    other.unselect_all();
                }
            });
            let a = self.clone();
            list.connect_row_activated(move |_, row| a.activate(side, row));
        }
    }

    // ---------------------------------------------------------------- ouverture / fermeture
    pub(super) fn open_files(self: &Rc<Self>, id: &str) {
        let Some(m) = self.machine(id) else { return };
        let p = self.fx();
        p.root.set_visible(true);
        if p.machine.borrow().as_deref() == Some(id) && p.tx.borrow().is_some() {
            return;
        }
        self.close_files_session();
        *p.machine.borrow_mut() = Some(id.to_string());
        p.title.set_text(&format!("{} · {}", m.name, m.target()));
        p.remote_list.remove_all();
        p.remote_entries.borrow_mut().clear();
        p.remote_path.set_text("");
        self.set_status("Connexion…", None);
        self.refresh_local();
        let v = self.vault.borrow().clone().unwrap_or_default();
        let key = m.key_id.as_ref().and_then(|k| v.keys.iter().find(|x| &x.id == k)).cloned();
        let (Some(ag), Some(ap)) = (self.agent.borrow().as_ref().map(|a| a.r()), self.askpass.borrow().clone()) else { return };
        let has_pw = m.password.as_ref().is_some_and(|p| !p.is_empty());
        let batch = if has_pw { "BatchMode=no" } else { "BatchMode=yes" };
        let l = session::ssh_command(&m, key.as_ref(), &ag, &ap, &["-o", batch, "-o", "ConnectTimeout=8", "-s"], Some("sftp"));
        let mut cmd = std::process::Command::new(&l.argv[0]);
        cmd.args(&l.argv[1..]);
        for e in &l.env {
            if let Some((k, v)) = e.split_once('=') {
                cmd.env(k, v);
            }
        }
        // démo (captures) : serveur SFTP local d'OpenSSH dans un dossier de démonstration
        if let (true, Ok(d)) = (self.demo, std::env::var("KURA_DEMO_SFTP_DIR")) {
            cmd = std::process::Command::new("/usr/lib/openssh/sftp-server");
            cmd.args(["-d", &d]);
        }
        let (tx, rx) = sftp::spawn(cmd);
        *p.tx.borrow_mut() = Some(tx);
        let gen = p.gen.get() + 1;
        p.gen.set(gen);
        let a = self.clone();
        glib::timeout_add_local(Duration::from_millis(80), move || {
            if a.fx().gen.get() != gen {
                return glib::ControlFlow::Break;
            }
            loop {
                match rx.try_recv() {
                    Ok(ev) => a.on_event(ev),
                    Err(std::sync::mpsc::TryRecvError::Empty) => return glib::ControlFlow::Continue,
                    Err(std::sync::mpsc::TryRecvError::Disconnected) => return glib::ControlFlow::Break,
                }
            }
        });
    }

    fn close_files_session(&self) {
        let p = self.fx();
        p.gen.set(p.gen.get() + 1);
        *p.tx.borrow_mut() = None; // le fil s'arrête et tue ssh
        *p.machine.borrow_mut() = None;
        p.busy.set(false);
    }

    pub(super) fn close_files(self: &Rc<Self>) {
        self.close_files_session();
        self.fx().root.set_visible(false);
    }

    fn send(&self, c: Cmd) {
        if let Some(tx) = self.fx().tx.borrow().as_ref() {
            let _ = tx.send(c);
        }
    }

    fn set_status(&self, text: &str, frac: Option<f64>) {
        let p = self.fx();
        p.status.set_text(text);
        match frac {
            Some(f) => {
                p.progress.set_visible(true);
                p.progress.set_fraction(f.clamp(0.0, 1.0));
            }
            None => p.progress.set_visible(false),
        }
    }

    fn set_busy(&self, b: bool) {
        let p = self.fx();
        p.busy.set(b);
        for w in [&p.b_up, &p.b_down, &p.b_mkdir, &p.b_rename, &p.b_delete] {
            w.set_sensitive(!b);
        }
    }

    fn on_event(self: &Rc<Self>, ev: Ev) {
        let p = self.fx();
        match ev {
            Ev::Ready(home) => {
                *p.remote_dir.borrow_mut() = home;
                self.set_status("Connecté.", None);
                self.list_remote();
            }
            Ev::Listed(path, entries) => {
                *p.remote_dir.borrow_mut() = path.clone();
                // démo (captures) : chemin affiché sous /srv au lieu du dossier de démonstration
                let shown = match (self.demo, std::env::var("KURA_DEMO_SFTP_ROOT")) {
                    (true, Ok(root)) => path.replacen(&root, "/srv", 1),
                    _ => path.clone(),
                };
                p.remote_path.set_text(&shown);
                *p.remote_entries.borrow_mut() = entries;
                self.render(Side::Remote);
            }
            Ev::Progress(done, total, name) => {
                let f = if total > 0 { done as f64 / total as f64 } else { 1.0 };
                self.set_status(&format!("{name} — {} / {}", sftp::human(done), sftp::human(total)), Some(f));
            }
            Ev::Done(msg) => {
                self.set_busy(false);
                self.set_status(&msg, None);
                self.refresh_local();
                self.list_remote();
            }
            Ev::Error(e) => {
                self.set_busy(false);
                self.set_status(&format!("⚠ {e}"), None);
                self.toast(&format!("Fichiers : {e}"));
                self.refresh_local();
                self.list_remote();
            }
            Ev::Closed(e) => {
                self.set_busy(false);
                *p.tx.borrow_mut() = None;
                let hint = if e.contains("accès refusé") {
                    " Enregistre le mot de passe de la machine (Modifier), ou passe-la à la clé."
                } else {
                    ""
                };
                self.set_status(&format!("⚠ {e}.{hint}"), None);
                p.remote_list.remove_all();
            }
        }
    }

    // ---------------------------------------------------------------- listes
    fn list_remote(&self) {
        let d = self.fx().remote_dir.borrow().clone();
        if !d.is_empty() {
            self.send(Cmd::List(d));
        }
    }

    fn refresh_local(&self) {
        let p = self.fx();
        let dir = p.local_dir.borrow().clone();
        match sftp::list_local(&dir) {
            Ok(l) => *p.local_entries.borrow_mut() = l,
            Err(e) => {
                p.local_entries.borrow_mut().clear();
                self.set_status(&format!("⚠ {}: {e}", dir.display()), None);
            }
        }
        let home = crate::vault::home();
        let shown = match dir.strip_prefix(&home) {
            Ok(r) if r.as_os_str().is_empty() => "~".to_string(),
            Ok(r) => format!("~/{}", r.display()),
            Err(_) => dir.display().to_string(),
        };
        p.local_path.set_text(&shown);
        self.render(Side::Local);
    }

    fn render(&self, side: Side) {
        let p = self.fx();
        let (list, entries) = match side {
            Side::Local => (&p.local_list, p.local_entries.borrow()),
            Side::Remote => (&p.remote_list, p.remote_entries.borrow()),
        };
        list.remove_all();
        let show_hidden = p.hidden.is_active();
        let at_root = match side {
            Side::Local => p.local_dir.borrow().parent().is_none(),
            Side::Remote => p.remote_dir.borrow().as_str() == "/" || p.remote_dir.borrow().is_empty(),
        };
        if !at_root {
            let row = gtk::ListBoxRow::new();
            row.set_widget_name("..");
            let h = gtk::Box::new(gtk::Orientation::Horizontal, 10);
            h.append(&lbl("↩", &[]));
            h.append(&lbl("Dossier parent", &["hint"]));
            row.set_child(Some(&h));
            list.append(&row);
        }
        for (i, e) in entries.iter().enumerate() {
            if !show_hidden && e.name.starts_with('.') {
                continue;
            }
            let row = gtk::ListBoxRow::new();
            row.set_widget_name(&i.to_string());
            let h = gtk::Box::new(gtk::Orientation::Horizontal, 10);
            h.append(&lbl(icon(e), &[]));
            let n = lbl(&e.name, &[]);
            n.set_hexpand(true);
            n.set_ellipsize(pango::EllipsizeMode::Middle);
            h.append(&n);
            let size = if e.is_dir { "—".to_string() } else { sftp::human(e.size) };
            let s = lbl(&size, &["fsize"]);
            s.set_xalign(1.0);
            h.append(&s);
            row.set_child(Some(&h));
            list.append(&row);
        }
    }

    fn activate(self: &Rc<Self>, side: Side, row: &gtk::ListBoxRow) {
        let p = self.fx();
        let name = row.widget_name().to_string();
        match side {
            Side::Local => {
                let dir = p.local_dir.borrow().clone();
                let next = if name == ".." {
                    dir.parent().map(|x| x.to_path_buf())
                } else {
                    let e = name.parse::<usize>().ok().and_then(|i| p.local_entries.borrow().get(i).cloned());
                    e.filter(|e| e.is_dir).map(|e| dir.join(e.name))
                };
                if let Some(n) = next {
                    *p.local_dir.borrow_mut() = n;
                    self.refresh_local();
                }
            }
            Side::Remote => {
                let dir = p.remote_dir.borrow().clone();
                let next = if name == ".." {
                    Some(sftp::parent(&dir))
                } else {
                    let e = name.parse::<usize>().ok().and_then(|i| p.remote_entries.borrow().get(i).cloned());
                    e.filter(|e| e.is_dir).map(|e| sftp::join(&dir, &e.name))
                };
                if let Some(n) = next {
                    self.send(Cmd::List(n));
                }
            }
        }
    }

    fn selection(&self, side: Side) -> Vec<Entry> {
        let p = self.fx();
        let (list, entries) = match side {
            Side::Local => (&p.local_list, p.local_entries.borrow()),
            Side::Remote => (&p.remote_list, p.remote_entries.borrow()),
        };
        list.selected_rows()
            .iter()
            .filter_map(|r| r.widget_name().parse::<usize>().ok())
            .filter_map(|i| entries.get(i).cloned())
            .collect()
    }

    // ---------------------------------------------------------------- actions
    fn confirm(self: &Rc<Self>, title: &str, body: &str, yes: &str, destructive: bool, then: impl Fn() + 'static) {
        let d = adw::AlertDialog::new(Some(title), Some(body));
        d.add_response("non", "Annuler");
        d.add_response("oui", yes);
        d.set_response_appearance("oui", if destructive { adw::ResponseAppearance::Destructive } else { adw::ResponseAppearance::Suggested });
        d.connect_response(None, move |_, r| {
            if r == "oui" {
                then();
            }
        });
        d.present(Some(&self.win));
    }

    fn upload_selection(self: &Rc<Self>) {
        let p = self.fx();
        if p.tx.borrow().is_none() {
            self.toast("Pas de connexion SFTP.");
            return;
        }
        let sel = self.selection(Side::Local);
        if sel.is_empty() {
            self.toast("Sélectionne d'abord des fichiers dans « Ce PC ».");
            return;
        }
        let ldir = p.local_dir.borrow().clone();
        let rdir = p.remote_dir.borrow().clone();
        let existing: Vec<String> = p.remote_entries.borrow().iter().map(|e| e.name.clone()).collect();
        let clash: Vec<String> = sel.iter().filter(|e| existing.contains(&e.name)).map(|e| e.name.clone()).collect();
        let items: Vec<(PathBuf, String)> = sel.iter().map(|e| (ldir.join(&e.name), sftp::join(&rdir, &e.name))).collect();
        let a = self.clone();
        let go = move || {
            a.set_busy(true);
            a.set_status("Envoi…", Some(0.0));
            a.send(Cmd::Upload(items.clone()));
        };
        if clash.is_empty() {
            go();
        } else {
            self.confirm("Remplacer sur la machine ?", &format!("Déjà présent(s) : {}", clash.join(", ")), "Remplacer", true, go);
        }
    }

    fn download_selection(self: &Rc<Self>) {
        let p = self.fx();
        let sel = self.selection(Side::Remote);
        if sel.is_empty() {
            self.toast("Sélectionne d'abord des fichiers sur la machine.");
            return;
        }
        let ldir = p.local_dir.borrow().clone();
        let rdir = p.remote_dir.borrow().clone();
        let clash: Vec<String> = sel.iter().filter(|e| ldir.join(&e.name).exists()).map(|e| e.name.clone()).collect();
        let items: Vec<(String, PathBuf)> = sel.iter().map(|e| (sftp::join(&rdir, &e.name), ldir.join(&e.name))).collect();
        let a = self.clone();
        let go = move || {
            a.set_busy(true);
            a.set_status("Téléchargement…", Some(0.0));
            a.send(Cmd::Download(items.clone()));
        };
        if clash.is_empty() {
            go();
        } else {
            self.confirm("Remplacer sur ce PC ?", &format!("Déjà présent(s) : {}", clash.join(", ")), "Remplacer", true, go);
        }
    }

    fn ask_name(self: &Rc<Self>, title: &str, initial: &str, ok: &str, then: impl Fn(String) + 'static) {
        let d = adw::AlertDialog::new(Some(title), None);
        let e = gtk::Entry::builder().text(initial).activates_default(true).build();
        d.set_extra_child(Some(&e));
        d.add_response("non", "Annuler");
        d.add_response("oui", ok);
        d.set_response_appearance("oui", adw::ResponseAppearance::Suggested);
        d.set_default_response(Some("oui"));
        let a = self.clone();
        d.connect_response(None, move |_, r| {
            if r != "oui" {
                return;
            }
            let n = e.text().trim().to_string();
            if n.is_empty() || n.contains('/') || n == "." || n == ".." {
                a.toast("Nom invalide.");
                return;
            }
            then(n);
        });
        d.present(Some(&self.win));
    }

    fn mkdir_dialog(self: &Rc<Self>) {
        let side = self.fx().side.get();
        let a = self.clone();
        self.ask_name("Nouveau dossier", "", "Créer", move |n| {
            let p = a.fx();
            match side {
                Side::Local => {
                    let d = p.local_dir.borrow().join(&n);
                    if let Err(e) = std::fs::create_dir(&d) {
                        a.toast(&format!("Impossible : {e}"));
                    }
                    a.refresh_local();
                }
                Side::Remote => {
                    a.set_busy(true);
                    a.send(Cmd::Mkdir(sftp::join(&p.remote_dir.borrow(), &n)));
                }
            }
        });
    }

    fn rename_dialog(self: &Rc<Self>) {
        let side = self.fx().side.get();
        let sel = self.selection(side);
        if sel.len() != 1 {
            self.toast("Sélectionne un seul élément à renommer.");
            return;
        }
        let old = sel[0].name.clone();
        let a = self.clone();
        self.ask_name("Renommer", &old.clone(), "Renommer", move |n| {
            let p = a.fx();
            match side {
                Side::Local => {
                    let d = p.local_dir.borrow().clone();
                    if d.join(&n).exists() {
                        a.toast("Un élément porte déjà ce nom.");
                        return;
                    }
                    if let Err(e) = std::fs::rename(d.join(&old), d.join(&n)) {
                        a.toast(&format!("Impossible : {e}"));
                    }
                    a.refresh_local();
                }
                Side::Remote => {
                    let d = p.remote_dir.borrow().clone();
                    a.set_busy(true);
                    a.send(Cmd::Rename(sftp::join(&d, &old), sftp::join(&d, &n)));
                }
            }
        });
    }

    fn delete_selection(self: &Rc<Self>) {
        let side = self.fx().side.get();
        let sel = self.selection(side);
        if sel.is_empty() {
            self.toast("Sélectionne d'abord ce qu'il faut supprimer.");
            return;
        }
        let names = sel.iter().map(|e| e.name.clone()).collect::<Vec<_>>().join(", ");
        let a = self.clone();
        match side {
            Side::Local => {
                // sur ce PC : corbeille (récupérable)
                self.confirm("Mettre à la corbeille ?", &names, "Corbeille", true, move || {
                    let d = a.fx().local_dir.borrow().clone();
                    for e in &sel {
                        if let Err(err) = gio::File::for_path(d.join(&e.name)).trash(None::<&gio::Cancellable>) {
                            a.toast(&format!("{} : {err}", e.name));
                        }
                    }
                    a.refresh_local();
                });
            }
            Side::Remote => {
                let dirs = sel.iter().any(|e| e.is_dir && !e.is_link);
                let body = if dirs {
                    format!("{names}\n\nLes dossiers sont supprimés avec tout leur contenu. Il n'y a pas de corbeille sur la machine.")
                } else {
                    format!("{names}\n\nIl n'y a pas de corbeille sur la machine.")
                };
                self.confirm("Supprimer définitivement ?", &body, "Supprimer", true, move || {
                    let d = a.fx().remote_dir.borrow().clone();
                    let items = sel.iter().map(|e| (sftp::join(&d, &e.name), e.is_dir && !e.is_link)).collect();
                    a.set_busy(true);
                    a.set_status("Suppression…", None);
                    a.send(Cmd::Remove(items));
                });
            }
        }
    }
}
