//! Agent SSH central dans l'interface : pastille d'état, réglages, confirmation par clé,
//! politiques de verrouillage, arrière-plan et icône de notification.
//! Sous-module de `ui` : accès direct aux champs de `App`.

use super::{btn, lbl, App};
use crate::central::{self, Central, ConfirmReq};
use crate::logind;
use crate::prefs::{self, Policy};
use crate::tray::{self, TrayEvent};
use adw::prelude::*;
use gtk::glib;
use std::cell::Cell;
use std::rc::Rc;
use std::time::{Duration, Instant};
use zeroize::Zeroize;

impl App {
    /// Au démarrage : agent central (vide jusqu'au déverrouillage), logind, icône, minuteries.
    pub(super) fn init_agent(self: &Rc<Self>) {
        if self.prefs.borrow().agent_enabled {
            self.start_central();
        }
        // verrouillage de session (logind / D-Bus)
        let a = self.clone();
        *self.logind.borrow_mut() = logind::watch(move |ev| a.on_session(ev));
        if self.logind.borrow().is_none() && std::env::var_os("KURA_DEBUG").is_some() {
            eprintln!("[kura] logind : surveillance impossible");
        }
        // demandes de confirmation (ssh-add -c) et événements de l'icône
        let a = self.clone();
        glib::timeout_add_local(Duration::from_millis(150), move || {
            while let Ok(req) = a.confirm_rx.try_recv() {
                a.confirm_window(req);
            }
            while let Ok(ev) = a.tray_rx.try_recv() {
                a.on_tray(ev);
            }
            glib::ControlFlow::Continue
        });
        // état de l'agent (clés expirées, ajoutées par ailleurs…)
        let a = self.clone();
        glib::timeout_add_seconds_local(3, move || {
            a.refresh_agent();
            glib::ControlFlow::Continue
        });
        self.refresh_agent();
    }

    fn start_central(self: &Rc<Self>) {
        if self.central.borrow().is_some() {
            return;
        }
        match Central::start(self.confirm_tx.clone()) {
            Ok(c) => *self.central.borrow_mut() = Some(c),
            Err(e) => self.toast(&format!("Agent SSH central indisponible : {e}")),
        }
        if self.tray.borrow().is_none() {
            *self.tray.borrow_mut() = tray::spawn(self.tray_tx.clone());
        }
        // fenêtre fermée = Kura reste en arrière-plan tant que l'agent tourne
        if self.hold.borrow().is_none() {
            *self.hold.borrow_mut() = Some(self.app.hold());
        }
    }

    fn stop_central(&self) {
        if let Some(mut c) = self.central.borrow_mut().take() {
            c.stop();
        }
        *self.hold.borrow_mut() = None;
    }

    /// Charge les clés autorisées (coffre ouvert seulement).
    fn agent_load(self: &Rc<Self>) {
        let Some(keys) = self.vault.borrow().as_ref().map(|v| v.keys.clone()) else { return };
        let p = self.prefs.borrow().clone();
        let failed = match self.central.borrow_mut().as_mut() {
            Some(c) => c.load(&keys, (p.policy == Policy::Duree).then_some(p.lifetime_minutes)),
            None => return,
        };
        if !failed.is_empty() {
            self.toast(&format!("Clés refusées par l'agent (phrase de passe ?) : {}", failed.join(", ")));
        }
        self.refresh_agent();
    }

    pub(super) fn agent_after_unlock(self: &Rc<Self>) {
        if self.prefs.borrow().agent_enabled {
            self.start_central();
            self.agent_load();
        }
    }

    pub(super) fn agent_after_vault_lock(self: &Rc<Self>) {
        if self.prefs.borrow().policy == Policy::Coffre {
            self.revoke_all(false);
        }
        self.refresh_agent();
    }

    fn on_session(self: &Rc<Self>, ev: logind::Event) {
        if std::env::var_os("KURA_DEBUG").is_some() {
            eprintln!("[kura] {} logind : {ev:?} (politique {:?})", glib::DateTime::now_local().map(|d| d.format("%T.%f").unwrap().to_string()).unwrap_or_default(), self.prefs.borrow().policy);
        }
        if self.prefs.borrow().policy != Policy::Session {
            return;
        }
        match ev {
            logind::Event::Locked | logind::Event::Sleep => self.revoke_all(false),
            logind::Event::Unlocked => {
                if self.vault.borrow().is_some() {
                    self.agent_load();
                }
            }
        }
    }

    pub(super) fn revoke_all(self: &Rc<Self>, tell: bool) {
        if let Some(c) = self.central.borrow_mut().as_mut() {
            c.revoke();
        }
        self.refresh_agent();
        if tell {
            self.toast("Toutes les clés ont été retirées de l'agent SSH.");
        }
    }

    // ---------------------------------------------------------------- indicateur
    pub(super) fn refresh_agent(&self) {
        let p = self.prefs.borrow().clone();
        let (keys, expires) = match self.central.borrow().as_ref() {
            Some(c) => (c.list(), c.expires),
            None => (vec![], None),
        };
        let n = keys.len();
        for c in ["on", "empty", "off"] {
            self.agent_btn.remove_css_class(c);
        }
        let (text, cls) = if !p.agent_enabled {
            ("🔑 Agent désactivé".to_string(), "off")
        } else if n == 0 {
            ("🔑 Agent vide".to_string(), "empty")
        } else {
            let left = expires.map(|e| e.saturating_duration_since(Instant::now()).as_secs().div_ceil(60) as u32);
            match left {
                Some(m) => (format!("🔑 Agent : {n} clé{} · {}", if n > 1 { "s" } else { "" }, prefs::duration_fr(m)), "on"),
                None => (format!("🔑 Agent : {n} clé{}", if n > 1 { "s" } else { "" }), "on"),
            }
        };
        self.agent_btn.set_label(&text);
        self.agent_btn.add_css_class(cls);
        // écran de verrouillage : état + révocation sans ouvrir le coffre
        self.lock_agent.set_visible(p.agent_enabled);
        self.lock_agent_lbl.set_text(&if n == 0 {
            "Agent SSH : aucune clé chargée".to_string()
        } else {
            format!("Agent SSH : {n} clé{} chargée{} · {}", if n > 1 { "s" } else { "" }, if n > 1 { "s" } else { "" }, p.policy.short(p.lifetime_minutes))
        });
        self.lock_agent_btn.set_sensitive(n > 0);
        if let Some(h) = self.tray.borrow().as_ref() {
            let st = tray::State { keys: n, policy: p.policy.short(p.lifetime_minutes), vault_open: self.vault.borrow().is_some() };
            h.update(move |t| t.state = st.clone());
        }
    }

    /// Contenu du menu de la pastille (reconstruit à l'ouverture).
    pub(super) fn fill_agent_popover(self: &Rc<Self>) {
        let b = &self.agent_pop;
        while let Some(c) = b.first_child() {
            b.remove(&c);
        }
        let p = self.prefs.borrow().clone();
        b.append(&lbl("AGENT SSH CENTRAL", &["h"]));
        if !p.agent_enabled {
            let t = lbl("Désactivé. Les clés du coffre ne servent qu'à Kura.", &["hint"]);
            t.set_wrap(true);
            b.append(&t);
        } else {
            b.append(&lbl(&format!("Politique : {}", p.policy.short(p.lifetime_minutes)), &["hint"]));
            let keys = self.central.borrow().as_ref().map(|c| c.list()).unwrap_or_default();
            if keys.is_empty() {
                b.append(&lbl("Aucune clé chargée.", &[]));
            }
            for (fp, name) in &keys {
                let r = gtk::Box::new(gtk::Orientation::Vertical, 0);
                r.append(&lbl(&format!("🔑 {name}"), &["mname"]));
                let f = lbl(fp, &["mono"]);
                f.set_ellipsize(gtk::pango::EllipsizeMode::Middle);
                f.set_max_width_chars(36);
                r.append(&f);
                b.append(&r);
            }
            let revoke = btn("⛔ Révoquer toutes les clés", &["danger"]);
            revoke.set_sensitive(!keys.is_empty());
            let a = self.clone();
            revoke.connect_clicked(move |_| {
                a.revoke_all(true);
                a.agent_btn.popdown();
            });
            b.append(&revoke);
            if self.vault.borrow().is_some() {
                let reload = btn("↻ Recharger les clés autorisées", &[]);
                let a = self.clone();
                reload.connect_clicked(move |_| {
                    a.agent_load();
                    a.agent_btn.popdown();
                });
                b.append(&reload);
            }
        }
        let set = btn("⚙ Réglages de l'agent…", &[]);
        let a = self.clone();
        set.connect_clicked(move |_| {
            a.agent_btn.popdown();
            a.agent_settings_dialog();
        });
        b.append(&set);
    }

    // ---------------------------------------------------------------- réglages
    pub(super) fn agent_settings_dialog(self: &Rc<Self>) {
        let p = self.prefs.borrow().clone();
        let page = adw::PreferencesPage::new();
        let g = adw::PreferencesGroup::builder()
            .title("Agent SSH central")
            .description(format!(
                "Met les clés autorisées à disposition de tout le système (terminal, git, sshfs…), à l'adresse {}. \
                 Le coffre garde son propre verrouillage (15 min).",
                central::sock_path().display()
            ))
            .build();
        let sw = adw::SwitchRow::builder().title("Activer l'agent central").active(p.agent_enabled).build();
        g.add(&sw);
        let names: Vec<&str> = Policy::ALL.iter().map(|x| x.label()).collect();
        let pol = adw::ComboRow::builder().title("L'agent oublie ses clés").model(&gtk::StringList::new(&names)).build();
        pol.set_selected(Policy::ALL.iter().position(|x| *x == p.policy).unwrap_or(1) as u32);
        pol.set_subtitle(p.policy.explain());
        g.add(&pol);
        let life = adw::SpinRow::with_range(1.0, 24.0 * 60.0, 5.0);
        life.set_title("Durée de vie (minutes)");
        life.set_value(p.lifetime_minutes as f64);
        life.set_visible(p.policy == Policy::Duree);
        g.add(&life);
        let integ = adw::SwitchRow::builder()
            .title("Utiliser l'agent Kura pour tout SSH")
            .subtitle("Ajoute un bloc IdentityAgent en tête de ~/.ssh/config (sauvegarde : config.avant-kura). Kura fermé : ssh retombe sur les clés de ~/.ssh.")
            .active(prefs::ssh_integration_enabled())
            .build();
        g.add(&integ);
        let auto = adw::SwitchRow::builder()
            .title("Démarrer Kura en arrière-plan à l'ouverture de session")
            .subtitle("Démarrage automatique XDG (GNOME, KDE, XFCE…). Sous Hyprland : exec-once = kura --background")
            .active(prefs::autostart_enabled())
            .build();
        g.add(&auto);
        page.add(&g);

        let gk = adw::PreferencesGroup::builder()
            .title("Clés autorisées dans l'agent")
            .description("Seules les clés cochées sont chargées dans l'agent central. Les autres ne servent qu'aux terminaux et fichiers de Kura.")
            .build();
        match self.vault.borrow().as_ref() {
            None => gk.add(&adw::ActionRow::builder().title("Déverrouille le coffre pour choisir les clés").build()),
            Some(v) if v.keys.is_empty() => gk.add(&adw::ActionRow::builder().title("Aucune clé dans le coffre").build()),
            Some(v) => {
                for k in &v.keys {
                    let row = adw::ActionRow::builder().title(&k.name).subtitle(format!("{} · {}", k.kind(), k.fingerprint)).build();
                    let conf = gtk::CheckButton::with_label("Confirmer chaque usage");
                    conf.set_active(k.confirm);
                    conf.set_sensitive(k.agent);
                    conf.set_valign(gtk::Align::Center);
                    let on = gtk::Switch::builder().active(k.agent).valign(gtk::Align::Center).build();
                    on.set_tooltip_text(Some("Autoriser dans l'agent central"));
                    row.add_suffix(&conf);
                    row.add_suffix(&on);
                    let (a, kid, conf2) = (self.clone(), k.id.clone(), conf.clone());
                    on.connect_active_notify(move |s| {
                        conf2.set_sensitive(s.is_active());
                        a.set_key_flags(&kid, Some(s.is_active()), None);
                    });
                    let (a, kid) = (self.clone(), k.id.clone());
                    conf.connect_toggled(move |c| a.set_key_flags(&kid, None, Some(c.is_active())));
                    gk.add(&row);
                }
            }
        }
        page.add(&gk);

        // application immédiate
        let a = self.clone();
        sw.connect_active_notify(move |s| {
            a.prefs.borrow_mut().agent_enabled = s.is_active();
            a.save_prefs();
            if s.is_active() {
                a.start_central();
                a.agent_load();
            } else {
                a.stop_central();
                if prefs::ssh_integration_enabled() {
                    let _ = prefs::ssh_integration_disable();
                }
            }
            a.refresh_agent();
        });
        let (a, life2) = (self.clone(), life.clone());
        pol.connect_selected_notify(move |c| {
            let pol = Policy::ALL[c.selected() as usize];
            c.set_subtitle(pol.explain());
            life2.set_visible(pol == Policy::Duree);
            a.prefs.borrow_mut().policy = pol;
            a.save_prefs();
            a.agent_load();
        });
        let a = self.clone();
        life.connect_value_notify(move |s| {
            a.prefs.borrow_mut().lifetime_minutes = s.value() as u32;
            a.save_prefs();
            if a.prefs.borrow().policy == Policy::Duree {
                a.agent_load();
            }
        });
        let a = self.clone();
        integ.connect_active_notify(move |s| {
            let r = if s.is_active() { prefs::ssh_integration_enable(&central::sock_path()) } else { prefs::ssh_integration_disable() };
            match r {
                Ok(()) => a.toast(if s.is_active() { "~/.ssh/config utilise maintenant l'agent Kura." } else { "Bloc Kura retiré de ~/.ssh/config." }),
                Err(e) => a.toast(&format!("~/.ssh/config : {e}")),
            }
        });
        let a = self.clone();
        auto.connect_active_notify(move |s| {
            if let Err(e) = prefs::autostart_set(s.is_active()) {
                a.toast(&format!("Démarrage automatique : {e}"));
            }
        });

        let tv = adw::ToolbarView::new();
        tv.add_top_bar(&adw::HeaderBar::new());
        tv.set_content(Some(&page));
        let d = adw::Dialog::builder().title("Agent SSH").content_width(680).content_height(720).child(&tv).build();
        d.present(Some(&self.win));
    }

    fn save_prefs(&self) {
        if let Err(e) = prefs::save(&self.prefs.borrow()) {
            self.toast(&format!("Réglages non enregistrés : {e}"));
        }
    }

    fn set_key_flags(self: &Rc<Self>, kid: &str, agent: Option<bool>, confirm: Option<bool>) {
        if let Some(v) = self.vault.borrow_mut().as_mut() {
            if let Some(k) = v.keys.iter_mut().find(|k| k.id == kid) {
                if let Some(x) = agent {
                    k.agent = x;
                }
                if let Some(x) = confirm {
                    k.confirm = x;
                }
            }
        }
        self.save();
        self.agent_load();
    }

    // ---------------------------------------------------------------- confirmation
    fn confirm_window(self: &Rc<Self>, req: ConfirmReq) {
        let fp = central::prompt_fingerprint(&req.prompt).unwrap_or_default();
        let name = self
            .central
            .borrow()
            .as_ref()
            .and_then(|c| c.names.get(&fp).cloned())
            .unwrap_or_else(|| "inconnue".into());
        let w = adw::Window::builder().title("Kura — autoriser une clé ?").default_width(460).resizable(false).build();
        if self.win.is_visible() {
            w.set_transient_for(Some(&self.win));
            w.set_modal(true);
        }
        let reply = Rc::new(Cell::new(Some(req.reply)));
        let answer = {
            let reply = reply.clone();
            let w = w.clone();
            move |ok: bool| {
                if let Some(r) = reply.take() {
                    let _ = r.send(ok);
                }
                w.close();
            }
        };
        let b = gtk::Box::new(gtk::Orientation::Vertical, 12);
        b.add_css_class("lockcard");
        b.set_margin_top(12);
        b.set_margin_bottom(12);
        b.set_margin_start(12);
        b.set_margin_end(12);
        let k = lbl("🔑", &["kb"]);
        k.set_xalign(0.5);
        k.set_halign(gtk::Align::Center);
        b.append(&k);
        let t = lbl(&format!("Autoriser l'utilisation de la clé « {name} » ?"), &["mname"]);
        t.set_wrap(true);
        t.set_xalign(0.5);
        b.append(&t);
        let s = lbl("Un programme de ta session (ssh, git, sshfs…) veut s'authentifier avec cette clé de l'agent Kura.", &["hint"]);
        s.set_wrap(true);
        s.set_xalign(0.5);
        b.append(&s);
        let f = lbl(&fp, &["mono"]);
        f.set_xalign(0.5);
        f.set_ellipsize(gtk::pango::EllipsizeMode::Middle);
        b.append(&f);
        let left = Rc::new(Cell::new(55u32));
        let count = lbl("Refus automatique dans 55 s", &["hint"]);
        count.set_xalign(0.5);
        b.append(&count);
        let row = gtk::Box::new(gtk::Orientation::Horizontal, 10);
        row.set_homogeneous(true);
        let no = btn("Refuser", &["danger"]);
        let yes = btn("Autoriser", &["pri"]);
        row.append(&no);
        row.append(&yes);
        b.append(&row);
        w.set_content(Some(&b));
        let an = answer.clone();
        no.connect_clicked(move |_| an(false));
        let an = answer.clone();
        yes.connect_clicked(move |_| an(true));
        let r2 = reply.clone();
        w.connect_close_request(move |_| {
            if let Some(r) = r2.take() {
                let _ = r.send(false);
            }
            glib::Propagation::Proceed
        });
        let (w2, an) = (w.clone(), answer.clone());
        glib::timeout_add_seconds_local(1, move || {
            if !w2.is_visible() {
                return glib::ControlFlow::Break;
            }
            let l = left.get().saturating_sub(1);
            left.set(l);
            count.set_text(&format!("Refus automatique dans {l} s"));
            if l == 0 {
                an(false);
                return glib::ControlFlow::Break;
            }
            glib::ControlFlow::Continue
        });
        w.present();
        yes.grab_focus();
    }

    // ---------------------------------------------------------------- arrière-plan
    fn on_tray(self: &Rc<Self>, ev: TrayEvent) {
        match ev {
            TrayEvent::Show => self.win.present(),
            TrayEvent::Revoke => self.revoke_all(true),
            TrayEvent::LockVault => self.lock(),
            TrayEvent::Quit => self.quit_all(),
        }
    }

    /// Fermeture de la fenêtre : si l'agent central tourne, Kura reste en arrière-plan
    /// (coffre verrouillé, secrets effacés) ; sinon on quitte.
    pub(super) fn on_close_request(self: &Rc<Self>) -> glib::Propagation {
        if self.central.borrow().is_some() && !self.quitting.get() {
            if self.vault.borrow().is_some() {
                self.lock();
            }
            self.win.set_visible(false);
            let n = gio_notification("Kura reste en arrière-plan", "L'agent SSH central continue. Rouvre Kura depuis l'icône ou le menu des applications.");
            self.app.send_notification(Some("kura-fond"), &n);
            return glib::Propagation::Stop;
        }
        self.shutdown();
        glib::Propagation::Proceed
    }

    fn shutdown(&self) {
        self.password.borrow_mut().zeroize();
        if let Some(mut ag) = self.agent.borrow_mut().take() {
            ag.stop()
        }
        self.stop_central();
    }

    pub(super) fn quit_all(self: &Rc<Self>) {
        self.quitting.set(true);
        self.shutdown();
        self.app.quit();
    }
}

fn gio_notification(title: &str, body: &str) -> gtk::gio::Notification {
    let n = gtk::gio::Notification::new(title);
    n.set_body(Some(body));
    n
}
