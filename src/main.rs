mod central;
mod importer;
mod logind;
mod prefs;
mod session;
mod sftp;
mod tray;
mod ui;
mod vault;

use adw::prelude::*;

pub const APP_ID: &str = "io.github.getsugah.kura";

fn main() -> gtk::glib::ExitCode {
    // appelé par ssh comme SSH_ASKPASS : on relaie le mot de passe du coffre
    if std::env::var_os("KURA_ASKPASS_TOKEN").is_some() {
        std::process::exit(session::askpass_client());
    }
    // gardien d'un ssh-agent (voir central::spawn_agent)
    {
        let a: Vec<String> = std::env::args().collect();
        if a.get(1).map(String::as_str) == Some("--agent-watchdog") {
            if let Some(sock) = a.get(2) {
                std::process::exit(central::watchdog_main(sock));
            }
            std::process::exit(2);
        }
    }
    // appelé par l'agent central (ssh-add -c) : demander la confirmation à Kura
    if std::env::var_os("KURA_CONFIRM_SOCK").is_some() {
        std::process::exit(central::confirm_client());
    }
    if std::env::args().nth(1).as_deref() == Some("--scan") {
        scan();
        return gtk::glib::ExitCode::SUCCESS;
    }
    if std::env::args().nth(1).as_deref() == Some("--version") {
        println!("kura {}", env!("CARGO_PKG_VERSION"));
        return gtk::glib::ExitCode::SUCCESS;
    }
    let args: Vec<String> = std::env::args().collect();
    let has = |f: &str| args.iter().skip(1).any(|a| a == f);
    let app = adw::Application::builder().application_id(APP_ID).build();
    // action relayée à l'instance principale (instance unique GApplication, D-Bus)
    let revoke = gtk::gio::SimpleAction::new("revoke", None);
    revoke.connect_activate(|_, _| ui::cli_revoke());
    app.add_action(&revoke);
    if has("--revoke") {
        if app.register(None::<&gtk::gio::Cancellable>).is_ok() && app.is_remote() {
            app.activate_action("revoke", None);
            if let Some(c) = app.dbus_connection() {
                let _ = c.flush_sync(None::<&gtk::gio::Cancellable>);
            }
            println!("Toutes les clés de l'agent Kura ont été révoquées.");
        } else {
            println!("Kura ne tourne pas : aucun agent central actif.");
        }
        return gtk::glib::ExitCode::SUCCESS;
    }
    if has("--background") {
        ui::BACKGROUND.store(true, std::sync::atomic::Ordering::Relaxed);
        if app.register(None::<&gtk::gio::Cancellable>).is_ok() && app.is_remote() {
            return gtk::glib::ExitCode::SUCCESS; // déjà lancé
        }
    }
    app.connect_activate(|app| {
        if let Some(w) = app.windows().first() {
            w.present();
            return;
        }
        ui::build(app);
    });
    // nos options sont traitées ici ; GApplication ne voit que le nom du programme
    app.run_with_args(&args[..1])
}

/// `kura --scan` : inventaire et état des connexions de ce PC, sans toucher au coffre.
fn scan() {
    let found = importer::discover_machines();
    let keys = importer::discover_keys(&found);
    println!("Clés trouvées : {}", keys.len());
    for k in &keys {
        println!("  {:<28} {:<8} {}{}", k.key.name, k.key.kind(), k.path.display(),
                 if k.protected { "  (phrase de passe)" } else { "" });
    }
    let usable: Vec<vault::Key> = keys.iter().filter(|k| !k.protected).map(|k| k.key.clone()).collect();
    let mut agent = session::Agent::start();
    agent.load_keys(&usable);
    let r = agent.r();
    println!("\nMachines trouvées : {}", found.len());
    let mut handles = vec![];
    for f in found {
        let keys = usable.clone();
        let r = r.clone();
        let by_path: Vec<(std::path::PathBuf, String)> = keys_paths(&keys, &f);
        handles.push(std::thread::spawn(move || {
            let mut m = f.machine.clone();
            m.key_id = by_path.first().map(|x| x.1.clone());
            let s = session::probe(&m, &keys, &r.sock, &r.dir.join("cles"));
            let kname = match &s {
                session::Status::Key(id) => keys.iter().find(|k| &k.id == id).map(|k| k.name.clone()).unwrap_or_default(),
                _ => String::new(),
            };
            format!("  {:<24} {:<32} {:<22} {} [{}]", m.name, m.target(), s.label(), kname, f.sources.join(","))
        }));
    }
    for h in handles {
        if let Ok(l) = h.join() { println!("{l}") }
    }
    agent.stop();
}

fn keys_paths(keys: &[vault::Key], f: &importer::Found) -> Vec<(std::path::PathBuf, String)> {
    let Some(p) = &f.key_path else { return vec![] };
    let Some(k) = importer::read_key(p) else { return vec![] };
    keys.iter()
        .filter(|e| vault::pub_core(&e.public) == vault::pub_core(&k.key.public))
        .map(|e| (p.clone(), e.id.clone()))
        .collect()
}
