mod importer;
mod session;
mod sftp;
mod ui;
mod vault;

use adw::prelude::*;

pub const APP_ID: &str = "io.github.getsugah.kura";

fn main() -> gtk::glib::ExitCode {
    // appelé par ssh comme SSH_ASKPASS : on relaie le mot de passe du coffre
    if std::env::var_os("KURA_ASKPASS_TOKEN").is_some() {
        std::process::exit(session::askpass_client());
    }
    if std::env::args().nth(1).as_deref() == Some("--scan") {
        scan();
        return gtk::glib::ExitCode::SUCCESS;
    }
    if std::env::args().nth(1).as_deref() == Some("--version") {
        println!("kura {}", env!("CARGO_PKG_VERSION"));
        return gtk::glib::ExitCode::SUCCESS;
    }
    let app = adw::Application::builder().application_id(APP_ID).build();
    app.connect_activate(|app| {
        if let Some(w) = app.active_window() {
            w.present();
            return;
        }
        ui::build(app);
    });
    app.run()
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
