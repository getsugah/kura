//! Verrouillage de la session Linux, via systemd-logind sur D-Bus (bus système).
//! Indépendant de l'environnement : GNOME, KDE, Hyprland (hyprlock / loginctl lock-session)…
//!
//! Signaux suivis :
//! - org.freedesktop.login1.Session.Lock / Unlock (loginctl lock-session, gestionnaires d'inactivité) ;
//! - propriété LockedHint de la session (mise à jour par les écrans de verrouillage) ;
//! - org.freedesktop.login1.Manager.PrepareForSleep(true) (mise en veille / hibernation).

use gtk::gio;
use gtk::glib;
use gtk::prelude::*;
use std::rc::Rc;

const LOGIN1: &str = "org.freedesktop.login1";
const SESSION: &str = "org.freedesktop.login1.Session";
const MANAGER: &str = "org.freedesktop.login1.Manager";

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Event {
    Locked,
    Unlocked,
    Sleep,
}

pub struct Watch {
    _subs: Vec<gio::SignalSubscription>,
    #[allow(dead_code)]
    pub session: String,
}

fn call(conn: &gio::DBusConnection, path: &str, iface: &str, method: &str, args: Option<&glib::Variant>) -> Option<glib::Variant> {
    conn.call_sync(Some(LOGIN1), path, iface, method, args, None, gio::DBusCallFlags::NONE, 3000, None::<&gio::Cancellable>)
        .ok()
}

/// Chemin D-Bus de la session graphique de l'utilisateur.
fn session_path(conn: &gio::DBusConnection) -> Option<String> {
    let uid = unsafe { libc::getuid() };
    // 1) la session qui contient ce processus (lancé depuis le bureau ou l'autostart XDG),
    //    à condition qu'elle appartienne bien à cet utilisateur
    if let Some(v) = call(conn, "/org/freedesktop/login1", MANAGER, "GetSessionByPID", Some(&(std::process::id(),).to_variant())) {
        if let Some(p) = v.child_value(0).get::<glib::variant::ObjectPath>() {
            let p = p.as_str().to_string();
            let owner = call(conn, &p, "org.freedesktop.DBus.Properties", "Get", Some(&(SESSION, "User").to_variant()))
                .and_then(|r| r.child_value(0).as_variant())
                .and_then(|uo| uo.child_value(0).get::<u32>());
            if owner == Some(uid) {
                return Some(p);
            }
        }
    }
    // 2) sinon (service systemd --user, session héritée…) : la session « Display » de l'utilisateur
    let user = call(conn, "/org/freedesktop/login1", MANAGER, "GetUser", Some(&(uid,).to_variant()))?;
    let upath = user.child_value(0).get::<glib::variant::ObjectPath>()?.as_str().to_string();
    let disp = call(conn, &upath, "org.freedesktop.DBus.Properties", "Get", Some(&("org.freedesktop.login1.User", "Display").to_variant()))?;
    // (v) → (so)
    let inner = disp.child_value(0).as_variant()?;
    let p = inner.child_value(1).get::<glib::variant::ObjectPath>()?;
    let p = p.as_str().to_string();
    if p == "/" { None } else { Some(p) }
}

/// Démarre la surveillance ; `None` si logind est inaccessible (l'appli fonctionne quand même).
pub fn watch(on_event: impl Fn(Event) + 'static) -> Option<Watch> {
    let conn = gio::bus_get_sync(gio::BusType::System, None::<&gio::Cancellable>).ok()?;
    let session = session_path(&conn)?;
    if std::env::var_os("KURA_DEBUG").is_some() {
        eprintln!("[kura] logind : session surveillée {session}");
    }
    let cb = Rc::new(on_event);
    let mut subs = vec![];
    for (member, ev) in [("Lock", Event::Locked), ("Unlock", Event::Unlocked)] {
        let cb = cb.clone();
        subs.push(conn.subscribe_to_signal(Some(LOGIN1), Some(SESSION), Some(member), Some(&session), None, gio::DBusSignalFlags::NONE, move |_| cb(ev)));
    }
    {
        let cb = cb.clone();
        subs.push(conn.subscribe_to_signal(
            Some(LOGIN1),
            Some("org.freedesktop.DBus.Properties"),
            Some("PropertiesChanged"),
            Some(&session),
            Some(SESSION),
            gio::DBusSignalFlags::NONE,
            move |s| {
                // (s a{sv} as) : interface, propriétés modifiées, invalidées
                let changed = s.parameters.child_value(1);
                for i in 0..changed.n_children() {
                    let entry = changed.child_value(i); // {sv}
                    if entry.child_value(0).str() == Some("LockedHint") {
                        if let Some(b) = entry.child_value(1).as_variant().and_then(|v| v.get::<bool>()) {
                            cb(if b { Event::Locked } else { Event::Unlocked });
                        }
                    }
                }
            },
        ));
    }
    {
        let cb = cb.clone();
        subs.push(conn.subscribe_to_signal(
            Some(LOGIN1),
            Some(MANAGER),
            Some("PrepareForSleep"),
            Some("/org/freedesktop/login1"),
            None,
            gio::DBusSignalFlags::NONE,
            move |s| {
                if s.parameters.child_value(0).get::<bool>().unwrap_or(false) {
                    cb(Event::Sleep);
                }
            },
        ));
    }
    Some(Watch { _subs: subs, session })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    /// Test réel (à lancer à la main) : verrouille puis déverrouille la session via logind.
    #[test]
    #[ignore]
    fn verrouillage_session_reel() {
        let got: Rc<RefCell<Vec<Event>>> = Rc::default();
        let g = got.clone();
        let w = watch(move |e| g.borrow_mut().push(e)).expect("logind joignable et session trouvée");
        eprintln!("session D-Bus : {}", w.session);
        // « _31140 » → « 1140 » (échappement D-Bus : _XX = octet hexadécimal)
        let raw = w.session.rsplit('/').next().unwrap();
        let mut id = String::new();
        let mut it = raw.chars().peekable();
        while let Some(c) = it.next() {
            if c == '_' {
                let h: String = [it.next().unwrap(), it.next().unwrap()].iter().collect();
                id.push(u8::from_str_radix(&h, 16).unwrap() as char);
            } else {
                id.push(c);
            }
        }
        eprintln!("session : {id}");
        let ctx = glib::MainContext::default();
        let run = |cmd: &str| {
            let st = std::process::Command::new("loginctl").arg(cmd).arg(&id).status().unwrap();
            assert!(st.success(), "loginctl {cmd}");
            let t = std::time::Instant::now();
            while t.elapsed() < std::time::Duration::from_secs(2) {
                ctx.iteration(false);
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
        };
        run("lock-session");
        run("unlock-session");
        let v = got.borrow().clone();
        eprintln!("événements : {v:?}");
        assert!(v.contains(&Event::Locked));
        assert!(v.contains(&Event::Unlocked));
    }
}
