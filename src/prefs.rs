//! Réglages non secrets, lisibles même coffre verrouillé (~/.config/kura/prefs.json),
//! et intégrations standard : ~/.ssh/config (IdentityAgent) et démarrage XDG (autostart).

use crate::vault::home;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Quand l'agent SSH central oublie ses clés.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Policy {
    /// en même temps que le coffre
    Coffre,
    /// au verrouillage de la session Linux (écran verrouillé, mise en veille)
    Session,
    /// jusqu'à la fermeture de session ou un verrouillage manuel
    Persistant,
    /// après une durée choisie (ssh-add -t)
    Duree,
}

impl Policy {
    pub const ALL: [Policy; 4] = [Policy::Coffre, Policy::Session, Policy::Persistant, Policy::Duree];

    pub fn label(self) -> &'static str {
        match self {
            Policy::Coffre => "Avec le coffre",
            Policy::Session => "Avec la session Linux",
            Policy::Persistant => "Jusqu'à la fin de session",
            Policy::Duree => "Après une durée choisie",
        }
    }

    pub fn explain(self) -> &'static str {
        match self {
            Policy::Coffre => "Les clés sont retirées dès que le coffre se verrouille (15 min d'inactivité, bouton, fermeture).",
            Policy::Session => "Les clés sont retirées quand l'écran se verrouille ou que le PC se met en veille (systemd-logind).",
            Policy::Persistant => "Les clés restent jusqu'à la déconnexion ou un clic sur « Révoquer ».",
            Policy::Duree => "Les clés expirent d'elles-mêmes après la durée choisie (ssh-add -t).",
        }
    }

    pub fn short(self, minutes: u32) -> String {
        match self {
            Policy::Coffre => "se vide avec le coffre".into(),
            Policy::Session => "se vide au verrouillage de la session".into(),
            Policy::Persistant => "garde ses clés jusqu'à la fermeture de session".into(),
            Policy::Duree => format!("clés valables {}", duration_fr(minutes)),
        }
    }
}

pub fn duration_fr(minutes: u32) -> String {
    match (minutes / 60, minutes % 60) {
        (0, m) => format!("{m} min"),
        (h, 0) => format!("{h} h"),
        (h, m) => format!("{h} h {m:02}"),
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Prefs {
    #[serde(default)]
    pub agent_enabled: bool,
    #[serde(default = "default_policy")]
    pub policy: Policy,
    #[serde(default = "default_lifetime")]
    pub lifetime_minutes: u32,
}

fn default_policy() -> Policy {
    Policy::Session
}

fn default_lifetime() -> u32 {
    60
}

impl Default for Prefs {
    fn default() -> Self {
        Prefs { agent_enabled: false, policy: default_policy(), lifetime_minutes: default_lifetime() }
    }
}

fn config_dir() -> PathBuf {
    std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from).unwrap_or_else(|| home().join(".config"))
}

fn prefs_path() -> PathBuf {
    config_dir().join("kura/prefs.json")
}

pub fn load() -> Prefs {
    std::fs::read(prefs_path()).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

pub fn save(p: &Prefs) -> Result<(), String> {
    let path = prefs_path();
    let data = serde_json::to_vec_pretty(p).map_err(|e| e.to_string())?;
    crate::vault::write_file(&path, &data).map_err(|e| e.to_string())
}

// ------------------------------------------------------------------ ~/.ssh/config

const BEGIN: &str = "# >>> Kura : agent SSH central (bloc géré par Kura)";
const END: &str = "# <<< Kura";

fn ssh_config(h: &Path) -> PathBuf {
    h.join(".ssh/config")
}

fn include_file(h: &Path) -> PathBuf {
    h.join(".ssh/kura-agent.conf")
}

/// Bloc à placer en tête de ~/.ssh/config (avant tout « Host », pour valoir partout).
fn block(h: &Path) -> String {
    format!("{BEGIN}\nInclude {}\n{END}\n", include_file(h).display())
}

pub fn ssh_integration_enabled() -> bool {
    integration_enabled_at(&home())
}

fn integration_enabled_at(h: &Path) -> bool {
    std::fs::read_to_string(ssh_config(h)).map(|s| s.contains(BEGIN)).unwrap_or(false)
}

/// `IdentityAgent` vers l'agent central pour toutes les connexions SSH de l'utilisateur.
/// Si Kura ne tourne pas, la socket est absente et ssh retombe sur les clés de ~/.ssh.
pub fn ssh_integration_enable(sock: &Path) -> Result<(), String> {
    integration_enable_at(&home(), sock)
}

pub fn ssh_integration_disable() -> Result<(), String> {
    integration_disable_at(&home())
}

fn integration_enable_at(h: &Path, sock: &Path) -> Result<(), String> {
    let inc = format!(
        "# Écrit par Kura. Désactive l'option dans Kura plutôt que de modifier ce fichier.\nHost *\n    IdentityAgent {}\n",
        sock.display()
    );
    crate::vault::write_file(&include_file(h), inc.as_bytes()).map_err(|e| e.to_string())?;
    let path = ssh_config(h);
    let cur = std::fs::read_to_string(&path).unwrap_or_default();
    if cur.contains(BEGIN) {
        return Ok(());
    }
    if path.exists() {
        std::fs::copy(&path, h.join(".ssh/config.avant-kura")).map_err(|e| e.to_string())?;
    }
    let new = format!("{}\n{}", block(h), cur);
    crate::vault::write_file(&path, new.as_bytes()).map_err(|e| e.to_string())
}

fn integration_disable_at(h: &Path) -> Result<(), String> {
    let path = ssh_config(h);
    if let Ok(cur) = std::fs::read_to_string(&path) {
        if let (Some(a), Some(b)) = (cur.find(BEGIN), cur.find(END)) {
            let end = b + END.len();
            let rest = cur[end..].strip_prefix('\n').unwrap_or(&cur[end..]);
            let rest = rest.strip_prefix('\n').unwrap_or(rest);
            let new = format!("{}{}", &cur[..a], rest);
            crate::vault::write_file(&path, new.as_bytes()).map_err(|e| e.to_string())?;
        }
    }
    let _ = std::fs::remove_file(include_file(h));
    Ok(())
}

// ------------------------------------------------------------------ démarrage automatique (XDG)

fn autostart_file() -> PathBuf {
    config_dir().join("autostart/io.github.getsugah.kura.desktop")
}

pub fn autostart_enabled() -> bool {
    autostart_file().exists()
}

pub fn autostart_set(on: bool) -> Result<(), String> {
    let f = autostart_file();
    if !on {
        let _ = std::fs::remove_file(&f);
        return Ok(());
    }
    if let Some(d) = f.parent() {
        std::fs::create_dir_all(d).map_err(|e| e.to_string())?;
    }
    let exe = std::env::current_exe().map(|p| p.display().to_string()).unwrap_or_else(|_| "kura".into());
    let exe = if exe.starts_with("/usr/") { "kura".to_string() } else { exe };
    std::fs::write(
        &f,
        format!(
            "[Desktop Entry]\nType=Application\nName=Kura (agent SSH)\nComment=Kura en arrière-plan : agent SSH central\n\
             Exec={exe} --background\nIcon=io.github.getsugah.kura\nTerminal=false\nNoDisplay=true\nX-GNOME-Autostart-enabled=true\n"
        ),
    )
    .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn integration_ssh_aller_retour() {
        let h = std::env::temp_dir().join(format!("kura-home-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&h);
        std::fs::create_dir_all(h.join(".ssh")).unwrap();
        let orig = "Host gitea\n    HostName 192.168.1.78\n    Port 222\n";
        std::fs::write(h.join(".ssh/config"), orig).unwrap();
        let sock = Path::new("/run/user/1000/kura/agent.sock");
        integration_enable_at(&h, sock).unwrap();
        let c = std::fs::read_to_string(h.join(".ssh/config")).unwrap();
        assert!(c.starts_with(BEGIN), "le bloc doit être en tête");
        assert!(c.ends_with(orig));
        assert!(std::fs::read_to_string(h.join(".ssh/kura-agent.conf")).unwrap().contains("IdentityAgent /run/user/1000/kura/agent.sock"));
        assert!(integration_enabled_at(&h));
        integration_enable_at(&h, sock).unwrap(); // idempotent
        assert_eq!(std::fs::read_to_string(h.join(".ssh/config")).unwrap().matches(BEGIN).count(), 1);
        integration_disable_at(&h).unwrap();
        assert_eq!(std::fs::read_to_string(h.join(".ssh/config")).unwrap(), orig);
        assert!(!h.join(".ssh/kura-agent.conf").exists());
        assert_eq!(std::fs::read_to_string(h.join(".ssh/config.avant-kura")).unwrap(), orig);
        let _ = std::fs::remove_dir_all(&h);
    }

    #[test]
    fn durees() {
        assert_eq!(duration_fr(45), "45 min");
        assert_eq!(duration_fr(120), "2 h");
        assert_eq!(duration_fr(90), "1 h 30");
    }
}
