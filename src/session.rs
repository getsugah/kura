//! Tout ce qui parle à OpenSSH :
//! - un ssh-agent privé à Kura (les clés privées restent en mémoire, jamais sur disque en clair) ;
//! - le relais de mot de passe (SSH_ASKPASS → socket privée → Kura) ;
//! - la vérification de l'état d'une machine (clé / mot de passe / hors ligne), une seule
//!   connexion par machine pour ne pas déclencher les pénalités d'OpenSSH (PerSourcePenalties).

use crate::vault::{Key, Machine};
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Dossier privé (0700) propre à chaque appel : kura-<pid>-<n>.
pub fn runtime_dir() -> PathBuf {
    static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let base = std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::temp_dir());
    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let d = base.join(format!("kura-{}-{n}", std::process::id()));
    let _ = std::fs::create_dir_all(d.join("cles"));
    let _ = std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700));
    d
}

/// Ce qu'il faut pour utiliser l'agent depuis un autre fil d'exécution.
#[derive(Clone)]
pub struct AgentRef {
    pub sock: PathBuf,
    pub dir: PathBuf,
}

impl AgentRef {
    pub fn pub_path(&self, k: &Key) -> PathBuf {
        self.dir.join("cles").join(format!("{}.pub", k.id))
    }
}

/// Dossiers kura-<pid> d'instances disparues : agent orphelin tué, dossier supprimé.
fn sweep_orphans() {
    let base = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from).unwrap_or_else(std::env::temp_dir);
    let Ok(rd) = std::fs::read_dir(&base) else { return };
    for e in rd.flatten() {
        let n = e.file_name().to_string_lossy().to_string();
        // kura-<pid>-<n> (ou kura-<pid> des versions précédentes)
        let Some(pid) = n.strip_prefix("kura-").and_then(|p| p.split('-').next()).and_then(|p| p.parse::<u32>().ok()) else { continue };
        if pid == std::process::id() || std::path::Path::new(&format!("/proc/{pid}")).exists() {
            continue;
        }
        crate::central::kill_stale(&e.path().join("agent.sock"));
        let _ = std::fs::remove_dir_all(e.path());
    }
}

pub struct Agent {
    child: Option<Child>,
    pub sock: PathBuf,
    pub dir: PathBuf,
    /// clés refusées par ssh-add (ex. protégées par une phrase de passe)
    pub failed: Vec<String>,
}

impl Agent {
    pub fn start() -> Agent {
        sweep_orphans();
        let dir = runtime_dir();
        let sock = dir.join("agent.sock");
        let child = crate::central::spawn_agent(&sock, &[]).ok();
        Agent { child, sock, dir, failed: vec![] }
    }

    pub fn r(&self) -> AgentRef {
        AgentRef { sock: self.sock.clone(), dir: self.dir.clone() }
    }

    pub fn pub_path(&self, k: &Key) -> PathBuf {
        self.r().pub_path(k)
    }

    /// Recharge toutes les clés du coffre dans l'agent.
    pub fn load_keys(&mut self, keys: &[Key]) {
        self.failed.clear();
        let _ = Command::new("ssh-add").arg("-D").env("SSH_AUTH_SOCK", &self.sock)
            .stdout(Stdio::null()).stderr(Stdio::null()).status();
        for k in keys {
            let _ = std::fs::write(self.pub_path(k), format!("{}\n", k.public));
            let child = Command::new("ssh-add")
                .arg("-q")
                .arg("-")
                .env("SSH_AUTH_SOCK", &self.sock)
                .env("SSH_ASKPASS", "/bin/false")
                .env("SSH_ASKPASS_REQUIRE", "force")
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn();
            let ok = match child {
                Ok(mut c) => {
                    if let Some(mut si) = c.stdin.take() {
                        let _ = si.write_all(k.private.as_bytes());
                    }
                    c.wait().map(|s| s.success()).unwrap_or(false)
                }
                Err(_) => false,
            };
            if !ok { self.failed.push(k.name.clone()) }
        }
    }

    pub fn stop(&mut self) {
        if let Some(mut c) = self.child.take() {
            crate::central::stop_agent(&mut c, &self.sock);
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Drop for Agent {
    fn drop(&mut self) {
        self.stop();
    }
}

// ------------------------------------------------------------------ relais de mot de passe

/// Serveur côté Kura : jeton à usage unique → mot de passe.
#[derive(Clone)]
pub struct Askpass {
    pub sock: PathBuf,
    tokens: Arc<Mutex<HashMap<String, crate::vault::Secret>>>,
}

impl Askpass {
    pub fn start(dir: &std::path::Path) -> Askpass {
        let sock = dir.join("askpass.sock");
        let _ = std::fs::remove_file(&sock);
        let tokens: Arc<Mutex<HashMap<String, crate::vault::Secret>>> = Arc::default();
        if let Ok(l) = UnixListener::bind(&sock) {
            let _ = std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o600));
            let t = tokens.clone();
            std::thread::spawn(move || {
                for s in l.incoming().flatten() {
                    let _ = serve(s, &t);
                }
            });
        }
        Askpass { sock, tokens }
    }

    pub fn token_for(&self, password: &str) -> String {
        let t = crate::vault::new_id() + &crate::vault::new_id();
        self.tokens.lock().unwrap().insert(t.clone(), password.into());
        t
    }

    pub fn clear(&self) {
        self.tokens.lock().unwrap().clear();
    }
}

fn serve(s: UnixStream, tokens: &Arc<Mutex<HashMap<String, crate::vault::Secret>>>) -> std::io::Result<()> {
    s.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut r = BufReader::new(s.try_clone()?);
    let mut token = String::new();
    let mut prompt = String::new();
    r.read_line(&mut token)?;
    r.read_line(&mut prompt)?;
    let p = prompt.to_lowercase();
    let mut w = s;
    // on ne répond qu'aux demandes de mot de passe, une seule fois par jeton
    if p.contains("password") || p.contains("mot de passe") {
        if let Some(pw) = tokens.lock().unwrap().remove(token.trim()) {
            w.write_all(pw.as_bytes())?;
        }
    }
    Ok(())
}

/// Côté programme lancé par ssh (`kura` avec KURA_ASKPASS_SOCK) : imprime le mot de passe.
pub fn askpass_client() -> i32 {
    let (Ok(sock), Ok(token)) = (std::env::var("KURA_ASKPASS_SOCK"), std::env::var("KURA_ASKPASS_TOKEN")) else {
        return 1;
    };
    let prompt = std::env::args().nth(1).unwrap_or_default().replace('\n', " ");
    let Ok(mut s) = UnixStream::connect(sock) else { return 1 };
    if writeln!(s, "{token}\n{prompt}").is_err() { return 1 }
    let _ = s.shutdown(std::net::Shutdown::Write);
    let mut pw = String::new();
    let _ = s.read_to_string(&mut pw);
    if pw.is_empty() {
        return 1;
    }
    println!("{pw}");
    0
}

// ------------------------------------------------------------------ commande ssh

pub struct Launch {
    pub argv: Vec<String>,
    pub env: Vec<String>,
}

/// `opts` : options ssh (placées avant la destination) ; `remote` : commande à exécuter (après).
pub fn ssh_command(m: &Machine, key: Option<&Key>, agent: &AgentRef, askpass: &Askpass, opts: &[&str], remote: Option<&str>) -> Launch {
    let mut argv: Vec<String> = vec!["ssh".into()];
    argv.extend(opts.iter().map(|s| s.to_string()));
    let mut env = vec![format!("SSH_AUTH_SOCK={}", agent.sock.display())];
    argv.extend(["-o".into(), format!("IdentityAgent={}", agent.sock.display())]);
    argv.extend(["-o".into(), "StrictHostKeyChecking=accept-new".into()]);
    if let Some(k) = key {
        argv.extend(["-o".into(), "IdentitiesOnly=yes".into(), "-i".into(), agent.pub_path(k).display().to_string()]);
    }
    if let Some(pw) = m.password.as_deref().filter(|p| !p.is_empty()) {
        let exe = std::env::current_exe().map(|p| p.display().to_string()).unwrap_or_else(|_| "kura".into());
        env.push(format!("SSH_ASKPASS={exe}"));
        env.push("SSH_ASKPASS_REQUIRE=force".into());
        env.push(format!("KURA_ASKPASS_SOCK={}", askpass.sock.display()));
        env.push(format!("KURA_ASKPASS_TOKEN={}", askpass.token_for(pw)));
        argv.extend(["-o".into(), "NumberOfPasswordPrompts=1".into()]);
    }
    if m.port != 22 {
        argv.extend(["-p".into(), m.port.to_string()]);
    }
    argv.push(format!("{}@{}", m.user, m.host));
    if let Some(r) = remote {
        argv.push(r.to_string());
    }
    Launch { argv, env }
}

// ------------------------------------------------------------------ vérification d'état

#[derive(Clone, Debug, PartialEq)]
pub enum Status {
    Unknown,
    Checking,
    /// connexion par clé réussie (id de la clé du coffre, ou vide si clé inconnue de Kura)
    Key(String),
    Password,
    Offline,
    Refused,
    Blocked,
    HostKeyChanged,
}

impl Status {
    pub fn label(&self) -> &'static str {
        match self {
            Status::Unknown => "? non vérifié",
            Status::Checking => "… vérification",
            Status::Key(_) => "● clé",
            Status::Password => "● mot de passe",
            Status::Offline => "○ hors ligne",
            Status::Refused => "● refusé",
            Status::Blocked => "● coupé",
            Status::HostKeyChanged => "● clé d'hôte changée",
        }
    }
    pub fn css(&self) -> &'static str {
        match self {
            Status::Key(_) => "st-key",
            Status::Password => "st-pw",
            Status::Offline | Status::Unknown | Status::Checking => "st-off",
            _ => "st-bad",
        }
    }
}

fn reachable(host: &str, port: u16) -> bool {
    use std::net::ToSocketAddrs;
    let Ok(addrs) = (host, port).to_socket_addrs() else { return false };
    addrs.into_iter().any(|a| std::net::TcpStream::connect_timeout(&a, Duration::from_secs(2)).is_ok())
}

/// Une seule connexion qui propose les clés candidates ; lit dans le journal -v celle acceptée.
pub fn probe(m: &Machine, keys: &[Key], agent_sock: &std::path::Path, pub_dir: &std::path::Path) -> Status {
    if !reachable(&m.host, m.port) {
        return Status::Offline;
    }
    let mut cand: Vec<&Key> = vec![];
    if let Some(k) = m.key_id.as_ref().and_then(|id| keys.iter().find(|k| &k.id == id)) {
        cand.push(k);
    }
    for k in keys {
        if !cand.iter().any(|c| c.id == k.id) { cand.push(k) }
    }
    let mut cmd = Command::new("ssh");
    cmd.args(["-v", "-o", "BatchMode=yes", "-o", "ConnectTimeout=5", "-o", "NumberOfPasswordPrompts=0",
              "-o", "StrictHostKeyChecking=accept-new", "-o", "PreferredAuthentications=publickey",
              "-o", "IdentitiesOnly=yes"])
        .arg("-o").arg(format!("IdentityAgent={}", agent_sock.display()))
        .env("SSH_AUTH_SOCK", agent_sock);
    for k in cand.iter().take(5) {
        cmd.arg("-i").arg(pub_dir.join(format!("{}.pub", k.id)));
    }
    cmd.args(["-p", &m.port.to_string()]).arg(format!("{}@{}", m.user, m.host)).arg("true");
    let Ok(out) = cmd.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::piped()).output() else {
        return Status::Unknown;
    };
    let log = String::from_utf8_lossy(&out.stderr);
    if out.status.code() != Some(255) {
        // « Server accepts key: /run/user/…/cles/<id>.pub ED25519 … »
        let id = log
            .lines()
            .filter_map(|l| l.split("Server accepts key: ").nth(1))
            .filter_map(|r| r.split_whitespace().next())
            .filter_map(|p| std::path::Path::new(p).file_stem().map(|s| s.to_string_lossy().to_string()))
            .last()
            .unwrap_or_default();
        return Status::Key(id);
    }
    if log.contains("Host key verification failed") || log.contains("REMOTE HOST IDENTIFICATION") {
        return Status::HostKeyChanged;
    }
    let methods = log
        .lines()
        .find_map(|l| l.split("Permission denied (").nth(1).map(|r| r.trim_end_matches(").").trim_end_matches(')').to_string()))
        .or_else(|| log.lines().find_map(|l| l.split("Authentications that can continue: ").nth(1).map(String::from)))
        .unwrap_or_default();
    if log.contains("No ") && log.contains("host key is known") {
        // jamais connecté : on ne peut pas tester la clé sans accepter l'hôte
        return if methods.contains("password") { Status::Password } else { Status::Unknown };
    }
    if methods.contains("password") || methods.contains("keyboard-interactive") {
        Status::Password
    } else if !methods.is_empty() {
        Status::Refused
    } else {
        Status::Blocked
    }
}

/// Installe la clé publique sur la machine (authorized_keys), en s'authentifiant
/// avec le mot de passe du coffre via le relais. Renvoie le journal en cas d'échec.
pub fn deploy_key(m: &Machine, key: &Key, agent: &AgentRef, askpass: &Askpass) -> Result<(), String> {
    let line = crate::vault::pub_core(&key.public) + " " + key.public.split_whitespace().nth(2).unwrap_or("kura");
    // $2 = corps base64 de la clé : une ligne existante avec options (from=…, command=…)
    // compte comme « déjà installée » et n'est jamais doublée sans ses restrictions.
    let blob = key.public.split_whitespace().nth(1).unwrap_or("");
    if blob.is_empty() {
        return Err("Clé publique illisible.".into());
    }
    // rien n'est écrit (ni même la date touchée) si la clé est déjà là
    let script = "umask 077; mkdir -p ~/.ssh && \
                  (grep -qF \"$2\" ~/.ssh/authorized_keys 2>/dev/null || printf '%s\\n' \"$1\" >> ~/.ssh/authorized_keys)";
    let q = |s: &str| format!("'{}'", s.replace('\'', "'\\''"));
    let remote = format!("sh -c {} kura {} {}", q(script), q(&line), q(blob));
    let mut mm = m.clone();
    mm.key_id = None;
    let l = ssh_command(&mm, None, agent, askpass, &["-o", "BatchMode=no", "-o", "ConnectTimeout=8"], Some(&remote));
    let mut cmd = Command::new(&l.argv[0]);
    cmd.args(&l.argv[1..]).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    for e in &l.env {
        if let Some((k, v)) = e.split_once('=') { cmd.env(k, v); }
    }
    let out = cmd.output().map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run_client(sock: &std::path::Path, token: &str, prompt: &str) -> (i32, String) {
        // binaire construit par cargo à côté du dossier deps/ des tests
        let exe = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("target/debug/kura");
        let out = Command::new(exe)
            .arg(prompt)
            .env("KURA_ASKPASS_SOCK", sock)
            .env("KURA_ASKPASS_TOKEN", token)
            .output()
            .expect("kura compilé (cargo build)");
        (out.status.code().unwrap_or(-1), String::from_utf8_lossy(&out.stdout).trim_end().to_string())
    }

    #[test]
    fn relais_mot_de_passe() {
        let dir = std::env::temp_dir().join(format!("kura-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let ap = Askpass::start(&dir);
        let t = ap.token_for("pa$$ 'mot' é");
        // autre question que le mot de passe : refus
        assert_eq!(run_client(&ap.sock, &t, "Are you sure you want to continue connecting?").0, 1);
        // le mot de passe, une fois
        assert_eq!(run_client(&ap.sock, &t, "getsugah@192.168.1.14's password: "), (0, "pa$$ 'mot' é".into()));
        // jeton déjà utilisé : refus
        assert_eq!(run_client(&ap.sock, &t, "getsugah@192.168.1.14's password: ").0, 1);
        // mauvais jeton : refus
        assert_eq!(run_client(&ap.sock, "faux", "password: ").0, 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Test réel (à lancer à la main) : redéployer une clé DÉJÀ présente ne doit rien changer.
    /// KURA_TEST_HOST=user@hote KURA_TEST_KEY=~/.ssh/cle cargo test -- --ignored redeploiement
    #[test]
    #[ignore]
    fn redeploiement_sans_doublon() {
        let target = std::env::var("KURA_TEST_HOST").expect("KURA_TEST_HOST");
        let keyp = std::env::var("KURA_TEST_KEY").expect("KURA_TEST_KEY");
        let k = crate::importer::read_key(std::path::Path::new(&keyp)).expect("clé lisible").key;
        let (user, host) = target.split_once('@').unwrap();
        let m = Machine { user: user.into(), host: host.into(), port: 22, ..Default::default() };
        let mut agent = Agent::start();
        agent.load_keys(std::slice::from_ref(&k));
        let ap = Askpass::start(&agent.dir);
        let sum = || {
            let l = ssh_command(&m, Some(&k), &agent.r(), &ap, &["-o", "BatchMode=yes"], Some("sha256sum ~/.ssh/authorized_keys; stat -c %Y ~/.ssh/authorized_keys"));
            let out = Command::new(&l.argv[0]).args(&l.argv[1..]).env("SSH_AUTH_SOCK", &agent.sock).output().unwrap();
            String::from_utf8_lossy(&out.stdout).to_string()
        };
        let before = sum();
        assert!(!before.is_empty(), "lecture impossible");
        deploy_key(&m, &k, &agent.r(), &ap).expect("déploiement");
        assert_eq!(before, sum(), "authorized_keys a changé");
        agent.stop();
    }
}
