//! Agent SSH central : le `ssh-agent` d'OpenSSH à une adresse fixe
//! ($XDG_RUNTIME_DIR/kura/agent.sock), pour tout le système (terminal, git, sshfs…).
//!
//! - seules les clés autorisées (Key::agent) y sont chargées ;
//! - confirmation par clé avec `ssh-add -c` : ssh-agent appelle SSH_ASKPASS (= kura),
//!   qui relaie la question à l'interface par une socket privée ;
//! - durée de vie avec `ssh-add -t` ;
//! - l'agent meurt avec Kura (PR_SET_PDEATHSIG), même en cas de plantage.

use crate::vault::Key;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::Sender;
use std::time::{Duration, Instant};

pub fn dir() -> PathBuf {
    let base = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from).unwrap_or_else(std::env::temp_dir);
    let d = base.join("kura");
    let _ = std::fs::create_dir_all(&d);
    let _ = std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700));
    d
}

pub fn sock_path() -> PathBuf {
    dir().join("agent.sock")
}

/// Le binaire kura (gardien, relais askpass). Pendant les tests : celui construit par cargo.
pub fn kura_exe() -> PathBuf {
    #[cfg(test)]
    {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("target/debug/kura")
    }
    #[cfg(not(test))]
    {
        std::env::current_exe().unwrap_or_else(|_| PathBuf::from("kura"))
    }
}

fn pid_file(sock: &std::path::Path) -> PathBuf {
    PathBuf::from(format!("{}.pid", sock.display()))
}

fn alive_agent(pid: i32, sock: &std::path::Path) -> bool {
    std::fs::read(format!("/proc/{pid}/cmdline"))
        .map(|c| {
            let c = String::from_utf8_lossy(&c);
            c.contains("ssh-agent") && c.contains(&*sock.to_string_lossy())
        })
        .unwrap_or(false)
}

/// Tue un ssh-agent orphelin resté sur cette socket (plantage, SIGKILL…).
pub fn kill_stale(sock: &std::path::Path) {
    let pf = pid_file(sock);
    if let Some(pid) = std::fs::read_to_string(&pf).ok().and_then(|s| s.trim().parse::<i32>().ok()) {
        if alive_agent(pid, sock) {
            unsafe { libc::kill(pid, libc::SIGTERM) };
        }
    }
    let _ = std::fs::remove_file(&pf);
    let _ = std::fs::remove_file(sock);
}

/// Lance `ssh-agent -D -a sock` à travers le gardien (`kura --agent-watchdog sock`).
///
/// Pourquoi un gardien : sous Debian, ssh-agent est setgid (_ssh) et le noyau efface alors
/// PR_SET_PDEATHSIG ; un agent lancé directement survivrait à un plantage de Kura.
/// Le gardien, lui, voit disparaître Kura (getppid change) et tue l'agent.
pub fn spawn_agent(sock: &std::path::Path, env: &[(&str, &std::ffi::OsStr)]) -> Result<Child, String> {
    kill_stale(sock);
    let mut cmd = Command::new(kura_exe());
    cmd.arg("--agent-watchdog")
        .arg(sock)
        .env_remove("KURA_ASKPASS_TOKEN")
        .env_remove("KURA_ASKPASS_SOCK")
        .env_remove("KURA_CONFIRM_SOCK")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    for (k, v) in env {
        cmd.env(k, v);
    }
    let child = cmd.spawn().map_err(|e| format!("ssh-agent : {e}"))?;
    for _ in 0..150 {
        if sock.exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    Ok(child)
}

/// Arrête l'agent (via son pid) puis le gardien.
pub fn stop_agent(watchdog: &mut Child, sock: &std::path::Path) {
    if let Some(pid) = std::fs::read_to_string(pid_file(sock)).ok().and_then(|s| s.trim().parse::<i32>().ok()) {
        if alive_agent(pid, sock) {
            unsafe { libc::kill(pid, libc::SIGTERM) };
        }
    }
    for _ in 0..50 {
        if matches!(watchdog.try_wait(), Ok(Some(_))) {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let _ = watchdog.kill();
    let _ = watchdog.wait();
    let _ = std::fs::remove_file(pid_file(sock));
    let _ = std::fs::remove_file(sock);
}

/// Programme gardien (`kura --agent-watchdog <socket>`).
pub fn watchdog_main(sock: &str) -> i32 {
    let parent = unsafe { libc::getppid() };
    let mut c = match Command::new("ssh-agent")
        .args(["-D", "-a", sock])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(c) => c,
        Err(_) => return 1,
    };
    let pf = pid_file(std::path::Path::new(sock));
    let _ = std::fs::write(&pf, c.id().to_string());
    loop {
        std::thread::sleep(Duration::from_millis(300));
        if matches!(c.try_wait(), Ok(Some(_))) {
            break;
        }
        // Kura a disparu (plantage, SIGKILL, fin de session) : on emporte l'agent
        if unsafe { libc::getppid() } != parent {
            let _ = c.kill();
            let _ = c.wait();
            break;
        }
    }
    let _ = std::fs::remove_file(&pf);
    let _ = std::fs::remove_file(sock);
    0
}

/// Demande de confirmation transmise à l'interface.
pub struct ConfirmReq {
    pub prompt: String,
    pub reply: Sender<bool>,
}

pub struct Central {
    child: Option<Child>,
    pub sock: PathBuf,
    csock: PathBuf,
    /// empreinte → nom de la clé (non secret, utilisable coffre verrouillé)
    pub names: HashMap<String, String>,
    /// fin de validité des clés (politique « durée »)
    pub expires: Option<Instant>,
}

impl Central {
    pub fn start(confirm: Sender<ConfirmReq>) -> Result<Central, String> {
        Central::start_in(dir(), confirm)
    }

    /// Variante avec dossier explicite, utilisée par les tests.
    pub fn start_in(d: PathBuf, confirm: Sender<ConfirmReq>) -> Result<Central, String> {
        let sock = d.join("agent.sock");
        // instance unique (GApplication) : un agent encore présent ici est un orphelin
        kill_stale(&sock);
        let csock = d.join("confirm.sock");
        let _ = std::fs::remove_file(&csock);
        let l = UnixListener::bind(&csock).map_err(|e| e.to_string())?;
        let _ = std::fs::set_permissions(&csock, std::fs::Permissions::from_mode(0o600));
        std::thread::spawn(move || {
            for s in l.incoming().flatten() {
                let tx = confirm.clone();
                std::thread::spawn(move || serve_confirm(s, tx));
            }
        });
        // ssh-agent appelle SSH_ASKPASS (= kura) pour les clés à confirmer (ssh-add -c)
        let exe = kura_exe();
        let child = spawn_agent(
            &sock,
            &[
                ("SSH_ASKPASS", exe.as_os_str()),
                ("SSH_ASKPASS_REQUIRE", std::ffi::OsStr::new("force")),
                ("KURA_CONFIRM_SOCK", csock.as_os_str()),
            ],
        )?;
        Ok(Central { child: Some(child), sock, csock: d.join("confirm.sock"), names: HashMap::new(), expires: None })
    }

    fn ssh_add(&self) -> Command {
        let mut c = Command::new("ssh-add");
        c.env("SSH_AUTH_SOCK", &self.sock)
            .env("SSH_ASKPASS", "/bin/false")
            .env("SSH_ASKPASS_REQUIRE", "force")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        c
    }

    /// Vide l'agent puis charge les clés autorisées. Renvoie les noms refusés.
    pub fn load(&mut self, keys: &[Key], lifetime_min: Option<u32>) -> Vec<String> {
        self.revoke();
        let mut failed = vec![];
        for k in keys.iter().filter(|k| k.agent) {
            let mut c = self.ssh_add();
            c.arg("-q");
            if k.confirm {
                c.arg("-c");
            }
            if let Some(m) = lifetime_min {
                c.arg("-t").arg((m.max(1) as u64 * 60).to_string());
            }
            c.arg("-").stdin(Stdio::piped());
            let ok = match c.spawn() {
                Ok(mut ch) => {
                    if let Some(mut si) = ch.stdin.take() {
                        let _ = si.write_all(k.private.as_bytes());
                    }
                    ch.wait().map(|s| s.success()).unwrap_or(false)
                }
                Err(_) => false,
            };
            if ok {
                self.names.insert(k.fingerprint.clone(), k.name.clone());
            } else {
                failed.push(k.name.clone());
            }
        }
        self.expires = lifetime_min.map(|m| Instant::now() + Duration::from_secs(m.max(1) as u64 * 60));
        failed
    }

    /// Révocation immédiate de toutes les clés.
    pub fn revoke(&mut self) {
        let st = self.ssh_add().arg("-D").stderr(Stdio::piped()).output();
        if std::env::var_os("KURA_DEBUG").is_some() {
            eprintln!("[kura] ssh-add -D : {:?} {:?} (reste {} clé(s))", st.as_ref().map(|o| o.status), st.as_ref().map(|o| String::from_utf8_lossy(&o.stderr).to_string()), self.list().len());
        }
        self.names.clear();
        self.expires = None;
    }

    /// Clés réellement présentes : (empreinte, nom).
    pub fn list(&self) -> Vec<(String, String)> {
        let Ok(out) = self.ssh_add().arg("-l").stdout(Stdio::piped()).output() else { return vec![] };
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter_map(|l| {
                let mut it = l.split_whitespace();
                let _bits = it.next()?;
                let fp = it.next()?.to_string();
                if !fp.starts_with("SHA256:") {
                    return None;
                }
                let comment = it.collect::<Vec<_>>().join(" ");
                let name = self.names.get(&fp).cloned().unwrap_or(comment);
                Some((fp, name))
            })
            .collect()
    }

    pub fn stop(&mut self) {
        self.revoke();
        if let Some(mut c) = self.child.take() {
            stop_agent(&mut c, &self.sock);
        }
        let _ = std::fs::remove_file(&self.sock);
        let _ = std::fs::remove_file(&self.csock);
    }
}

impl Drop for Central {
    fn drop(&mut self) {
        self.stop();
    }
}

fn serve_confirm(s: UnixStream, tx: Sender<ConfirmReq>) {
    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
    let mut prompt = String::new();
    let mut r = &s;
    let _ = r.read_to_string(&mut prompt);
    let (rtx, rrx) = std::sync::mpsc::channel();
    let ok = tx.send(ConfirmReq { prompt, reply: rtx }).is_ok()
        // sans réponse en 60 s : refus
        && rrx.recv_timeout(Duration::from_secs(60)).unwrap_or(false);
    let mut w = &s;
    let _ = w.write_all(if ok { b"1" } else { b"0" });
}

/// Côté programme lancé par ssh-agent (`kura` avec KURA_CONFIRM_SOCK) : 0 = autorisé.
pub fn confirm_client() -> i32 {
    let Ok(sock) = std::env::var("KURA_CONFIRM_SOCK") else { return 1 };
    let prompt = std::env::args().nth(1).unwrap_or_default();
    let Ok(mut s) = UnixStream::connect(sock) else { return 1 };
    let _ = s.set_read_timeout(Some(Duration::from_secs(70)));
    if s.write_all(prompt.as_bytes()).is_err() {
        return 1;
    }
    let _ = s.shutdown(std::net::Shutdown::Write);
    let mut r = String::new();
    let _ = s.read_to_string(&mut r);
    if r.trim() == "1" { 0 } else { 1 }
}

/// « Allow use of key x@y?\nKey fingerprint SHA256:… » → empreinte.
pub fn prompt_fingerprint(p: &str) -> Option<String> {
    p.split_whitespace().find(|w| w.starts_with("SHA256:")).map(|w| w.trim_end_matches('.').to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    /// Le gardien emporte l'agent quand son parent est tué par SIGKILL (cas setgid Debian).
    #[test]
    fn agent_meurt_avec_kura() {
        let rt = std::env::temp_dir().join(format!("kura-wd-{}", std::process::id()));
        std::fs::create_dir_all(&rt).unwrap();
        let sock = rt.join("agent.sock");
        // « faux Kura » : un sh qui lance le gardien puis attend ; on le tuera en SIGKILL
        let mut parent = Command::new("sh")
            .arg("-c")
            .arg(format!("'{}' --agent-watchdog '{}' & wait", kura_exe().display(), sock.display()))
            .spawn()
            .unwrap();
        let pf = pid_file(&sock);
        let mut pid = None;
        for _ in 0..150 {
            if let Some(p) = std::fs::read_to_string(&pf).ok().and_then(|s| s.trim().parse::<i32>().ok()) {
                pid = Some(p);
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let pid = pid.expect("agent lancé");
        assert!(alive_agent(pid, &sock));
        parent.kill().unwrap(); // SIGKILL : aucun nettoyage possible côté parent
        let _ = parent.wait();
        let mut gone = false;
        for _ in 0..50 {
            if !alive_agent(pid, &sock) {
                gone = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(gone, "l'agent a survécu à son parent");
        assert!(!sock.exists());
        let _ = std::fs::remove_dir_all(&rt);
    }

    #[test]
    fn empreinte_dans_la_question() {
        let p = "Allow use of key kura@pc?\nKey fingerprint SHA256:abcDEF123.";
        assert_eq!(prompt_fingerprint(p).as_deref(), Some("SHA256:abcDEF123"));
    }

    /// Agent réel : seules les clés autorisées sont chargées, confirmation relayée, révocation.
    #[test]
    fn agent_central_reel() {
        let rt = std::env::temp_dir().join(format!("kura-rt-{}", std::process::id()));
        std::fs::create_dir_all(&rt).unwrap();
        std::fs::set_permissions(&rt, std::fs::Permissions::from_mode(0o700)).unwrap();
        let gen = |name: &str| -> Key {
            let p = rt.join(name);
            let st = Command::new("ssh-keygen").args(["-q", "-t", "ed25519", "-N", "", "-C", name, "-f"]).arg(&p).status().unwrap();
            assert!(st.success());
            let mut k = crate::importer::read_key(&p).unwrap().key;
            k.name = name.into();
            k
        };
        let mut a = gen("autorisee");
        a.agent = true;
        let b = gen("interdite");
        let mut c = gen("a-confirmer");
        c.agent = true;
        c.confirm = true;
        let (tx, rx) = std::sync::mpsc::channel::<ConfirmReq>();
        let mut ag = Central::start_in(rt.clone(), tx).unwrap();
        let failed = ag.load(&[a.clone(), b.clone(), c.clone()], None);
        assert!(failed.is_empty());
        let l = ag.list();
        let names: Vec<&str> = l.iter().map(|x| x.1.as_str()).collect();
        assert_eq!(l.len(), 2, "{names:?}");
        assert!(names.contains(&"autorisee") && names.contains(&"a-confirmer") && !names.contains(&"interdite"));
        // signature avec la clé à confirmer : la question arrive dans Kura, on refuse puis on accepte
        let sign = |key: &Key| -> bool {
            let pubf = rt.join(format!("{}.pubsign", key.name));
            std::fs::write(&pubf, &key.public).unwrap();
            let data = rt.join("data.txt");
            std::fs::write(&data, "bonjour").unwrap();
            Command::new("ssh-keygen")
                .args(["-Y", "sign", "-n", "file", "-U", "-f"])
                .arg(&pubf)
                .arg(&data)
                .env("SSH_AUTH_SOCK", &ag.sock)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .map(|s| s.success())
                .unwrap_or(false)
        };
        // la clé sans confirmation signe directement
        assert!(sign(&a));
        let answer = std::thread::spawn(move || {
            let r1 = rx.recv_timeout(Duration::from_secs(10)).expect("question 1");
            assert!(prompt_fingerprint(&r1.prompt).is_some());
            r1.reply.send(false).unwrap();
            let r2 = rx.recv_timeout(Duration::from_secs(10)).expect("question 2");
            r2.reply.send(true).unwrap();
        });
        assert!(!sign(&c), "refusée");
        assert!(sign(&c), "acceptée");
        answer.join().unwrap();
        // durée de vie
        ag.load(&[a.clone()], Some(1));
        assert!(ag.expires.is_some());
        assert_eq!(ag.list().len(), 1);
        ag.revoke();
        assert!(ag.list().is_empty());
        ag.stop();
        let _ = std::fs::remove_dir_all(&rt);
    }
}
