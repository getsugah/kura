//! Client SFTP (protocole version 3) au-dessus du `ssh` du système (`ssh -s … sftp`).
//! Même authentification que le terminal : clés du coffre via l'agent Kura, mot de passe
//! relayé, known_hosts habituel.

use std::collections::{HashMap, VecDeque};
use std::fs::File;
use std::io::{BufReader, Read, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::{Arc, Mutex};

const INIT: u8 = 1;
const VERSION: u8 = 2;
const OPEN: u8 = 3;
const CLOSE: u8 = 4;
const READ: u8 = 5;
const WRITE: u8 = 6;
#[allow(dead_code)]
const LSTAT: u8 = 7;
const OPENDIR: u8 = 11;
const READDIR: u8 = 12;
const REMOVE: u8 = 13;
const MKDIR: u8 = 14;
const RMDIR: u8 = 15;
const REALPATH: u8 = 16;
const STAT: u8 = 17;
const RENAME: u8 = 18;
const STATUS: u8 = 101;
const HANDLE: u8 = 102;
const DATA: u8 = 103;
const NAME: u8 = 104;
const ATTRS: u8 = 105;

const F_SIZE: u32 = 1;
const F_UIDGID: u32 = 2;
const F_PERM: u32 = 4;
const F_TIME: u32 = 8;
const F_EXT: u32 = 0x8000_0000;

const O_READ: u32 = 1;
const O_WRITE: u32 = 2;
const O_CREAT: u32 = 8;
const O_TRUNC: u32 = 0x10;

const CHUNK: u32 = 32 * 1024;
const INFLIGHT: usize = 16;

#[derive(Clone, Debug, PartialEq)]
pub struct Entry {
    pub name: String,
    pub size: u64,
    pub is_dir: bool,
    pub is_link: bool,
    pub mtime: u32,
}

#[derive(Default, Clone, Debug)]
struct Attrs {
    size: Option<u64>,
    perm: Option<u32>,
    mtime: Option<u32>,
}

impl Attrs {
    fn is_dir(&self) -> bool {
        self.perm.is_some_and(|p| p & 0o170000 == 0o040000)
    }
    fn is_link(&self) -> bool {
        self.perm.is_some_and(|p| p & 0o170000 == 0o120000)
    }
}

// ------------------------------------------------------------------ encodage
struct Buf(Vec<u8>);

impl Buf {
    fn new() -> Self {
        Buf(vec![])
    }
    fn u8(mut self, v: u8) -> Self {
        self.0.push(v);
        self
    }
    fn u32(mut self, v: u32) -> Self {
        self.0.extend(v.to_be_bytes());
        self
    }
    fn u64(mut self, v: u64) -> Self {
        self.0.extend(v.to_be_bytes());
        self
    }
    fn bytes(mut self, b: &[u8]) -> Self {
        self.0.extend((b.len() as u32).to_be_bytes());
        self.0.extend(b);
        self
    }
    fn str(self, s: &str) -> Self {
        self.bytes(s.as_bytes())
    }
}

struct Rd<'a>(&'a [u8]);

impl<'a> Rd<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        if self.0.len() < n {
            return Err("réponse SFTP tronquée".into());
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }
    fn u32(&mut self) -> Result<u32, String> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn u64(&mut self) -> Result<u64, String> {
        Ok(u64::from_be_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn bytes(&mut self) -> Result<&'a [u8], String> {
        let n = self.u32()? as usize;
        self.take(n)
    }
    fn string(&mut self) -> Result<String, String> {
        Ok(String::from_utf8_lossy(self.bytes()?).to_string())
    }
    fn attrs(&mut self) -> Result<Attrs, String> {
        let f = self.u32()?;
        let mut a = Attrs::default();
        if f & F_SIZE != 0 {
            a.size = Some(self.u64()?);
        }
        if f & F_UIDGID != 0 {
            self.u32()?;
            self.u32()?;
        }
        if f & F_PERM != 0 {
            a.perm = Some(self.u32()?);
        }
        if f & F_TIME != 0 {
            self.u32()?;
            a.mtime = Some(self.u32()?);
        }
        if f & F_EXT != 0 {
            let n = self.u32()?;
            for _ in 0..n {
                self.bytes()?;
                self.bytes()?;
            }
        }
        Ok(a)
    }
}

fn status_text(code: u32, msg: &str) -> String {
    let base = match code {
        2 => "fichier ou dossier introuvable",
        3 => "permission refusée",
        4 => "échec",
        5 => "message invalide",
        8 => "opération non prise en charge",
        _ => "erreur",
    };
    if msg.is_empty() || code == 2 || code == 3 {
        base.to_string()
    } else {
        format!("{base} ({msg})")
    }
}

// ------------------------------------------------------------------ session

pub struct Sftp {
    child: Child,
    inp: ChildStdin,
    out: BufReader<ChildStdout>,
    next: u32,
    stderr: Arc<Mutex<String>>,
}

/// Progression d'un transfert : (octets faits, octets au total, nom du fichier).
pub type Progress<'a> = &'a mut dyn FnMut(u64, u64, &str);

impl Sftp {
    /// Lance la commande (ssh … -s user@hôte sftp, ou sftp-server pour les tests) et négocie.
    pub fn start(mut cmd: Command) -> Result<Sftp, String> {
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("impossible de lancer ssh : {e}"))?;
        let stderr: Arc<Mutex<String>> = Arc::default();
        if let Some(mut e) = child.stderr.take() {
            let s = stderr.clone();
            std::thread::spawn(move || {
                let mut b = String::new();
                let _ = e.read_to_string(&mut b);
                s.lock().unwrap().push_str(&b);
            });
        }
        let inp = child.stdin.take().unwrap();
        let out = BufReader::new(child.stdout.take().unwrap());
        let mut s = Sftp { child, inp, out, next: 1, stderr };
        s.raw_send(&Buf::new().u8(INIT).u32(3).0).map_err(|_| s.failure())?;
        match s.recv() {
            Ok((VERSION, _)) => Ok(s),
            _ => Err(s.failure()),
        }
    }

    /// Dernière ligne utile de ssh en cas d'échec de connexion.
    fn failure(&mut self) -> String {
        let _ = self.child.wait();
        std::thread::sleep(std::time::Duration::from_millis(50));
        let e = self.stderr.lock().unwrap().clone();
        let line = e.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or("connexion SFTP impossible").to_string();
        if line.contains("Permission denied") {
            "accès refusé (clé ou mot de passe)".into()
        } else if line.contains("subsystem request failed") {
            "SFTP n'est pas activé sur cette machine".into()
        } else {
            line
        }
    }

    fn raw_send(&mut self, payload: &[u8]) -> std::io::Result<()> {
        self.inp.write_all(&(payload.len() as u32).to_be_bytes())?;
        self.inp.write_all(payload)?;
        self.inp.flush()
    }

    fn recv(&mut self) -> Result<(u8, Vec<u8>), String> {
        let mut len = [0u8; 4];
        self.out.read_exact(&mut len).map_err(|_| "connexion SFTP coupée".to_string())?;
        let n = u32::from_be_bytes(len) as usize;
        if n == 0 || n > 4 * 1024 * 1024 {
            return Err("réponse SFTP invalide".into());
        }
        let mut b = vec![0u8; n];
        self.out.read_exact(&mut b).map_err(|_| "connexion SFTP coupée".to_string())?;
        let t = b[0];
        b.remove(0);
        Ok((t, b))
    }

    fn id(&mut self) -> u32 {
        self.next = self.next.wrapping_add(1);
        self.next
    }

    /// Envoie une requête (type + données après l'id) et renvoie l'id.
    fn send(&mut self, typ: u8, body: Buf) -> Result<u32, String> {
        let id = self.id();
        let mut p = Buf::new().u8(typ).u32(id).0;
        p.extend(body.0);
        self.raw_send(&p).map_err(|_| "connexion SFTP coupée".to_string())?;
        Ok(id)
    }

    /// Réponse à une requête : (type, données après l'id).
    fn reply(&mut self, id: u32) -> Result<(u8, Vec<u8>), String> {
        let (t, b) = self.recv()?;
        let mut r = Rd(&b);
        let rid = r.u32()?;
        if rid != id {
            return Err("réponse SFTP inattendue".into());
        }
        Ok((t, r.0.to_vec()))
    }

    fn call(&mut self, typ: u8, body: Buf) -> Result<(u8, Vec<u8>), String> {
        let id = self.send(typ, body)?;
        self.reply(id)
    }

    fn expect_ok(&mut self, typ: u8, body: Buf) -> Result<(), String> {
        let (t, b) = self.call(typ, body)?;
        check_status(t, &b)
    }

    fn handle(&mut self, typ: u8, body: Buf) -> Result<Vec<u8>, String> {
        let (t, b) = self.call(typ, body)?;
        if t == HANDLE {
            return Ok(Rd(&b).bytes()?.to_vec());
        }
        check_status(t, &b)?;
        Err("réponse SFTP inattendue".into())
    }

    fn close(&mut self, h: &[u8]) {
        let _ = self.call(CLOSE, Buf::new().bytes(h));
    }

    pub fn realpath(&mut self, p: &str) -> Result<String, String> {
        let (t, b) = self.call(REALPATH, Buf::new().str(p))?;
        if t == NAME {
            let mut r = Rd(&b);
            if r.u32()? >= 1 {
                return r.string();
            }
        }
        check_status(t, &b)?;
        Err("chemin introuvable".into())
    }

    fn stat_attrs(&mut self, typ: u8, p: &str) -> Result<Attrs, String> {
        let (t, b) = self.call(typ, Buf::new().str(p))?;
        if t == ATTRS {
            return Rd(&b).attrs();
        }
        check_status(t, &b)?;
        Err("réponse SFTP inattendue".into())
    }

    #[allow(dead_code)]
    pub fn exists(&mut self, p: &str) -> bool {
        self.stat_attrs(LSTAT, p).is_ok()
    }

    pub fn is_dir(&mut self, p: &str) -> bool {
        self.stat_attrs(STAT, p).map(|a| a.is_dir()).unwrap_or(false)
    }

    /// Contenu d'un dossier, dossiers d'abord, sans « . » ni « .. ».
    pub fn list(&mut self, dir: &str) -> Result<Vec<Entry>, String> {
        let h = self.handle(OPENDIR, Buf::new().str(dir))?;
        let mut out = vec![];
        let mut links = vec![];
        loop {
            let (t, b) = self.call(READDIR, Buf::new().bytes(&h))?;
            if t == STATUS {
                let mut r = Rd(&b);
                if r.u32()? == 1 {
                    break; // EOF
                }
                self.close(&h);
                return check_status(t, &b).map(|_| vec![]);
            }
            if t != NAME {
                break;
            }
            let mut r = Rd(&b);
            let n = r.u32()?;
            for _ in 0..n {
                let name = r.string()?;
                let _long = r.bytes()?;
                let a = r.attrs()?;
                if name == "." || name == ".." {
                    continue;
                }
                if a.is_link() {
                    links.push(out.len());
                }
                out.push(Entry { size: a.size.unwrap_or(0), is_dir: a.is_dir(), is_link: a.is_link(), mtime: a.mtime.unwrap_or(0), name });
            }
        }
        self.close(&h);
        // liens symboliques : suivre pour savoir si c'est un dossier
        for i in links {
            let p = join(dir, &out[i].name);
            if let Ok(a) = self.stat_attrs(STAT, &p) {
                out[i].is_dir = a.is_dir();
                out[i].size = a.size.unwrap_or(out[i].size);
            }
        }
        sort_entries(&mut out);
        Ok(out)
    }

    pub fn mkdir(&mut self, p: &str) -> Result<(), String> {
        self.expect_ok(MKDIR, Buf::new().str(p).u32(0))
    }

    pub fn rename(&mut self, from: &str, to: &str) -> Result<(), String> {
        self.expect_ok(RENAME, Buf::new().str(from).str(to))
    }

    /// Supprime un fichier, ou un dossier et tout son contenu.
    pub fn remove_all(&mut self, p: &str, is_dir: bool) -> Result<(), String> {
        if !is_dir {
            return self.expect_ok(REMOVE, Buf::new().str(p));
        }
        for e in self.list(p)? {
            let c = join(p, &e.name);
            // un lien vers un dossier : on supprime le lien, jamais la cible
            self.remove_all(&c, e.is_dir && !e.is_link)?;
        }
        self.expect_ok(RMDIR, Buf::new().str(p))
    }

    /// Taille totale (récursive) d'un chemin distant.
    fn remote_size(&mut self, p: &str, is_dir: bool) -> Result<u64, String> {
        if !is_dir {
            return Ok(self.stat_attrs(STAT, p)?.size.unwrap_or(0));
        }
        let mut t = 0;
        for e in self.list(p)? {
            if e.is_link && e.is_dir { continue }
            t += if e.is_dir { self.remote_size(&join(p, &e.name), true)? } else { e.size };
        }
        Ok(t)
    }

    /// Télécharge un fichier ou un dossier (récursif) vers `local` (chemin complet de destination).
    pub fn download(&mut self, remote: &str, local: &Path, prog: Progress) -> Result<(), String> {
        let is_dir = self.is_dir(remote);
        let total = self.remote_size(remote, is_dir)?;
        let mut done = 0u64;
        self.download_rec(remote, local, is_dir, total, &mut done, prog)
    }

    fn download_rec(&mut self, remote: &str, local: &Path, is_dir: bool, total: u64, done: &mut u64, prog: Progress) -> Result<(), String> {
        if is_dir {
            std::fs::create_dir_all(local).map_err(|e| format!("{}: {e}", local.display()))?;
            for e in self.list(remote)? {
                if e.is_link && e.is_dir { continue }
                self.download_rec(&join(remote, &e.name), &local.join(&e.name), e.is_dir, total, done, prog)?;
            }
            return Ok(());
        }
        let name = Path::new(remote).file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
        let h = self.handle(OPEN, Buf::new().str(remote).u32(O_READ).u32(0))?;
        let mut f = File::create(local).map_err(|e| format!("{}: {e}", local.display()))?;
        // lectures en parallèle : (id → décalage), réponses rangées par décalage
        let mut pending: HashMap<u32, u64> = HashMap::new();
        let mut ready: HashMap<u64, Vec<u8>> = HashMap::new();
        let mut next_req = 0u64;
        let mut next_write = 0u64;
        let mut eof = false;
        let res = (|| -> Result<(), String> {
            loop {
                while !eof && pending.len() < INFLIGHT {
                    let id = self.send(READ, Buf::new().bytes(&h).u64(next_req).u32(CHUNK))?;
                    pending.insert(id, next_req);
                    next_req += CHUNK as u64;
                }
                if pending.is_empty() {
                    break;
                }
                let (t, b) = self.recv()?;
                let mut r = Rd(&b);
                let id = r.u32()?;
                let off = pending.remove(&id).ok_or("réponse SFTP inattendue")?;
                match t {
                    DATA => {
                        let d = r.bytes()?.to_vec();
                        let short = (d.len() as u32) < CHUNK;
                        ready.insert(off, d);
                        if short {
                            // lecture courte : on redemande la suite au bon endroit
                            let got = ready[&off].len() as u64;
                            if got > 0 {
                                let id = self.send(READ, Buf::new().bytes(&h).u64(off + got).u32(CHUNK - got as u32))?;
                                pending.insert(id, off + got);
                            }
                        }
                    }
                    STATUS => {
                        if r.u32()? == 1 {
                            eof = true;
                        } else {
                            return Err(status_text(1, ""));
                        }
                    }
                    _ => return Err("réponse SFTP inattendue".into()),
                }
                while let Some(d) = ready.remove(&next_write) {
                    if d.is_empty() { break }
                    f.write_all(&d).map_err(|e| e.to_string())?;
                    next_write += d.len() as u64;
                    *done += d.len() as u64;
                    prog(*done, total, &name);
                }
            }
            Ok(())
        })();
        self.close(&h);
        res
    }

    /// Envoie un fichier ou un dossier (récursif) vers `remote` (chemin complet de destination).
    pub fn upload(&mut self, local: &Path, remote: &str, prog: Progress) -> Result<(), String> {
        let total = local_size(local);
        let mut done = 0u64;
        self.upload_rec(local, remote, total, &mut done, prog)
    }

    fn upload_rec(&mut self, local: &Path, remote: &str, total: u64, done: &mut u64, prog: Progress) -> Result<(), String> {
        let md = std::fs::symlink_metadata(local).map_err(|e| format!("{}: {e}", local.display()))?;
        if md.is_dir() {
            if !self.is_dir(remote) {
                self.mkdir(remote)?;
            }
            let mut items: Vec<_> = std::fs::read_dir(local).map_err(|e| e.to_string())?.flatten().collect();
            items.sort_by_key(|e| e.file_name());
            for e in items {
                let n = e.file_name().to_string_lossy().to_string();
                self.upload_rec(&e.path(), &join(remote, &n), total, done, prog)?;
            }
            return Ok(());
        }
        if !md.is_file() {
            return Ok(()); // liens, fichiers spéciaux : ignorés
        }
        let name = local.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
        let mut f = File::open(local).map_err(|e| format!("{}: {e}", local.display()))?;
        let attrs = Buf::new().u32(F_PERM).u32(md_perm(&md));
        let mut body = Buf::new().str(remote).u32(O_WRITE | O_CREAT | O_TRUNC);
        body.0.extend(attrs.0);
        let h = self.handle(OPEN, body)?;
        let mut pending: VecDeque<u32> = VecDeque::new();
        let mut off = 0u64;
        let mut buf = vec![0u8; CHUNK as usize];
        let res = (|| -> Result<(), String> {
            loop {
                let n = f.read(&mut buf).map_err(|e| e.to_string())?;
                if n > 0 {
                    let id = self.send(WRITE, Buf::new().bytes(&h).u64(off).bytes(&buf[..n]))?;
                    pending.push_back(id);
                    off += n as u64;
                    *done += n as u64;
                }
                while pending.len() >= INFLIGHT || (n == 0 && !pending.is_empty()) {
                    let (t, b) = self.recv()?;
                    let mut r = Rd(&b);
                    let id = r.u32()?;
                    pending.retain(|x| *x != id);
                    check_status(t, r.0)?;
                    prog(*done, total, &name);
                }
                if n == 0 {
                    break;
                }
            }
            Ok(())
        })();
        self.close(&h);
        res
    }
}

impl Drop for Sftp {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn check_status(t: u8, b: &[u8]) -> Result<(), String> {
    if t != STATUS {
        return Err("réponse SFTP inattendue".into());
    }
    let mut r = Rd(b);
    let code = r.u32()?;
    if code == 0 {
        return Ok(());
    }
    let msg = r.string().unwrap_or_default();
    Err(status_text(code, &msg))
}

fn md_perm(md: &std::fs::Metadata) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    md.permissions().mode() & 0o777
}

pub fn local_size(p: &Path) -> u64 {
    let Ok(md) = std::fs::symlink_metadata(p) else { return 0 };
    if md.is_dir() {
        std::fs::read_dir(p).map(|rd| rd.flatten().map(|e| local_size(&e.path())).sum()).unwrap_or(0)
    } else if md.is_file() {
        md.len()
    } else {
        0
    }
}

pub fn join(dir: &str, name: &str) -> String {
    if dir.ends_with('/') { format!("{dir}{name}") } else { format!("{dir}/{name}") }
}

pub fn parent(p: &str) -> String {
    let t = p.trim_end_matches('/');
    match t.rfind('/') {
        Some(0) | None => "/".into(),
        Some(i) => t[..i].to_string(),
    }
}

pub fn sort_entries(v: &mut [Entry]) {
    v.sort_by(|a, b| b.is_dir.cmp(&a.is_dir).then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase())));
}

/// Liste d'un dossier local, même forme que le distant.
pub fn list_local(dir: &Path) -> Result<Vec<Entry>, String> {
    let mut out = vec![];
    for e in std::fs::read_dir(dir).map_err(|e| e.to_string())?.flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        let lmd = e.metadata().ok(); // suit les liens
        let is_link = e.file_type().map(|t| t.is_symlink()).unwrap_or(false);
        let (is_dir, size, mtime) = match lmd {
            Some(m) => (m.is_dir(), m.len(), m.modified().ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_secs() as u32).unwrap_or(0)),
            None => (false, 0, 0),
        };
        out.push(Entry { name, size, is_dir, is_link, mtime });
    }
    sort_entries(&mut out);
    Ok(out)
}

/// « 4,2 Mo »
pub fn human(n: u64) -> String {
    let units = ["o", "Ko", "Mo", "Go", "To"];
    let mut v = n as f64;
    let mut i = 0;
    while v >= 1024.0 && i < units.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{n} o")
    } else {
        format!("{:.1} {}", v, units[i]).replace('.', ",")
    }
}

// ------------------------------------------------------------------ fil de travail

/// Ordres envoyés par l'interface.
pub enum Cmd {
    List(String),
    Mkdir(String),
    Rename(String, String),
    /// (chemin, est un dossier)
    Remove(Vec<(String, bool)>),
    /// (distant, destination locale)
    Download(Vec<(String, std::path::PathBuf)>),
    /// (local, destination distante)
    Upload(Vec<(std::path::PathBuf, String)>),
}

/// Réponses du fil de travail.
pub enum Ev {
    /// connecté ; dossier personnel distant
    Ready(String),
    Listed(String, Vec<Entry>),
    Progress(u64, u64, String),
    /// opération terminée (message pour l'utilisateur)
    Done(String),
    Error(String),
    /// connexion impossible ou perdue
    Closed(String),
}

/// Lance la session SFTP dans un fil à part. Fermer l'émetteur arrête la session.
pub fn spawn(cmd: Command) -> (std::sync::mpsc::Sender<Cmd>, std::sync::mpsc::Receiver<Ev>) {
    let (tx, rx_cmd) = std::sync::mpsc::channel::<Cmd>();
    let (tx_ev, rx) = std::sync::mpsc::channel::<Ev>();
    std::thread::spawn(move || {
        let mut s = match Sftp::start(cmd) {
            Ok(s) => s,
            Err(e) => {
                let _ = tx_ev.send(Ev::Closed(e));
                return;
            }
        };
        let home = s.realpath(".").unwrap_or_else(|_| "/".into());
        let _ = tx_ev.send(Ev::Ready(home));
        let mut last = std::time::Instant::now();
        for c in rx_cmd {
            let mut prog = |a: u64, b: u64, n: &str| {
                if last.elapsed().as_millis() >= 100 || a == b {
                    last = std::time::Instant::now();
                    let _ = tx_ev.send(Ev::Progress(a, b, n.to_string()));
                }
            };
            let r: Result<Option<String>, String> = match c {
                Cmd::List(p) => s.list(&p).map(|l| {
                    let _ = tx_ev.send(Ev::Listed(p, l));
                    None
                }),
                Cmd::Mkdir(p) => s.mkdir(&p).map(|_| Some("Dossier créé.".into())),
                Cmd::Rename(a, b) => s.rename(&a, &b).map(|_| Some("Renommé.".into())),
                Cmd::Remove(items) => items
                    .iter()
                    .try_for_each(|(p, d)| s.remove_all(p, *d))
                    .map(|_| Some(format!("{} élément(s) supprimé(s).", items.len()))),
                Cmd::Download(items) => items
                    .iter()
                    .try_for_each(|(r, l)| s.download(r, l, &mut prog))
                    .map(|_| Some(format!("{} élément(s) téléchargé(s).", items.len()))),
                Cmd::Upload(items) => items
                    .iter()
                    .try_for_each(|(l, r)| s.upload(l, r, &mut prog))
                    .map(|_| Some(format!("{} élément(s) envoyé(s).", items.len()))),
            };
            let ev = match r {
                Ok(Some(m)) => Ev::Done(m),
                Ok(None) => continue,
                Err(e) if e == "connexion SFTP coupée" => {
                    let _ = tx_ev.send(Ev::Closed(e));
                    return;
                }
                Err(e) => Ev::Error(e),
            };
            if tx_ev.send(ev).is_err() {
                return;
            }
        }
    });
    (tx, rx)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn server() -> Option<Sftp> {
        let p = ["/usr/lib/openssh/sftp-server", "/usr/libexec/openssh/sftp-server"]
            .into_iter()
            .find(|p| Path::new(p).exists())?;
        Some(Sftp::start(Command::new(p)).expect("sftp-server"))
    }

    fn tmp(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("kura-sftp-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn chemins() {
        assert_eq!(join("/a", "b"), "/a/b");
        assert_eq!(join("/", "b"), "/b");
        assert_eq!(parent("/a/b"), "/a");
        assert_eq!(parent("/a"), "/");
        assert_eq!(human(4_404_019), "4,2 Mo");
        assert_eq!(human(12), "12 o");
    }

    #[test]
    fn protocole_complet() {
        let Some(mut s) = server() else { return };
        let d = tmp("proto");
        let ds = d.to_string_lossy().to_string();
        // fichier source de 1 Mo + quelques octets (plusieurs blocs, dernier bloc partiel)
        let src = d.join("source.bin");
        let data: Vec<u8> = (0..(1024 * 1024 + 777)).map(|i| (i * 31 % 251) as u8).collect();
        std::fs::write(&src, &data).unwrap();
        std::fs::create_dir_all(d.join("dossier/sous")).unwrap();
        std::fs::write(d.join("dossier/a.txt"), "bonjour").unwrap();
        std::fs::write(d.join("dossier/sous/b.txt"), "é").unwrap();

        assert_eq!(s.realpath(&ds).unwrap(), std::fs::canonicalize(&d).unwrap().to_string_lossy());
        // envoi d'un fichier (le serveur écrit dans le même dossier : copie)
        let mut steps = 0;
        s.upload(&src, &join(&ds, "envoye.bin"), &mut |_, _, _| steps += 1).unwrap();
        assert!(steps > 1);
        assert_eq!(std::fs::read(d.join("envoye.bin")).unwrap(), data);
        // téléchargement
        let mut last = (0, 0);
        s.download(&join(&ds, "envoye.bin"), &d.join("recu.bin"), &mut |a, b, _| last = (a, b)).unwrap();
        assert_eq!(std::fs::read(d.join("recu.bin")).unwrap(), data);
        assert_eq!(last, (data.len() as u64, data.len() as u64));
        // dossiers récursifs dans les deux sens
        s.upload(&d.join("dossier"), &join(&ds, "dossier-copie"), &mut |_, _, _| {}).unwrap();
        assert_eq!(std::fs::read_to_string(d.join("dossier-copie/sous/b.txt")).unwrap(), "é");
        s.download(&join(&ds, "dossier"), &d.join("dossier-dl"), &mut |_, _, _| {}).unwrap();
        assert_eq!(std::fs::read_to_string(d.join("dossier-dl/a.txt")).unwrap(), "bonjour");
        // liste : dossiers d'abord
        let l = s.list(&ds).unwrap();
        assert!(l[0].is_dir);
        assert!(l.iter().any(|e| e.name == "recu.bin" && e.size == data.len() as u64 && !e.is_dir));
        // mkdir / rename / remove
        s.mkdir(&join(&ds, "nouveau")).unwrap();
        assert!(s.is_dir(&join(&ds, "nouveau")));
        s.rename(&join(&ds, "nouveau"), &join(&ds, "renommé")).unwrap();
        assert!(s.exists(&join(&ds, "renommé")));
        s.remove_all(&join(&ds, "dossier-copie"), true).unwrap();
        assert!(!d.join("dossier-copie").exists());
        s.remove_all(&join(&ds, "recu.bin"), false).unwrap();
        assert!(!d.join("recu.bin").exists());
        // erreurs lisibles
        assert_eq!(s.list(&join(&ds, "absent")).unwrap_err(), "fichier ou dossier introuvable");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn lien_vers_dossier_non_suivi_a_la_suppression() {
        let Some(mut s) = server() else { return };
        let d = tmp("lien");
        std::fs::create_dir_all(d.join("cible")).unwrap();
        std::fs::write(d.join("cible/garde.txt"), "x").unwrap();
        std::fs::create_dir_all(d.join("a-supprimer")).unwrap();
        std::os::unix::fs::symlink(d.join("cible"), d.join("a-supprimer/lien")).unwrap();
        let ds = d.to_string_lossy().to_string();
        s.remove_all(&join(&ds, "a-supprimer"), true).unwrap();
        assert!(d.join("cible/garde.txt").exists(), "la cible du lien ne doit jamais être effacée");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Test réel par ssh, via le fil de travail (à lancer à la main) :
    /// KURA_TEST_HOST=user@hote KURA_TEST_KEY=~/.ssh/cle KURA_TEST_DIR=Dev-test/kura-sftp-test \
    ///   cargo test -- --ignored sftp_reel
    #[test]
    #[ignore]
    fn sftp_reel() {
        use crate::session::{ssh_command, Agent, Askpass};
        use crate::vault::Machine;
        let target = std::env::var("KURA_TEST_HOST").expect("KURA_TEST_HOST");
        let keyp = std::env::var("KURA_TEST_KEY").expect("KURA_TEST_KEY");
        let rel = std::env::var("KURA_TEST_DIR").expect("KURA_TEST_DIR");
        let k = crate::importer::read_key(Path::new(&keyp)).expect("clé").key;
        let (user, host) = target.split_once('@').unwrap();
        let m = Machine { user: user.into(), host: host.into(), port: 22, ..Default::default() };
        let mut agent = Agent::start();
        agent.load_keys(std::slice::from_ref(&k));
        let ap = Askpass::start(&agent.dir);
        let l = ssh_command(&m, Some(&k), &agent.r(), &ap, &["-o", "BatchMode=yes", "-s"], Some("sftp"));
        let mut cmd = Command::new(&l.argv[0]);
        cmd.args(&l.argv[1..]);
        for e in &l.env {
            let (a, b) = e.split_once('=').unwrap();
            cmd.env(a, b);
        }
        let (tx, rx) = spawn(cmd);
        let wait = |pred: &dyn Fn(&Ev) -> bool| -> Ev {
            loop {
                let ev = rx.recv_timeout(std::time::Duration::from_secs(30)).expect("réponse");
                if let Ev::Error(e) | Ev::Closed(e) = &ev {
                    panic!("erreur : {e}");
                }
                if pred(&ev) {
                    return ev;
                }
            }
        };
        let Ev::Ready(home) = wait(&|e| matches!(e, Ev::Ready(_))) else { unreachable!() };
        let dir = join(&home, &rel);
        let local = tmp("reel");
        let data: Vec<u8> = (0..3_000_000u32).map(|i| (i % 253) as u8).collect();
        std::fs::write(local.join("gros.bin"), &data).unwrap();
        tx.send(Cmd::Mkdir(dir.clone())).unwrap();
        wait(&|e| matches!(e, Ev::Done(_)));
        tx.send(Cmd::Upload(vec![(local.join("gros.bin"), join(&dir, "gros.bin"))])).unwrap();
        wait(&|e| matches!(e, Ev::Done(_)));
        tx.send(Cmd::Rename(join(&dir, "gros.bin"), join(&dir, "renommé.bin"))).unwrap();
        wait(&|e| matches!(e, Ev::Done(_)));
        tx.send(Cmd::Download(vec![(join(&dir, "renommé.bin"), local.join("retour.bin"))])).unwrap();
        wait(&|e| matches!(e, Ev::Done(_)));
        assert_eq!(std::fs::read(local.join("retour.bin")).unwrap(), data);
        tx.send(Cmd::List(dir.clone())).unwrap();
        let Ev::Listed(_, l) = wait(&|e| matches!(e, Ev::Listed(..))) else { unreachable!() };
        assert_eq!(l.len(), 1);
        assert_eq!(l[0].size, data.len() as u64);
        tx.send(Cmd::Remove(vec![(dir.clone(), true)])).unwrap();
        wait(&|e| matches!(e, Ev::Done(_)));
        drop(tx);
        let _ = std::fs::remove_dir_all(&local);
        agent.stop();
    }
}
