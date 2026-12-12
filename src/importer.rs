//! Découverte des connexions SSH déjà présentes sur ce PC :
//! ~/.ssh/config, known_hosts, historique shell, clés ~/.ssh/*, surnoms de sshmenu.

use crate::vault::{home, new_id, pub_core, Key, Machine};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

#[derive(Clone, Debug)]
pub struct Found {
    pub machine: Machine,
    /// chemin de la clé privée vue dans le config / l'historique
    pub key_path: Option<PathBuf>,
    pub sources: Vec<&'static str>,
    pub uses: u32,
}

#[derive(Clone, Debug)]
pub struct FoundKey {
    pub path: PathBuf,
    pub key: Key,
    /// clé protégée par une phrase de passe (non importable telle quelle)
    pub protected: bool,
}

pub fn expand(p: &str) -> PathBuf {
    let p = p.trim_matches(|c| c == '"' || c == '\'');
    let h = home();
    let hs = h.to_string_lossy();
    let p = p.replace("${HOME}", &hs).replace("$HOME", &hs);
    if let Some(r) = p.strip_prefix("~/") {
        h.join(r)
    } else {
        PathBuf::from(p)
    }
}

fn is_host(h: &str) -> bool {
    let parts: Vec<&str> = h.split('.').collect();
    if h.chars().all(|c| c.is_ascii_digit() || c == '.') {
        return parts.len() == 4 && parts.iter().all(|p| p.parse::<u8>().is_ok());
    }
    h.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
        && h.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
}

struct Collector {
    list: Vec<Found>,
    user: String,
}

impl Collector {
    fn add(&mut self, user: &str, host: &str, port: u16, key: Option<PathBuf>, alias: &str, src: &'static str) {
        let user = if user.is_empty() { self.user.clone() } else { user.to_string() };
        let idx = self
            .list
            .iter()
            .position(|f| f.machine.user == user && f.machine.host == host && f.machine.port == port);
        let f = match idx {
            Some(i) => &mut self.list[i],
            None => {
                self.list.push(Found {
                    machine: Machine {
                        id: new_id(),
                        name: String::new(),
                        host: host.to_string(),
                        port,
                        user,
                        ..Default::default()
                    },
                    key_path: None,
                    sources: vec![],
                    uses: 0,
                });
                self.list.last_mut().unwrap()
            }
        };
        if f.key_path.is_none() {
            f.key_path = key;
        }
        if f.machine.name.is_empty() && !alias.is_empty() {
            f.machine.name = alias.to_string();
        }
        if src == "historique" {
            f.uses += 1;
        }
        if !f.sources.contains(&src) {
            f.sources.push(src);
        }
    }
}

fn parse_config(c: &mut Collector, file: &Path, depth: u8) {
    let Ok(text) = std::fs::read_to_string(file) else { return };
    let mut cur: Option<(String, String, String, u16, Option<PathBuf>)> = None; // alias host user port key
    let flush = |c: &mut Collector, cur: &mut Option<(String, String, String, u16, Option<PathBuf>)>| {
        if let Some((alias, host, user, port, key)) = cur.take() {
            if !alias.contains(['*', '?']) {
                let host = if host.is_empty() { alias.clone() } else { host };
                c.add(&user, &host, port, key, &alias, "config");
            }
        }
    };
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").replace('=', " ");
        let mut it = line.split_whitespace();
        let (Some(kw), Some(val)) = (it.next(), it.next()) else { continue };
        match kw.to_lowercase().as_str() {
            "host" => {
                flush(c, &mut cur);
                cur = Some((val.to_string(), String::new(), String::new(), 22, None));
            }
            "match" => {
                flush(c, &mut cur);
            }
            "hostname" => { if let Some(x) = cur.as_mut() { x.1 = val.to_string() } }
            "user" => { if let Some(x) = cur.as_mut() { x.2 = val.to_string() } }
            "port" => { if let Some(x) = cur.as_mut() { x.3 = val.parse().unwrap_or(22) } }
            "identityfile" => {
                if let Some(x) = cur.as_mut() {
                    if x.4.is_none() { x.4 = Some(expand(val)) }
                }
            }
            "include" if depth < 3 => {
                let p = expand(val);
                let p = if p.is_absolute() { p } else { home().join(".ssh").join(p) };
                if let Some(dir) = p.parent() {
                    let pat = p.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
                    if let Ok(rd) = std::fs::read_dir(dir) {
                        let mut files: Vec<_> = rd.flatten().map(|e| e.path()).collect();
                        files.sort();
                        for f in files {
                            let n = f.file_name().unwrap().to_string_lossy().to_string();
                            if glob_match(&pat, &n) { parse_config(c, &f, depth + 1) }
                        }
                    }
                }
            }
            _ => {}
        }
    }
    flush(c, &mut cur);
}

fn glob_match(pat: &str, s: &str) -> bool {
    match pat.find('*') {
        None => pat == s,
        Some(i) => s.starts_with(&pat[..i]) && s.ends_with(&pat[i + 1..]) && s.len() >= pat.len() - 1,
    }
}

/// Analyse une commande ssh/sshfs/scp/sftp/ssh-copy-id déjà découpée en mots.
pub fn parse_command(words: &[&str]) -> Option<(String, String, u16, Option<PathBuf>)> {
    let cmd = *words.first()?;
    let mut user = String::new();
    let mut port = 22u16;
    let mut key = None;
    let mut dest: Option<&str> = None;
    let mut i = 1;
    while i < words.len() {
        let w = words[i];
        let next = words.get(i + 1).copied().unwrap_or("");
        match w {
            "-i" => { key = Some(expand(next)); i += 1 }
            "-p" if cmd != "scp" && cmd != "sftp" => { port = next.parse().unwrap_or(22); i += 1 }
            "-P" if cmd == "scp" || cmd == "sftp" => { port = next.parse().unwrap_or(22); i += 1 }
            "-l" => { user = next.to_string(); i += 1 }
            "-o" => {
                for opt in next.split(',') {
                    if let Some(v) = opt.strip_prefix("IdentityFile=") { key = Some(expand(v)) }
                    if let Some(v) = opt.strip_prefix("Port=") { port = v.parse().unwrap_or(22) }
                    if let Some(v) = opt.strip_prefix("User=") { user = v.to_string() }
                }
                i += 1
            }
            "-b" | "-c" | "-D" | "-E" | "-e" | "-F" | "-J" | "-L" | "-m" | "-O" | "-Q" | "-R" | "-S" | "-W" | "-w" => i += 1,
            _ if w.starts_with("-i") && w.len() > 2 => key = Some(expand(&w[2..])),
            _ if w.starts_with('-') => {}
            _ => {
                if cmd == "scp" && !w.contains(':') {
                    i += 1;
                    continue;
                }
                if dest.is_none() { dest = Some(w) }
                if cmd != "sshfs" { break }
            }
        }
        i += 1;
    }
    let mut d = dest?.to_string();
    if let Some((u, h)) = d.clone().split_once('@') {
        user = u.to_string();
        d = h.to_string();
    }
    let host = d.split(':').next().unwrap_or("").to_string();
    if let Some(k) = key.as_mut() {
        if k.extension().is_some_and(|e| e == "pub") { k.set_extension(""); }
    }
    Some((user, host, port, key))
}

fn history_lines() -> Vec<String> {
    let h = home();
    let mut out = vec![];
    for f in [".bash_history", ".zsh_history"] {
        if let Ok(b) = std::fs::read(h.join(f)) {
            for l in String::from_utf8_lossy(&b).lines() {
                // zsh étendu : « : 1700000000:0;commande »
                let l = if l.starts_with(": ") { l.split_once(';').map(|x| x.1).unwrap_or(l) } else { l };
                out.push(l.to_string());
            }
        }
    }
    if let Ok(t) = std::fs::read_to_string(h.join(".local/share/fish/fish_history")) {
        out.extend(t.lines().filter_map(|l| l.strip_prefix("- cmd: ")).map(String::from));
    }
    out
}

fn parse_history(c: &mut Collector, aliases: &HashMap<String, usize>) {
    for line in history_lines() {
        for part in line.split(['|', ';', '&']) {
            let mut words: Vec<&str> = part.split_whitespace().collect();
            if words.first() == Some(&"sudo") { words.remove(0); }
            if !matches!(words.first(), Some(&"ssh" | &"sshfs" | &"scp" | &"sftp" | &"ssh-copy-id")) {
                continue;
            }
            let Some((user, host, port, key)) = parse_command(&words) else { continue };
            if let Some(&i) = aliases.get(&host) {
                c.list[i].uses += 1;
                continue;
            }
            if !is_host(&host) { continue }
            c.add(&user, &host, port, key, "", "historique");
        }
    }
}

fn parse_known_hosts(c: &mut Collector) {
    for f in ["known_hosts", "known_hosts2"] {
        let Ok(t) = std::fs::read_to_string(home().join(".ssh").join(f)) else { continue };
        let mut seen = std::collections::HashSet::new();
        for line in t.lines() {
            let Some(hosts) = line.split_whitespace().next() else { continue };
            if hosts.starts_with(['#', '|', '@']) { continue }
            let first = hosts.split(',').next().unwrap_or("");
            let (h, p) = match first.strip_prefix('[').and_then(|r| r.split_once("]:")) {
                Some((h, p)) => (h.to_string(), p.parse().unwrap_or(22)),
                None => (first.to_string(), 22u16),
            };
            if !seen.insert((h.clone(), p)) { continue }
            let mut known = false;
            for e in c.list.iter_mut() {
                if e.machine.host == h && e.machine.port == p {
                    known = true;
                    if !e.sources.contains(&"known_hosts") { e.sources.push("known_hosts") }
                }
            }
            if !known && is_host(&h) {
                c.add("", &h, p, None, "", "known_hosts");
            }
        }
    }
}

/// Surnoms donnés dans sshmenu (~/.config/sshmenu/noms : « user@host:port<TAB>nom »).
fn sshmenu_names(c: &mut Collector) {
    let base = std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from).unwrap_or_else(|| home().join(".config"));
    let Ok(t) = std::fs::read_to_string(base.join("sshmenu/noms")) else { return };
    for l in t.lines() {
        let Some((id, name)) = l.split_once('\t') else { continue };
        for f in c.list.iter_mut() {
            let fid = format!("{}@{}:{}", f.machine.user, f.machine.host, f.machine.port);
            if fid == id { f.machine.name = name.to_string() }
        }
    }
}

pub fn discover_machines() -> Vec<Found> {
    let user = std::env::var("USER").unwrap_or_else(|_| "root".into());
    let mut c = Collector { list: vec![], user };
    parse_config(&mut c, &home().join(".ssh/config"), 0);
    let aliases: HashMap<String, usize> = c
        .list
        .iter()
        .enumerate()
        .filter(|(_, f)| !f.machine.name.is_empty())
        .map(|(i, f)| (f.machine.name.clone(), i))
        .collect();
    parse_history(&mut c, &aliases);
    parse_known_hosts(&mut c);
    sshmenu_names(&mut c);
    for f in c.list.iter_mut() {
        f.machine.group = if f.machine.host.starts_with("192.168.122.") || f.machine.host.starts_with("10.") {
            "Labo & VM".into()
        } else {
            "Maison".into()
        };
        f.machine.icon = guess_icon(&f.machine);
        if f.machine.name.is_empty() {
            f.machine.name = reverse_name(&f.machine.host).unwrap_or_else(|| f.machine.host.clone());
        }
    }
    c.list.sort_by(|a, b| b.uses.cmp(&a.uses));
    c.list
}

fn reverse_name(host: &str) -> Option<String> {
    if !host.chars().all(|c| c.is_ascii_digit() || c == '.') { return None }
    let out = Command::new("getent").args(["hosts", host]).output().ok()?;
    let s = String::from_utf8_lossy(&out.stdout);
    let n = s.split_whitespace().nth(1)?;
    Some(n.trim_end_matches(".home").trim_end_matches(".lan").trim_end_matches(".local").to_string())
}

pub fn guess_icon(m: &Machine) -> String {
    let n = format!("{} {}", m.name, m.user).to_lowercase();
    let pick = [
        ("git", "🐙"), ("nas", "🗄️"), ("zima", "🗄️"), ("proxmox", "📦"), ("pve", "📦"),
        ("home", "🏠"), ("assistant", "🏠"), ("pi", "🍓"), ("builder", "🧱"), ("vm", "🧱"),
        ("kaji", "⚒️"), ("desktop", "💻"), ("pc", "💻"), ("fedora", "💻"), ("steam", "🎮"),
    ];
    for (k, i) in pick {
        if n.contains(k) { return i.into() }
    }
    "🖥️".into()
}

/// Lit une clé privée OpenSSH et calcule sa clé publique / empreinte avec ssh-keygen.
pub fn read_key(path: &Path) -> Option<FoundKey> {
    let private = std::fs::read_to_string(path).ok()?;
    if !private.contains("PRIVATE KEY") { return None }
    let name = path.file_name()?.to_string_lossy().to_string();
    // clé non protégée : ssh-keygen -y réussit avec une phrase vide
    let out = Command::new("ssh-keygen")
        .args(["-y", "-P", "", "-f"])
        .arg(path)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    let protected = !out.status.success();
    let public = if protected {
        std::fs::read_to_string(format!("{}.pub", path.display()))
        .unwrap_or_default()
        .trim()
        .to_string()
    } else {
        let p = String::from_utf8_lossy(&out.stdout).trim().to_string();
        // garder le commentaire du .pub s'il existe
        let pubfile = PathBuf::from(format!("{}.pub", path.display()));
        match std::fs::read_to_string(pubfile) {
            Ok(f) if pub_core(&f) == pub_core(&p) => f.trim().to_string(),
            _ => p,
        }
    };
    if public.is_empty() { return None }
    Some(FoundKey {
        path: path.to_path_buf(),
        key: Key { id: new_id(), name, private: private.into(), fingerprint: fingerprint(&public), public, agent: false, confirm: false },
        protected,
    })
}

pub fn fingerprint(public: &str) -> String {
    let child = Command::new("ssh-keygen")
        .args(["-l", "-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn();
    let Ok(mut child) = child else { return String::new() };
    {
        use std::io::Write;
        if let Some(mut si) = child.stdin.take() { let _ = si.write_all(public.as_bytes()); }
    }
    let out = child.wait_with_output().ok();
    out.map(|o| String::from_utf8_lossy(&o.stdout).split_whitespace().nth(1).unwrap_or("").to_string())
        .unwrap_or_default()
}

/// Clés privées de ~/.ssh + celles citées par les machines trouvées.
pub fn discover_keys(found: &[Found]) -> Vec<FoundKey> {
    let mut paths: Vec<PathBuf> = vec![];
    if let Ok(rd) = std::fs::read_dir(home().join(".ssh")) {
        let mut v: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
        v.sort();
        for p in v {
            let n = p.file_name().unwrap().to_string_lossy().to_string();
            if p.is_file() && !n.ends_with(".pub") && !n.starts_with("known_hosts") && n != "config"
                && n != "authorized_keys" && !n.ends_with(".old") && !n.contains(".bak")
            {
                paths.push(p);
            }
        }
    }
    for f in found {
        if let Some(k) = &f.key_path {
            if !paths.contains(k) { paths.push(k.clone()) }
        }
    }
    let mut keys: Vec<FoundKey> = vec![];
    for p in paths {
        if let Some(k) = read_key(&p) {
            if keys.iter().any(|e| pub_core(&e.key.public) == pub_core(&k.key.public)) { continue }
            keys.push(k);
        }
    }
    keys
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> Option<(String, String, u16, Option<PathBuf>)> {
        let w: Vec<&str> = s.split_whitespace().collect();
        parse_command(&w)
    }

    #[test]
    fn commandes() {
        assert_eq!(p("ssh getsugah@192.168.1.32").unwrap().1, "192.168.1.32");
        let (u, h, port, k) = p("ssh -i ~/k -o IdentitiesOnly=yes -p 2222 builder@10.0.0.5 ls -i x").unwrap();
        assert_eq!((u.as_str(), h.as_str(), port), ("builder", "10.0.0.5", 2222));
        assert!(k.unwrap().ends_with("k"));
        let (u, h, _, k) = p("sshfs kaji@192.168.1.32:/home/kaji/Dev ~/Dev-Kaji -o IdentityFile=\"$HOME/x/id\" -o IdentitiesOnly=yes").unwrap();
        assert_eq!((u.as_str(), h.as_str()), ("kaji", "192.168.1.32"));
        assert!(k.unwrap().to_string_lossy().ends_with("/x/id"));
        let (_, _, _, k) = p("ssh-copy-id -i ~/.ssh/a.pub getsugah@1.2.3.4").unwrap();
        assert!(k.unwrap().to_string_lossy().ends_with(".ssh/a"));
        assert_eq!(p("scp fichier.txt kaji@1.2.3.4:/tmp").unwrap().1, "1.2.3.4");
        assert_eq!(p("scp -P 222 a b@h:/x").unwrap().2, 222);
    }

    #[test]
    fn hotes() {
        assert!(is_host("192.168.1.5"));
        assert!(!is_host("192.168.132"));
        assert!(is_host("nas.home"));
        assert!(!is_host("$HOST"));
    }
}
