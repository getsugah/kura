//! Coffre Kura : machines, clés et mots de passe, chiffrés avec age (mot de passe → scrypt).
//!
//! Le même format sert à l'export : un fichier `.kura` est un fichier age standard,
//! déchiffrable sans Kura avec `age -d fichier.kura`.

use age::secrecy::SecretString;
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use zeroize::Zeroize;

pub const FORMAT: &str = "kura";
pub const VERSION: u32 = 1;

/// Texte secret (mot de passe, clé privée) : effacé de la mémoire à la destruction de
/// chaque copie, jamais affiché par Debug.
#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Secret(String);

impl std::ops::Deref for Secret {
    type Target = str;
    fn deref(&self) -> &str {
        &self.0
    }
}

impl From<String> for Secret {
    fn from(s: String) -> Self {
        Secret(s)
    }
}

impl From<&str> for Secret {
    fn from(s: &str) -> Self {
        Secret(s.to_string())
    }
}

impl Zeroize for Secret {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Secret(***)")
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct Machine {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub group: String,
    #[serde(default)]
    pub icon: String,
    pub host: String,
    pub port: u16,
    pub user: String,
    #[serde(default)]
    pub password: Option<Secret>,
    #[serde(default)]
    pub key_id: Option<String>,
    #[serde(default)]
    pub notes: String,
}

impl Machine {
    pub fn target(&self) -> String {
        if self.port == 22 {
            format!("{}@{}", self.user, self.host)
        } else {
            format!("{}@{}:{}", self.user, self.host, self.port)
        }
    }
    pub fn same_endpoint(&self, o: &Machine) -> bool {
        self.host == o.host && self.port == o.port && self.user == o.user
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct Key {
    pub id: String,
    pub name: String,
    /// Clé privée au format OpenSSH (texte), uniquement dans le coffre chiffré.
    pub private: Secret,
    pub public: String,
    #[serde(default)]
    pub fingerprint: String,
    /// Autorisée dans l'agent SSH central (sinon : seulement pour Kura).
    #[serde(default)]
    pub agent: bool,
    /// Demander confirmation à chaque utilisation par l'agent central (ssh-add -c).
    #[serde(default)]
    pub confirm: bool,
}

impl Key {
    /// « ssh-ed25519 » → « ED25519 »
    pub fn kind(&self) -> String {
        let t = self.public.split_whitespace().next().unwrap_or("");
        t.trim_start_matches("ssh-")
            .trim_start_matches("ecdsa-sha2-")
            .to_uppercase()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Settings {
    /// Verrouillage automatique après N minutes d'inactivité (0 = jamais).
    pub lock_minutes: u32,
}

impl Default for Settings {
    fn default() -> Self {
        Settings { lock_minutes: 15 }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Vault {
    pub format: String,
    pub version: u32,
    #[serde(default)]
    pub machines: Vec<Machine>,
    #[serde(default)]
    pub keys: Vec<Key>,
    #[serde(default)]
    pub settings: Settings,
}

impl Default for Vault {
    fn default() -> Self {
        Vault {
            format: FORMAT.into(),
            version: VERSION,
            machines: vec![],
            keys: vec![],
            settings: Settings::default(),
        }
    }
}

#[derive(Debug)]
pub enum VaultError {
    WrongPassword,
    NotKura,
    Io(std::io::Error),
    Other(String),
}

impl std::fmt::Display for VaultError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            VaultError::WrongPassword => write!(f, "Mot de passe incorrect."),
            VaultError::NotKura => write!(f, "Ce fichier n'est pas un coffre ou un export Kura."),
            VaultError::Io(e) => write!(f, "Erreur de fichier : {e}"),
            VaultError::Other(e) => write!(f, "{e}"),
        }
    }
}

impl From<std::io::Error> for VaultError {
    fn from(e: std::io::Error) -> Self {
        VaultError::Io(e)
    }
}

pub fn new_id() -> String {
    let mut b = [0u8; 8];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        let _ = f.read_exact(&mut b);
    }
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn encrypt(vault: &Vault, password: &str) -> Result<Vec<u8>, VaultError> {
    let mut plain = serde_json::to_vec(vault).map_err(|e| VaultError::Other(e.to_string()))?;
    let enc = age::Encryptor::with_user_passphrase(SecretString::from(password.to_owned()));
    let mut out = vec![];
    let res = (|| -> std::io::Result<()> {
        let mut w = enc.wrap_output(&mut out)?;
        w.write_all(&plain)?;
        w.finish()?;
        Ok(())
    })();
    plain.zeroize();
    res?;
    Ok(out)
}

pub fn decrypt(data: &[u8], password: &str) -> Result<Vault, VaultError> {
    let dec = age::Decryptor::new(data).map_err(|_| VaultError::NotKura)?;
    if !dec.is_scrypt() {
        return Err(VaultError::NotKura);
    }
    let id = age::scrypt::Identity::new(SecretString::from(password.to_owned()));
    let mut r = dec
        .decrypt(std::iter::once(&id as &dyn age::Identity))
        .map_err(|e| match e {
            age::DecryptError::DecryptionFailed
            | age::DecryptError::KeyDecryptionFailed
            | age::DecryptError::NoMatchingKeys => {
                VaultError::WrongPassword
            }
            other => VaultError::Other(other.to_string()),
        })?;
    let mut plain = vec![];
    r.read_to_end(&mut plain)?;
    let v: Result<Vault, _> = serde_json::from_slice(&plain);
    plain.zeroize();
    let v = v.map_err(|_| VaultError::NotKura)?;
    if v.format != FORMAT {
        return Err(VaultError::NotKura);
    }
    Ok(v)
}

pub fn data_dir() -> PathBuf {
    let base = std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| home().join(".local/share"));
    base.join("kura")
}

pub fn home() -> PathBuf {
    std::env::var_os("HOME").map(PathBuf::from).unwrap_or_else(|| "/".into())
}

pub fn vault_path() -> PathBuf {
    data_dir().join("coffre.kura")
}

/// Écriture atomique, droits 0600, avec une copie de la version précédente.
pub fn write_file(path: &Path, data: &[u8]) -> Result<(), VaultError> {
    use std::os::unix::fs::OpenOptionsExt;
    if let Some(d) = path.parent() {
        std::fs::create_dir_all(d)?;
    }
    let tmp = path.with_extension("tmp");
    {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    if path.exists() {
        let _ = std::fs::copy(path, path.with_extension("kura.precedent"));
    }
    std::fs::rename(&tmp, path)?;
    Ok(())
}

pub fn save(vault: &Vault, password: &str) -> Result<(), VaultError> {
    let data = encrypt(vault, password)?;
    write_file(&vault_path(), &data)
}

pub fn load(password: &str) -> Result<Vault, VaultError> {
    let data = std::fs::read(vault_path())?;
    decrypt(&data, password)
}

pub struct MergeReport {
    pub machines_added: usize,
    pub keys_added: usize,
    pub machines_skipped: usize,
}

/// Fusionne un autre coffre (import) : ajoute ce qui manque, ne remplace rien.
pub fn merge(into: &mut Vault, other: Vault) -> MergeReport {
    let mut rep = MergeReport { machines_added: 0, keys_added: 0, machines_skipped: 0 };
    // correspondance des identifiants de clés (même clé publique = même clé)
    let mut key_map = std::collections::HashMap::new();
    for k in other.keys {
        let core = pub_core(&k.public);
        if let Some(e) = into.keys.iter().find(|e| pub_core(&e.public) == core) {
            key_map.insert(k.id.clone(), e.id.clone());
        } else {
            let mut k = k;
            let old = k.id.clone();
            if into.keys.iter().any(|e| e.id == k.id) {
                k.id = new_id();
            }
            key_map.insert(old, k.id.clone());
            into.keys.push(k);
            rep.keys_added += 1;
        }
    }
    for mut m in other.machines {
        if into.machines.iter().any(|e| e.same_endpoint(&m)) {
            rep.machines_skipped += 1;
            continue;
        }
        m.key_id = m.key_id.and_then(|k| key_map.get(&k).cloned());
        if into.machines.iter().any(|e| e.id == m.id) {
            m.id = new_id();
        }
        into.machines.push(m);
        rep.machines_added += 1;
    }
    rep
}

/// « ssh-ed25519 AAAA… commentaire » → « ssh-ed25519 AAAA… »
pub fn pub_core(p: &str) -> String {
    p.split_whitespace().take(2).collect::<Vec<_>>().join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Vault {
        let mut v = Vault::default();
        v.keys.push(Key {
            id: "k1".into(),
            name: "id_ed25519".into(),
            private: "-----BEGIN OPENSSH PRIVATE KEY-----\nxx\n-----END OPENSSH PRIVATE KEY-----\n".into(),
            public: "ssh-ed25519 AAAAC3Nza test@pc".into(),
            fingerprint: "SHA256:abc".into(),
            ..Default::default()
        });
        v.machines.push(Machine {
            id: "m1".into(),
            name: "NAS".into(),
            group: "Maison".into(),
            host: "192.168.1.78".into(),
            port: 22,
            user: "getsugah".into(),
            password: Some("sécret".into()),
            key_id: Some("k1".into()),
            ..Default::default()
        });
        v
    }

    #[test]
    fn aller_retour() {
        let v = sample();
        let data = encrypt(&v, "maître").unwrap();
        assert!(data.starts_with(b"age-encryption.org/v1"));
        assert!(!String::from_utf8_lossy(&data).contains("sécret"));
        assert_eq!(decrypt(&data, "maître").unwrap(), v);
    }

    #[test]
    fn coffre_02_compatible_et_cles_non_exposees() {
        // coffre écrit par la 0.2 : pas de champs agent / confirm
        let old = r#"{"format":"kura","version":1,"machines":[],"keys":[{"id":"k","name":"n","private":"P","public":"ssh-ed25519 AAAA x"}],"settings":{"lock_minutes":15}}"#;
        let v: Vault = serde_json::from_str(old).unwrap();
        assert!(!v.keys[0].agent && !v.keys[0].confirm);
        assert_eq!(&*v.keys[0].private, "P");
    }

    #[test]
    fn secret_jamais_affiche() {
        let k = Key { private: "-----BEGIN clé très secrète".into(), ..Default::default() };
        assert!(!format!("{k:?}").contains("très secrète"));
        let m = Machine { password: Some("motdepasse".into()), ..Default::default() };
        assert!(!format!("{m:?}").contains("motdepasse"));
    }

    #[test]
    fn mauvais_mot_de_passe() {
        let data = encrypt(&sample(), "maître").unwrap();
        assert!(matches!(decrypt(&data, "autre"), Err(VaultError::WrongPassword)));
    }

    #[test]
    fn pas_un_fichier_kura() {
        assert!(matches!(decrypt(b"bonjour", "x"), Err(VaultError::NotKura)));
    }

    #[test]
    fn fusion_sans_doublons() {
        let mut a = sample();
        let mut b = sample();
        b.keys[0].id = "autre-id".into();
        b.machines[0].key_id = Some("autre-id".into());
        b.machines.push(Machine {
            id: "m2".into(),
            name: "Kaji".into(),
            host: "192.168.1.32".into(),
            port: 22,
            user: "kaji".into(),
            key_id: Some("autre-id".into()),
            ..Default::default()
        });
        let r = merge(&mut a, b);
        assert_eq!((r.machines_added, r.keys_added, r.machines_skipped), (1, 0, 1));
        assert_eq!(a.machines[1].key_id.as_deref(), Some("k1"));
    }
}
