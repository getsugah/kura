# Kura (蔵)

Gestionnaire de connexions SSH pour Linux (GTK4 / libadwaita, Rust). Kura regroupe les machines, les
clés et les mots de passe dans un coffre chiffré, et fournit des terminaux à onglets, un explorateur de
fichiers SFTP et un agent SSH central facultatif.

![Vue principale : liste des machines, terminal, explorateur SFTP et fiche de la machine](docs/captures/principal.png)

> Captures réalisées avec des données de démonstration (machines, adresses et clés fictives).

## Fonctionnalités

- **Fiches machines** : nom, icône, groupe, adresse, port, identifiant, notes. Un indicateur d'état
  (clé, mot de passe, hors ligne) est déterminé en une seule connexion par machine, afin de ne pas
  déclencher les pénalités d'OpenSSH (`PerSourcePenalties`).
- **Coffre chiffré** : mots de passe et clés privées dans un fichier unique chiffré par un mot de passe
  maître ([age](https://age-encryption.org), scrypt). Verrouillage automatique après 15 minutes
  d'inactivité.
- **Clé SSH par machine**. Les clés privées ne sont jamais écrites en clair sur le disque ; elles sont
  chargées en mémoire dans un `ssh-agent` propre à Kura.
- **Terminal intégré à onglets** (VTE). Un mot de passe enregistré est transmis à `ssh` par un relais
  privé à usage unique (`SSH_ASKPASS`), jamais par un fichier ni par la ligne de commande.
- **Passage à l'authentification par clé** : installation de la clé publique sur une machine accessible
  par mot de passe, vérification, puis suppression facultative du mot de passe enregistré. Une clé déjà
  présente dans `authorized_keys` (y compris avec des options `from=`…) n'est ni dupliquée ni modifiée.
- **Explorateur SFTP** en deux volets (local / distant) : envoi et téléchargement de fichiers et de
  dossiers avec progression, création, renommage, suppression. Les suppressions locales passent par la
  corbeille ; les suppressions distantes demandent confirmation.
- **Import** depuis `~/.ssh/config`, `known_hosts`, l'historique du shell (`ssh`, `sshfs`, `scp`, `sftp`,
  `ssh-copy-id`) et les clés de `~/.ssh`, sans modifier ces fichiers.
- **Export / import `.kura`** : configuration complète (machines, clés, mots de passe) dans un fichier
  chiffré par un mot de passe dédié. Il s'agit d'un fichier age standard, lisible sans Kura
  (`age -d fichier.kura`).

![Machine accessible par mot de passe, avec l'action de passage à la clé](docs/captures/mot-de-passe.png)

## Agent SSH central (facultatif)

Kura peut exposer une sélection de clés à l'ensemble du système (terminal, `git`, `sshfs`…), avec une
politique de verrouillage indépendante de celle du coffre. La fonction est désactivée par défaut et se
configure depuis l'indicateur « Agent » de la barre d'en-tête.

![Réglages de l'agent SSH central](docs/captures/reglages-agent.png)

- `ssh-agent` d'OpenSSH à une adresse fixe (`$XDG_RUNTIME_DIR/kura/agent.sock`), distinct de l'agent
  privé utilisé par les terminaux de Kura.
- Chargement des seules clés autorisées, avec confirmation facultative à chaque utilisation
  (`ssh-add -c`).
- Politiques de verrouillage de l'agent :
  - avec le coffre ;
  - avec la session Linux (écran verrouillé, mise en veille), via systemd-logind sur D-Bus
    (`Session.Lock`/`Unlock`, `LockedHint`, `PrepareForSleep`), indépendamment de l'environnement de
    bureau (GNOME, KDE, Hyprland…) ;
  - jusqu'à la fin de session ou une révocation manuelle ;
  - durée de vie fixe (`ssh-add -t`).
- Indicateur d'état dans la barre d'en-tête, sur l'écran de verrouillage et dans la zone de notification
  (StatusNotifierItem ; l'extension AppIndicator est requise sous GNOME).
- Révocation immédiate de toutes les clés depuis ces emplacements, coffre verrouillé ou non, ou par
  `kura --revoke`.
- Fonctionnement en arrière-plan : à la fermeture de la fenêtre, le coffre est verrouillé et l'agent
  conservé. Démarrage automatique optionnel (XDG autostart) ; sous Hyprland : `exec-once = kura --background`.
- Intégration optionnelle à `~/.ssh/config` : bloc `Include` placé en tête (`IdentityAgent`), avec
  sauvegarde dans `~/.ssh/config.avant-kura`. Lorsque Kura ne tourne pas, ssh utilise les clés de `~/.ssh`.

| Confirmation d'utilisation d'une clé | Coffre verrouillé, agent actif |
|---|---|
| ![Demande de confirmation d'utilisation d'une clé](docs/captures/confirmation.png) | ![Écran de verrouillage avec l'état de l'agent et la révocation](docs/captures/verrouillage.png) |

## Sécurité

- Coffre au format age (scrypt), écrit de manière atomique avec les droits `0600` ; la version
  précédente est conservée.
- Le verrouillage du coffre efface de la mémoire les mots de passe, les clés privées et le mot de passe
  maître, copies de travail comprises (type `Secret` à effacement automatique), et vide le presse-papiers
  si un mot de passe y a été copié. Ce comportement ne dépend pas de l'état de l'agent central.
- Chaque `ssh-agent` est lancé par un processus de surveillance (`kura --agent-watchdog`) qui le termine
  si Kura s'arrête, y compris de façon brutale. Ce mécanisme remplace `PR_SET_PDEATHSIG`, sans effet sur
  les exécutables setgid comme `ssh-agent` sous Debian. Les agents orphelins sont nettoyés au démarrage.
- Les empreintes des serveurs sont vérifiées avec `~/.ssh/known_hosts` ; une machine inconnue est
  acceptée à la première connexion (`accept-new`), une empreinte modifiée est refusée.

## Installation

Paquets disponibles dans les [releases](../../releases) :

```sh
# Fedora 44
sudo dnf install ./kura-0.3.0-1.x86_64.rpm
# Debian 13 (trixie)
sudo apt install ./kura_0.3.0-1_amd64.deb
```

Dépendances : GTK ≥ 4.12, libadwaita ≥ 1.6, VTE GTK4 ≥ 0.76, client OpenSSH.

## Compilation

```sh
# Debian 13
sudo apt install cargo libgtk-4-dev libadwaita-1-dev libvte-2.91-gtk4-dev
cargo build --release
cargo test                   # les tests nécessitant ssh ou logind sont ignorés par défaut

packaging/build-deb.sh       # paquet .deb (sur Debian 13)
packaging/build-fedora.sh    # paquet .rpm (conteneur podman Fedora 44)
```

## Ligne de commande

```sh
kura --scan        # inventaire des machines et des clés de ce poste, avec leur état (sans le coffre)
kura --revoke      # révocation immédiate de toutes les clés de l'agent central
kura --background  # démarrage sans fenêtre (agent central)
kura --version
```

## Fichiers

| Élément | Emplacement |
|---|---|
| Coffre | `~/.local/share/kura/coffre.kura` (+ `coffre.kura.precedent`) |
| Réglages non secrets | `~/.config/kura/prefs.json` |
| Agent central | `$XDG_RUNTIME_DIR/kura/agent.sock` |
| Agent privé et relais | `$XDG_RUNTIME_DIR/kura-<pid>-<n>/` (droits 0700) |
| Empreintes des serveurs | `~/.ssh/known_hosts` |

## Licence

GPL-3.0-or-later.
