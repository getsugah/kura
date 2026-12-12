# Kura (蔵)

**Toutes tes connexions SSH au même endroit.** Kura (« la réserve » en japonais) est une appli de bureau
Linux (GTK4 / libadwaita, Rust) qui range tes machines, tes clés et tes mots de passe dans un coffre
chiffré, ouvre des terminaux à onglets, explore les fichiers en SFTP et peut servir d'agent SSH central
pour tout le système.

![Kura : liste des machines, terminal, explorateur SFTP et fiche de la machine](docs/captures/principal.png)

> Les captures sont faites avec des **données de démonstration** (machines, adresses et clés fictives).

## Ce que fait Kura

- **Une fiche par machine** : nom personnalisé, icône, groupe, adresse IP, port, identifiant, notes, et
  une **pastille d'état** (clé, mot de passe, hors ligne) vérifiée en une seule connexion par machine,
  pour ne pas déclencher les blocages d'OpenSSH (`PerSourcePenalties`).
- **Coffre chiffré** : mots de passe et clés privées dans un seul fichier chiffré avec ton mot de passe
  maître ([age](https://age-encryption.org), scrypt). Verrouillage automatique après 15 minutes
  d'inactivité.
- **Clé SSH associée** à chaque machine. Les clés privées ne sont **jamais écrites en clair sur le
  disque** : Kura les charge en mémoire dans son propre `ssh-agent`.
- **Terminal intégré à onglets** (VTE). Un mot de passe enregistré est transmis à `ssh` par un relais
  privé à usage unique (`SSH_ASKPASS`), jamais par un fichier ni par la ligne de commande.
- **« Passer à la clé »** : Kura installe ta clé publique sur une machine qui demande un mot de passe,
  vérifie que la connexion par clé marche, puis propose de retirer le mot de passe du coffre. Une clé
  déjà présente n'est jamais ajoutée une deuxième fois (même si sa ligne porte des restrictions
  `from=`…), et `authorized_keys` n'est alors pas modifié du tout.
- **Explorateur de fichiers SFTP** : deux volets (ce PC / la machine), envoi et téléchargement de
  fichiers et de dossiers entiers avec progression, nouveau dossier, renommer, supprimer. Même
  connexion que le terminal. Une suppression sur ce PC passe par la corbeille ; sur la machine, elle
  demande confirmation.
- **Import** depuis ce PC : `~/.ssh/config`, `known_hosts`, historique du terminal (`ssh`, `sshfs`,
  `scp`, `sftp`, `ssh-copy-id`) et clés de `~/.ssh`. Les fichiers de `~/.ssh` ne sont ni modifiés ni
  supprimés.
- **Export / import `.kura`** : toute la configuration (machines, clés, mots de passe) dans un seul
  fichier chiffré avec le mot de passe de ton choix. C'est un fichier age standard : il s'ouvre aussi
  sans Kura, avec `age -d fichier.kura`.

![Une machine qui demande encore un mot de passe : bouton « Passer à la clé »](docs/captures/mot-de-passe.png)

## Agent SSH central (facultatif)

Kura peut mettre certaines clés à disposition de **tout le système** (terminal, `git`, `sshfs`…), avec
sa **propre politique de verrouillage, indépendante de celle du coffre**. Tout est désactivé par défaut :
pastille « 🔑 Agent » de l'en-tête → *Réglages de l'agent*.

![Réglages de l'agent SSH central](docs/captures/reglages-agent.png)

- Un `ssh-agent` d'OpenSSH à une adresse fixe (`$XDG_RUNTIME_DIR/kura/agent.sock`), **séparé** de
  l'agent privé que Kura utilise pour ses propres terminaux.
- **Seules les clés autorisées** y sont chargées (interrupteur par clé), avec une **confirmation
  facultative à chaque usage** (`ssh-add -c`).
- **Quand l'agent oublie ses clés** :
  - avec le coffre ;
  - avec la session Linux : écran verrouillé ou mise en veille, via **systemd-logind** sur D-Bus
    (`Session.Lock`/`Unlock`, `LockedHint`, `PrepareForSleep`) — GNOME, KDE, Hyprland
    (hyprlock, `loginctl lock-session`)… ;
  - jusqu'à la fin de session (ou une révocation manuelle) ;
  - après une durée choisie (`ssh-add -t`).
- **Indicateur** dans l'en-tête, sur l'écran de verrouillage et dans l'icône de la zone de
  notification (StatusNotifierItem ; sous GNOME il faut l'extension AppIndicator).
- **Révocation immédiate** de toutes les clés depuis ces trois endroits, coffre verrouillé ou non, ou
  en ligne de commande : `kura --revoke`.
- **En arrière-plan** : fenêtre fermée, Kura verrouille le coffre mais garde l'agent. Démarrage
  automatique optionnel (`~/.config/autostart`, standard XDG) ; sous Hyprland :
  `exec-once = kura --background`.
- **Pour tout SSH** (option) : un bloc `Include` est ajouté en tête de `~/.ssh/config`
  (`IdentityAgent`), avec une sauvegarde `~/.ssh/config.avant-kura`. Kura fermé, ssh retombe sur les
  clés de `~/.ssh`.

| Confirmation d'une clé | Coffre verrouillé, agent actif |
|---|---|
| ![Demande de confirmation d'utilisation d'une clé](docs/captures/confirmation.png) | ![Écran de verrouillage avec l'état de l'agent et le bouton de révocation](docs/captures/verrouillage.png) |

## Sécurité

- **Coffre** : un fichier age (scrypt), écrit de façon atomique avec des droits `0600`, et une copie de
  la version précédente.
- **Au verrouillage du coffre**, Kura efface de la mémoire les mots de passe, les clés privées et le mot
  de passe maître, y compris les copies de travail (type `Secret` à effacement automatique). Il vide aussi
  le presse-papiers si un mot de passe y a été copié, et ce quel que soit l'état de l'agent central.
- **Les agents meurent avec Kura**, même s'il plante ou est tué. Sous Debian, `ssh-agent` est setgid et le
  noyau ignore alors `PR_SET_PDEATHSIG` : chaque agent est donc lancé par un petit gardien
  (`kura --agent-watchdog`) qui le termine dès que Kura disparaît. Les agents orphelins éventuels sont
  nettoyés au démarrage.
- **Empreintes des serveurs** : Kura utilise ton `~/.ssh/known_hosts` habituel et accepte une machine
  jamais vue (`accept-new`). Une empreinte qui a changé reste refusée, et la fiche explique quoi faire.

## Installer

Paquets dans les [releases](../../releases) :

```sh
# Fedora 44
sudo dnf install ./kura-0.3.0-1.x86_64.rpm
# Debian 13 (trixie)
sudo apt install ./kura_0.3.0-1_amd64.deb
```

Dépendances : GTK ≥ 4.12, libadwaita ≥ 1.6, VTE GTK4 ≥ 0.76, client OpenSSH.

## Construire

```sh
# Debian 13
sudo apt install cargo libgtk-4-dev libadwaita-1-dev libvte-2.91-gtk4-dev
cargo build --release

packaging/build-deb.sh       # .deb Debian 13 (à lancer sur une Debian 13)
packaging/build-fedora.sh    # .rpm Fedora 44 (conteneur podman)
cargo test                   # tests ; les tests réels (ssh, logind) sont ignorés par défaut
```

## Ligne de commande

```sh
kura --scan        # machines et clés trouvées sur ce PC, et leur état (ne touche pas au coffre)
kura --revoke      # retire immédiatement toutes les clés de l'agent central
kura --background  # démarre sans fenêtre (agent central)
kura --version
```

## Fichiers

| Quoi | Où |
|---|---|
| Coffre | `~/.local/share/kura/coffre.kura` (+ `coffre.kura.precedent`) |
| Réglages non secrets (agent, politique) | `~/.config/kura/prefs.json` |
| Agent central | `$XDG_RUNTIME_DIR/kura/agent.sock` |
| Agent privé et relais (coffre ouvert) | `$XDG_RUNTIME_DIR/kura-<pid>-<n>/` (droits 0700) |
| Empreintes des serveurs | `~/.ssh/known_hosts` |

## Licence

GPL-3.0-or-later.
