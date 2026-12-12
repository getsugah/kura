# Kura (蔵)

Toutes tes connexions SSH au même endroit, dans une appli de bureau GTK4 / libadwaita.

- **Fiche par machine** : nom personnalisé, icône, groupe, adresse IP, port, identifiant, notes.
- **Coffre chiffré** : mots de passe et clés privées dans un seul fichier chiffré avec ton
  mot de passe maître (format [age](https://age-encryption.org), scrypt). Verrouillage automatique
  après 15 minutes d'inactivité.
- **Clé SSH associée** à chaque machine. Les clés privées ne sont jamais écrites en clair sur le disque :
  Kura les charge en mémoire dans son propre `ssh-agent`.
- **Terminal intégré** à onglets (VTE). Les mots de passe sont transmis à `ssh` par un relais
  privé à usage unique (`SSH_ASKPASS`), jamais par un fichier ni par la ligne de commande.
- **« Passer à la clé »** : installe ta clé publique sur une machine qui demande un mot de passe,
  vérifie, puis propose de retirer le mot de passe du coffre.
- **État de chaque machine** : clé, mot de passe, hors ligne… (une seule connexion de test par
  machine, pour ne pas déclencher les blocages d'OpenSSH).
- **Import** depuis ce PC : `~/.ssh/config`, `known_hosts`, historique du terminal, clés de `~/.ssh`,
  surnoms de `sshmenu`. Les fichiers de `~/.ssh` ne sont ni modifiés ni supprimés.
- **Export / import `.kura`** : toute la configuration (machines, clés, mots de passe) dans un fichier
  chiffré avec le mot de passe de ton choix. Il s'ouvre aussi sans Kura : `age -d fichier.kura`.
- **Explorateur de fichiers SFTP** (bouton « 📁 Fichiers ») : deux volets, ce PC et la machine.
  Envoyer / télécharger (fichiers et dossiers entiers, avec progression), nouveau dossier, renommer,
  supprimer. Même connexion que le terminal (clés du coffre, mot de passe relayé). Une suppression sur
  ce PC passe par la corbeille ; sur la machine, elle est définitive et demande confirmation.
  Double-clic pour entrer dans un dossier, Ctrl+clic pour sélectionner plusieurs éléments.

## Agent SSH central (facultatif)

Réglages : pastille « 🔑 Agent » de l'en-tête → Réglages de l'agent.

- Un `ssh-agent` d'OpenSSH à une adresse fixe (`$XDG_RUNTIME_DIR/kura/agent.sock`), pour tout le
  système : terminal, git, sshfs… Il est **séparé** de l'agent privé que Kura utilise pour ses propres
  terminaux et fichiers.
- **Seules les clés autorisées** y sont chargées (interrupteur par clé, désactivé par défaut), avec
  **confirmation facultative** à chaque usage (`ssh-add -c` : Kura affiche « Autoriser l'utilisation de
  la clé … ? », refus automatique au bout de 55 s).
- **Politique de verrouillage, indépendante de celle du coffre** (qui reste à 15 min) :
  - avec le coffre ;
  - avec la session Linux : écran verrouillé ou mise en veille, via **systemd-logind** (D-Bus :
    `Session.Lock`, `LockedHint`, `PrepareForSleep`) — GNOME, KDE, Hyprland (hyprlock / `loginctl lock-session`)… ;
  - jusqu'à la fin de session (ou révocation manuelle) ;
  - durée de vie choisie (`ssh-add -t`).
- **Indicateur** dans l'en-tête, sur l'écran de verrouillage et dans l'icône de notification
  (StatusNotifierItem ; sous GNOME il faut l'extension AppIndicator). **Révocation immédiate** de toutes
  les clés depuis ces trois endroits, coffre verrouillé ou non, ou en ligne de commande : `kura --revoke`.
- **En arrière-plan** : fenêtre fermée, Kura continue pour l'agent (coffre verrouillé, secrets effacés).
  Démarrage automatique optionnel (`~/.config/autostart`, standard XDG) ; sous Hyprland :
  `exec-once = kura --background`. « Quitter » dans l'icône arrête tout.
- **Pour tout SSH** (option) : Kura ajoute en tête de `~/.ssh/config` un bloc `Include` vers
  `~/.ssh/kura-agent.conf` (`IdentityAgent`). Sauvegarde : `~/.ssh/config.avant-kura`. Kura fermé, la
  socket est absente et ssh retombe sur les clés de `~/.ssh`.
- Chaque `ssh-agent` est surveillé par un petit gardien (`kura --agent-watchdog`) : si Kura plante ou est
  tué, l'agent disparaît avec lui (sous Debian, `ssh-agent` est setgid et le noyau ignore alors
  `PR_SET_PDEATHSIG`).

Le verrouillage du coffre efface de la mémoire les mots de passe, les clés privées et le mot de passe
maître (y compris les copies de travail), et vide le presse-papiers si un mot de passe y a été copié —
quel que soit l'état de l'agent central.

## Fichiers

| Quoi | Où |
|---|---|
| Coffre | `~/.local/share/kura/coffre.kura` (+ `coffre.kura.precedent`, version d'avant) |
| Agent et relais (pendant que le coffre est ouvert) | `$XDG_RUNTIME_DIR/kura-<pid>/` (mémoire, droits 0700) |
| Empreintes des serveurs | ton `~/.ssh/known_hosts` habituel |
| Réglages non secrets (agent, politique) | `~/.config/kura/prefs.json` |
| Agent central | `$XDG_RUNTIME_DIR/kura/agent.sock` |

## Diagnostic

    kura --scan      # machines et clés trouvées sur ce PC, et leur état (ne touche pas au coffre)
    kura --version
    kura --revoke    # retire immédiatement toutes les clés de l'agent central
    kura --background  # démarre sans fenêtre (agent central)

## Construire

    packaging/build-deb.sh       # .deb Debian 13 (à lancer sur une Debian 13)
    packaging/build-fedora.sh    # .rpm Fedora 44 (conteneur podman)

Dépendances de compilation Debian : `libgtk-4-dev libadwaita-1-dev libvte-2.91-gtk4-dev`.
