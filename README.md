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

## Fichiers

| Quoi | Où |
|---|---|
| Coffre | `~/.local/share/kura/coffre.kura` (+ `coffre.kura.precedent`, version d'avant) |
| Agent et relais (pendant que le coffre est ouvert) | `$XDG_RUNTIME_DIR/kura-<pid>/` (mémoire, droits 0700) |
| Empreintes des serveurs | ton `~/.ssh/known_hosts` habituel |

## Diagnostic

    kura --scan      # machines et clés trouvées sur ce PC, et leur état (ne touche pas au coffre)
    kura --version

## Construire

    packaging/build-deb.sh       # .deb Debian 13 (à lancer sur une Debian 13)
    packaging/build-fedora.sh    # .rpm Fedora 44 (conteneur podman)

Dépendances de compilation Debian : `libgtk-4-dev libadwaita-1-dev libvte-2.91-gtk4-dev`.
