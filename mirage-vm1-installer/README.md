# Mission Mirage — Installateur VM1 / Sensor (Cowrie)

Installe le honeypot Cowrie et son raccordement chiffré (mTLS) vers une VM Core déjà
installée via `mirage-core-installer`. C'est la **seconde moitié** du déploiement
Mission Mirage — à exécuter **après** l'installation de la VM Core, avec le fichier
`vm1-bundle-<hôte>.tar.gz` qu'elle a produit en fin d'installation. Voir le guide de
déploiement combiné à la racine du dépôt : [`../README.md`](../README.md).

## Architecture

- **cowrie** : honeypot SSH/Telnet (image officielle `cowrie/cowrie:latest`), seul sur
  un réseau Docker `internal` (`cowrie-net`, aucune route sortante) — même totalement
  compromis, il ne peut pas pivoter ni scanner l'extérieur.
- **stunnel-client** : chiffre/authentifie (mTLS) le flux syslog sortant vers `stunnel-server`
  sur la VM Core.
- **log-shipper** : suit le log JSON de Cowrie et le retransmet à `stunnel-client` (aucun accès
  au réseau de `cowrie` : lit le même volume nommé `cowrie_var`, ne s'y connecte jamais par
  le réseau).
- **file-pusher** : surveille les fichiers uploadés par les attaquants et les pousse en mTLS
  vers `file-intake` sur la VM Core (même principe : partage de volume, pas de réseau avec
  `cowrie`).

`cowrie` est le seul service sur `cowrie-net`. `stunnel-client`, `log-shipper` et
`file-pusher` sont sur un réseau séparé (`mirage-net`) et communiquent avec `cowrie`
uniquement via les volumes Docker nommés `cowrie_etc`/`cowrie_var`, jamais par le réseau —
un attaquant qui compromet Cowrie n'a donc aucun chemin réseau vers le reste de la stack.

### Emplacement des fichiers Cowrie dans le conteneur

Confirmé contre le dépôt officiel [`cowrie/cowrie`](https://github.com/cowrie/cowrie/blob/main/docker/docker-compose.yml) :
l'image a `WORKDIR /cowrie/cowrie-git` et déclare deux volumes,
`/cowrie/cowrie-git/etc` et `/cowrie/cowrie-git/var`. Le compose généré ici :
- monte un volume nommé `cowrie_etc` dessus (pré-rempli par Docker avec le contenu par
  défaut de l'image — `userdb.txt`, etc. — à la création du volume), puis overlaye
  `cowrie.cfg` par-dessus en bind mount read-only ;
- monte `cowrie_var` sur `/cowrie/cowrie-git/var`, partagé en lecture seule avec
  `log-shipper` (logs JSON sous `var/log/cowrie/`) et `file-pusher` (téléchargements sous
  `var/lib/cowrie/downloads/`), chemins définis dans `cowrie.cfg.j2` (`log_path`,
  `download_path`) relatifs à ce même `WORKDIR`.

## Prérequis

- Python 3.10+, `pip install -r requirements.txt`.
- Le fichier `vm1-bundle-<hôte>.tar.gz` produit par `mirage-core-installer` (CA, certificat/clé
  client, adresse du tunnel, URL de `file-intake`).
- Mode `local` : Docker + Docker Compose v2 sur la cible, et l'utilisateur qui lance le
  wizard doit être dans le groupe `docker` (`sudo usermod -aG docker <user>` puis
  reconnexion) si la cible est la machine locale elle-même — sinon `docker compose`
  échoue avec `permission denied`.
- Mode `aws` : credentials AWS valides (`aws configure` ou variables d'environnement).

## Installation

```bash
pip install -r requirements.txt
python install.py
```

Le wizard demande le chemin du `vm1-bundle.tar.gz`, l'environnement cible, les ports Cowrie à
exposer (SSH émulé par défaut sur 22, Telnet optionnel), puis rend et déploie la stack.

**Modèle de sécurité** : les ports Cowrie (SSH/Telnet émulés) sont volontairement ouverts à
tout Internet — c'est le but d'un honeypot. En mode `aws`, seul l'accès SSH d'administration
réel (distinct du SSH émulé, ex. port 2222 par défaut, jamais le même port que l'appât) est
restreint à ton CIDR.

## Après l'installation

- Le rappel affiché en fin d'installation donne l'adresse des ports Cowrie exposés et confirme
  l'absence d'accès réseau sortant du conteneur `cowrie`.
- Test de bout en bout : connecte-toi en SSH sur le port Cowrie exposé (identifiants au choix,
  Cowrie accepte tout par défaut), puis vérifie côté VM Core :
  - `docker logs mirage_stunnel_server` — la connexion mTLS entrante depuis VM1 ;
  - `docker logs mirage_ingestor` et la table `attacks` en base — l'événement inséré ;
  - si tu déposes un fichier via SFTP/upload sur le Cowrie exposé : `docker logs
    mirage_file_intake` et `docker logs mirage_vt_scanner` — le fichier reçu puis scanné.

## Structure du package

```
install.py                  → point d'entrée du wizard
mirage_installer/            → logique du wizard (bundle VM Core, provisioning, rendu, déploiement)
templates/                   → docker-compose, Dockerfiles, cowrie.cfg, config stunnel-client (Jinja2)
app/                          → log_shipper.py, file_pusher.py, embarqués dans les images Docker
build/<hôte>/                 → bundle généré à chaque installation (généré, ignoré par git)
vm1-bundle-extracted/         → contenu extrait du vm1-bundle.tar.gz fourni en entrée
```
