# Mission Mirage — Installateur VM Core

Ce package installe la **VM Core** de Mission Mirage (ingestor syslog, scanner
VirusTotal, PostgreSQL, Grafana, réception TLS des logs/fichiers de VM1) sur
votre propre environnement — AWS ou machine locale/on-premise — via un wizard
interactif. Il ne suppose aucune expérience préalable d'installation
d'infrastructure.

C'est la **première moitié** du déploiement Mission Mirage : la seconde moitié
(le honeypot Cowrie sur VM1/Sensor) se trouve dans `mirage-vm1-installer/`, un
package séparé qui se déploie **après** celui-ci. Voir le guide de déploiement
combiné à la racine du dépôt : [`../README.md`](../README.md).

## Ce que fait ce package

- Vous demande l'environnement cible (`aws` ou `local`), l'adressage IP, et vos clés
  API VirusTotal / Shodan.
- Génère automatiquement des mots de passe forts et une paire de clés SSH dédiée à
  cette installation (jamais de secret ni de clé réutilisés entre déploiements).
- Génère un **PKI dédié à cette installation** (CA + certificat serveur + certificat
  client, `scripts/generate_pki.sh`) — jamais de réutilisation d'une CA d'un autre
  déploiement.
- Construit et déploie la stack (Docker Compose) : `db`, `grafana`, `ingestor`,
  `vt-scanner`, `stunnel-server`, `file-intake` — tous conteneurisés, aucun service
  ne tourne en `root`.
- Crée dès le premier démarrage des rôles PostgreSQL à privilèges minimaux
  (`mirage_ingestor` en INSERT/SELECT, `grafana_ro` en SELECT seul) — pas de rôle
  superuser applicatif.
- Termine en produisant `vm1-bundle-<hôte>.tar.gz` (CA + certificat/clé client + adresse
  du tunnel + URL de `file-intake`) — c'est l'entrée attendue par `mirage-vm1-installer`.

## Architecture de la stack déployée

| Service | Rôle | Exposition |
|---|---|---|
| `stunnel-server` | Termine le tunnel TLS (mTLS) venant de VM1, relaie en clair vers `ingestor` en interne | Seul service qui publie un port externe pour le syslog (`syslog_external_port`, 6514 par défaut) |
| `file-intake` | Reçoit les fichiers uploadés par les attaquants (poussés par `file-pusher` de VM1) en mTLS, les écrit dans `./downloads` | Publie `file_intake_external_port` (8443 par défaut) |
| `ingestor` | Parse les événements syslog, enrichit (OSINT/Shodan), écrit en base | Pas de port publié — n'accepte que les connexions internes venant de `stunnel-server` |
| `vt-scanner` | Surveille `./downloads`, soumet chaque nouveau fichier à VirusTotal | Pas de port publié |
| `db` (PostgreSQL) | Stocke événements + résultats de scan | Bind sur `127.0.0.1` uniquement |
| `grafana` | Visualisation | Bind sur `127.0.0.1` uniquement — accès via tunnel SSH, jamais exposé publiquement |

Le flux syslog VM1 → VM2 est donc chiffré et authentifié de bout en bout : `stunnel-client`
(VM1) → `stunnel-server` (VM2, mTLS) → `ingestor` (réseau Docker interne). Idem pour les
fichiers : `file-pusher` (VM1) → `file-intake` (VM2, mTLS) → volume partagé avec `vt-scanner`.

## Prérequis

- Python 3.10+ sur la machine qui lance le wizard.
- `pip install -r requirements.txt`
- Mode `local` : Docker + Docker Compose v2 installés sur la cible (le wizard les
  installe automatiquement si la cible est un hôte distant SSH ; si la cible est la
  machine locale elle-même, installez Docker au préalable, et assurez-vous que
  l'utilisateur qui lance le wizard est dans le groupe `docker`
  — `sudo usermod -aG docker <user>` puis reconnexion — sinon `docker compose` échouera
  avec `permission denied`).
- Mode `aws` : des credentials AWS valides dans l'environnement (`aws configure` ou
  variables `AWS_ACCESS_KEY_ID`/`AWS_SECRET_ACCESS_KEY`), avec les droits IAM pour
  créer un Security Group, une paire de clés et une instance EC2.
- Une clé API [VirusTotal](https://www.virustotal.com/gui/join-us) et une clé API
  [Shodan](https://account.shodan.io/).
- L'adresse IP (ou le CIDR) de votre future VM1/sensor Cowrie — c'est la seule source
  autorisée à joindre le tunnel TLS syslog. Si VM1 n'existe pas encore, utilisez son
  adressage prévu (le SG/pare-feu pourra être resserré après coup).

## Installation

```bash
pip install -r requirements.txt
python install.py
```

Le wizard vous guide à travers :

1. **Environnement** : `aws` (provisionne l'EC2 + réseau) ou `local` (cette machine
   ou un hôte distant déjà prêt, accessible en SSH).
2. **Adressage** : IP/CIDR de VM1, ports externes du tunnel syslog et de `file-intake`.
3. **Credentials** : mots de passe DB générés automatiquement, clés API VirusTotal
   et Shodan demandées de manière masquée.
4. **PKI** : génération de la CA + certificats serveur/client dédiés à cette installation.
5. **Déploiement** : build + démarrage de la stack (`docker compose up -d --build`).
6. **Résumé final** : rappelle comment se connecter à Grafana, où se trouve le résumé
   des secrets (`generated-credentials/`, permissions 600), et le chemin du
   `vm1-bundle-<hôte>.tar.gz` à transmettre pour l'installation de VM1.

## Après l'installation

- Grafana n'est jamais exposé publiquement : accédez-y via un tunnel SSH
  (`ssh -L 3000:127.0.0.1:3000 ...`), affiché dans le résumé final du wizard.
- Copiez `vm1-bundle-<hôte>.tar.gz` vers la machine où vous lancerez
  `mirage-vm1-installer` (voir [`../README.md`](../README.md)) — c'est l'entrée
  attendue par son wizard.
- Le fichier de credentials généré (`generated-credentials/<hôte>.txt`) contient les
  mots de passe DB/Grafana — à stocker hors-ligne, il n'est jamais transmis à la
  cible déployée.

## Hors périmètre v1 (assumé)

- L'intégration à un gestionnaire de secrets externe (Vault, AWS Secrets Manager) —
  les secrets sont stockés dans un `.env` local en `600`.
- Le provisioning de VM1/Sensor lui-même : package séparé, voir `mirage-vm1-installer/`.

## Structure du package

```
install.py                  → point d'entrée du wizard
mirage_installer/            → logique du wizard (provisioning, PKI, rendu, déploiement)
templates/                   → docker-compose, Dockerfiles, init SQL, config stunnel (Jinja2)
scripts/generate_pki.sh       → génération CA + certs serveur/client, appelé par le wizard
app/                          → code source ingestor + vt-scanner + file-intake, embarqué dans les images Docker
build/<hôte>/                 → bundle généré à chaque installation (généré, ignoré par git)
generated-keys/               → paires de clés SSH générées (mode aws)
generated-pki/                → CA + certs générés par installation
generated-credentials/        → résumés de secrets générés, à archiver hors-ligne
vm1-bundle-<hôte>.tar.gz       → livrable pour l'installation de VM1 (CA, cert/clé client, adresses)
```
