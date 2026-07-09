# Mission Mirage — Guide de déploiement (VM Core + VM1/Sensor)

Ce guide décrit comment déployer les deux packages `mirage-core-installer/` et
`mirage-vm1-installer/` ensemble, dans le bon ordre, sur deux VMs séparées. Les deux
packages sont indépendants (repos/dossiers séparés pour l'instant — la question
"un seul repo git ou deux" reste à trancher) mais **doivent** être installés dans
l'ordre ci-dessous car VM1 consomme un livrable produit par VM Core.

## Vue d'ensemble

```
┌─────────────────────────┐         mTLS (syslog + fichiers)         ┌──────────────────────────┐
│   VM1 / Sensor            │ ───────────────────────────────────────▶ │   VM Core                  │
│   (mirage-vm1-installer)  │                                          │   (mirage-core-installer)  │
│                            │ ◀─── vm1-bundle.tar.gz (déploiement) ── │                            │
│  cowrie (isolé, no egress) │                                          │  ingestor, vt-scanner       │
│  stunnel-client            │                                          │  stunnel-server, file-intake│
│  log-shipper, file-pusher  │                                          │  postgres, grafana          │
└─────────────────────────┘                                          └──────────────────────────┘
```

**Important : la VM Core de production existante (`172.31.35.160`, "Mission Mirage" en
place) n'est pas touchée par ces packages.** Ce sont des livrables autonomes qui
déploient une infra neuve, ailleurs — le test doit se faire sur une VM dédiée, pas
sur la Core en prod.

## Étape 0 — Prérequis communs

Sur chaque machine qui lance un wizard (ou sur chaque VM cible en mode `local`) :

```bash
sudo usermod -aG docker $USER   # si pas déjà fait — sans ça, docker compose échoue
                                  # avec "permission denied", il faut se reconnecter après
```

Vérifie l'appartenance au groupe avant de commencer : `groups | grep docker`. Si le
groupe est absent, ajoute-le puis **ouvre une nouvelle session** (le changement de
groupe ne s'applique pas à la session shell déjà ouverte).

## Étape 1 — Déployer VM Core

```bash
cd mirage-core-installer/
pip install -r requirements.txt
python install.py
```

Répond aux questions (environnement, IP/CIDR de VM1, ports, clés API VirusTotal/Shodan).
Si VM1 n'existe pas encore au moment de cette étape, donne son adressage prévu — le
CIDR pourra être resserré plus tard côté pare-feu/SG.

À la fin, le wizard affiche et écrit :
- `generated-credentials/<hôte>.txt` — mots de passe DB/Grafana générés (chmod 600, à
  archiver hors-ligne).
- `vm1-bundle-<hôte>.tar.gz` — **le fichier à transmettre pour l'étape 2.**

Vérifie que la stack tourne : `docker compose -f build/<hôte>/docker-compose.yml ps`
(6 services : `db`, `grafana`, `ingestor`, `vt-scanner`, `stunnel-server`, `file-intake`,
tous `Up`).

## Étape 2 — Transmettre le bundle

Copie `vm1-bundle-<hôte>.tar.gz` vers la machine qui installera VM1 :

```bash
scp mirage-core-installer/vm1-bundle-<hôte>.tar.gz <destination>:
```

Ce fichier contient la CA + le certificat/clé client + l'adresse du tunnel et l'URL de
`file-intake`. Il ne contient aucun secret de la VM Core elle-même (pas de mot de passe
DB/Grafana, pas de clé serveur).

## Étape 3 — Déployer VM1 / Sensor

Sur la VM (ou machine) de test dédiée à Cowrie :

```bash
cd mirage-vm1-installer/
pip install -r requirements.txt
python install.py
```

Le wizard demande le chemin du `vm1-bundle-<hôte>.tar.gz` reçu à l'étape 2, l'environnement
cible, et les ports Cowrie à exposer (22 par défaut pour le SSH émulé, Telnet optionnel).

Vérifie que la stack tourne : `docker compose -f build/<hôte>/docker-compose.yml ps`
(4 services : `cowrie`, `stunnel-client`, `log-shipper`, `file-pusher`, tous `Up`).

## Étape 4 — Vérification bout en bout

1. Connexion de test sur le Cowrie exposé : `ssh -p <port_ssh_expose> root@<ip_vm1>`
   (Cowrie accepte n'importe quel identifiant par défaut — c'est le but).
2. Côté VM Core, dans l'ordre du pipeline :
   - `docker logs mirage_stunnel_server` → doit montrer la connexion TLS entrante depuis VM1.
   - `docker logs mirage_ingestor` → doit montrer l'événement parsé.
   - Table `attacks` en base (`docker exec -it mirage_postgres psql -U mirage_owner -d honeypot_db -c "select * from attacks order by id desc limit 5;"`).
3. Test du canal fichiers : dépose/upload un fichier via le Cowrie exposé (SFTP ou
   `wget`/`curl` déclenché dans la session émulée), puis :
   - `docker logs mirage_file_intake` → réception mTLS.
   - `docker logs mirage_vt_scanner` → soumission à VirusTotal.
4. Grafana : `ssh -L 3000:127.0.0.1:3000 <user>@<vm_core>` puis `http://127.0.0.1:3000` —
   ne jamais exposer ce port publiquement.

## Ce qui n'est pas couvert par ce guide

- **Mode AWS** : les deux wizards proposent un mode `aws` (boto3, provisioning EC2 complet)
  qui n'a pas encore été testé avec de vraies credentials AWS — relu et compilé (`py_compile`)
  mais pas exécuté. À valider par toi avant un premier usage réel.
- **Distribution git** : ces deux dossiers ne sont pas encore dans un dépôt git — la question
  "un seul repo ou deux" reste ouverte.
- **Gestion de secrets externe** (Vault, AWS Secrets Manager) : hors périmètre v1, les secrets
  restent dans des `.env` locaux en 600.

Détails par package : [`mirage-core-installer/README.md`](mirage-core-installer/README.md),
[`mirage-vm1-installer/README.md`](mirage-vm1-installer/README.md).
