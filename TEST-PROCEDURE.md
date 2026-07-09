# Mode opératoire — test sur une VM dédiée (Core + Sensor sur la même machine)

Procédure pour un premier test fonctionnel des deux installateurs sur une seule VM de
test (pas la Core de prod). Les deux stacks tournent en mode `local` sur la même
machine, sur des ports différents — suffisant pour valider le pipeline de bout en bout
avant un vrai déploiement à deux VMs séparées.

## 0. Prérequis machine

- VM neuve, Debian/Ubuntu récent, accès `sudo`.
- Vérifie les ressources : les deux stacks ensemble tournent ~10 conteneurs (db,
  grafana, ingestor, vt-scanner, stunnel-server, file-intake, cowrie, stunnel-client,
  log-shipper, file-pusher) — 2 vCPU / 4 Go RAM minimum recommandé pour un test.

```bash
sudo apt update
sudo apt install -y docker.io docker-compose-plugin git python3-venv python3-pip
sudo systemctl enable --now docker
sudo usermod -aG docker $USER
```

**Déconnecte-toi et reconnecte-toi maintenant** (ou `newgrp docker`) — sans ça,
`docker compose` échouera avec `permission denied`. Vérifie avant de continuer :

```bash
groups | grep docker   # doit afficher "docker" dans la liste
docker ps               # doit fonctionner sans sudo et sans erreur de permission
```

## 1. Récupérer le code

```bash
git clone https://github.com/projektmirage/project-mirage.git
cd project-mirage
```

## 2. Déployer la VM Core

```bash
cd mirage-core-installer
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python install.py
```

Réponses à donner (test sur une seule machine) :

| Question | Valeur à donner |
|---|---|
| Environnement | `local` |
| Déployer sur 'cette' machine ou 'distant' | `cette` |
| IP privée à utiliser | valeur par défaut proposée (IP détectée) |
| IP/CIDR de VM1 | n'importe quelle valeur ici (ex: `127.0.0.1/32`) — en mode local elle ne sert qu'à l'affichage, le filtrage réel se fait par mTLS, pas par IP |
| Port TLS syslog externe | valeur par défaut (`6514`) |
| Port file-intake externe | valeur par défaut (`8443`) |
| Adresse par laquelle VM1 joindra cette VM Core | l'IP privée de cette même machine |
| Clé API VirusTotal / Shodan | tes clés de test |

À la fin, note le chemin du bundle affiché : `vm1-bundle-<hôte>.tar.gz` (à la racine de
`mirage-core-installer/`).

**Vérification avant de continuer :**

```bash
docker compose -f build/<hôte>/docker-compose.yml ps
# attendu : db, grafana, ingestor, vt-scanner, stunnel-server, file-intake — tous "Up"
```

Si un service n'est pas `Up`, regarde ses logs (`docker compose -f
build/<hôte>/docker-compose.yml logs <service>`) avant de passer à l'étape suivante —
inutile de déployer le Sensor si la Core ne tourne pas.

```bash
deactivate   # sort du venv avant de passer au package suivant
cd ..
```

## 3. Déployer la VM1 / Sensor

```bash
cd mirage-vm1-installer
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python install.py
```

Réponses à donner :

| Question | Valeur à donner |
|---|---|
| Chemin du `vm1-bundle.tar.gz` | `../mirage-core-installer/vm1-bundle-<hôte>.tar.gz` |
| Environnement | `local` |
| Déployer sur 'cette' machine ou 'distant' | `cette` |
| Port SSH émulé Cowrie à exposer | `2200` (évite tout conflit avec le port 22 réel de cette VM) |
| Exposer aussi Telnet | `non` (facultatif pour un premier test) |
| IP sur laquelle publier les ports Cowrie | valeur par défaut |

**Vérification :**

```bash
docker compose -f build/<hôte>/docker-compose.yml ps
# attendu : cowrie, stunnel-client, log-shipper, file-pusher — tous "Up"
deactivate
cd ..
```

## 4. Test de bout en bout

Depuis n'importe quelle machine qui peut atteindre cette VM :

```bash
ssh -p 2200 root@<ip-de-la-vm>
# Cowrie accepte n'importe quel identifiant par défaut — tape ce que tu veux, ça loguera quand même
```

Puis, sur la VM de test, dans l'ordre du pipeline :

```bash
cd mirage-core-installer/build/<hôte>

# 1. Le tunnel TLS a bien reçu la connexion depuis stunnel-client
docker compose logs stunnel-server --tail=20

# 2. L'ingestor a bien parsé l'événement
docker compose logs ingestor --tail=20

# 3. L'événement est en base
docker compose exec db psql -U mirage_owner -d honeypot_db \
  -c "select id, source_ip, event_type, created_at from attacks order by id desc limit 5;"
```

Test du canal fichiers : dans la session SSH Cowrie ouverte à l'étape précédente,
déclenche un téléchargement (ex. `wget http://example.com/robots.txt` — Cowrie
intercepte la commande et simule/capture le fichier selon sa config), puis :

```bash
docker compose logs file-intake --tail=20
docker compose logs vt-scanner --tail=20
```

Grafana (jamais exposé publiquement) :

```bash
ssh -L 3000:127.0.0.1:3000 <user>@<ip-de-la-vm>
# puis ouvrir http://127.0.0.1:3000 dans un navigateur local
```

## 5. Nettoyage / relancer un test à zéro

```bash
cd mirage-core-installer/build/<hôte> && docker compose down -v
cd ../../../mirage-vm1-installer/build/<hôte> && docker compose down -v
```

`down -v` supprime aussi les volumes (Postgres, Cowrie etc.) — repart d'un état
complètement propre pour relancer les deux wizards depuis le début.

## Si quelque chose ne colle pas

- `permission denied` sur `docker` → tu n'es pas (encore) dans le groupe `docker`
  après la reconnexion, ou la session shell actuelle date d'avant l'ajout au groupe.
- Un conteneur redémarre en boucle (`Restarting` dans `docker compose ps`) → regarde
  ses logs en premier, ne redéploie pas à l'aveugle.
- Rien n'arrive dans `attacks` après connexion SSH sur Cowrie → vérifie dans l'ordre :
  `stunnel-server` a-t-il vu la connexion ? Sinon le problème est côté
  `stunnel-client`/réseau. `stunnel-server` a vu la connexion mais pas `ingestor` ?
  Regarde les logs `ingestor` pour une erreur de parsing.
