# Déploiement AWS — Mission Mirage (Core + Sensor)

Ce document couvre le mode `aws` des deux wizards (`mirage-core-installer` et
`mirage-vm1-installer`). **Ce mode n'a jamais été exécuté avec de vraies credentials
AWS** — il a été relu et compilé (`py_compile`) mais pas testé en conditions réelles.
Vérifie chaque étape dans la console AWS au fur et à mesure, surtout la première fois.

## Prérequis

- Un compte AWS avec un **VPC par défaut** dans la région choisie (le code lit le VPC
  par défaut via `describe_vpcs` — si tu n'en as pas, le wizard te demandera un VPC ID
  manuellement, mais crée le SG/l'instance dans ce VPC sans vérifier ses subnets/routes).
- Credentials AWS valides sur la machine qui lance le wizard : soit `aws configure`,
  soit les variables d'environnement `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY`
  (`AWS_SESSION_TOKEN` en plus si credentials temporaires).
- Les droits IAM ci-dessous.

### Permissions IAM nécessaires

Aucun rôle géré AWS ne correspond exactement — voici une politique minimale (à adapter
si tu restreins par ARN de ressource) :

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "ec2:DescribeVpcs",
        "ec2:CreateSecurityGroup",
        "ec2:AuthorizeSecurityGroupIngress",
        "ec2:ImportKeyPair",
        "ec2:RunInstances",
        "ec2:DescribeInstances",
        "ec2:CreateTags"
      ],
      "Resource": "*"
    },
    {
      "Effect": "Allow",
      "Action": "ssm:GetParameter",
      "Resource": "arn:aws:ssm:*::parameter/aws/service/debian/release/*"
    }
  ]
}
```

`ssm:GetParameter` sert uniquement à résoudre l'AMI Debian 13 (trixie) officielle via
le paramètre public `/aws/service/debian/release/13/latest/amd64`. Si cette permission
manque ou que le paramètre n'existe pas dans la région, le wizard bascule automatiquement
sur une saisie manuelle de l'AMI ID — ce n'est donc pas strictement bloquant.

## Ce que chaque wizard provisionne

| | VM Core | VM1 / Sensor |
|---|---|---|
| Instance | 1x EC2, type par défaut `t3.small`, AMI Debian 13 | idem |
| Security Group | SSH admin (port 22) restreint au CIDR admin ; ports syslog TLS + file-intake restreints au **CIDR de VM1 uniquement** | SSH admin (port custom, ex. 2222) restreint au CIDR admin ; ports Cowrie (22/23 émulés) ouverts à **0.0.0.0/0 volontairement** — c'est un honeypot |
| Clé SSH | Paire ed25519 générée et importée dans AWS, dédiée à cette installation | idem, clé différente |
| Metadata | IMDSv2 obligatoire (`HttpTokens: required`) | idem |

Aucun des deux Security Groups n'ouvre jamais Postgres/Grafana/l'ingestor — ces ports
ne sont même pas dans la liste des règles créées.

## Étape 1 — VM Core en mode AWS

```bash
cd mission-mirage/mirage-core-installer
pip install -r requirements.txt
python install.py
```

Répond `aws` à la première question, puis :
- **Région** (défaut `eu-west-3`), **type d'instance** (défaut `t3.small`), **nom** (tag `Name`).
- **CIDR admin SSH** — obligatoire, jamais `0.0.0.0/0` (le wizard refuse cette valeur et
  reboucle la question). Utilise ton IP publique en `/32`.
- **IP/CIDR de VM1** — si le Sensor n'est pas encore créé, indique son adressage prévu
  (tu pourras resserrer la règle après coup dans la console EC2 > Security Groups).
- **Ports externes** du tunnel syslog (6514 par défaut) et de `file-intake` (8443 par défaut).
- Credentials VirusTotal/Shodan (saisie masquée).

Le wizard : crée le Security Group, importe la clé SSH générée (`generated-keys/`), lance
l'instance, attend qu'elle soit `running` + SSH prêt, puis déploie la stack Docker dessus
via SSH (paramiko) — installe Docker automatiquement sur l'instance si absent.

**Vérifie dans la console AWS** après cette étape : l'instance EC2 tourne, le Security
Group n'a que les 2-3 règles attendues (jamais `0.0.0.0/0` sauf éventuellement pour le
CIDR de VM1 si tu as mis une plage large).

À la fin : `generated-credentials/<ip-publique>.txt` (secrets DB/Grafana) et
`vm1-bundle-<ip-publique>.tar.gz` (à transmettre pour l'étape 2).

## Étape 2 — VM1 / Sensor en mode AWS

Transmets le bundle à la machine/VM qui installera le Sensor, puis :

```bash
cd mission-mirage/mirage-vm1-installer
pip install -r requirements.txt
python install.py
```

- Chemin du `vm1-bundle-<hôte>.tar.gz` reçu à l'étape 1.
- `aws`, région, type d'instance, nom.
- **Port SSH d'administration réel** (défaut 2222 — volontairement différent du port
  SSH émulé par Cowrie, pour ne jamais confondre les deux) + son CIDR admin (même règle :
  jamais `0.0.0.0/0`).
- Ports Cowrie à exposer (22 SSH émulé par défaut, Telnet optionnel) — **ceux-là sont
  ouverts à Internet intentionnellement**, c'est le but du honeypot.

Même déroulé ensuite (SG, clé, instance, déploiement Docker via SSH).

## Vérification après déploiement

1. Dans la console EC2 : les deux instances `running`, tags `Name` corrects.
2. Security Groups : reliste les règles (`aws ec2 describe-security-groups
   --group-ids <sg-id>`) et confirme qu'aucune règle non prévue n'est ouverte à
   `0.0.0.0/0` côté Core.
3. Connexion SSH admin sur chaque instance avec la clé générée (`generated-keys/<nom>`),
   `docker compose ps` dans le dossier de déploiement distant pour confirmer que tous
   les conteneurs sont `Up`.
4. Test bout en bout : voir la section "Vérification" du [`README.md`](README.md) racine.

## Coûts et nettoyage

Un `t3.small` facture à l'heure tant qu'il tourne. Pense à détruire les ressources après
tes tests si tu ne comptes pas les garder :

```bash
aws ec2 terminate-instances --instance-ids <instance-id>
aws ec2 delete-security-group --group-id <sg-id>   # après terminaison de l'instance
aws ec2 delete-key-pair --key-name <nom-de-clé>
```

Rien de tout ça n'est automatisé par les wizards — il n'y a pas de commande "destroy" :
c'est un choix délibéré de la v1 (voir le plan de conception), à faire à la main ou via
la console.
