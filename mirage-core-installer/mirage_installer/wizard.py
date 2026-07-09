"""Wizard interactif : environnement, adressage IP, credentials, clés API,
puis rendu du bundle et déploiement. Pensé pour un public non habitué à l'installation
manuelle d'infrastructure — chaque question a une valeur par défaut sûre quand c'est
possible, jamais de 0.0.0.0/1.0.0.0/0 par défaut.

Le flux syslog VM1 -> VM2 est chiffré/authentifié par mTLS (stunnel-server + PKI générés ici) —
voir templates/docker-compose.yml.j2 et Phase 2 du plan. Ce wizard génère le PKI et produit
en fin d'installation un `vm1-bundle.tar.gz` à transmettre à l'opérateur qui installera VM1
(mirage-vm1-installer), qui le consomme comme entrée.
"""
import getpass
from pathlib import Path

from . import aws_provision, pki, remote_deploy, render, secrets_gen, ssh_target

PACKAGE_ROOT = Path(__file__).resolve().parent.parent
BUILD_DIR = PACKAGE_ROOT / "build"
KEYS_DIR = PACKAGE_ROOT / "generated-keys"
CREDENTIALS_DIR = PACKAGE_ROOT / "generated-credentials"
PKI_DIR = PACKAGE_ROOT / "generated-pki"


def ask(prompt: str, default: str | None = None) -> str:
    suffix = f" [{default}]" if default else ""
    value = input(f"{prompt}{suffix} : ").strip()
    return value or (default or "")


def ask_secret(prompt: str) -> str:
    while True:
        value = getpass.getpass(f"{prompt} : ").strip()
        if value:
            return value
        print("  → valeur requise, merci de réessayer.")


def run() -> None:
    print("=== Mission Mirage — Installation VM Core ===\n")

    environment = ask("Environnement cible : 'aws' ou 'local'", "local").lower()
    while environment not in ("aws", "local"):
        environment = ask("Merci de répondre 'aws' ou 'local'", "local").lower()

    vm1_source = ask(
        "Adresse IP (ou CIDR) de la VM1 / sensor autorisée à joindre le tunnel TLS syslog",
    )
    while not vm1_source:
        vm1_source = ask("Cette valeur est obligatoire — IP ou CIDR de VM1")

    syslog_external_port = ask("Port TLS syslog exposé côté VM1 (stunnel-server)", "6514")
    file_intake_external_port = ask("Port TLS exposé pour la remontée des fichiers (file-intake)", "8443")

    if environment == "aws":
        target = _provision_aws(vm1_source, [int(syslog_external_port), int(file_intake_external_port)])
    else:
        target = _provision_local()

    vm1_reachable_endpoint = ask(
        "Adresse (IP/hostname) par laquelle VM1 pourra joindre cette VM Core",
        target.ssh_host or target.listen_bind_ip,
    )

    context = _collect_credentials(vm1_source, syslog_external_port, file_intake_external_port, target)

    host_label = (target.ssh_host or "localhost").replace("/", "_")
    bundle_dir = BUILD_DIR / host_label
    render.render_bundle(context, bundle_dir)
    print(f"\nBundle généré dans : {bundle_dir}")

    print("Génération du PKI (CA + certificat serveur + certificat client)...")
    pki_dir = PKI_DIR / host_label
    pki.generate(pki_dir, vm1_reachable_endpoint)
    for name in ("ca.crt", "server.crt", "server.key"):
        (bundle_dir / "pki" / name).write_bytes((pki_dir / name).read_bytes())

    print("Déploiement en cours...")
    remote_deploy.deploy(target, bundle_dir)

    vm1_bundle_path = PACKAGE_ROOT / f"vm1-bundle-{host_label}.tar.gz"
    pki.build_vm1_bundle(
        pki_dir,
        vm1_bundle_path,
        stunnel_host=vm1_reachable_endpoint,
        stunnel_port=syslog_external_port,
        file_intake_url=f"https://{vm1_reachable_endpoint}:{file_intake_external_port}/upload",
    )
    print(f"Bundle pour l'installation de VM1 : {vm1_bundle_path}")
    print("→ À copier vers la machine où sera lancé mirage-vm1-installer (le wizard VM1 le consomme directement).")

    _print_summary(target, context, vm1_bundle_path)


def _provision_local():
    print("\n-- Mode local --")
    ips = ssh_target.local_private_ips()
    if ips:
        print(f"IP locales détectées : {', '.join(ips)}")
    mode = ask("Déployer sur 'cette' machine ou un hôte 'distant' déjà accessible en SSH", "cette").lower()

    if mode.startswith("cette"):
        listen_bind_ip = ask("IP privée sur laquelle publier le tunnel TLS syslog", ips[0] if ips else "127.0.0.1")
        return ssh_target.build_local_target(listen_bind_ip)

    ssh_host = ask("IP/hostname de l'hôte distant")
    ssh_user = ask("Utilisateur SSH", "admin")
    ssh_key = Path(ask("Chemin de la clé privée SSH pour cet hôte"))
    listen_bind_ip = ask("IP privée sur laquelle publier le tunnel TLS syslog (côté hôte distant)")
    return ssh_target.build_remote_target(ssh_host, ssh_user, ssh_key, listen_bind_ip)


def _provision_aws(vm1_source: str, vm1_ports: list[int]):
    print("\n-- Mode AWS --")
    region = ask("Région AWS", "eu-west-3")
    instance_type = ask("Type d'instance EC2", "t3.small")
    instance_name = ask("Nom de l'instance (tag Name)", "mirage-core")

    admin_cidr = ask(
        "CIDR autorisé pour l'accès SSH admin (ex: VOTRE_IP/32 — jamais 0.0.0.0/0)"
    )
    while not admin_cidr or admin_cidr.strip() == "0.0.0.0/0":
        admin_cidr = ask("CIDR SSH admin requis, /32 recommandé (pas 0.0.0.0/0)")

    ami_id = aws_provision.resolve_debian_ami(region)
    if not ami_id:
        ami_id = ask("AMI Debian introuvable via SSM pour cette région — indiquez un AMI ID manuellement")

    key_name = f"mirage-core-{instance_name}"
    priv_key, pub_key = secrets_gen.generate_ssh_keypair(KEYS_DIR, key_name)
    print(f"Nouvelle paire de clés SSH dédiée générée : {priv_key}")
    print("→ Conservez cette clé privée hors-ligne, elle ne sera plus jamais affichée.")

    vpc_id = default_vpc_id_or_ask(region)
    sg_id = aws_provision.create_security_group(
        region, vpc_id, f"{instance_name}-sg", admin_cidr, vm1_source, vm1_ports
    )
    aws_provision.import_key_pair(region, key_name, pub_key)

    print("Lancement de l'instance EC2 (peut prendre 1-2 minutes)...")
    result = aws_provision.provision_instance(
        region, instance_type, ami_id, key_name, sg_id, instance_name
    )
    print(f"Instance créée : {result.instance_id} (privée: {result.private_ip}, publique: {result.public_ip})")

    return aws_provision.to_deploy_target(result, priv_key)


def default_vpc_id_or_ask(region: str) -> str:
    try:
        return aws_provision.default_vpc_id(region)
    except RuntimeError as exc:
        print(str(exc))
        return ask("VPC ID à utiliser")


def _collect_credentials(vm1_source, syslog_external_port, file_intake_external_port, target) -> dict:
    print("\n-- Credentials --")
    print("Les mots de passe de base de données sont générés automatiquement (jamais saisis à la main).")

    vt_api_key = ask_secret("Clé API VirusTotal")
    shodan_api_key = ask_secret("Clé API Shodan")

    context = {
        "listen_bind_ip": target.listen_bind_ip,
        "syslog_external_port": syslog_external_port,
        "file_intake_external_port": file_intake_external_port,
        "allowed_syslog_source": vm1_source,
        "db_name": "honeypot_db",
        "osint_cache_ttl": 3600,
        "postgres_bind_ip": "127.0.0.1",
        "grafana_bind_ip": "127.0.0.1",
        "postgres_password": secrets_gen.generate_password(),
        "mirage_ingestor_password": secrets_gen.generate_password(),
        "grafana_ro_password": secrets_gen.generate_password(),
        "grafana_admin_password": secrets_gen.generate_password(),
        "vt_api_key": vt_api_key,
        "shodan_api_key": shodan_api_key,
    }

    creds_path = CREDENTIALS_DIR / f"{(target.ssh_host or 'localhost').replace('/', '_')}.txt"
    secrets_gen.write_credentials_summary(
        creds_path,
        {
            "POSTGRES_PASSWORD": context["postgres_password"],
            "MIRAGE_INGESTOR_PASSWORD": context["mirage_ingestor_password"],
            "GRAFANA_RO_PASSWORD": context["grafana_ro_password"],
            "GRAFANA_ADMIN_PASSWORD": context["grafana_admin_password"],
        },
    )
    print(f"Résumé des secrets générés écrit dans : {creds_path} (permissions 600)")

    return context


def _print_summary(target, context, vm1_bundle_path) -> None:
    print("\n=== Installation terminée ===")
    print(
        f"Tunnel TLS syslog (stunnel-server) : {target.listen_bind_ip}:{context['syslog_external_port']}\n"
        f"Remontée fichiers (file-intake)    : {target.listen_bind_ip}:{context['file_intake_external_port']}"
    )
    if target.ssh_host:
        print(
            "Accès Grafana (jamais exposé publiquement) via tunnel SSH :\n"
            f"  ssh -L 3000:127.0.0.1:3000 -i <clé> {target.ssh_user}@{target.ssh_host}\n"
            "  puis http://127.0.0.1:3000"
        )
    else:
        print("Accès Grafana : http://127.0.0.1:3000")
    print(
        f"\nÉtape suivante : lancer mirage-vm1-installer sur/pour la VM1, avec le bundle "
        f"{vm1_bundle_path} (CA + certificat client + adresse de connexion) en entrée."
    )
