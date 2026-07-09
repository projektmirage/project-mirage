"""Wizard interactif pour VM1/Sensor (Cowrie). Consomme le bundle produit par le wizard
VM Core (vm1-bundle.tar.gz : CA + certificat/clé client + adresse de connexion), demande
l'environnement cible et les ports Cowrie à exposer, puis rend et déploie la stack.

Modèle de sécurité assumé : les ports Cowrie sont volontairement exposés à tout Internet
(c'est un honeypot) ; seul l'accès SSH d'administration réel est restreint à un CIDR admin.
"""
from pathlib import Path

from . import aws_provision, remote_deploy, render, secrets_gen, ssh_target, vm1_bundle

PACKAGE_ROOT = Path(__file__).resolve().parent.parent
BUILD_DIR = PACKAGE_ROOT / "build"
KEYS_DIR = PACKAGE_ROOT / "generated-keys"
BUNDLE_EXTRACT_DIR = PACKAGE_ROOT / "vm1-bundle-extracted"


def ask(prompt: str, default: str | None = None) -> str:
    suffix = f" [{default}]" if default else ""
    value = input(f"{prompt}{suffix} : ").strip()
    return value or (default or "")


def ask_yes_no(prompt: str, default: bool) -> bool:
    default_str = "oui" if default else "non"
    value = ask(f"{prompt} (oui/non)", default_str).lower()
    return value.startswith("o")


def run() -> None:
    print("=== Mission Mirage — Installation VM1 / Sensor (Cowrie) ===\n")

    bundle_path = Path(ask("Chemin du vm1-bundle.tar.gz produit par l'installation VM Core"))
    while not bundle_path.exists():
        bundle_path = Path(ask("Fichier introuvable — chemin du vm1-bundle.tar.gz"))
    bundle = vm1_bundle.extract(bundle_path, BUNDLE_EXTRACT_DIR)
    print(f"Bundle VM Core chargé : stunnel-server {bundle['stunnel_server_host']}:{bundle['stunnel_server_port']}")

    environment = ask("Environnement cible : 'aws' ou 'local'", "local").lower()
    while environment not in ("aws", "local"):
        environment = ask("Merci de répondre 'aws' ou 'local'", "local").lower()

    ssh_external_port = ask("Port exposé pour le SSH émulé par Cowrie (l'appât)", "22")
    telnet_enabled = ask_yes_no("Exposer aussi un Telnet émulé par Cowrie", False)
    telnet_external_port = ask("Port exposé pour le Telnet émulé", "23") if telnet_enabled else None

    if environment == "aws":
        target = _provision_aws(ssh_external_port, telnet_external_port)
    else:
        target = _provision_local()

    context = {
        "ssh_external_port": ssh_external_port,
        "telnet_enabled": telnet_enabled,
        "telnet_external_port": telnet_external_port,
        "stunnel_server_host": bundle["stunnel_server_host"],
        "stunnel_server_port": bundle["stunnel_server_port"],
        "file_intake_url": bundle["file_intake_url"],
    }

    host_label = (target.ssh_host or "localhost").replace("/", "_")
    bundle_dir = BUILD_DIR / host_label
    render.render_bundle(context, bundle_dir)
    print(f"\nBundle généré dans : {bundle_dir}")

    _copy_pki(bundle, bundle_dir)

    print("Déploiement en cours...")
    remote_deploy.deploy(target, bundle_dir)

    _print_summary(target, context)


def _copy_pki(bundle: dict, bundle_dir: Path) -> None:
    (bundle_dir / "pki" / "ca.crt").write_bytes(bundle["ca_crt"].read_bytes())
    (bundle_dir / "pki" / "client.crt").write_bytes(bundle["client_crt"].read_bytes())
    (bundle_dir / "pki" / "client.key").write_bytes(bundle["client_key"].read_bytes())


def _provision_local():
    print("\n-- Mode local --")
    ips = ssh_target.local_private_ips()
    if ips:
        print(f"IP locales détectées : {', '.join(ips)}")
    mode = ask("Déployer sur 'cette' machine ou un hôte 'distant' déjà accessible en SSH", "cette").lower()

    if mode.startswith("cette"):
        listen_bind_ip = ask("IP sur laquelle publier les ports Cowrie", ips[0] if ips else "127.0.0.1")
        return ssh_target.build_local_target(listen_bind_ip)

    ssh_host = ask("IP/hostname de l'hôte distant")
    ssh_user = ask("Utilisateur SSH", "admin")
    ssh_key = Path(ask("Chemin de la clé privée SSH pour cet hôte"))
    listen_bind_ip = ask("IP sur laquelle publier les ports Cowrie (côté hôte distant)", ssh_host)
    return ssh_target.build_remote_target(ssh_host, ssh_user, ssh_key, listen_bind_ip)


def _provision_aws(ssh_external_port: str, telnet_external_port: str | None):
    print("\n-- Mode AWS --")
    region = ask("Région AWS", "eu-west-3")
    instance_type = ask("Type d'instance EC2", "t3.small")
    instance_name = ask("Nom de l'instance (tag Name)", "mirage-sensor")

    admin_ssh_port = ask(
        "Port du VRAI SSH d'administration (différent du SSH émulé par Cowrie)", "2222"
    )
    admin_cidr = ask("CIDR autorisé pour cet accès SSH admin (ex: VOTRE_IP/32 — jamais 0.0.0.0/0)")
    while not admin_cidr or admin_cidr.strip() == "0.0.0.0/0":
        admin_cidr = ask("CIDR SSH admin requis, /32 recommandé (pas 0.0.0.0/0)")

    ami_id = aws_provision.resolve_debian_ami(region)
    if not ami_id:
        ami_id = ask("AMI Debian introuvable via SSM pour cette région — indiquez un AMI ID manuellement")

    key_name = f"mirage-sensor-{instance_name}"
    priv_key, pub_key = secrets_gen.generate_ssh_keypair(KEYS_DIR, key_name)
    print(f"Nouvelle paire de clés SSH admin dédiée générée : {priv_key}")
    print("→ Conservez cette clé privée hors-ligne, elle ne sera plus jamais affichée.")

    vpc_id = default_vpc_id_or_ask(region)
    honeypot_ports = [int(ssh_external_port)]
    if telnet_external_port:
        honeypot_ports.append(int(telnet_external_port))

    sg_id = aws_provision.create_security_group(
        region, vpc_id, f"{instance_name}-sg", int(admin_ssh_port), admin_cidr, honeypot_ports
    )
    aws_provision.import_key_pair(region, key_name, pub_key)

    print("Lancement de l'instance EC2 (peut prendre 1-2 minutes)...")
    result = aws_provision.provision_instance(region, instance_type, ami_id, key_name, sg_id, instance_name)
    print(f"Instance créée : {result.instance_id} (privée: {result.private_ip}, publique: {result.public_ip})")

    return aws_provision.to_deploy_target(result, priv_key)


def default_vpc_id_or_ask(region: str) -> str:
    try:
        return aws_provision.default_vpc_id(region)
    except RuntimeError as exc:
        print(str(exc))
        return ask("VPC ID à utiliser")


def _print_summary(target, context) -> None:
    print("\n=== Installation terminée ===")
    print(f"Cowrie SSH (appât) : {target.listen_bind_ip}:{context['ssh_external_port']}")
    if context["telnet_enabled"]:
        print(f"Cowrie Telnet (appât) : {target.listen_bind_ip}:{context['telnet_external_port']}")
    print(
        f"Flux logs/fichiers chiffré vers VM Core : {context['stunnel_server_host']}:"
        f"{context['stunnel_server_port']} (syslog) + {context['file_intake_url']} (fichiers)"
    )
    print(
        "\nRappel : le conteneur cowrie n'a aucun accès réseau sortant (réseau Docker "
        "'internal'). Les logs/fichiers sont relayés par des conteneurs voisins qui lisent les "
        "mêmes volumes, jamais par un appel réseau initié depuis cowrie lui-même."
    )
