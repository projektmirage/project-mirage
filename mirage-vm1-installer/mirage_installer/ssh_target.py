"""Sélection de la cible de déploiement en mode 'local' (cette machine ou un hôte
distant déjà existant, accessible par SSH). Le mode 'aws' passe par aws_provision.py
et construit directement un objet DeployTarget équivalent après provisioning.
"""
import socket
from dataclasses import dataclass
from pathlib import Path
from typing import Optional


@dataclass
class DeployTarget:
    is_local: bool
    listen_bind_ip: str          # IP publique/privée sur laquelle publier les ports Cowrie
    ssh_host: Optional[str] = None
    ssh_user: Optional[str] = None
    ssh_key_path: Optional[Path] = None
    ssh_port: int = 22
    remote_dir: str = "/opt/mirage-sensor"


def local_private_ips() -> list[str]:
    """Best-effort : liste les IP locales non-loopback pour aider l'utilisateur à choisir."""
    ips: set[str] = set()
    try:
        hostname = socket.gethostname()
        for info in socket.getaddrinfo(hostname, None):
            ip = info[4][0]
            if not ip.startswith("127.") and ":" not in ip:
                ips.add(ip)
    except socket.gaierror:
        pass
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("10.255.255.255", 1))
            ips.add(s.getsockname()[0])
    except OSError:
        pass
    return sorted(ips)


def build_local_target(listen_bind_ip: str) -> DeployTarget:
    return DeployTarget(is_local=True, listen_bind_ip=listen_bind_ip)


def build_remote_target(
    ssh_host: str, ssh_user: str, ssh_key_path: Path, listen_bind_ip: str, ssh_port: int = 22
) -> DeployTarget:
    return DeployTarget(
        is_local=False,
        listen_bind_ip=listen_bind_ip,
        ssh_host=ssh_host,
        ssh_user=ssh_user,
        ssh_key_path=ssh_key_path,
        ssh_port=ssh_port,
    )
