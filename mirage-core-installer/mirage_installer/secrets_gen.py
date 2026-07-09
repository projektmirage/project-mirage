"""Génération de secrets (mots de passe, paires de clés SSH) pour une installation."""
import os
import secrets
import stat
import subprocess
from pathlib import Path


def generate_password(length: int = 32) -> str:
    return secrets.token_urlsafe(length)


def write_private(path: Path, content: str) -> None:
    """Écrit un fichier avec permissions 600 (créé avant d'y mettre le contenu sensible)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w") as f:
            f.write(content)
    finally:
        os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)


def generate_ssh_keypair(dest_dir: Path, comment: str) -> tuple[Path, Path]:
    """Génère une paire ed25519 dédiée à cette installation (jamais de clé réutilisée
    entre VMs — c'est la faille CRITIQUE-3 identifiée dans l'audit Mission Mirage Core).
    Retourne (chemin_clé_privée, chemin_clé_publique).
    """
    dest_dir.mkdir(parents=True, exist_ok=True)
    priv_path = dest_dir / f"{comment}.key"
    pub_path = dest_dir / f"{comment}.key.pub"
    if priv_path.exists():
        priv_path.unlink()
    if pub_path.exists():
        pub_path.unlink()

    subprocess.run(
        [
            "ssh-keygen", "-t", "ed25519", "-N", "", "-C", comment,
            "-f", str(priv_path),
        ],
        check=True,
        capture_output=True,
    )
    os.chmod(priv_path, 0o600)
    return priv_path, pub_path


def write_credentials_summary(path: Path, values: dict) -> None:
    """Écrit un résumé des secrets générés pour archivage hors-ligne par le client.
    Ce fichier ne doit jamais être transmis à la cible déployée.
    """
    lines = ["# Mission Mirage Core — Secrets générés à l'installation", "# À archiver hors-ligne, ne pas committer, ne pas partager.", ""]
    for key, value in values.items():
        lines.append(f"{key}={value}")
    write_private(path, "\n".join(lines) + "\n")
