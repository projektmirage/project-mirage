"""Déploiement du bundle rendu : en local via subprocess, ou sur un hôte distant via
SSH/SFTP (paramiko) — création de l'utilisateur système dédié, installation de Docker
si absent, transfert du bundle, puis `docker compose up -d --build`.
"""
import shlex
import subprocess
import tarfile
import tempfile
from pathlib import Path

from .ssh_target import DeployTarget

REMOTE_BOOTSTRAP = """
set -euo pipefail
if ! command -v docker >/dev/null 2>&1; then
    echo "[mirage-installer] Installation de Docker..."
    curl -fsSL https://get.docker.com | sh
fi
if ! id mirage >/dev/null 2>&1; then
    echo "[mirage-installer] Création de l'utilisateur système dédié 'mirage'..."
    useradd --system --shell /usr/sbin/nologin --create-home mirage
    usermod -aG docker mirage
fi
mkdir -p {remote_dir}
tar -xzf /tmp/mirage-sensor-bundle.tar.gz -C {remote_dir}
chown -R mirage:mirage {remote_dir}
cd {remote_dir}
docker compose up -d --build
"""


def _run_local(bundle_dir: Path) -> None:
    subprocess.run(["docker", "compose", "up", "-d", "--build"], cwd=bundle_dir, check=True)


def _tar_bundle(bundle_dir: Path) -> Path:
    tmp = Path(tempfile.mkstemp(suffix=".tar.gz")[1])
    with tarfile.open(tmp, "w:gz") as tar:
        tar.add(bundle_dir, arcname=".")
    return tmp


def _run_remote(target: DeployTarget, bundle_dir: Path) -> None:
    import paramiko

    archive = _tar_bundle(bundle_dir)

    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    client.connect(
        hostname=target.ssh_host,
        port=target.ssh_port,
        username=target.ssh_user,
        key_filename=str(target.ssh_key_path),
    )

    try:
        sftp = client.open_sftp()
        sftp.put(str(archive), "/tmp/mirage-sensor-bundle.tar.gz")
        sftp.close()

        cmd = REMOTE_BOOTSTRAP.format(remote_dir=shlex.quote(target.remote_dir))
        stdin, stdout, stderr = client.exec_command(f"sudo bash -c {shlex.quote(cmd)}")
        exit_status = stdout.channel.recv_exit_status()
        out = stdout.read().decode()
        err = stderr.read().decode()
        print(out)
        if exit_status != 0:
            raise RuntimeError(f"Échec du déploiement distant (code {exit_status}) :\n{err}")
    finally:
        client.close()
        archive.unlink(missing_ok=True)


def deploy(target: DeployTarget, bundle_dir: Path) -> None:
    if target.is_local:
        _run_local(bundle_dir)
    else:
        _run_remote(target, bundle_dir)
