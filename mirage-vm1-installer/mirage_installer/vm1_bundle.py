"""Consomme le bundle produit en fin d'installation de mirage-core-installer
(vm1-bundle.tar.gz) : CA + certificat/clé client mTLS, et paramètres de connexion vers
stunnel-server / file-intake sur VM2. Jamais la clé de la CA ni le certificat serveur."""
import tarfile
from pathlib import Path


def extract(bundle_path: Path, dest_dir: Path) -> dict:
    dest_dir.mkdir(parents=True, exist_ok=True)
    with tarfile.open(bundle_path, "r:gz") as tar:
        tar.extractall(dest_dir)

    config: dict[str, str] = {}
    for line in (dest_dir / "vm1-config.env").read_text().splitlines():
        if "=" in line:
            key, _, value = line.partition("=")
            config[key.strip()] = value.strip()

    return {
        "ca_crt": dest_dir / "ca.crt",
        "client_crt": dest_dir / "client.crt",
        "client_key": dest_dir / "client.key",
        "stunnel_server_host": config["STUNNEL_SERVER_HOST"],
        "stunnel_server_port": config["STUNNEL_SERVER_PORT"],
        "file_intake_url": config["FILE_INTAKE_URL"],
    }
