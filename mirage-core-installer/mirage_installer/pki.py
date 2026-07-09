"""Génération du PKI par installation (voir scripts/generate_pki.sh) et assemblage du bundle
à transmettre à l'opérateur qui installera VM1 (mirage-vm1-installer) : CA + certificat/clé
client uniquement — jamais la clé de la CA ni le certificat serveur.
"""
import shutil
import subprocess
import tarfile
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent.parent / "scripts"


def generate(pki_dir: Path, server_cn: str) -> None:
    subprocess.run(
        [str(SCRIPTS_DIR / "generate_pki.sh"), str(pki_dir), server_cn],
        check=True,
        capture_output=True,
    )


def build_vm1_bundle(
    pki_dir: Path,
    output_path: Path,
    stunnel_host: str,
    stunnel_port: str,
    file_intake_url: str,
) -> Path:
    staging = output_path.parent / f"{output_path.stem}-staging"
    if staging.exists():
        shutil.rmtree(staging)
    staging.mkdir(parents=True)

    shutil.copy2(pki_dir / "ca.crt", staging / "ca.crt")
    shutil.copy2(pki_dir / "client.crt", staging / "client.crt")
    shutil.copy2(pki_dir / "client.key", staging / "client.key")
    (staging / "vm1-config.env").write_text(
        f"STUNNEL_SERVER_HOST={stunnel_host}\n"
        f"STUNNEL_SERVER_PORT={stunnel_port}\n"
        f"FILE_INTAKE_URL={file_intake_url}\n"
    )

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(output_path, "w:gz") as tar:
        tar.add(staging, arcname=".")

    shutil.rmtree(staging)
    return output_path
