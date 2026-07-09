"""Rendu des templates Jinja2 en un bundle de déploiement autonome pour VM1/Sensor."""
import shutil
from pathlib import Path

from jinja2 import Environment, FileSystemLoader

PACKAGE_ROOT = Path(__file__).resolve().parent.parent
TEMPLATES_DIR = PACKAGE_ROOT / "templates"
APP_DIR = PACKAGE_ROOT / "app"


def render_bundle(context: dict, output_dir: Path) -> Path:
    if output_dir.exists():
        shutil.rmtree(output_dir)
    output_dir.mkdir(parents=True)

    env = Environment(loader=FileSystemLoader(str(TEMPLATES_DIR)), keep_trailing_newline=True)

    (output_dir / "docker-compose.yml").write_text(
        env.get_template("docker-compose.yml.j2").render(**context)
    )
    (output_dir / "cowrie.cfg").write_text(
        env.get_template("cowrie.cfg.j2").render(**context)
    )
    (output_dir / "stunnel-client.conf").write_text(
        env.get_template("stunnel-client.conf.j2").render(**context)
    )

    for dockerfile in ("Dockerfile.stunnel-client", "Dockerfile.log-shipper", "Dockerfile.file-pusher"):
        shutil.copy2(TEMPLATES_DIR / dockerfile, output_dir / dockerfile)

    shutil.copytree(
        APP_DIR, output_dir / "app",
        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
    )

    # Peuplé après coup par wizard.py (ca.crt, client.crt, client.key) depuis le vm1-bundle.tar.gz.
    (output_dir / "pki").mkdir()

    return output_dir
