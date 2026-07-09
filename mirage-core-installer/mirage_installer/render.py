"""Rendu des templates Jinja2 en un bundle de déploiement autonome."""
import shutil
from pathlib import Path

from jinja2 import Environment, FileSystemLoader

PACKAGE_ROOT = Path(__file__).resolve().parent.parent
TEMPLATES_DIR = PACKAGE_ROOT / "templates"
APP_DIR = PACKAGE_ROOT / "app"


def render_bundle(context: dict, output_dir: Path) -> Path:
    """Rend docker-compose.yml, .env et le SQL d'init dans output_dir, copie les
    Dockerfiles et le code applicatif tels quels. Retourne le chemin du bundle prêt
    à être transféré/exécuté (self-contained : plus aucune dépendance sur le repo source).
    """
    if output_dir.exists():
        shutil.rmtree(output_dir)
    output_dir.mkdir(parents=True)

    env = Environment(loader=FileSystemLoader(str(TEMPLATES_DIR)), keep_trailing_newline=True)

    (output_dir / "docker-compose.yml").write_text(
        env.get_template("docker-compose.yml.j2").render(**context)
    )

    env_path = output_dir / ".env"
    env_path.write_text(env.get_template("stack.env.j2").render(**context))
    env_path.chmod(0o600)

    postgres_init_dir = output_dir / "postgres-init"
    postgres_init_dir.mkdir()
    (postgres_init_dir / "01-roles.sql").write_text(
        env.get_template("postgres-init/01-roles.sql.j2").render(**context)
    )

    for dockerfile in ("Dockerfile.ingestor", "Dockerfile.vt-scanner", "Dockerfile.stunnel-server", "Dockerfile.file-intake"):
        shutil.copy2(TEMPLATES_DIR / dockerfile, output_dir / dockerfile)

    (output_dir / "stunnel-server.conf").write_text(
        env.get_template("stunnel-server.conf.j2").render(**context)
    )

    shutil.copytree(
        APP_DIR, output_dir / "app",
        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
    )

    # Le dossier pki/ est peuplé après coup par wizard.py (ca.crt, server.crt, server.key),
    # une fois le PKI généré — il doit exister avant le `docker compose up --build`.
    (output_dir / "pki").mkdir()

    (output_dir / "downloads").mkdir()

    return output_dir
