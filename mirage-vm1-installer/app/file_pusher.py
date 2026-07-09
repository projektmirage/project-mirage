"""Surveille le dossier des fichiers téléchargés par les attaquants sur Cowrie et les pousse
vers file-intake (VM2) en mTLS. Même bibliothèque et même pattern que
mirage-core-installer/app/vt-scanner/vt_scanner.py (watchdog + scan des fichiers existants au
démarrage), volontairement gardé cohérent avec le code déjà en place.
"""
import logging
import os
import time
from pathlib import Path

import requests
from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("file-pusher")

DOWNLOADS_DIR = Path(os.getenv("DOWNLOADS_PATH", "/data/downloads"))
FILE_INTAKE_URL = os.environ["FILE_INTAKE_URL"]
CLIENT_CERT = os.getenv("CLIENT_CERT", "/pki/client.crt")
CLIENT_KEY = os.getenv("CLIENT_KEY", "/pki/client.key")
CA_FILE = os.getenv("CA_FILE", "/pki/ca.crt")

SKIP_FILES = {".gitignore"}


def push_file(path: Path) -> None:
    if path.name in SKIP_FILES:
        return
    try:
        with path.open("rb") as f:
            resp = requests.post(
                FILE_INTAKE_URL,
                files={"file": (path.name, f)},
                cert=(CLIENT_CERT, CLIENT_KEY),
                verify=CA_FILE,
                timeout=30,
            )
        resp.raise_for_status()
        logger.info("Poussé vers file-intake : %s -> %s", path.name, resp.json())
    except FileNotFoundError:
        logger.warning("Fichier disparu avant l'envoi (déjà supprimé/déplacé) : %s", path)
    except requests.RequestException as exc:
        logger.error("Échec de l'envoi de %s : %s", path, exc)


class DownloadHandler(FileSystemEventHandler):
    def on_created(self, event):
        if not event.is_directory:
            # Laisse le temps au fichier d'être entièrement écrit par Cowrie.
            time.sleep(2)
            try:
                push_file(Path(event.src_path))
            except Exception:
                logger.exception("Erreur inattendue en traitant %s", event.src_path)


def scan_existing() -> None:
    for name in os.listdir(DOWNLOADS_DIR):
        path = DOWNLOADS_DIR / name
        if path.is_file():
            push_file(path)


if __name__ == "__main__":
    logger.info("Démarrage du file-pusher — surveillance de %s", DOWNLOADS_DIR)
    scan_existing()
    handler = DownloadHandler()
    observer = Observer()
    observer.schedule(handler, str(DOWNLOADS_DIR), recursive=False)
    observer.start()
    try:
        while True:
            time.sleep(10)
    except KeyboardInterrupt:
        observer.stop()
    observer.join()
