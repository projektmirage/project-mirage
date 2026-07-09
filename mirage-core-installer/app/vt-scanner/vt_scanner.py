import os
import time
import hashlib
import logging
import requests
import psycopg2
from datetime import datetime, timezone
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
from dotenv import load_dotenv

# Config logging (stdout uniquement — la rotation est gérée par le driver de logs du conteneur)
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[logging.StreamHandler()]
)
logger = logging.getLogger("vt-scanner")

# Variables d'environnement injectées par docker-compose (env_file)
load_dotenv()

VT_API_KEY    = os.environ["VT_API_KEY"]
DOWNLOADS_DIR = os.getenv("DOWNLOADS_PATH", "/data/downloads")
DB_CONFIG = {
    "host":     os.environ["DB_HOST"],
    "port":     int(os.environ["DB_PORT"]),
    "dbname":   os.environ["DB_NAME"],
    "user":     os.environ["DB_USER"],
    "password": os.environ["DB_PASSWORD"],
}

SKIP_FILES = {".gitignore"}
MAX_FILE_SIZE = 32 * 1024 * 1024  # 32 Mo — limite de l'API VirusTotal (plan gratuit)

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS vt_results (
    id              BIGSERIAL PRIMARY KEY,
    scanned_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    file_hash       TEXT        NOT NULL UNIQUE,
    file_size       BIGINT,
    vt_link         TEXT,
    malicious       INTEGER     DEFAULT 0,
    suspicious      INTEGER     DEFAULT 0,
    undetected      INTEGER     DEFAULT 0,
    harmless        INTEGER     DEFAULT 0,
    total_engines   INTEGER     DEFAULT 0,
    verdict         TEXT,
    vt_raw          JSONB
);
CREATE INDEX IF NOT EXISTS idx_vt_hash    ON vt_results (file_hash);
CREATE INDEX IF NOT EXISTS idx_vt_verdict ON vt_results (verdict);
"""

def get_db():
    conn = psycopg2.connect(**DB_CONFIG)
    conn.autocommit = True
    return conn

def init_schema(conn):
    try:
        with conn.cursor() as cur:
            cur.execute(SCHEMA_SQL)
        logger.info("Schéma vt_results vérifié.")
    except psycopg2.errors.InsufficientPrivilege:
        logger.warning(
            "Droits insuffisants pour vérifier/créer le schéma (table déjà existante "
            "et non détenue par ce rôle) — poursuite sans réinitialisation du schéma."
        )

def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()

def already_scanned(conn, file_hash):
    with conn.cursor() as cur:
        cur.execute("SELECT id FROM vt_results WHERE file_hash = %s", (file_hash,))
        return cur.fetchone() is not None

def submit_to_vt(path):
    """Soumet le fichier à VirusTotal et retourne le rapport."""
    headers = {"x-apikey": VT_API_KEY}

    # 1. Upload du fichier
    with open(path, "rb") as f:
        resp = requests.post(
            "https://www.virustotal.com/api/v3/files",
            headers=headers,
            files={"file": f},
            timeout=30
        )
    resp.raise_for_status()
    analysis_id = resp.json()["data"]["id"]
    logger.info("Fichier soumis — analysis_id: %s", analysis_id)

    # 2. Attendre le résultat (max 60s)
    for attempt in range(12):
        time.sleep(5)
        r = requests.get(
            f"https://www.virustotal.com/api/v3/analyses/{analysis_id}",
            headers=headers,
            timeout=15
        )
        r.raise_for_status()
        data = r.json()
        status = data["data"]["attributes"]["status"]
        if status == "completed":
            return data["data"]["attributes"]
        logger.info("Analyse en cours... (%d/12)", attempt + 1)

    logger.warning("Timeout analyse VirusTotal pour %s", path)
    return None

def save_result(conn, file_hash, file_size, attrs):
    stats = attrs.get("stats", {})
    malicious   = stats.get("malicious", 0)
    suspicious  = stats.get("suspicious", 0)
    undetected  = stats.get("undetected", 0)
    harmless    = stats.get("harmless", 0)
    total       = sum(stats.values())

    if malicious > 0:
        verdict = "MALICIOUS"
    elif suspicious > 0:
        verdict = "SUSPICIOUS"
    else:
        verdict = "CLEAN"

    vt_link = f"https://www.virustotal.com/gui/file/{file_hash}"

    with conn.cursor() as cur:
        cur.execute("""
            INSERT INTO vt_results
                (file_hash, file_size, vt_link, malicious, suspicious,
                 undetected, harmless, total_engines, verdict, vt_raw)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            ON CONFLICT (file_hash) DO NOTHING
        """, (
            file_hash, file_size, vt_link,
            malicious, suspicious, undetected, harmless, total,
            verdict, psycopg2.extras.Json(attrs)
        ))

    logger.info("Résultat sauvegardé — hash: %s | verdict: %s | malicious: %d/%d",
                file_hash, verdict, malicious, total)

def scan_file(conn, path):
    filename = os.path.basename(path)
    if filename in SKIP_FILES or filename.startswith("."):
        return

    logger.info("Nouveau fichier détecté : %s", path)

    # Attendre que le fichier soit complètement écrit
    time.sleep(2)

    try:
        file_size = os.path.getsize(path)
    except Exception as e:
        logger.error("Erreur lecture fichier %s : %s", path, e)
        return

    if file_size == 0:
        logger.warning("Fichier vide, ignoré : %s", path)
        return

    if file_size > MAX_FILE_SIZE:
        logger.warning("Fichier trop volumineux (%d bytes > %d), ignoré : %s",
                       file_size, MAX_FILE_SIZE, path)
        return

    try:
        file_hash = sha256_file(path)
    except Exception as e:
        logger.error("Erreur lecture fichier %s : %s", path, e)
        return

    if already_scanned(conn, file_hash):
        logger.info("Déjà scanné : %s", file_hash)
        return

    logger.info("Soumission à VirusTotal — hash: %s | taille: %d bytes", file_hash, file_size)

    try:
        attrs = submit_to_vt(path)
        if attrs:
            save_result(conn, file_hash, file_size, attrs)
    except requests.HTTPError as e:
        logger.error("Erreur API VirusTotal : %s", e)
    except Exception as e:
        logger.error("Erreur inattendue : %s", e)

class DownloadHandler(FileSystemEventHandler):
    def __init__(self, conn):
        self.conn = conn

    def on_created(self, event):
        if not event.is_directory:
            scan_file(self.conn, event.src_path)

def scan_existing(conn):
    """Scanner les fichiers déjà présents au démarrage."""
    logger.info("Scan des fichiers existants dans %s", DOWNLOADS_DIR)
    for filename in os.listdir(DOWNLOADS_DIR):
        path = os.path.join(DOWNLOADS_DIR, filename)
        if os.path.isfile(path):
            scan_file(conn, path)

if __name__ == "__main__":
    import psycopg2.extras

    logger.info("Démarrage du scanner VirusTotal")
    conn = get_db()
    init_schema(conn)

    # Scanner les fichiers existants
    scan_existing(conn)

    # Surveiller les nouveaux fichiers
    handler = DownloadHandler(conn)
    observer = Observer()
    observer.schedule(handler, DOWNLOADS_DIR, recursive=False)
    observer.start()
    logger.info("Surveillance active sur %s", DOWNLOADS_DIR)

    try:
        while True:
            time.sleep(10)
    except KeyboardInterrupt:
        observer.stop()
    observer.join()
    conn.close()
    logger.info("Scanner arrêté.")
