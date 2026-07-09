import json
import logging
import os
import time

import psycopg2
import psycopg2.extras

logger = logging.getLogger("mirage.database")

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS attacks (
    id               BIGSERIAL PRIMARY KEY,
    timestamp        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    ip_address       INET        NOT NULL,
    username_tried   TEXT,
    password_tried   TEXT,
    event_id         TEXT        NOT NULL,
    session          TEXT,
    input_command    TEXT,
    dst_port         INTEGER,
    country          TEXT,
    country_code     CHAR(2),
    org              TEXT,
    isp              TEXT,
    shodan_tags      JSONB,
    open_ports       JSONB,
    shodan_vulns     JSONB,
    osint_raw        JSONB,
    threat_score     SMALLINT    NOT NULL DEFAULT 0,
    threat_level     TEXT        NOT NULL DEFAULT 'INFO',
    score_breakdown  JSONB
);

CREATE INDEX IF NOT EXISTS idx_attacks_timestamp    ON attacks (timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_attacks_ip           ON attacks (ip_address);
CREATE INDEX IF NOT EXISTS idx_attacks_threat_level ON attacks (threat_level);
CREATE INDEX IF NOT EXISTS idx_attacks_event_id     ON attacks (event_id);
"""

INSERT_SQL = """
INSERT INTO attacks (
    timestamp, ip_address, username_tried, password_tried, event_id,
    session, input_command, dst_port,
    country, org, isp,
    shodan_tags, open_ports, shodan_vulns, osint_raw,
    threat_score, threat_level, score_breakdown
) VALUES (
    %(timestamp)s, %(ip_address)s, %(username_tried)s, %(password_tried)s, %(event_id)s,
    %(session)s, %(input_command)s, %(dst_port)s,
    %(country)s, %(org)s, %(isp)s,
    %(shodan_tags)s, %(open_ports)s, %(shodan_vulns)s, %(osint_raw)s,
    %(threat_score)s, %(threat_level)s, %(score_breakdown)s
)
"""


def _to_jsonb(value) -> str | None:
    if value is None:
        return None
    if isinstance(value, str):
        return value
    return json.dumps(value)


class DatabaseManager:
    def __init__(self):
        self._conn = None
        self._dsn = {
            "host": os.getenv("DB_HOST", "localhost"),
            "port": int(os.getenv("DB_PORT", 5432)),
            "dbname": os.getenv("DB_NAME", "honeypot_db"),
            "user": os.getenv("DB_USER", "mirage"),
            "password": os.getenv("DB_PASSWORD", ""),
        }

    def connect(self, retries: int = 5, delay: int = 3):
        for attempt in range(1, retries + 1):
            try:
                self._conn = psycopg2.connect(**self._dsn)
                self._conn.autocommit = True
                logger.info("Connexion PostgreSQL établie → %s:%s/%s", self._dsn["host"], self._dsn["port"], self._dsn["dbname"])
                return
            except psycopg2.OperationalError as exc:
                logger.warning("Tentative %d/%d — PostgreSQL pas encore prêt : %s", attempt, retries, exc)
                if attempt < retries:
                    time.sleep(delay)
        raise RuntimeError("Impossible de se connecter à PostgreSQL après plusieurs tentatives.")

    def close(self):
        if self._conn and not self._conn.closed:
            self._conn.close()
            logger.info("Connexion PostgreSQL fermée.")

    def _ensure_connected(self):
        try:
            if self._conn is None or self._conn.closed:
                self.connect()
            else:
                self._conn.cursor().execute("SELECT 1")
        except Exception:
            self.connect()

    def init_schema(self):
        self._ensure_connected()
        try:
            with self._conn.cursor() as cur:
                cur.execute(SCHEMA_SQL)
            logger.info("Schéma PostgreSQL vérifié / initialisé.")
        except psycopg2.errors.InsufficientPrivilege:
            logger.warning(
                "Droits insuffisants pour vérifier/créer le schéma (table déjà existante "
                "et non détenue par ce rôle) — poursuite sans réinitialisation du schéma."
            )

    def insert_attack(self, record: dict):
        self._ensure_connected()
        params = {**record}
        for field in ("shodan_tags", "open_ports", "shodan_vulns", "osint_raw", "score_breakdown"):
            params[field] = _to_jsonb(params.get(field))
        try:
            with self._conn.cursor() as cur:
                cur.execute(INSERT_SQL, params)
            logger.debug("Enregistrement inséré pour %s (score=%s)", record.get("ip_address"), record.get("threat_score"))
        except Exception as exc:
            logger.error("Erreur insertion : %s", exc)
            try:
                self.connect()
            except Exception:
                pass
