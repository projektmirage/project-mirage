import logging
from typing import Any

logger = logging.getLogger("mirage.scoring")

HIGH_RISK_COUNTRIES = {
    "CN", "RU", "KP", "IR", "BY", "SY", "CU", "VE", "NG", "UA",
}

MEDIUM_RISK_COUNTRIES = {
    "BR", "IN", "PK", "RO", "VN", "ID", "TH", "MX", "TR", "ZA", "EG", "BD",
}

HONEYPOT_USERNAMES = {
    "admin", "root", "user", "guest", "test", "ubuntu", "pi",
    "oracle", "postgres", "mysql", "ftpuser", "deploy", "ansible",
    "vagrant", "ec2-user", "centos", "debian", "support", "nagios",
}

WEAK_PASSWORDS = {
    "123456", "password", "12345678", "qwerty", "123456789",
    "12345", "1234", "111111", "1234567", "dragon",
    "123123", "baseball", "abc123", "football", "monkey",
    "letmein", "shadow", "master", "666666", "qwertyuiop",
    "admin", "root", "pass", "test", "1q2w3e4r",
}

CRITICAL_CVES = {
    "CVE-2021-44228",
    "CVE-2021-22205",
    "CVE-2022-26134",
    "CVE-2023-44487",
    "CVE-2021-26855",
    "CVE-2019-0708",
    "CVE-2017-0144",
}


class ThreatScorer:
    def compute(self, event: dict[str, Any], osint: dict[str, Any]) -> tuple[int, str, dict]:
        breakdown: dict[str, int] = {}
        total = 0

        def add(label: str, points: int):
            nonlocal total
            if points > 0:
                breakdown[label] = points
                total += points

        event_id = event.get("eventid", "")

        if event_id == "cowrie.login.success":
            add("login_success", 40)
        elif event_id == "cowrie.command.input":
            add("command_execution", 25)
        elif event_id == "cowrie.direct-tcpip.request":
            add("tcp_tunnel_attempt", 20)
        elif event_id == "cowrie.login.failed":
            add("login_failed", 10)
        elif event_id == "cowrie.session.connect":
            add("session_connect", 5)

        shodan_tags = [t.lower() for t in (osint.get("tags") or [])]
        open_ports: list[int] = osint.get("open_ports") or []
        vulns: list[str] = osint.get("vulns") or []

        if "scanner" in shodan_tags:
            add("shodan_tag_scanner", 15)
        if "tor" in shodan_tags or "vpn" in shodan_tags:
            add("shodan_tag_anonymizer", 10)
        if "honeypot" in shodan_tags:
            add("shodan_tag_honeypot", 10)

        critical_hits = [v for v in vulns if v in CRITICAL_CVES]
        if critical_hits:
            add("shodan_critical_cve", 15)
        elif vulns:
            add("shodan_any_cve", 10)

        if 22 in open_ports:
            add("shodan_port_22_open", 5)
        if len(open_ports) > 10:
            add("shodan_large_attack_surface", 5)

        country_code = osint.get("country_code") or ""
        if country_code in HIGH_RISK_COUNTRIES:
            add("geo_high_risk_country", 15)
        elif country_code in MEDIUM_RISK_COUNTRIES:
            add("geo_medium_risk_country", 8)
        elif not country_code:
            add("geo_unknown", 5)

        username = (event.get("username") or "").lower()
        password = event.get("password") or ""

        if username == "root":
            add("credentials_root_login", 10)
        elif username in HONEYPOT_USERNAMES:
            add("credentials_honeypot_username", 8)

        if password in WEAK_PASSWORDS:
            add("credentials_weak_password", 5)

        score = min(total, 100)
        threat_level = self._level(score)

        logger.debug("Score=%d (%s) | %s", score, threat_level, breakdown)

        return score, threat_level, breakdown

    @staticmethod
    def _level(score: int) -> str:
        if score <= 20:
            return "INFO"
        elif score <= 45:
            return "LOW"
        elif score <= 65:
            return "MEDIUM"
        elif score <= 85:
            return "HIGH"
        else:
            return "CRITICAL"
