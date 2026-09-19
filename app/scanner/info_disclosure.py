import asyncio
import httpx
import re
from typing import List, Dict, Any, Optional
from urllib.parse import urljoin


# (path, description, severity, validator_function)
def _valid_env(text: str) -> bool:
    """File .env asli berisi baris KEY=value."""
    lines = [l.strip() for l in text.splitlines() if l.strip() and not l.strip().startswith("#")]
    if len(lines) < 3:
        return False
    # Minimal 3 baris dengan pola KEY=VALUE
    matches = sum(1 for l in lines[:20] if re.match(r"^[A-Z_][A-Z0-9_]*\s*=", l))
    return matches >= 3


def _valid_git_head(text: str) -> bool:
    return bool(re.match(r"^ref:\s+refs/", text.strip()))


def _valid_git_config(text: str) -> bool:
    return "[core]" in text or "repositoryformatversion" in text


def _valid_sql(text: str) -> bool:
    upper = text[:2000].upper()
    return any(k in upper for k in ("CREATE TABLE", "INSERT INTO", "DROP TABLE", "CREATE DATABASE", "-- MySQL"))


def _valid_zip(content: bytes) -> bool:
    return content[:4] == b"PK\x03\x04"


def _valid_phpinfo(text: str) -> bool:
    return "phpinfo()" in text or "<title>phpinfo" in text.lower() or "PHP Version" in text


def _valid_ds_store(content: bytes) -> bool:
    return content[:4] == b"\x00\x00\x00\x01" or content[:4] == b"Bud1"


def _valid_docker_compose(text: str) -> bool:
    return "services:" in text or "version:" in text


def _valid_web_config(text: str) -> bool:
    return "<configuration>" in text or "system.webServer" in text


def _valid_htaccess(text: str) -> bool:
    return any(k in text for k in ("RewriteEngine", "RewriteRule", "Order ", "Require "))


def _valid_generic_text(text: str) -> bool:
    """Validasi generic: pastikan bukan halaman HTML biasa."""
    head = text[:500].strip().lower()
    if head.startswith("<!doctype html") or head.startswith("<html"):
        return False
    return True


SENSITIVE_PATHS = [
    # (path, description, severity, validator, is_binary)
    (".env", "Environment file exposed", "critical", _valid_env, False),
    (".env.local", "Environment file exposed", "critical", _valid_env, False),
    (".env.production", "Environment file exposed", "critical", _valid_env, False),
    (".git/HEAD", "Git repository exposed", "critical", _valid_git_head, False),
    (".git/config", "Git config exposed", "high", _valid_git_config, False),
    ("backup.sql", "SQL backup exposed", "critical", _valid_sql, False),
    ("database.sql", "Database dump exposed", "critical", _valid_sql, False),
    ("dump.sql", "Database dump exposed", "critical", _valid_sql, False),
    ("backup.zip", "Backup archive exposed", "critical", _valid_zip, True),
    ("backup.tar.gz", "Backup archive exposed", "critical", _valid_zip, True),
    ("phpinfo.php", "PHP info page exposed", "medium", _valid_phpinfo, False),
    ("info.php", "PHP info page exposed", "medium", _valid_phpinfo, False),
    ("wp-config.php.bak", "WordPress config backup", "critical", _valid_env, False),
    ("config.php.bak", "Config backup", "critical", _valid_phpinfo, False),
    ("docker-compose.yml", "Docker compose exposed", "medium", _valid_docker_compose, False),
    ("web.config", "IIS config exposed", "medium", _valid_web_config, False),
    (".htaccess", ".htaccess exposed", "low", _valid_htaccess, False),
    (".DS_Store", "MacOS metadata exposed", "info", _valid_ds_store, True),
]


CVSS_MAP = {
    "critical": 9.5,
    "high": 7.5,
    "medium": 5.0,
    "low": 3.0,
    "info": 0.0,
}


async def _check_one(client: httpx.AsyncClient, base_url: str, path: str, desc: str, sev: str, validator, is_binary: bool):
    target = urljoin(base_url.rstrip("/") + "/", path)
    try:
        r = await client.get(target, timeout=5.0)

        # Harus 200
        if r.status_code != 200:
            return None

        # Ukuran wajar
        if len(r.content) == 0 or len(r.content) > 5 * 1024 * 1024:
            return None

        # Validasi konten!
        if is_binary:
            if not validator(r.content):
                return None
        else:
            text = r.text[:10000]
            if not validator(text):
                return None

        # Kalau sampai sini, berarti BENAR-BENAR file sensitif
        return {
            "title": f"Sensitive File Exposed: /{path}",
            "severity": sev,
            "cvss_score": CVSS_MAP.get(sev, 5.0),
            "description": f"{desc} di {target}",
            "impact": "Attacker bisa mengakses informasi sensitif seperti credentials, source code, atau konfigurasi server.",
            "remediation": f"Blokir akses ke /{path} via konfigurasi web server.",
            "references": [
                "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/",
            ],
            "evidence": {
                "request": f"GET {target}",
                "response": f"HTTP {r.status_code}, {len(r.content)} bytes\n\nPreview:\n{r.text[:400]}",
            },
            "confidence": 0.95,
            "tool_source": "info_disclosure",
        }
    except Exception:
        return None


async def check_info_disclosure(url: str, timeout: float = 10.0) -> List[Dict[str, Any]]:
    """Cek file sensitif dengan validasi konten (anti false positive)."""
    try:
        async with httpx.AsyncClient(
            timeout=5.0,
            verify=False,
            follow_redirects=False,
            headers={"User-Agent": "Mozilla/5.0 (compatible; AutoPentest/1.0)"},
        ) as client:
            tasks = [
                _check_one(client, url, p, d, s, v, b)
                for p, d, s, v, b in SENSITIVE_PATHS
            ]
            results = await asyncio.gather(*tasks, return_exceptions=True)
            return [r for r in results if isinstance(r, dict)]
    except Exception:
        return []