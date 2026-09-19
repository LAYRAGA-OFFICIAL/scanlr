import ssl
import socket
import asyncio
from datetime import datetime, timezone
from urllib.parse import urlparse
from typing import List, Dict, Any

WEAK_CIPHERS = ["RC4", "3DES", "DES", "NULL", "EXPORT", "anon"]


async def check_ssl(url: str, timeout: float = 10.0) -> List[Dict[str, Any]]:
    findings = []
    parsed = urlparse(url)

    if parsed.scheme != "https":
        return [{
            "title": "Site Not Using HTTPS", "severity": "high", "cvss_score": 7.5,
            "description": "Target tidak menggunakan HTTPS.",
            "impact": "Traffic rentan sniffing.",
            "remediation": "Aktifkan HTTPS dengan Let's Encrypt.",
            "references": ["https://letsencrypt.org/"],
            "evidence": {"request": url, "response": f"Scheme: {parsed.scheme}"},
            "confidence": 1.0, "tool_source": "ssl_check",
        }]

    hostname = parsed.hostname
    port = parsed.port or 443

    def _sync_check():
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                return ssock.getpeercert(), ssock.cipher(), ssock.version()

    try:
        loop = asyncio.get_event_loop()
        cert, cipher, version = await loop.run_in_executor(None, _sync_check)
    except Exception as e:
        return [{
            "title": "SSL/TLS Connection Failed", "severity": "high", "cvss_score": 7.0,
            "description": f"Tidak bisa koneksi TLS ke {hostname}:{port}: {e}",
            "impact": "Situs tidak bisa diakses aman.",
            "remediation": "Periksa konfigurasi TLS server.",
            "references": [], "evidence": {"request": url, "response": str(e)},
            "confidence": 0.9, "tool_source": "ssl_check",
        }]

    cipher_name = cipher[0] if cipher else ""
    for weak in WEAK_CIPHERS:
        if weak.lower() in cipher_name.lower() and "GCM" not in cipher_name and "CHACHA" not in cipher_name:
            findings.append({
                "title": f"Weak Cipher: {cipher_name}",
                "severity": "medium", "cvss_score": 5.9,
                "description": f"Cipher lemah: {cipher_name}",
                "impact": "Rentan dekripsi traffic.",
                "remediation": "Gunakan AES-GCM atau ChaCha20.",
                "references": ["https://wiki.mozilla.org/Security/Server_Side_TLS"],
                "evidence": {"request": f"TLS ke {hostname}", "response": f"Cipher: {cipher_name}\nTLS: {version}"},
                "confidence": 0.95, "tool_source": "ssl_check",
            })
            break

    if version in ("TLSv1", "TLSv1.1", "SSLv3", "SSLv2"):
        findings.append({
            "title": f"Outdated TLS: {version}",
            "severity": "medium", "cvss_score": 5.3,
            "description": f"Server dukung {version} deprecated.",
            "impact": "Rentan downgrade attacks.",
            "remediation": "Wajibkan TLS 1.2+.",
            "references": ["https://wiki.mozilla.org/Security/Server_Side_TLS"],
            "evidence": {"request": "TLS handshake", "response": f"Version: {version}"},
            "confidence": 0.95, "tool_source": "ssl_check",
        })

    if cert and "notAfter" in cert:
        try:
            expiry = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            days_left = (expiry - datetime.now(timezone.utc)).days
            if days_left < 0:
                findings.append({
                    "title": "SSL Certificate Expired", "severity": "high", "cvss_score": 7.4,
                    "description": f"Expired pada {expiry.date()}.",
                    "impact": "Browser warning.",
                    "remediation": "Perbarui sertifikat.",
                    "references": [], "evidence": {"request": url, "response": f"Expired: {expiry}"},
                    "confidence": 1.0, "tool_source": "ssl_check",
                })
            elif days_left < 30:
                findings.append({
                    "title": f"Cert Expires in {days_left} days", "severity": "low", "cvss_score": 3.0,
                    "description": f"Expired dalam {days_left} hari.",
                    "impact": "Akan downtime.",
                    "remediation": "Perbarui sertifikat.",
                    "references": [], "evidence": {"request": url, "response": f"Expires: {expiry}"},
                    "confidence": 1.0, "tool_source": "ssl_check",
                })
        except Exception:
            pass

    return findings