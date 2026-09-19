import asyncio
from typing import List, Dict, Any
from urllib.parse import urlparse

COMMON_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS", 445: "SMB",
    3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 6379: "Redis",
    8080: "HTTP-alt", 8443: "HTTPS-alt", 27017: "MongoDB",
}

DANGEROUS_PORTS = {21, 23, 445, 3306, 3389, 5432, 6379, 27017}


async def _check_port(host: str, port: int, timeout: float = 2.0) -> bool:
    try:
        _, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout)
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        return True
    except Exception:
        return False


async def scan_ports(url: str) -> List[Dict[str, Any]]:
    parsed = urlparse(url)
    host = parsed.hostname
    if not host:
        return []

    ports_to_check = list(COMMON_PORTS.keys())
    results = await asyncio.gather(*[_check_port(host, p) for p in ports_to_check])

    findings = []
    for port, is_open in zip(ports_to_check, results):
        if is_open and port in DANGEROUS_PORTS:
            service = COMMON_PORTS[port]
            findings.append({
                "title": f"Dangerous Port Open: {port} ({service})",
                "severity": "medium" if port in (3306, 5432, 6379, 27017) else "high",
                "cvss_score": 6.5,
                "description": f"Port {port} ({service}) terbuka publik.",
                "impact": f"Service {service} bisa jadi entry point.",
                "remediation": f"Batasi akses port {port} via firewall.",
                "references": ["https://owasp.org/www-community/attacks/Port_Scanning"],
                "evidence": {"request": f"TCP connect {host}:{port}", "response": "Connection accepted"},
                "confidence": 0.9, "tool_source": "port_scan",
            })
    return findings