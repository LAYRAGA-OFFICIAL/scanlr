import httpx
from typing import List, Dict, Any
from urllib.parse import urljoin


async def check_robots_sitemap(url: str, timeout: float = 10.0) -> List[Dict[str, Any]]:
    findings = []
    try:
        async with httpx.AsyncClient(timeout=timeout, verify=False, follow_redirects=True) as client:
            robots_url = urljoin(url, "/robots.txt")
            r = await client.get(robots_url)
            if r.status_code == 200:
                content = r.text[:5000]
                # Cari path sensitif di robots.txt
                sensitive = ["admin", "backup", "config", "private", "secret", "api"]
                for line in content.splitlines():
                    line_lower = line.lower()
                    if line_lower.startswith(("disallow", "allow")):
                        for s in sensitive:
                            if s in line_lower:
                                findings.append({
                                    "title": f"Sensitive Path in robots.txt: {line.strip()}",
                                    "severity": "info", "cvss_score": 0.0,
                                    "description": f"robots.txt mengungkap path sensitif: {line.strip()}",
                                    "impact": "Attacker bisa langsung akses path tersebut.",
                                    "remediation": "Hindari mencantumkan path sensitif di robots.txt.",
                                    "references": ["https://owasp.org/www-project-web-security-testing-guide/"],
                                    "evidence": {"request": f"GET {robots_url}", "response": content[:500]},
                                    "confidence": 0.7, "tool_source": "robots_sitemap",
                                })
                                break
    except Exception:
        pass
    return findings