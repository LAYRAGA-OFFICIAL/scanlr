import httpx
from typing import List, Dict, Any


async def check_cors(url: str, timeout: float = 10.0) -> List[Dict[str, Any]]:
    findings = []
    try:
        async with httpx.AsyncClient(timeout=timeout, verify=False, follow_redirects=True) as client:
            # Test dengan Origin header
            headers = {"Origin": "https://evil-attacker.com"}
            resp = await client.get(url, headers=headers)
            acao = resp.headers.get("access-control-allow-origin", "")
            acac = resp.headers.get("access-control-allow-credentials", "").lower()

            if acao == "*" and acac == "true":
                findings.append({
                    "title": "CORS Misconfiguration: Wildcard + Credentials",
                    "severity": "high", "cvss_score": 7.5,
                    "description": "Server mengizinkan origin * dengan credentials.",
                    "impact": "Attacker bisa baca data korban via cross-origin request.",
                    "remediation": "Batasi Access-Control-Allow-Origin ke domain spesifik.",
                    "references": ["https://portswigger.net/web-security/cors"],
                    "evidence": {
                        "request": f"GET {url} Origin: https://evil-attacker.com",
                        "response": f"Access-Control-Allow-Origin: {acao}\nAccess-Control-Allow-Credentials: {acac}",
                    },
                    "confidence": 0.95, "tool_source": "cors_check",
                })
            elif acao == "https://evil-attacker.com":
                findings.append({
                    "title": "CORS Reflects Arbitrary Origin",
                    "severity": "high", "cvss_score": 7.0,
                    "description": "Server merefleksikan Origin header attacker.",
                    "impact": "Attacker bisa baca response.",
                    "remediation": "Whitelist origin yang diizinkan.",
                    "references": ["https://portswigger.net/web-security/cors"],
                    "evidence": {
                        "request": f"GET {url} Origin: https://evil-attacker.com",
                        "response": f"Access-Control-Allow-Origin: {acao}",
                    },
                    "confidence": 0.95, "tool_source": "cors_check",
                })
    except Exception:
        pass
    return findings