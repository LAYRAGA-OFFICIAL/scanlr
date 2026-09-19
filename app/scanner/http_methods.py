import httpx
from typing import List, Dict, Any

DANGEROUS_METHODS = ["PUT", "DELETE", "TRACE", "CONNECT", "PATCH"]


async def check_http_methods(url: str, timeout: float = 10.0) -> List[Dict[str, Any]]:
    findings = []
    try:
        async with httpx.AsyncClient(timeout=timeout, verify=False, follow_redirects=False) as client:
            # Cek OPTIONS
            try:
                resp = await client.options(url)
                allow = resp.headers.get("allow", "").upper()
                for method in DANGEROUS_METHODS:
                    if method in allow:
                        findings.append({
                            "title": f"Dangerous HTTP Method Enabled: {method}",
                            "severity": "medium" if method in ("PUT", "DELETE") else "low",
                            "cvss_score": 5.0 if method in ("PUT", "DELETE") else 3.0,
                            "description": f"Server mengizinkan method {method}.",
                            "impact": f"Method {method} bisa dimisused untuk modifikasi/debug.",
                            "remediation": f"Nonaktifkan {method} jika tidak dipakai.",
                            "references": ["https://owasp.org/www-project-web-security-testing-guide/"],
                            "evidence": {"request": f"OPTIONS {url}", "response": f"Allow: {allow}"},
                            "confidence": 0.9, "tool_source": "http_methods",
                        })
            except Exception:
                pass

            # Cek TRACE (XST)
            try:
                resp = await client.request("TRACE", url)
                if resp.status_code == 200 and "TRACE" in resp.text.upper():
                    findings.append({
                        "title": "HTTP TRACE Method Enabled (XST)",
                        "severity": "medium", "cvss_score": 4.3,
                        "description": "Server mendukung TRACE method.",
                        "impact": "Cross-Site Tracing bisa expose cookie.",
                        "remediation": "Nonaktifkan TRACE.",
                        "references": ["https://owasp.org/www-community/attacks/Cross_Site_Tracing"],
                        "evidence": {"request": f"TRACE {url}", "response": resp.text[:500]},
                        "confidence": 0.9, "tool_source": "http_methods",
                    })
            except Exception:
                pass
    except Exception:
        pass
    return findings