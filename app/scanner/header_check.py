import httpx
from typing import List, Dict, Any

SECURITY_HEADERS = {
    "content-security-policy": {
        "severity": "medium", "cvss": 5.3,
        "title": "Missing Content-Security-Policy Header",
        "description": "Aplikasi tidak mengirim header Content-Security-Policy.",
        "impact": "Meningkatkan risiko XSS, clickjacking, dan code injection.",
        "remediation": "Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none';",
        "references": [
            "https://owasp.org/www-community/controls/Content_Security_Policy",
            "https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP",
        ],
    },
    "strict-transport-security": {
        "severity": "medium", "cvss": 4.8,
        "title": "Missing HSTS Header",
        "description": "Aplikasi tidak mengirim header Strict-Transport-Security.",
        "impact": "Memungkinkan serangan SSL stripping.",
        "remediation": "Strict-Transport-Security: max-age=31536000; includeSubDomains; preload",
        "references": ["https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security"],
    },
    "x-frame-options": {
        "severity": "low", "cvss": 3.1,
        "title": "Missing X-Frame-Options Header",
        "description": "Aplikasi tidak mengirim header X-Frame-Options.",
        "impact": "Rentan clickjacking.",
        "remediation": "X-Frame-Options: DENY",
        "references": ["https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Frame-Options"],
    },
    "x-content-type-options": {
        "severity": "low", "cvss": 3.1,
        "title": "Missing X-Content-Type-Options Header",
        "description": "Aplikasi tidak mengirim X-Content-Type-Options.",
        "impact": "MIME sniffing bisa berujung XSS.",
        "remediation": "X-Content-Type-Options: nosniff",
        "references": ["https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Content-Type-Options"],
    },
    "referrer-policy": {
        "severity": "info", "cvss": 0.0,
        "title": "Missing Referrer-Policy Header",
        "description": "Aplikasi tidak mengirim Referrer-Policy.",
        "impact": "URL bisa bocor ke pihak ketiga.",
        "remediation": "Referrer-Policy: strict-origin-when-cross-origin",
        "references": ["https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Referrer-Policy"],
    },
    "permissions-policy": {
        "severity": "info", "cvss": 0.0,
        "title": "Missing Permissions-Policy Header",
        "description": "Aplikasi tidak membatasi fitur browser.",
        "impact": "Fitur browser bisa diakses iframe.",
        "remediation": "Permissions-Policy: geolocation=(), camera=(), microphone=()",
        "references": ["https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Permissions-Policy"],
    },
}


async def check_security_headers(url: str, timeout: float = 10.0) -> List[Dict[str, Any]]:
    findings = []
    try:
        async with httpx.AsyncClient(timeout=timeout, verify=False, follow_redirects=True) as client:
            resp = await client.get(url)
            headers_lower = {k.lower(): v for k, v in resp.headers.items()}

            for header, meta in SECURITY_HEADERS.items():
                if header not in headers_lower:
                    findings.append({
                        "title": meta["title"],
                        "severity": meta["severity"],
                        "cvss_score": meta["cvss"],
                        "description": meta["description"],
                        "impact": meta["impact"],
                        "remediation": meta["remediation"],
                        "references": meta["references"],
                        "evidence": {
                            "request": f"GET {url}",
                            "response": f"HTTP/{resp.http_version} {resp.status_code}\n" +
                                        "\n".join(f"{k}: {v}" for k, v in resp.headers.items()),
                        },
                        "confidence": 0.99,
                        "tool_source": "header_check",
                    })

            server = resp.headers.get("server", "")
            powered = resp.headers.get("x-powered-by", "")
            if server and any(c.isdigit() for c in server):
                findings.append({
                    "title": "Server Version Disclosure",
                    "severity": "info", "cvss_score": 0.0,
                    "description": f"Server header mengungkapkan versi: {server}",
                    "impact": "Membantu CVE targeting.",
                    "remediation": "Sembunyikan versi server.",
                    "references": ["https://owasp.org/www-project-web-security-testing-guide/"],
                    "evidence": {"request": f"GET {url}", "response": f"Server: {server}"},
                    "confidence": 1.0, "tool_source": "header_check",
                })
            if powered:
                findings.append({
                    "title": "X-Powered-By Disclosure",
                    "severity": "info", "cvss_score": 0.0,
                    "description": f"X-Powered-By mengungkap: {powered}",
                    "impact": "Memudahkan fingerprinting.",
                    "remediation": "Nonaktifkan X-Powered-By.",
                    "references": ["https://owasp.org/www-project-web-security-testing-guide/"],
                    "evidence": {"request": f"GET {url}", "response": f"X-Powered-By: {powered}"},
                    "confidence": 1.0, "tool_source": "header_check",
                })
    except Exception as e:
        findings.append({
            "title": "Header Check Failed", "severity": "info", "cvss_score": 0.0,
            "description": f"Gagal request: {e}",
            "impact": "-", "remediation": "Pastikan target bisa diakses.",
            "references": [], "evidence": {}, "confidence": 0.5,
            "tool_source": "header_check",
        })
    return findings