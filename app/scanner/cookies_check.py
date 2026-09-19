import httpx
from typing import List, Dict, Any


async def check_cookies(url: str, timeout: float = 10.0) -> List[Dict[str, Any]]:
    findings = []
    try:
        async with httpx.AsyncClient(timeout=timeout, verify=False, follow_redirects=True) as client:
            resp = await client.get(url)
            cookies = resp.headers.get_list("set-cookie") if hasattr(resp.headers, "get_list") else []
            if not cookies:
                # fallback via raw headers
                cookies = [v for k, v in resp.headers.raw if k.lower() == b"set-cookie"]
                cookies = [c.decode() if isinstance(c, bytes) else c for c in cookies]

            for cookie in cookies:
                c_lower = cookie.lower()
                cookie_name = cookie.split("=")[0].strip()
                issues = []

                if "httponly" not in c_lower:
                    issues.append("HttpOnly")
                if "secure" not in c_lower:
                    issues.append("Secure")
                if "samesite" not in c_lower:
                    issues.append("SameSite")

                if issues:
                    findings.append({
                        "title": f"Insecure Cookie: {cookie_name}",
                        "severity": "medium" if "HttpOnly" in issues else "low",
                        "cvss_score": 5.0 if "HttpOnly" in issues else 3.5,
                        "description": f"Cookie '{cookie_name}' kurang atribut: {', '.join(issues)}",
                        "impact": "Cookie bisa dicuri via XSS atau dikirim lewat HTTP tidak aman.",
                        "remediation": f"Set cookie '{cookie_name}' dengan: HttpOnly; Secure; SameSite=Strict",
                        "references": ["https://owasp.org/www-community/controls/SecureCookieAttribute"],
                        "evidence": {"request": f"GET {url}", "response": f"Set-Cookie: {cookie}"},
                        "confidence": 0.9, "tool_source": "cookies_check",
                    })
    except Exception:
        pass
    return findings