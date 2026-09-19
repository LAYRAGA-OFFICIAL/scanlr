import asyncio
from typing import List, Dict, Any
from urllib.parse import urlparse
import dns.resolver
import dns.exception


async def check_dns(url: str) -> List[Dict[str, Any]]:
    findings = []
    parsed = urlparse(url)
    hostname = parsed.hostname
    if not hostname:
        return []

    def _resolve(record_type):
        try:
            answers = dns.resolver.resolve(hostname, record_type, lifetime=5)
            return [str(a) for a in answers]
        except Exception:
            return []

    loop = asyncio.get_event_loop()
    a_records = await loop.run_in_executor(None, _resolve, "A")
    txt_records = await loop.run_in_executor(None, _resolve, "TXT")

    # Cek SPF (email security) untuk domain (bukan subdomain)
    domain = ".".join(hostname.split(".")[-2:]) if hostname.count(".") >= 1 else hostname
    try:
        txt_answers = await loop.run_in_executor(None, lambda: dns.resolver.resolve(domain, "TXT", lifetime=5))
        spf = None
        dmarc = None
        for ans in txt_answers:
            txt = str(ans).strip('"')
            if txt.startswith("v=spf1"):
                spf = txt
        for ans in txt_answers:
            txt = str(ans).strip('"')
            if "v=DMARC1" in txt:
                dmarc = txt

        if not spf:
            findings.append({
                "title": "Missing SPF Record",
                "severity": "medium", "cvss_score": 5.0,
                "description": f"Domain {domain} tidak punya SPF record.",
                "impact": "Email spoofing bisa dilakukan attacker.",
                "remediation": f"Tambahkan TXT record: v=spf1 include:_spf.google.com ~all (sesuaikan)",
                "references": ["https://dmarc.org/overview/"],
                "evidence": {"request": f"dig TXT {domain}", "response": "No SPF found"},
                "confidence": 0.9, "tool_source": "dns_check",
            })
        if not dmarc:
            findings.append({
                "title": "Missing DMARC Record",
                "severity": "medium", "cvss_score": 5.0,
                "description": f"Domain {domain} tidak punya DMARC.",
                "impact": "Email spoofing tidak terdeteksi.",
                "remediation": f"Tambahkan TXT _dmarc.{domain}: v=DMARC1; p=quarantine;",
                "references": ["https://dmarc.org/"],
                "evidence": {"request": f"dig TXT _dmarc.{domain}", "response": "No DMARC found"},
                "confidence": 0.9, "tool_source": "dns_check",
            })
    except Exception:
        pass

    return findings