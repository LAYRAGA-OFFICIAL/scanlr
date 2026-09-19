import httpx
from typing import List, Dict, Any

WAF_SIGNATURES = [
    ("cloudflare", "Cloudflare", ["cf-ray", "cf-cache-status", "server: cloudflare"]),
    ("akamai", "Akamai", ["akamai", "x-akamai"]),
    ("aws-waf", "AWS WAF", ["x-amz-cf-id", "awselb"]),
    ("sucuri", "Sucuri", ["x-sucuri-id"]),
    ("imperva", "Imperva", ["x-iinfo", "incap_ses"]),
    ("f5", "F5 BIG-IP", ["big-ip", "x-wa-info"]),
    ("fastly", "Fastly", ["x-fastly", "fastly-io"]),
    ("barracuda", "Barracuda", ["barra_counter_session"]),
]


async def detect_waf(url: str, timeout: float = 10.0) -> List[Dict[str, Any]]:
    """Deteksi WAF. Return list tech untuk ditambahkan ke technologies, bukan findings."""
    techs = []
    try:
        async with httpx.AsyncClient(timeout=timeout, verify=False, follow_redirects=True) as client:
            resp = await client.get(url)
            combined = "\n".join(f"{k}: {v}" for k, v in resp.headers.items()).lower()
            for waf_id, waf_name, sigs in WAF_SIGNATURES:
                for sig in sigs:
                    if sig.lower() in combined:
                        techs.append({
                            "category": "waf",
                            "name": waf_name,
                            "version": None,
                            "confidence": 0.9,
                            "evidence": f"Signature: {sig}",
                        })
                        break
    except Exception:
        pass
    return techs