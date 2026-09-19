import httpx
import re
from typing import List, Dict, Any

TECH_SIGNATURES = [
    (r"nginx/([\d.]+)", "server", "Nginx"),
    (r"apache/([\d.]+)", "server", "Apache"),
    (r"cloudflare", "cdn", "Cloudflare"),
    (r"microsoft-iis/([\d.]+)", "server", "Microsoft IIS"),
    (r"express", "framework", "Express.js"),
    (r"php/([\d.]+)", "language", "PHP"),
    (r"laravel", "framework", "Laravel"),
    (r"django", "framework", "Django"),
    (r"rails", "framework", "Ruby on Rails"),
    (r"asp\.net", "framework", "ASP.NET"),
    (r"wordpress", "cms", "WordPress"),
    (r"wp-content", "cms", "WordPress"),
    (r"joomla", "cms", "Joomla"),
    (r"drupal", "cms", "Drupal"),
    (r"jquery[.-]?v?([\d.]+)?", "javascript", "jQuery"),
    (r"react(?:\.production|dom)?", "javascript", "React"),
    (r"vue(?:\.js|\.runtime)?", "javascript", "Vue.js"),
    (r"angular", "javascript", "Angular"),
    (r"bootstrap[./-]?v?([\d.]+)?", "javascript", "Bootstrap"),
    (r"tailwind", "javascript", "TailwindCSS"),
    (r"google-analytics", "analytics", "Google Analytics"),
    (r"gtag/js", "analytics", "Google Tag Manager"),
    (r"fbq\(", "analytics", "Facebook Pixel"),
    (r"cloudfront", "cdn", "AWS CloudFront"),
    (r"akamai", "cdn", "Akamai"),
    (r"fastly", "cdn", "Fastly"),
]


async def fingerprint(url: str, timeout: float = 10.0) -> List[Dict[str, Any]]:
    techs = []
    seen = set()
    try:
        async with httpx.AsyncClient(timeout=timeout, verify=False, follow_redirects=True) as client:
            resp = await client.get(url)
            combined = "\n".join(f"{k}: {v}" for k, v in resp.headers.items()) + "\n" + resp.text[:80000]

            for pattern, category, name in TECH_SIGNATURES:
                m = re.search(pattern, combined, re.IGNORECASE)
                if m and name not in seen:
                    seen.add(name)
                    version = m.group(1) if m.groups() and m.group(1) else None
                    techs.append({
                        "category": category,
                        "name": name,
                        "version": version,
                        "confidence": 0.9 if version else 0.7,
                        "evidence": f"Pattern: {pattern}",
                    })
    except Exception:
        pass
    return techs