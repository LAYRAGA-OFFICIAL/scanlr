import asyncio
import shutil
import json
from typing import List, Dict, Any


async def check_nuclei_available() -> bool:
    return shutil.which("nuclei") is not None


async def run_nuclei(url: str, severity: str = "critical,high,medium", timeout: int = 180) -> List[Dict[str, Any]]:
    if not await check_nuclei_available():
        return []

    cmd = [
        "nuclei", "-u", url,
        "-severity", severity,
        "-jsonl", "-silent", "-no-color",
        "-timeout", "10", "-rate-limit", "50",
    ]
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
        )
        try:
            stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout)
        except asyncio.TimeoutError:
            proc.kill()
            return []

        findings = []
        for line in stdout.decode(errors="ignore").splitlines():
            if not line.strip():
                continue
            try:
                data = json.loads(line)
            except json.JSONDecodeError:
                continue
            sev = (data.get("info", {}).get("severity") or "info").lower()
            cvss_map = {"critical": 9.5, "high": 7.5, "medium": 5.0, "low": 3.0, "info": 0.0}
            findings.append({
                "title": data.get("info", {}).get("name", data.get("template-id", "Nuclei Finding")),
                "severity": sev,
                "cvss_score": cvss_map.get(sev, 0.0),
                "description": data.get("info", {}).get("description", ""),
                "impact": "Lihat referensi template.",
                "remediation": data.get("info", {}).get("remediation", "Lihat referensi."),
                "references": data.get("info", {}).get("reference", []) or [],
                "evidence": {
                    "request": str(data.get("request", ""))[:2000],
                    "response": str(data.get("response", ""))[:2000],
                },
                "confidence": 0.95,
                "tool_source": "nuclei",
            })
        return findings
    except Exception:
        return []