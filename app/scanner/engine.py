import asyncio
import time
from typing import Dict, Any, List, Callable, Awaitable
from ..security import validate_target_url
from .header_check import check_security_headers
from .ssl_check import check_ssl
from .fingerprint import fingerprint
from .port_scan import scan_ports
from .dns_check import check_dns
from .cookies_check import check_cookies
from .cors_check import check_cors
from .http_methods import check_http_methods
from .info_disclosure import check_info_disclosure
from .robots_sitemap import check_robots_sitemap
from .waf_detect import detect_waf
from .nuclei_runner import run_nuclei, check_nuclei_available
from .risk import compute_risk

LogCallback = Callable[[str, str], Awaitable[None]]
ProgressCallback = Callable[[int], Awaitable[None]]


async def run_scan(
    db,
    scan_id: str,
    url: str,
    tools: List[str],
    log_cb: LogCallback,
    progress_cb: ProgressCallback,
    allow_local: bool = False,
) -> Dict[str, Any]:
    print(f"[ENGINE] run_scan started: url={url} tools={len(tools)} allow_local={allow_local}", flush=True)

    start = time.time()
    all_findings: List[Dict[str, Any]] = []
    all_techs: List[Dict[str, Any]] = []
    tool_calls: List[Dict[str, Any]] = []

    # 1. Validasi SSRF
    mode_label = "LOKAL" if allow_local else "ONLINE"
    await log_cb("info", f"🔍 Memvalidasi target ({mode_label} mode): {url}")

    try:
        is_safe, msg = validate_target_url(url, allow_local=allow_local)
    except Exception as e:
        print(f"[ENGINE] validate error: {e}", flush=True)
        await log_cb("error", f"❌ Gagal validasi: {e}")
        await progress_cb(100)
        return {
            "status": "failed",
            "error_message": f"Validation error: {e}",
            "findings": [],
            "techs": [],
            "tool_calls": [],
            "risk_score": None,
            "grade": None,
            "duration_sec": int(time.time() - start),
        }

    if not is_safe:
        await log_cb("error", f"❌ Target ditolak: {msg}")
        await progress_cb(100)
        return {
            "status": "failed",
            "error_message": f"URL validation: {msg}",
            "findings": [],
            "techs": [],
            "tool_calls": [],
            "risk_score": None,
            "grade": None,
            "duration_sec": int(time.time() - start),
        }

    await log_cb("success", f"✅ Target valid ({msg}), memulai scan...")

    # 2. Mapping tools
    tool_map = {
        "headers": ("Security Headers Check", check_security_headers),
        "ssl": ("SSL/TLS Analysis", check_ssl),
        "fingerprint": ("Technology Fingerprinting", fingerprint),
        "port_scan": ("Port Scanning", scan_ports),
        "dns": ("DNS & Email Security", check_dns),
        "cookies": ("Cookie Security Audit", check_cookies),
        "cors": ("CORS Configuration Check", check_cors),
        "http_methods": ("HTTP Methods Audit", check_http_methods),
        "info_disclosure": ("Sensitive File Discovery", check_info_disclosure),
        "robots": ("robots.txt Analysis", check_robots_sitemap),
        "waf": ("WAF Detection", detect_waf),
        "vuln_scan": ("Vulnerability Scanning (Nuclei)", run_nuclei),
    }

    active_tools = []
    for t in tools:
        if t in tool_map:
            active_tools.append((t, tool_map[t][0], tool_map[t][1]))

    total = len(active_tools) + 1
    completed = 0

    async def run_one(tool_id: str, name: str, func):
        nonlocal completed
        t0 = time.time()
        await log_cb("info", f"🔧 Menjalankan: {name}...")
        try:
            if tool_id == "vuln_scan":
                available = await check_nuclei_available()
                if not available:
                    await log_cb("warning", "⚠️ Nuclei belum terinstall, di-skip")
                    completed += 1
                    await progress_cb(int((completed / total) * 90))
                    return tool_id, name, [], int((time.time() - t0) * 1000), "skipped"
            result = await func(url)
        except Exception as e:
            print(f"[ENGINE] {tool_id} error: {e}", flush=True)
            await log_cb("error", f"❌ {name} gagal: {e}")
            result = []

        duration = int((time.time() - t0) * 1000)
        completed += 1
        await progress_cb(int((completed / total) * 90))
        return tool_id, name, result, duration, "success"

    # 3. Jalankan paralel
    tasks = [run_one(tid, tname, tfunc) for tid, tname, tfunc in active_tools]
    if tasks:
        results = await asyncio.gather(*tasks, return_exceptions=True)
    else:
        results = []

    # 4. Kumpulkan hasil
    for item in results:
        if isinstance(item, Exception):
            print(f"[ENGINE] Tool exception: {item}", flush=True)
            await log_cb("error", f"❌ Tool error: {item}")
            continue
        tool_id, name, result, duration, status = item

        if not isinstance(result, list):
            result = []

        if tool_id in ("fingerprint", "waf"):
            all_techs.extend(result)
            summary = f"Detected {len(result)} items"
            if len(result) == 0:
                await log_cb("info", f"✅ {name}: no items detected")
            else:
                await log_cb("success", f"✅ {name}: {summary}")
        else:
            all_findings.extend(result)
            summary = f"{len(result)} findings"
            if len(result) == 0:
                await log_cb("success", f"✅ {name}: no issues found")
            else:
                await log_cb("warning", f"⚠️ {name}: {summary}")

        tool_calls.append({
            "tool_name": tool_id,
            "arguments": {"url": url},
            "result_summary": summary,
            "duration_ms": duration,
            "status": status,
        })

    await progress_cb(95)

    # 5. Hitung risk
    await log_cb("ai", "🤖 AI Agent: Menghitung risk score...")
    risk, grade = compute_risk(all_findings)
    duration_sec = int(time.time() - start)

    await log_cb("ai", f"🤖 AI Agent: Risk = {risk}/10, Grade = {grade}")
    await log_cb("success", f"✅ Scan selesai. {len(all_findings)} findings.")

    await progress_cb(100)

    print(f"[ENGINE] run_scan done: {len(all_findings)} findings, {duration_sec}s", flush=True)

    return {
        "status": "done",
        "risk_score": risk,
        "grade": grade,
        "duration_sec": duration_sec,
        "findings": all_findings,
        "techs": all_techs,
        "tool_calls": tool_calls,
    }