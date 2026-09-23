import asyncio
import uuid
import json
from datetime import datetime
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import StreamingResponse
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, desc
from pydantic import BaseModel
from ..database import get_db, AsyncSessionLocal
from .. import models
from ..security import validate_target_url
from ..scanner.engine import run_scan
from ..ai.provider_helper import get_default_provider

router = APIRouter(prefix="/api/scans", tags=["scans"])

LOG_BUFFERS: dict = {}
PROGRESS_BUFFERS: dict = {}


class ScanCreatePayload(BaseModel):
    url: str
    provider: str = "openai"
    model: str = "gpt-4o"
    mode: str = "standard"
    tools: list = ["headers", "ssl", "fingerprint", "port_scan", "cookies", "cors",
                   "http_methods", "info_disclosure", "robots", "dns", "waf", "vuln_scan"]
    api_key: Optional[str] = None


def scan_to_dict(scan: models.Scan) -> dict:
    return {
        "id": scan.id,
        "target_url": scan.target_url,
        "ai_provider": scan.ai_provider,
        "ai_model": scan.ai_model,
        "scan_mode": scan.scan_mode,
        "status": scan.status,
        "progress": scan.progress,
        "risk_score": scan.risk_score,
        "grade": scan.grade,
        "started_at": scan.started_at.isoformat() if scan.started_at else None,
        "finished_at": scan.finished_at.isoformat() if scan.finished_at else None,
        "duration_sec": scan.duration_sec,
        "error_message": scan.error_message,
        "findings_count": scan.findings_count,
        "tools_enabled": scan.tools_enabled or [],
    }


async def _get_allow_local(db: AsyncSession) -> bool:
    """Ambil setting allow_local_scan dari AppSettings."""
    app_set = await db.get(models.AppSettings, 1)
    if not app_set:
        return False
    return bool(app_set.allow_local_scan)


@router.post("")
async def create_scan(
    payload: ScanCreatePayload,
    db: AsyncSession = Depends(get_db),
):
    print(f"[API] create_scan called: url={payload.url}", flush=True)

    allow_local = await _get_allow_local(db)
    print(f"[API] allow_local={allow_local}", flush=True)

    is_safe, msg = validate_target_url(payload.url, allow_local=allow_local)
    if not is_safe:
        raise HTTPException(400, f"Target tidak diizinkan: {msg}")

    prov = await get_default_provider(db)

    scan = models.Scan(
        id=str(uuid.uuid4()),
        target_url=payload.url,
        ai_provider=prov["provider_type"] if prov else payload.provider,
        ai_model=prov["model"] if prov else payload.model,
        scan_mode=payload.mode,
        status="queued",
        progress=0,
        tools_enabled=payload.tools,
    )
    db.add(scan)
    await db.commit()
    await db.refresh(scan)

    LOG_BUFFERS[scan.id] = asyncio.Queue()
    PROGRESS_BUFFERS[scan.id] = 0

    # Gunakan asyncio.create_task (lebih reliable dari BackgroundTasks)
    asyncio.create_task(_run_scan_task(scan.id, payload.url, payload.tools, allow_local))
    print(f"[API] Background task scheduled for scan_id={scan.id}", flush=True)

    return scan_to_dict(scan)


async def _log_async(scan_id: str, level: str, message: str):
    try:
        async with AsyncSessionLocal() as s:
            entry = models.LogEntry(scan_id=scan_id, level=level, message=message)
            s.add(entry)
            await s.commit()
            await s.refresh(entry)
            q = LOG_BUFFERS.get(scan_id)
            if q:
                await q.put({
                    "id": entry.id,
                    "scan_id": scan_id,
                    "level": level,
                    "message": message,
                    "created_at": entry.created_at.isoformat(),
                })
    except Exception as e:
        print(f"[log_async error] {e}", flush=True)


async def _update_progress(scan_id: str, p: int):
    PROGRESS_BUFFERS[scan_id] = p
    try:
        async with AsyncSessionLocal() as s:
            scan = await s.get(models.Scan, scan_id)
            if scan:
                scan.progress = p
                await s.commit()
    except Exception as e:
        print(f"[update_progress error] {e}", flush=True)


async def _run_scan_task(scan_id: str, url: str, tools: list, allow_local: bool = False):
    print(f"[WORKER] START scan_id={scan_id} url={url} allow_local={allow_local}", flush=True)

    try:
        async with AsyncSessionLocal() as db:
            scan = await db.get(models.Scan, scan_id)
            if not scan:
                print(f"[WORKER] Scan not found: {scan_id}", flush=True)
                return
            scan.status = "running"
            scan.started_at = datetime.utcnow()
            await db.commit()
            print(f"[WORKER] Set status=running", flush=True)
    except Exception as e:
        print(f"[run_scan_task init error] {e}", flush=True)
        return

    async def log_cb(level: str, message: str):
        print(f"[LOG] {level}: {message}", flush=True)
        await _log_async(scan_id, level, message)

    async def progress_cb(p: int):
        print(f"[PROGRESS] {p}%", flush=True)
        await _update_progress(scan_id, p)

    try:
        print(f"[WORKER] Calling run_scan...", flush=True)
        result = await run_scan(None, scan_id, url, tools, log_cb, progress_cb, allow_local=allow_local)
        print(f"[WORKER] run_scan returned: status={result.get('status')}", flush=True)
    except Exception as e:
        import traceback
        traceback.print_exc()
        print(f"[run_scan error] {e}", flush=True)
        try:
            await _log_async(scan_id, "error", f"❌ Fatal error: {e}")
        except Exception:
            pass
        result = {
            "status": "failed",
            "error_message": str(e),
            "findings": [],
            "techs": [],
            "tool_calls": [],
            "risk_score": None,
            "grade": None,
            "duration_sec": 0,
        }

    try:
        async with AsyncSessionLocal() as db:
            scan = await db.get(models.Scan, scan_id)
            if not scan:
                return
            scan.status = result["status"]
            scan.progress = 100
            scan.finished_at = datetime.utcnow()

            if result["status"] == "done":
                scan.risk_score = result["risk_score"]
                scan.grade = result["grade"]
                scan.duration_sec = result["duration_sec"]

                for f in result["findings"]:
                    db.add(models.Finding(
                        scan_id=scan_id,
                        title=f["title"],
                        severity=f["severity"],
                        cvss_score=f.get("cvss_score"),
                        cvss_vector=f.get("cvss_vector"),
                        description=f.get("description", ""),
                        impact=f.get("impact", ""),
                        remediation=f.get("remediation", ""),
                        references=f.get("references", []),
                        evidence=f.get("evidence", {}),
                        confidence=f.get("confidence", 0.9),
                        tool_source=f.get("tool_source", "unknown"),
                    ))

                for t in result["techs"]:
                    db.add(models.Technology(
                        scan_id=scan_id,
                        category=t["category"],
                        name=t["name"],
                        version=t.get("version"),
                        confidence=t.get("confidence", 0.9),
                        evidence=t.get("evidence"),
                    ))

                for tc in result["tool_calls"]:
                    db.add(models.ToolCall(
                        scan_id=scan_id,
                        tool_name=tc["tool_name"],
                        arguments=tc["arguments"],
                        result_summary=tc["result_summary"],
                        duration_ms=tc["duration_ms"],
                        status=tc["status"],
                    ))

                scan.findings_count = len(result["findings"])
            else:
                scan.error_message = result.get("error_message", "Unknown error")

            await db.commit()
            print(f"[WORKER] Scan finished: status={scan.status}", flush=True)
    except Exception as e:
        print(f"[run_scan_task save error] {e}", flush=True)

    q = LOG_BUFFERS.get(scan_id)
    if q:
        await q.put({"__done__": True})


@router.get("")
async def list_scans(limit: int = 100, db: AsyncSession = Depends(get_db)):
    result = await db.execute(
        select(models.Scan).order_by(desc(models.Scan.started_at)).limit(limit)
    )
    return [scan_to_dict(s) for s in result.scalars().all()]


@router.get("/{scan_id}")
async def get_scan(scan_id: str, db: AsyncSession = Depends(get_db)):
    scan = await db.get(models.Scan, scan_id)
    if not scan:
        raise HTTPException(404, "Scan not found")
    return scan_to_dict(scan)


@router.get("/{scan_id}/findings")
async def get_findings(scan_id: str, db: AsyncSession = Depends(get_db)):
    result = await db.execute(
        select(models.Finding).where(models.Finding.scan_id == scan_id).order_by(models.Finding.cvss_score.desc())
    )
    return [
        {
            "id": f.id,
            "scan_id": f.scan_id,
            "title": f.title,
            "severity": f.severity,
            "cvss_score": f.cvss_score,
            "cvss_vector": f.cvss_vector,
            "description": f.description,
            "impact": f.impact,
            "remediation": f.remediation,
            "references": f.references or [],
            "evidence": f.evidence or {},
            "confidence": f.confidence,
            "tool_source": f.tool_source,
            "created_at": f.created_at.isoformat(),
        }
        for f in result.scalars().all()
    ]


@router.get("/{scan_id}/technologies")
async def get_technologies(scan_id: str, db: AsyncSession = Depends(get_db)):
    result = await db.execute(
        select(models.Technology).where(models.Technology.scan_id == scan_id)
    )
    return [
        {
            "id": t.id,
            "scan_id": t.scan_id,
            "category": t.category,
            "name": t.name,
            "version": t.version,
            "confidence": t.confidence,
            "evidence": t.evidence,
        }
        for t in result.scalars().all()
    ]


@router.get("/{scan_id}/tool-calls")
async def get_tool_calls(scan_id: str, db: AsyncSession = Depends(get_db)):
    result = await db.execute(
        select(models.ToolCall).where(models.ToolCall.scan_id == scan_id).order_by(models.ToolCall.id)
    )
    return [
        {
            "id": tc.id,
            "scan_id": tc.scan_id,
            "tool_name": tc.tool_name,
            "arguments": tc.arguments or {},
            "result_summary": tc.result_summary,
            "duration_ms": tc.duration_ms,
            "status": tc.status,
            "created_at": tc.created_at.isoformat(),
        }
        for tc in result.scalars().all()
    ]


@router.get("/{scan_id}/logs")
async def stream_logs(scan_id: str):
    async def gen():
        q = LOG_BUFFERS.get(scan_id)
        if not q:
            async with AsyncSessionLocal() as db:
                result = await db.execute(
                    select(models.LogEntry).where(models.LogEntry.scan_id == scan_id).order_by(models.LogEntry.id)
                )
                for log in result.scalars().all():
                    yield f"data: {json.dumps({'id': log.id, 'scan_id': scan_id, 'level': log.level, 'message': log.message, 'created_at': log.created_at.isoformat()})}\n\n"
                yield f"data: {json.dumps({'__done__': True})}\n\n"
            return

        while True:
            try:
                item = await asyncio.wait_for(q.get(), timeout=30)
            except asyncio.TimeoutError:
                yield ": keepalive\n\n"
                continue
            if item.get("__done__"):
                yield f"data: {json.dumps({'__done__': True})}\n\n"
                break
            yield f"data: {json.dumps(item)}\n\n"

    return StreamingResponse(
        gen(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no", "Connection": "keep-alive"},
    )


@router.get("/{scan_id}/progress")
async def get_progress(scan_id: str):
    return {"progress": PROGRESS_BUFFERS.get(scan_id, 0)}


@router.delete("/{scan_id}")
async def delete_scan(scan_id: str, db: AsyncSession = Depends(get_db)):
    scan = await db.get(models.Scan, scan_id)
    if not scan:
        raise HTTPException(404, "Scan not found")
    await db.delete(scan)
    await db.commit()
    return {"ok": True}