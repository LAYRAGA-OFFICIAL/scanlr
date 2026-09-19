from fastapi import APIRouter, Request, Depends
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, desc
from pathlib import Path
from ..database import get_db
from .. import models

router = APIRouter(tags=["pages"])

TEMPLATES_DIR = Path(__file__).resolve().parent.parent / "templates"
templates = Jinja2Templates(directory=str(TEMPLATES_DIR))


@router.get("/", response_class=HTMLResponse)
async def dashboard(request: Request, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(models.Scan).order_by(desc(models.Scan.started_at)).limit(50))
    scans = result.scalars().all()

    total_scans = len(scans)
    running = sum(1 for s in scans if s.status == "running")
    total_findings = sum(s.findings_count for s in scans)
    valid_scores = [s.risk_score for s in scans if s.risk_score]
    avg_risk = round(sum(valid_scores) / len(valid_scores), 1) if valid_scores else 0.0

    return templates.TemplateResponse("dashboard.html", {
        "request": request,
        "page": "dashboard",
        "scans": scans,
        "stats": {
            "total": total_scans,
            "running": running,
            "findings": total_findings,
            "avg_risk": avg_risk,
        },
    })


@router.get("/new-scan", response_class=HTMLResponse)
async def new_scan_page(request: Request):
    return templates.TemplateResponse("new_scan.html", {
        "request": request,
        "page": "new-scan",
    })


@router.get("/scan/{scan_id}", response_class=HTMLResponse)
async def scan_detail_page(scan_id: str, request: Request, db: AsyncSession = Depends(get_db)):
    scan = await db.get(models.Scan, scan_id)
    if not scan:
        return templates.TemplateResponse("dashboard.html", {
            "request": request,
            "page": "dashboard",
            "scans": [],
            "stats": {"total": 0, "running": 0, "findings": 0, "avg_risk": 0.0},
        })
    return templates.TemplateResponse("scan_detail.html", {
        "request": request,
        "page": "scan-detail",
        "scan": scan,
    })


@router.get("/history", response_class=HTMLResponse)
async def history_page(request: Request, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(models.Scan).order_by(desc(models.Scan.started_at)).limit(200))
    scans = result.scalars().all()
    return templates.TemplateResponse("history.html", {
        "request": request,
        "page": "history",
        "scans": scans,
    })


@router.get("/settings", response_class=HTMLResponse)
async def settings_page(request: Request):
    return templates.TemplateResponse("settings.html", {
        "request": request,
        "page": "settings",
    })