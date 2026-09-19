import json
from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import StreamingResponse
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from pydantic import BaseModel
from ..database import get_db, AsyncSessionLocal
from .. import models
from ..ai.chat import build_system_prompt, stream_chat
from ..security import decrypt_api_key
from ..config import settings as app_settings

router = APIRouter(prefix="/api/scans", tags=["chat"])


class ChatRequest(BaseModel):
    message: str


async def _find_best_provider(db: AsyncSession, scan: models.Scan):
    """
    Cari provider terbaik:
    1. Provider default di AppSettings (jika punya API key)
    2. Provider aktif manapun yang punya API key
    3. Fallback ke env variables
    """
    # Prioritas 1: provider default
    app_set = await db.get(models.AppSettings, 1)
    if app_set and app_set.default_provider_id:
        prov = await db.get(models.Provider, app_set.default_provider_id)
        if prov and prov.is_active and prov.encrypted_api_key:
            return {
                "id": prov.id,
                "name": prov.name,
                "provider_type": prov.provider_type,
                "base_url": prov.base_url,
                "model": app_set.default_model or prov.default_model,
                "encrypted_api_key": prov.encrypted_api_key,
            }

    # Prioritas 2: provider aktif manapun yang punya key
    result = await db.execute(
        select(models.Provider)
        .where(models.Provider.is_active == True)
        .order_by(models.Provider.id)
    )
    for p in result.scalars().all():
        if p.encrypted_api_key:
            return {
                "id": p.id,
                "name": p.name,
                "provider_type": p.provider_type,
                "base_url": p.base_url,
                "model": p.default_model,
                "encrypted_api_key": p.encrypted_api_key,
            }

    # Prioritas 3: env variables
    env_key = {
        "openai": app_settings.openai_api_key,
        "anthropic": app_settings.anthropic_api_key,
        "google": app_settings.google_api_key,
    }.get(scan.ai_provider, "")

    if env_key:
        return {
            "id": None,
            "name": f"{scan.ai_provider} (env)",
            "provider_type": scan.ai_provider,
            "base_url": None,
            "model": scan.ai_model,
            "encrypted_api_key": None,
            "plain_api_key": env_key,
        }

    return None


@router.get("/{scan_id}/chat")
async def list_messages(scan_id: str, db: AsyncSession = Depends(get_db)):
    result = await db.execute(
        select(models.ChatMessage).where(models.ChatMessage.scan_id == scan_id).order_by(models.ChatMessage.id)
    )
    return [
        {
            "id": m.id,
            "scan_id": m.scan_id,
            "role": m.role,
            "content": m.content,
            "created_at": m.created_at.isoformat(),
        }
        for m in result.scalars().all()
    ]


@router.post("/{scan_id}/chat")
async def send_message(scan_id: str, payload: ChatRequest, db: AsyncSession = Depends(get_db)):
    scan = await db.get(models.Scan, scan_id)
    if not scan:
        raise HTTPException(404, "Scan not found")

    # Simpan pesan user
    user_msg = models.ChatMessage(scan_id=scan_id, role="user", content=payload.message)
    db.add(user_msg)
    await db.commit()

    # Ambil konteks
    findings_res = await db.execute(select(models.Finding).where(models.Finding.scan_id == scan_id))
    techs_res = await db.execute(select(models.Technology).where(models.Technology.scan_id == scan_id))
    history_res = await db.execute(
        select(models.ChatMessage).where(models.ChatMessage.scan_id == scan_id).order_by(models.ChatMessage.id)
    )
    findings = list(findings_res.scalars().all())
    techs = list(techs_res.scalars().all())
    history = list(history_res.scalars().all())

    system_prompt = build_system_prompt(scan, findings, techs)
    messages = [{"role": m.role, "content": m.content} for m in history]

    # ========== CARI PROVIDER ==========
    provider_info = await _find_best_provider(db, scan)

    if not provider_info:
        raise HTTPException(
            400,
            "Tidak ada provider AI dengan API key. Buka Settings → Tambah Provider → Set sebagai default."
        )

    # Ambil API key
    if provider_info.get("plain_api_key"):
        api_key = provider_info["plain_api_key"]
    else:
        try:
            api_key = decrypt_api_key(provider_info["encrypted_api_key"])
        except Exception as e:
            raise HTTPException(400, f"Gagal decrypt API key: {e}")

    if not api_key:
        raise HTTPException(400, "API key kosong. Buka Settings dan isi ulang.")

    provider_type = provider_info["provider_type"]
    model = provider_info["model"] or "open-mistral-nemo"
    base_url = provider_info.get("base_url")

    # Bersihkan trailing slash dari base_url (hindari //)
    if base_url:
        base_url = base_url.rstrip("/")

    print(f"[CHAT] Using provider='{provider_info['name']}' type='{provider_type}' model='{model}' base_url='{base_url}'")

    async def gen():
        full = ""
        try:
            async for chunk in stream_chat(
                provider_type, model, api_key, system_prompt, messages, base_url=base_url
            ):
                full += chunk
                yield f"data: {json.dumps({'delta': chunk})}\n\n"
        except Exception as e:
            err_msg = str(e)[:500]
            print(f"[CHAT ERROR] {err_msg}")
            yield f"data: {json.dumps({'error': err_msg})}\n\n"
            full = f"[Error: {err_msg}]"

        if full:
            try:
                async with AsyncSessionLocal() as s2:
                    s2.add(models.ChatMessage(scan_id=scan_id, role="assistant", content=full))
                    await s2.commit()
            except Exception as e:
                print(f"[CHAT SAVE ERROR] {e}")

        yield f"data: {json.dumps({'__done__': True})}\n\n"

    return StreamingResponse(
        gen(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )