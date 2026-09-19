from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from pydantic import BaseModel
from typing import Optional
from ..database import get_db
from .. import models
from ..security import encrypt_api_key, decrypt_api_key

router = APIRouter(prefix="/api/settings", tags=["settings"])


# ============ SCHEMAS ============

class ProviderCreate(BaseModel):
    name: str
    provider_type: str = "openai"
    base_url: Optional[str] = None
    default_model: str = "gpt-4o"
    api_key: Optional[str] = None


class ProviderUpdate(BaseModel):
    name: Optional[str] = None
    provider_type: Optional[str] = None
    base_url: Optional[str] = None
    default_model: Optional[str] = None
    api_key: Optional[str] = None
    is_active: Optional[bool] = None


class DefaultUpdate(BaseModel):
    provider_id: int
    model: str


class LocalScanUpdate(BaseModel):
    allow_local: bool


# ============ HELPERS ============

async def get_or_create_app_settings(db: AsyncSession) -> models.AppSettings:
    row = await db.get(models.AppSettings, 1)
    if not row:
        row = models.AppSettings(id=1, default_model="gpt-4o", allow_local_scan=False)
        db.add(row)
        await db.commit()
        await db.refresh(row)
    return row


def provider_to_dict(p: models.Provider) -> dict:
    has_key = bool(p.encrypted_api_key)
    return {
        "id": p.id,
        "name": p.name,
        "provider_type": p.provider_type,
        "base_url": p.base_url,
        "default_model": p.default_model,
        "is_active": p.is_active,
        "has_api_key": has_key,
        "created_at": p.created_at.isoformat() if p.created_at else None,
    }


# ============ ENDPOINTS: READ ============

@router.get("")
async def read_settings(db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(models.Provider).order_by(models.Provider.id))
    providers = list(result.scalars().all())
    app_set = await get_or_create_app_settings(db)

    return {
        "providers": [provider_to_dict(p) for p in providers],
        "default_provider_id": app_set.default_provider_id,
        "default_model": app_set.default_model,
        "allow_local_scan": bool(app_set.allow_local_scan),
    }


@router.post("/default")
async def update_default(payload: DefaultUpdate, db: AsyncSession = Depends(get_db)):
    prov = await db.get(models.Provider, payload.provider_id)
    if not prov:
        raise HTTPException(404, "Provider tidak ditemukan")
    app_set = await get_or_create_app_settings(db)
    app_set.default_provider_id = payload.provider_id
    app_set.default_model = payload.model
    app_set.ai_provider = prov.provider_type
    app_set.ai_model = payload.model
    await db.commit()
    return {"ok": True}


# ============ ENDPOINTS: LOCAL SCAN TOGGLE ============

@router.post("/local-scan")
async def update_local_scan(payload: LocalScanUpdate, db: AsyncSession = Depends(get_db)):
    """Toggle allow_local_scan."""
    app_set = await get_or_create_app_settings(db)
    app_set.allow_local_scan = bool(payload.allow_local)
    await db.commit()
    return {
        "ok": True,
        "allow_local_scan": bool(app_set.allow_local_scan),
        "message": "Scan lokal DIAKTIFKAN" if payload.allow_local else "Scan lokal DINONAKTIFKAN",
    }


# ============ ENDPOINTS: PROVIDERS CRUD ============

@router.post("/providers")
async def create_provider(payload: ProviderCreate, db: AsyncSession = Depends(get_db)):
    if not payload.name.strip():
        raise HTTPException(400, "Nama provider wajib diisi")

    valid_types = ("openai", "anthropic", "google", "openai_compatible")
    if payload.provider_type not in valid_types:
        raise HTTPException(400, f"provider_type harus salah satu dari: {valid_types}")

    prov = models.Provider(
        name=payload.name.strip(),
        provider_type=payload.provider_type,
        base_url=payload.base_url.strip() if payload.base_url else None,
        default_model=payload.default_model.strip() if payload.default_model else "gpt-4o",
        is_active=True,
    )
    if payload.api_key and payload.api_key.strip():
        prov.encrypted_api_key = encrypt_api_key(payload.api_key.strip())

    db.add(prov)
    await db.commit()
    await db.refresh(prov)

    app_set = await get_or_create_app_settings(db)
    if not app_set.default_provider_id:
        app_set.default_provider_id = prov.id
        app_set.default_model = prov.default_model
        app_set.ai_provider = prov.provider_type
        app_set.ai_model = prov.default_model
        await db.commit()

    return provider_to_dict(prov)


@router.put("/providers/{provider_id}")
async def update_provider(provider_id: int, payload: ProviderUpdate, db: AsyncSession = Depends(get_db)):
    prov = await db.get(models.Provider, provider_id)
    if not prov:
        raise HTTPException(404, "Provider tidak ditemukan")

    if payload.name is not None:
        prov.name = payload.name.strip()
    if payload.provider_type is not None:
        prov.provider_type = payload.provider_type
    if payload.base_url is not None:
        prov.base_url = payload.base_url.strip() or None
    if payload.default_model is not None:
        prov.default_model = payload.default_model.strip()
    if payload.is_active is not None:
        prov.is_active = payload.is_active
    if payload.api_key is not None:
        if payload.api_key.strip() == "":
            prov.encrypted_api_key = None
        else:
            prov.encrypted_api_key = encrypt_api_key(payload.api_key.strip())

    await db.commit()
    await db.refresh(prov)
    return provider_to_dict(prov)


@router.delete("/providers/{provider_id}")
async def delete_provider(provider_id: int, db: AsyncSession = Depends(get_db)):
    prov = await db.get(models.Provider, provider_id)
    if not prov:
        raise HTTPException(404, "Provider tidak ditemukan")

    app_set = await get_or_create_app_settings(db)
    if app_set.default_provider_id == provider_id:
        app_set.default_provider_id = None
        await db.commit()

    await db.delete(prov)
    await db.commit()
    return {"ok": True}


# ============ ENDPOINTS: TEST ============

@router.post("/providers/{provider_id}/test")
async def test_provider(provider_id: int, db: AsyncSession = Depends(get_db)):
    prov = await db.get(models.Provider, provider_id)
    if not prov:
        raise HTTPException(404, "Provider tidak ditemukan")
    if not prov.encrypted_api_key:
        return {"ok": False, "error": "API key belum di-set"}

    try:
        api_key = decrypt_api_key(prov.encrypted_api_key)
    except Exception as e:
        return {"ok": False, "error": f"Gagal decrypt: {e}"}

    model = prov.default_model or "gpt-4o"
    provider_type = prov.provider_type
    base_url = prov.base_url

    if base_url:
        base_url = base_url.rstrip("/")

    try:
        if provider_type in ("openai", "openai_compatible"):
            from openai import AsyncOpenAI
            kwargs = {"api_key": api_key}
            if base_url:
                kwargs["base_url"] = base_url
            client = AsyncOpenAI(**kwargs)
            resp = await client.chat.completions.create(
                model=model,
                messages=[{"role": "user", "content": "Reply with just: OK"}],
                max_tokens=5,
            )
            return {"ok": True, "response": resp.choices[0].message.content, "model": model}

        elif provider_type == "anthropic":
            from anthropic import AsyncAnthropic
            kwargs = {"api_key": api_key}
            if base_url:
                kwargs["base_url"] = base_url
            client = AsyncAnthropic(**kwargs)
            resp = await client.messages.create(
                model=model,
                max_tokens=5,
                messages=[{"role": "user", "content": "Reply with just: OK"}],
            )
            return {"ok": True, "response": resp.content[0].text, "model": model}

        elif provider_type == "google":
            import google.generativeai as genai
            genai.configure(api_key=api_key)
            gm = genai.GenerativeModel(model)
            resp = await gm.generate_content_async("Reply with just: OK")
            return {"ok": True, "response": resp.text, "model": model}

        return {"ok": False, "error": f"Provider type '{provider_type}' tidak didukung"}

    except Exception as e:
        return {"ok": False, "error": str(e)[:600]}