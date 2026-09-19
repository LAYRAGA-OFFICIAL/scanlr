"""Helper untuk ambil provider + API key dari database."""
from typing import Optional, Dict, Any
from sqlalchemy.ext.asyncio import AsyncSession
from .. import models
from ..security import decrypt_api_key
from ..config import settings as app_settings


async def get_default_provider(db: AsyncSession) -> Optional[Dict[str, Any]]:
    """Ambil provider default dari AppSettings."""
    app_set = await db.get(models.AppSettings, 1)
    if not app_set or not app_set.default_provider_id:
        return None

    prov = await db.get(models.Provider, app_set.default_provider_id)
    if not prov or not prov.is_active:
        return None

    return {
        "id": prov.id,
        "name": prov.name,
        "provider_type": prov.provider_type,
        "base_url": prov.base_url,
        "model": app_set.default_model or prov.default_model,
        "encrypted_api_key": prov.encrypted_api_key,
    }


async def get_provider_by_id(db: AsyncSession, provider_id: int) -> Optional[Dict[str, Any]]:
    prov = await db.get(models.Provider, provider_id)
    if not prov:
        return None
    return {
        "id": prov.id,
        "name": prov.name,
        "provider_type": prov.provider_type,
        "base_url": prov.base_url,
        "model": prov.default_model,
        "encrypted_api_key": prov.encrypted_api_key,
    }


def resolve_api_key(provider_info: Dict[str, Any]) -> Optional[str]:
    """Ambil plaintext API key dari provider info."""
    encrypted = provider_info.get("encrypted_api_key")
    if encrypted:
        try:
            return decrypt_api_key(encrypted)
        except Exception:
            pass

    ptype = provider_info.get("provider_type")
    fallback = {
        "openai": app_settings.openai_api_key,
        "anthropic": app_settings.anthropic_api_key,
        "google": app_settings.google_api_key,
    }.get(ptype, "")
    return fallback or None