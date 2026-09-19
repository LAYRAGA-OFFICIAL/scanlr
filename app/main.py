from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from contextlib import asynccontextmanager
from pathlib import Path
from .config import settings
from .database import init_db
from .routers import scans, chat, settings as settings_router, pages

BASE_DIR = Path(__file__).resolve().parent.parent
STATIC_DIR = BASE_DIR / "static"
STATIC_DIR.mkdir(exist_ok=True)


@asynccontextmanager
async def lifespan(app: FastAPI):
    await init_db()
    yield


app = FastAPI(
    title="SCANLR API",
    version="1.0.0",
    description="AI-Powered Web Security Scanner by LAYRAGA OFFICIAL",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Static files
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

# API routers
app.include_router(scans.router)
app.include_router(chat.router)
app.include_router(settings_router.router)

# HTML pages
app.include_router(pages.router)


@app.get("/api/health")
async def health():
    from .scanner.nuclei_runner import check_nuclei_available
    return {
        "status": "ok",
        "app": "SCANLR",
        "brand": "LAYRAGA OFFICIAL",
        "nuclei_available": await check_nuclei_available(),
    }