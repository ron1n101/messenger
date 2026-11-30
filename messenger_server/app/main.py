from contextlib import asynccontextmanager

from fastapi import FastAPI

from app.api.routes.auth import router as auth_router
from app.api.routes.keys import router as keys_router
from app.api.routes.ws import router as ws_router
from app.db import models  # noqa: F401  - registers the tables in Base.metadata
from app.core.config import settings
from app.core.relay_log import setup_relay_logging, warn_if_no_websocket_support
from app.db.session import Base, engine


@asynccontextmanager
async def lifespan(_: FastAPI):
    warn_if_no_websocket_support()
    # For development and demos: create the tables if they don't exist yet.
    # (Existing tables are NOT altered - delete dev.db after changing the models.)
    if settings.create_tables_on_startup:
        async with engine.begin() as connection:
            await connection.run_sync(Base.metadata.create_all)
    yield


def create_app() -> FastAPI:
    setup_relay_logging()
    app = FastAPI(title="Messenger API", version="1.0.0", lifespan=lifespan)

    @app.get("/health")
    async def health_check():
        return {"status": "ok"}

    app.include_router(auth_router)
    app.include_router(keys_router)
    app.include_router(ws_router)
    return app


app = create_app()
