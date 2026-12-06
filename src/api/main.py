"""FastAPI application entrypoint."""

from contextlib import asynccontextmanager

from fastapi import FastAPI

from src import __version__
from src.api.dependencies import build_container
from src.api.routes import router
from src.core.config import Settings, get_settings
from src.core.logging import configure_logging


def create_app(settings: Settings | None = None) -> FastAPI:
    """Create configured FastAPI application instance."""
    resolved_settings = settings or get_settings()
    configure_logging(resolved_settings.log_level)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        app.state.container = build_container(resolved_settings)
        yield
        app.state.container.engine.dispose()

    app = FastAPI(
        title=resolved_settings.app_name,
        version=__version__,
        description=(
            "Deterministic & privacy-preserving audit and invariant verification framework "
            "for autonomous AI voice agents."
        ),
        lifespan=lifespan,
    )
    app.include_router(router)
    return app


app = create_app()
