import uuid
import logging
from pathlib import Path
from fastapi import FastAPI, Request, status
from fastapi.responses import JSONResponse, FileResponse
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.api.routes import router
from app.api.middleware import (
    SecurityHeadersMiddleware,
    RequestSizeLimitMiddleware,
    RateLimitMiddleware,
    RequestMonitoringMiddleware
)
from app.core.config import settings

logger = logging.getLogger("promptshield.app")
FRONTEND_DIR = Path(__file__).resolve().parents[1] / "frontend"

app = FastAPI(
    title=settings.APP_NAME,
    description="Prompt injection detection and security protection system",
    version=settings.APP_VERSION
)

# Enable CORS for cross-origin browser access and frontends
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Register Security Middlewares
app.add_middleware(SecurityHeadersMiddleware)
app.add_middleware(RequestSizeLimitMiddleware)
app.add_middleware(RateLimitMiddleware)
app.add_middleware(RequestMonitoringMiddleware)


# Global Exception Handlers (Priority 5 - Prevent internal exception leakage)
@app.exception_handler(Exception)
async def unhandled_exception_handler(request: Request, exc: Exception):
    request_id = str(uuid.uuid4())
    logger.error(f"Unhandled server error [request_id={request_id}]: {str(exc)}", exc_info=True)
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={
            "detail": "An internal server error occurred.",
            "request_id": request_id
        }
    )


@app.exception_handler(StarletteHTTPException)
async def http_exception_handler(request: Request, exc: StarletteHTTPException):
    return JSONResponse(
        status_code=exc.status_code,
        content={"detail": exc.detail}
    )


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(request: Request, exc: RequestValidationError):
    return JSONResponse(
        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
        content={"detail": "Request validation error: invalid or malformed payload."}
    )


app.include_router(router)


@app.api_route("/", methods=["GET", "HEAD"], include_in_schema=False)
def serve_index():
    index_file = FRONTEND_DIR / "index.html"
    if index_file.exists():
        return FileResponse(index_file)
    return {"message": "PromptShield AI API Active"}


DASHBOARD_PAGES = {"overview", "activity", "threats", "system", "database", "audit"}


def _dashboard_response():
    dashboard_file = FRONTEND_DIR / "dashboard.html"
    if dashboard_file.exists():
        return FileResponse(dashboard_file)
    return JSONResponse(
        status_code=503,
        content={"detail": "PromptShield Dashboard Unavailable"}
    )


@app.api_route("/dashboard", methods=["GET", "HEAD"], include_in_schema=False)
def serve_dashboard():
    return _dashboard_response()


@app.api_route("/dashboard/{page}", methods=["GET", "HEAD"], include_in_schema=False)
def serve_dashboard_page(page: str):
    if page not in DASHBOARD_PAGES:
        return JSONResponse(status_code=404, content={"detail": "Dashboard page not found"})
    return _dashboard_response()


@app.get("/health")
def health():
    return {
        "status": "healthy",
        "service": settings.APP_NAME,
        "version": settings.APP_VERSION,
        "model_version": settings.MODEL_VERSION
    }
