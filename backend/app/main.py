from contextlib import asynccontextmanager
import logging
import os
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy.exc import DataError, SQLAlchemyError
import uvicorn

from backend.app.api.limits import LimitSettings, RateLimiter, RequestLimitsMiddleware
from backend.app.api.routes import router
from backend.app.authorization.identity import IdentityProvider
from backend.app.database.engine import Database, describe_error
from backend.app.database.stores import (
    DatabaseAnalysisContextStore,
    DatabaseApprovalManager,
    DatabaseEventStore,
)
from backend.app.ml import saved_model
from backend.app.ml.classifier import PromptClassifier
from backend.app.monitoring.event_store import EventStore
from backend.app.monitoring.request_context import RequestIdFilter
from backend.app.output.output_scanner import OutputScanner
from backend.app.policies.analysis_context import AnalysisContextStore
from backend.app.policies.approval_manager import ApprovalManager
from backend.app.policies.risk_engine import RiskEngine
from backend.app.policies.tool_authorizer import ToolAuthorizer
from backend.app.policies.tool_executor import ToolExecutor
from backend.app.policies.tool_registry import ToolRegistry
from backend.app.rag.context_analyzer import ContextAnalyzer
from backend.app.rag.context_policy import ContextPolicy
from backend.app.rag.document_scanner import DocumentScanner
from backend.app.risk_policy import active_policy

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] [%(request_id)s] %(name)s: %(message)s",
)
for handler in logging.getLogger().handlers:
    handler.addFilter(RequestIdFilter())
logger = logging.getLogger("promptshield")


def get_dataset_path() -> Path:
    """
    Resolve the CSV dataset path independently of the current working directory.
    Defaults to the data that the published results were measured with.
    """
    env_path = os.getenv("PROMPTSHIELD_DATASET_PATH")
    if env_path:
        return Path(env_path).resolve()

    # backend/app/main.py -> parent: backend/app -> parent: backend -> parent: project root
    project_root = Path(__file__).resolve().parents[2]
    return (project_root / "research" / "datasets" / "training" / "injection_train.csv").resolve()


@asynccontextmanager
async def lifespan(app: FastAPI):
    """
    Application lifespan context manager.
    Loads the ML classifier saved by the build, or trains it if there is none that fits.
    Handles startup failures gracefully so the gateway remains available in degraded mode.
    """
    logger.info("Initializing PromptShield AI Security Gateway...")

    # Invalid authentication settings abort startup: running unprotected is worse than not running
    app.state.identity_provider = IdentityProvider.from_env()
    if app.state.identity_provider.is_required:
        logger.info("Authentication is required for tool, approval and audit endpoints")
    else:
        logger.warning(
            "AUTHENTICATION IS OFF (development mode): any caller can claim any identity or role. "
            "Set PROMPTSHIELD_API_KEYS before exposing this service."
        )

    # Invalid limits or an invalid policy also abort startup
    active_policy.cache_clear()
    active_policy()
    app.state.rate_limiter = RateLimiter(LimitSettings.from_env())
    app.state.output_scanner = OutputScanner()

    # So does an unusable database: silently keeping records in memory would lose them
    database = Database.from_env()
    if database:
        database.prepare()
        logger.info("Records are stored in PostgreSQL for %d days", database.retention_days)
    else:
        logger.warning("No database configured: audit events and approvals are lost on restart")
    app.state.database = database

    dataset_path = get_dataset_path()
    classifier: Optional[PromptClassifier] = None

    try:
        if dataset_path.exists():
            classifier = saved_model.load(dataset_path)
            if classifier is None:
                logger.info("Training ML classifier from dataset: %s", dataset_path)
                model = PromptClassifier()
                model.train(str(dataset_path))
                classifier = model
            else:
                logger.info("Loaded the ML classifier saved by the build")
            logger.info("ML classifier successfully initialized and ready (%s)", classifier.source)
        else:
            logger.warning(
                "Training dataset not found at '%s'. Running in degraded mode without ML classifier.",
                dataset_path,
            )
    except Exception as exc:
        logger.error(
            "Failed to train ML classifier during startup: %s. Continuing in degraded mode.",
            exc,
            exc_info=True,
        )
        classifier = None

    # Attach shared security singletons to app state
    app.state.classifier = classifier
    app.state.risk_engine = RiskEngine(classifier=classifier)
    app.state.document_scanner = DocumentScanner(classifier=classifier)
    app.state.context_policy = ContextPolicy()
    app.state.context_analyzer = ContextAnalyzer()

    # Tool authorization and policy enforcement singletons
    tool_registry = ToolRegistry()
    approval_manager = DatabaseApprovalManager(database) if database else ApprovalManager()
    tool_authorizer = ToolAuthorizer(
        registry=tool_registry,
        approval_manager=approval_manager,
    )
    tool_executor = ToolExecutor(
        authorizer=tool_authorizer,
        approval_manager=approval_manager,
        registry=tool_registry,
    )

    app.state.tool_registry = tool_registry
    app.state.approval_manager = approval_manager
    app.state.tool_authorizer = tool_authorizer
    app.state.tool_executor = tool_executor

    # Analysis context store and audit event store
    app.state.analysis_context_store = DatabaseAnalysisContextStore(database) if database else AnalysisContextStore()
    app.state.event_store = DatabaseEventStore(database) if database else EventStore()

    yield

    if database:
        database.close()
    logger.info("Shutting down PromptShield AI Security Gateway...")


app = FastAPI(
    title="PromptShield AI",
    description="Adaptive Runtime Security Gateway for LLM Applications (Research Prototype)",
    version="0.1.0",
    lifespan=lifespan,
)

# Added before CORS, so that the browser can read refusals too
app.add_middleware(RequestLimitsMiddleware)

# Configure development CORS for frontend dashboard (e.g. Vite on port 5173)
env_origins = os.getenv("PROMPTSHIELD_ALLOWED_ORIGINS", "")
if env_origins.strip():
    allowed_origins = [origin.strip() for origin in env_origins.split(",") if origin.strip()]
else:
    allowed_origins = [
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:3000",
        "http://127.0.0.1:3000",
        "https://pomptshieldai.web.app",
        "https://pomptshieldai.firebaseapp.com",
    ]

# Security Invariant: Never allow wildcard '*' origin when allow_credentials=True
if "*" in allowed_origins:
    logger.warning("Wildcard CORS origin '*' detected. Removing to prevent insecure credential exposure.")
    allowed_origins = [o for o in allowed_origins if o != "*"]
    if not allowed_origins:
        allowed_origins = ["http://localhost:5173"]

app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    allow_headers=["*"],
    expose_headers=["X-Request-ID", "Retry-After", "X-RateLimit-Limit", "X-RateLimit-Remaining"],
)


@app.exception_handler(RequestValidationError)
async def describe_validation_error(_request: Request, exc: RequestValidationError) -> JSONResponse:
    """FastAPI's default answer repeats the rejected input, which can hold prompts and secrets."""
    errors = [{"type": e["type"], "loc": e["loc"], "msg": e["msg"]} for e in exc.errors()]
    return JSONResponse(status_code=422, content={"detail": errors})


@app.exception_handler(SQLAlchemyError)
async def describe_database_error(_request: Request, exc: SQLAlchemyError) -> JSONResponse:
    """Without its records the gateway cannot check or log a decision, so it refuses the request."""
    if isinstance(exc, DataError):  # a value PostgreSQL cannot hold, such as a null character
        return JSONResponse(status_code=400, content={"detail": "The request contains an unusable value"})
    logger.error("Database error: %s", describe_error(exc))
    return JSONResponse(status_code=503, content={"detail": "Storage is unavailable. Try again shortly"})


# Register routes
app.include_router(router)


if __name__ == "__main__":
    uvicorn.run("backend.app.main:app", host="0.0.0.0", port=8000, reload=True)
