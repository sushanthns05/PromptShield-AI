"""FastAPI dependencies that authenticate callers and enforce endpoint roles."""

import logging
from typing import Optional

from fastapi import Depends, HTTPException, Request
from fastapi.security import HTTPBearer

from backend.app.authorization.identity import IdentityProvider, Principal
from backend.app.policies.tool_registry import UserRole

logger = logging.getLogger("promptshield.auth")

# Declares the scheme in OpenAPI so /docs offers an Authorize button. Enforcement is below.
_bearer_scheme = HTTPBearer(auto_error=False, description="PromptShield API key")


def get_identity_provider(request: Request) -> IdentityProvider:
    provider = getattr(request.app.state, "identity_provider", None)
    if provider is None:
        provider = IdentityProvider.from_env()
        request.app.state.identity_provider = provider
    return provider


def _unauthorized() -> HTTPException:
    # One message for missing, malformed and unknown keys, so responses do not help guessing.
    return HTTPException(
        status_code=401,
        detail="A valid API key is required",
        headers={"WWW-Authenticate": "Bearer"},
    )


def optional_principal(
    request: Request,
    provider: IdentityProvider = Depends(get_identity_provider),
    _scheme=Depends(_bearer_scheme),
) -> Optional[Principal]:
    """
    Resolve the caller. Returns None in development mode, and for callers that send no
    credentials. Credentials that are sent but invalid are rejected, never downgraded.
    """
    if not provider.is_required:
        return None
    header = request.headers.get("authorization")
    if header is None:
        return None

    scheme, _, api_key = header.partition(" ")
    principal = provider.authenticate(api_key.strip()) if scheme.lower() == "bearer" else None
    if principal is None:
        logger.warning("Rejected invalid credentials for %s %s", request.method, request.url.path)
        raise _unauthorized()
    return principal


def require_principal(
    provider: IdentityProvider = Depends(get_identity_provider),
    principal: Optional[Principal] = Depends(optional_principal),
) -> Optional[Principal]:
    """Require a valid key. Returns None only in development mode."""
    if provider.is_required and principal is None:
        raise _unauthorized()
    return principal


def require_admin(principal: Optional[Principal] = Depends(require_principal)) -> Optional[Principal]:
    """Require a valid key with the ADMIN role. Returns None only in development mode."""
    if principal is not None and principal.role is not UserRole.ADMIN:
        logger.warning("Denied '%s' (%s): ADMIN role required", principal.id, principal.role.value)
        raise HTTPException(status_code=403, detail="ADMIN role required")
    return principal
