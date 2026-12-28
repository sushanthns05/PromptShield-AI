import pytest

from backend.app.api.limits import RateLimiter
from backend.app.main import app
from backend.app.monitoring.event_store import EventStore


@pytest.fixture(autouse=True)
def fresh_rate_limits():
    """Tests share one client address, so each starts with an unused allowance."""
    app.state.rate_limiter = RateLimiter()
    if not hasattr(app.state, "event_store"):
        app.state.event_store = EventStore()
