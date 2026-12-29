import os

import pytest

from backend.app.api.limits import RateLimiter
from backend.app.main import app
from backend.app.ml import saved_model
from backend.app.ml.classifier import PromptClassifier
from backend.app.monitoring.event_store import EventStore


@pytest.fixture(autouse=True)
def fresh_rate_limits():
    """Tests share one client address, so each starts with an unused allowance."""
    app.state.rate_limiter = RateLimiter()
    if not hasattr(app.state, "event_store"):
        app.state.event_store = EventStore()


@pytest.fixture(scope="session", autouse=True)
def train_once_per_file():
    """Training always gives the same model, so starting the app repeatedly can reuse the first one."""
    trained = {}
    train = PromptClassifier.train

    def cached(self, csv_path):
        key = (str(csv_path), os.path.getmtime(csv_path))
        if key not in trained:
            train(self, csv_path)
            trained[key] = self.model, self.document_model, self.training_id
        self.model, self.document_model, self.training_id = trained[key]
        self.is_trained = True

    PromptClassifier.train = cached
    # A model left over from a local build must not decide what the tests see; test_saved_model covers it
    load, saved_model.load = saved_model.load, lambda csv_path: None
    yield
    PromptClassifier.train, saved_model.load = train, load
