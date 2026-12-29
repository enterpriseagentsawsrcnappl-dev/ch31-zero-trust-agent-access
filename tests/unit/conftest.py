import pytest

from app.config import Settings
from app.seed import DEMO_PASSWORD, seed
from app.store import MemoryStore
from app.tools import PolicyEngine, authenticate

NOW = 2_000_000.0


@pytest.fixture
def settings():
    return Settings(model_provider="offline")


@pytest.fixture
def store():
    s = MemoryStore()
    seed(s, NOW)
    return s


@pytest.fixture
def engine():
    return PolicyEngine()


@pytest.fixture
def assertion_for(store, settings):
    """Returns a function that signs in a seeded employee and gives back the identity assertion."""

    def _sign_in(employee_id: str, password: str = DEMO_PASSWORD, now: float = NOW) -> str:
        token = authenticate(store, settings, employee_id, password, now)
        assert token is not None, f"sign-in failed for {employee_id}"
        return token

    return _sign_in
