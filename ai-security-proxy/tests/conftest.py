import pytest

from app.session_state import reset_all


@pytest.fixture(autouse=True)
def _isolate_env(tmp_path, monkeypatch):
    monkeypatch.setenv("PROXY_LOG_PATH", str(tmp_path / "proxy.jsonl"))
    reset_all()
