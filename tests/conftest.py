import pytest


@pytest.fixture(autouse=True)
def _private_ledger(tmp_path, monkeypatch):
    """Tests never write to the real usage ledger."""
    monkeypatch.setenv("SSVC_ACCOUNTING_LOG", str(tmp_path / "accounting.jsonl"))


@pytest.fixture(autouse=True)
def _no_repo_advisories(monkeypatch):
    """The repository-advisory feed calls registries and GitHub; tests are offline. Tests of the
    feed itself switch it back on (tests/test_repoadv.py)."""
    monkeypatch.setenv("SSVC_REPO_ADVISORIES", "0")
