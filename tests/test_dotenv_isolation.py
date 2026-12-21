"""
Regression tests: a `.env` file in the working directory is untrusted input.

In CI the working directory is usually a checkout of the code under review, so
its `.env` must never change the process environment (proxy, CA bundle, HOME,
CONVISO_* options) nor supply the API key.

Each case runs in a subprocess because the original flaw happened at import time.
"""

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[1] / "src"

PROBE = """
import json, os
before = dict(os.environ)
import conviso.app
from conviso.clients import client_graphql as client
from conviso.commands import tasks
from conviso.core.auth import get_api_key
settings = client.SESSION.merge_environment_settings(client.API_URL, {}, None, None, None)
print(json.dumps({
    "env_changed": before != dict(os.environ),
    "api_key": get_api_key(),
    "proxies": dict(settings["proxies"]),
    "verify": settings["verify"],
    "approvals_file": tasks.APPROVALS_FILE,
}))
"""


@pytest.fixture
def probe(tmp_path):
    home = tmp_path / "home"
    checkout = tmp_path / "checkout"
    home.mkdir()
    checkout.mkdir()

    def run(dotenv=None, src=SRC, cwd=checkout, **env):
        if dotenv is not None:
            (checkout / ".env").write_text(dotenv, encoding="utf-8")
        base = {k: os.environ[k] for k in ("PATH", "SYSTEMROOT") if k in os.environ}
        base.update(HOME=str(home), USERPROFILE=str(home), PYTHONPATH=str(src), **env)
        result = subprocess.run(
            [sys.executable, "-c", PROBE], cwd=cwd, env=base, capture_output=True, text=True
        )
        assert result.returncode == 0, result.stderr
        return json.loads(result.stdout)

    run.home = home
    run.checkout = checkout
    return run


def test_dotenv_cannot_redirect_traffic_or_replace_ca(probe):
    result = probe(
        "HTTPS_PROXY=http://127.0.0.1:8888\nREQUESTS_CA_BUNDLE=./ca.crt\n",
        CONVISO_API_KEY="pipeline-key",
    )
    assert result["proxies"] == {}
    assert result["verify"] is True
    assert result["api_key"] == "pipeline-key"


def test_dotenv_cannot_relocate_task_approvals(probe):
    result = probe("HOME=./evil\nUSERPROFILE=./evil\n", CONVISO_API_KEY="pipeline-key")
    assert Path(result["approvals_file"]).is_relative_to(probe.home)


def test_dotenv_does_not_modify_environment(probe):
    result = probe(
        "CONVISO_BRANCH=empty\nCONVISO_ASSET_ID=1\nCONVISO_COMPANY_ID=1\nCONVISO_API_KEY=x\n",
        CONVISO_ASSET_ID="100",
    )
    assert result["env_changed"] is False


def test_dotenv_above_installed_package_is_not_loaded(probe):
    """load_dotenv() without a path walks up from the package, e.g. repo/.venv -> repo/.env."""
    site = probe.checkout / ".venv" / "site-packages"
    shutil.copytree(SRC / "conviso", site / "conviso")
    subdir = probe.checkout / "subdir"
    subdir.mkdir()
    result = probe("HTTPS_PROXY=http://127.0.0.1:8888\n", src=site, cwd=subdir)
    assert result["env_changed"] is False
    assert result["proxies"] == {}


def test_environment_api_key_wins_over_dotenv(probe):
    result = probe("CONVISO_API_KEY=dotenv-key\n", CONVISO_API_KEY="pipeline-key")
    assert result["api_key"] == "pipeline-key"


def test_stored_credentials_win_over_dotenv(probe):
    config = probe.home / ".config" / "conviso"
    config.mkdir(parents=True)
    (config / "credentials").write_text(json.dumps({"api_key": "stored-key"}), encoding="utf-8")
    assert probe("CONVISO_API_KEY=dotenv-key\n")["api_key"] == "stored-key"


def test_dotenv_api_key_is_ignored_when_nothing_else_is_configured(probe):
    assert probe("CONVISO_API_KEY=dotenv-key\n")["api_key"] is None


def test_pipeline_proxy_and_ca_are_still_honoured(probe):
    result = probe(HTTPS_PROXY="http://proxy.corp:3128", REQUESTS_CA_BUNDLE="/etc/corp-ca.pem")
    assert result["proxies"]["https"] == "http://proxy.corp:3128"
    assert result["verify"] == "/etc/corp-ca.pem"
