import base64
import subprocess
import tempfile

import pytest


@pytest.fixture
def workdir():
    with tempfile.TemporaryDirectory() as path:
        yield path


@pytest.fixture
def auth_header():
    return {"Authorization": "Basic " + base64.b64encode(b"user:example").decode()}


@pytest.fixture(scope="session")
def revision():
    return subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
