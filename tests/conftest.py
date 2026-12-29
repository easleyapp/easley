import tarfile
from pathlib import Path

import pytest

FIXTURES = Path(__file__).with_name("fixtures")


@pytest.fixture(scope="session")
def core_sample(tmp_path_factory):
    destination = tmp_path_factory.mktemp("core-sample")
    with tarfile.open(FIXTURES / "core-sample.tar.gz") as archive:
        archive.extractall(destination, filter="data")
    return destination
