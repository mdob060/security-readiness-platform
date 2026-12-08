import pytest

from tests.topology import lab


@pytest.fixture
async def L(tmp_path):
    async with lab(tmp_path, n=3, background=False) as x:
        yield x


@pytest.fixture
async def admin(L):
    c = await L.login()
    try:
        yield c
    finally:
        await c.aclose()
